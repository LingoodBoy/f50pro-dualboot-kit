"""Regression tests for block 1 of the audit after v1.4.1: backups, the write loop, and picking up where a run stopped."""
from __future__ import annotations

import argparse
import json
import os
import struct
import subprocess
import sys
import time
import zlib
from pathlib import Path
from typing import Any

import pytest

import brom_backup as bb
import common
import flash_images as fi
import kit
from build_images import build_profile
from common import (
    ANDROID_STAGE_STATE,
    OPENWRT_BOOT_FLAG_STATE,
    parse_boot_control,
    sha256_bytes,
    sha256_file,
    unresolved_write,
    write_json,
)
from rescue_tools import reconcile_workspace_state
from test_full_audit import _gui
from test_full_audit_writes import PROFILE_1, PROFILE_2, FlashSession, _run_flash
from test_interrupted_writes import _state
from test_rollback_old_plan import PROFILE_3, Device, _flash

# ---------------------------------------------------------------- backups


def _signed_image(payload: int = 0x3000, cert: int = 0x240) -> bytes:
    """DHTB header, payload, SIMGHDR with the certificate behind it: what spd_dump leaves of a signed partition."""
    head, trailer = bytearray(0x200), bytearray(0x60)
    head[:4], trailer[:8] = b"DHTB", b"SIMGHDR\x00"
    struct.pack_into("<I", head, 0x30, payload)
    struct.pack_into("<QQQQ", trailer, 0x10, payload, 0x200, cert, 0x200 + payload + 0x60)
    return bytes(head) + b"\x5a" * payload + bytes(trailer) + b"\xc3" * cert


@pytest.mark.parametrize("cut", [0, 1, 0x240, 0x250, 0x2000, 0x3400])
def test_a_signed_partition_that_was_not_read_completely_is_no_backup(synthetic_env: dict[str, Path], cut: int) -> None:
    """agy review 1 P0-1: any non-empty trustos/uboot passed, and could then be written to the other slot."""
    backup, image = synthetic_env["backup_dir"], _signed_image()
    (backup / "trustos_a").write_bytes(image[: len(image) - cut])
    (backup / "SHA256SUMS.txt").unlink()
    if not cut:
        assert bb.verify_backup_dir(backup, require_complete_table=True)["checks_passed"]
        return
    with pytest.raises(ValueError, match="incomplete dump of trustos_a"):
        bb.verify_backup_dir(backup, require_complete_table=True)
    assert not (backup / "SHA256SUMS.txt").exists()


def test_paths_reach_spd_dump_in_the_code_page_it_opens_files_with(tmp_path: Path) -> None:
    """agy review 1 P1-1: UTF-8 bytes on stdin named a folder that does not exist as soon as the path had Chinese in it."""
    work, seen = tmp_path / "中兴备份", tmp_path / "seen.bin"
    code = "import sys; open(sys.argv[1], 'wb').write(sys.stdin.buffer.read())"

    def spawn(_cmd: list[str], **kw: Any) -> Any:
        return subprocess.Popen([sys.executable, "-c", code, str(seen)], **kw)

    try:
        want = f'"path" "{work}"'.encode(bb.SPD_PIPE_ENCODING)
    except UnicodeEncodeError:  # an English Windows: spd_dump could not open it either
        with pytest.raises(ValueError, match="纯英文"):
            bb.SpdSession(tmp_path / "spd_dump", work, popen_factory=spawn)
        return
    sess = bb.SpdSession(tmp_path / "spd_dump", work, popen_factory=spawn)
    sess.send_line(["path", work])
    sess.proc.stdin.close()
    assert sess.proc.wait(20) == 0
    sess.log.close()
    assert seen.read_bytes().rstrip() == want


def test_a_record_held_by_a_virus_scanner_is_written_a_moment_later(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    record, real, refusals = tmp_path / "flash_state.json", os.replace, [1, 2, 3]

    def busy(src: Any, dst: Any) -> None:
        if refusals:
            refusals.pop()
            raise PermissionError(13, "being used by another process")
        real(src, dst)

    monkeypatch.setattr(common.os, "replace", busy)
    monkeypatch.setattr(common.sys, "platform", "win32")
    write_json(record, {"status": "FLASH_AND_READBACK_VERIFIED"})
    assert json.loads(record.read_text(encoding="utf-8"))["status"] == "FLASH_AND_READBACK_VERIFIED"
    refusals.extend(range(1000))
    monkeypatch.setattr(common.time, "sleep", lambda _s: None)
    with pytest.raises(PermissionError):
        write_json(record, {})
    assert [p.name for p in tmp_path.iterdir()] == ["flash_state.json"]


# ---------------------------------------------------------------- the write loop


def test_everything_is_checked_before_the_first_write(synthetic_env: dict[str, Path], tmp_path: Path) -> None:
    """agy review 1 P2-1: the last partition did not match its backup, and 15 others had been replaced by then."""
    out = tmp_path / "s" / "build"
    plan_path, _done = _flash(synthetic_env, out, PROFILE_2)
    dev = Device(synthetic_env["backup_dir"])
    dev.parts["init_boot_b"] = b"?" * len(dev.parts["init_boot_b"])
    sess = FlashSession(dev, out)
    with pytest.raises(RuntimeError, match="init_boot_b differs from verified backup baseline"):
        _run_flash(plan_path, sess)
    assert dev.writes == []
    assert _state(out, "flash-run", "flash_state.json")["device_mutated"] is False
    assert _run_flash(plan_path, FlashSession(dev, out), allow_dirty_target=True)["status"] == "FLASH_AND_READBACK_VERIFIED"


def test_a_large_snapshot_goes_to_disk_and_keeps_the_link_alive(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """agy review 1 P1-2: 2 GiB in memory, and longer without a command than FDL2 waits."""
    data, pings = os.urandom(3 << 20), []

    class Sess:
        def read_part(self, *_a: Any) -> bytes:
            pytest.fail("read into memory")

        def read_part_to_file(self, _part: str, size: int, dest: Path) -> Path:
            dest.write_bytes(data[:size])
            return dest

        def keepalive_ping(self, *_a: Any, **_k: Any) -> bool:
            pings.append(1)
            return True

    monkeypatch.setattr(fi, "_IN_MEMORY_READBACK_MAX", 1 << 20)
    snap = fi._capture_large_snapshot(Sess(), tmp_path, "fulldumpdb", len(data))
    assert Path(snap["file"]).read_bytes() == data and snap["sha256"] == sha256_bytes(data) and pings
    assert Path(snap["sha256_file"]).read_text(encoding="utf-8").split() == [snap["sha256"], "*" + Path(snap["file"]).name]
    with pytest.raises(RuntimeError, match="incomplete"):
        fi._capture_large_snapshot(Sess(), tmp_path, "fulldumpdb", len(data) + 1)


def _unlock(session: Path) -> None:
    """The way out that the refusals name: check, then unlock with the digest of that check."""
    seen = reconcile_workspace_state(session)
    assert seen["status"] == "partial_write_detected"
    reconcile_workspace_state(
        session, clear_locks=True, expected_report_sha256=seen["report_sha256"], acknowledge_partial_write=True
    )
    assert reconcile_workspace_state(session)["status"] == "clean"


@pytest.mark.parametrize("bad", ["null", "[]", "0", '{"status": "FLASH_WR'])
def test_a_damaged_record_is_not_taken_for_nothing_written(synthetic_env: dict[str, Path], tmp_path: Path, bad: str) -> None:
    out = tmp_path / "s" / "build"
    plan_path, _done = _flash(synthetic_env, out, PROFILE_2)
    record = out / "flash-run" / "flash_state.json"
    record.parent.mkdir(exist_ok=True)
    record.write_text(bad, encoding="utf-8")
    assert unresolved_write(record) == {"status": "UNREADABLE_RECORD"}
    dev = Device(synthetic_env["backup_dir"])
    with pytest.raises(ValueError, match="flash_state.json is damaged"):
        _run_flash(plan_path, FlashSession(dev, out))
    assert dev.writes == [] and record.read_text(encoding="utf-8") == bad
    _unlock(tmp_path / "s")
    assert _run_flash(plan_path, FlashSession(dev, out))["status"] == "FLASH_AND_READBACK_VERIFIED"


def test_a_profile_that_does_not_repair_an_interrupted_write_cannot_hide_it(synthetic_env: dict[str, Path], tmp_path: Path) -> None:
    out = tmp_path / "s" / "build"
    plan_path, _done = _flash(synthetic_env, out, PROFILE_1)
    dev, run = Device(synthetic_env["backup_dir"]), out / "flash-run"
    run.mkdir(exist_ok=True)
    write_json(run / "flash_state.json", {"status": "FLASH_WRITING", "profile": PROFILE_3, "device_mutated": True})
    with pytest.raises(ValueError, match="finish the earlier profile"):
        _run_flash(plan_path, FlashSession(dev, out))

    (run / "flash_state.json").unlink()
    write_json(run / ANDROID_STAGE_STATE, {"status": "ANDROID_STAGE_WRITING", "device_mutated": True})
    plan_path, _done = _flash(synthetic_env, out, PROFILE_2)
    for record in ("ANDROID_STAGE_WRITING", None):
        if record is None:
            (run / ANDROID_STAGE_STATE).write_text("null", encoding="utf-8")
        with pytest.raises(ValueError, match="方案 3 重新刷完"):
            _run_flash(plan_path, FlashSession(dev, out))
    _unlock(tmp_path / "s")  # repairs nothing
    with pytest.raises(ValueError, match="方案 3 重新刷完"):
        _run_flash(plan_path, FlashSession(dev, out))
    assert dev.writes == []


def test_a_finished_flash_settles_an_older_boot_flag_record(synthetic_env: dict[str, Path], tmp_path: Path) -> None:
    out = tmp_path / "s" / "build"
    plan_path, _done = _flash(synthetic_env, out, PROFILE_2)
    flag = out / "flash-run" / OPENWRT_BOOT_FLAG_STATE
    write_json(flag, {"status": "OPENWRT_BOOT_FLAG_WRITING", "device_mutated": True})
    for name in ("openwrt-credentials.json", "openwrt-credentials.pending.json"):
        write_json(out / name, {"password": "kept", "ssh_host_key_sha256": "a" * 64})
    dev = Device(synthetic_env["backup_dir"])
    _run_flash(plan_path, FlashSession(dev, out))
    assert parse_boot_control(dev.parts["misc"])["suffix"] == "_b"
    assert json.loads(flag.read_text(encoding="utf-8"))["status"] == "OPENWRT_BOOT_FLAG_VERIFIED"
    for name in ("openwrt-credentials.json", "openwrt-credentials.pending.json"):
        assert json.loads((out / name).read_text(encoding="utf-8")) == {"password": "kept"}, "the new system has a new key"


@pytest.mark.parametrize("other_bootable,reason", [
    (True, "boot priority conflicts with suffix"),
    (False, "missing bootable Android fallback"),
])
def test_an_unsafe_boot_flag_is_refused_before_the_first_write(
    synthetic_env: dict[str, Path], tmp_path: Path, other_bootable: bool, reason: str,
) -> None:
    """agy review 5 P2-5: with --allow-dirty-target it was refused only after every partition had been replaced."""
    out = tmp_path / "s" / "build"
    plan_path, _done = _flash(synthetic_env, out, PROFILE_2)
    dev = Device(synthetic_env["backup_dir"])
    misc, at = bytearray(dev.parts["misc"]), common.MISC_BC_OFFSET
    misc[at + 12] &= 0x0F  # slot a: no tries left and never marked successful
    # Distinguish the earlier conflict guard from the fallback check when both slots are exhausted.
    misc[at + 14] = 0x6E if other_bootable else 0x0E
    struct.pack_into("<I", misc, at + 28, zlib.crc32(bytes(misc[at : at + 28])))
    dev.parts["misc"] = bytes(misc)
    with pytest.raises(RuntimeError, match=reason):
        _run_flash(plan_path, FlashSession(dev, out), allow_dirty_target=True)
    assert dev.writes == [] and _state(out, "flash-run", "flash_state.json")["device_mutated"] is False


# ---------------------------------------------------------------- picking up where a run stopped


@pytest.fixture()
def flashed(synthetic_env: dict[str, Path], tmp_path: Path) -> tuple[Path, str, list[str]]:
    """A session whose partitions are written; the set-up afterwards failed. (session, plan digest, kit arguments)"""
    session = tmp_path / "s"
    plan_path, _done = _flash(synthetic_env, session / "build", PROFILE_3)
    _run_flash(plan_path, FlashSession(Device(synthetic_env["backup_dir"]), session / "build"))
    argv = ["auto", "--profile", PROFILE_3, "--work-dir", str(session), "--backup-dir", str(synthetic_env["backup_dir"])]
    argv += ["--tools-dir", str(synthetic_env["tools_dir"]), "--adb-pubkey", str(synthetic_env["adb_pubkey"])]
    return session, sha256_file(plan_path), [*argv, "--reuse-backup"]


def _no_device(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    done: list[str] = []
    monkeypatch.setenv("F50PRO_PATCH_PUBKEY_HEX", "11" * 32)
    monkeypatch.setattr(kit, "fetch_and_extract", lambda **_k: {"status": "cached"})
    monkeypatch.setattr(kit, "run_preflight", lambda **_k: {"ready": True, "blocking_reasons": []})
    monkeypatch.setattr(kit, "provision_openwrt", lambda **_k: done.append("openwrt") or {"status": "ok"})
    monkeypatch.setattr(kit, "provision_android", lambda *_a, **_k: done.append("android") or {"status": "ok"})
    monkeypatch.setattr(kit, "verify_environment", lambda **_k: {"overall_status": "PASS"})
    return done


def test_resume_keeps_the_plan_that_was_flashed(
    monkeypatch: pytest.MonkeyPatch, flashed: tuple[Path, str, list[str]]
) -> None:
    """agy review 1 P1-4: with its rollback token used up, the plan was built anew and the finished flash forgotten."""
    session, sha, argv = flashed
    plan_path = session / "build" / "flash_plan.json"
    token = json.loads(plan_path.read_text(encoding="utf-8"))["android_a_stage"]["rollback_token"]
    (session / "build" / ".rollback_token_disarmed").write_text(token + "\n", encoding="utf-8")
    done = _no_device(monkeypatch)
    monkeypatch.setattr(kit, "execute_flash", lambda *_a, **_k: pytest.fail("flashed again"))
    monkeypatch.setattr(kit, "build_profile", lambda **_k: pytest.fail("plan built again"))
    assert kit.main([*argv, "--resume", "--expected-plan-sha256", sha, "--execute"]) == 0
    assert done == ["openwrt", "android"] and sha256_file(plan_path) == sha


def test_a_new_preview_keeps_the_plan_that_was_flashed(
    monkeypatch: pytest.MonkeyPatch, flashed: tuple[Path, str, list[str]]
) -> None:
    session, sha, argv = flashed
    (session / "build" / "android_provision_report.json").write_text("{}", encoding="utf-8")
    assert kit.main(argv) == 0
    report = json.loads((session / "auto_dry_run_report.json").read_text(encoding="utf-8"))
    assert report["already_flashed"] is True and report["build"]["plan_sha256"] == sha
    state = session / "build" / "flash-run" / "flash_state.json"
    write_json(state, {**json.loads(state.read_text(encoding="utf-8")), "status": "FLASH_FAILED"})
    assert kit.main(argv) == 0
    report = json.loads((session / "auto_dry_run_report.json").read_text(encoding="utf-8"))
    assert report["already_flashed"] is False and report["build"]["plan_sha256"] != sha


@pytest.mark.parametrize("stage", ["pending_reset", "failed"])
def test_resume_goes_on_when_the_reset_was_not_confirmed(
    monkeypatch: pytest.MonkeyPatch, flashed: tuple[Path, str, list[str]], capsys: pytest.CaptureFixture[str], stage: str
) -> None:
    """agy review 5 P1-1: it silently flashed again, which deleted the record of the finished flash and then failed."""
    session, _sha, argv = flashed
    records = [session / "build" / "flash-run" / n for n in ("flash_state.json", "flash_result.json")]
    for rec in records:
        unsure = {"reset_sent": False, "reset_stage": stage, "close_warning": "spd_dump went away"}
        write_json(rec, {**json.loads(rec.read_text(encoding="utf-8")), **unsure})
    before = [rec.read_bytes() for rec in records]
    done = _no_device(monkeypatch)
    monkeypatch.setattr(kit, "execute_flash", lambda *_a, **_k: pytest.fail("flashed again"))
    assert kit.main([*argv, "--resume", "--execute"]) == 0
    assert done == ["openwrt", "android"] and [rec.read_bytes() for rec in records] == before
    assert "断电 5 秒以上" in capsys.readouterr().err


def test_an_attempt_that_writes_nothing_keeps_the_record_of_the_finished_flash(
    monkeypatch: pytest.MonkeyPatch, synthetic_env: dict[str, Path], flashed: tuple[Path, str, list[str]]
) -> None:
    """agy review 5 P1-2: a refused attempt had already deleted flash_result.json, and --resume was gone."""
    session, sha, argv = flashed
    out = session / "build"
    records = [out / "flash-run" / n for n in ("flash_state.json", "flash_result.json")]
    before = [rec.read_bytes() for rec in records]

    dev = Device(synthetic_env["backup_dir"])  # as if it had been changed by hand
    dev.parts["uboot_b"] = b"?" * len(dev.parts["uboot_b"])
    with pytest.raises(RuntimeError, match="uboot_b differs"):
        _run_flash(out / "flash_plan.json", FlashSession(dev, out))
    report = json.loads((out / "flash-run" / "flash_failure_report.json").read_text(encoding="utf-8"))
    assert report["device_mutated"] is False and [rec.read_bytes() for rec in records] == before

    monkeypatch.setattr(fi, "resolve_tool", lambda *_a, **_k: Path("spd_dump"))
    monkeypatch.setattr(fi, "open_sprd4_session", lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("no device")))
    with pytest.raises(RuntimeError, match="no device"):
        fi.execute_flash(out / "flash_plan.json", execute=True)
    assert dev.writes == [] and [rec.read_bytes() for rec in records] == before
    assert reconcile_workspace_state(session)["status"] == "clean"

    done = _no_device(monkeypatch)
    assert kit.main([*argv, "--resume", "--expected-plan-sha256", sha, "--execute"]) == 0
    assert done == ["openwrt", "android"]


@pytest.mark.parametrize("used_up", [False, True])
def test_writing_everything_again_does_not_replace_the_approved_plan(
    monkeypatch: pytest.MonkeyPatch, flashed: tuple[Path, str, list[str]], used_up: bool
) -> None:
    """agy review 5 P2-2: the plan was built anew first and then refused for its new digest; "continue" was lost as well."""
    session, sha, argv = flashed
    out = session / "build"
    token = json.loads((out / "flash_plan.json").read_text(encoding="utf-8"))["android_a_stage"]["rollback_token"]
    if used_up:
        (out / ".rollback_token_disarmed").write_text(token + "\n", encoding="utf-8")
    _no_device(monkeypatch)
    ran: list[str] = []
    monkeypatch.setattr(kit, "build_profile", lambda **_k: pytest.fail("plan built again"))
    monkeypatch.setattr(kit, "execute_flash", lambda *_a, **_k: ran.append("flash") or {"reset_sent": True})
    if used_up:
        with pytest.raises(ValueError, match="已经全部写完"):
            kit.main([*argv, "--expected-plan-sha256", sha, "--execute"])
    else:
        assert kit.main([*argv, "--expected-plan-sha256", sha, "--execute"]) == 0
    assert ran == ([] if used_up else ["flash"]) and sha256_file(out / "flash_plan.json") == sha


@pytest.mark.parametrize("change", ["profile", "usb_mode", "image", "unfinished"])
def test_resume_never_turns_into_a_new_flash(
    monkeypatch: pytest.MonkeyPatch, flashed: tuple[Path, str, list[str]], change: str
) -> None:
    """agy review 6 P2-1: when the finished flash was not found, --resume built a new plan and flashed that."""
    session, sha, argv = flashed
    plan_path = session / "build" / "flash_plan.json"
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    if change == "profile":
        argv = [PROFILE_2 if a == PROFILE_3 else a for a in argv]
    elif change == "usb_mode":
        argv = [*argv, "--usb-mode", "rndis,adb" if plan["android_a_stage"]["usb_mode"] != "rndis,adb" else "charging,adb"]
    elif change == "image":
        built = [p for op in plan["operations"] if (p := Path(op["file"])).is_relative_to(session / "build")]
        built[-1].unlink()
    else:
        write_json(session / "build" / "flash-run" / "flash_state.json", {"status": "FLASH_FAILED", "device_mutated": True})
    _no_device(monkeypatch)
    monkeypatch.setattr(kit, "build_profile", lambda **_k: pytest.fail("plan built again"))
    monkeypatch.setattr(kit, "execute_flash", lambda *_a, **_k: pytest.fail("flashed again"))
    for approved in ([], ["--expected-plan-sha256", sha]):
        with pytest.raises(ValueError, match="cannot resume and nothing was written|the plan is for|the plan has"):
            kit.main([*argv, "--resume", *approved, "--execute"])
    assert sha256_file(plan_path) == sha


def test_the_same_command_again_keeps_the_finished_flash(
    monkeypatch: pytest.MonkeyPatch, flashed: tuple[Path, str, list[str]]
) -> None:
    """agy review 6 P2-2: without --resume the plan was replaced first, and --resume was of no use after that."""
    session, sha, argv = flashed
    plan_path = session / "build" / "flash_plan.json"
    done = _no_device(monkeypatch)
    monkeypatch.setattr(kit, "execute_flash", lambda *_a, **_k: pytest.fail("flashed again"))
    with pytest.raises(ValueError, match="请加 --resume"):
        kit.main([*argv, "--execute"])
    assert sha256_file(plan_path) == sha
    assert kit.main([*argv, "--resume", "--execute"]) == 0 and done == ["openwrt", "android"]

    built: list[Any] = []  # who accepts to overwrite whatever is there gets a new plan, as before
    monkeypatch.setattr(kit, "build_profile", lambda **k: built.append(k) or json.loads(plan_path.read_text(encoding="utf-8")))
    monkeypatch.setattr(kit, "execute_flash", lambda *_a, **_k: {"reset_sent": True})
    assert kit.main([*argv, "--allow-dirty-target", "--execute"]) == 0 and len(built) == 1


def test_a_result_file_that_is_in_use_stops_before_the_first_write(
    monkeypatch: pytest.MonkeyPatch, synthetic_env: dict[str, Path], flashed: tuple[Path, str, list[str]]
) -> None:
    """agy review 6 P3-3: the record already said "writing" when deleting the old result failed."""
    out = flashed[0] / "build"
    records = [out / "flash-run" / n for n in ("flash_state.json", "flash_result.json")]
    before, real = [rec.read_bytes() for rec in records], fi.unlink_retrying
    monkeypatch.setattr(fi, "unlink_retrying", lambda p, **k: p.name != "flash_result.json" and real(p, **k))
    dev = Device(synthetic_env["backup_dir"])
    with pytest.raises(RuntimeError, match="file in use, nothing written"):
        _run_flash(out / "flash_plan.json", FlashSession(dev, out))
    assert dev.writes == [] and [rec.read_bytes() for rec in records] == before


def test_a_record_that_cannot_be_written_keeps_the_finished_flash(
    monkeypatch: pytest.MonkeyPatch, synthetic_env: dict[str, Path], flashed: tuple[Path, str, list[str]]
) -> None:
    """agy review 7 P2-4: the old result was gone already, although nothing had been sent to the device."""
    out = flashed[0] / "build"
    records = [out / "flash-run" / n for n in ("flash_state.json", "flash_result.json")]
    before, real = [rec.read_bytes() for rec in records], fi.write_json

    def disk_full(path: Path, data: Any) -> None:
        if data.get("status") == "FLASH_WRITING":
            raise OSError(28, "No space left on device")
        real(path, data)

    monkeypatch.setattr(fi, "write_json", disk_full)
    dev = Device(synthetic_env["backup_dir"])
    with pytest.raises(OSError, match="No space left"):
        _run_flash(out / "flash_plan.json", FlashSession(dev, out))
    assert dev.writes == [] and [rec.read_bytes() for rec in records] == before


def test_resume_without_the_backup_does_not_touch_the_device(
    monkeypatch: pytest.MonkeyPatch, flashed: tuple[Path, str, list[str]]
) -> None:
    """agy review 7 P2-1: --resume was ignored without --reuse-backup, and everything was backed up and flashed again."""
    _session, _sha, argv = flashed
    _no_device(monkeypatch)
    monkeypatch.setattr(kit, "run_brom_backup_session", lambda *_a, **_k: pytest.fail("device rebooted"))
    with pytest.raises(ValueError, match="--resume requires --reuse-backup"):
        kit.main([*(a for a in argv if a != "--reuse-backup"), "--resume", "--execute"])


@pytest.mark.parametrize("execute", [False, True])
@pytest.mark.parametrize("option", ["profile", "usb_mode"])
def test_other_options_do_not_replace_a_plan_that_can_still_be_continued(
    monkeypatch: pytest.MonkeyPatch, flashed: tuple[Path, str, list[str]], option: str, execute: bool
) -> None:
    """agy review 7 P2-3: a preview of another profile was enough to lose the finished flash for good."""
    session, sha, argv = flashed
    plan_path = session / "build" / "flash_plan.json"
    other = [PROFILE_2 if a == PROFILE_3 else a for a in argv] if option == "profile" else [*argv, "--usb-mode", "rndis,adb"]
    other += ["--execute"] if execute else []
    done = _no_device(monkeypatch)
    with pytest.raises(ValueError, match="请改回上次的选项"):
        kit.main(other)
    assert sha256_file(plan_path) == sha
    flash: list[bool] = []
    monkeypatch.setattr(kit, "execute_flash", lambda *_a, **k: flash.append(k["execute"]) or {"reset_sent": True})
    assert kit.main([*argv, "--resume", "--execute"]) == 0 and done == ["openwrt", "android"] and not flash
    assert kit.main(other) == 0  # that run went through to the end: nothing is left to continue
    assert sha256_file(plan_path) != sha and flash == [execute]


def test_a_new_backup_is_a_fresh_start(flashed: tuple[Path, str, list[str]], synthetic_env: dict[str, Path]) -> None:
    session, sha, argv = flashed
    backup = synthetic_env["backup_dir"]
    (backup / "persist").write_bytes((backup / "persist").read_bytes()[::-1])
    for name in ("SHA256SUMS.txt", "verification_report.json"):
        (backup / name).unlink()
    bb.verify_backup_dir(backup, require_complete_table=True)
    assert kit.main([PROFILE_2 if a == PROFILE_3 else a for a in argv]) == 0
    assert sha256_file(session / "build" / "flash_plan.json") != sha


def test_an_option_left_out_does_not_replace_the_approved_plan(
    monkeypatch: pytest.MonkeyPatch, synthetic_env: dict[str, Path], tmp_path: Path
) -> None:
    """agy review 7 P2-2: the plan was built with the default first, and refused for its new digest after that."""
    session = tmp_path / "s"
    plan_path = session / "build" / "flash_plan.json"
    argv = ["--profile", PROFILE_3, "--work-dir", str(session), "--backup-dir", str(synthetic_env["backup_dir"])]
    argv += ["--tools-dir", str(synthetic_env["tools_dir"]), "--adb-pubkey", str(synthetic_env["adb_pubkey"])]
    assert kit.main(["plan", *argv, "--usb-mode", "rndis,adb"]) == 0
    sha = sha256_file(plan_path)
    _no_device(monkeypatch)
    ran: list[str] = []
    monkeypatch.setattr(kit, "execute_flash", lambda *_a, **_k: ran.append("flash") or {"reset_sent": True})
    run = ["auto", *argv, "--reuse-backup", "--expected-plan-sha256", sha, "--execute"]
    with pytest.raises(ValueError, match="--usb-mode"):
        kit.main(run)
    assert sha256_file(plan_path) == sha and not ran
    assert kit.main([*run, "--usb-mode", "rndis,adb"]) == 0 and ran == ["flash"] and sha256_file(plan_path) == sha


@pytest.mark.parametrize("bad_token", [False, True])
def test_profile_1_can_continue_too(
    monkeypatch: pytest.MonkeyPatch, synthetic_env: dict[str, Path], tmp_path: Path, bad_token: bool
) -> None:
    """agy review 5 P2-1 and P2-3: its plan keeps the USB mode elsewhere; and it settles a half-written Android slot."""
    session = tmp_path / "s"
    plan_path, _done = _flash(synthetic_env, session / "build", PROFILE_1)
    stage = session / "build" / "flash-run" / ANDROID_STAGE_STATE
    stage.parent.mkdir(exist_ok=True)
    stage.write_text("null" if bad_token else '{"status": "ANDROID_STAGE_WRITING", "device_mutated": true}', encoding="utf-8")
    _run_flash(plan_path, FlashSession(Device(synthetic_env["backup_dir"]), session / "build"))
    assert json.loads(stage.read_text(encoding="utf-8"))["status"] == "ANDROID_STAGE_VERIFIED"
    assert reconcile_workspace_state(session)["status"] == "clean"
    done = _no_device(monkeypatch)
    monkeypatch.setattr(kit, "execute_flash", lambda *_a, **_k: pytest.fail("flashed again"))
    usb_mode = json.loads(plan_path.read_text(encoding="utf-8"))["magisk_runtime"]["usb_mode"]
    argv = ["auto", "--profile", PROFILE_1, "--work-dir", str(session), "--backup-dir", str(synthetic_env["backup_dir"])]
    argv += ["--tools-dir", str(synthetic_env["tools_dir"]), "--adb-pubkey", str(synthetic_env["adb_pubkey"])]
    assert kit.main([*argv, "--usb-mode", usb_mode, "--reuse-backup", "--resume", "--execute"]) == 0
    assert done == ["android"]


@pytest.mark.parametrize("answer, sent", [(True, True), (False, False), (None, None)])
def test_the_window_offers_to_continue_after_the_partitions_are_written(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, answer: bool | None, sent: bool | None
) -> None:
    """agy review 1 P1-3: the window never passed --resume, and the changed device refused to be written again."""
    from tkinter import messagebox

    run = tmp_path / "s" / "build" / "flash-run"
    run.mkdir(parents=True)
    for name in ("flash_state.json", "flash_result.json"):
        write_json(run / name, {"status": "FLASH_AND_READBACK_VERIFIED", "plan_sha256": "a" * 64})
    started: list[list[str]] = []

    def hook(app: Any) -> None:
        monkeypatch.setattr(messagebox, "askyesnocancel", lambda *_a, **_k: answer)
        app.profile_var.set(PROFILE_3)
        app.android_usb_var.set(True)
        app._approved_plan = {
            "android_usb_mode": "rndis,adb",
            "profile": PROFILE_3, "session_dir": str(Path(app.session_dir_var.get())), "openclash": bool(app.openclash_var.get()),
            "kit_root": str(app.active_kit_root), "unit_identity_sha256": "b" * 64, "plan_sha256": "a" * 64, "write_mb": 1,
        }  # fmt: skip
        app._run_write_worker = lambda _cfg, args, _secrets, _lock: started.append(args) or (0, "")
        app._launch_bg_task = lambda _title, task, **_k: task(app._snapshot_config())
        app._action_execute_auto()

    boxes = _gui(monkeypatch, tmp_path, hook)
    assert [("--resume" in args) for args in started] == ([] if sent is None else [sent])
    assert ("正式刷机最终审批确认" in boxes) is (sent is False)
    assert all(args[args.index("--usb-mode") + 1] == "rndis,adb" for args in started)


# ---------------------------------------------------------------- commands


@pytest.mark.parametrize("command", ["flash", "rollback-a"])
def test_the_saved_password_is_used_to_reboot_a_set_up_openwrt(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, command: str
) -> None:
    plan = tmp_path / "build" / "flash_plan.json"
    write_json(plan, {})
    write_json(plan.with_name("openwrt-credentials.json"), {"password": "SetByTheKit1"})
    seen: list[Any] = []
    name = {"flash": "execute_flash", "rollback-a": "execute_rollback_a"}[command]
    monkeypatch.setattr(kit, name, lambda *_a, **kw: seen.append(kw["auth_context"]) or {})
    assert kit.main([command, "--plan", str(plan)]) == 0
    assert seen[0].password == "SetByTheKit1"


@pytest.mark.parametrize("closed,has_misc", [(False, True), (True, True), (False, False)])
@pytest.mark.usefixtures("bootable_stock")
def test_preflight_refusal_restarts_only_an_open_session_with_a_valid_boot_target(
    monkeypatch: pytest.MonkeyPatch, synthetic_env: dict[str, Path], tmp_path: Path, closed: bool, has_misc: bool
) -> None:
    class Sess:
        _closed = closed
        rebooted: list[bool] = []

        class proc:
            @staticmethod
            def poll() -> None:
                return None

        def close(self, reboot: bool = True) -> None:
            self.rebooted.append(reboot)

    Sess.rebooted = []
    _no_device(monkeypatch)
    if has_misc:
        backup = tmp_path / "s" / "backup"
        backup.mkdir(parents=True)
        for name in ("misc", "boot_a", "vendor_boot_a", "init_boot_a", "fulldumpdb", "super"):
            (backup / name).write_bytes((synthetic_env["backup_dir"] / name).read_bytes())
    monkeypatch.setattr(kit, "run_brom_backup_session", lambda *_a, **_k: ({}, Sess()))
    monkeypatch.setattr(kit, "inspect_backup_dir", lambda *_a, **_k: {})
    plan = {"profile": PROFILE_2, "total_brom_write_bytes": 1}
    monkeypatch.setattr(kit, "build_profile", lambda **k: write_json(k["out_dir"] / "flash_plan.json", plan) or plan)
    monkeypatch.setattr(kit, "execute_flash", lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("Insufficient free disk space")))
    with pytest.raises(RuntimeError, match="Insufficient"):
        kit.main(["auto", "--profile", PROFILE_2, "--work-dir", str(tmp_path / "s"), "--tools-dir", str(synthetic_env["tools_dir"]), "--execute"])
    assert Sess.rebooted == [not closed and has_misc]


def test_build_waits_for_a_running_flash(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(kit, "build_profile", lambda **_k: pytest.fail("replaced the images of a running flash"))
    with kit._workspace_locked(tmp_path), pytest.raises(Exception, match="(?i)lock|占用|另一个"):
        kit.main(["build", "--profile", PROFILE_2, "--backup-dir", str(tmp_path), "--out-dir", str(tmp_path)])
