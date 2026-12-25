"""Regression tests for the second audit after v1.4.1: a half-written slot stays blocked until it is really finished."""
from __future__ import annotations

import io
import json
import os
import shutil
import struct
import subprocess
import sys
import time
import zlib
from pathlib import Path
from typing import Any

import pytest

import brom_backup as bb
import build_images as bi
import flash_images as fi
import kit
import provision_android as pa
import rescue_tools as rt
from brom_backup import refuse_unsupported_model_before_spd_dump as real_guard  # bound before conftest stubs it
from common import (
    ANDROID_STAGE_STATE,
    MISC_BC_OFFSET,
    OPENWRT_BOOT_FLAG_STATE,
    build_slot_bcab_block,
    derive_expected_rollback_bcab,
    encode_newc_cpio,
    parse_boot_control,
    parse_newc_cpio,
    refuse_unfinished_slot,
    resolve_auth_context,
    settle_unfinished_partitions,
    sha256_bytes,
    sha256_file,
    unfinished_partitions,
    write_json,
)
from gui import issue_report as ir
from inspect_backup import inspect_backup_dir
from gui.diagnostics import diagnose_failure, sanitize_diagnostic_text
from test_full_audit import _gui
from test_full_audit_core import _no_device, flashed  # noqa: F401
from test_full_audit_writes import PROFILE_1, PROFILE_2, FlashSession, _run_flash, android_stage  # noqa: F401
from test_non_fresh_and_slots import _install_openwrt_slot_and_retarget_tools
from test_interrupted_writes import PowerCut, _state
from test_rescue_tools import FakeSess, _dual_boot_device, _execute, _factory_device, _pick, _preview
from test_rollback_old_plan import PROFILE_3, Device, _flash


def _unlock(session: Path) -> dict[str, Any]:
    """Acknowledge the cut-off write; returns what the next check says."""
    seen = rt.reconcile_workspace_state(session)
    assert seen["status"] == "partial_write_detected"
    rt.reconcile_workspace_state(session, clear_locks=True, expected_report_sha256=seen["report_sha256"], acknowledge_partial_write=True)
    return rt.reconcile_workspace_state(session)


def _cut(plan_path: Path, dev: Device, out: Path, part: str) -> None:
    sess = FlashSession(dev, out)
    sess.cut = part
    with pytest.raises(PowerCut):
        _run_flash(plan_path, sess)
    dev.writes.clear()


# ---------------------------------------------------------------- a half-written slot is never started


@pytest.mark.parametrize("unlocked", [False, True])
def test_rescue_never_starts_an_openwrt_slot_that_was_cut_off(tmp_path: Path, unlocked: bool) -> None:
    """codex review 10 P0-02 and P0-03: boot_b looked fine, trustos_b was half written, and _b was the first choice."""
    build, dev = tmp_path / "build", _dual_boot_device()
    before, _ = _preview(dev, build)
    assert before["targets"][0]["slot"] == "b"
    cut = [{"op": "w", "partition": p} for p in ("trustos_b", "fulldumpdb")] + [{"op": "wof", "partition": "misc", "offset": 2048}]
    write_json(build / "flash-run" / "flash_state.json", {"status": "FLASH_WRITING", "device_mutated": True, "pending_operations": cut})
    rep = rt.reconcile_workspace_state(tmp_path)
    assert rep["unfinished_partitions"] == ["fulldumpdb", "trustos_b"] and "重新刷一次" in rep["recommended_action"]
    assert rep["recommended_fault_scenario"] == "usb_bootloop" and rep["alternative_fault_scenarios"] == ["controlled_rollback"]
    if unlocked:
        rep = _unlock(tmp_path)
        assert rep["status"] == "clean" and "trustos_b" in rep["summary_zh"] and "重新刷一次" in rep["recommended_action"]

    for slot in ("a", "b"):  # an Android trial would fall back to _b, too
        with pytest.raises(ValueError, match="Refusing to switch to OpenWrt"):
            _execute(dev, build, before, target=slot)
    now, _ = _preview(dev, build)
    assert {t["slot"] for t in now["targets"]} == {"a"} and now["slots"]["b"]["detected_role"] == "openwrt_write_unfinished"
    assert {t["effective_mode"] for t in now["targets"]} == {"android_permanent"}
    with pytest.raises(ValueError, match="未检测到可启动的 OpenWrt 槽位"):
        _preview(dev, build, target="openwrt")
    assert dev.writes == []
    assert _execute(dev, build, now, target="a")[0]["status"] == "RESCUE_SLOT_VERIFIED"

    settle_unfinished_partitions(build / "flash-run", ["trustos_b"])
    assert unfinished_partitions(build / "flash-run") == (
        {"fulldumpdb"} if unlocked else {"fulldumpdb", "trustos_b"}
    ), "a record of a cut-off write is only answered by the flash that replaces it"


def test_a_write_cut_off_at_the_boot_flag_blocks_nothing(tmp_path: Path) -> None:
    build, dev = tmp_path / "build", _dual_boot_device()
    cut = [{"op": "wof", "partition": "misc", "offset": 2048}]
    write_json(build / "flash-run" / "flash_state.json", {"status": "FLASH_FAILED", "device_mutated": True, "pending_operations": cut})
    assert {t["slot"] for t in _preview(dev, build)[0]["targets"]} == {"a", "b"}
    assert _unlock(tmp_path)["summary_zh"].endswith("工作目录状态干净。")
    assert not (build / "flash-run" / "unfinished_partitions.json").exists()


@pytest.mark.parametrize("record", ["damaged", "lock_of_v140", "lock_of_v140_flashing_again"])
def test_without_a_readable_record_the_plan_says_what_was_being_written(tmp_path: Path, record: str) -> None:
    build, dev = tmp_path / "build", _dual_boot_device()
    run = build / "flash-run"
    run.mkdir(parents=True)
    if record == "damaged":
        (run / "flash_state.json").write_text('{"status": "FLASH_WR', encoding="utf-8")
    else:
        write_json(run / "active_write_intent.json", {"state": "in_progress", "started_epoch": time.time() - 60})
        if record != "lock_of_v140":  # the records of the flash before that one
            for name in ("flash_state.json", "flash_result.json"):
                write_json(run / name, {"status": "FLASH_AND_READBACK_VERIFIED", "device_mutated": True})
            assert unfinished_partitions(run) == set(), "written after the lock: this attempt was finished"
            for name in ("flash_state.json", "flash_result.json"):
                os.utime(run / name, (time.time() - 3600,) * 2)
    assert unfinished_partitions(run) == {"fulldumpdb", "android"}
    assert _preview(dev, build)[0]["targets"] == []
    write_json(build / "flash_plan.json", {"operations": [{"partition": "uboot_b"}, {"partition": "misc", "offset": 2048}]})
    assert {t["slot"] for t in _preview(dev, build)[0]["targets"]} == {"a"}
    _unlock(tmp_path)
    assert {t["slot"] for t in _preview(dev, build)[0]["targets"]} == {"a"}


def test_only_finishing_the_flash_lifts_the_block(synthetic_env: dict[str, Path], tmp_path: Path) -> None:
    out = tmp_path / "s" / "build"
    plan_path, _done = _flash(synthetic_env, out, PROFILE_2)
    dev, run = Device(synthetic_env["backup_dir"]), out / "flash-run"
    _cut(plan_path, dev, out, "boot_b")
    assert "boot_b" in unfinished_partitions(run)
    assert "boot_b" in _unlock(tmp_path / "s")["unfinished_partitions"]
    assert fi.execute_rollback_a(plan_path)["dry_run"] is True, "the Android slot was not touched"

    class Unplugged(FlashSession):
        def table(self, _name: str) -> list[tuple[str, int]]:
            raise RuntimeError("cable pulled")

    with pytest.raises(RuntimeError, match="cable pulled"):
        _run_flash(plan_path, Unplugged(dev, out))
    assert "boot_b" in unfinished_partitions(run), "this attempt wrote nothing"
    _run_flash(plan_path, FlashSession(dev, out))
    assert unfinished_partitions(run) == set()
    rep = rt.reconcile_workspace_state(tmp_path / "s")
    assert rep["status"] == "clean" and rep["unfinished_partitions"] == [] and rep["recommended_action"] == "无需处理。"


def test_unlocking_does_not_make_a_half_written_android_slot_bootable(android_stage: Any) -> None:  # noqa: F811
    out, plan, dev, ow, stage = android_stage
    plan_path = out / "flash_plan.json"
    ow.cut_at = "init_boot_a"
    with pytest.raises(PowerCut):
        stage()
    assert _unlock(out.parent)["unfinished_partitions"] == ["init_boot_a"]
    with pytest.raises(ValueError, match="Refusing to switch to Android"):
        fi.execute_rollback_a(plan_path)
    ow.cut_at = ""
    stage()
    assert unfinished_partitions(out / "flash-run") == set()
    assert fi.execute_rollback_a(plan_path)["dry_run"] is True


# ---------------------------------------------------------------- flashing again


def test_openwrt_is_not_rewritten_while_its_way_back_is_half_written(synthetic_env: dict[str, Path], tmp_path: Path) -> None:
    """codex review 10 P0-04."""
    out = tmp_path / "s" / "build"
    plan_path, _done = _flash(synthetic_env, out, PROFILE_3)
    dev, run = Device(synthetic_env["backup_dir"]), out / "flash-run"
    run.mkdir(exist_ok=True)
    write_json(run / ANDROID_STAGE_STATE, {"status": "ANDROID_STAGE_WRITING", "device_mutated": True, "pending_partitions": ["trustos_a"]})
    for _ in range(2):
        with pytest.raises(ValueError, match="--resume") as err:
            _run_flash(plan_path, FlashSession(dev, out))
        assert dev.writes == []
        if (run / ANDROID_STAGE_STATE).exists():
            _unlock(tmp_path / "s")
    assert diagnose_failure(str(err.value))["code"] == "ANDROID_STAGE_INTERRUPTED"
    # Neither slot is complete: nothing is lost by writing OpenWrt, and there is no other way to go on.
    write_json(run / "unfinished_partitions.json", {"partitions": ["trustos_a", "boot_b"]})
    assert _run_flash(plan_path, FlashSession(dev, out))["status"] == "FLASH_AND_READBACK_VERIFIED"
    assert unfinished_partitions(run) == {"trustos_a"}
    # The user knows that OpenWrt does not start either.
    assert _run_flash(plan_path, FlashSession(dev, out), allow_dirty_target=True)["status"] == "FLASH_AND_READBACK_VERIFIED"


def test_the_record_of_another_device_is_not_replaced(synthetic_env: dict[str, Path], tmp_path: Path) -> None:
    """codex review 10 P1-02."""
    out = tmp_path / "s" / "build"
    plan_path, _done = _flash(synthetic_env, out, PROFILE_2)
    dev = Device(synthetic_env["backup_dir"])
    _cut(plan_path, dev, out, "boot_b")
    state = _state(out, "flash-run", "flash_state.json")
    assert state["plan_sha256"] == sha256_file(plan_path) and len(state["unit_identity_sha256"]) == 64
    write_json(out / "flash-run" / "flash_state.json", {**state, "unit_identity_sha256": "c" * 64})
    with pytest.raises(ValueError, match="another device"):
        _run_flash(plan_path, FlashSession(dev, out))
    assert dev.writes == []
    _unlock(tmp_path / "s")
    assert _run_flash(plan_path, FlashSession(dev, out))["status"] == "FLASH_AND_READBACK_VERIFIED"


@pytest.mark.parametrize("cut_part, rebooted", [("boot_b", True), (None, True), ("active", False)])
def test_a_refused_retry_does_not_start_a_half_written_system(
    synthetic_env: dict[str, Path], tmp_path: Path, cut_part: str | None, rebooted: bool, capsys: pytest.CaptureFixture[str]
) -> None:
    """codex review 10 P2-01: with OpenWrt active the restart after a failed check went straight into the cut-off slot."""
    out = tmp_path / "s" / "build"
    plan_path, done = _flash(synthetic_env, out, PROFILE_2)
    dev = Device(synthetic_env["backup_dir"])
    if cut_part == "active":
        dev = done
        write_json(out / "flash-run" / "unfinished_partitions.json", {"partitions": ["trustos_b"]})
    elif cut_part:
        _cut(plan_path, dev, out, cut_part)

    class Refuses(FlashSession):
        def read_part(self, part: str, size: int, name: str) -> bytes:
            if part == "vendor_boot_b":
                raise RuntimeError("short read")
            return super().read_part(part, size, name)

    sess = Refuses(dev, out)
    with pytest.raises(RuntimeError, match="short read"):
        _run_flash(plan_path, sess)
    assert sess.closed_reboot is rebooted and dev.writes == []
    assert ("没有让设备重启" in capsys.readouterr().err) is not rebooted


def test_the_lock_of_the_running_attempt_is_not_an_earlier_write(synthetic_env: dict[str, Path], tmp_path: Path) -> None:
    """The window puts its lock on disk before the worker starts; on a first flash there is no other record next to it."""
    from gui.flasher_app import _WriteLock

    out = tmp_path / "s" / "build"
    plan_path, _done = _flash(synthetic_env, out, PROFILE_1)
    run = out / "flash-run"
    lock = _WriteLock(run, state="flash_state.json", report="flash_failure_report.json", operation="auto_flash")
    assert unfinished_partitions(run) == set()

    class Refuses(FlashSession):
        def read_part(self, part: str, size: int, name: str) -> bytes:
            if part.startswith("vendor_boot"):
                raise RuntimeError("short read")
            return super().read_part(part, size, name)

    dev = Device(synthetic_env["backup_dir"])
    sess = Refuses(dev, out)
    with pytest.raises(RuntimeError, match="short read"):
        _run_flash(plan_path, sess)
    assert sess.closed_reboot is True and dev.writes == [], "the untouched device goes back to Android"
    assert lock.settle_failure() and unfinished_partitions(run) == set()

    # Closed while it was still waiting for the device: the Android slot is as it was.
    shutil.rmtree(run)
    _WriteLock(run, state="flash_state.json", report="flash_failure_report.json", operation="auto_flash")
    assert _unlock(tmp_path / "s")["unfinished_partitions"] == []
    refuse_unfinished_slot(out, "a", "android")  # does not raise


def test_an_openwrt_without_boot_tries_left_is_armed_again(synthetic_env: dict[str, Path], tmp_path: Path) -> None:
    """codex review 10 P2-03: U-Boot had given up on the slot, and the flash was still reported as finished."""
    out = tmp_path / "s" / "build"
    plan_path, dev = _flash(synthetic_env, out, PROFILE_2)
    planned = dev.parts["misc"]
    for tries, writes in ((1, []), (0, ["misc"])):
        misc, at = bytearray(planned), MISC_BC_OFFSET
        misc[at + 14] = 15 | (tries << 4)
        struct.pack_into("<I", misc, at + 28, zlib.crc32(bytes(misc[at : at + 28])))
        dev.parts["misc"] = bytes(misc)
        dev.writes.clear()
        assert _run_flash(plan_path, FlashSession(dev, out))["status"] == "FLASH_AND_READBACK_VERIFIED"
        assert dev.writes == writes
    assert parse_boot_control(dev.parts["misc"])["slots"]["b"]["tries_remaining"] == 3


def test_the_planned_header_in_front_of_old_data_is_a_cut_off_write() -> None:
    """codex review 10 P1-01: only the start of the new root filesystem was written, and that passed for a booted system."""
    target = bytearray(4096)
    target[0x438:0x43A] = b"\x53\xef"
    struct.pack_into("<IH", target, 0x430, 100, 0)
    mounted = bytearray(target)
    struct.pack_into("<IH", mounted, 0x430, 120, 1)
    assert fi._is_mounted_since(bytes(mounted), bytes(target)) and not fi._is_mounted_since(bytes(target), bytes(target))


def test_a_truncated_root_filesystem_is_refused(tmp_path: Path) -> None:
    """codex review 10 P2-02."""
    head = bytearray(0x800)
    head[0x438:0x43A] = b"\x53\xef"
    struct.pack_into("<I", head, 0x404, 16)  # blocks
    struct.pack_into("<I", head, 0x418, 2)  # of 4 KiB
    image = tmp_path / "rootfs.ext4"
    for size, ok in ((65536, True), (65536 + 512, True), (65535, False), (0x800, False)):
        image.write_bytes(bytes(head).ljust(size, b"\0"))
        if ok:
            bi._refuse_short_rootfs(image)
        else:
            with pytest.raises(ValueError, match="Truncated root filesystem"):
                bi._refuse_short_rootfs(image)


# ---------------------------------------------------------------- picking up where a run stopped


def test_resume_survives_a_power_cut_between_the_two_records(
    monkeypatch: pytest.MonkeyPatch, flashed: tuple[Path, str, list[str]]  # noqa: F811
) -> None:
    """codex review 10 P1-03."""
    from gui.flasher_app import _partitions_already_written

    session, sha, argv = flashed
    run = session / "build" / "flash-run"
    (run / "flash_result.json").unlink()
    assert _partitions_already_written(session, sha)
    done = _no_device(monkeypatch)
    monkeypatch.setattr(kit, "execute_flash", lambda *_a, **_k: pytest.fail("flashed again"))
    assert kit.main([*argv, "--resume", "--execute"]) == 0 and done == ["openwrt", "android"]
    assert (run / "flash_result.json").read_bytes() == (run / "flash_state.json").read_bytes()
    (run / "flash_result.json").unlink()
    write_json(run / "flash_state.json", {"status": "FLASH_WRITING", "device_mutated": True})
    fi.restore_flash_result(run)
    assert not (run / "flash_result.json").exists() and not _partitions_already_written(session, sha)


def test_a_missing_image_does_not_replace_the_flashed_plan(
    monkeypatch: pytest.MonkeyPatch, flashed: tuple[Path, str, list[str]]  # noqa: F811
) -> None:
    """codex review 10 P2-05."""
    session, sha, argv = flashed
    plan_path = session / "build" / "flash_plan.json"
    image = next(p for p in (session / "build" / "stage3").glob("*boot_b*"))
    image.unlink()
    _no_device(monkeypatch)
    monkeypatch.setattr(kit, "execute_flash", lambda *_a, **_k: pytest.fail("flashed again"))
    for extra in (["--execute"], []):
        with pytest.raises(ValueError, match="flashed plan was kept"):
            kit.main([*argv, *extra])
        assert sha256_file(plan_path) == sha


def test_build_keeps_the_flashed_plan_too(
    monkeypatch: pytest.MonkeyPatch, flashed: tuple[Path, str, list[str]], synthetic_env: dict[str, Path]  # noqa: F811
) -> None:
    """codex review 10 P2-06."""
    session, sha, _argv = flashed
    build = ["build", "--backup-dir", str(synthetic_env["backup_dir"]), "--out-dir", str(session / "build")]
    build += ["--tools-dir", str(synthetic_env["tools_dir"]), "--adb-pubkey", str(synthetic_env["adb_pubkey"])]
    assert kit.main([*build, "--profile", PROFILE_3]) == 0
    assert sha256_file(session / "build" / "flash_plan.json") == sha
    with pytest.raises(ValueError, match="flashed plan was kept"):
        kit.main([*build, "--profile", PROFILE_2])
    assert sha256_file(session / "build" / "flash_plan.json") == sha


@pytest.mark.parametrize("verdict", ["FAIL", "PASS"])
def test_only_a_run_that_passed_its_check_is_finished(
    flashed: tuple[Path, str, list[str]], verdict: str  # noqa: F811
) -> None:
    """codex review 10 P2-07: the report is written as well when the final check fails."""
    session, sha, argv = flashed
    write_json(session / "auto_execution_report.json", {"flash": {"plan_sha256": sha}, "verify": {"overall_status": verdict}})
    other = [PROFILE_2 if a == PROFILE_3 else a for a in argv]
    if verdict == "PASS":
        assert kit.main(other) == 0 and sha256_file(session / "build" / "flash_plan.json") != sha
        return
    with pytest.raises(ValueError, match="flashed plan was kept"):
        kit.main(other)


def test_the_plan_that_was_built_is_the_plan_that_is_flashed(
    monkeypatch: pytest.MonkeyPatch, synthetic_env: dict[str, Path], tmp_path: Path
) -> None:
    """codex review 10 P2-08: without --expected-plan-sha256 nothing tied the flash to the plan that was just built."""
    seen: list[Any] = []
    _no_device(monkeypatch)
    monkeypatch.setattr(kit, "execute_flash", lambda _p, **k: seen.append(k["expected_plan_sha256"]) or {"reset_sent": True})
    monkeypatch.setattr(kit, "provision_android", lambda **k: seen.append(k["expected_plan_sha256"]) or {})
    argv = ["auto", "--profile", PROFILE_3, "--work-dir", str(tmp_path / "s"), "--backup-dir", str(synthetic_env["backup_dir"])]
    argv += ["--tools-dir", str(synthetic_env["tools_dir"]), "--adb-pubkey", str(synthetic_env["adb_pubkey"]), "--reuse-backup"]
    assert kit.main([*argv, "--execute"]) == 0
    assert seen == [sha256_file(tmp_path / "s" / "build" / "flash_plan.json")] * 2


# ---------------------------------------------------------------- what the check of an interrupted write says


def _resumed(session: Path) -> Path:
    """The partitions were written an hour ago; the window has just started to continue from there."""
    run = session / "build" / "flash-run"
    write_json(run / "flash_state.json", {"status": "FLASH_AND_READBACK_VERIFIED", "device_mutated": True})
    past = time.time() - 3600
    os.utime(run / "flash_state.json", (past, past))
    write_json(run / "active_write_intent.json", {"state": "failed_reconcile_required", "started_epoch": time.time() - 60})
    return run


def test_a_resumed_run_that_was_cut_off_is_described_by_its_own_record(tmp_path: Path) -> None:
    """agy review 8 P1-2: "no record of this session", and the advice for a device that keeps restarting."""
    run = _resumed(tmp_path)
    assert rt.reconcile_workspace_state(tmp_path)["status"] == "partial_write_detected"
    write_json(run / ANDROID_STAGE_STATE, {"status": "ANDROID_STAGE_WRITING", "pending_partitions": ["init_boot_a"]})
    rep = rt.reconcile_workspace_state(tmp_path)
    assert rep["runs"][0]["pending_partitions"] == ["init_boot_a"] and rep["recommended_fault_scenario"] is None
    write_json(run / ANDROID_STAGE_STATE, {"status": "ANDROID_STAGE_VERIFIED"})
    assert rt.reconcile_workspace_state(tmp_path)["status"] == "safe_to_clear"
    write_json(run / OPENWRT_BOOT_FLAG_STATE, {"status": "OPENWRT_BOOT_FLAG_WRITING", "pending_partitions": ["misc+2048"]})
    rep = rt.reconcile_workspace_state(tmp_path)
    assert rep["status"] == "partial_write_detected" and rep["recommended_fault_scenario"] == "usb_bootloop"


def test_both_records_are_reported_and_acknowledged_at_once(tmp_path: Path) -> None:
    """agy review 8 P2-3."""
    run = tmp_path / "build" / "flash-run"
    write_json(run / ANDROID_STAGE_STATE, {"status": "ANDROID_STAGE_WRITING", "pending_partitions": ["trustos_a"]})
    write_json(run / OPENWRT_BOOT_FLAG_STATE, {"status": "OPENWRT_BOOT_FLAG_WRITING"})
    rep = rt.reconcile_workspace_state(tmp_path)
    assert rep["runs"][0]["boot_flag_interrupted"] and rep["runs"][0]["android_stage_interrupted"]
    assert OPENWRT_BOOT_FLAG_STATE in rep["runs"][0]["files"] and "启动标记" in rep["summary_zh"]
    rep = _unlock(tmp_path)
    assert rep["status"] == "clean" and rep["unfinished_partitions"] == ["trustos_a"]


# ---------------------------------------------------------------- the model on the label


@pytest.mark.parametrize("module", ["flash_images", "brom_backup"])
@pytest.mark.parametrize("flag", [False, True])
def test_a_confirmation_left_in_the_shell_does_not_count(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, module: str, flag: bool
) -> None:
    """codex review 10 P0-01: the two scripts can also be started without kit.py."""
    seen: list[str | None] = []
    monkeypatch.setenv(bb.CONFIRMED_MODEL_ENV, "MU3356")
    monkeypatch.delenv("F50PRO_GUI_WORKER", raising=False)
    note = lambda *_a, **_k: seen.append(bb.os.environ.get(bb.CONFIRMED_MODEL_ENV)) or {}  # noqa: E731
    monkeypatch.setattr(fi, "execute_flash", note)
    monkeypatch.setattr(bb, "run_brom_backup", note)
    argv = ["--plan", str(tmp_path / "p.json")] if module == "flash_images" else ["--output-dir", str(tmp_path)]
    monkeypatch.setattr(sys, "argv", [module, *argv, *(["--confirm-mu3356"] if flag else [])])
    assert {"flash_images": fi, "brom_backup": bb}[module].main() == 0
    assert seen == ["MU3356" if flag else None]


@pytest.mark.parametrize(
    "confirmed, model, ok", [(True, ("", False), True), (True, ("MU3356", True), False), (False, ("", False), False), (True, ("ZTE1", False), True)]
)
def test_a_device_that_keeps_restarting_can_still_be_rescued(
    monkeypatch: pytest.MonkeyPatch, confirmed: bool, model: tuple[str, bool], ok: bool
) -> None:
    """agy review 8 P1-1: it was in download mode for a second, gone at the next look, and refused although confirmed."""
    looks: list[int] = []

    def usb() -> list[tuple[int, int]]:
        looks.append(1)
        return [(0x1782, 0x4D00)] if len(looks) % 2 else []

    monkeypatch.setattr(bb, "refuse_unsupported_model_before_spd_dump", real_guard)  # it calls itself for another look
    monkeypatch.setattr(bb, "spd_candidate_usb_devices", usb)
    monkeypatch.setattr(bb, "probe_connected_zte_model", lambda _host="auto": model)
    monkeypatch.setattr(bb.time, "sleep", lambda _s: None)
    monkeypatch.setenv(bb.CONFIRMED_MODEL_ENV, "MU3356" if confirmed else "")
    if ok:
        assert real_guard() == ""
        monkeypatch.setattr(bb, "spd_candidate_usb_devices", lambda: [(0x1782, 0x4D00), (0x19D2, 0x0246)])
    with pytest.raises(bb.UnsupportedDeviceModel, match="more than one device" if ok else "kept changing"):
        real_guard()


# ---------------------------------------------------------------- what a report shows


@pytest.mark.parametrize(
    "raw",
    [
        "wifi_password=Secret123", "webui_password: Secret123", "root_password = Secret123", "wifi_ssid=Secret123",
        "{'wifi_password': 'Secret123'}", "密码: <Secret123", "热点名称：<Secret123>", "SSID <Secret123>",
        "Command '['C:/x/adb.exe', '-s', 'Secret123', 'install']' timed out", 'args ["-s", "Secret123", "shell"]',
    ],
)  # fmt: skip
def test_no_spelling_of_a_secret_reaches_a_report(raw: str) -> None:
    """agy review 8 P0-1 and P0-2."""
    clean = ir.sanitize_public_text(raw)
    assert "Secret123" not in clean and ir.sanitize_public_text(clean) == clean
    if "password" in raw or "ssid" in raw:
        assert "Secret123" not in sanitize_diagnostic_text(raw)


def test_json_reports_stay_json() -> None:
    raw = json.dumps({"wifi_password": 'a"b\\c', "ok": True, "root_password": "x"})
    assert json.loads(sanitize_diagnostic_text(raw)) == {"wifi_password": "<REDACTED>", "ok": True, "root_password": "<REDACTED>"}


def test_an_adb_timeout_does_not_name_the_device(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def hang(cmd: list[str], **k: Any) -> Any:
        raise subprocess.TimeoutExpired(cmd, k["timeout"])

    monkeypatch.setattr(pa.subprocess, "run", hang)
    with pytest.raises(RuntimeError, match=r"adb install x\.apk timed out after 120 s") as err:
        pa._adb(tmp_path / "adb", ["install", "x.apk"], serial="SER777", timeout=120.0)
    assert "SER777" not in str(err.value) and err.value.__cause__ is None


# ---------------------------------------------------------------- backup, sessions and shared helpers (agy review 9)


class _Proc:
    """spd_dump waiting for a device. ``owner_is_root``: started through sudo or su, signals to it are refused."""

    def __init__(self, *_a: Any, owner_is_root: bool = False, **_k: Any) -> None:
        self.stdin, self.stdout, self.rc, self.root = io.StringIO(), iter(()), None, owner_is_root

    def poll(self) -> int | None:
        return 0 if self.root and self.stdin.closed else self.rc

    def terminate(self) -> None:
        if self.root:
            raise PermissionError(1, "Operation not permitted")
        self.rc = -15

    kill = terminate

    def wait(self, timeout: float | None = None) -> int:
        if self.poll() is None:
            raise subprocess.TimeoutExpired("spd_dump", timeout or 0)
        return int(self.poll() or 0)


def _session(work: Path, **proc: Any) -> bb.SpdSession:
    return bb.SpdSession(work / "spd_dump", work, popen_factory=lambda *_a, **_k: _Proc(**proc))


def test_cancelling_the_wait_ends_spd_dump(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """P0-1: it stayed behind without a window and would have kicked the next device, whatever model that is."""
    made: list[bb.SpdSession] = []

    def cancelled(_self: Any, **_k: Any) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(bb.SpdSession, "wait_for_handshake", cancelled)
    with pytest.raises(KeyboardInterrupt):
        bb.open_sprd4_session(tmp_path / "x", tmp_path, session_cls=lambda *_a, **_k: made.append(_session(tmp_path)) or made[-1])
    assert [s.proc.rc for s in made] == [-15]


def test_a_spd_dump_that_belongs_to_root_ends_with_its_input(tmp_path: Path) -> None:
    sess = _session(tmp_path, owner_is_root=True)
    sess.close(reboot=False)
    assert sess.proc.stdin.closed and sess.proc.poll() == 0


@pytest.mark.parametrize("same", [True, False])
def test_a_trimmed_read_owned_by_root_is_completed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, same: bool) -> None:
    """P1-1: the first part was opened for writing, which only its owner may do."""
    full = bytes(range(256)) * 64
    trimmed = 9000

    def read(self: Any, _part: str, offset: int, size: int, fname: str, **_k: Any) -> int | None:
        data = full[offset : offset + size]
        if offset == 0:
            data = data[:trimmed]
        elif not same:
            data = b"?" + data[1:]
        (self.work_dir / fname).write_bytes(data)
        os.chmod(self.work_dir / fname, 0o444)
        return trimmed if offset == 0 else None

    real_unlink = bb.unlink_retrying

    def unlink(path: Path, **k: Any) -> bool:
        if path.exists():
            os.chmod(path, 0o666)  # only Windows needs that: elsewhere the directory decides
        return real_unlink(path, **k)

    def replace(src: Path, dst: Path) -> None:
        os.chmod(dst, 0o666)
        os.replace(src, dst)

    monkeypatch.setattr(bb.SpdSession, "_run_read_part_cmd", read)
    monkeypatch.setattr(bb, "unlink_retrying", unlink)
    monkeypatch.setattr(bb, "replace_retrying", replace)
    sess = _session(tmp_path)
    if same:
        assert sess.read_part("trustos_b", len(full), "t.bin") == full
    else:
        with pytest.raises(RuntimeError, match="overlap mismatch"):
            sess.read_part("trustos_b", len(full), "t.bin")
    sess.close(reboot=False)
    assert {p.name for p in tmp_path.glob("*t.bin*")} == {"t.bin"}
    os.chmod(tmp_path / "t.bin", 0o666)  # so that pytest can clean up


def test_an_old_partition_table_never_passes_for_a_new_one(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    sess = _session(tmp_path)
    (tmp_path / "after.xml").write_text("<old/>", encoding="utf-8")
    monkeypatch.setattr(bb, "unlink_retrying", lambda _p, **_k: False)
    with pytest.raises(RuntimeError, match="previous partition table"):
        sess.table("after.xml")
    sess.close(reboot=False)


@pytest.mark.parametrize("answer, seen", [("MU3353", ("MU3353", False)), ("MU3356", ("", False)), (None, ("", False))])
def test_a_refresh_unit_is_found_although_the_adapters_could_not_be_listed(
    monkeypatch: pytest.MonkeyPatch, answer: str | None, seen: tuple[str, bool]
) -> None:
    """P1-2: PowerShell too slow, or an adapter without an address: 192.168.0.1 was not even asked."""
    monkeypatch.setattr(bb, "_discover_zte_adapter_records_ex", lambda **_k: ([], True))
    monkeypatch.setattr(
        bb, "probe_zte_webui_host", lambda url, **_k: {"model_name": answer} if answer and "192.168.0.1:" in url else None
    )
    assert bb.probe_connected_zte_model("auto") == seen


@pytest.mark.parametrize("content, ok", [(b"DHT", False), (b"\0" * 4095, False), (b"\0" * 4096, True)])
def test_a_scrap_of_the_spl_is_not_a_backup(synthetic_env: dict[str, Path], tmp_path: Path, content: bytes, ok: bool) -> None:
    """P1-3: a full disk left three bytes, and the backup was called complete."""
    backup = tmp_path / "partitions"
    shutil.copytree(synthetic_env["backup_dir"], backup)
    (backup / "SHA256SUMS.txt").unlink()
    (backup / "splloader").write_bytes(content)
    if ok:
        assert bb.verify_backup_dir(backup)["checks_passed"] and (backup / "SHA256SUMS.txt").stat().st_size > 100
        assert not list(backup.glob("*.tmp"))
    else:
        with pytest.raises(ValueError, match="splloader"):
            bb.verify_backup_dir(backup)
        assert not (backup / "SHA256SUMS.txt").exists()


def _boot_flag(suffix: str, a: tuple[int, int, int], b: tuple[int, int, int]) -> bytes:
    blk = bytearray(build_slot_bcab_block(suffix))
    for at, (priority, tries, successful) in ((12, a), (14, b)):
        blk[at] = priority | (tries << 4) | (successful << 7)
    struct.pack_into("<I", blk, 28, zlib.crc32(bytes(blk[:28])))
    return bytes(blk)


@pytest.mark.parametrize(
    "a, b, slot",
    [
        ((14, 7, 1), (15, 7, 1), "b"),
        ((15, 7, 1), (15, 7, 1), "b"),  # a tie: the slot that ran last
        ((14, 7, 1), (15, 0, 0), None),  # given up after the update: _a runs again
        ((15, 7, 1), (14, 7, 1), None),
        ((0, 7, 1), (15, 0, 1), "b"),
    ],
)
def test_two_android_slots_are_not_told_apart_by_guessing(
    synthetic_env: dict[str, Path], tmp_path: Path, a: tuple[int, int, int], b: tuple[int, int, int], slot: str | None
) -> None:
    """P0-2: OpenWrt goes to "the other" slot. With a stale suffix that would be the only Android that still starts."""
    backup = tmp_path / "partitions"
    shutil.copytree(synthetic_env["backup_dir"], backup)
    for base in ("boot", "vendor_boot", "init_boot", "trustos"):
        shutil.copyfile(backup / f"{base}_a", backup / f"{base}_b")
    misc = bytearray((backup / "misc").read_bytes())
    misc[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] = _boot_flag("b", a, b)
    (backup / "misc").write_bytes(misc)
    if slot:
        assert inspect_backup_dir(backup)["android_slot"] == slot
    else:
        with pytest.raises(ValueError, match="两个槽里都有安卓"):
            inspect_backup_dir(backup)


def test_the_way_back_to_android_really_starts_android() -> None:
    keep = _boot_flag("a", (15, 6, 1), (14, 7, 1))
    assert derive_expected_rollback_bcab(keep, "a") == keep
    for a, b in (((0, 6, 1), (0, 0, 0)), ((14, 6, 1), (15, 7, 1)), ((15, 0, 0), (14, 7, 1))):
        assert derive_expected_rollback_bcab(_boot_flag("a", a, b), "a") == build_slot_bcab_block("a")


def test_a_typed_address_wins_over_the_saved_one(tmp_path: Path) -> None:
    saved = tmp_path / "openwrt-credentials.json"
    write_json(saved, {"host": "192.168.80.1", "password": "x"})
    assert resolve_auth_context(credentials_file=saved, host="192.168.88.1").host == "192.168.88.1"
    assert resolve_auth_context(credentials_file=saved).host == "192.168.80.1"
    write_json(saved, {"host": None, "password": "x"})
    assert resolve_auth_context(credentials_file=saved).host == "192.168.77.1"


def test_an_archive_that_ends_early_is_refused() -> None:
    entry = {"name": "init", "mode": 0o100755, "uid": 0, "gid": 0, "nlink": 1, "mtime": 0, "data": b"x" * 100}
    entry |= {"devmajor": 0, "devminor": 0, "rdevmajor": 0, "rdevminor": 0}
    blob = encode_newc_cpio([entry])
    assert [e["name"] for e in parse_newc_cpio(blob)] == ["init"]
    for cut in (150, 224):
        with pytest.raises(ValueError, match="Truncated CPIO"):
            parse_newc_cpio(blob[:cut])


@pytest.mark.parametrize("name", ["John Doe", "x", "张 三"])
def test_the_tool_log_does_not_name_the_user(name: str) -> None:
    line = f"save dir is C:\\Users\\{name}\\f50pro\\build"
    assert bb._sanitize_operational_log_line(line) == "save dir is C:\\Users\\<USER>\\f50pro\\build"


@pytest.mark.parametrize(
    "msg, code",
    [
        ("Refusing symlink/junction/reparse JSON target: C:\\X\\OneDrive\\Desktop\\f50\\build\\flash_plan.json", "FOLDER_IS_A_LINK"),
        ("Refusing symlink/reparse flash-run directory: C:\\X", "FOLDER_IS_A_LINK"),
        ("Refusing symlink/reparse worker root: C:\\X", "GENERIC_FAILURE"),
    ],
)
def test_a_folder_in_onedrive_is_explained(msg: str, code: str) -> None:
    """P2-4: OneDrive marks its folders the way Windows marks links, and the desktop may be one of them."""
    assert diagnose_failure(f"ValueError: {msg}")["code"] == code


# ---------------------------------------------------------------- review 10: writing, rescue and the command line


def _openwrt_active(env: dict[str, Path], out: Path) -> tuple[Path, Device]:
    """A device that runs OpenWrt from _b, its backup, and the plan to write OpenWrt again."""
    shutil.copy2(env["adb_pubkey"], env["tools_dir"].parent / "id_test_adb.pub")
    _install_openwrt_slot_and_retarget_tools(env["backup_dir"], env["tools_dir"], android_slot="a", openwrt_slot="b")
    bi.build_profile(backup_dir=env["backup_dir"], profile_id=PROFILE_2, out_dir=out, tools_dir=env["tools_dir"])
    return out / "flash_plan.json", Device(env["backup_dir"])


def test_a_half_written_openwrt_that_started_in_between_is_written_again(synthetic_env: dict[str, Path], tmp_path: Path) -> None:
    """agy review 10 P2-5: after the power cut U-Boot starts OpenWrt, which changes the file system. The retry was refused."""
    out = tmp_path / "s" / "build"
    plan_path, dev = _openwrt_active(synthetic_env, out)
    _cut(plan_path, dev, out, "fulldumpdb")
    img = bytearray(dev.parts["fulldumpdb"])
    end = next(o["size_bytes"] for o in json.loads(plan_path.read_text(encoding="utf-8"))["operations"] if o["partition"] == "fulldumpdb")
    img[end - 512 : end] = b"written by OpenWrt".ljust(512, b"!")
    dev.parts["fulldumpdb"] = bytes(img)

    record = out / "flash-run" / "flash_state.json"
    saved = record.read_bytes()
    record.unlink()
    with pytest.raises(RuntimeError, match="fulldumpdb differs from verified backup baseline"):
        _run_flash(plan_path, FlashSession(dev, out))
    assert dev.writes == [], "without a record of our own nobody knows whose data this is"

    record.write_bytes(saved)
    res = _run_flash(plan_path, FlashSession(dev, out))
    assert res["status"] == "FLASH_AND_READBACK_VERIFIED" and unfinished_partitions(out / "flash-run") == set()
    assert Path(res["pre_overwrite_snapshots"]["fulldumpdb"]["file"]).read_bytes() == bytes(img)


def test_an_empty_dsp_partition_does_not_stay_unfinished(synthetic_env: dict[str, Path], tmp_path: Path) -> None:
    """A plan leaves l_agdsp_b out when it is empty already. Its old record then blocked OpenWrt for good."""
    out = tmp_path / "s" / "build"
    plan_path, _done = _flash(synthetic_env, out, PROFILE_2)
    write_json(out / "flash-run" / "unfinished_partitions.json", {"partitions": ["l_agdsp_b", "trustos_b"]})
    _run_flash(plan_path, FlashSession(Device(synthetic_env["backup_dir"]), out))
    assert unfinished_partitions(out / "flash-run") == set()


@pytest.mark.parametrize("lock", ['{"operation": "auto_flash", "state": "interrupted"}', '{"operation": "au'])
@pytest.mark.parametrize("state", ['{"status": "FLASH_WRITING", "device_mutated": true}', '{"status": "FLASH_WR'])
def test_an_old_report_does_not_outweigh_the_record_of_a_write(tmp_path: Path, lock: str, state: str) -> None:
    """agy review 10 P1-2: the lock did not say when it began, and a report from before that write was believed."""
    run = tmp_path / "build" / "flash-run"
    run.mkdir(parents=True)
    write_json(run / "flash_failure_report.json", {"status": "FLASH_FAILED", "device_mutated": False})
    (run / "active_write_intent.json").write_text(lock, encoding="utf-8")
    (run / "flash_state.json").write_text(state, encoding="utf-8")
    assert rt.reconcile_workspace_state(tmp_path)["status"] == "partial_write_detected"
    (run / "flash_state.json").unlink()
    assert rt.reconcile_workspace_state(tmp_path)["status"] == "safe_to_clear"


def _build(env: dict[str, Path], out: Path, profile: str) -> None:
    argv = ["build", "--backup-dir", str(env["backup_dir"]), "--out-dir", str(out), "--profile", profile]
    assert kit.main([*argv, "--tools-dir", str(env["tools_dir"]), "--adb-pubkey", str(env["adb_pubkey"])]) == 0


def test_a_new_plan_does_not_hide_what_the_old_one_was_writing(synthetic_env: dict[str, Path], tmp_path: Path) -> None:
    """agy review 10 P1-3: with a damaged record only the plan said that the Android slot was being written."""
    out = tmp_path / "s" / "build"
    _flash(synthetic_env, out, PROFILE_1)
    (out / "flash-run").mkdir(exist_ok=True)
    (out / "flash-run" / "flash_state.json").write_text('{"status": "FLASH_WR', encoding="utf-8")
    before = unfinished_partitions(out / "flash-run")
    assert "init_boot_a" in before
    _build(synthetic_env, out, PROFILE_2)
    assert before <= unfinished_partitions(out / "flash-run")
    _unlock(tmp_path / "s")
    with pytest.raises(ValueError, match="Refusing to switch to Android"):
        refuse_unfinished_slot(out, "a", "android")


def _single_session(env: dict[str, Path], session: Path, profile: str) -> list[str]:
    argv = ["auto", "--profile", profile, "--work-dir", str(session), "--backup-dir", str(env["backup_dir"]), "--execute"]
    return [*argv, "--tools-dir", str(env["tools_dir"]), "--adb-pubkey", str(env["adb_pubkey"])]


def test_another_profile_is_refused_before_the_device_is_touched(
    monkeypatch: pytest.MonkeyPatch, synthetic_env: dict[str, Path], tmp_path: Path
) -> None:
    """agy review 10 P1-3: backup, new plan, refusal, restart into the half-written slot - in that order."""
    out = tmp_path / "s" / "build"
    plan_path, _done = _flash(synthetic_env, out, PROFILE_1)
    _cut(plan_path, Device(synthetic_env["backup_dir"]), out, "init_boot_a")
    sha = sha256_file(plan_path)
    _no_device(monkeypatch)
    monkeypatch.setattr(kit, "run_brom_backup_session", lambda *_a, **_k: pytest.fail("device touched"))
    with pytest.raises(ValueError, match="this profile does not repair it"):
        kit.main(_single_session(synthetic_env, tmp_path / "s", PROFILE_2))
    assert sha256_file(plan_path) == sha


@pytest.mark.parametrize("half_written", [False, True])
@pytest.mark.parametrize("fails_in", ["build_profile", "execute_flash"])
def test_a_refusal_after_the_backup_does_not_start_a_half_written_system(
    monkeypatch: pytest.MonkeyPatch, synthetic_env: dict[str, Path], tmp_path: Path, fails_in: str, half_written: bool
) -> None:
    out = tmp_path / "s" / "build"
    if half_written:
        write_json(out / "flash-run" / "unfinished_partitions.json", {"partitions": ["init_boot_a"]})
    dev = Device(synthetic_env["backup_dir"])
    sess = FlashSession(dev, out)
    sess.proc = type("P", (), {"poll": lambda self: None})()  # type: ignore[attr-defined]
    sess._closed = False  # type: ignore[attr-defined]
    _no_device(monkeypatch)
    monkeypatch.setattr(kit, "run_brom_backup_session", lambda *_a, **_k: ({}, sess))

    def refuse(*_a: Any, **_k: Any) -> None:
        raise ValueError("refused")

    monkeypatch.setattr(kit, fails_in, refuse)
    with pytest.raises(ValueError, match="refused"):
        kit.main(_single_session(synthetic_env, tmp_path / "s", PROFILE_1))
    assert sess.closed_reboot is not half_written


def test_a_damaged_boot_flag_can_be_replaced_by_the_android_one(synthetic_env: dict[str, Path], tmp_path: Path) -> None:
    """agy review 10 P2-4: --allow-unexpected-misc never got its turn."""
    out = tmp_path / "s" / "build"
    plan_path, dev = _flash(synthetic_env, out, PROFILE_2)
    misc = bytearray(dev.parts["misc"])
    misc[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] = b"\xa5" * 32
    dev.parts["misc"] = bytes(misc)

    class Files(FlashSession):
        def read_part(self, part: str, size: int, name: str) -> bytes:
            data = super().read_part(part, size, name)
            (self.work_dir / name).write_bytes(data)
            return data

        def safe_unlink(self, name: str) -> None:
            (self.work_dir / name).unlink(missing_ok=True)

    with pytest.raises(RuntimeError, match="--allow-unexpected-misc"):
        fi.execute_rollback_a(plan_path, execute=True, active_session=Files(dev, out))
    assert dev.writes == []
    res = fi.execute_rollback_a(plan_path, execute=True, active_session=Files(dev, out), allow_unexpected_misc=True)
    assert res["status"] == "ROLLBACK_A_VERIFIED" and res["live_misc_state"] == "unexpected"
    assert Path(res["pre_overwrite_snapshots"]["misc"]["file"]).read_bytes() == bytes(misc)
    assert parse_boot_control(dev.parts["misc"])["suffix"] == "_a"
    assert not list((out / "rollback-run").glob("*.bin")), "nothing that was read stays behind"


def test_identity_data_does_not_stay_on_disk_after_a_failed_read(synthetic_env: dict[str, Path], tmp_path: Path) -> None:
    """agy review 10 P3-7: ztecfg holds numbers of the SIM and the device."""
    out = tmp_path / "s" / "build"
    plan_path, dev = _flash(synthetic_env, out, PROFILE_2)

    class Broken(FlashSession):
        def read_part(self, part: str, size: int, name: str) -> bytes:
            (self.work_dir / name).write_bytes(b"x")
            raise RuntimeError("short read")

        def safe_unlink(self, name: str) -> None:
            (self.work_dir / name).unlink(missing_ok=True)

    with pytest.raises(RuntimeError, match="short read"):
        _run_flash(plan_path, Broken(dev, out))
    assert not list((out / "flash-run").glob("*probe*"))


def test_an_openwrt_slot_with_the_android_ramdisk_is_not_offered(tmp_path: Path) -> None:
    """agy review 10 P2-6: init_boot_b is written last, so a flash that was cut off on another PC leaves Android's there."""
    dev = _dual_boot_device()
    assert _preview(dev, tmp_path / "1")[0]["targets"][0]["slot"] == "b"
    dev.images["init_boot_b"] = dev.images["init_boot_a"]
    seen = _preview(dev, tmp_path / "2")[0]
    assert {t["slot"] for t in seen["targets"]} == {"a"} and "init_boot_b" in seen["slots"]["b"]["reason"]
    dev.images["init_boot_b"] = bytes(4096)
    assert "b" in {t["slot"] for t in _preview(dev, tmp_path / "3")[0]["targets"]}, "other tools may leave it empty"


def test_the_wrong_rescue_mode_is_noticed_before_the_device_restarts(tmp_path: Path) -> None:
    """agy review 10 P3-8."""
    dev = _dual_boot_device()
    seen = _preview(dev, tmp_path)[0]
    want = _pick(seen, "a", "trial")
    dev.reads.clear()
    with pytest.raises(ValueError, match="--mode trial"):
        rt.execute_rescue_slot(
            tmp_path, target="a", mode="auto", execute=True, expected_preview_sha256=seen["preview_sha256"],
            expected_bcab_sha256=want["bcab_sha256"], active_session=FakeSess(dev),
        )  # fmt: skip
    assert dev.reads == [] and not (tmp_path / "rescue-run" / "rescue_state.json").exists()


def test_a_digest_may_be_pasted_as_windows_prints_it(
    monkeypatch: pytest.MonkeyPatch, flashed: tuple[Path, str, list[str]]  # noqa: F811
) -> None:
    """agy review 10 P3-9: Get-FileHash prints capital letters."""
    session, sha, argv = flashed
    plan_path = session / "build" / "flash_plan.json"
    pasted = f" {sha.upper()} "
    done = _no_device(monkeypatch)
    assert kit.main([*argv, "--resume", "--expected-plan-sha256", pasted, "--execute"]) == 0
    assert done == ["openwrt", "android"]
    assert fi.execute_flash(plan_path, expected_plan_sha256=pasted)["dry_run"] is True
    assert kit.main(["flash", "--plan", str(plan_path), "--expected-plan-sha256", pasted]) == 0
    with pytest.raises(ValueError, match="mismatch"):
        fi.execute_flash(plan_path, expected_plan_sha256="0" * 64)


@pytest.mark.parametrize("cmd", [["backup", "--output-dir", "b"], ["flash", "--plan", "p"], ["rollback-a", "--plan", "p"]])
def test_every_command_that_restarts_openwrt_takes_its_password(cmd: list[str], tmp_path: Path) -> None:
    """agy review 10 P3-10: in a new directory there is no saved password, and it could not be given either."""
    saved = tmp_path / "openwrt-credentials.json"
    write_json(saved, {"host": "192.168.77.1", "password": "from-the-file"})
    args = kit.build_parser().parse_args([*cmd, "--root-password", "typed"])
    assert kit._saved_openwrt_auth(args, tmp_path / "none").password == "typed"
    args = kit.build_parser().parse_args([*cmd, "--credentials-file", str(saved), "--ssh-host-key-sha256", "ab" * 32])
    auth = kit._saved_openwrt_auth(args, tmp_path / "none")
    assert auth.password == "from-the-file" and auth.ssh_host_key_sha256 == "ab" * 32


def test_the_advice_knows_the_android_slot_without_the_plan(tmp_path: Path) -> None:
    """agy review 10 P3-11."""
    build = tmp_path / "build"
    write_json(build / "hardware_facts.json", {"android_slot": "b"})
    write_json(
        build / "flash-run" / "flash_state.json",
        {"status": "FLASH_WRITING", "device_mutated": True, "pending_partitions": ["trustos_b", "init_boot_b"]},
    )
    assert rt.reconcile_workspace_state(tmp_path)["alternative_fault_scenarios"] == [], "Android in _b is the half-written one"


# ---------------------------------------------------------------- the window


def test_a_failed_update_can_be_cleared_without_a_restart(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """agy review 8 P3-1."""

    def hook(app: Any) -> None:
        app.kit_store_dir = tmp_path / "store"
        app.kit_store_dir.mkdir()
        app._refresh_revert_button()
        assert str(app.btn_revert_patch["state"]) == "disabled"
        (app.kit_store_dir / ".activation_tx.json").write_text("{}", encoding="utf-8")
        app._set_active_kit(app.active_kit_root, app.active_kit_version)
        assert str(app.btn_revert_patch["state"]) == "normal"

    _gui(monkeypatch, tmp_path, hook)


def test_the_window_says_that_a_system_is_still_incomplete() -> None:
    from gui.flasher_app import _format_reconcile_summary, _format_rescue_slot_status

    rep = {"status": "clean", "unfinished_partitions": ["boot_b"], "summary_zh": "x", "recommended_action": "y"}
    assert "状态干净" not in _format_reconcile_summary(rep) and "状态干净" in _format_reconcile_summary({**rep, "unfinished_partitions": []})
    slots = {"a": {"detected_role": "empty_or_unbootable"}, "b": {"detected_role": "openwrt_write_unfinished"}}
    assert "重新刷一次" in _format_rescue_slot_status({"slots": slots, "targets": []})
