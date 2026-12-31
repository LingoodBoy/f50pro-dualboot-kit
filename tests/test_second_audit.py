"""Regression tests for the second audit after v1.4.1: a half-written slot stays blocked until it is really finished."""
from __future__ import annotations

import contextlib
import io
import ipaddress
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import time
import types
import urllib.error
import zipfile
import zlib
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

import brom_backup as bb
import build_images as bi
import fetch_assets as fa
import flash_images as fi
import host_network as hn
import kit
import provision_android as pa
import provision_openwrt as po
import rescue_tools as rt
import verify_e2e as ve
from brom_backup import refuse_unsupported_model_before_spd_dump as real_guard  # bound before conftest stubs it
from common import (
    ANDROID_STAGE_STATE,
    MISC_BC_OFFSET,
    OPENWRT_BOOT_FLAG_STATE,
    REPO_ROOT,
    build_android_trial_bcab_with_openwrt_fallback,
    build_slot_bcab_block,
    build_trial_bcab,
    decompress_lz4_legacy,
    derive_expected_rollback_bcab,
    dhtb_data_size,
    encode_lz4_legacy_stored,
    encode_newc_cpio,
    parse_boot_control,
    parse_dhtb_header,
    parse_newc_cpio,
    refuse_unfinished_slot,
    repack_boot_v4_with_avb,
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
    report = json.loads((run / "flash_failure_report.json").read_text(encoding="utf-8"))
    assert not report["boots_half_written"] and report["earlier_interruption"] is None
    assert sess.closed_reboot is False and dev.writes == [], "no reset before identity and boot checks"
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
@pytest.mark.usefixtures("bootable_stock")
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


# ---------------------------------------------------------------- review 11: images and the Android side


class _Phone:
    """Android behind adb. Its commands really run in a POSIX shell, with /data and the partitions in a directory."""

    TOOLS = (
        'chown() { :; }; blockdev() { wc -c < "$2" | tr -d " "; }; sync() { :; }; '
        'su() { shift; ( eval "$1" ); }; '
    )

    def __init__(self, root: Path, bcab: bytes = b"") -> None:
        self.root = root
        for name in ("data/local/tmp", "data/adb/magisk", "data/adb/service.d", "dev"):
            (root / name).mkdir(parents=True)
        self.misc = root / "dev" / "misc"
        self.misc.write_bytes(b"H" * MISC_BC_OFFSET + bcab.ljust(32, b"\0") + b"T" * (8192 - MISC_BC_OFFSET - 32))
        self.lose_answers_to: list[str] = []
        self.log: list[str] = []

    def adb(self, cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        args = cmd[3:] if cmd[1:2] == ["-s"] else cmd[1:]
        text = " ".join(args)
        self.log.append(text)
        rc, said, err = 0, "", ""
        if args[0] == "push":
            shutil.copyfile(args[1], self.root / args[2].lstrip("/"))
        elif args[0] == "shell" and text.startswith("shell if [ -x /debug_ramdisk/su ]"):
            said = "su"
        elif args[0] == "shell":
            script = " ".join(args[1:]).replace("/data/", "data/").replace("/dev/block/by-name/", "dev/")
            res = _REAL_RUN(["sh", "-c", self.TOOLS + script], cwd=self.root, capture_output=True, text=True, timeout=30)
            rc, said, err = res.returncode, res.stdout, res.stderr
        for lost in self.lose_answers_to:
            if lost in text:
                self.lose_answers_to.remove(lost)
                return subprocess.CompletedProcess(cmd, 1, "", "error: closed")
        return subprocess.CompletedProcess(cmd, rc, said, err)


_REAL_RUN = subprocess.run
_NEEDS_SH = pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX shell")


@pytest.fixture
def phone(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> _Phone:
    dev = _Phone(tmp_path / "phone", build_android_trial_bcab_with_openwrt_fallback("a", "b", tries=2))
    monkeypatch.setattr(pa.subprocess, "run", dev.adb)
    monkeypatch.setattr(pa.time, "sleep", lambda _s: None)
    return dev


@_NEEDS_SH
def test_a_boot_flag_whose_answer_was_lost_is_written_only_once(phone: _Phone, tmp_path: Path) -> None:
    """agy review 11 P1-1: the command deleted its own source, so the repeat failed and the record stayed open."""
    new = build_android_trial_bcab_with_openwrt_fallback("a", "b", tries=3)
    plan = {"out_dir": str(tmp_path / "s" / "build")}
    phone.TOOLS += 'dd() { case " $* " in *" seek=2048 "*) echo write >> writes ;; esac; command dd "$@"; }; '
    phone.lose_answers_to = ["seek=2048"]
    pa._android_write_bcab_verified(
        Path("adb"), new, serial="S", stage_file=tmp_path / "x.bin", android_slot="a", openwrt_slot="b", label="t", plan_obj=plan
    )
    assert phone.lose_answers_to == [] and sum("seek=2048" in line for line in phone.log) == 2
    assert (phone.root / "writes").read_text().splitlines() == ["write"]
    assert phone.misc.read_bytes()[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] == new
    assert list((phone.root / "data/local/tmp").iterdir()) == []
    assert rt.reconcile_workspace_state(tmp_path / "s")["status"] == "clean"


@_NEEDS_SH
@pytest.mark.parametrize("when", ["push", "lost_reply", "sync_error"])
def test_boot_write_rechecks_the_live_block_even_on_usb_retry(phone, tmp_path, monkeypatch, when):
    new = build_slot_bcab_block("a")
    switched = build_slot_bcab_block("b")
    if when == "lost_reply":
        phone.lose_answers_to = ["seek=2048"]
    if when == "sync_error":
        phone.TOOLS += "sync() { return 1; }; "

    def interrupt(cmd, **kwargs):
        result = phone.adb(cmd, **kwargs)
        if (when == "push" and "push" in cmd) or (when == "lost_reply" and result.stderr == "error: closed"):
            with phone.misc.open("r+b") as handle:
                handle.seek(MISC_BC_OFFSET)
                handle.write(switched)
        return result

    monkeypatch.setattr(pa.subprocess, "run", interrupt)
    with pytest.raises(RuntimeError, match="failed rc="):
        pa._android_write_bcab_verified(
            Path("adb"), new, serial="S", stage_file=tmp_path / "x.bin", android_slot="a", openwrt_slot="b",
            label="t", plan_obj={"out_dir": str(tmp_path / "s" / "build")},
        )
    expected = new if when == "sync_error" else switched
    assert phone.misc.read_bytes()[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] == expected
    assert rt.reconcile_workspace_state(tmp_path / "s")["status"] != "clean"


@_NEEDS_SH
def test_files_are_installed_even_if_usb_drops_after_each_step(phone: _Phone, tmp_path: Path) -> None:
    """agy review 11 P1-1 and P3-2."""
    files = []
    for name, dest in (("a", "/data/adb/switch-to-openwrt.sh"), ("b", "/data/adb/service.d/90-ufi-tools.sh")):
        (tmp_path / name).write_bytes(name.encode() * 100)
        files.append((tmp_path / name, dest, "755"))
    old = phone.root / "data/adb/switch-to-openwrt.sh"
    old.write_bytes(b"old")
    phone.lose_answers_to = ["push", "mv "]
    pa._install_on_device(Path("adb"), files, serial="S")
    assert phone.lose_answers_to == []
    for local, dest, _mode in files:
        assert (phone.root / dest.lstrip("/")).read_bytes() == local.read_bytes()
    left = [p.name for p in phone.root.rglob("*") if "f50pro-new" in p.name]
    assert left == []

    # What arrived is not what was sent: the installed file stays as it was.
    real = phone.adb

    def garbled(cmd: list[str], **kw: Any) -> Any:
        res = real(cmd, **kw)
        if "push" in cmd:
            (phone.root / cmd[-1].lstrip("/")).write_bytes(b"cut")
        return res

    pa.subprocess.run = garbled
    with pytest.raises(RuntimeError, match="cannot install /?data/adb/switch-to-openwrt.sh"):
        pa._install_on_device(Path("adb"), files, serial="S")
    assert old.read_bytes() == b"a" * 100


def test_only_the_real_switch_command_is_never_repeated(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def gone(cmd: list[str], **_kw: Any) -> Any:
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 1, "", "error: closed")

    monkeypatch.setattr(pa.subprocess, "run", gone)
    monkeypatch.setattr(pa.time, "sleep", lambda _s: None)
    for script, times in (
        ("su -c '/system/bin/sh /data/adb/switch-to-openwrt.sh'", 1),
        ("su -c '/system/bin/sh /data/adb/switch-to-openwrt.sh --dry-run'", 8),
        ("su -c 'mv -f /data/adb/.f50pro-new-switch-to-openwrt.sh /data/adb/switch-to-openwrt.sh'", 8),
    ):
        calls.clear()
        pa._adb(Path("adb"), ["shell", script], check=False)
        assert len(calls) == times, script


def _clock(monkeypatch: pytest.MonkeyPatch) -> dict[str, float]:
    now = {"t": 0.0}
    monkeypatch.setattr(pa.time, "monotonic", lambda: now["t"])
    monkeypatch.setattr(pa.time, "sleep", lambda s: now.__setitem__("t", now["t"] + s))
    return now


def test_waiting_for_android_goes_on_when_adb_hangs(monkeypatch: pytest.MonkeyPatch) -> None:
    """agy review 11 P1-2: one adb call that took over five seconds ended a wait of three minutes."""
    now = _clock(monkeypatch)

    def adb(cmd: list[str], **kw: Any) -> Any:
        if now["t"] < 20 and "get-state" in cmd or now["t"] < 40 and "sys.boot_completed" in cmd:
            now["t"] += kw["timeout"]
            raise subprocess.TimeoutExpired(cmd, kw["timeout"])
        text = " ".join(cmd)
        said = "device" if "get-state" in text else "_a" if "slot_suffix" in text else "1" if "boot_completed" in text else "0"
        return subprocess.CompletedProcess(cmd, 0, said + "\n", "")

    monkeypatch.setattr(pa.subprocess, "run", adb)
    assert pa.wait_for_adb_slot_a(Path("adb"), timeout=180, serial="S") == "_a"


@pytest.mark.parametrize(
    ("said", "advice"),
    [("error: more than one device/emulator", "只留下这台 F50 Pro"), ("error: device unauthorized.", "ADB 密钥"), ("error: no devices/emulators found", "")],
)
def test_the_wait_says_what_adb_complains_about(
    said: str, advice: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """agy review 11 P1-2: the reason was thrown away, and only `timed out` was left."""
    _clock(monkeypatch)
    monkeypatch.setattr(pa.subprocess, "run", lambda cmd, **_k: subprocess.CompletedProcess(cmd, 1, "", said))
    with pytest.raises(TimeoutError, match="Timed out waiting for rooted Android _a") as err:
        pa.wait_for_adb_slot_a(Path("adb"), timeout=60)
    shown = capsys.readouterr().err
    assert advice in str(err.value)
    assert shown.count("[WARN]") == (1 if advice else 0) and advice in shown


def test_a_switch_that_did_not_happen_is_reported_at_once(monkeypatch: pytest.MonkeyPatch) -> None:
    """agy review 11 P2-3: the answer was dropped, and the kit waited for an OpenWrt that never came."""
    monkeypatch.setattr(pa.time, "sleep", lambda _s: None)
    answers: list[str] = []
    boot = {"id": "one"}
    monkeypatch.setattr(pa, "_adb", lambda *_a, **_k: boot["id"])
    monkeypatch.setattr(pa, "_su", lambda *_a, **_k: answers.pop(0))

    def switch(*said: str) -> None:
        answers[:] = said
        pa._switch_to_openwrt(Path("adb"), serial="S", boot_id="one")
        assert answers == []

    switch("misc+2048 verified OK; rebooting to OpenWrt _b")
    switch("", "misc+2048 verified OK; rebooting to OpenWrt _b")
    with pytest.raises(RuntimeError, match="仍在安卓.*misc readback verify failed"):
        switch("SWITCH_TO_OPENWRT(_b)\nABORT: misc readback verify failed")
    with pytest.raises(RuntimeError, match="两次都没有执行"):
        switch("", "")
    boot["id"] = ""  # it left the bus: restarting
    switch("")


@pytest.mark.parametrize("already_written", [False, True])
@pytest.mark.parametrize("evidence", [
    "linux_slot=a", "linux_slot=b\ncmdline=androidboot.slot_suffix=_a",
    "linux_slot=b\nandroid_slot=b", "linux_slot=b\nbootargs=sprdboot.slot_suffix=_a", "",
    "android_slot=a", "linux_slot=invalid\nandroid_slot=a", "cmdline=androidboot.slot_suffix=_b",
    "linux_slot=a\nlinux_slot=b", "linux_slot=b\nandroid_slot=invalid", "error",
])
def test_android_stage_requires_consistent_running_slot(android_stage, monkeypatch, already_written, evidence):
    _out, _plan, dev, ow, stage = android_stage
    if already_written:
        stage()
    dev.writes.clear()
    ow.commands.clear()

    def wrong_slot(ssh, cmd, **kw):
        if cmd.startswith("printf 'board_id="):
            if evidence == "error":
                return 1, "linux_slot=b", ""
            return 0, evidence, ""
        if cmd == "cat /run/mu300/linux-slot":
            return 0, evidence.partition("=")[2].split("\n")[0], ""
        return ow.run(ssh, cmd, **kw)

    monkeypatch.setattr(pa, "ssh_run", wrong_slot)
    monkeypatch.setattr("provision_openwrt.ssh_run", wrong_slot)
    with pytest.raises(RuntimeError, match="OpenWrt 槽|OpenWrt runtime slot"):
        stage()
    assert not dev.writes
    assert not any("seek=2048" in cmd or "default-boot" in cmd or cmd == "reboot" for cmd in ow.commands)


def test_android_is_only_tried_once_openwrt_is_the_default(android_stage: Any) -> None:  # noqa: F811
    """agy review 11 P2-4: after a failed try OpenWrt would have come up once and then gone back to that Android for good."""
    _out, _plan, _dev, ow, stage = android_stage
    asked: list[str] = []
    real = ow.run

    def run(client: Any, cmd: str, **kw: Any) -> Any:
        asked.append(cmd)
        if "default-boot" in cmd:
            return 1, "", "Read-only file system"
        return real(client, cmd, **kw)

    pa.ssh_run = run  # android_stage puts the original back
    with pytest.raises(RuntimeError, match="default system"):
        stage()
    assert not any("seek=2048" in cmd for cmd in asked)


def test_android_setup_can_be_repeated_after_android_counted_its_tries(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    live = {"bcab": b""}
    monkeypatch.setattr(pa, "_android_read_misc_state", lambda *_a, **_k: live)
    kw = {"serial": "S", "android_slot": "a", "openwrt_slot": "b", "label": "t", "accept_permanent": True}

    def block(android: int, openwrt: int) -> bytes:
        blk = bytearray(build_slot_bcab_block("a", trial=False))
        blk[12], blk[14] = android, openwrt
        struct.pack_into("<I", blk, 28, zlib.crc32(bytes(blk[:28])))
        return bytes(blk)

    for android in (0xFF, 0x9F, 0x8F):
        live["bcab"] = block(android, 0x0F)
        assert pa._read_android_misc_checked(Path("adb"), **kw) is live
    live["bcab"] = block(0x0F, 0xFE)  # U-Boot consumed the last Android attempt on this boot.
    assert pa._read_android_misc_checked(Path("adb"), **kw) is live
    for android, openwrt in ((0x7F, 0x0F), (0xFF, 0x6F), (0x8D, 0xFE), (0x00, 0xFE), (0x7F, 0xFE)):
        live["bcab"] = block(android, openwrt)
        with pytest.raises(RuntimeError, match="fallback 0xFE"):
            pa._read_android_misc_checked(Path("adb"), **kw)


def test_a_damaged_app_is_found_before_the_device_is_touched(
    synthetic_env: dict[str, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """agy review 11 P2-1: UFI-TOOLS and mu300-keys get root, and nobody looked at them."""
    plan_path, _dev = _flash(synthetic_env, tmp_path / "s" / "build", PROFILE_3)
    tools = synthetic_env["tools_dir"]
    monkeypatch.setattr(pa, "resolve_tool", lambda *_a, **_k: tmp_path / "adb")

    def touched(*_a: Any, **_k: Any) -> None:
        raise PowerCut("device")

    monkeypatch.setattr(pa, "_detect_completed_slot_stage", touched)
    for pack, name in (("android-pkgs", "UFI-TOOLS.apk"), ("openwrt-base", "mu300-keys")):
        manifest = tools / pack / ".verified.manifest.json"
        manifest.write_text(json.dumps(fa._build_extracted_manifest(tools / pack, "0" * 64)), encoding="utf-8")
        with pytest.raises(PowerCut):
            pa.provision_android(plan_path=plan_path, tools_dir=tools)
        good = (tools / pack / name).read_bytes()
        (tools / pack / name).write_bytes(good + b"!")
        with pytest.raises(ValueError, match="SHA-256 mismatch"):
            pa.provision_android(plan_path=plan_path, tools_dir=tools)
        (tools / pack / name).unlink()
        with pytest.raises(FileNotFoundError, match=name):
            pa.provision_android(plan_path=plan_path, tools_dir=tools)
        (tools / pack / name).write_bytes(good)


def test_a_file_that_is_not_on_the_record_is_not_flashed(synthetic_env: dict[str, Path], tmp_path: Path) -> None:
    pack = synthetic_env["tools_dir"] / "openwrt-base"
    kernel = pack / "Image-6.12.94-u30pro-p1.wrapped"
    raw = kernel.read_bytes()
    kernel.unlink()
    (pack / ".verified.manifest.json").write_text(json.dumps(fa._build_extracted_manifest(pack, "0" * 64)), encoding="utf-8")
    kernel.write_bytes(raw)
    with pytest.raises(ValueError, match=kernel.name):
        bi.build_profile(
            backup_dir=synthetic_env["backup_dir"], profile_id=PROFILE_2, out_dir=tmp_path / "o", tools_dir=synthetic_env["tools_dir"]
        )


def test_an_unpacking_that_broke_off_is_not_used(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """agy review 11 P2-1: all three files were there, one of them cut short, and `plan` was happy with them."""
    names = ("Image-6.12.94-u30pro-p1.wrapped", "initramfs-f50pro-generic.cpio.lz4", "openwrt-f50pro-25.12.6-base-rootfs.ext4")
    archive = tmp_path / "pack.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        for name in names:
            zf.writestr(name, name * 50)
    sha = sha256_file(archive)
    monkeypatch.setattr(fa, "read_verified_json", lambda _p: {"base_url": "", "release_tag": "t", "packs": {"openwrt_base": {"sha256": sha}}})
    monkeypatch.setattr(fa, "select_pack_keys", lambda *_a, **_k: ["openwrt_base"])
    monkeypatch.setattr(fa, "_locate_or_fetch_verified_archive_handle", lambda *_a, **_k: (archive, None, archive.open("rb")))
    tools, real = tmp_path / "tools", fa._safe_extract_zip

    def cut(spool: Any, dest: Path) -> list[str]:
        real(spool, dest)
        (dest / names[0]).write_bytes(b"half")
        raise PowerCut

    monkeypatch.setattr(fa, "_safe_extract_zip", cut)
    with pytest.raises(PowerCut):
        fa.fetch_and_extract(tools_dir=tools, cache_dir=tmp_path / "c")
    assert not kit._has_local_build_assets(tools, PROFILE_2)
    with pytest.raises(ValueError, match="中断"):
        bi.verify_tool_pack(tools / "openwrt-base", names)

    monkeypatch.setattr(fa, "_safe_extract_zip", real)
    fa.fetch_and_extract(tools_dir=tools, cache_dir=tmp_path / "c")
    assert kit._has_local_build_assets(tools, PROFILE_2)
    bi.verify_tool_pack(tools / "openwrt-base", names, whole=True)
    assert fa.fetch_and_extract(tools_dir=tools, cache_dir=tmp_path / "c")["packs"]["openwrt_base"]["status"] == "cached"


def test_a_repacked_image_does_not_announce_a_signature_it_no_longer_has(synthetic_env: dict[str, Path]) -> None:
    """agy review 11 P1-3."""
    stock = bytearray((synthetic_env["backup_dir"] / "init_boot_a").read_bytes())
    plain, _ = repack_boot_v4_with_avb(bytes(stock))
    struct.pack_into("<I", stock, 1580, 4096)
    signed, _ = repack_boot_v4_with_avb(bytes(stock))
    assert signed == plain and struct.unpack_from("<I", signed, 1580)[0] == 0


def test_every_segment_behind_the_payload_moves_with_it(synthetic_env: dict[str, Path], tmp_path: Path) -> None:
    sml = (synthetic_env["backup_dir"] / "sml_a").read_bytes()
    tos = (synthetic_env["backup_dir"] / "trustos_a").read_bytes()
    trailer = parse_dhtb_header(sml)["trailer_offset"]
    offset = synthetic_env["expected_tos_offset"]
    known = bi.derive_own_trustos_noavb(sml, tos, offset)
    moved = len(known) - len(sml[: dhtb_data_size(sml)])
    assert struct.unpack_from("<Q", known, trailer + moved + 0x38)[0] == 0, "an empty segment stays empty"
    other = bytearray(sml)
    struct.pack_into("<Q", other, trailer + 0x38, 0x1234)
    got = bi.derive_own_trustos_noavb(bytes(other), tos, offset)
    assert struct.unpack_from("<Q", got, trailer + moved + 0x38)[0] == 0x1234 + moved


def test_a_patched_image_always_has_init_and_a_token(synthetic_env: dict[str, Path], tmp_path: Path) -> None:
    """agy review 11 P3-4: a removal list left by another tool could name init itself."""
    stock = (synthetic_env["backup_dir"] / "init_boot_a").read_bytes()

    def patch_image(image: bytes) -> tuple[dict[str, bytes], dict[str, Any]]:
        raw, meta = bi.build_magisk_init_boot_pure_python(
            stock_init_boot=image, magisk_apk_path=synthetic_env["tools_dir"] / "android-pkgs" / "Magisk-canary-28103.apk",
            adb_key_line="k", known_good_b_bcab=build_trial_bcab(build_slot_bcab_block("a"), "b", tries=6),
            usb_mode="charging,adb", enable_return_b_timer=True, env_dir=tmp_path / "env",
            rollback_token="",
        )
        size = struct.unpack_from("<I", raw, 12)[0]
        return {e["name"]: e["data"] for e in parse_newc_cpio(decompress_lz4_legacy(raw[4096 : 4096 + size]))}, meta

    plain, meta = patch_image(stock)
    assert len(meta["rollback_token"]) == 32
    size = struct.unpack_from("<I", stock, 12)[0]
    entries = parse_newc_cpio(decompress_lz4_legacy(stock[4096 : 4096 + size]))
    entries.append({"name": ".backup/.rmlist", "mode": 0o100000, "data": b"init\0"})
    listed, _ = repack_boot_v4_with_avb(stock, ramdisk=encode_lz4_legacy_stored(encode_newc_cpio(entries)))
    assert patch_image(listed)[0]["init"] == plain["init"]


def test_ctrl_c_takes_the_pause_marker_away(android_setup_stopped_by: Any) -> None:
    """agy review 11 P3-5: with the marker left behind, the return to OpenWrt after 480 s does not happen."""
    asked = android_setup_stopped_by(KeyboardInterrupt)
    assert asked[-1] == "rm -f /data/local/tmp/f50pro-keep-android-test"


@pytest.mark.parametrize("permanent", [False, True])
def test_setup_failure_preserves_permanent_android_completion(android_setup_stopped_by, permanent):
    asked = android_setup_stopped_by(InterruptedError, resumed=True, permanent=permanent)
    assert any("mkdir -p /data/adb/magisk" in cmd for cmd in asked)
    assert any("ctl.start" in cmd for cmd in asked) is not permanent
    assert any("rm -f /data/adb/f50pro-android-test-complete" in cmd for cmd in asked) is not permanent


@pytest.fixture
def android_setup_stopped_by(synthetic_env: dict[str, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    plan_path, _dev = _flash(synthetic_env, tmp_path / "s" / "build", PROFILE_3)
    asked: list[str] = []

    def run(error: type[BaseException], *, resumed=False, permanent=False) -> list[str]:
        def stop(*_a: Any, **_k: Any) -> str:
            raise error

        monkeypatch.setattr(pa, "resolve_tool", lambda *_a, **_k: tmp_path / "adb")
        evidence = {"verified_partitions": {}} if resumed else None
        live = build_slot_bcab_block("a") if permanent else build_android_trial_bcab_with_openwrt_fallback("a", "b")
        monkeypatch.setattr(pa, "_detect_completed_slot_stage", lambda *_a, **_k: evidence)
        monkeypatch.setattr(pa, "_android_read_misc_state", lambda *_a, **_k: {"bcab": live})
        monkeypatch.setattr(pa, "apply_slot_a_from_openwrt", lambda *_a, **_k: {})
        monkeypatch.setattr(pa, "wait_for_adb_slot_a", lambda *_a, **_k: "_a")
        monkeypatch.setattr(pa, "verify_target_identity_with_runner", lambda *_a, **_k: {})
        monkeypatch.setattr(pa, "_known_good_openwrt_bcab", lambda *_a, **_k: tmp_path / "x")
        monkeypatch.setattr(pa.time, "sleep", lambda _s: None)
        monkeypatch.setattr(pa, "_su", lambda _exe, cmd, **_k: asked.append(cmd) or "")
        monkeypatch.setattr(pa, "_adb", stop)
        with pytest.raises(error):
            pa.provision_android(plan_path=plan_path, tools_dir=synthetic_env["tools_dir"], serial="S")
        return asked

    return run


@_NEEDS_SH
def test_the_firewall_waits_for_its_lock_and_covers_both_interfaces(tmp_path: Path) -> None:
    """agy review 11 P2-2: a busy lock counted as a failure, and then the web terminal was never started."""
    txt = (REPO_ROOT / "assets/android-scripts/ufi-tools-daemon.sh.tpl").read_text(encoding="utf-8")
    part = txt[txt.index("# drop_from <") : txt.index("k=0\n")]

    def run(iptables: str) -> tuple[str, list[str]]:
        log = tmp_path / "log"
        log.write_text("", encoding="utf-8")
        head = f'iptables() {{ {iptables}; }}; ip6tables() {{ iptables "$@"; }}\n'
        res = _REAL_RUN(["sh", "-c", head + part + 'echo "FW_OK=$FW_OK"'], cwd=tmp_path, capture_output=True, text=True, timeout=60)
        return res.stdout.strip(), log.read_text(encoding="utf-8").splitlines()

    ok, rules = run('case "$*" in *-C*) return 1;; "-w 5 "*) echo "$*" >> log;; *) return 4;; esac')
    assert ok == "FW_OK=1" and len(rules) == 16 and sum("v4-sipa+" in r for r in rules) == 8
    ok, rules = run('case "$*" in *-w*|*-C*) return 2;; esac; echo "$*" >> log')
    assert ok == "FW_OK=1" and len(rules) == 16, "an iptables that does not know -w"
    assert run("return 4")[0] == "FW_OK=0"


def test_the_web_terminal_gets_an_ordinary_shell() -> None:
    """agy review 11 P3-1: ignored signals and the umask are inherited."""
    txt = (REPO_ROOT / "assets/android-scripts/ufi-ttyd-login.sh").read_text(encoding="utf-8")
    before = txt[txt.index("Login successful!") : txt.index("exec /system/bin/sh")]
    assert "trap - INT TSTP" in before and "umask 022" in before


# ---------------------------------------------------------------- review 12: OpenWrt, the PC's network and the final check


def _fake_time(monkeypatch: pytest.MonkeyPatch, module: Any) -> dict[str, float]:
    now = {"t": 0.0}
    monkeypatch.setattr(module.time, "monotonic", lambda: now["t"])
    monkeypatch.setattr(module.time, "sleep", lambda s: now.__setitem__("t", now["t"] + s))
    return now


class _LoginConsole:
    """The serial console of an OpenWrt that asks for a password, like BusyBox login: a wrong one costs three seconds,
    and what is typed before the next prompt is thrown away."""

    def __init__(self, now: dict[str, float], password: str) -> None:
        self.now, self.password = now, password
        self.typed: list[str] = []
        self.state = "idle"
        self.rx = b""
        self.prompt_at: float | None = None

    @property
    def in_waiting(self) -> int:
        if self.prompt_at is not None and self.now["t"] >= self.prompt_at:
            self.rx += b"\r\nLogin incorrect\r\nF50Pro login: "
            self.prompt_at, self.state = None, "login"
        return len(self.rx)

    def read(self, n: int = 1) -> bytes:
        got, self.rx = self.rx[:n], self.rx[n:]
        if not got:
            self.now["t"] += 0.4
        return got

    def write(self, data: bytes) -> int:
        line = data.decode().rstrip("\r\n")
        self.typed.append(line)
        if self.prompt_at is not None:
            return len(data)
        if self.state == "idle":
            self.rx, self.state = b"\r\nF50Pro login: ", "login"
        elif self.state == "login" and line:
            self.rx, self.state = data + b"Password: ", "password"
        elif self.state == "password":
            if line == self.password:
                self.rx, self.state = b"\r\nroot@F50Pro:~# ", "shell"
            else:
                self.prompt_at = self.now["t"] + 3
        elif self.state == "shell" and "_B;" in line:
            tag = line.split("echo ")[1].split("_B;")[0]
            self.rx = f"{tag}_B\r\nanother-model\r\n{tag}_E:0\r\n".encode()
        return len(data)

    def reset_input_buffer(self) -> None:
        self.rx = b""

    def flush(self) -> None: ...

    def close(self) -> None: ...


def _serial_console(monkeypatch: pytest.MonkeyPatch, password: str) -> _LoginConsole:
    console = _LoginConsole(_fake_time(monkeypatch, po), password)
    monkeypatch.setitem(sys.modules, "serial", types.SimpleNamespace(Serial=lambda *_a, **_k: console))
    return console


def test_a_password_of_the_user_never_goes_to_an_unknown_serial_port(monkeypatch: pytest.MonkeyPatch) -> None:
    """agy review 12 P0-1: the port is only known to be the F50 Pro after the login."""
    console = _serial_console(monkeypatch, "My-Own-Password")
    with pytest.raises(RuntimeError, match="Wi-Fi"):
        po._recover_broken_ncm_via_serial("COM7", passwords=("My-Own-Password", "", "root"), expected_plan={})
    assert not any("My-Own-Password" in line for line in console.typed)


def test_the_second_default_password_is_typed_when_the_console_listens_again(monkeypatch: pytest.MonkeyPatch) -> None:
    console = _serial_console(monkeypatch, "root")
    with pytest.raises(RuntimeError, match="did not identify as f50pro"):  # logged in, and the console is that of another model
        po._recover_broken_ncm_via_serial("COM7", passwords=("", "root"), expected_plan={})
    assert console.state == "shell"


def test_of_two_serial_ports_none_is_guessed() -> None:
    def dev(unit: str, part: str, status: str, cls: str, name: str) -> dict[str, str]:
        return {"InstanceId": rf"USB\VID_1D6B&PID_0104&MI_{part}\{unit}", "Status": status, "Class": cls, "FriendlyName": name}

    one = [dev("7&1", "00", "Error", "Net", "CDC NCM"), dev("7&1", "02", "OK", "Ports", "USB (COM7)")]
    two = [dev("7&2", "00", "Error", "Net", "CDC NCM"), dev("7&2", "02", "OK", "Ports", "USB (COM8)")]
    assert po._extract_win_broken_ncm_com_port(one) == "COM7"
    assert po._extract_win_broken_ncm_com_port(one + two) is None


def _windows_with_a_broken_ncm(monkeypatch: pytest.MonkeyPatch, recover: Any) -> dict[str, float]:
    now = _fake_time(monkeypatch, po)
    monkeypatch.setattr(po, "detect_host_platform", lambda: "win64")
    monkeypatch.setattr(po, "_find_win_broken_ncm_serial_port", lambda **_k: "COM7")
    monkeypatch.setattr(po, "_recover_broken_ncm_via_serial", recover)
    return now


def test_the_serial_console_may_come_up_later_than_its_port(monkeypatch: pytest.MonkeyPatch) -> None:
    """agy review 12 P2-6: one attempt that came too early ended the recovery for good."""
    tries: list[float] = []

    def recover(*_a: Any, **_k: Any) -> dict[str, Any]:
        tries.append(now["t"])
        if len(tries) < 3:
            raise RuntimeError("Serial port COM7 did not identify as f50pro")
        return {"recovered": True}

    now = _windows_with_a_broken_ncm(monkeypatch, recover)
    ssh = object()

    def connect(*_a: Any, **_k: Any) -> Any:
        if len(tries) < 3:
            raise OSError("unreachable")
        return ssh

    monkeypatch.setattr(po, "connect_ssh", connect)
    monkeypatch.setattr(po, "ssh_run", lambda *_a, **_k: (0, "f50pro\n", ""))
    assert po.wait_for_openwrt_ssh(isolate_host=False, expected_plan={}) is ssh
    assert len(tries) == 3 and all(b - a >= 8 for a, b in zip(tries, tries[1:]))


def test_the_wait_ends_with_what_the_serial_port_said(monkeypatch: pytest.MonkeyPatch) -> None:
    tries: list[int] = []

    def recover(*_a: Any, **_k: Any) -> Any:
        tries.append(1)
        raise RuntimeError("COM7 is used by another program")

    _windows_with_a_broken_ncm(monkeypatch, recover)
    monkeypatch.setattr(po, "connect_ssh", lambda *_a, **_k: (_ for _ in ()).throw(OSError("unreachable")))
    with pytest.raises(TimeoutError, match="COM7 is used by another program"):
        po.wait_for_openwrt_ssh(isolate_host=False, expected_plan={})
    assert 2 <= len(tries) <= 4


SERIAL = "F50SN0123456789"
LEAKY_AUDIT = {
    "usb_default_route_leak": True,
    "leaks": [{"ifIndex": 9, "InterfaceAlias": "Ethernet 6"}],
    "rndis_adapters": [{"ifIndex": 9, "Name": "Ethernet 6", "PnpDeviceID": rf"USB\VID_1D6B&PID_0104\{SERIAL}"}],
    "usb_adapters": [{"name": "usb0", "serial": SERIAL, "pnp_id": SERIAL}],
    "target_pnp_id_not_found": rf"USB\VID_1D6B&PID_0104\{SERIAL}",
}


def test_reports_and_errors_do_not_carry_the_serial_number(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """agy review 12 P0-2: a USB instance ID ends with the serial number of the device."""
    monkeypatch.setattr(ve, "audit_default_routes", lambda **_k: LEAKY_AUDIT)
    monkeypatch.setattr(ve, "_probe_openwrt", lambda *_a, **_k: {"reachable": False})
    monkeypatch.setattr(ve, "_probe_android", lambda *_a, **_k: {"reachable": False})
    ve.verify_environment(profile_id="2-dual-stock-openwrt", expected_active_os="openwrt", out_path=tmp_path / "e2e.json")
    report = (tmp_path / "e2e.json").read_text(encoding="utf-8")
    assert SERIAL not in report and "Ethernet 6" in report

    monkeypatch.setattr(kit, "audit_default_routes", lambda **_k: LEAKY_AUDIT)
    preflight = json.dumps(kit.run_preflight(tools_dir=tmp_path, operation="provision-openwrt"))
    assert SERIAL not in preflight and "usb_default_route_leak" in preflight

    _fake_time(monkeypatch, po)
    monkeypatch.setattr(po, "_prepare_host_rndis", lambda **_k: {"network_isolation": {"audit": LEAKY_AUDIT}})
    with pytest.raises(TimeoutError) as err:
        po.wait_for_openwrt_ssh(timeout=10)
    assert SERIAL not in str(err.value) and "Ethernet 6" in str(err.value)


def test_a_slot_that_is_unclear_is_reported_without_the_kernel_command_line(monkeypatch: pytest.MonkeyPatch) -> None:
    class Console:
        rx = b""
        in_waiting = property(lambda self: len(self.rx))

        def write(self, data: bytes) -> int:
            text = data.decode()
            if "_B;" in text:
                tag = text.split("echo ")[1].split("_B;")[0]
                said = "f50pro" if "/etc/mu300/model" in text else (
                    f"linux_slot=a\r\nandroid_slot=a\r\ncmdline=androidboot.serialno={SERIAL}\r\nbootargs=" if "linux_slot=" in text else ""
                )
                self.rx = f"{tag}_B\r\n{said}\r\n{tag}_E:0\r\n".encode()
            else:
                self.rx = b"\r\nroot@F50Pro:~# "
            return len(data)

        def read(self, n: int = 1) -> bytes:
            got, self.rx = self.rx[:n], self.rx[n:]
            now["t"] += 0 if got else 0.4
            return got

        def reset_input_buffer(self) -> None: ...

        flush = close = reset_input_buffer

    now = _fake_time(monkeypatch, po)
    monkeypatch.setitem(sys.modules, "serial", types.SimpleNamespace(Serial=lambda *_a, **_k: Console()))
    monkeypatch.setattr(po, "verify_target_identity_with_runner", lambda *_a, **_k: {})
    with pytest.raises(RuntimeError, match="Contradictory OpenWrt A/B slot evidence over serial") as err:
        po._recover_broken_ncm_via_serial("COM7", expected_plan={"openwrt_slot": "b"})
    assert SERIAL not in str(err.value) and "linux_slot" in str(err.value)


class _Router:
    """OpenWrt behind ssh_run, for whole runs of provision_openwrt."""

    BOOTS = ("11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222")

    def __init__(self, monkeypatch: pytest.MonkeyPatch, out: Path, *, password: str = "", usb: str = "ncm") -> None:
        self.out, self.usb = out, usb
        self.password = password
        self.log: list[str] = []
        self.fail: dict[str, BaseException] = {}
        self.boot = 0
        self.still_going_down = 0
        self.waits: list[dict[str, Any]] = []
        self.before: Any = lambda _cmd: None
        bcab = build_trial_bcab(build_slot_bcab_block("a", trial=False), "b", tries=6).hex()
        self.misc = (
            "MISC_SIZE=1048576\nMISC_HEAD_LEN=2048\nMISC_BCAB_LEN=32\nMISC_TAIL_LEN=1046496\n"
            f"MISC_HEAD={'0' * 64}\nMISC_BCAB={bcab}\nMISC_TAIL={'f' * 64}\n"
        )
        monkeypatch.setenv("F50PRO_PATCH_PUBKEY_HEX", "11" * 32)
        self.time = _fake_time(monkeypatch, po)
        done = {"status": "ok"}
        for name, value in {
            "detect_host_platform": lambda: "linux-x64",
            "wait_for_openwrt_ssh": self._wait,
            "_probe_remote_identity_and_usb_mode": lambda *_a, **_k: {
                "board_id": "6", "usb_mode": self.usb, "host_hash": "abc", "linux_slot": "b",
            },
            "open_remote_fs": lambda *_a, **_k: MagicMock(),
            "_ensure_rootfs_grown": lambda *_a, **_k: done,
            "_ensure_board6_card_patch": lambda *_a, **_k: "sha",
            "_ensure_capacity_ui": lambda *_a, **_k: done,
            "_ensure_5s_buttons": lambda *_a, **_k: done,
            "_ensure_openwrt_updater": lambda *_a, **_k: {"installed": True},
            "_verify_remote_openwrt_updater_ubus": lambda *_a, **_k: None,
            "_set_root_password_ssh": lambda _ssh, pw: setattr(self, "password", pw),
            "ssh_run": self._run,
        }.items():
            monkeypatch.setattr(po, name, value)

    def _wait(self, *_a: Any, **kw: Any) -> Any:
        self.waits.append(kw)
        if self.password not in kw["passwords"]:
            raise po.SSHHostKeyError("wrong password")
        return types.SimpleNamespace(_f50pro_auth_password=self.password, close=lambda: None, get_transport=lambda: None)

    def _run(self, _ssh: Any, cmd: str, *, check: bool = True, timeout: float = 60.0) -> tuple[int, str, str]:
        self.log.append(cmd)
        self.before(cmd)
        if re.search(r"\breboot\b", cmd):
            self.boot = 1
            self.still_going_down = 2
        for part, exc in list(self.fail.items()):
            if part == cmd or len(part) > 4 and part in cmd:
                raise self.fail.pop(part)
        if "/proc/sys/kernel/random/boot_id" in cmd:
            if self.boot and self.still_going_down:
                self.still_going_down -= 1
                return 0, self.BOOTS[0] + "\n", ""
            return 0, self.BOOTS[self.boot] + "\n", ""
        return 0, self.misc if "MISC_BCAB=" in cmd else "", ""

    def provision(self, **kw: Any) -> dict[str, Any]:
        kw = {"out_dir": self.out, "reboot_after": False, **kw}
        return po.provision_openwrt(profile_id="2-dual-stock-openwrt", isolate_host=False, allow_planless_dev=True, **kw)

    def saved(self, name: str = "openwrt-credentials.json") -> dict[str, Any]:
        path = self.out / name
        return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}


def test_the_wifi_password_is_saved_before_the_device_uses_it(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """agy review 12 P1-1: a run that stopped later had set a random Wi-Fi password that was written down nowhere."""
    router = _Router(monkeypatch, tmp_path)
    seen: list[dict[str, Any]] = []
    router.before = lambda cmd: seen.append(router.saved("openwrt-credentials.pending.json")) if ".key=" in cmd else None
    monkeypatch.setattr(po, "_install_openclash_offline", MagicMock(side_effect=RuntimeError("apk add failed")))
    with pytest.raises(RuntimeError, match="apk add failed"):
        router.provision(include_openclash=True, wifi_ssid="Mine")
    key = seen[0]["wifi_password"]
    assert any(f".key='{key}'" in cmd for cmd in router.log)
    assert (router.saved()["wifi_ssid"], router.saved()["wifi_password"]) == ("Mine", key)
    assert not (tmp_path / "openwrt-credentials.pending.json").exists()


def test_a_cut_while_the_wifi_is_being_set_leaves_a_record(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    write_json(tmp_path / "openwrt-credentials.json", {"password": "", "wifi_ssid": "Old", "wifi_password": "old-wifi-pw"})
    router = _Router(monkeypatch, tmp_path)
    router.fail[".key="] = OSError("link lost")
    with pytest.raises(RuntimeError, match="link lost"):
        router.provision(wifi_ssid="New", wifi_password="new-wifi-pw")
    assert router.saved()["wifi_password"] == "old-wifi-pw"
    pending = router.saved("openwrt-credentials.pending.json")
    assert (pending["wifi_ssid"], pending["wifi_password"]) == ("New", "new-wifi-pw") and "password" not in pending
    router.provision(wifi_ssid="New")
    assert router.saved()["wifi_password"] == "new-wifi-pw"


def test_the_password_of_an_interrupted_run_is_kept_when_it_works(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """agy review 12 P1-4: without a new password in the second run, the next commands did not find the one in use."""
    pending = tmp_path / "openwrt-credentials.pending.json"
    write_json(pending, {"password": "pending-pw", "wifi_ssid": "Mine", "wifi_password": "pending-wifi"})
    router = _Router(monkeypatch, tmp_path, password="pending-pw")
    res = router.provision()
    assert router.saved()["password"] == "pending-pw" and router.saved()["wifi_password"] == "pending-wifi"
    assert not pending.exists() and res["credentials_file"] == str(tmp_path / "openwrt-credentials.json")


@pytest.mark.parametrize("lost", ["", "sync", "reboot"])
def test_a_restart_that_cuts_its_own_answer_off_is_no_failure(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, lost: str) -> None:
    """agy review 12 P1-2: ssh_run raises for a lost answer whatever `check` says, and five seconds are short for a sync."""
    router = _Router(monkeypatch, tmp_path)
    if lost:
        router.fail[lost] = OSError("SSH command ended without remote exit status (rc=-1)")
    assert router.provision(reboot_after=True)["status"] == "OPENWRT_PROVISIONED"
    restart = [cmd for cmd in router.log if "reboot" in cmd]
    assert len(restart) == 1 and restart[0].startswith("setsid ") and "sync" in router.log


def test_the_system_that_is_going_down_is_not_taken_for_the_new_one(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    router = _Router(monkeypatch, tmp_path)
    router.provision(reboot_after=True)
    assert router.still_going_down == 0 and len(router.waits) == 4  # before, twice the old system, the new one


def test_a_once_only_usb_mode_survives_the_last_restart(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """agy review 12 P3-1: the firmware ends a once-only mode with the next restart, and that was the kit's own."""
    router = _Router(monkeypatch, tmp_path)

    def switch(ssh: Any, **_k: Any) -> Any:
        router.usb = "rndis"
        return ssh, {"reconnected": True}

    monkeypatch.setattr(po, "_apply_usb_net_mode_transition", switch)
    router.provision(reboot_after=True, usb_net_mode="rndis")
    again = next(i for i, cmd in enumerate(router.log) if "device-usb set-net 'rndis' once 1" in cmd)
    assert again < next(i for i, cmd in enumerate(router.log) if "reboot" in cmd)


def test_the_network_settings_are_saved_without_an_output_folder(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """agy review 12 P3-4."""
    router = _Router(monkeypatch, tmp_path)
    router.provision(out_dir=None, credentials_file=tmp_path / "creds.json")
    assert router.waits[0]["snapshot_path"] == tmp_path / "host_network_snapshot.json"


def test_a_failed_clean_up_does_not_hide_what_went_wrong(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """agy review 12 P3-5."""
    router = _Router(monkeypatch, tmp_path)

    def install(*_a: Any, _rollback_ctx: dict[str, str], **_k: Any) -> dict[str, Any]:
        _rollback_ctx.update(stage_q="'/tmp/stage'", stage_remote="/tmp/stage", restore_cmd="restore-it")
        return {"installed": True}

    monkeypatch.setattr(po, "_ensure_openwrt_updater", install)
    monkeypatch.setattr(po, "_verify_remote_openwrt_updater_ubus", MagicMock(side_effect=RuntimeError("rpcd is down")))
    router.fail["rm -rf '/tmp/stage'"] = OSError("socket closed")
    with pytest.raises(RuntimeError, match="rpcd is down"):
        router.provision()


@_NEEDS_SH
@pytest.mark.parametrize("retry", [False, True])
def test_dns_and_dhcp_come_back_when_openclash_cannot_be_installed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, retry: bool) -> None:
    """agy review 12 P1-3: the start link and the other files of the package were not put back, and a retry did not try."""
    root = tmp_path / "router"
    files = {
        "etc/apk/world": "dnsmasq", "lib/apk/db": "installed", "usr/sbin/dnsmasq": "program", "etc/init.d/dnsmasq": "service",
        "etc/config/dhcp": "leases", "usr/share/dnsmasq/rfc6761.conf": "names", "usr/lib/dnsmasq/dhcp-script.sh": "script",
        "etc/rc.d/S19dnsmasq": "start link",
    }
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")
    (root / "tmp").mkdir()
    shell = root / "tools.sh"
    listed = "\\n".join(n for n in files if n.startswith(("usr/", "etc/init.d", "etc/config")))
    shell.write_text(
        'apk() {\n  case " $* " in\n'
        f'    *" -L dnsmasq "*) printf "dnsmasq-2.90-r4 contains:\\n{listed}\\n" ;;\n'
        '    *" --simulate "*|*"tmp/oc-sim "*) return 0 ;;\n'
        '    *" del "*) rm -f running usr/sbin/dnsmasq etc/init.d/dnsmasq etc/rc.d/S19dnsmasq usr/share/dnsmasq/* usr/lib/dnsmasq/* ;;\n'
        '    *" add "*) [ -z "$CUT" ] || : > dead; return 1 ;;\n'
        '    *" info "*) [ ! -f usr/sbin/dnsmasq ] || echo dnsmasq ;;\n  esac\n}\n'
        'service() { [ -f dead ] || [ "$1" != start ] || [ ! -f usr/sbin/dnsmasq ] || : > running; }\n'
        'tar() { [ -f dead ] || command tar "$@"; }\nrm() { [ -f dead ] || command rm "$@"; }\n'
        "pidof() { [ -f running ]; }\npgrep() { [ -f running ]; }\nsleep() { :; }\n",
        encoding="utf-8", newline="\n",
    )
    (root / "running").touch()
    oc = tmp_path / "tools" / "openclash-offline"
    oc.mkdir(parents=True)
    for name in ("dnsmasq-full-2.93.apk", "luci-app-openclash-0.48.apk", "mihomo-linux-arm64.gz", "GeoSite.dat", "Country.mmdb"):
        (oc / name).write_bytes(b"x")
    cut = {"now": retry}  # the first attempt ends right after the old package was removed: nothing later has an effect

    def run(_ssh: Any, cmd: str, *, check: bool = True, timeout: float = 60.0) -> tuple[int, str, str]:
        if "has_apk=" in cmd:
            has = int((root / "usr/sbin/dnsmasq").is_file())
            return 0, f"has_apk=1\nkver=6.12.94\nhas_dnsmasq={has}\nhas_dnsmasq_full=0\nhas_kmod_tun=1\nhas_kmod_ct=1\n", ""
        if "apk" not in cmd:
            return 0, "", ""
        script = cmd.replace("/etc/init.d/dnsmasq ", "service ")
        for old, new in ((" -C / ", " -C . "), ("/$_p", "./$_p"), ("cd / ", "cd . "), ("/tmp/", "tmp/"), ("/etc/apk", "etc/apk"), ("/lib/apk", "lib/apk")):
            script = script.replace(old, new)
        if cut["now"] and "apk add" in script:
            cut["now"] = False
            _REAL_RUN(["sh", "-c", "CUT=1; . ./tools.sh; " + script], cwd=root, capture_output=True, timeout=60)
            (root / "dead").unlink()
            raise OSError("link lost")
        res = _REAL_RUN(["sh", "-c", ". ./tools.sh; " + script], cwd=root, capture_output=True, text=True, timeout=60)
        if check and res.returncode:
            raise RuntimeError(f"rc={res.returncode} {res.stderr}")
        return res.returncode, res.stdout, res.stderr

    monkeypatch.setattr(po, "ssh_run", run)
    monkeypatch.setattr(po, "sftp_put_bytes", lambda *_a, **_k: None)
    if retry:
        with pytest.raises(OSError, match="link lost"):
            po._install_openclash_offline(None, None, tools_dir=tmp_path / "tools")
        assert not (root / "usr/sbin/dnsmasq").exists()
    with pytest.raises(RuntimeError, match="rc=1"):
        po._install_openclash_offline(None, None, tools_dir=tmp_path / "tools")
    assert {n: (root / n).read_text(encoding="utf-8") for n in files if (root / n).is_file()} == files
    assert (root / "running").exists() and not (root / "tmp/oc-dnsmasq-bak.tar").exists()


def _openwrt_answers(monkeypatch: pytest.MonkeyPatch, *, uptime: int, up_at: float, oc_at: float = 0) -> dict[str, float]:
    now = _fake_time(monkeypatch, ve)
    ports = "p9090=tcp 0 0 :::9090\np7874=\ndns_srv=\ncfg=\n"
    monkeypatch.setattr(ve, "connect_ssh", lambda *_a, **_k: MagicMock())
    monkeypatch.setattr(
        ve, "ssh_run",
        lambda _s, cmd, **_k: (0, (ports if now["t"] >= oc_at else ports.replace("tcp 0 0 :::9090", "")) if "p9090=" in cmd
                               else f"model=f50pro\nopenwrt_id=OpenWrt\nlinux_slot=b\nuptime={uptime}\n", ""),
    )

    def urlopen(_url: str, timeout: float = 5) -> Any:
        if now["t"] < up_at:
            raise urllib.error.URLError("connection refused")
        return contextlib.nullcontext(types.SimpleNamespace(
            status=200, read=lambda size: b'<form action="/cgi-bin/luci/"></form>'[:size],
        ))

    monkeypatch.setattr(ve.urllib.request, "urlopen", urlopen)
    return now


def test_the_check_gives_a_fresh_start_time(monkeypatch: pytest.MonkeyPatch) -> None:
    """agy review 12 P2-1: SSH answers before the web page and OpenClash do."""
    _openwrt_answers(monkeypatch, uptime=30, up_at=60, oc_at=40)
    rep = ve._probe_openwrt("192.168.77.1", resolve_auth_context(), True)
    assert rep["luci_http_status"] == 200 and rep["openclash_9090_listening"] and "luci_http_error" not in rep
    now = _openwrt_answers(monkeypatch, uptime=4000, up_at=60)
    rep = ve._probe_openwrt("192.168.77.1", resolve_auth_context(), False)
    assert "connection refused" in rep["luci_http_error"] and now["t"] == 0, "a system that has been up for long is not waited for"


def test_a_link_that_breaks_during_the_check_is_a_result(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """agy review 12 P3-3: the check ended with a traceback instead of a report."""
    monkeypatch.setattr(ve, "audit_default_routes", lambda **_k: {"usb_default_route_leak": False})
    monkeypatch.setattr(ve, "connect_ssh", lambda *_a, **_k: MagicMock())
    monkeypatch.setattr(ve, "ssh_run", MagicMock(side_effect=EOFError("closed")))
    rep = ve.verify_environment(profile_id="2-dual-stock-openwrt", out_path=tmp_path / "e2e.json")
    assert rep["overall_status"] == "FAIL" and rep["checks"]["openwrt_ssh"]["status"] == "FAIL"
    assert (tmp_path / "e2e.json").is_file()

    def adb(cmd: list[str], **_k: Any) -> Any:
        said = {"get-state": "device", "ro.boot.slot_suffix": "_a"}.get(cmd[-1], "0" if "id -u" in cmd[-1] else ":2333 :1146")
        return subprocess.CompletedProcess(cmd, 0, said, "")

    monkeypatch.setattr(ve.subprocess, "run", adb)
    monkeypatch.setattr(ve, "resolve_android_su_bin", MagicMock(side_effect=subprocess.TimeoutExpired("adb", 10)))
    assert ve._probe_android(Path("adb"))["slot_suffix"] == "_a"


OPENWRT_UP = {"reachable": True, "model": "f50pro", "active_os": "openwrt", "slot_suffix": "_b", "luci_http_status": 200}
ANDROID_UP = {"reachable": True, "slot_suffix": "_a", "boot_completed": "1", "su_id": "0", "ports": "*:2333 127.0.0.1:1146", "ufi_services_verified": True}


@pytest.mark.parametrize(
    ("openwrt", "android", "verdict"),
    [(OPENWRT_UP, {}, "PASS"), ({}, ANDROID_UP, "PASS"), ({}, {}, "FAIL")],
)
def test_without_a_profile_one_running_system_is_enough(openwrt: dict[str, Any], android: dict[str, Any], verdict: str) -> None:
    """agy review 12 P2-2: both systems had to answer at once, which no device can do."""
    rep = ve.evaluate_e2e_checks(profile_id=None, host_routes={}, openwrt=openwrt, android=android)
    assert rep["overall_status"] == verdict


def test_routes_that_could_not_be_checked_are_not_called_clean() -> None:
    """agy review 12 P2-3."""
    rep = ve.evaluate_e2e_checks(
        profile_id="1-android-ufi", host_routes={"audit_incomplete": True, "warning": "no ip command"}, openwrt={}, android=ANDROID_UP
    )
    check = rep["checks"]["host_route_isolation"]
    assert check["status"] == "NOT_TESTED" and "no ip command" in check["detail"] and rep["overall_status"] == "PASS"


class _LinuxPc:
    """A Linux PC with one F50 Pro interface: `ip` and `nmcli` work on `self.addrs`."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, addrs: list[tuple[str, int, bool]], *, nmcli: bool) -> None:
        self.addrs, self.nmcli = addrs, nmcli
        self.ran: list[str] = []
        self.refuse: set[str] = set()
        nic = {"name": "usb0", "device": "usb0", "vid": "1d6b", "pid": "0104"}
        for name, value in {
            "detect_host_platform": lambda: "linux-x64",
            "_detect_linux_net_candidates": lambda: [nic],
            "audit_default_routes": lambda **_k: {"usb_default_route_leak": False},
            "_run_cmd": self._read,
            "_run_priv_posix": self._write,
        }.items():
            monkeypatch.setattr(hn, name, value)
        monkeypatch.setattr(hn.shutil, "which", lambda tool: f"/usr/bin/{tool}" if nmcli or tool != "nmcli" else None)

    def _read(self, cmd: list[str], **_k: Any) -> subprocess.CompletedProcess[str]:
        said = "Wired" if "GENERAL.CONNECTION" in cmd else ""
        if cmd[0] == "ip":
            infos = [{"family": "inet", "local": a, "prefixlen": n, **({"dynamic": True} if dyn else {})} for a, n, dyn in self.addrs]
            said = json.dumps([{"ifname": "usb0", "addr_info": infos}])
        return subprocess.CompletedProcess(cmd, 0, said, "")

    def _write(self, cmd: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
        line = " ".join(cmd)
        self.ran.append(line)
        if any(part in line for part in self.refuse):
            return subprocess.CompletedProcess(cmd, 1, "", "not possible now")
        found = re.search(r"addr (replace|del|flush|add) (?:dev usb0|([\d.]+)/(\d+))", line)
        if found and found[1] == "flush":
            self.addrs = []
        elif found and found[1] == "del":
            gone = next((x for x in self.addrs if x[0] == found[2]), None)
            net = ipaddress.ip_network(f"{found[2]}/{found[3]}", strict=False)
            if gone is not None and next(x for x in self.addrs if ipaddress.ip_address(x[0]) in net) == gone:
                self.addrs = [x for x in self.addrs if ipaddress.ip_address(x[0]) not in net]  # Linux drops the secondary ones too
            else:
                self.addrs = [x for x in self.addrs if x != gone]
        elif found:
            self.addrs = [x for x in self.addrs if x[0] != found[2]] + [(found[2], int(found[3]), False)]
        return subprocess.CompletedProcess(cmd, 0, "", "")


@pytest.mark.parametrize("mode", ["management", "internet-exit"])
def test_settings_networkmanager_will_not_reapply_are_activated(monkeypatch: pytest.MonkeyPatch, mode: str) -> None:
    """agy review 12 P2-4: the refusal was ignored, so the PC could still get its default route from the device."""
    pc = _LinuxPc(monkeypatch, [("192.168.77.12", 24, False)], nmcli=True)
    pc.refuse = {"dev reapply"}
    hn.isolate_usb_rndis_adapter(mode=mode)
    assert any("con up Wired" in line for line in pc.ran)
    pc.refuse = {"dev reapply", "con up"}
    with pytest.raises(RuntimeError, match="not possible now"):
        hn.isolate_usb_rndis_adapter(mode=mode)


def test_without_networkmanager_the_old_address_goes_and_comes_back(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """agy review 12 P2-4: the leased address stayed next to the new one, and undoing it was always refused."""
    pc = _LinuxPc(monkeypatch, [("192.168.77.150", 24, True), ("10.9.8.7", 16, False)], nmcli=False)
    monkeypatch.setattr(hn, "_check_linux_f50_usb_disconnected", lambda: {"query_ok": True, "connected_count": 0})
    snap = tmp_path / "snap.json"
    hn.isolate_usb_rndis_adapter(snapshot_path=snap)
    assert [a for a, _n, _d in pc.addrs] == ["192.168.77.12"]
    assert hn.restore_network_snapshot(snap)["all_restored"] is True
    assert [(a, n) for a, n, _d in pc.addrs] == [("10.9.8.7", 16)], "a leased address comes from DHCP again"
    monkeypatch.setattr(hn, "_snapshot_linux_iface", lambda name: {"platform": "linux", "iface": name, "ip_addr_json": []})
    assert hn.restore_network_snapshot(snap)["all_restored"] is True, "unplugged: nothing is left to undo"


def test_a_mac_without_a_router_gets_its_settings_back(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """agy review 12 P2-5: the word on the next line was taken for the router."""
    ran: list[list[str]] = []
    info = "Manual Configuration\nIP address: 10.0.0.5\nSubnet mask: 255.255.0.0\nRouter:\nClient ID:\nIPv6: Automatic"
    write_json(tmp_path / "s.json", {
        "applied_static_ip": "192.168.77.12",
        "entries": [{"platform": "macos", "network_service": "F50", "device": "en9", "getinfo": info, "getdnsservers": ""}],
    })
    monkeypatch.setattr(hn, "_check_macos_f50_usb_disconnected", lambda: {"query_ok": True, "connected_count": 0})
    monkeypatch.setattr(hn, "_snapshot_macos_service", lambda *_a: {"getinfo": "IP address: 192.168.77.12"})
    monkeypatch.setattr(hn, "_run_priv_posix", lambda cmd, **_k: ran.append(cmd))
    hn.restore_network_snapshot(tmp_path / "s.json")
    assert ["networksetup", "-setmanual", "F50", "10.0.0.5", "255.255.0.0", ""] in ran


def test_internet_exit_does_not_claim_what_it_did_not_do(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """agy review 12 P3-2: every error was swallowed, and the command always ended with 0."""
    pc = _LinuxPc(monkeypatch, [("192.168.77.12", 24, False)], nmcli=True)
    monkeypatch.setattr(sys, "argv", ["host_network.py", "isolate", "--mode", "internet-exit"])
    assert hn.main() == 0 and any("ipv4.method auto" in line for line in pc.ran)
    monkeypatch.setattr(hn, "_detect_linux_net_candidates", lambda: [])
    assert hn.main() == 1
    monkeypatch.setattr(hn, "_detect_linux_net_candidates", MagicMock(side_effect=OSError("no /sys")))
    with pytest.raises(OSError, match="no /sys"):
        hn.main()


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


def test_planless_android_checks_the_android_usb_route(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ve, "resolve_tool", lambda *_: None)
    monkeypatch.setattr(ve, "_probe_android", lambda *_a, **_k: ANDROID_UP)
    monkeypatch.setattr(ve, "_probe_openwrt", lambda *_a, **_k: {})
    monkeypatch.setattr(ve, "audit_default_routes", lambda include_zte_android: {"usb_default_route_leak": include_zte_android})
    assert ve.verify_environment(expected_android_slot="a")["checks"]["host_route_isolation"]["status"] == "FAIL"


def test_iproute2_needs_a_snapshot_before_removing_static_addresses(monkeypatch: pytest.MonkeyPatch) -> None:
    pc = _LinuxPc(monkeypatch, [("10.9.8.7", 16, False)], nmcli=False)
    with pytest.raises(RuntimeError, match="snapshot"):
        hn.isolate_usb_rndis_adapter()
    assert not pc.ran
    pc.addrs = [("192.168.77.12", 24, False)]
    assert hn.isolate_usb_rndis_adapter(mode="internet-exit")["ok"] is False
    assert not pc.ran


@pytest.mark.parametrize("new_id", ["", "same"])
def test_reboot_must_be_observed(monkeypatch: pytest.MonkeyPatch, new_id: str) -> None:
    client = MagicMock()
    monkeypatch.setattr(po, "wait_for_openwrt_ssh", lambda *_a, **_kw: client)
    monkeypatch.setattr(po, "_boot_id", lambda _s: new_id)
    monkeypatch.setattr(po.time, "sleep", lambda _s: None)
    with pytest.raises(TimeoutError):
        po._reconnect_after_reboot("router", "same")
    assert client.close.called


def test_reboot_rejected_by_shell(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(po, "_boot_id", lambda _s: "old")
    monkeypatch.setattr(po, "ssh_run", lambda _s, cmd, **_kw: (int(cmd == po.DETACHED_REBOOT_CMD), "", ""))
    with pytest.raises(RuntimeError, match="reboot"):
        po._save_and_reboot(None)
