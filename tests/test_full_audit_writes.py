"""Regression tests for the audit after v1.4.1: writes, their records on disk, and what a later run makes of them."""
from __future__ import annotations

import argparse
import io
import json
import os
import queue
import struct
import zlib
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

import brom_backup as bb
import flash_images as fi
import kit
import provision_android as pa
import provision_openwrt as po
import rescue_tools as rt
from brom_backup import refuse_unsupported_model_before_spd_dump as real_guard  # bound before conftest stubs it
from build_images import build_profile
from common import (
    ANDROID_STAGE_STATE,
    OPENWRT_BOOT_FLAG_STATE,
    build_slot_bcab_block,
    is_interrupted_write,
    parse_boot_control,
    settle_boot_flag_records,
    sha256_bytes,
    unresolved_write,
    write_json,
)
from test_interrupted_writes import PowerCut, _OpenWrt, _state
from test_rescue_tools import FakeSess, _dual_boot_device, _execute, _factory_device, _preview
from test_rollback_old_plan import PROFILE_3, Device, Session, _flash

PROFILE_1, PROFILE_2 = "1-android-ufi", "2-dual-stock-openwrt"
MIB = 1 << 20


class FlashSession(Session):
    """Writes whole partitions as well; the power goes in the middle of ``cut``."""

    cut = ""

    def cmd(self, args: list[object], ok: str, errs: tuple[str, ...] = (), timeout: int = 0) -> str:
        if args[0] in ("w", "w_force"):
            part, data = str(args[1]), Path(str(args[2])).read_bytes()
            if part == self.cut:
                self.dev.write(part, data[: len(data) // 2])
                raise PowerCut
            self.dev.write(part, data)
        elif args[0] == "e":
            self.dev.write(str(args[1]), bytes(self.dev.table[str(args[1])]))
        else:
            return super().cmd(args, ok, errs, timeout)
        return ok


def _run_flash(plan_path: Path, sess: Session, **kw: Any) -> dict[str, Any]:
    return fi.execute_flash(
        plan_path, execute=True, expected_plan_sha256=sha256_bytes(plan_path.read_bytes()), active_session=sess, **kw
    )


# ---------------------------------------------------------------- a write that was cut off


def test_only_a_mix_of_planned_and_backed_up_sectors_counts_as_our_own_interrupted_write() -> None:
    target, before = b"N" * (3 * MIB), b"O" * (2 * MIB)
    half = target[: MIB + 512] + before[MIB + 512 :] + b"\x00" * MIB
    assert is_interrupted_write(half, target, before)
    assert is_interrupted_write(target, target, before) and is_interrupted_write(before + bytes(MIB), target, before)
    foreign = half[: 5 * 512] + b"?" + half[5 * 512 + 1 :]
    assert not is_interrupted_write(foreign, target, before)
    assert not is_interrupted_write(half, target[:-1], before) and not is_interrupted_write(half, target, b"")


def test_rejected_flash_with_no_bootable_slot_must_not_reset(synthetic_env, tmp_path):
    out = tmp_path / "s" / "build"
    plan_path, _ = _flash(synthetic_env, out, PROFILE_3)
    dev = Device(synthetic_env["backup_dir"])
    session = FlashSession(dev, out)
    damaged = bytearray(build_slot_bcab_block("a"))
    damaged[13] = 1
    struct.pack_into("<I", damaged, 28, zlib.crc32(damaged[:28]))
    misc = dev.parts["misc"]
    dev.parts["misc"] = misc[:2048] + bytes(damaged) + misc[2080:]
    with pytest.raises(RuntimeError):
        _run_flash(plan_path, session, allow_dirty_target=True)
    assert not dev.writes and session.closed_reboot is False

    fresh = tmp_path / "fresh"
    fresh.mkdir()
    (fresh / "misc").write_bytes(dev.parts["misc"])
    assert kit._unsafe_to_restart(tmp_path / "empty", fresh)

    preview = fi.execute_rollback_a(plan_path)
    rb = FlashSession(dev, out)
    with pytest.raises(RuntimeError, match="verity_corrupted"):
        fi.execute_rollback_a(plan_path, execute=True, active_session=rb, allow_unexpected_misc=True,
                              expected_plan_sha256=preview["plan_sha256"], expected_rollback_sha256=preview["rollback_sha256"])
    assert not dev.writes and rb.closed_reboot is False


def test_a_partition_cut_off_halfway_is_finished_by_the_next_run(synthetic_env: dict[str, Path], tmp_path: Path) -> None:
    out = tmp_path / "s" / "build"
    plan_path, done = _flash(synthetic_env, out, PROFILE_3)
    dev = Device(synthetic_env["backup_dir"])
    first = FlashSession(dev, out)
    first.cut = "boot_b"
    with pytest.raises(PowerCut):
        _run_flash(plan_path, first)
    half = dev.parts["boot_b"]
    dev.parts["boot_b"] = b"?" + half[1:]
    with pytest.raises(RuntimeError, match="boot_b differs from verified backup baseline"):
        _run_flash(plan_path, FlashSession(dev, out))
    state = _state(out, "flash-run", "flash_state.json")
    assert state["device_mutated"] is True

    dev.parts["boot_b"] = half
    res = _run_flash(plan_path, FlashSession(dev, out))
    assert res["status"] == "FLASH_AND_READBACK_VERIFIED"
    assert res["results"]["boot_b"]["observed_preimage"] == "interrupted_write"
    assert dev.parts["boot_b"] == done.parts["boot_b"]


def test_a_failed_retry_keeps_naming_the_write_that_was_cut_off(tmp_path: Path) -> None:
    record = tmp_path / "flash_state.json"
    assert unresolved_write(record) is None
    write_json(record, {"status": "FLASH_WRITING", "device_mutated": True, "failed_stage": "write:boot_b", "pending_partitions": ["boot_b"]})
    earlier = unresolved_write(record)
    assert earlier and earlier["pending_partitions"] == ["boot_b"]
    write_json(record, {"status": "FLASH_FAILED", "device_mutated": True, "failed_stage": "connect_sprd4", "earlier_interruption": earlier})
    assert unresolved_write(record) == earlier, "the write, not the failed connection"
    write_json(record, {"status": "FLASH_AND_READBACK_VERIFIED", "device_mutated": True})
    assert unresolved_write(record) is None
    record.write_text("{", encoding="utf-8")
    assert unresolved_write(record) is not None


def test_another_profile_cannot_hide_an_android_slot_that_profile_1_left_half_written(
    synthetic_env: dict[str, Path], tmp_path: Path
) -> None:
    out = tmp_path / "s" / "build"
    plan_path, _dev = _flash(synthetic_env, out, PROFILE_3)
    cut = {"status": "FLASH_WRITING", "profile": PROFILE_1, "device_mutated": True, "pending_partitions": ["init_boot_a"]}
    (out / "flash-run").mkdir(exist_ok=True)
    write_json(out / "flash-run" / "flash_state.json", cut)
    dev = Device(synthetic_env["backup_dir"])
    with pytest.raises(ValueError, match="finish the earlier profile"):
        _run_flash(plan_path, FlashSession(dev, out))
    assert dev.writes == [] and _state(out, "flash-run", "flash_state.json") == cut


def test_android_marking_its_slot_successful_does_not_stop_the_last_write(synthetic_env: dict[str, Path], tmp_path: Path) -> None:
    """Accepted before the first write, the same 32 bytes were refused by the last one, after everything was written."""
    out = tmp_path / "s" / "build"
    plan_path, _done = _flash(synthetic_env, out, PROFILE_3)
    dev = Device(synthetic_env["backup_dir"])
    misc = bytearray(dev.parts["misc"])
    stock = bytes(misc[2048:2080])
    for tries in range(8):
        for flag in (0, 0x80):
            blk = bytearray(stock)
            blk[12] = 15 | (tries << 4) | flag
            struct.pack_into("<I", blk, 28, zlib.crc32(bytes(blk[:28])) & 0xFFFFFFFF)
            if bytes(blk) != stock and fi._is_expected_android_bcab_drift(bytes(blk), stock, android_slot="a", openwrt_slot="b"):
                misc[2048:2080] = blk
    assert bytes(misc[2048:2080]) != stock
    dev.parts["misc"] = bytes(misc)
    assert _run_flash(plan_path, FlashSession(dev, out))["status"] == "FLASH_AND_READBACK_VERIFIED"
    assert parse_boot_control(dev.parts["misc"])["suffix"] == "_b"


def test_a_new_root_filesystem_retires_the_recorded_ssh_key_but_not_the_password(tmp_path: Path) -> None:
    write_json(tmp_path / "openwrt-credentials.json", {"password": "Pw!", "ssh_host_key_sha256": "ab" * 32})
    write_json(tmp_path / "openwrt-host-key.json", {"ssh_host_key_sha256": "ab" * 32})
    fi._retire_openwrt_host_key(tmp_path)
    assert json.loads((tmp_path / "openwrt-credentials.json").read_text(encoding="utf-8")) == {"password": "Pw!"}
    assert not (tmp_path / "openwrt-host-key.json").exists() and list(tmp_path.glob("openwrt-host-key.replaced-*.json"))
    assert kit._saved_host_key(tmp_path / "openwrt-host-key.json") is None


# ---------------------------------------------------------------- the Android slot, written from OpenWrt


@pytest.fixture
def android_stage(synthetic_env: dict[str, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    out = tmp_path / "s" / "build"
    plan_path, dev = _flash(synthetic_env, out, PROFILE_3)
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    for part in ("trustos_a", "init_boot_a"):
        dev.parts[part] = (synthetic_env["backup_dir"] / part).read_bytes().ljust(dev.table[part], b"\x00")
    ow = _OpenWrt(dev)
    monkeypatch.setattr(pa, "wait_for_openwrt_ssh", lambda *_a, **_k: MagicMock(_f50pro_host_key="cd" * 32))
    monkeypatch.setattr(pa, "ssh_run", ow.run)
    monkeypatch.setattr("provision_openwrt.ssh_run", ow.run)
    monkeypatch.setattr(pa, "sftp_put_bytes", ow.put)
    monkeypatch.setattr(pa, "sftp_get_bytes", lambda _fs, path: ow.tmp[path])
    monkeypatch.setattr(pa, "open_remote_fs", lambda _ssh: MagicMock())
    monkeypatch.setattr(pa, "_verify_openwrt_target_identity", lambda *_a, **_k: {"verified": True})

    def stage(**kw: Any) -> dict[str, Any]:
        return pa.apply_slot_a_from_openwrt(plan, root_password="Pw!", ssh_host_key_sha256="cd" * 32, isolate_host=False, **kw)

    return out, plan, dev, ow, stage


def test_a_half_written_android_partition_is_finished_by_running_again(android_stage: Any) -> None:
    out, plan, dev, ow, stage = android_stage
    ow.cut_at = "init_boot_a"
    with pytest.raises(PowerCut):
        stage()
    ow.cut_at = ""
    half = dev.parts["init_boot_a"]
    dev.parts["init_boot_a"] = b"?" + half[1:]
    dev.writes.clear()
    with pytest.raises(RuntimeError, match="stock SHA-256 mismatch"):
        stage()
    assert dev.writes == []

    dev.parts["init_boot_a"] = half
    res = stage()["init_boot_a"]
    assert res["status"] == "written_verified" and res["observed_preimage"] == "interrupted_write"
    assert Path(res["pre_overwrite_snapshot"]["file"]).read_bytes() == half[: Path(res["pre_overwrite_snapshot"]["file"]).stat().st_size]
    want = Path(plan["android_a_stage"]["init_boot_a"]["file"]).read_bytes()
    assert dev.parts["init_boot_a"][: len(want)] == want
    assert rt.reconcile_workspace_state(out.parent)["status"] == "clean"


def test_arming_android_settles_an_openwrt_boot_flag_that_was_cut_off(android_stage: Any) -> None:
    out, _plan, _dev, _ow, stage = android_stage
    po._record_openwrt_boot_flag_write(out / "flash-run")
    rep = rt.reconcile_workspace_state(out.parent)
    assert rep["status"] == "partial_write_detected" and rep["runs"][0]["pending_partitions"] == ["misc+2048"]
    stage()
    assert rt.reconcile_workspace_state(out.parent)["status"] == "clean"


def test_a_written_boot_flag_never_settles_a_half_written_slot(tmp_path: Path) -> None:
    write_json(tmp_path / ANDROID_STAGE_STATE, {"status": "ANDROID_STAGE_WRITING", "pending_partitions": ["trustos_a"]})
    po._record_openwrt_boot_flag_write(tmp_path)
    settle_boot_flag_records(tmp_path)
    assert json.loads((tmp_path / ANDROID_STAGE_STATE).read_text(encoding="utf-8"))["status"] == "ANDROID_STAGE_WRITING"
    assert json.loads((tmp_path / OPENWRT_BOOT_FLAG_STATE).read_text(encoding="utf-8"))["status"] == "OPENWRT_BOOT_FLAG_VERIFIED"


def test_android_setup_is_repeatable_after_stay_android(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """The permanent block has no OpenWrt fallback; it used to be refused only after the completion marker was gone."""
    live = {"bcab": build_slot_bcab_block("a", trial=False)}
    monkeypatch.setattr(pa, "_android_read_misc_state", lambda *_a, **_k: live)
    kw = {"serial": "S", "android_slot": "a", "openwrt_slot": "b", "label": "test"}
    assert pa._read_android_misc_checked(tmp_path, accept_permanent=True, **kw) is live
    with pytest.raises(RuntimeError, match="fallback 0xFE"):
        pa._read_android_misc_checked(tmp_path, accept_permanent=False, **kw)
    live["bcab"] = build_slot_bcab_block("b", trial=False)
    with pytest.raises(RuntimeError, match="fallback 0xFE"):
        pa._read_android_misc_checked(tmp_path, accept_permanent=True, **kw)


def test_android_setup_needs_one_known_adb_serial(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(pa.time, "sleep", lambda _s: None)
    answers = iter(["unknown", "error: more than one device/emulator", "SER7"])
    monkeypatch.setattr(pa, "_adb", lambda *_a, **_k: next(answers))
    assert pa._detect_adb_serial(tmp_path) == "SER7"
    monkeypatch.setattr(pa, "_adb", lambda *_a, **_k: "")
    with pytest.raises(RuntimeError, match="unique ADB serial"):
        pa._detect_adb_serial(tmp_path)


# ---------------------------------------------------------------- rescue


def test_rescue_recommends_the_android_slot_that_still_fits_after_an_ota(tmp_path: Path) -> None:
    slots = {s: {"os": "android", "bootable": True, "reason": ""} for s in ("a", "b")}
    assert [t["slot"] for t in rt._build_targets(slots, "auto")][0] == "a"
    assert [t["slot"] for t in rt._build_targets(slots, "auto", newest_slot="b")][0] == "b"


def test_rescue_keeps_its_record_with_all_the_others(tmp_path: Path) -> None:
    (tmp_path / "build").mkdir()
    dev = _factory_device()
    prev, _ = _preview(dev, tmp_path)
    res, _ = _execute(dev, tmp_path, prev, target="a")
    assert res["status"] == "RESCUE_SLOT_VERIFIED"
    assert (tmp_path / "build" / "rescue-run" / "rescue_state.json").is_file() and not (tmp_path / "rescue-run").exists()

    # Written by v1.4.1 or older, next to build/.
    write_json(tmp_path / "rescue-run" / "rescue_state.json", {"status": "RESCUE_WRITING", "device_mutated": True, "pending_partitions": ["misc+2048"]})
    rep = rt.reconcile_workspace_state(tmp_path)
    assert rep["status"] == "partial_write_detected"
    rt.reconcile_workspace_state(tmp_path, clear_locks=True, expected_report_sha256=rep["report_sha256"], acknowledge_partial_write=True)
    assert rt.reconcile_workspace_state(tmp_path)["status"] == "clean"


def test_rescue_refuses_when_the_rest_of_misc_changes_while_it_is_written(tmp_path: Path) -> None:
    dev = _dual_boot_device()
    prev, _ = _preview(dev, tmp_path)
    class Drifts(FakeSess):
        def read_part(self, part: str, size: int, fname: str) -> bytes:
            raw = super().read_part(part, size, fname)
            return raw[:-1] + b"!" if self.wrote and part == "misc" and size > 4096 else raw

    with pytest.raises(RuntimeError, match="readback safety check failed"):
        rt.execute_rescue_slot(
            tmp_path,
            target="b",
            execute=True,
            expected_preview_sha256=prev["preview_sha256"],
            expected_bcab_sha256=prev["targets"][0]["bcab_sha256"],
            active_session=Drifts(dev),
        )


# ---------------------------------------------------------------- backup and plan


def test_a_partition_table_with_repeated_or_impossible_entries_is_refused(tmp_path: Path) -> None:
    xml = tmp_path / "partition_list.xml"
    good = '<Partition id="misc" size="1"/>'
    for bad in (good, '<Partition id="boot_a" size="0"/>', '<Partition id="../x" size="1"/>'):
        xml.write_text(f"<Partitions>{good}{bad}</Partitions>", encoding="utf-8")
        with pytest.raises(ValueError, match="Invalid or duplicate entry"):
            bb.parse_partition_xml(xml)


def test_a_plan_is_never_made_from_a_backup_without_its_own_manifest(
    synthetic_env: dict[str, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backup = synthetic_env["backup_dir"]
    (backup / "SHA256SUMS.txt").unlink(missing_ok=True)
    monkeypatch.setattr(kit, "fetch_and_extract", lambda **_k: {})
    argv = ["plan", "--backup-dir", str(backup), "--profile", PROFILE_2, "--work-dir", str(tmp_path / "o")]
    with pytest.raises(ValueError, match="Missing required backup integrity manifest"):
        kit.main([*argv, "--tools-dir", str(synthetic_env["tools_dir"])])
    assert not (backup / "SHA256SUMS.txt").exists()


def test_a_blank_boot_chain_is_never_copied_to_the_other_slot(synthetic_env: dict[str, Path], tmp_path: Path) -> None:
    uboot = synthetic_env["backup_dir"] / "uboot_a"
    uboot.write_bytes(bytes(uboot.stat().st_size))
    for stale in ("SHA256SUMS.txt", "verification_report.json"):
        (synthetic_env["backup_dir"] / stale).unlink(missing_ok=True)
    bb.verify_backup_dir(synthetic_env["backup_dir"], require_complete_table=True)
    with pytest.raises(ValueError, match="all-zero uboot_a"):
        build_profile(
            backup_dir=synthetic_env["backup_dir"], profile_id=PROFILE_2, out_dir=tmp_path / "o", tools_dir=synthetic_env["tools_dir"]
        )


def test_a_device_swapped_during_the_model_check_is_not_trusted(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(bb, "refuse_unsupported_model_before_spd_dump", real_guard)
    ids = iter(range(100))
    monkeypatch.setattr(bb, "spd_candidate_usb_devices", lambda: [(0x19D2, next(ids))])
    monkeypatch.setattr(bb, "probe_connected_zte_model", lambda _h="auto": ("MU3356", True))
    monkeypatch.setattr(bb.time, "sleep", lambda _s: None)
    with pytest.raises(bb.UnsupportedDeviceModel, match="model is unverified"):
        bb.refuse_unsupported_model_before_spd_dump()
    settling = iter([[(0x19D2, 1)], [(0x19D2, 2)]] + [[(0x19D2, 2)]] * 2)
    monkeypatch.setattr(bb, "spd_candidate_usb_devices", lambda: next(settling))
    assert bb.refuse_unsupported_model_before_spd_dump() == "MU3356"


def test_a_full_disk_does_not_hang_the_reader_of_spd_dump() -> None:
    class Full(io.StringIO):
        def write(self, _s: str) -> int:
            raise OSError(28, "No space left on device")

    out: queue.Queue[str | None] = queue.Queue()
    bb._drain_stream_to_queue(iter(["one\n", "two\n"]), out, Full())
    assert [out.get_nowait() for _ in range(3)] == ["one\n", "two\n", None]


def test_a_linked_log_file_is_refused_before_it_is_emptied(tmp_path: Path) -> None:
    image, log = tmp_path / "boot_a", tmp_path / "spd.log"
    image.write_bytes(b"IMAGE")
    log.hardlink_to(image)
    with pytest.raises(ValueError, match="linked log file"):
        bb._open_tool_log(log, "w")
    assert image.read_bytes() == b"IMAGE"


def test_resuming_inside_android_does_not_wait_for_openwrt(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    args = argparse.Namespace(profile=PROFILE_3, adb_serial=None)
    steps = {"brom_session_mode": "resumed_after_verified_flash", "flash": {"plan_sha256": "ab" * 32}}
    plan = {"android_slot": "a", "device_identity": {"unit_identity_sha256": "cd" * 32}}
    monkeypatch.setattr(kit, "resolve_tool", lambda *_a: tmp_path / "adb")
    monkeypatch.setattr(kit, "_detect_completed_slot_stage", lambda *_a, **_k: {"slot": "_a"})
    flashed, done = tmp_path / "flash-run" / "flash_result.json", tmp_path / "openwrt_provision_report.json"
    write_json(flashed, {})

    def resumed() -> Any:
        return kit._resumed_inside_android(args, steps, plan, tmp_path, tmp_path)

    assert resumed() is None, "OpenWrt was never set up"
    proof = {"verified": True, "unit_identity_sha256": "cd" * 32}
    report = {"status": "OPENWRT_PROVISIONED", "plan_sha256": "ab" * 32, "device_identity_verified": proof}
    for bad in ("", "{", "null", "[]", "{}", json.dumps(dict(report, status="failed")),
                json.dumps(dict(report, plan_sha256="ef" * 32)),
                json.dumps(dict(report, device_identity_verified=dict(proof, verified=False))),
                json.dumps(dict(report, device_identity_verified=dict(proof, unit_identity_sha256="ef" * 32)))):
        done.write_text(bad, encoding="utf8")
        assert resumed() is None
    write_json(done, report)
    assert resumed() == {"slot": "_a"}
    os.utime(done, (1, 1))
    assert resumed() is None, "set up before the last flash"
    os.utime(done, None)
    steps["brom_session_mode"] = "single_session"
    assert resumed() is None


@pytest.fixture
def android_resume(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    steps = {"brom_session_mode": "resumed_after_verified_flash", "flash": {"plan_sha256": "ab" * 32}}
    plan = {"android_slot": "a", "device_identity": {"unit_identity_sha256": "cd" * 32}}
    monkeypatch.setattr(kit, "resolve_tool", lambda *_a: tmp_path / "adb")
    monkeypatch.setattr(kit, "_detect_completed_slot_stage", lambda *_a, **_k: {"slot": "_a"})
    write_json(tmp_path / "flash-run" / "flash_result.json", {})
    report = {
        "status": "OPENWRT_PROVISIONED", "plan_sha256": "ab" * 32,
        "device_identity_verified": {"verified": True, "unit_identity_sha256": "cd" * 32},
        "wifi_ssid": "SavedNetwork", "zonename": "Asia/Singapore", "timezone": "SGT-8", "openclash": None,
        "password_updated": True, "credentials_file": str(tmp_path / "openwrt-credentials.json"),
    }
    receipt = tmp_path / "openwrt_provision_report.json"
    credentials = tmp_path / "openwrt-credentials.json"
    write_json(receipt, report)
    write_json(credentials, {"wifi_ssid": "SavedNetwork", "wifi_password": "saved-wifi", "password": "saved-root"})

    def resume(*options: str, **overrides: Any):
        args = kit.build_parser().parse_args(["auto", "--profile", PROFILE_3, "--reuse-backup", "--resume", *options])
        kit._merge_stdin_secrets(args)
        if overrides:
            write_json(receipt, dict(report, **overrides))
        return kit._resumed_inside_android(args, steps, plan, tmp_path, tmp_path)

    return resume


@pytest.mark.parametrize("options", [
    ("--wifi-ssid", "F50Pro-OpenWrt"), ("--zonename", "Asia/Shanghai"), ("--timezone", "CST-8"),
    ("--openclash", "--stay-android"), ("--wifi-password", "changed-wifi"),
    ("--root-password", "changed-root", "--stay-android"),
    ("--usb-net-mode", "rndis"), ("--usb-net-persist",),
])
def test_android_resume_rejects_unapplied_openwrt_options(android_resume, options):
    with pytest.raises(ValueError, match="provision-openwrt") as exc:
        android_resume(*options)
    assert options[0] in str(exc.value)
    for private in ("SavedNetwork", "saved-wifi", "saved-root", "changed-wifi", "changed-root"):
        assert private not in str(exc.value)


def test_android_resume_requires_matching_usb_mode_and_requested_persistence(android_resume):
    usb = {"final_usb_net_mode": "ncm", "permanent": False}
    report = {"final_usb_net_mode": "ncm", "usb_net_plan": usb}
    # Old reports sometimes copied the planned mode when the live reading was missing.
    with pytest.raises(ValueError, match="--usb-net-mode"):
        android_resume("--usb-net-mode", "ncm", **report)
    assert android_resume("--usb-net-mode", "preserve", **report) == {"slot": "_a"}
    report["usb_mode_verified"] = True
    assert android_resume("--usb-net-mode", "ncm", **report) == {"slot": "_a"}
    assert android_resume("--usb-net-mode", "preserve", **report) == {"slot": "_a"}
    with pytest.raises(ValueError, match="--usb-net-mode"):
        android_resume("--usb-net-mode", "rndis", **report)
    with pytest.raises(ValueError, match="--usb-net-persist"):
        android_resume("--usb-net-mode", "ncm", "--usb-net-persist", **report)
    usb["permanent"] = True
    with pytest.raises(ValueError, match="--usb-net-persist"):
        android_resume("--usb-net-mode", "ncm", "--usb-net-persist", **report)
    report["usb_persistence_verified"] = True
    assert android_resume("--usb-net-mode", "ncm", "--usb-net-persist", **report) == {"slot": "_a"}
    report["final_usb_net_mode"] = "ecm"
    with pytest.raises(ValueError, match="--usb-net-mode"):
        android_resume("--usb-net-mode", "ncm", "--usb-net-persist", **report)


def test_android_resume_allows_omitted_or_matching_settings(android_resume, monkeypatch):
    assert android_resume() == {"slot": "_a"}
    assert android_resume("--wifi-ssid", "SavedNetwork", "--zonename", "Asia/Singapore", "--timezone", "SGT-8") == {"slot": "_a"}
    monkeypatch.setattr(kit.sys, "stdin", io.StringIO('{"wifi_password":"saved-wifi","root_password":"saved-root"}'))
    assert android_resume("--secrets-stdin") == {"slot": "_a"}
    assert android_resume(
        "--wifi-ssid", "SavedNetwork", "--generate-password", "--openclash", openclash={"core_bytes": 1024},
    ) == {"slot": "_a"}


@pytest.mark.parametrize("options", [("--wifi-password", "saved-wifi"), ("--root-password", "saved-root"), ("--generate-password",)])
def test_android_resume_needs_completed_credentials(android_resume, tmp_path, options):
    path = tmp_path / "openwrt-credentials.json"
    path.rename(path.with_suffix(".pending.json"))
    with pytest.raises(ValueError, match=options[0]):
        android_resume(*options)


def test_android_stage_requires_an_openwrt_next_boot(android_stage: Any) -> None:
    from common import build_slot_bcab_block

    _out, _plan, dev, _ow, stage = android_stage
    misc = bytearray(dev.parts["misc"])
    misc[2048:2080] = build_slot_bcab_block("a")
    dev.parts["misc"] = bytes(misc)
    dev.writes.clear()
    with pytest.raises(RuntimeError, match="下次启动目标"):
        stage()
    assert dev.writes == []
