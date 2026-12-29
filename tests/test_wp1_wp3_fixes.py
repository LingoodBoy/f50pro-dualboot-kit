"""Offline regression tests for WP1 (pre-write adjudication) and WP3 (USB once-mode & plan binding)."""
from __future__ import annotations

import hashlib
import json
import struct
import types
import zlib
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

import build_images
import flash_images as fi
import provision_android as pa
import provision_openwrt as po
import rescue_tools as rt
from brom_backup import verify_backup_dir
from common import (
    MISC_BC_OFFSET,
    ZTECFG_RECORD_HEAD,
    ZTECFG_RECORD_SIG,
    ZTECFG_RECORD_SIZE,
    ZTECFG_VOLATILE_KEYS,
    build_android_trial_bcab_with_openwrt_fallback,
    build_slot_bcab_block,
    build_trial_bcab,
    compute_unit_identity_digest,
    derive_expected_rollback_bcab,
    is_interrupted_write,
    parse_boot_control,
    sha256_bytes,
    sha256_file,
    write_json,
)
from test_full_audit_writes import FlashSession, _run_flash
from test_rescue_tools import (
    FakeDevice,
    FakeSess,
    _dual_boot_device,
    _execute,
    _factory_device,
    _misc,
    _preview,
    _seed_verified_backup,
)
from test_resume_compat import _legacy_script
from test_review_v130 import _fake_android
from test_rollback_old_plan import PROFILE_3, Device, Session, _flash
from test_second_audit import _Router

MIB = 1 << 20


def _with_reserved_bcab(base: bytes) -> bytes:
    """Return a structurally valid 32-byte BCAB with non-zero reserved/non-slot control bytes."""
    blk = bytearray(base)
    blk[9] = (blk[9] & 0x07) | 0x20  # keep nb_slot=2, set upper control bits
    blk[10] = 0x05
    blk[11] = 0x03
    blk[13] = (blk[13] & 0x01) | 0x04
    blk[15] = (blk[15] & 0x01) | 0x08
    blk[16:28] = bytes(range(1, 13))
    struct.pack_into("<I", blk, 28, zlib.crc32(blk[:28]) & 0xFFFFFFFF)
    return bytes(blk)


def _write_ztecfg_record(buf: bytearray, slot_idx: int, key: bytes, value: bytes) -> None:
    off = slot_idx * ZTECFG_RECORD_SIZE
    buf[off : off + ZTECFG_RECORD_SIZE] = b"\x00" * ZTECFG_RECORD_SIZE
    buf[off : off + len(ZTECFG_RECORD_HEAD)] = ZTECFG_RECORD_HEAD
    buf[off + 0x20 : off + 0x20 + len(key)] = key
    buf[off + 0x40 : off + 0x40 + len(ZTECFG_RECORD_SIG)] = ZTECFG_RECORD_SIG
    buf[off + 0x60 : off + 0x60 + len(value)] = value


def _rollback(plan_path: Path, dev: Device) -> dict[str, Any]:
    prev = fi.execute_rollback_a(plan_path)
    return fi.execute_rollback_a(
        plan_path,
        execute=True,
        expected_plan_sha256=prev["plan_sha256"],
        expected_rollback_sha256=prev["rollback_sha256"],
        active_session=Session(dev, plan_path.parent),
    )


# --------------------------------------------------------------------------------------------------
# 0) SSH keepalive on both connect_ssh success paths
# --------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("path_kind", ["direct", "auth_none", "no_keepalive_attr", "none_transport"])
def test_connect_ssh_enables_keepalive_on_both_success_paths(path_kind: str) -> None:
    import paramiko

    class _Key:
        def get_name(self) -> str:
            return "ssh-ed25519"

        def asbytes(self) -> bytes:
            return b"synthetic-host-key-bytes"

    key_obj = _Key()
    key_hex = hashlib.sha256(key_obj.asbytes()).hexdigest()
    keepalives: list[int] = []

    class _Transport:
        def is_active(self) -> bool:
            return True

        def get_remote_server_key(self) -> Any:
            return key_obj

        def auth_none(self, _u: str) -> None:
            return None

        def set_keepalive(self, interval: int) -> None:
            keepalives.append(interval)

    class _MinimalTransport:
        def is_active(self) -> bool:
            return True

        def get_remote_server_key(self) -> Any:
            return key_obj

        def auth_none(self, _u: str) -> None:
            return None

    class _FakeClient:
        def __init__(self) -> None:
            self._host_keys = MagicMock()
            self._policy = None
            if path_kind == "none_transport":
                self._tr = None
            elif path_kind == "no_keepalive_attr":
                self._tr = _MinimalTransport()
            else:
                self._tr = _Transport()

        def set_missing_host_key_policy(self, pol: Any) -> None:
            self._policy = pol

        def connect(self, host: str, **_kw: Any) -> None:
            self._policy.missing_host_key(self, host, key_obj)
            if path_kind == "auth_none":
                raise paramiko.AuthenticationException("empty pw needs auth_none")

        def get_transport(self) -> Any:
            return self._tr

        def close(self) -> None:
            pass

    with patch.object(paramiko, "SSHClient", _FakeClient):
        client = po.connect_ssh("192.168.77.1", passwords=("",), pinned_host_key=key_hex)
    assert client is not None
    if path_kind in ("direct", "auth_none"):
        assert keepalives == [15]
    else:
        assert keepalives == []


# --------------------------------------------------------------------------------------------------
# WP1 / P1-1: trimmed trustos_a backup (0x20000) vs 1 MiB GPT capacity vs 1 MiB staged image
# --------------------------------------------------------------------------------------------------
def test_rollback_trimmed_trustos_stock_staged_and_mixed(synthetic_env: dict[str, Path], tmp_path: Path) -> None:
    backup = synthetic_env["backup_dir"]
    # Truncate backup trustos_a to 0x20000 (as spd_dump trims signed images) while GPT remains 1 MiB.
    trimmed_tos = (backup / "trustos_a").read_bytes()[:0x20000]
    (backup / "trustos_a").write_bytes(trimmed_tos)
    for stale in ("SHA256SUMS.txt", "verification_report.json"):
        (backup / stale).unlink(missing_ok=True)
    verify_backup_dir(backup, require_complete_table=True)

    out = tmp_path / "build"
    plan_path, staged_dev = _flash(synthetic_env, out, PROFILE_3)
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    assert (backup / "trustos_a").stat().st_size == 0x20000
    assert plan["android_a_stage"]["trustos_a"]["size_bytes"] == MIB

    # 1. Pure staged (trustos_a = 1 MiB staged, init_boot_a = staged) -> must succeed.
    dev_staged = Device(backup)
    dev_staged.parts = dict(staged_dev.parts)
    res_staged = _rollback(plan_path, dev_staged)
    assert res_staged["status"] == "ROLLBACK_A_VERIFIED"
    assert parse_boot_control(dev_staged.parts["misc"])["suffix"] == "_a"

    # 2. Pure stock (trustos_a = 0x20000 stock + zero pad, init_boot_a = stock) -> must succeed.
    dev_stock = Device(backup)
    dev_stock.parts["misc"] = staged_dev.parts["misc"]
    res_stock = _rollback(plan_path, dev_stock)
    assert res_stock["status"] == "ROLLBACK_A_VERIFIED"
    assert parse_boot_control(dev_stock.parts["misc"])["suffix"] == "_a"

    # 3a. Mixed: stock trustos_a + staged init_boot_a -> must refuse with 0 writes.
    dev_mix1 = Device(backup)
    dev_mix1.parts["misc"] = staged_dev.parts["misc"]
    dev_mix1.parts["init_boot_a"] = staged_dev.parts["init_boot_a"]
    with pytest.raises(RuntimeError, match="does not match stock or completed stage"):
        _rollback(plan_path, dev_mix1)
    assert dev_mix1.writes == []

    # 3b. Mixed: staged trustos_a + stock init_boot_a -> must refuse with 0 writes.
    dev_mix2 = Device(backup)
    dev_mix2.parts["misc"] = staged_dev.parts["misc"]
    dev_mix2.parts["trustos_a"] = staged_dev.parts["trustos_a"]
    with pytest.raises(RuntimeError, match="does not match stock or completed stage"):
        _rollback(plan_path, dev_mix2)
    assert dev_mix2.writes == []

    # 4. Stage size exceeding GPT capacity on staged device -> must refuse with 0 writes.
    bad_plan_path = out / "flash_plan.json"
    bad_plan = json.loads(bad_plan_path.read_text(encoding="utf-8"))
    bad_plan["android_a_stage"]["trustos_a"]["size_bytes"] = MIB + 4096
    bad_plan_path.write_text(json.dumps(bad_plan), encoding="utf-8")
    dev_over = Device(backup)
    dev_over.parts = dict(staged_dev.parts)
    with pytest.raises(RuntimeError, match="Invalid rollback stage size"):
        _rollback(bad_plan_path, dev_over)
    assert dev_over.writes == []


# --------------------------------------------------------------------------------------------------
# WP1 / P1-2 & #3: shared _stage_matches, offline LegacyTimerResume once with original plan,
# damaged template allows stock but refuses staged & mixed
# --------------------------------------------------------------------------------------------------
def test_stage_matches_is_shared_from_flash_images() -> None:
    assert hasattr(fi, "_stage_matches")
    assert pa._stage_matches is fi._stage_matches


@pytest.mark.parametrize("variant", ["upgraded", "previous"])
def test_rollback_legacy_timer_upgrade_and_live_plan_identity_diff(
    monkeypatch: pytest.MonkeyPatch, synthetic_env: dict[str, Path], tmp_path: Path, variant: str
) -> None:
    backup = synthetic_env["backup_dir"]
    # Add a volatile ztecfg slot so an old unmasked plan has device_identity != hw_rb["device_identity"].
    raw_cfg = bytearray((backup / "ztecfg").read_bytes())
    slot = len(raw_cfg) - ZTECFG_RECORD_SIZE
    raw_cfg[slot:] = b"\x00" * ZTECFG_RECORD_SIZE
    for off, val in ((0, ZTECFG_RECORD_HEAD), (0x20, b"zte.sim.switch\x00"), (0x40, ZTECFG_RECORD_SIG), (0x60, b"1")):
        raw_cfg[slot + off : slot + off + len(val)] = val
    (backup / "ztecfg").write_bytes(raw_cfg)

    out = tmp_path / "build"
    with monkeypatch.context() as old:
        old.setattr(build_images, "_render_return_script", _legacy_script)
        plan_path, dev = _flash(synthetic_env, out, PROFILE_3)
        # Modify plan identity to unmasked style (like pre-v1.2.10) so live_plan != plan!
        plan = json.loads(plan_path.read_text(encoding="utf-8"))
        records = plan["device_identity"]["unit_identity_partitions"]
        records["ztecfg"] = {"size_bytes": len(raw_cfg), "sha256": sha256_bytes(bytes(raw_cfg))}
        plan["device_identity"]["unit_identity_sha256"] = compute_unit_identity_digest(records)["unit_identity_sha256"]
        plan_path.write_text(json.dumps(plan), encoding="utf-8")
        # Record verified flash receipts matching the original plan_sha256 on disk
        # (simulating a pre-v1.2.10 flash that already completed with this exact plan).
        plan_sha_orig = sha256_file(plan_path)
        run_dir = out / "flash-run"
        run_dir.mkdir(parents=True, exist_ok=True)
        for rec_name in ("flash_state.json", "flash_result.json"):
            write_json(run_dir / rec_name, {
                "status": "FLASH_AND_READBACK_VERIFIED",
                "plan_sha256": plan_sha_orig,
                "device_mutated": True,
                "reset_sent": True,
            })

    plan_disk = json.loads(plan_path.read_text(encoding="utf-8"))
    plan_sha = sha256_file(plan_path)
    assert plan_sha == plan_sha_orig
    # Pre-v1.2.10 plan has unmasked unit_identity_sha256 != hw_rb's masked unit_identity_sha256,
    # so live_plan != plan_disk. Also verify execute_rollback_a resolves legacy offline once with plan_disk.
    with monkeypatch.context() as prep:
        # Derive expected upgraded/previous images using the matching backup identity for test fixture setup.
        real_check = fi.validate_plan_safety
        # Compute legacy via plan with matched identity just to populate the simulated device.
        from inspect_backup import inspect_backup_dir
        hw_id = inspect_backup_dir(backup)["device_identity"]
        tmp_plan_p = tmp_path / "helper_build" / "flash_plan.json"
        tmp_plan_p.parent.mkdir(parents=True, exist_ok=True)
        tmp_plan = {**plan_disk, "out_dir": str(tmp_plan_p.parent), "device_identity": hw_id}
        tmp_plan_p.write_text(json.dumps(tmp_plan), encoding="utf-8")
        tmp_sha = sha256_file(tmp_plan_p)
        tmp_run = tmp_plan_p.parent / "flash-run"
        tmp_run.mkdir(parents=True, exist_ok=True)
        for rec_name in ("flash_state.json", "flash_result.json"):
            write_json(tmp_run / rec_name, {"status": "FLASH_AND_READBACK_VERIFIED", "plan_sha256": tmp_sha})
        legacy = real_check(tmp_plan, recorded_plan=(tmp_plan_p, tmp_sha))
    assert legacy is not None and legacy.init_boot is not None and legacy.previous_init_boot is not None

    # Simulate live device with upgraded (or 0aa48ab previous) init_boot_a AND Android having changed ztecfg value.
    chosen = legacy.init_boot if variant == "upgraded" else legacy.previous_init_boot
    dev.write("init_boot_a", chosen)
    dev.write("ztecfg", b"2", slot + 0x60)
    dev.writes.clear()

    # Spy on validate_plan_safety: must be called ONCE, offline BEFORE session.table(), with original plan_disk.
    events: list[str] = []
    real_validate = fi.validate_plan_safety

    def spy_validate(p: dict[str, Any], **kw: Any) -> Any:
        events.append("validate")
        assert p == plan_disk, "validate_plan_safety must receive original plan, not live_plan"
        return real_validate(p, **kw)

    class SpySession(Session):
        def table(self, name: str) -> list[tuple[str, int]]:
            events.append("session_table")
            return super().table(name)

    monkeypatch.setattr(fi, "validate_plan_safety", spy_validate)
    prev = fi.execute_rollback_a(plan_path)
    res = fi.execute_rollback_a(
        plan_path,
        execute=True,
        expected_plan_sha256=prev["plan_sha256"],
        expected_rollback_sha256=prev["rollback_sha256"],
        active_session=SpySession(dev, out),
    )
    assert res["status"] == "ROLLBACK_A_VERIFIED"
    assert dev.writes == ["misc"]
    assert parse_boot_control(dev.parts["misc"])["suffix"] == "_a"
    assert events == ["validate", "session_table"]


def test_rollback_damaged_template_allows_stock_refuses_staged_and_mixed(
    monkeypatch: pytest.MonkeyPatch, synthetic_env: dict[str, Path], tmp_path: Path
) -> None:
    backup = synthetic_env["backup_dir"]
    out = tmp_path / "build"
    plan_path, staged_dev = _flash(synthetic_env, out, PROFILE_3)

    # Corrupt template rendering so validate_plan_safety fails.
    monkeypatch.setattr(build_images, "_render_return_script", lambda *_a, **_k: b"corrupted-template")

    # 1. Pure stock -> rollback must still succeed!
    dev_stock = Device(backup)
    dev_stock.parts["misc"] = staged_dev.parts["misc"]
    res = _rollback(plan_path, dev_stock)
    assert res["status"] == "ROLLBACK_A_VERIFIED"
    assert parse_boot_control(dev_stock.parts["misc"])["suffix"] == "_a"

    # 2. Staged -> rollback must refuse with 0 writes!
    dev_staged = Device(backup)
    dev_staged.parts = dict(staged_dev.parts)
    with pytest.raises(ValueError, match="overlay script"):
        _rollback(plan_path, dev_staged)
    assert dev_staged.writes == []

    # 3. Mixed (stock trustos_a + staged init_boot_a) -> must refuse with 0 writes!
    dev_mix = Device(backup)
    dev_mix.parts["misc"] = staged_dev.parts["misc"]
    dev_mix.parts["init_boot_a"] = staged_dev.parts["init_boot_a"]
    with pytest.raises(RuntimeError, match="does not match stock or completed stage"):
        _rollback(plan_path, dev_mix)
    assert dev_mix.writes == []


# --------------------------------------------------------------------------------------------------
# WP1 / P1-3: backup as sole device identity anchor (appended volatile key + dual-mask live check)
# --------------------------------------------------------------------------------------------------
def test_rescue_appended_volatile_key_accepted_and_foreign_rejected_zero_writes(tmp_path: Path) -> None:
    # Build backup ztecfg with 2 volatile keys + 3 blank slots following them.
    cfg_bak = bytearray(b"UNIT-BASE-CFG!" * 2048)
    cfg_bak[: 6 * ZTECFG_RECORD_SIZE] = b"\x00" * (6 * ZTECFG_RECORD_SIZE)
    _write_ztecfg_record(cfg_bak, 0, ZTECFG_VOLATILE_KEYS[0], b"zh-CN")
    _write_ztecfg_record(cfg_bak, 1, ZTECFG_VOLATILE_KEYS[1], b"0")
    # Slots 2, 3, 4 are blank (all 0x00) at backup time.

    dev_bak = _factory_device()
    dev_bak.images["ztecfg"] = bytes(cfg_bak)
    dev_bak.images["persist"] = b"PERSIST-UNIT-A" * 512

    work = tmp_path / "sess" / "build"
    backup = tmp_path / "sess" / "backup"
    _seed_verified_backup(dev_bak, backup)

    # Live unit appends a 3rd volatile key into slot 2 (changing auto-detected mask!).
    cfg_live = bytearray(cfg_bak)
    _write_ztecfg_record(cfg_live, 2, ZTECFG_VOLATILE_KEYS[4], b"1")
    dev_live = _factory_device()
    dev_live.images["ztecfg"] = bytes(cfg_live)
    dev_live.images["persist"] = dev_bak.images["persist"]

    prev, _ = _preview(dev_live, work)
    # Also verify runtime value change between preview and execute is tolerated.
    _write_ztecfg_record(cfg_live, 2, ZTECFG_VOLATILE_KEYS[4], b"2")
    dev_live.images["ztecfg"] = bytes(cfg_live)
    dev_live.reads.clear()
    res, _ = _execute(dev_live, work, prev, target="a")
    assert res["status"] == "RESCUE_SLOT_VERIFIED"
    assert len(dev_live.writes) == 1
    # ztecfg must be read ONLY ONCE during execute (dual digest on the same read!).
    assert sum(1 for p, _ in dev_live.reads if p == "ztecfg") == 1

    # Foreign device #1: same persist, 3 volatile keys (different mask from backup), different non-volatile ztecfg.
    work_f1 = tmp_path / "f1" / "build"
    _seed_verified_backup(dev_bak, tmp_path / "f1" / "backup")
    cfg_foreign = bytearray(cfg_live)
    cfg_foreign[-1] ^= 0xFF
    dev_f1 = _factory_device()
    dev_f1.images["ztecfg"] = bytes(cfg_foreign)
    dev_f1.images["persist"] = dev_bak.images["persist"]
    prev_f1, _ = _preview(dev_f1, work_f1)
    with pytest.raises(RuntimeError, match="备份|backup"):
        _execute(dev_f1, work_f1, prev_f1, target="a")
    assert dev_f1.writes == []

    # Foreign device #2: different persist, 3 volatile keys -> refused offline with 0 reads & 0 writes.
    work_f2 = tmp_path / "f2" / "build"
    _seed_verified_backup(dev_bak, tmp_path / "f2" / "backup")
    dev_f2 = _factory_device()
    dev_f2.images["ztecfg"] = bytes(cfg_live)
    dev_f2.images["persist"] = b"PERSIST-UNIT-B" * 512
    prev_f2, _ = _preview(dev_f2, work_f2)
    dev_f2.reads.clear()
    with pytest.raises(ValueError, match="身份不一致"):
        _execute(dev_f2, work_f2, prev_f2, target="a")
    assert dev_f2.reads == [] and dev_f2.writes == []


def test_matches_openwrt_rescue_prefers_backup_manifest_and_accepts_preserved_bcab(
    synthetic_env: dict[str, Path], tmp_path: Path
) -> None:
    out = tmp_path / "build"
    plan_path, _ = _flash(synthetic_env, out, PROFILE_3)
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    run = out / "rescue-run"
    run.mkdir(parents=True, exist_ok=True)

    # OpenWrt permanent rescue block carrying preserved reserved bytes (P2-5).
    ow_perm_reserved = _with_reserved_bcab(build_slot_bcab_block("b", trial=False))
    assert ow_perm_reserved != build_slot_bcab_block("b", trial=False)

    # Simulate preview whose unit_identity differs from plan's (e.g. appended volatile ztecfg key),
    # while rescue_state.json records the exact matching backup_sha256sums_sha256.
    different_unit = {
        "ztecfg": {"size_bytes": MIB, "sha256": "1" * 64},
        "persist": {"size_bytes": MIB, "sha256": "2" * 64},
    }
    preview = {"schema": rt.RESCUE_PREVIEW_SCHEMA, "unit_identity": different_unit}
    prev_sha = rt._canonical_sha256(preview)
    write_json(run / "rescue_preview.json", {**preview, "preview_sha256": prev_sha})
    base_state = {
        "status": "RESCUE_SLOT_VERIFIED",
        "mode": "openwrt_permanent_no_empty_fallback",
        "target_slot": "b",
        "target_os": "openwrt",
        "bcab_sha256": sha256_bytes(ow_perm_reserved),
        "preview_sha256": prev_sha,
        "backup_sha256sums_sha256": plan["backup_sha256sums_sha256"],
    }
    write_json(run / "rescue_state.json", base_state)

    assert po._matches_openwrt_rescue(plan, "b", ow_perm_reserved) is True

    # Mismatched backup_sha256sums_sha256 must be rejected even if unit_identity matches.
    matching_preview = {"schema": rt.RESCUE_PREVIEW_SCHEMA, "unit_identity": plan["device_identity"]["unit_identity_partitions"]}
    matching_sha = rt._canonical_sha256(matching_preview)
    write_json(run / "rescue_preview.json", {**matching_preview, "preview_sha256": matching_sha})
    write_json(run / "rescue_state.json", {**base_state, "preview_sha256": matching_sha, "backup_sha256sums_sha256": "0" * 64})
    assert po._matches_openwrt_rescue(plan, "b", ow_perm_reserved) is False

    # Legacy rescue_state.json without backup_sha256sums_sha256 falls back to unit_identity comparison.
    legacy_state = {k: v for k, v in base_state.items() if k != "backup_sha256sums_sha256"}
    legacy_state["preview_sha256"] = matching_sha
    write_json(run / "rescue_state.json", legacy_state)
    assert po._matches_openwrt_rescue(plan, "b", ow_perm_reserved) is True

    # Structurally invalid BCAB (e.g. trial block instead of permanent no-fallback) must be rejected even if hashed in state.
    trial_blk = _with_reserved_bcab(build_slot_bcab_block("b", trial=True, tries=6))
    write_json(run / "rescue_state.json", {**base_state, "bcab_sha256": sha256_bytes(trial_blk), "preview_sha256": matching_sha})
    assert po._matches_openwrt_rescue(plan, "b", trial_blk) is False


# --------------------------------------------------------------------------------------------------
# WP1 / P2-5: compute_rescue_bcab preserves reserved bytes ONLY for OpenWrt; Android stays canonical
# --------------------------------------------------------------------------------------------------
def test_compute_rescue_bcab_preserves_reserved_only_for_openwrt(tmp_path: Path) -> None:
    dual = {
        "a": {"os": "android", "bootable": True, "reason": "ok"},
        "b": {"os": "openwrt", "bootable": True, "reason": "ok"},
    }
    zero_current = build_slot_bcab_block("b", trial=True, tries=6)
    reserved_current = _with_reserved_bcab(zero_current)
    corrupt_current = bytes([reserved_current[0] ^ 0xFF]) + reserved_current[1:]

    # 1. All-zero reserved bytes -> all 4 modes byte-for-byte identical to canonical.
    for slot, mode in (("b", "auto"), ("b", "permanent"), ("a", "permanent"), ("a", "trial")):
        canon, _ = rt.compute_rescue_bcab(slot, dual, mode=mode)
        with_zero, _ = rt.compute_rescue_bcab(slot, dual, mode=mode, current_bcab=zero_current)
        assert with_zero == canon

    # 2. Non-zero reserved bytes -> OpenWrt targets preserve bytes (9, 10, 11, 13, 15, 16..27).
    for mode in ("auto", "permanent"):
        ow_blk, _ = rt.compute_rescue_bcab("b", dual, mode=mode, current_bcab=reserved_current)
        assert parse_boot_control(b"\x00" * MISC_BC_OFFSET + ow_blk)["suffix"] == "_b"
        for idx in (9, 10, 11, 13, 15, *range(16, 28)):
            assert ow_blk[idx] == reserved_current[idx]
        # Corrupt current_bcab -> falls back to canonical.
        ow_corrupt, _ = rt.compute_rescue_bcab("b", dual, mode=mode, current_bcab=corrupt_current)
        assert ow_corrupt == rt.compute_rescue_bcab("b", dual, mode=mode)[0]

    # 3. Non-zero reserved bytes -> Android targets MUST stay exact canonical blocks.
    and_perm, _ = rt.compute_rescue_bcab("a", dual, mode="permanent", current_bcab=reserved_current)
    assert and_perm == build_slot_bcab_block("a", trial=False)
    and_trial, _ = rt.compute_rescue_bcab("a", dual, mode="trial", current_bcab=reserved_current)
    assert and_trial == build_android_trial_bcab_with_openwrt_fallback("a", "b", tries=3)

    # 4. End-to-end preview + execute on dual-boot device with reserved bytes in misc+2048.
    dev = _dual_boot_device()
    dev.images["misc"] = _misc(reserved_current)
    work = tmp_path / "build"
    prev, _ = _preview(dev, work)
    res_ow, _ = _execute(dev, work, prev, target="b", mode="permanent")
    assert res_ow["status"] == "RESCUE_SLOT_VERIFIED"
    written_ow = dev.writes[-1][2]
    for idx in (9, 10, 11, 13, 15, *range(16, 28)):
        assert written_ow[idx] == reserved_current[idx]

    prev2, _ = _preview(dev, work)
    res_and, _ = _execute(dev, work, prev2, target="a", mode="trial")
    assert res_and["status"] == "RESCUE_SLOT_VERIFIED"
    assert dev.writes[-1][2] == build_android_trial_bcab_with_openwrt_fallback("a", "b", tries=3)


# --------------------------------------------------------------------------------------------------
# WP1 / P2-6: require_android_fallback enforced in execute_rollback_a, NOT in BCAB primitives
# --------------------------------------------------------------------------------------------------
def test_p2_6_exhausted_android_backup_refused_in_rollback_without_breaking_primitives(
    synthetic_env: dict[str, Path], tmp_path: Path
) -> None:
    # Exhausted Android trial block (Android _a tries=0, successful=0, prio=15; OpenWrt _b = 0xFE).
    exhausted = bytearray(build_android_trial_bcab_with_openwrt_fallback("a", "b", tries=1))
    exhausted[12] = 15  # tries=0, successful=0
    struct.pack_into("<I", exhausted, 28, zlib.crc32(exhausted[:28]) & 0xFFFFFFFF)
    exhausted_b = bytes(exhausted)

    # Primitives and _expected_valid_bcabs must NOT raise on exhausted Android trial block!
    assert len(build_trial_bcab(exhausted_b, "b", tries=3)) == 32
    assert len(derive_expected_rollback_bcab(exhausted_b, "a")) == 32
    valid_set = po._expected_valid_bcabs("b", "a", base_bcabs=[exhausted_b])
    assert valid_set

    # Build a valid OpenWrt-active backup whose misc has OpenWrt permanent (_b=0xFF) and Android _a EXHAUSTED (_a=0x0F).
    # inspect_backup_dir accepts suffix=_b with preferred_slot=b when _b holds OpenWrt images, so execute_rollback_a
    # reaches derive_expected_rollback_bcab without failing in inspect_backup_dir — only require_android_fallback blocks it!
    out = tmp_path / "build"
    plan_path, dev = _flash(synthetic_env, out, PROFILE_3)
    backup = synthetic_env["backup_dir"]
    # Copy flashed OpenWrt slot _b images into backup so inspect_backup_dir recognizes OpenWrt on _b cleanly.
    for ow_part in ("boot_b", "vendor_boot_b", "init_boot_b", "fulldumpdb"):
        (backup / ow_part).write_bytes(dev.parts[ow_part])
    ow_perm_no_fallback = build_slot_bcab_block("b", trial=False)
    raw_misc = bytearray((backup / "misc").read_bytes())
    raw_misc[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] = ow_perm_no_fallback
    (backup / "misc").write_bytes(raw_misc)
    for stale in ("SHA256SUMS.txt", "verification_report.json"):
        (backup / stale).unlink(missing_ok=True)
    verify_backup_dir(backup, require_complete_table=True)

    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    plan["backup_sha256sums_sha256"] = sha256_file(backup / "SHA256SUMS.txt")
    # Set rollback block to what derive_expected_rollback_bcab(ow_perm_no_fallback, "a") silently returns (canonical _a).
    rb_file = Path(plan["rollback_file"])
    rb_file.write_bytes(derive_expected_rollback_bcab(ow_perm_no_fallback, "a"))
    plan_path.write_text(json.dumps(plan), encoding="utf-8")

    with pytest.raises(ValueError, match="missing bootable Android fallback"):
        fi.execute_rollback_a(plan_path, execute=False)
    with pytest.raises(ValueError, match="missing bootable Android fallback"):
        fi.execute_rollback_a(plan_path, execute=True, active_session=Session(dev, out))
    assert dev.writes == []


# --------------------------------------------------------------------------------------------------
# WP1 / P2-7: is_interrupted_write validates tail sectors beyond min(len(live), len(before))
# --------------------------------------------------------------------------------------------------
def test_is_interrupted_write_rejects_foreign_nonzero_tail_accepts_target_or_zero_tail() -> None:
    target = b"T" * (3 * MIB)
    before = b"B" * (2 * MIB)

    # All-zero tail, all-target tail, and sector-aligned mix of target & zero tail are valid.
    assert is_interrupted_write(before + b"\x00" * MIB, target, before) is True
    assert is_interrupted_write(target, target, before) is True
    mixed_tail = target[: 2 * MIB + 1024] + b"\x00" * (MIB - 1024)
    assert is_interrupted_write(mixed_tail, target, before) is True

    # Foreign non-zero byte in tail must be rejected!
    foreign_in_zero_tail = bytearray(before + b"\x00" * MIB)
    foreign_in_zero_tail[2 * MIB + 512 + 7] = ord("?")
    assert is_interrupted_write(bytes(foreign_in_zero_tail), target, before) is False

    # Half-sector mismatch in tail (first 256B target, next 256B zero inside same 512B sector) must be rejected!
    half_sector_tail = before + target[2 * MIB : 2 * MIB + 256] + b"\x00" * (MIB - 256)
    assert is_interrupted_write(half_sector_tail, target, before) is False

    # Non-512-aligned before length: clean tail passes, foreign byte in partial tail sector fails.
    t_small = b"T" * 2048
    b_unaligned = b"B" * 1000
    assert is_interrupted_write(b_unaligned + b"\x00" * 1048, t_small, b_unaligned) is True
    assert is_interrupted_write(t_small[:1024] + b"\x00" * 1024, t_small, b_unaligned) is True
    assert is_interrupted_write(b_unaligned + b"X" + b"\x00" * 1047, t_small, b_unaligned) is False


# --------------------------------------------------------------------------------------------------
# WP3 / P1-7: consuming once-mode fake device across fresh, Android resume, OpenWrt resume & permanent
# --------------------------------------------------------------------------------------------------
class _ConsumingUsbDevice:
    """Fake OpenWrt device that consumes scope=='once' on every boot."""

    def __init__(self, *, default_mode: str = "ncm") -> None:
        self.default_mode = default_mode
        self.net_current = default_mode
        self.net_next = default_mode
        self.net_scope = "permanent"
        self.net_policy_error = 0
        self.boot_num = 1
        self.cmds: list[str] = []

    @property
    def boot_id(self) -> str:
        return f"11111111-1111-4111-8111-{self.boot_num:012d}"

    def reboot(self) -> None:
        self.boot_num += 1
        self.net_current = self.net_next
        if self.net_scope == "once":
            self.net_next = self.default_mode
            self.net_scope = "permanent"

    def usb_get_json(self) -> str:
        return json.dumps({
            "ok": 1,
            "net_current": self.net_current,
            "net_next": self.net_next,
            "net_scope": self.net_scope,
            "net_policy_error": self.net_policy_error,
        })

    def handle_ssh(self, cmd: str) -> tuple[int, str, str] | None:
        self.cmds.append(cmd)
        if "/proc/sys/kernel/random/boot_id" in cmd and "board_id=%s" not in cmd:
            return 0, self.boot_id + "\n", ""
        if "board_id=%s" in cmd:
            return 0, f"board_id=6\nlinux_slot=b\nhost_hash=unit1\nusb_get={self.usb_get_json()}\n", ""
        if "device-usb get" in cmd:
            return 0, self.usb_get_json(), ""
        if "device-usb set-net" in cmd:
            parts = cmd.replace("'", "").split()
            idx = parts.index("set-net")
            mode, scope = parts[idx + 1], parts[idx + 2]
            self.net_next = mode
            self.net_scope = scope
            if scope == "permanent":
                self.default_mode = mode
            self.net_policy_error = 0
            return 0, "", ""
        if "reboot" in cmd:
            self.reboot()
            return 0, "", ""
        return None


def _setup_android_return_env(
    monkeypatch: pytest.MonkeyPatch,
    synthetic_env: dict[str, Path],
    tmp_path: Path,
    usb_dev: _ConsumingUsbDevice,
    *,
    start_pending_return: bool = False,
    fail_transition: bool = False,
) -> tuple[Path, Path]:
    out = tmp_path / "s" / "build"
    plan_path, _ = _flash(synthetic_env, out, PROFILE_3)
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    stage = plan["android_a_stage"]
    good = build_trial_bcab(build_slot_bcab_block("a"), "b", tries=6)
    (out / "known-good-b-bcab.bin").write_bytes(good)
    live_misc = {"bcab": good if start_pending_return else build_android_trial_bcab_with_openwrt_fallback("a", "b")}
    boot = {"id": "11111111-1111-4111-8111-111111111111", "done": stage["rollback_token"] if start_pending_return else ""}
    second = "22222222-2222-4222-8222-222222222222"
    if start_pending_return:
        (out / ".rollback_token_disarmed").write_text(stage["rollback_token"] + "\n", encoding="utf-8")
        write_json(out / "android_provision_state.json", {
            "profile": PROFILE_3,
            "plan_sha256": sha256_file(plan_path),
            "device_mutated": True,
            "status": "ANDROID_RETURN_PENDING",
            "return_boot_id": boot["id"],
            "openwrt_bcab_sha256": sha256_bytes(good),
        })
    fake_adb, fake_su = _fake_android(stage)

    def adb(exe: Path, args: list[str], **kw: Any) -> str:
        if args == ["reboot"]:
            boot["id"] = second
        if args[-1] == "/proc/sys/kernel/random/boot_id":
            return boot["id"]
        if "pm" in args:
            return "package:com.minikano.f50_sms uid:10123"
        return fake_adb(exe, args, **kw)

    def su(exe: Path, cmd: str, **kw: Any) -> str:
        if "/data/adb/switch-to-openwrt.sh" in cmd or "--reboot-only" in cmd:
            live_misc["bcab"] = good
            usb_dev.reboot()
            return "misc+2048 verified OK; rebooting to OpenWrt _b"
        if cmd == "cat /data/adb/f50pro-android-test-complete":
            return boot["done"]
        if "> /data/adb/f50pro-android-test-complete" in cmd:
            boot["done"] = stage["rollback_token"]
            return ""
        if "ss -tlnp" in cmd:
            return (
                'LISTEN 0 1 127.0.0.1:2333 *:* users:(("ufi",pid=43,fd=4))\n'
                'LISTEN 0 1 127.0.0.1:1146 *:* users:(("ttyd",pid=44,fd=5))'
            )
        if "ps -ef" in cmd:
            return (
                "u0 43 1 0 com.minikano.f50_sms\n"
                "root 44 1 0 ttyd --writable --port 1146 --interface lo /data/adb/ufi-ttyd-login.sh"
            )
        return fake_su(exe, cmd, **kw)

    def fake_ssh_run(_ssh: Any, cmd: str, *, check: bool = True, timeout: float = 60.0) -> tuple[int, str, str]:
        if fail_transition and "device-usb set-net" in cmd:
            return 1, "", "simulated set-net failure"
        handled = usb_dev.handle_ssh(cmd)
        if handled is not None:
            return handled
        return 0, "", ""

    def fake_wait(*_a: Any, **_k: Any) -> Any:
        return types.SimpleNamespace(close=lambda: None, get_transport=lambda: None, _f50pro_host_key="a" * 64)

    monkeypatch.setattr(pa, "resolve_tool", lambda *_: tmp_path / "adb")
    monkeypatch.setattr(pa, "_adb", adb)
    monkeypatch.setattr(pa, "_su", su)
    monkeypatch.setattr(pa, "_android_read_misc_state", lambda *a, **k: live_misc)
    monkeypatch.setattr(pa, "_android_write_bcab_verified", lambda *a, **k: {})
    monkeypatch.setattr(pa, "apply_slot_a_from_openwrt", lambda *a, **kw: {"status": "ok"})
    monkeypatch.setattr(pa, "wait_for_adb_slot_a", lambda *a, **kw: "_a")
    monkeypatch.setattr(pa, "verify_target_identity_with_runner", lambda *a, **kw: {})
    monkeypatch.setattr(pa, "wait_for_openwrt_ssh", fake_wait)
    monkeypatch.setattr(pa, "verify_openwrt_target_identity", lambda *a, **kw: {"verified": True})
    monkeypatch.setattr(pa.time, "sleep", lambda _: None)
    monkeypatch.setattr(po, "wait_for_openwrt_ssh", fake_wait)
    monkeypatch.setattr(po, "verify_openwrt_target_identity", lambda *a, **kw: {"verified": True})
    monkeypatch.setattr(po, "ssh_run", fake_ssh_run)
    monkeypatch.setattr(po.time, "sleep", lambda _: None)
    return plan_path, out


def test_wp3_once_usb_mode_consuming_fake_device_all_flows(
    monkeypatch: pytest.MonkeyPatch, synthetic_env: dict[str, Path], tmp_path: Path
) -> None:
    # --- Flow 1 & 3: Fresh OpenWrt provision -> OpenWrt resume -> Android return ---
    real_probe = po._probe_remote_identity_and_usb_mode
    dev = _ConsumingUsbDevice(default_mode="ncm")
    router = _Router(monkeypatch, tmp_path / "ow")
    monkeypatch.setattr(po, "_probe_remote_identity_and_usb_mode", real_probe)

    def router_ssh(_ssh: Any, cmd: str, *, check: bool = True, timeout: float = 60.0) -> tuple[int, str, str]:
        handled = dev.handle_ssh(cmd)
        if handled is not None:
            return handled
        return router._run(_ssh, cmd, check=check, timeout=timeout)

    monkeypatch.setattr(po, "ssh_run", router_ssh)
    res_ow1 = router.provision(reboot_after=True, usb_net_mode="rndis", usb_net_persist=False)
    assert res_ow1["final_usb_net_mode"] == "rndis" and res_ow1["usb_persistence_verified"] is False
    # After the final OpenWrt boot, once-mode was consumed so next boot will revert to ncm!
    assert dev.net_current == "rndis" and dev.net_next == "ncm"

    # OpenWrt resume while already in rndis (net_next=ncm): renews once 1 and ends in rndis.
    res_ow2 = router.provision(reboot_after=True, usb_net_mode="rndis", usb_net_persist=False)
    assert res_ow2["final_usb_net_mode"] == "rndis" and dev.net_current == "rndis" and dev.net_next == "ncm"
    assert not any("permanent" in c for c in dev.cmds if "device-usb set-net" in c)

    # Fresh Android flow returning to OpenWrt: return boot consumes default ncm -> return_and_verify switches once to rndis!
    plan_p1, out1 = _setup_android_return_env(monkeypatch, synthetic_env, tmp_path / "fresh", dev)
    monkeypatch.setattr(pa, "_probe_remote_identity_and_usb_mode", po._probe_remote_identity_and_usb_mode)
    res_a1 = pa.provision_android(
        plan_path=plan_p1, tools_dir=synthetic_env["tools_dir"], serial="S",
        expected_usb_net_mode="rndis", usb_net_persist=False,
    )
    assert res_a1["status"] == "ANDROID_PROVISIONED" and res_a1["returned_to_openwrt"] is True
    assert dev.net_current == "rndis"
    assert not any("permanent" in c for c in dev.cmds if "device-usb set-net" in c)

    # --- Flow 2: Resume inside Android (pending return) with consumed once-mode ---
    dev2 = _ConsumingUsbDevice(default_mode="ncm")
    plan_p2, out2 = _setup_android_return_env(monkeypatch, synthetic_env, tmp_path / "and_resume", dev2, start_pending_return=True)
    res_a2 = pa.provision_android(
        plan_path=plan_p2, tools_dir=synthetic_env["tools_dir"], serial="S",
        expected_usb_net_mode="rndis", usb_net_persist=False,
    )
    assert res_a2["status"] == "ANDROID_PROVISIONED" and res_a2["resumed_openwrt_return"] is True
    assert dev2.net_current == "rndis"
    assert not any("permanent" in c for c in dev2.cmds if "device-usb set-net" in c)

    # --- Failure during return_and_verify transition keeps ANDROID_RETURN_PENDING ---
    dev_fail = _ConsumingUsbDevice(default_mode="ncm")
    plan_pf, outf = _setup_android_return_env(
        monkeypatch, synthetic_env, tmp_path / "fail_ret", dev_fail, start_pending_return=True, fail_transition=True,
    )
    with pytest.raises(RuntimeError, match="USB mode config command failed"):
        pa.provision_android(
            plan_path=plan_pf, tools_dir=synthetic_env["tools_dir"], serial="S",
            expected_usb_net_mode="rndis", usb_net_persist=False,
        )
    assert json.loads((outf / "android_provision_state.json").read_text(encoding="utf-8"))["status"] == "ANDROID_RETURN_PENDING"
    assert not (outf / "android_provision_report.json").exists()

    # --- Unknown mode on return still errors without attempting transition ---
    dev_unk = _ConsumingUsbDevice(default_mode="ncm")
    dev_unk.net_current = "unknown"
    dev_unk.net_next = "unknown"
    plan_pu, outu = _setup_android_return_env(monkeypatch, synthetic_env, tmp_path / "unk_ret", dev_unk, start_pending_return=True)
    with pytest.raises(RuntimeError, match="Cannot verify USB network mode"):
        pa.provision_android(
            plan_path=plan_pu, tools_dir=synthetic_env["tools_dir"], serial="S",
            expected_usb_net_mode="rndis", usb_net_persist=False,
        )
    assert not any("device-usb set-net" in c for c in dev_unk.cmds)
    assert json.loads((outu / "android_provision_state.json").read_text(encoding="utf-8"))["status"] == "ANDROID_RETURN_PENDING"

    # --- Flow 4: Permanent mode survives Android return without re-switching; mismatch refuses ---
    dev_perm = _ConsumingUsbDevice(default_mode="rndis")
    plan_pp, _ = _setup_android_return_env(monkeypatch, synthetic_env, tmp_path / "perm_ok", dev_perm, start_pending_return=True)
    res_perm = pa.provision_android(
        plan_path=plan_pp, tools_dir=synthetic_env["tools_dir"], serial="S",
        expected_usb_net_mode="rndis", usb_net_persist=True,
    )
    assert res_perm["status"] == "ANDROID_PROVISIONED"
    assert not any("device-usb set-net" in c for c in dev_perm.cmds)

    dev_perm_bad = _ConsumingUsbDevice(default_mode="ncm")
    plan_pb, outb = _setup_android_return_env(monkeypatch, synthetic_env, tmp_path / "perm_bad", dev_perm_bad, start_pending_return=True)
    with pytest.raises(RuntimeError, match="Cannot verify USB network mode"):
        pa.provision_android(
            plan_path=plan_pb, tools_dir=synthetic_env["tools_dir"], serial="S",
            expected_usb_net_mode="rndis", usb_net_persist=True,
        )
    assert not any("device-usb set-net" in c for c in dev_perm_bad.cmds)
    assert json.loads((outb / "android_provision_state.json").read_text(encoding="utf-8"))["status"] == "ANDROID_RETURN_PENDING"


# --------------------------------------------------------------------------------------------------
# WP3 / P2-12: net_policy_error recorded in probe and triggers once 1 renewal before final reboot
# --------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("policy_err,expect_renew", [(1, True), (0, False)])
def test_p2_12_usb_net_policy_error_triggers_once_renewal(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, policy_err: int, expect_renew: bool
) -> None:
    probe = po._probe_remote_identity_and_usb_mode
    router = _Router(monkeypatch, tmp_path)
    monkeypatch.setattr(po, "_probe_remote_identity_and_usb_mode", probe)
    before_reply = (
        f'usb_get={{"net_current":"rndis","net_policy_error":{policy_err}}}'
        if policy_err
        else 'usb_get={"net_current":"rndis"}'
    )
    after_reply = 'usb_get={"net_current":"rndis"}'

    def ssh(transport: Any, cmd: str, **kw: Any) -> tuple[int, str, str]:
        if "board_id=%s" in cmd:
            reply = after_reply if router.boot else before_reply
            return 0, f"board_id=6\nlinux_slot=b\nhost_hash=same\n{reply}\n", ""
        return router._run(transport, cmd, **kw)

    monkeypatch.setattr(po, "ssh_run", ssh)
    probed = probe(None)
    if policy_err:
        assert probed.get("usb_net_policy_error") is True
    else:
        assert not probed.get("usb_net_policy_error")

    res = router.provision(reboot_after=True, usb_net_mode="rndis", usb_net_persist=False)
    assert res["status"] == "OPENWRT_PROVISIONED"
    set_cmds = [c for c in router.log if "device-usb set-net" in c]
    if expect_renew:
        assert len(set_cmds) == 1 and "set-net 'rndis' once 1" in set_cmds[0]
    else:
        assert set_cmds == []


# --------------------------------------------------------------------------------------------------
# WP3 / P2-13: reconnected reset after USB mode transition establishes new SSH connection
# --------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("post_drops", [1, 2])
def test_p2_13_reconnected_reset_after_usb_mode_transition(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, post_drops: int
) -> None:
    router = _Router(monkeypatch, tmp_path, usb="ncm")
    pin = "b" * 64
    router.BOOTS = (
        "11111111-1111-4111-8111-111111111111",
        "22222222-2222-4222-8222-222222222222",
    )

    def wait_with_pin(*_a: Any, **kw: Any) -> Any:
        router.waits.append(kw)
        return types.SimpleNamespace(
            _f50pro_auth_password=router.password,
            _f50pro_host_key=pin,
            close=lambda: None,
            get_transport=lambda: None,
        )

    monkeypatch.setattr(po, "wait_for_openwrt_ssh", wait_with_pin)

    # First drop during wifi reload -> triggers reconnect_once() (reconnected=True).
    wifi_dropped = {"done": False}
    post_misc_calls = {"n": 0}
    in_post_transition = {"yes": False}

    def fake_transition(ssh: Any, **_kw: Any) -> tuple[Any, dict[str, Any]]:
        router.usb = "rndis"
        router.boot = 1
        router.still_going_down = 0
        in_post_transition["yes"] = True
        new_ssh = wait_with_pin()
        return new_ssh, {"reconnected": True, "device_rebooted": True, "post_usb_mode": "rndis"}

    monkeypatch.setattr(po, "_apply_usb_net_mode_transition", fake_transition)

    def run_with_drops(ssh: Any, cmd: str, *, check: bool = True, timeout: float = 60.0) -> tuple[int, str, str]:
        if "wifi reload" in cmd and not wifi_dropped["done"]:
            wifi_dropped["done"] = True
            raise OSError("wifi reload dropped link")
        if "echo wifi_reloaded" in cmd:
            return 0, "wifi_reloaded\n", ""
        if in_post_transition["yes"] and "MISC_BCAB=" in cmd:
            post_misc_calls["n"] += 1
            # Call #1: pre-read drop (recovers via reconnect_once after reset).
            # Call #2: pre-read retry succeeds.
            # Call #3: post-read drop (second drop on same post-transition connection -> must stop!).
            if post_misc_calls["n"] == 1 or (post_drops == 2 and post_misc_calls["n"] == 3):
                raise OSError(f"post-transition drop on misc call #{post_misc_calls['n']}")
        return router._run(ssh, cmd, check=check, timeout=timeout)

    monkeypatch.setattr(po, "ssh_run", run_with_drops)

    if post_drops == 1:
        res = router.provision(reboot_after=False, usb_net_mode="rndis", usb_net_persist=False)
        assert res["status"] == "OPENWRT_PROVISIONED"
    else:
        with pytest.raises(RuntimeError, match="再次中断"):
            router.provision(reboot_after=False, usb_net_mode="rndis", usb_net_persist=False)


# --------------------------------------------------------------------------------------------------
# WP3 / P2-14: plan_path always computes plan_sha256 and rejects mismatch with expected_plan
# --------------------------------------------------------------------------------------------------
def test_p2_14_plan_path_always_hashes_and_rejects_mismatched_expected_plan(
    monkeypatch: pytest.MonkeyPatch, synthetic_env: dict[str, Path], tmp_path: Path
) -> None:
    out = tmp_path / "build"
    plan_path, _ = _flash(synthetic_env, out, PROFILE_3)
    plan_obj = json.loads(plan_path.read_text(encoding="utf-8"))
    expected_sha = sha256_file(plan_path)

    # 1. Mismatched expected_plan + plan_path (same profile, different content) must fail BEFORE connecting to SSH.
    monkeypatch.setattr(po, "wait_for_openwrt_ssh", lambda *_a, **_k: pytest.fail("must not connect SSH on plan mismatch"))
    monkeypatch.setenv("F50PRO_PATCH_PUBKEY_HEX", "11" * 32)
    mismatched = {**plan_obj, "openwrt_slot": "a"}
    with pytest.raises(ValueError, match="mismatch"):
        po.provision_openwrt(
            profile_id=PROFILE_3,
            plan_path=plan_path,
            expected_plan=mismatched,
            isolate_host=False,
        )

    # 2. Matching expected_plan + plan_path must still compute and return plan_sha256!
    router = _Router(monkeypatch, out)
    monkeypatch.setattr(po, "verify_openwrt_target_identity", lambda *_a, **_k: {"verified": True})
    monkeypatch.setattr(po, "_commit_openwrt_next_boot_verified", lambda *_a, **_k: build_slot_bcab_block("b", trial=True, tries=6))
    res = po.provision_openwrt(
        profile_id=PROFILE_3,
        out_dir=out,
        plan_path=plan_path,
        expected_plan=plan_obj,
        isolate_host=False,
        reboot_after=False,
    )
    assert res["status"] == "OPENWRT_PROVISIONED"
    assert res["plan_sha256"] == expected_sha
