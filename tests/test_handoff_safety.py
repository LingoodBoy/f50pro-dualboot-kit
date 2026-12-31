"""Independent 1e9f316 counterexamples. All I/O is simulated."""
import json
import shutil
import struct
import zlib
from unittest.mock import MagicMock

import pytest

import brom_backup as bb
import common as co
import flash_images as fi
import rescue_tools as rt
from test_full_audit_writes import Device, FlashSession, PROFILE_1, PROFILE_2, PROFILE_3, _flash, _run_flash
from test_non_fresh_and_slots import _stage_reverse_stock_b_backup
from test_rescue_tools import ANDROID, SUPER_A_ONLY, SUPER_B_ONLY, FakeSess, _make_device, _preview


def changed(misc, edits):
    buf = bytearray(misc)
    for pos, value in edits.items():
        buf[2048 + pos] = value
    struct.pack_into("<I", buf, 2076, zlib.crc32(buf[2048:2076]))
    return bytes(buf)


@pytest.mark.parametrize("slot", ["a", "b"])
def test_s1_no_reset_to_empty_super_on_read_or_refusal(tmp_path, slot):
    other = co.opposite_slot(slot)
    dev = _make_device(a=ANDROID, b=ANDROID, super_parts=SUPER_A_ONLY if slot == "a" else SUPER_B_ONLY,
                       ext4=False, bcab=co.build_slot_bcab_block(other, trial=True, tries=3))
    preview, session = _preview(dev, tmp_path)
    assert not preview["reset_sent"] and session.closed_reboot is False
    target = next(t for t in preview["targets"] if t["slot"] == slot)
    dev.images[f"boot_{slot}"] = bytes(4096)
    sess = FakeSess(dev)
    with pytest.raises(RuntimeError):
        rt.execute_rescue_slot(tmp_path, target=slot, execute=True, active_session=sess,
                               expected_preview_sha256=preview["preview_sha256"],
                               expected_bcab_sha256=target["bcab_sha256"])
    assert not dev.writes and sess.closed_reboot is False


@pytest.mark.parametrize("profile", [PROFILE_1, PROFILE_2])
@pytest.mark.parametrize("when", ["backup", "live"])
def test_s2_exhaustion_blocks_ordinary_flash(synthetic_env, tmp_path, profile, when):
    backup = synthetic_env["backup_dir"]
    misc = backup / "misc"
    exhausted = changed(misc.read_bytes(), {12: 15, 14: 14})
    misc.write_bytes(exhausted if when == "backup" else changed(exhausted, {12: 31}))
    if when == "backup":
        with pytest.raises(ValueError, match="bootable"):
            _flash(synthetic_env, tmp_path / "build", profile)
        return
    path, _ = _flash(synthetic_env, tmp_path / "build", profile)
    dev = Device(backup)
    dev.parts["misc"] = exhausted
    sess = FlashSession(dev, path.parent)
    with pytest.raises(RuntimeError, match="bootable"):
        _run_flash(path, sess)
    assert not dev.writes and sess.closed_reboot is False


def test_s2_recheck_before_reset(synthetic_env, tmp_path):
    path, dev = _flash(synthetic_env, tmp_path / "build", PROFILE_1)

    class LostSlot(FlashSession):
        def read_part(self, part, size, name):
            data = super().read_part(part, size, name)
            if part == "misc":
                dev.parts["misc"] = changed(data, {12: 15, 14: 14})
            return data

    sess = LostSlot(dev, path.parent)
    with pytest.raises(RuntimeError, match="bootable"):
        _run_flash(path, sess)
    assert not dev.writes and sess.closed_reboot is False


def rollback(path, sess, **kw):
    pre = fi.execute_rollback_a(path)
    return fi.execute_rollback_a(path, active_session=sess, execute=True,
                                 expected_plan_sha256=pre["plan_sha256"],
                                 expected_rollback_sha256=pre["rollback_sha256"], **kw)


@pytest.mark.parametrize("slot", ["a", "b"])
def test_s3_s4_rollback_rechecks_both_slots_and_target(synthetic_env, tmp_path, slot):
    if slot == "b":
        _stage_reverse_stock_b_backup(synthetic_env["backup_dir"], synthetic_env["tools_dir"])
    path, dev = _flash(synthetic_env, tmp_path / "build", PROFILE_2)
    idx = 15 if slot == "a" else 13
    for part, flag in (("misc", 1), ("misc", 128), ("boot_" + slot, 0), ("init_boot_" + slot, 0),
                       ("trustos_" + slot, 0), ("super", 0)):
        before = dev.parts[part]
        dev.parts[part] = changed(before, {idx: flag}) if flag else bytes(len(before))
        sess = FlashSession(dev, path.parent)
        with pytest.raises(RuntimeError, match="rollback|Rollback"):
            rollback(path, sess, allow_unexpected_misc=True)
        assert not dev.writes and sess.closed_reboot is False
        dev.parts[part] = before
    assert rollback(path, FlashSession(dev, path.parent))["reset_sent"]
    assert dev.writes == ["misc"] and co.preferred_slot(co.parse_boot_control(dev.parts["misc"])) == slot


@pytest.mark.parametrize("pending", [True, False])
def test_s5_header_is_not_a_receipt(synthetic_env, tmp_path, pending):
    path, dev = _flash(synthetic_env, tmp_path / "build", PROFILE_2)
    run = path.parent / "flash-run"
    run.mkdir(exist_ok=True)
    if pending:
        co.write_json(run / "unfinished_partitions.json", {"partitions": ["fulldumpdb"]})
    block = bytearray(dev.parts["fulldumpdb"])
    block[32] ^= 1
    block[4096:] = bytes(len(block) - 4096)
    dev.parts["fulldumpdb"] = bytes(block)
    session = FlashSession(dev, path.parent)
    with pytest.raises(RuntimeError, match="fulldumpdb"):
        _run_flash(path, session)
    assert not dev.writes and session.closed_reboot is False
    assert ("fulldumpdb" in co.unfinished_partitions(run)) == pending


def test_s5_only_bounded_drift_after_real_readback(synthetic_env, tmp_path):
    path, installed = _flash(synthetic_env, tmp_path / "build", PROFILE_2)
    dev = Device(synthetic_env["backup_dir"])
    _run_flash(path, FlashSession(dev, path.parent))
    assert "fulldumpdb" in dev.writes
    dev.writes.clear()
    run = path.parent / "flash-run"
    image = bytearray(installed.parts["fulldumpdb"])
    struct.pack_into("<H", image, 0x434, 1)
    dev.parts["fulldumpdb"] = bytes(image)
    for _ in range(2):
        result = _run_flash(path, FlashSession(dev, path.parent))
        assert result["results"]["fulldumpdb"]["method"] == "already_verified_post_boot_drift"
    assert not dev.writes
    state = run / "flash_state.json"
    original = state.read_bytes()
    for key in ("plan", "unit", "digest", "payload", "pending"):
        doc = json.loads(original)
        if key == "plan":
            doc["plan_sha256"] = "0" * 64
        elif key == "unit":
            doc["device_identity_verified"]["unit_identity_sha256"] = "0" * 64
        elif key == "digest":
            item = next(r for r in doc["verified_partitions"] if r["partition"] == "fulldumpdb")
            item["original_verified_sha256"] = "0" * 64
        elif key == "payload":
            image[4096] ^= 1
        else:
            co.write_json(run / "unfinished_partitions.json", {"partitions": ["fulldumpdb"]})
        dev.parts["fulldumpdb"] = bytes(image)
        co.write_json(state, doc)
        session = FlashSession(dev, path.parent)
        with pytest.raises(RuntimeError, match="fulldumpdb"):
            _run_flash(path, session)
        assert not dev.writes and session.closed_reboot is False
        if key == "payload":
            image[4096] ^= 1
    assert "fulldumpdb" in co.unfinished_partitions(run)


def test_s4_full_stage_digest_is_required_for_rollback(synthetic_env, tmp_path):
    path, dev = _flash(synthetic_env, tmp_path / "build", PROFILE_3)
    original = dev.parts["init_boot_a"]
    dev.parts["init_boot_a"] = original[:4096] + bytes(len(original) - 4096)
    sess = FlashSession(dev, path.parent)
    with pytest.raises(RuntimeError, match="rollback"):
        rollback(path, sess)
    assert not dev.writes and sess.closed_reboot is False
    dev.parts["init_boot_a"] = original
    assert rollback(path, FlashSession(dev, path.parent))["reset_sent"]
    assert dev.writes == ["misc"]


@pytest.mark.usefixtures("bootable_stock")
@pytest.mark.parametrize("standalone,broken", [(False, True), (True, True), (True, False)])
def test_s6_reset_only_after_backup_acceptance(synthetic_env, tmp_path, monkeypatch, standalone, broken):
    dest = tmp_path / "copy"
    sess = MagicMock(launch_meta={"mode": "mock"})
    sess._reset_written = True

    def read(cmd):
        if cmd == ["r", "all"]:
            shutil.copytree(synthetic_env["backup_dir"], dest, dirs_exist_ok=True)
            (dest / "SHA256SUMS.txt").unlink(missing_ok=True)
            if broken:
                data = bytearray((dest / "misc").read_bytes())
                data[2076] ^= 1
                (dest / "misc").write_bytes(data)

    sess.send_line.side_effect = read
    monkeypatch.setattr(bb, "resolve_tool", lambda *a, **k: tmp_path / "unused")
    monkeypatch.setattr(bb, "open_sprd4_session", lambda *a, **k: (sess, {"method": "mock"}))
    monkeypatch.setattr(bb, "build_spd_invocation", lambda *a, **k: pytest.fail("bypassed interactive acceptance"))
    monkeypatch.setattr(bb.subprocess, "Popen", lambda *a, **k: pytest.fail("no external commands"))

    def run():
        options = dict(tools_dir=synthetic_env["tools_dir"], authorize_device_reboot=True)
        if standalone:
            return bb.run_brom_backup(dest, **options)
        return bb.run_brom_backup_session(dest, tmp_path / "run", **options)
    if broken:
        with pytest.raises(ValueError, match="CRC"):
            run()
    else:
        assert run()["checks_passed"]
    sess.close.assert_called_once_with(reboot=not broken)


def test_s7_normal_reserved_bits_round_trip():
    misc = changed(bytes(2048) + co.build_slot_bcab_block("a"), {9: 0x82, 15: 0x80, 19: 0x71})
    trial = co.build_trial_bcab(misc[2048:], "b")
    co.validate_openwrt_bcab(trial, "b")
    assert (trial[9], trial[15], trial[19]) == (0x82, 0x80, 0x71)


@pytest.mark.parametrize("edits", [{8: 0}, {9: 1}])
def test_s7_unsupported_control_is_not_repaired_by_flash_or_override(synthetic_env, tmp_path, edits):
    path, dev = _flash(synthetic_env, tmp_path / "build", PROFILE_2)
    dev.parts["misc"] = changed(dev.parts["misc"], edits)
    for attempt in (_run_flash, lambda p, s: rollback(p, s, allow_unexpected_misc=True)):
        session = FlashSession(dev, path.parent)
        with pytest.raises((ValueError, RuntimeError), match="BCAB version or slot count"):
            attempt(path, session)
        assert not dev.writes and session.closed_reboot is False
    backup = synthetic_env["backup_dir"] / "misc"
    backup.write_bytes(changed(backup.read_bytes(), edits))
    with pytest.raises(ValueError, match="BCAB version or slot count"):
        _flash(synthetic_env, tmp_path / "invalid", PROFILE_2)


@pytest.mark.parametrize("log,report", [
    ("rescue readback safety check failed", None),
    ("precheck_misc_slot", {"device_mutated": False, "reset_sent": False}),
    ("0x8b wrong mode", None),
    ("0x8b wrong mode", {"safe_abort_reboot": False, "device_mutated": False}),
    ("find port failed", {"safe_abort_reboot": False, "device_mutated": False}),
    ("rollback_failure_report.json", {"device_mutated": True}),
])
def test_s8_keep_power_on_unknown_boot(log, report):
    from gui.diagnostics import diagnose_failure
    advice = diagnose_failure(log, failure_report=report)
    assert "保持供电" in str(advice["steps"])
    assert not any(k in str(advice) for k in ("断电", "拔掉", "原系统完整"))
