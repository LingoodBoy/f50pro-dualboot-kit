"""Offline profiles, confirmation and interruption tests. No transport processes."""
from __future__ import annotations

import hashlib
from pathlib import Path
from types import SimpleNamespace

import pytest

import brom_backup as bb
import repartition_tools as rp
from test_repartition_tools import CAP_32G_MIB, CAP_64G_MIB, FakeFDL2, _check_userdata_io, _real_f50_rows, make_backup


@pytest.mark.parametrize("capacity", [CAP_32G_MIB, CAP_64G_MIB])
@pytest.mark.parametrize("size", range(2, 25))
def test_each_integer_size(capacity, size):
    rows = _real_f50_rows()
    super_size = 3088 if size == 2 else 4032
    free = capacity - sum(n for p, n in rows if p not in {"super", "fulldumpdb", "userdata"}) - size*1024 - super_size
    if free < 8192:
        with pytest.raises(ValueError, match="存储空间不足"):
            rp.preview_rows(rows, capacity, str(size), super_size)
    else:
        rows_out = rp.preview_rows(rows, capacity, str(size), super_size)
        assert len(rows_out) == 83
        assert [r["partition"] for r in rows_out] == [p for p, _ in rows]
        assert all(r["after_mib"] == r["before_mib"] and not r["moves"] for r in rows_out[:53])
        assert sum(r["before_mib"] for r in rows_out) == sum(r["after_mib"] for r in rows_out) == capacity
        assert rows_out[-1]["after_mib"] == free


@pytest.mark.parametrize("arg", ["", "1", "25", "8.0", "3.5", "8 GiB", "-2", "auto", "02", True, None])
def test_size_is_explicit(arg):
    with pytest.raises(ValueError):
        rp.size_arg(arg)


def test_64gb_stock_and_keep():
    rows = _real_f50_rows(4032, 8192)
    keep = rp.preview_rows(rows, 59645, "keep", 4032)
    assert keep[-1]["after_mib"] == 45301
    assert all(not x["moves"] and x["before_mib"] == x["after_mib"] for x in keep)
    stock = rp.preview_rows(rows, 59645, "stock", 3088)
    assert stock[-1]["after_mib"] == 52389
    assert {x["partition"] for x in stock if x["before_mib"] != x["after_mib"]} == {"super", "fulldumpdb", "userdata"}


@pytest.mark.parametrize("profile", ["1-android-ufi", "2-dual-stock-openwrt", "unknown"])
def test_wrong_profile(profile):
    assert rp.request(SimpleNamespace(profile=profile)) == "keep"
    with pytest.raises(ValueError, match="方案 3"):
        rp.request(SimpleNamespace(profile=profile, openwrt_size="8"))


@pytest.mark.parametrize("verb", ["w", "e", "w_force", "wof", "repartition"])
@pytest.mark.parametrize("name", ["super", "userdata"])
def test_transport_cannot_touch_protected_partitions(verb, name):
    session = object.__new__(bb.SpdSession)
    with pytest.raises(ValueError, match="Protected"):
        session.send_line([verb, name, "unused"])
    with pytest.raises(ValueError):
        bb.erase_partition_fenced(session, name)


def test_unmeasured_backup_refused(tmp_path, synthetic_env):
    b = make_backup(tmp_path / "bak", synthetic_env)
    with pytest.raises(ValueError, match="容量"):
        rp.plan_repartition(b, tmp_path / "out", size="8")
    assert not (tmp_path / "out/repartition-run/pre_partition_table.xml").exists()




def test_kit_choices_and_gui_gate():
    from gui.flasher_app import _repartition_cli_args, _size_choice, _partition_approval
    from kit import build_parser
    parser = build_parser()
    cfg = dict(profile=rp.PROFILE, openwrt_size="8")
    part = dict(plan_sha256="c"*64, size="8", userdata_will_be_erased=True, partition_table=[{}])
    for command in ("plan", "auto"):
        assert parser.parse_args([command, "--profile", rp.PROFILE]).openwrt_size == "keep"
        for size in ("keep", "stock", "4", "8", "12", "16", "2", "17", "24"):
            args = parser.parse_args([command, "--profile", rp.PROFILE, "--openwrt-size", size])
            assert rp.request(args) == size
    assert _size_choice("2-dual-stock-openwrt", "8 GiB", "9") == "keep"
    assert _size_choice(rp.PROFILE, "自定义", "17") == "17"
    assert _repartition_cli_args(cfg) == ["--openwrt-size", "8"]
    with pytest.raises(ValueError):
        _partition_approval(cfg, {})
    with pytest.raises(ValueError):
        _repartition_cli_args(cfg, {"openwrt_size": "8", "partition": part})
    ap = {"openwrt_size": "8", "partition": _partition_approval(cfg, {"repartition":part})}
    argv = _repartition_cli_args(cfg, ap, confirmed=True)
    accepted = parser.parse_args(["auto", "--profile", rp.PROFILE, *argv])
    rp.require_approval(accepted, part)
    with pytest.raises(ValueError):
        _repartition_cli_args({**cfg, "openwrt_size":"12"}, ap, confirmed=True)


def test_confirmation_identity_capacity_and_resume_refusals(tmp_path, synthetic_env):
    from test_repartition_tools import _intent, _scale

    backup = make_backup(tmp_path / "verified", synthetic_env)
    out = tmp_path / "out"
    dev = FakeFDL2(backup, tmp_path / "fdl", total_mib=126)
    with _scale():
        args, flash = _intent(backup, out)
        for k, bad in [("accept_android_reset", False), ("confirm_android_reset","确认"), ("expected_repartition_plan_sha256","a"*64),
                       ("profile","2-dual-stock-openwrt"), ("allow_dirty_target", True), ("reuse_backup", False)]:
            reject = SimpleNamespace(**{**vars(args), k:bad})
            with pytest.raises(ValueError):
                rp.execute_repartition(dev, backup, out, reject, flash)
            assert dev.commands == []
        for name in ("persist", "ztecfg", "vendor_boot_a", "super"):
            dev.parts[name][7] ^= 1
            with pytest.raises((ValueError, RuntimeError)):
                rp.execute_repartition(dev, backup, out, args, flash)
            dev.parts[name][7] ^= 1
        dev.total_mib += 1
        with pytest.raises(RuntimeError, match="容量"):
            rp.execute_repartition(dev, backup, out, args, flash)
        dev.total_mib -= 1
        dev.rows = rp._read_partition_rows(Path(flash["backup_dir"]) / "partition_list.xml")
        with pytest.raises(ValueError, match="续跑记录"):
            rp.execute_repartition(dev, backup, out, args, flash)
        dev.rows[0], dev.rows[1] = dev.rows[1], dev.rows[0]
        with pytest.raises((ValueError, RuntimeError)):
            rp.execute_repartition(dev, backup, out, args, flash)
        assert dev.repartition_calls == 0 and not dev.writes and not dev.erased and not dev.closed


@pytest.mark.parametrize("phase", ["write_userdata", "verified_userdata"])
def test_userdata_resume_verifies_only_zero_header(tmp_path, synthetic_env, monkeypatch, phase):
    from test_repartition_tools import MIB, _intent, _scale

    backup = make_backup(tmp_path / "original", synthetic_env)
    out = tmp_path / "build"
    dev = FakeFDL2(backup, tmp_path / "dev", total_mib=126)
    save = rp.write_json

    def interrupt(path, state):
        save(path, state)
        if state.get("phase") == phase:
            raise InterruptedError(phase)

    with _scale():
        args, flash = _intent(backup, out)
        with monkeypatch.context() as cut:
            cut.setattr(rp, "write_json", interrupt)
            with pytest.raises(InterruptedError, match=phase):
                rp.execute_repartition(dev, backup, out, args, flash)
        verified = phase == "verified_userdata"
        state = rp.pending(out)
        assert state["phase"] == phase
        assert ("userdata" in state["verified"]) == verified
        if verified:
            _check_userdata_io(dev.commands, written=True)
            assert state["expected_userdata"] == state["verified"]["userdata"] == hashlib.sha256(bytes(4*MIB)).hexdigest()
            # The checkpoint must still detect a changed header, without rewriting it.
            dev.parts["userdata"][-1] = 1
            start = len(dev.commands)
            with pytest.raises(RuntimeError, match="userdata"):
                rp.execute_repartition(dev, backup, out, args, flash)
            _check_userdata_io(dev.commands[start:], written=False)
            dev.parts["userdata"][-1] = 0
        else:
            assert not any(c[1:2] == ["userdata"] and c[0] != "part_size" for c in dev.commands)
        assert not dev.closed and not any(c[0] == "wof" for c in dev.commands)
        # Bytes past the reset header are irrelevant and must never be read.
        dev._write("userdata", 4*MIB, b"tail")
        start = len(dev.commands)
        result = rp.execute_repartition(dev, backup, out, args, flash)
        _check_userdata_io(dev.commands[start:], written=not verified)
        assert result["status"] == "REPARTITION_VERIFIED" and dev.repartition_calls == 1
        assert rp.pending(out)["expected_userdata"] == result["readback_sha256"]["userdata"] == hashlib.sha256(bytes(4*MIB)).hexdigest()
        assert len([w for w in dev.writes if w[1] == "userdata"]) == 1
        assert "userdata" not in dev.erased
        rp.finish(out, args.expected_plan_sha256)
        assert not rp.pending(out)


def test_resume_every_write_including_response_loss(tmp_path, synthetic_env, monkeypatch):
    from test_repartition_tools import _intent, _scale
    backup = make_backup(tmp_path / "verified", synthetic_env)
    dev = FakeFDL2(backup, tmp_path / "fdl", total_mib=126)
    out = tmp_path / "build"
    with _scale():
        args, flash = _intent(backup, out)
        def execute():
            return rp.execute_repartition(dev, backup, out, args, flash)
        original = rp.write_json
        pending = ["about_to_repartition", "table_verified", "write_super", "verified_super", "write_metadata",
                   "write_fulldumpdb", "write_vbmeta_system_b", "write_reserve1", "userdata", "verified_userdata", "flashing"]
        def interrupt(path, value):
            original(path, value)
            if pending and value.get("phase") == pending[0]:
                raise InterruptedError(pending.pop(0))
        monkeypatch.setattr(rp, "write_json", interrupt)
        while pending:
            with pytest.raises(InterruptedError, match=pending[0]):
                execute()
            assert not dev.closed
            assert rp.pending(out)["unit"] == flash["device_identity"]["unit_identity_sha256"]
            if rp.pending(out)["phase"] == "table_verified":
                dev.parts["persist"][3] ^= 1
                with pytest.raises(RuntimeError):
                    execute()
                dev.parts["persist"][3] ^= 1
                dev.rows[2], dev.rows[3] = dev.rows[3], dev.rows[2]
                with pytest.raises((RuntimeError, ValueError)):
                    execute()
                dev.rows[2], dev.rows[3] = dev.rows[3], dev.rows[2]
            if rp.pending(out)["phase"] == "verified_super":
                dev.parts["super"][-8] ^= 1
                with pytest.raises(RuntimeError, match="已核验"):
                    execute()
                dev.parts["super"][-8] ^= 1
        result = execute()
        assert result["status"] == "REPARTITION_VERIFIED" and dev.repartition_calls == 1
        assert [n for _, n, _ in dev.writes].count("userdata") == 1
        assert not dev.closed and not any(c[0] == "wof" for c in dev.commands)
        rp.finish(out, args.expected_plan_sha256)
        assert not rp.pending(out)
