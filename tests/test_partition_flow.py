"""Exercise the public parser, offline preview, guarded auto and ordinary flash on one memory FDL2."""
from __future__ import annotations

import pytest

import flash_images as fi
import kit
import repartition_tools as rp
from test_repartition_tools import FakeFDL2, _check_userdata_io, _measured, _scale, make_backup


class AtProvision(Exception):
    pass


def _fake_transport(monkeypatch, dev):
    def open_session(_tool, workdir, **kwargs):
        dev.switch_dir(workdir)
        return dev, None

    def provision(*args, **kwargs):
        raise AtProvision()

    monkeypatch.setattr(kit, "_has_local_build_assets", lambda *a: True)
    monkeypatch.setattr(kit, "fetch_and_extract", lambda **kw: {})
    monkeypatch.setattr(kit, "assert_preflight_ready", lambda **kw: None)
    monkeypatch.setattr(kit, "_resumed_inside_android", lambda *a, **kw: None)
    monkeypatch.setattr(kit, "provision_openwrt", provision)
    monkeypatch.setattr(fi, "resolve_tool", lambda *a, **kw: None)
    monkeypatch.setattr(fi, "open_sprd4_session", open_session)


def _options(env, work, size="8", profile=rp.PROFILE):
    return ["--profile", profile, "--work-dir", str(work), "--tools-dir", str(env["tools_dir"]),
            "--adb-pubkey", str(env["adb_pubkey"]), "--openwrt-size", size]


def _execute(options, report):
    return ["auto", *options, "--execute", "--reuse-backup", "--offline-only", "--confirm-mu3356",
            "--skip-openwrt-updater", "--expected-plan-sha256", report["build"]["plan_sha256"]]


@pytest.mark.parametrize("interrupt", [True, False])
def test_preview_then_separately_confirm_and_handoff(tmp_path, synthetic_env, monkeypatch, interrupt):
    work = tmp_path / "s"
    original = make_backup(work / "backup", synthetic_env)
    _measured(original, 126)
    dev = FakeFDL2(original, tmp_path / "dev", total_mib=126)
    _fake_transport(monkeypatch, dev)
    parser = kit.build_parser()
    options = _options(synthetic_env, work)
    with _scale():
        preview = parser.parse_args(["plan", *options])
        report = kit.run_offline_plan(preview)
        digest = report["repartition"]["plan_sha256"]
        ordinary = _execute(options, report)
        for auth in ([], ["--accept-android-reset"], ["--confirm-android-reset", rp.CONFIRM_TEXT],
                     ["--accept-android-reset", "--confirm-android-reset", rp.CONFIRM_TEXT,
                      "--expected-repartition-plan-sha256", "f"*64]):
            with pytest.raises(ValueError):
                kit.run_auto(parser.parse_args([*ordinary, *auth]))
            assert not dev.commands and not dev.repartition_calls and not dev.closed
        args = parser.parse_args([*ordinary, "--accept-android-reset", "--confirm-android-reset", rp.CONFIRM_TEXT,
                                  "--expected-repartition-plan-sha256", digest])
        if interrupt:
            real = dev._exec

            def stop(toks):
                real(toks)
                if toks[:2] == ["w", "super"]:
                    raise OSError("interrupted in super")
            monkeypatch.setattr(dev, "_exec", stop)
            with pytest.raises(Exception, match="interrupted in super"):
                kit.run_auto(args)
            assert dev.closed == [False] and dev.repartition_calls == 1
            assert rp.pending(work / "build")["digest"] == digest
            sent = list(dev.commands)
            with pytest.raises(ValueError, match="保持下载模式"):
                kit.run_auto(parser.parse_args([*ordinary, "--resume"]))
            assert dev.commands == sent
            monkeypatch.setattr(dev, "_exec", real)
            again = kit.run_offline_plan(preview)
            assert again["repartition"]["plan_sha256"] == digest
            assert again["build"]["plan_sha256"] == report["build"]["plan_sha256"]
        with pytest.raises(AtProvision):
            kit.run_auto(args)
        assert dev.repartition_calls == 1 and dev.closed == ([False, True] if interrupt else [True])
        _check_userdata_io(dev.commands, written=True)
        # Normal flashing still reads the complete rootfs payload after writing it.
        rootfs_size, = [size for op, part, size in dev.writes if part == "fulldumpdb" and op == "w"]
        write = next(i for i, c in enumerate(dev.commands) if c[:2] == ["w", "fulldumpdb"])
        assert ["read_part", "fulldumpdb", str(rootfs_size)] in dev.commands[write + 1:]
        assert any(w[1] == "misc" for w in dev.writes)
        assert not rp.pending(work / "build")
        commands = list(dev.commands)
        with pytest.raises(AtProvision):
            kit.run_auto(parser.parse_args([*ordinary, "--resume"]))
        assert dev.commands == commands


@pytest.mark.parametrize("name", ["userdata", "super", "vbmeta_system_b", "reserve1"])
def test_bad_repartition_readback_blocks_flash_and_reboot(tmp_path, synthetic_env, monkeypatch, name):
    work = tmp_path / "s"
    backup = make_backup(work / "backup", synthetic_env)
    _measured(backup, 126)
    dev = FakeFDL2(backup, tmp_path / "dev", total_mib=126)
    _fake_transport(monkeypatch, dev)
    parser = kit.build_parser()
    options = _options(synthetic_env, work)
    send = dev._exec

    def corrupt(words):
        send(words)
        if words[0] in ("w", "e") and words[1] == name:
            last = (4 * rp.MIB if name == "userdata" else dev.cap(name)) - 1
            dev._write(name, last, bytes([dev._read(name, last, 1)[0] ^ 1]))

    with _scale():
        report = kit.run_offline_plan(parser.parse_args(["plan", *options]))
        args = parser.parse_args([*_execute(options, report), "--accept-android-reset",
                                  "--confirm-android-reset", rp.CONFIRM_TEXT,
                                  "--expected-repartition-plan-sha256", report["repartition"]["plan_sha256"]])
        monkeypatch.setattr(dev, "_exec", corrupt)
        with pytest.raises(Exception, match=name):
            kit.run_auto(args)
        state = rp.pending(work / "build")
        assert name not in state["verified"] and state["phase"] != "flashing"
        assert dev.closed == [False] and not any(c[0] == "wof" for c in dev.commands)
        assert not any(w[1] == "misc" for w in dev.writes)
        if name == "userdata":
            _check_userdata_io(dev.commands, written=True)
            assert "userdata" not in dev.erased


def test_keep_larger_layout_profile_two_no_partition_commands(tmp_path, synthetic_env, monkeypatch):
    # Same scaled 8 GiB geometry after a successful resize and a *new* full backup.
    work = tmp_path / "s"
    seed = make_backup(tmp_path / "src", synthetic_env, android_both=True)
    dev = FakeFDL2(seed, tmp_path / "dev", total_mib=126)
    dev.rows = [(n, 8 if n == "fulldumpdb" else v) for n, v in dev.rows]
    dev.dump_backup(work / "backup")
    rp.verify_backup_dir(work / "backup", require_complete_table=True)
    _fake_transport(monkeypatch, dev)
    parser = kit.build_parser()
    options = _options(synthetic_env, work, "keep", "2-dual-stock-openwrt")
    with _scale():
        report = kit.run_offline_plan(parser.parse_args(["plan", *options]))
        assert not report.get("repartition")
        with pytest.raises(AtProvision):
            kit.run_auto(parser.parse_args(_execute(options, report)))
        assert not dev.repartition_calls and dev.closed == [True]
        assert not ({"super", "userdata"} & (set(dev.erased) | {w[1] for w in dev.writes}))
        assert any(w[1] == "fulldumpdb" for w in dev.writes)
        assert dict(dev.rows)["fulldumpdb"] == 8


def test_custom_input_cannot_select_hidden_action():
    from gui.flasher_app import _size_choice
    for invalid in ("keep", "stock", "3.5", "02", "25"):
        assert _size_choice(rp.PROFILE, "自定义", invalid) == ""


def test_internal_sender_cannot_issue_protected_command_on_its_own():
    class Disallowed:
        def cmd(self, *a, **kw):
            pytest.fail("bypassed confirmation")
    with pytest.raises(ValueError):
        rp._send(Disallowed(), ["w", "super", "foo"], "done")


def test_large_snapshot_uses_windows_past_4gib(tmp_path, monkeypatch):
    import brom_backup as bb

    seen = []
    monkeypatch.setattr(bb, "_READ_FILE_WINDOW", 4096, raising=False)

    class Session(bb.SpdSession):
        def __init__(self):
            self.work_dir = tmp_path

        def _read_part_into(self, part, offset, size, fname, **kw):
            seen.append((offset, size))
            path = self.work_dir / fname
            path.write_bytes(bytes([len(seen)]) * size)
            return path

    dest = tmp_path / "snapshot"
    start = 2**32 - 4096
    Session().read_part_to_file("fulldumpdb", 9216, dest, offset=start)
    assert seen == [(start, 4096), (2**32, 4096), (2**32+4096, 1024)]
    assert dest.read_bytes() == bytes([1])*4096 + bytes([2])*4096 + bytes([3])*1024
    assert list(tmp_path.iterdir()) == [dest]


def test_repeat_preview_rejects_rehashed_untrusted_preparation(tmp_path, synthetic_env):
    from test_repartition_tools import _intent

    backup = make_backup(tmp_path / "original", synthetic_env)
    out = tmp_path / "out"
    with _scale():
        args, flash = _intent(backup, out)
        plan = rp.plan_repartition(backup, out, size=args.openwrt_size)
        post = rp.prepared_path(out, plan)
        altered = post / "metadata"
        with altered.open("r+b") as f:
            f.write(b"altered")
        (post / "SHA256SUMS.txt").unlink()
        rp.verify_backup_dir(post, require_complete_table=True)
        with pytest.raises(ValueError, match="metadata|目标镜像"):
            rp.prepare(backup, out, plan)


def test_new_transport_after_table_change_reestablishes_write_mode(tmp_path, synthetic_env, monkeypatch):
    from test_repartition_tools import _intent

    backup = make_backup(tmp_path / "original", synthetic_env)
    out = tmp_path / "out"
    dev = FakeFDL2(backup, tmp_path / "dev", total_mib=126)
    real = dev._exec

    def disconnect(words):
        real(words)
        if words[0] == "repartition":
            raise OSError("lost response")

    def reconnected(words):
        if words[0] in {"w", "e"}:
            assert dev.skip_confirm, "fresh FDL2 process has no write mode from the previous session"
        real(words)

    with _scale():
        args, flash = _intent(backup, out)
        monkeypatch.setattr(dev, "_exec", disconnect)
        with pytest.raises(OSError, match="lost response"):
            rp.execute_repartition(dev, backup, out, args, flash)
        dev.skip_confirm = False
        monkeypatch.setattr(dev, "_exec", reconnected)
        report = rp.execute_repartition(dev, backup, out, args, flash)
        assert dev.repartition_calls == 1 and report["status"] == "REPARTITION_VERIFIED"
