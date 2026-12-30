"""Offline reproductions of the v1.4.1 CLI reports."""
import base64
import getpass
import hashlib
import io
import json
import re
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from paramiko import SSHException

import brom_backup as bb
import kit
import provision_openwrt as po
from common import build_slot_bcab_block, build_trial_bcab, compute_unit_identity_digest
from gui.diagnostics import diagnose_failure
from gui.issue_report import sanitize_public_text


@pytest.fixture
def modular_device(monkeypatch, tmp_path):
    """A modular device whose SSH connection stops opening channels after wifi reload."""
    pin = "ab" * 32
    original = MagicMock(_f50pro_host_key=pin, lost_ack=False, receipt=None, missing_store=False,
                         late_drop=None, final_writes=0)
    fresh = MagicMock(_f50pro_host_key=pin, failure=None, changed=None, panel_proof="")
    events = []
    bcab = build_trial_bcab(build_slot_bcab_block("a", trial=False), "b", tries=6).hex()
    boot = "12345678-1234-1234-1234-123456789abc"

    def connect(host, **kw):
        if not events:
            return original
        assert kw["pinned_host_key"] == pin
        assert kw["auto_recover_broken_ncm_serial"] is False
        events.append("reconnect")
        return fresh

    def run(ssh, cmd, **kw):
        if "reload" in events:
            phase = None
            if "MISC_BCAB=" in cmd:
                phase = "post" if original.final_writes else "pre"
            elif cmd.startswith("/opt/mu300/bin/mu300-next-boot"):
                phase = "write"
                original.final_writes += 1
            if ssh is original and (not original.late_drop or phase == original.late_drop):
                raise SSHException("Timeout opening channel.")
        out = ""
        if "MISC_BCAB=" in cmd:
            out = ("MISC_SIZE=1048576\nMISC_HEAD_LEN=2048\nMISC_BCAB_LEN=32\nMISC_TAIL_LEN=1046496\n"
                   f"MISC_HEAD={'0' * 64}\nMISC_BCAB={bcab}\nMISC_TAIL={'f' * 64}\n")
        elif "board_id=%s" in cmd:
            slot = "a" if ssh is fresh and fresh.changed == "slot" else "b"
            out = f"board_id=6\nlinux_slot={slot}\nusb_get={{\"net_current\":\"ncm\"}}\nhost_hash=same\n"
        elif cmd.startswith("head -c 4096 /dev/block/by-name/"):
            out = ("ff" if ssh is fresh and fresh.changed and f"/{fresh.changed} " in cmd else "cd") * 32
        elif "F50PRO_MODULAR=" in cmd:
            if fresh.changed == "probe_error":
                raise SSHException("BSP probe disconnected")
            if fresh.changed == "partial":
                return 0, "F50PRO_MODULAR=0\nROOTFS_ID=modular1\nADDON_BIN=\n", ""
            out = "F50PRO_MODULAR=1\nROOTFS_ID=modular1\nADDON_BIN=/bin/f50pro-addon\n"
        elif "mktemp -d /tmp/.f50pro-modpub-" in cmd:
            out = "/tmp/.f50pro-modpub-test\n"
        elif "wifi reload" in cmd:
            events.append("reload")
            if original.lost_ack:
                marker = re.search(r"\.f50pro-wifi-[0-9a-f]{32}", cmd)
                original.receipt = marker[0] if marker and fresh.changed != "incomplete" else None
                raise SSHException("lost command reply")
        elif "echo wifi_reloaded" in cmd:
            events.append("check_reload")
            if original.receipt and original.receipt in cmd:
                out = "wifi_reloaded\n"
        elif "ubus call f50pro-addons store_status" in cmd:
            events.append("verify")
            if ssh is fresh and fresh.failure:
                raise fresh.failure
            if (ssh is original and not original.missing_store) or (ssh is fresh and fresh.changed != "missing_store"):
                out = "store_verified\n"
        elif "/packs/addon-ui/manifest.json" in cmd:
            out = fresh.panel_proof
        elif cmd.startswith("if [ -f ") and "/prev/.snap_complete" in cmd:
            events.append("restore")
        elif cmd.startswith("rm -rf "):
            events.append("cleanup")
        elif cmd.startswith("cat /proc/sys/kernel/random/boot_id"):
            out = boot.replace("1", "2") if ssh is fresh and fresh.changed == "boot" else boot
        return 0, out, ""

    monkeypatch.setenv("F50PRO_PATCH_PUBKEY_HEX", "11" * 32)
    monkeypatch.setattr(po, "detect_host_platform", lambda: "macos")
    monkeypatch.setattr(po, "wait_for_openwrt_ssh", connect)
    monkeypatch.setattr(po, "ssh_run", run)
    monkeypatch.setattr(po, "open_remote_fs", lambda ssh: MagicMock())
    monkeypatch.setattr(po, "sftp_put_bytes", MagicMock())
    monkeypatch.setattr(po, "_ensure_rootfs_grown", lambda *a: {"status": "ok"})

    def provision(plan=None, **options):
        return po.provision_openwrt(
            profile_id="3-dual-full", isolate_host=False, reboot_after=False,
            out_dir=tmp_path, expected_plan=plan, allow_planless_dev=plan is None, **options,
        )

    return provision, events, original, fresh


@pytest.mark.parametrize("skip", [False, True])
@pytest.mark.parametrize("phase", ["pre", "post", "write"])
def test_late_disconnect_retries_only_reads_not_boot_writes(modular_device, tmp_path, skip, phase):
    provision, events, original, _ = modular_device
    original.late_drop = phase
    if phase == "write":
        with pytest.raises(SSHException, match="Timeout opening"):
            provision(skip_openwrt_updater=skip)
        assert "reconnect" not in events
        assert not (tmp_path / "openwrt_provision_report.json").exists()
    else:
        assert provision(skip_openwrt_updater=skip)["status"] == "OPENWRT_PROVISIONED"
        assert events.count("reconnect") == 1
    assert events.count("reload") == original.final_writes == 1


@pytest.mark.parametrize("changed", ["boot", "slot"])
def test_final_precheck_rejects_changed_device_before_write(modular_device, changed):
    provision, events, original, fresh = modular_device
    original.late_drop, fresh.changed = "pre", changed
    with pytest.raises(RuntimeError, match="boot_id|槽位"):
        provision()
    assert events.count("reconnect") == 1 and original.final_writes == 0


def test_store_verification_recovers_without_replaying_settings(modular_device, capsys):
    provision, events, original, fresh = modular_device
    assert provision()["openwrt_updater"]["pubkey_installed"]
    assert events == ["verify", "reload", "reconnect", "verify", "cleanup"]
    assert "重新连接" in capsys.readouterr().err
    original.close.assert_called()
    fresh.close.assert_called()


@pytest.mark.parametrize("changed", [None, "boot", "slot"])
def test_wifi_disconnect_after_success_without_updater_rechecks_device(modular_device, tmp_path, changed):
    provision, events, _, fresh = modular_device
    fresh.changed = changed
    if changed:
        with pytest.raises(RuntimeError, match="未能安全完成"):
            provision(skip_openwrt_updater=True)
        assert not (tmp_path / "openwrt_provision_report.json").exists()
    else:
        assert provision(skip_openwrt_updater=True)["openwrt_updater"]["skipped_by_flag"]
    assert events == ["reload", "reconnect"]


@pytest.mark.parametrize("skip", [False, True])
def test_lost_wifi_reload_reply_requires_this_runs_receipt(modular_device, tmp_path, skip):
    provision, events, original, _ = modular_device
    original.lost_ack = True
    provision(skip_openwrt_updater=skip)
    assert events.count("reload") == 1
    assert events.count("reconnect") == 1
    assert events[events.index("reconnect") + 1] == "check_reload"
    assert events.count("verify") == (0 if skip else 2)
    assert (tmp_path / "openwrt-credentials.json").is_file()
    assert not (tmp_path / "openwrt-credentials.pending.json").exists()


@pytest.mark.parametrize("failure", ["incomplete", "boot", "slot", "second_drop"])
def test_ambiguous_wifi_reload_never_replays_or_writes_to_another_boot(modular_device, tmp_path, failure):
    provision, events, original, fresh = modular_device
    original.lost_ack = True
    fresh.changed = failure
    if failure == "second_drop":
        fresh.failure = SSHException("second disconnect")
    with pytest.raises(RuntimeError, match="未能安全完成"):
        provision()
    assert events.count("reload") == events.count("reconnect") == 1
    assert "restore" not in events and "cleanup" not in events
    if failure != "second_drop":
        assert (tmp_path / "openwrt-credentials.pending.json").is_file()
        assert not (tmp_path / "openwrt-credentials.json").exists()
        assert events.count("verify") == 1
    if failure in ("boot", "slot"):
        assert "check_reload" not in events


def test_real_store_failure_rolls_back_on_verified_new_connection(modular_device):
    provision, events, _, fresh = modular_device
    fresh.failure = RuntimeError("store rejected the key")
    with pytest.raises(RuntimeError, match="store rejected"):
        provision()
    assert events[-3:] == ["verify", "restore", "cleanup"]


@pytest.mark.parametrize("changed", ["boot", "slot", "key", "timeout", "no_pin"])
def test_unverified_reconnection_keeps_recovery_stage(modular_device, changed):
    provision, events, original, fresh = modular_device
    fresh.changed = changed
    if changed == "key":
        fresh._f50pro_host_key = "ff" * 32
    if changed == "timeout":
        fresh.failure = SSHException("Timeout opening channel.")
    if changed == "no_pin":
        original._f50pro_host_key = None
        original.get_transport.return_value = None
    with pytest.raises(RuntimeError, match="/tmp/.f50pro-modpub-test"):
        provision()
    assert "restore" not in events and "cleanup" not in events
    assert events.count("verify") == (2 if changed == "timeout" else 1)
    assert events.count("reconnect") == (0 if changed == "no_pin" else 1)


def test_missing_store_after_reconnect_cannot_be_accepted(modular_device):
    provision, events, _, fresh = modular_device
    fresh.changed = "missing_store"
    with pytest.raises(RuntimeError, match="store_status"):
        provision()
    assert events[-2:] == ["restore", "cleanup"]


def test_store_unavailable_before_and_after_reload_does_not_pass(modular_device, tmp_path):
    provision, events, original, fresh = modular_device
    original.missing_store = True
    fresh.changed = "missing_store"
    with pytest.raises(RuntimeError, match="store_status"):
        provision()
    assert events[-2:] == ["restore", "cleanup"]
    assert not (tmp_path / "openwrt_provision_report.json").exists()


@pytest.mark.parametrize("problem", ["probe_error", "partial"])
def test_inconclusive_bsp_probe_never_installs_legacy_overlays(modular_device, monkeypatch, problem):
    provision, events, _, fresh = modular_device
    fresh.changed = problem
    monkeypatch.setattr(po, "_ensure_board6_card_patch", lambda *a: pytest.fail("legacy overlay attempted"))
    with pytest.raises((SSHException, RuntimeError), match="probe|模块"):
        provision()
    assert not events


def test_failed_reconfiguration_retires_the_old_success_until_next_success(modular_device, tmp_path):
    provision, events, original, fresh = modular_device
    report = tmp_path / "openwrt_provision_report.json"
    provision()
    saved = report.read_bytes()
    events.clear()
    original.missing_store = True
    fresh.changed = "missing_store"
    with pytest.raises(RuntimeError, match="store_status"):
        provision()
    assert not report.exists(), "auto --resume must not count the previous attempt as complete"
    assert [p.read_bytes() for p in tmp_path.glob("openwrt_provision_report.replaced-*.json")] == [saved]
    events.clear()
    fresh.changed = None
    provision()
    assert json.loads(report.read_bytes())["openwrt_updater"]["store_verified"] is True


def test_late_store_registration_is_reflected_in_final_report(modular_device):
    provision, _, original, _ = modular_device
    original.missing_store = True
    assert provision()["openwrt_updater"]["store_verified"] is True


@pytest.mark.parametrize("panel", ["legacy", "unified", "mismatch", "missing_rpcd", "previously_seen"])
def test_only_an_identified_pre_store_panel_can_skip_the_store(modular_device, panel):
    provision, events, original, fresh = modular_device
    original.missing_store = panel != "previously_seen"
    fresh.changed = "missing_store"
    files = [{"path": "/usr/libexec/rpcd/f50pro-addons", "sha256": "ab" * 32}]
    if panel == "unified":
        files.append({"path": "usr/libexec/f50pro-addon-store.py"})
    elif panel == "missing_rpcd":
        files.clear()
    digest = ("01" if panel == "mismatch" else "ab") * 32
    fresh.panel_proof = digest + "  /usr/libexec/rpcd/f50pro-addons\n" + json.dumps({
        "addon": "addon-ui", "version": "1.0.0", "files": files,
    })
    if panel == "legacy":
        report = provision()["openwrt_updater"]
        assert report["store_verified"] is False
        assert report["store_skipped"] == "legacy_panel"
        assert "restore" not in events
    else:
        with pytest.raises(RuntimeError, match="store_status"):
            provision()
        assert events[-2:] == ["restore", "cleanup"]


@pytest.fixture
def modular_plan(monkeypatch, tmp_path):
    monkeypatch.setattr(bb, "verify_backup_dir", lambda *a, **k: {"checks_passed": True})
    (tmp_path / "SHA256SUMS.txt").write_bytes(b"synthetic")
    partitions = {"prodnv": {"size_bytes": 4096, "sha256": "cd" * 32}}
    return {
        "profile": "3-dual-full", "android_slot": "a", "openwrt_slot": "b",
        "backup_dir": str(tmp_path), "backup_sha256sums_sha256": hashlib.sha256(b"synthetic").hexdigest(),
        "device_identity": {
            **compute_unit_identity_digest(partitions), "unit_identity_partitions": partitions,
            "firmware_build": {"vendor_boot_a_size_bytes": 4096, "vendor_boot_a_sha256": "cd" * 32},
        },
    }


def test_moved_plan_cannot_leave_an_unidentified_success_in_the_original_workspace(
    modular_device, modular_plan, tmp_path,
):
    _, events, _, _ = modular_device
    original = tmp_path / "original"
    original.mkdir()
    saved = original / "openwrt_provision_report.json"
    saved.write_bytes(b"{}")
    plan_path = tmp_path / "copied.json"
    plan_path.write_text(json.dumps(dict(modular_plan, out_dir=str(original))), encoding="utf-8")
    options = dict(profile_id="3-dual-full", isolate_host=False, reboot_after=False, plan_path=plan_path)
    with pytest.raises(ValueError, match="--out-dir"):
        po.provision_openwrt(**options)
    assert not events and saved.read_bytes() == b"{}"
    po.provision_openwrt(out_dir=original, **options)
    report = json.loads(saved.read_bytes())
    assert report["openwrt_updater"]["store_verified"] is True
    assert report["plan_sha256"] == hashlib.sha256(plan_path.read_bytes()).hexdigest()
    assert report["device_identity_verified"]["unit_identity_sha256"] == modular_plan["device_identity"]["unit_identity_sha256"]
    assert [p.read_bytes() for p in original.glob("openwrt_provision_report.replaced-*.json")] == [b"{}"]


@pytest.mark.parametrize("changed", ["prodnv", "vendor_boot_a"])
def test_reconnect_rechecks_original_flash_plan_before_any_write(modular_device, modular_plan, changed):
    provision, events, _, fresh = modular_device
    fresh.changed = changed
    with pytest.raises(RuntimeError, match="mismatch"):
        provision(modular_plan)
    assert events == ["verify", "reload", "reconnect"]
    fresh.close.assert_called()


@pytest.fixture
def mac_backup(monkeypatch, tmp_path):
    """Stock MU3356 over USB, WebUI reachable, no SSH or ADB reboot route."""
    stock = ("port", 0x19D2, 0x0246, "phone")
    download = ("port", 0x1782, 0x4D03, "download")
    devices = [stock]
    clock = [0.0]
    monkeypatch.setattr(bb.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(bb.time, "sleep", lambda sec: clock.__setitem__(0, clock[0] + sec))
    monkeypatch.setattr(bb, "_usb_port_snapshot", lambda: list(devices))
    monkeypatch.setattr(bb, "_require_backup_space", lambda *_: None)
    monkeypatch.setattr(bb, "build_spd_invocation", lambda *a, **kw: (["fake"], {"mode": "direct"}))
    monkeypatch.setattr(bb, "_try_openwrt_ssh_reboot_once", lambda *a, **k: None)
    monkeypatch.setattr(bb, "_try_adb_reboot_once", lambda **k: None)
    monkeypatch.setattr(kit, "assert_preflight_ready", lambda **kw: None)
    monkeypatch.setattr(kit, "detect_host_platform", lambda: "macos")
    monkeypatch.setattr(bb, "detect_host_platform", lambda: "macos")
    monkeypatch.setattr(kit, "_keep_computer_awake", lambda: None)
    monkeypatch.setenv(bb.CONFIRMED_MODEL_ENV, "")
    monkeypatch.setattr(sys, "stdin", MagicMock(isatty=lambda: True))
    monkeypatch.setattr(getpass, "getpass", lambda *a, **k: "test-input-only")

    def reboot(password, **kw):
        assert password == "test-input-only"
        devices[:] = [download]
        return {"method": "webui_reboot_device"}

    class ReachedDownload(Exception):
        pass

    def launch(*a, **kw):
        assert devices == [download]
        raise ReachedDownload

    monkeypatch.setattr(bb, "_attempt_zte_webui_reboot_once", reboot)
    monkeypatch.setattr(bb.subprocess, "Popen", launch)
    args = ["backup", "--authorize-device-reboot", "--confirm-mu3356", "--output-dir", str(tmp_path / "backup")]
    return args, ReachedDownload, devices, download


def test_mac_interactive_backup_can_trigger_reboot_without_password_in_argv(mac_backup, capsys):
    args, reached, *_ = mac_backup
    with pytest.raises(reached):
        kit.main(args)
    captured = capsys.readouterr()
    assert "test-input-only" not in captured.err + captured.out


@pytest.mark.parametrize("interactive", [False, True])
def test_auto_first_backup_offers_the_same_reboot_options(mac_backup, monkeypatch, tmp_path, capsys, interactive):
    _, reached, *_ = mac_backup
    monkeypatch.setattr(kit, "fetch_and_extract", lambda **kw: {})
    monkeypatch.setattr(bb, "resolve_tool", lambda *a, **kw: tmp_path / "fake")
    monkeypatch.setattr(bb, "detect_host_platform", lambda: "macos")
    args = ["auto", "--execute", "--confirm-mu3356", "--work-dir", str(tmp_path), "--profile", "2-dual-stock-openwrt"]
    if interactive:
        with pytest.raises(reached):
            kit.main(args)
        assert "test-input-only" not in capsys.readouterr().err
    else:
        monkeypatch.setattr(sys, "stdin", io.StringIO("{}"))
        with pytest.raises(TimeoutError, match="未提供原厂后台密码"):
            kit.main([*args, "--secrets-stdin"])
        assert capsys.readouterr().err.count("手动重启") == 1


def test_backup_still_detects_adb_after_a_slow_boot(mac_backup, monkeypatch):
    args, reached, devices, download = mac_backup
    monkeypatch.setattr(sys, "stdin", io.StringIO())

    def adb(**kw):
        if bb.time.monotonic() >= 15:
            devices[:] = [download]
            return {"method": "adb_reboot"}
        return None

    monkeypatch.setattr(bb, "_try_adb_reboot_once", adb)
    with pytest.raises(reached):
        kit.main(args)


@pytest.mark.parametrize("case,expected", [
    ("manual", "未提供原厂后台密码"),
    ("unreachable", "未确认自动重启"),
    ("sent", "已请求重启"),
])
def test_mac_backup_distinguishes_no_reboot_from_missing_usb_and_allows_retry(
    mac_backup, monkeypatch, tmp_path, capsys, case, expected,
):
    args, *_ = mac_backup
    monkeypatch.setattr(getpass, "getpass", lambda *a: pytest.fail("must never prompt on a pipe"))
    if case != "manual":
        args.append("--secrets-stdin")
    monkeypatch.setattr(sys, "stdin", io.StringIO('{"webui_password":"test-input-only"}'))
    reply = {"method": "webui_reboot_device"} if case == "sent" else None
    monkeypatch.setattr(bb, "_attempt_zte_webui_reboot_once", lambda *a, **kw: reply)
    with pytest.raises(TimeoutError, match=expected) as err:
        kit.main(args)
    output = capsys.readouterr().err
    assert "test-input-only" not in str(err.value) + output
    if case == "manual":
        assert "手动重启" in output
    if case != "sent":
        assert diagnose_failure(str(err.value))["fix_action"] == "focus_webui_password"
    assert not list((tmp_path / "backup").iterdir())


@pytest.mark.parametrize("failure", ["late_disconnect", "launch", "occupied"])
def test_prelaunch_failure_only_removes_the_empty_log_from_this_attempt(
    mac_backup, monkeypatch, tmp_path, failure,
):
    args, reached, devices, download = mac_backup
    log = tmp_path / "backup" / "spd_dump_backup.log"
    open_log = bb._open_tool_log
    launch = bb.subprocess.Popen
    if failure == "late_disconnect":
        def dropped(*a, **kw):
            fh = open_log(*a, **kw)
            devices.clear()
            return fh

        monkeypatch.setattr(bb, "_open_tool_log", dropped)
        expected = bb.UnsupportedDeviceModel
    else:
        def failed(*a, **kw):
            if failure == "occupied":
                log.write_bytes(b"existing log data")
            raise OSError("mocked launch failure")

        monkeypatch.setattr(bb.subprocess, "Popen", failed)
        expected = OSError
    with pytest.raises(expected):
        kit.main(args)
    devices[:] = [download]
    monkeypatch.setattr(bb, "_open_tool_log", open_log)
    monkeypatch.setattr(bb.subprocess, "Popen", launch)
    if failure == "occupied":
        with pytest.raises(FileExistsError):
            kit.main(args)
        assert log.read_bytes() == b"existing log data"
    else:
        assert not log.exists()
        with pytest.raises(reached):
            kit.main(args)


@pytest.mark.parametrize("output", ["", "diagnostic output\n"])
def test_prehandshake_exit_allows_retry_only_when_the_log_is_empty(
    mac_backup, monkeypatch, tmp_path, output,
):
    args, reached, *_ = mac_backup
    log = tmp_path / "backup" / "spd_dump_backup.log"
    proc = MagicMock(stdout=io.StringIO(output), stdin=None)
    proc.poll.return_value = proc.wait.return_value = 1
    with monkeypatch.context() as m:
        m.setattr(bb.subprocess, "Popen", lambda *a, **kw: proc)
        with pytest.raises(RuntimeError, match="backup failed rc=1"):
            kit.main(args)
    if output:
        assert output in log.read_text(encoding="utf-8")
    else:
        with pytest.raises(reached):
            kit.main(args)


def test_original_issue_25_points_to_reboot_instead_of_driver_installation():
    message = "spd_dump fatal error: find port failed (no reboot command was sent: stock WebUI model_name=MU3356)"
    assert diagnose_failure(message)["fix_action"] == "focus_webui_password"


def test_password_label_exception_never_whitelists_a_value():
    for text in ("“密码：”也不能为空 demo SampleTail", "密码：”demo SampleTail”", "“密码：demo SampleTail”"):
        assert "SampleTail" not in sanitize_public_text(text)


def test_source_auto_accepts_pinned_release_key_without_env(monkeypatch, tmp_path):
    monkeypatch.delenv("F50PRO_PATCH_PUBKEY_HEX", raising=False)
    monkeypatch.setattr(kit, "fetch_and_extract", lambda **kw: {})
    monkeypatch.setattr(kit, "assert_preflight_ready", lambda **kw: None)
    monkeypatch.setattr(kit, "_keep_computer_awake", lambda: None)
    monkeypatch.setattr(kit, "run_brom_backup_session", MagicMock(side_effect=RuntimeError("ready for backup")))
    with pytest.raises(RuntimeError, match="ready for backup"):
        kit.main(["auto", "--profile", "3-dual-full", "--work-dir", str(tmp_path), "--execute"])


def test_source_provisions_the_published_key_without_env(modular_device, monkeypatch):
    monkeypatch.delenv("F50PRO_PATCH_PUBKEY_HEX", raising=False)
    provision, *_ = modular_device
    provision()
    contents = [c.args[1] for c in po.sftp_put_bytes.call_args_list if c.args[2].endswith("/pubkey.usign")]
    readme = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
    key = re.search(r"F50PRO_PATCH_PUBKEY_HEX=([0-9a-f]{64})", readme)
    assert len(contents) == 1 and key
    assert base64.b64decode(contents[0].splitlines()[1])[10:].hex() == key[1]


@pytest.mark.parametrize("mode", ["frozen", "blank", "invalid", "sealed"])
def test_source_default_does_not_bypass_key_policy(modular_device, monkeypatch, mode):
    from gui import patch_manager

    provision, events, *_ = modular_device
    monkeypatch.delenv("F50PRO_PATCH_PUBKEY_HEX", raising=False)
    if mode == "frozen":
        monkeypatch.setattr(sys, "frozen", True, raising=False)
    elif mode == "sealed":
        monkeypatch.setitem(sys.modules, "_f50_shell_pm", patch_manager)
    else:
        monkeypatch.setenv("F50PRO_PATCH_PUBKEY_HEX", "" if mode == "blank" else "invalid")
    with pytest.raises((ValueError, RuntimeError), match="F50PRO_PATCH_PUBKEY_HEX"):
        provision()
    assert not events and not po.sftp_put_bytes.called


def test_source_keeps_explicit_publisher_key(modular_device):
    provision, *_ = modular_device
    provision()
    uploaded = next(c.args[1] for c in po.sftp_put_bytes.call_args_list if c.args[2].endswith("/pubkey.usign"))
    assert base64.b64decode(uploaded.splitlines()[1])[10:] == bytes.fromhex("11" * 32)
