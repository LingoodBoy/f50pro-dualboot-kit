"""Offline acceptance checks using simulated ADB and OpenWrt responses."""
from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

import provision_android as pa
import provision_openwrt as po
import verify_e2e as ve
from common import write_json
from test_cli_reports_v141 import modular_plan
from test_second_audit import _Router


def _verify_android(monkeypatch, *, boot_completed="1", netstat_only=False,
                    bind="127.0.0.1", ttyd="ttyd", iface="lo", package="com.minikano.f50_sms", pid="130"):
    def adb(cmd, **kwargs):
        values = {
            "get-state": "device", "ro.boot.slot_suffix": "_a", "sys.boot_completed": boot_completed,
            "persist.sys.usb.config": "charging,adb", "sys.usb.state": "charging,adb",
        }
        if "command -v su" in cmd[-1]:
            out = "su"
        elif "id -u" in cmd[-1]:
            out = "0"
        elif "ps -ef" in cmd[-1]:
            out = (f"u0_a123 42 1 0 00:00:00 ? 00:00:00 {package}\n"
                   f"root {pid} 1 0 00:00:00 ? 00:00:00 {ttyd} --writable --port 1146 "
                   f"--interface {iface} /data/adb/ufi-ttyd-login.sh")
        elif netstat_only and "netstat -tln" in cmd[-1]:
            out = ("tcp 0 0 0.0.0.0:2333 0.0.0.0:* LISTEN 42/com.minikano\n"
                   f"tcp 0 0 {bind}:1146 0.0.0.0:* LISTEN 130/ttyd")
        elif "ss -tln" in cmd[-1] and netstat_only:
            out = None
        elif "ss -tln" in cmd[-1]:
            out = ('LISTEN 0 128 *:2333 *:* users:(("app",pid=42,fd=8))\n'
                   f'LISTEN 0 128 {bind}:1146 *:* users:(("ttyd",pid=130,fd=3))')
        else:
            out = values[cmd[-1]]
        return subprocess.CompletedProcess(cmd, int(out is None), out or "", "")

    monkeypatch.setattr(ve, "resolve_tool", lambda *_: Path("simulated-adb"))
    monkeypatch.setattr(ve, "audit_default_routes", lambda **_: {"usb_default_route_leak": False})
    monkeypatch.setattr(ve.subprocess, "run", adb)
    return ve.verify_environment(profile_id="1-android-ufi", expected_android_slot="a", serial="offline")


@pytest.mark.parametrize("boot_completed", ["0", "", None])
def test_android_services_do_not_prove_a_completed_boot(monkeypatch, boot_completed):
    report = _verify_android(monkeypatch, boot_completed=boot_completed)
    assert report["overall_status"] == "FAIL"
    assert report["checks"]["android_boot_completed"]["status"] == "FAIL"
    assert report["checks"]["android_ufi_services"]["status"] == "PASS"


def test_android_services_can_be_checked_without_ss(monkeypatch):
    report = _verify_android(monkeypatch, netstat_only=True)
    assert report["overall_status"] == "PASS"


@pytest.mark.parametrize("netstat_only", [False, True])
def test_only_endpoints_survive_in_the_android_report(monkeypatch, netstat_only):
    android = _verify_android(monkeypatch, netstat_only=netstat_only)["android"]
    assert android["ufi_services_verified"] is True
    assert android["ports"].split() == ["0.0.0.0:2333" if netstat_only else "*:2333", "127.0.0.1:1146"]
    assert "processes" not in android and "ttyd" not in str(android)


@pytest.mark.parametrize("line", [
    'ESTAB 0 0 127.0.0.1:2333 *:* users:(("app",pid=42,fd=8))',
    'LISTEN 0 128 *:8888 127.0.0.1:2333 users:(("app",pid=42,fd=8))',
    'tcp 0 0 127.0.0.1:2333 127.0.0.1:8888 ESTABLISHED 42/com.minikano',
    'tcp 0 0 127.0.0.1:8888 127.0.0.1:2333 LISTEN 42/com.minikano',
])
def test_a_peer_or_established_connection_is_not_a_local_listener(line):
    processes = ("u0_a123 42 1 0 com.minikano.f50_sms\n"
                 "root 130 1 0 ttyd --writable --port 1146 --interface lo /data/adb/ufi-ttyd-login.sh")
    ttyd = 'LISTEN 0 128 127.0.0.1:1146 *:* users:(("ttyd",pid=130,fd=3))'
    assert not pa.android_services_verified(line + "\n" + ttyd, processes)


@pytest.mark.parametrize("listener", ["0.0.0.0:1146", "[::]:1146", ":::1146", "*:1146", "[0:0:0:0:0:0:0:0]:1146"])
def test_any_wildcard_ttyd_listener_fails_even_alongside_a_bound_one(listener):
    report = ve.evaluate_e2e_checks(
        profile_id="1-android-ufi",
        host_routes={"usb_default_route_leak": False},
        openwrt={},
        android={
            "reachable": True, "slot_suffix": "_a", "boot_completed": "1", "su_id": "0",
            "ports": f"LISTEN 0 128 *:2333 *:*\nLISTEN 0 128 127.0.0.1:1146 *:*\nLISTEN 0 128 {listener} *:*",
        },
    )
    assert report["overall_status"] == "FAIL"
    assert report["checks"]["android_ufi_services"]["status"] == "FAIL"


@pytest.mark.parametrize("during_usb_change", [False, True])
@pytest.mark.parametrize(
    "evidence,valid",
    [("linux_slot=a", False), ("linux_slot=b\ncmdline=androidboot.slot_suffix=_a", False), ("", False),
     ("cmdline=sprdboot.slot_suffix=_b", True)],
)
def test_openwrt_needs_the_planned_slot_after_each_restart(
    monkeypatch, tmp_path, modular_plan, during_usb_change, evidence, valid,
):
    probe = po._probe_remote_identity_and_usb_mode
    router = _Router(monkeypatch, tmp_path)
    monkeypatch.setattr(po, "_probe_remote_identity_and_usb_mode", probe)

    def ssh(transport, cmd, **kw):
        if cmd.startswith("head -c 4096 /dev/block/by-name/"):
            return 0, "cd" * 32, ""
        if cmd.startswith("/usr/libexec/unisoc-modem/device-usb get"):
            assert during_usb_change and router.boot == 1
            return 0, '{"net_current":"rndis","net_scope":"permanent","net_next":"rndis"}', ""
        if "board_id=%s" in cmd:
            slot = evidence if router.boot else "linux_slot=b"
            usb = "rndis" if during_usb_change and router.boot else "ncm"
            return 0, f"board_id=6\n{slot}\nusb_get={{\"net_current\":\"{usb}\"}}\nhost_hash=same\n", ""
        return router._run(transport, cmd, **kw)

    monkeypatch.setattr(po, "ssh_run", ssh)
    path = tmp_path / "flash_plan.json"
    write_json(path, modular_plan)
    options = {"usb_net_mode": "rndis", "usb_net_persist": True, "reboot_after": False} if during_usb_change else {}

    def provision():
        return po.provision_openwrt(
            profile_id=modular_plan["profile"], plan_path=path, out_dir=tmp_path, isolate_host=False, **options,
        )

    if valid:
        assert provision()["status"] == "OPENWRT_PROVISIONED"
    else:
        with pytest.raises(RuntimeError, match="slot"):
            provision()
    assert router.boot == 1
    assert (tmp_path / "openwrt_provision_report.json").is_file() == valid


@pytest.mark.parametrize("netstat_only", [False, True])
@pytest.mark.parametrize("case", [
    {"bind": "192.0.2.10%rmnet_data0"}, {"bind": "[::ffff:0.0.0.0]"},
    {"iface": "rmnet_data0"}, {"pid": "131"}, {"ttyd": "some-other-program"},
    {"ttyd": "/data/local/tmp/ttyd"},
    {"bind": "192.0.2.1%br0", "iface": "wlan0"},
    {"bind": "[fe80::1%wlan0]", "iface": "br0"},
    {"bind": "192.0.2.1", "iface": "lo"},
    {"bind": "192.0.2.1", "iface": "127.0.0.1"},
    {"bind": "[::ffff:127.0.0.1]", "iface": "br0"},
    {"package": "com.example.other"}, {"package": "com.minikano.f50_sms_copy"},
])
def test_verify_requires_the_right_owners_for_both_services(monkeypatch, netstat_only, case):
    report = _verify_android(monkeypatch, netstat_only=netstat_only, **case)
    assert report["checks"]["android_ufi_services"]["status"] == "FAIL"
    assert report["overall_status"] == "FAIL"
    assert "ufi-ttyd-login.sh" not in str(report)


@pytest.mark.parametrize("netstat_only", [False, True])
@pytest.mark.parametrize("bind,iface", [
    ("[fe80::1%br0]", "br0"), ("[fe80::1]%br0", "br0"), ("192.168.0.1", "br0"),
    ("[::1]", "lo"), ("127.0.0.1", "127.0.0.1"), ("[::ffff:127.0.0.1]", "lo"),
])
def test_verify_accepts_valid_package_service_and_scoped_ipv6(monkeypatch, netstat_only, bind, iface):
    report = _verify_android(
        monkeypatch, netstat_only=netstat_only, ttyd="/data/data/com.minikano.f50_sms/files/ttyd",
        bind=bind, iface=iface, package="com.minikano.f50_sms:web",
    )
    assert report["overall_status"] == "PASS"
    assert "ufi-ttyd-login.sh" not in str(report)


@pytest.mark.parametrize("current, expected", [
    (None, "unknown"), ("", "unknown"), ("UNKNOWN", "unknown"),
    ("invalid", "unknown"), ("ecm", "ecm"), ("ncm", "ncm"), ("rndis", "rndis"),
])
def test_verify_reports_current_usb_mode_not_saved_policy(current, expected):
    import json

    policy = {"net_mode": "rndis"}
    if current is not None:
        policy["net_current"] = current
    state = ve._parse_openwrt_boot_evidence("usb_mode=rndis\nusb_get=" + json.dumps(policy))
    assert state["usb_mode"] == expected
