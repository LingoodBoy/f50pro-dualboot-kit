"""Check the USB network mode after the final OpenWrt restart, entirely offline."""

import pytest

import provision_openwrt as po
from test_recovery_shell import run_shell
from test_second_audit import _Router


@pytest.mark.parametrize("rc", [0, 1])
def test_usb_field_discards_output_from_a_failing_helper(tmp_path, rc):
    # Substitute only the helper. Run the actual quoting and newline handling in sh.
    field = po.USB_STATUS_FIELD.replace("/usr/libexec/unisoc-modem/device-usb", "fake_usb")
    assert "fake_usb get" in field
    lines = run_shell(tmp_path, r"""fake_usb() {
        printf '{\n"net_current":"rndis"\n}\n'
        return """ + str(rc) + r"""
    }
    printf 'usb_get=%s\nnext=ok\n' """ + field)
    assert len(lines) == 2 and lines[1] == "next=ok"
    assert po.live_usb_mode(lines[0].removeprefix("usb_get=")) == ("unknown" if rc else "rndis")


def test_partial_ssh_result_cannot_prove_slot_or_usb_mode(monkeypatch):
    evidence = 'linux_slot=b\nusb_get={"net_current":"rndis"}\n'
    monkeypatch.setattr(po, "ssh_run", lambda *a, **kw: (1, evidence, ""))
    report = po._probe_remote_identity_and_usb_mode(None)
    assert report["usb_mode"] == "unknown"
    with pytest.raises(RuntimeError, match="runtime slot"):
        po._verify_openwrt_runtime_slot(report, {"openwrt_slot": "b"})


def _router(monkeypatch, tmp_path, initial, observed):
    router = _Router(monkeypatch, tmp_path, usb=initial)

    def change_on_reboot(cmd):
        if "device-usb set-net 'rndis' once" in cmd:
            router.usb = "rndis"
        elif "reboot" in cmd:
            router.usb = observed

    router.before = change_on_reboot
    return router


@pytest.mark.parametrize("requested,observed", [("rndis", "ncm"), ("ecm", "unknown"), ("ncm", "rndis")])
def test_explicit_usb_mode_must_survive_final_reboot(monkeypatch, tmp_path, requested, observed):
    router = _router(monkeypatch, tmp_path, requested, observed)
    with pytest.raises(RuntimeError, match="USB network mode") as error:
        router.provision(reboot_after=True, usb_net_mode=requested, usb_net_persist=True)
    assert requested in str(error.value) and observed in str(error.value)
    assert router.boot == 1
    assert not (tmp_path / "openwrt_provision_report.json").exists()


@pytest.mark.parametrize("requested", ["auto", "preserve"])
@pytest.mark.parametrize("observed,expected", [("ecm", "ecm"), ("unknown", "unknown"), ("", "unknown")])
def test_implicit_usb_mode_reports_only_observed_state(monkeypatch, tmp_path, requested, observed, expected):
    router = _router(monkeypatch, tmp_path, "ncm", observed)
    result = router.provision(reboot_after=True, usb_net_mode=requested)
    assert result["status"] == "OPENWRT_PROVISIONED"
    assert result["install_usb_net_mode"] == "ncm"
    assert result["final_usb_net_mode"] == result["usb_mode"] == expected
    assert result["usb_mode_verified"] is (expected != "unknown")
    assert result["usb_persistence_verified"] is False
    assert router.saved("openwrt_provision_report.json")["final_usb_net_mode"] == expected


@pytest.mark.parametrize("observed", ["rndis", "ncm"])
def test_once_only_mode_is_checked_again_after_the_last_restart(monkeypatch, tmp_path, observed):
    router = _router(monkeypatch, tmp_path, "ncm", observed)
    if observed == "rndis":
        result = router.provision(reboot_after=True, usb_net_mode="rndis")
        assert result["final_usb_net_mode"] == "rndis"
    else:
        with pytest.raises(RuntimeError, match="USB network mode"):
            router.provision(reboot_after=True, usb_net_mode="rndis")
        assert not (tmp_path / "openwrt_provision_report.json").exists()
    assert router.boot == 1


def _router_with_device_usb_reply(monkeypatch, tmp_path, before, after):
    probe = po._probe_remote_identity_and_usb_mode
    router = _Router(monkeypatch, tmp_path)
    monkeypatch.setattr(po, "_probe_remote_identity_and_usb_mode", probe)

    def ssh(transport, cmd, **kw):
        if "board_id=%s" in cmd:
            changed = router.boot or any("device-usb set-net" in line for line in router.log)
            reply = after if changed else before
            return 0, f"board_id=6\nlinux_slot=b\nhost_hash=same\n{reply}\n", ""
        return router._run(transport, cmd, **kw)

    monkeypatch.setattr(po, "ssh_run", ssh)
    return router


@pytest.mark.parametrize("reply", [
    'usb_get={"ok":0,"net_current":"rndis"}',
    'usb_get={"ok":false,"net_current":"rndis"}',
    'usb_get={"net_mode":"rndis"}',
    'usb_get={"net_current":"","net_mode":"rndis"}\nusb_mode=rndis',
    "usb_get=\nusb_mode=rndis",
    "usb_get={broken\nusb_mode=rndis",
])
def test_saved_usb_policy_cannot_confirm_a_reboot(monkeypatch, tmp_path, reply):
    router = _router_with_device_usb_reply(monkeypatch, tmp_path, 'usb_get={"net_current":"rndis"}', reply)
    with pytest.raises(RuntimeError, match="USB network mode.*unknown"):
        router.provision(reboot_after=True, usb_net_mode="rndis")
    assert router.boot == 1
    assert not (tmp_path / "openwrt_provision_report.json").exists()


@pytest.mark.parametrize("persist", [False, True])
def test_configured_mode_does_not_confirm_a_usb_switch(monkeypatch, tmp_path, persist):
    router = _router_with_device_usb_reply(
        monkeypatch, tmp_path, 'usb_get={"net_current":"ncm"}', 'usb_get={"net_mode":"rndis"}\nusb_mode=rndis',
    )
    reason = "did not take effect" if persist else "was not saved for the next boot"
    with pytest.raises(RuntimeError, match=reason):
        router.provision(reboot_after=False, usb_net_mode="rndis", usb_net_persist=persist)
    assert router.boot == int(persist)
    assert not (tmp_path / "openwrt_provision_report.json").exists()


@pytest.mark.parametrize("mode", ["auto", "preserve"])
def test_legacy_device_without_current_mode_is_left_alone(monkeypatch, tmp_path, mode):
    policy = 'usb_get={"net_mode":"rndis"}\nusb_mode=rndis'
    router = _router_with_device_usb_reply(monkeypatch, tmp_path, policy, policy)
    result = router.provision(reboot_after=True, usb_net_mode=mode)
    assert result["status"] == "OPENWRT_PROVISIONED"
    assert result["install_usb_net_mode"] == result["final_usb_net_mode"] == "unknown"
    assert not any("device-usb set-net" in cmd for cmd in router.log)


def test_live_mode_wins_over_saved_boot_policy(monkeypatch, tmp_path):
    reply = 'usb_get={"net_current":" RNDIS ","net_mode":"ncm"}\nusb_mode=ecm'
    router = _router_with_device_usb_reply(monkeypatch, tmp_path, reply, reply)
    result = router.provision(reboot_after=True, usb_net_mode="rndis")
    assert result["install_usb_net_mode"] == result["final_usb_net_mode"] == "rndis"
    assert not any("device-usb set-net" in cmd for cmd in router.log)


@pytest.mark.parametrize("mode", ["auto", "preserve", "rndis"])
def test_current_once_mode_can_expire_at_the_final_restart(monkeypatch, tmp_path, mode):
    before = 'usb_get={"net_current":"rndis","net_next":"ncm"}'
    after = 'usb_get={"net_current":"rndis"}' if mode == "rndis" else 'usb_get={"net_current":"ncm"}'
    router = _router_with_device_usb_reply(monkeypatch, tmp_path, before, after)
    result = router.provision(reboot_after=True, usb_net_mode=mode)
    changes = [cmd for cmd in router.log if "device-usb set-net" in cmd]
    if mode == "rndis":
        assert len(changes) == 1 and "set-net 'rndis' once" in changes[0]
        assert router.log.index(changes[0]) < next(i for i, cmd in enumerate(router.log) if "reboot" in cmd)
    else:
        assert not changes
    assert not result["usb_persistence_verified"]


@pytest.mark.parametrize("mode", ["auto", "preserve"])
def test_permanent_mode_requires_explicit_target_before_connecting(monkeypatch, tmp_path, mode):
    router = _Router(monkeypatch, tmp_path)
    with pytest.raises(ValueError, match="--usb-net-mode"):
        router.provision(usb_net_mode=mode, usb_net_persist=True)
    assert not router.waits and not router.log


@pytest.mark.parametrize("reply,valid", [
    ('{"net_current":"rndis","net_scope":"permanent","net_next":"rndis"}', True),
    ('{"ok":0,"net_current":"rndis","net_scope":"permanent","net_next":"rndis"}', False),
    ('{"net_current":"rndis","net_scope":"once","net_next":"rndis"}', False),
    ('{"net_current":"rndis","net_scope":"permanent","net_next":"ncm"}', False),
    ('{"net_current":"rndis","net_scope":"permanent","net_next":"rndis","net_policy_error":1}', False),
    ('{"net_current":"ncm","net_scope":"permanent","net_next":"rndis"}', False),
    ('{"net_current":"rndis"}', False),
    ('', False),
])
@pytest.mark.parametrize("disconnected", [True, False])
def test_persistence_requires_live_mode_and_saved_policy(monkeypatch, tmp_path, reply, valid, disconnected):
    router = _Router(monkeypatch, tmp_path, usb="rndis")

    def ssh(transport, cmd, **kw):
        if "device-usb set-net" in cmd and disconnected:
            return -1, "", ""
        if "device-usb get" in cmd:
            return 0, reply, ""
        return router._run(transport, cmd, **kw)

    monkeypatch.setattr(po, "ssh_run", ssh)
    options = dict(reboot_after=False, usb_net_mode="rndis", usb_net_persist=True)
    if valid:
        result = router.provision(**options)
        assert result["usb_mode_verified"] is True and result["usb_persistence_verified"] is True
        assert result["device_rebooted"] is False
    else:
        with pytest.raises(RuntimeError, match="USB network mode"):
            router.provision(**options)
        assert not (tmp_path / "openwrt_provision_report.json").exists()
    assert not router.boot


@pytest.mark.parametrize("scope", ["once", "permanent"])
def test_persistent_policy_is_verified_on_the_final_boot(monkeypatch, tmp_path, scope):
    router = _Router(monkeypatch, tmp_path, usb="ncm")

    def ssh(transport, cmd, **kw):
        if "device-usb get" in cmd:
            assert router.boot == 1
            return 0, '{"net_current":"ncm","net_next":"ncm","net_scope":"' + scope + '"}', ""
        return router._run(transport, cmd, **kw)

    monkeypatch.setattr(po, "ssh_run", ssh)
    options = dict(reboot_after=True, usb_net_mode="ncm", usb_net_persist=True)
    if scope == "permanent":
        result = router.provision(**options)
        assert result["device_rebooted"] and result["usb_persistence_verified"]
        assert router.saved("openwrt_provision_report.json")["usb_mode_verified"] is True
    else:
        with pytest.raises(RuntimeError, match="permanent USB network mode"):
            router.provision(**options)
        assert not router.saved("openwrt_provision_report.json")


def test_failed_boot_id_read_cannot_authorize_a_restart(monkeypatch):
    calls = []

    def ssh(transport, cmd, **kw):
        calls.append(cmd)
        return 1, "11111111-1111-1111-1111-111111111111", ""

    monkeypatch.setattr(po, "ssh_run", ssh)
    with pytest.raises(RuntimeError, match="boot_id"):
        po._save_and_reboot(None)
    assert len(calls) == 1
