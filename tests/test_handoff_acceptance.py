"""Offline post-boot and diagnostic regressions from the 1e9f316 review."""
import builtins
import io
import json
from pathlib import Path
import subprocess
from unittest.mock import patch

import pytest

import provision_android as pa
import verify_e2e as ve
from gui import diagnostics as diag, issue_report as ir


@pytest.mark.parametrize("mode,actual,expected", [
    ("rndis", "rndis", "PASS"), ("rndis", "ncm", "FAIL"), ("ecm", "unknown", "FAIL"),
    ("ncm", None, "FAIL"), ("auto", "ncm", "PASS"), ("preserve", "ecm", "PASS"),
])
def test_f1_final_mode_check(mode, actual, expected):
    ow = dict(reachable=True, model="f50pro", active_os="openwrt", slot_suffix="_b", luci_http_status=200,
              luci_login_detected=True, usb_mode=actual)
    verdict = ve.evaluate_e2e_checks(profile_id="3-dual-full", host_routes={"usb_default_route_leak": False},
                                     android={}, openwrt=ow, expected_active_os="openwrt", expected_usb_net_mode=mode)
    assert verdict["overall_status"] == expected


@pytest.mark.parametrize("a,b", [(0, 0), (1, 0), (0, 1)])
def test_f2_nonzero_exit_never_proves_services(a, b):
    ports = ('LISTEN 0 1 *:2333 *:* users:(("app",pid=42,fd=8))\n'
             'LISTEN 0 1 192.168.0.1%br0:1146 *:* users:(("ttyd",pid=130,fd=3))')
    procs = ("u0_a123 42 1 0 com.minikano.f50_sms\n"
             "root 130 1 0 ttyd --writable --port 1146 --interface br0 /data/adb/ufi-ttyd-login.sh")
    replies = [subprocess.CompletedProcess([], a, ports, ""), subprocess.CompletedProcess([], b, procs, "")]
    with (patch.object(pa.subprocess, "run", side_effect=replies),
          patch.object(pa, "resolve_android_su_bin", return_value="su")):
        assert pa._probe_android_services(Path("mock"), serial="mock") is (not a and not b)


FORM = b'<form action="/cgi-bin/luci/"></form>'
OFF = b'<meta http-equiv="refresh" content="0;url=https://external.invalid/">'


@pytest.mark.parametrize("legacy", [False, True])
@pytest.mark.parametrize("status,body,allow", [
    (200, FORM, True), (403, FORM, True), (302, b"/cgi-bin/luci/", True),
    (200, b'<!doctype html><html><head><title>Login</title></head>' + FORM + b'</html>', True),
    (200, FORM + b" " * 32768 + OFF, False),
    (302, b"//external.invalid/cgi-bin/luci/", False),
    (200, FORM + OFF, False), (200, OFF + FORM, False),
    (200, FORM + b'<button formaction="//external.invalid/">', False),
    (403, b'<input formaction="&#47;&#47;external.invalid/">' + FORM, False),
    (200, b'<script>var s = \' <form action="/cgi-bin/luci/"> \';</script>', False),
])
def test_f3_w1_luci_with_or_without_html_module(monkeypatch, legacy, status, body, allow):
    original = builtins.__import__

    def load(name, *args, **kwargs):
        if legacy and name.split(".")[0] == "html":
            raise ModuleNotFoundError(name)
        return original(name, *args, **kwargs)

    response = io.BytesIO(body)
    response.status = status
    response.headers = {"Location": body.decode()} if status == 302 else {}
    monkeypatch.setattr(ve.urllib.request, "urlopen", lambda *a, **kw: response)
    monkeypatch.setattr(builtins, "__import__", load)
    assert ve._probe_luci("router.invalid", {}) is allow


@pytest.mark.parametrize("kind", ["serial", "wifi", "ssid"])
def test_f4_f5_public_and_local_exports(kind):
    sample = "SyntheticSample"
    entry = {
        "serial": f"[12:34:56] [INFO] {sample} device model:MU3356",
        "wifi": json.dumps({"message": json.dumps({".type": "wifi-iface", "key": sample, "ok": True}), "ok": True}),
        "ssid": json.dumps({"ssid": sample, "ok": True}),
    }[kind]
    for sanitize in (diag.sanitize_diagnostic_text, ir.sanitize_public_text):
        safe = sanitize(entry)
        assert sample not in safe
        assert sanitize(safe) == safe
        if kind != "serial":
            assert json.loads(safe)["ok"] is True
        if kind == "wifi":
            assert json.loads(json.loads(safe)["message"])["ok"] is True
    failure = ir.describe_failure(step="verify", error_type="RuntimeError", message=entry)
    report = ir.build_issue_report(failure, kit_version="offline", source="GUI", host_facts={})
    assert sample not in str(report)
    assert sample not in ir.build_issue_url(report["title"], report["body"])
