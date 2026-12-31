"""Verify OpenWrt identity and LuCI responses using only synthetic evidence."""
from __future__ import annotations

import io
import urllib.error

import pytest

import verify_e2e as ve


def evaluate(report):
    return ve.evaluate_e2e_checks(
        profile_id="2-dual-stock-openwrt", host_routes={}, android={},
        openwrt={"reachable": True, "slot_suffix": "_b", "luci_http_status": 200, **report},
    )


def test_model_file_alone_does_not_prove_openwrt_is_running():
    evidence = ve._parse_openwrt_boot_evidence("model=f50pro\nlinux_slot=b\nopenwrt_id=\n")
    verdict = evaluate(evidence)
    assert verdict["checks"]["openwrt_ssh"]["status"] == "FAIL"
    assert verdict["overall_status"] == "FAIL"


def test_legacy_summary_can_identify_openwrt_by_active_os():
    assert evaluate({"active_os": "openwrt"})["overall_status"] == "PASS"


def test_explicit_probe_error_overrides_login_markers():
    verdict = evaluate({"active_os": "openwrt", "luci_login_detected": True, "luci_http_error": "connection lost"})
    assert verdict["checks"]["openwrt_luci"]["status"] == "FAIL"


@pytest.mark.parametrize("status,body,expected", [
    (200, b"", False),
    (200, b"<title>OpenWrt</title><p>Maintenance in progress</p>", False),
    (200, b'<meta http-equiv="refresh" content="0; URL=/cgi-bin/luci/" />', True),
    (200, b'<meta content="0; url=cgi-bin/luci" http-equiv="Refresh">', True),
    (200, b'<form action="/cgi-bin/luci/admin/"></form>', True),
    (200, b'<input name="luci_username"><input name="luci_password">', True),
    (200, b'<script src="/luci-static/resources/luci.js?v=1"></script>', True),
    (200, b'<meta http-equiv="refresh" content="0; url=//other.invalid/cgi-bin/luci/">', False),
    (200, b'<form action="//other.invalid/cgi-bin/luci/"><input name="luci_username">'
          b'<input name="luci_password"></form>', False),
    (200, b'<base href="https://other.invalid/"><form action="/cgi-bin/luci/"></form>', False),
    (200, b'<form action="/cgi-bin/luci/../other"></form>', False),
    (200, b'<!-- <form action="/cgi-bin/luci/"></form> -->Maintenance', False),
    (403, b'<html><title>OpenWrt - LuCI</title><form action="/cgi-bin/luci/"></form></html>', True),
    (403, b"<p>OpenWrt maintenance</p>", False),
    (503, b'<form action="/cgi-bin/luci/"></form>', False),
])
def test_only_luci_responses_pass_live_check(monkeypatch, status, body, expected):
    def respond(url, timeout):
        if status >= 400:
            raise urllib.error.HTTPError(url, status, "unavailable", {}, io.BytesIO(body))
        response = io.BytesIO(body)
        response.status = status
        return response

    monkeypatch.setattr(ve.urllib.request, "urlopen", respond)
    report = {"active_os": "openwrt", "model": "f50pro", "luci_login_detected": True}
    assert ve._probe_luci("router.invalid", report) is expected
    assert report["luci_http_status"] == status
    assert evaluate(report)["checks"]["openwrt_luci"]["status"] == ("PASS" if expected else "FAIL")


@pytest.mark.parametrize("location,expected", [
    ("/cgi-bin/luci/", True),
    ("https://router.invalid/cgi-bin/luci/admin/", True),
    ("https://other.invalid/cgi-bin/luci/", False),
    ("/cgi-bin/luci-fake/", False),
])
def test_redirect_must_lead_to_luci_on_this_device(monkeypatch, location, expected):
    def redirect(url, timeout):
        response = io.BytesIO()
        response.status = 302
        response.headers = {"Location": location}
        return response

    monkeypatch.setattr(ve.urllib.request, "urlopen", redirect)
    assert ve._probe_luci("router.invalid", {}) is expected


def test_exhausted_redirect_loop_is_not_a_working_login(monkeypatch):
    def redirect_loop(url, timeout):
        raise urllib.error.HTTPError(url, 302, "loop", {"Location": "/cgi-bin/luci/"}, io.BytesIO())

    monkeypatch.setattr(ve.urllib.request, "urlopen", redirect_loop)
    assert not ve._probe_luci("router.invalid", {})


def test_off_device_redirect_does_not_copy_the_url_into_the_error(monkeypatch):
    def redirect(url, timeout):
        ve._SameHostRedirectHandler("router.invalid").redirect_request(
            None, None, 302, "", {}, "https://other.invalid/cgi-bin/luci/?session=SamplePrivate",
        )

    monkeypatch.setattr(ve.urllib.request, "urlopen", redirect)
    report = {}
    assert not ve._probe_luci("router.invalid", report)
    assert "SamplePrivate" not in str(report)


def test_failed_read_cannot_reuse_a_previous_success(monkeypatch):
    class BrokenPage(io.BytesIO):
        status = 200

        def read(self, size):
            raise OSError("connection lost")

    monkeypatch.setattr(ve.urllib.request, "urlopen", lambda url, timeout: BrokenPage())
    report = {"active_os": "openwrt", "luci_login_detected": True}
    assert not ve._probe_luci("router.invalid", report)
    assert evaluate(report)["checks"]["openwrt_luci"]["status"] == "FAIL"


def test_mismatched_distro_does_not_prove_openwrt():
    evidence = ve._parse_openwrt_boot_evidence("model=f50pro\nlinux_slot=b\nopenwrt_id=other\n")
    assert evidence["active_os"] == "UNKNOWN"
