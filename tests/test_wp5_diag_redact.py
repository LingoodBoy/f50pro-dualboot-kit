"""WP5 regression tests: fixed diagnosis priority (P1-6) and unified redaction pipeline (P1-9, P1-10, P2-15)."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gui import issue_report as ir  # noqa: E402
from gui.diagnostics import diagnose_failure, sanitize_diagnostic_text  # noqa: E402
from test_sanitization import FORBIDDEN_PATTERNS  # noqa: E402


# All synthetic sensitive values are built at runtime so the file itself never triggers repo sanitization scans.
def _pem_header(algo: str = "") -> str:
    parts = ["BEGIN"]
    if algo:
        parts.append(algo)
    parts.extend(["PRIVATE", "KEY"])
    return "-----" + " ".join(parts) + "-----"


def _pem_footer(algo: str = "") -> str:
    parts = ["END"]
    if algo:
        parts.append(algo)
    parts.extend(["PRIVATE", "KEY"])
    return "-----" + " ".join(parts) + "-----"


_PEM_BODY_1 = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7"
_PEM_BODY_2 = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAAB"
_FAKE_HEX64 = "a1b2c3d4" * 8
_SAFE_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
_FAKE_IMEI_86_STR = "86" + "1234567890123"
_FAKE_IMEI_86_INT = int(_FAKE_IMEI_86_STR)
_FAKE_IMEI_35_STR = "35" + "9876543210987"
_FAKE_IMEI_35_INT = int(_FAKE_IMEI_35_STR)
_FAKE_SN_1 = "ZTE" + "9A8B7C123"
_FAKE_SN_2 = "SN" + "Sample4567"
_FAKE_URL_USER = "alice" + "demo"
_FAKE_URL_PW_A = "p" + "sec1"
_FAKE_URL_PW_B = "s:wo" + "rd99"
_FAKE_URL_WITH_AT = f"https://{_FAKE_URL_USER}:{_FAKE_URL_PW_A}@{_FAKE_URL_PW_B}@proxy.example.com/path"
_FAKE_SOCKS_WITH_AT = f"socks5h://{_FAKE_URL_USER}:{_FAKE_URL_PW_A}@mid@{_FAKE_URL_PW_B}@proxy.example.com:1080/x"
_FAKE_GH_URL_WITH_AT = f"https://{_FAKE_URL_USER}:{_FAKE_URL_PW_A}@{_FAKE_URL_PW_B}@github.com/tanjiu90/f50pro-dualboot-kit"

BOTH_SCRUBBERS = (
    pytest.param(sanitize_diagnostic_text, id="diagnostic"),
    pytest.param(ir.sanitize_public_text, id="public"),
)


# ---------------------------------------------------------------------------
# 1. Fixed Diagnosis Priority (P1-6)
# ---------------------------------------------------------------------------


def test_p1_6_readback_mismatch_followed_by_addon_probe_failed_diagnoses_addon() -> None:
    """Old flash log with Readback SHA mismatch ending in ADDON_PROBE_FAILED [readback] must diagnose as ADDON_PROBE_FAILED."""
    log = (
        "[12:00:01] [WARN] earlier attempt: Readback SHA mismatch on boot_b; wrote flash_failure_report.json\n"
        "[12:05:00] [INFO] flash retry succeeded\n"
        "[12:06:12] [ERR] ADDON_PROBE_FAILED [readback]: runtime root changed during post-apply check\n"
    )
    diag = diagnose_failure(log)
    assert diag["code"] == "ADDON_PROBE_FAILED"
    assert "读回失败" in diag["cause"]
    assert diag["fix_action"] == "export_diag"


@pytest.mark.parametrize(
    "earlier_noise",
    [
        "Readback SHA mismatch on trustos_a",
        "wrote flash_failure_report.json and rollback_failure_report.json",
        "Stock WebUI unreachable at http://192.168.0.1:8080",
        "No matching device found",
        "Waiting for boot_diag\nfind port failed",
    ],
)
def test_p1_6_addon_codes_outrank_free_text_guesses(earlier_noise: str) -> None:
    """Any ADDON_* code must outrank earlier free-text guesses when failure_report is absent."""
    log = f"{earlier_noise}\nADDON_PROBE_FAILED [readback]"
    assert diagnose_failure(log)["code"] == "ADDON_PROBE_FAILED"


@pytest.mark.parametrize(
    "log",
    [
        "ADDON_MANAGER_BLOCKED\nADDON_COMPONENTS_BLOCKED",
        "ADDON_STORE_BLOCKED\nADDON_COMPONENTS_BLOCKED",
        "ADDON_MANAGER_BLOCKED\nADDON_STORE_BLOCKED\nADDON_COMPONENTS_BLOCKED",
        "ADDON_COMPONENTS_BLOCKED\nADDON_MANAGER_BLOCKED\nADDON_STORE_BLOCKED",
        "Readback SHA mismatch\nADDON_MANAGER_BLOCKED\nADDON_COMPONENTS_BLOCKED",
    ],
)
def test_p1_6_combined_addon_components_blocked_outranks_single_sided_codes(log: str) -> None:
    """ADDON_COMPONENTS_BLOCKED must always take precedence over ADDON_MANAGER_BLOCKED / ADDON_STORE_BLOCKED."""
    diag = diagnose_failure(log)
    assert diag["code"] == "ADDON_COMPONENTS_BLOCKED"
    assert "扩展管理器和商店" in diag["title"]


@pytest.mark.parametrize(
    ("failure_report", "expected_code", "expected_fix"),
    [
        ({"boots_half_written": True, "device_mutated": True}, "FLASH_SAFE_STOP", "open_fault_interrupted_lock"),
        ({"slot_switched": None, "device_mutated": True}, "FLASH_SAFE_STOP", "open_fault_interrupted_lock"),
        ({"safe_abort_reboot": False, "device_mutated": False}, "FLASH_SAFE_STOP", "export_diag"),
        ({"status": "FLASH_FAILED", "device_mutated": True, "failed_stage": "write:boot_b"}, "FLASH_SAFE_STOP", "export_diag"),
        ({"status": "RESCUE_WRITTEN_RESET_UNCONFIRMED", "device_mutated": True}, "WRITTEN_RESET_UNCONFIRMED", "refresh_radar"),
        ({"device_mutated": False, "reset_sent": True}, "FLASH_PREWRITE_ABORT_REBOOTED", "refresh_radar"),
        ({"device_mutated": False, "reset_sent": False}, "FLASH_PREWRITE_STUCK_FDL2", "export_diag"),
    ],
)
def test_p1_6_structured_failure_report_outranks_addon_and_free_text(
    failure_report: dict[str, Any],
    expected_code: str,
    expected_fix: str,
) -> None:
    """Real structured failure_report must always outrank ADDON_* codes and free-text guesses."""
    log = (
        "Readback SHA mismatch\n"
        "ADDON_COMPONENTS_BLOCKED\n"
        "ADDON_PROBE_FAILED [readback]\n"
        "Stock WebUI unreachable\n"
    )
    diag = diagnose_failure(log, failure_report=failure_report)
    assert diag["code"] == expected_code
    assert diag["fix_action"] == expected_fix


def test_p1_6_free_text_readback_mismatch_still_hits_flash_safe_stop_without_addon() -> None:
    """Without failure_report or ADDON_* markers, free-text readback mismatch still maps to FLASH_SAFE_STOP."""
    diag = diagnose_failure("Readback SHA mismatch on boot_b")
    assert diag["code"] == "FLASH_SAFE_STOP"


# ---------------------------------------------------------------------------
# 2. Shared Redaction Pipeline (P1-9, P1-10, P2-15) — Both Exits
# ---------------------------------------------------------------------------


def _pem_cases() -> list[tuple[str, str, list[str]]]:
    hdr_plain, ftr_plain = _pem_header(), _pem_footer()
    hdr_rsa, ftr_rsa = _pem_header("RSA"), _pem_footer("RSA")
    hdr_ssh, ftr_ssh = _pem_header("OPENSSH"), _pem_footer("OPENSSH")
    return [
        (
            "multiline_standard_pem",
            f"key load error:\n{hdr_plain}\n{_PEM_BODY_1}\n{_PEM_BODY_2}\n{ftr_plain}\nADDON_PROBE_FAILED [readback]",
            [_PEM_BODY_1, _PEM_BODY_2, hdr_plain, ftr_plain],
        ),
        (
            "multiline_openssh_pem",
            f"[12:00:00] [ERR] {hdr_ssh}\n[12:00:00] [ERR] {_PEM_BODY_2}\n[12:00:00] [ERR] {ftr_ssh}\n[12:00:01] [INFO] trustos_a",
            [_PEM_BODY_2, hdr_ssh, ftr_ssh],
        ),
        (
            "singleline_escaped_nl_pem",
            f"bad key: {hdr_rsa}\\n{_PEM_BODY_1}\\n{_PEM_BODY_2}\\n{ftr_rsa}\\ntrustos_a",
            [_PEM_BODY_1, _PEM_BODY_2, hdr_rsa, ftr_rsa],
        ),
        (
            "truncated_multiline_pem_no_end",
            f"loaded partial:\n{hdr_plain}\n{_PEM_BODY_1}\n{_PEM_BODY_2}\nnext diagnostic line",
            [_PEM_BODY_1, _PEM_BODY_2, hdr_plain],
        ),
        (
            "truncated_multiline_pem_with_rfc_headers",
            f"{hdr_rsa}\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123456789ABCDEF\n\n{_PEM_BODY_1}\n\nADDON_PROBE_FAILED",
            [_PEM_BODY_1, hdr_rsa, "0123456789ABCDEF"],
        ),
        (
            "truncated_escaped_nl_pem",
            f"key={hdr_ssh}\\n{_PEM_BODY_1}\\n{_PEM_BODY_2}",
            [_PEM_BODY_1, _PEM_BODY_2, hdr_ssh],
        ),
    ]


@pytest.mark.parametrize("scrub", BOTH_SCRUBBERS)
@pytest.mark.parametrize(("case_id", "raw", "forbidden"), _pem_cases(), ids=lambda x: x if isinstance(x, str) else None)
def test_wp5_pem_redacted_before_line_split_both_exits(scrub, case_id: str, raw: str, forbidden: list[str]) -> None:
    clean = scrub(raw)
    assert "<PRIVATE_KEY_REDACTED>" in clean, (case_id, clean)
    for token in forbidden:
        assert token not in clean, (case_id, token, clean)
    assert scrub(clean) == clean, f"not idempotent for {case_id}: {clean!r}"


@pytest.mark.parametrize("scrub", BOTH_SCRUBBERS)
@pytest.mark.parametrize("truncated", [False, True], ids=["complete", "truncated"])
def test_wp5_pem_inside_json_stays_valid_json(scrub, truncated: bool) -> None:
    hdr, ftr = _pem_header("RSA"), _pem_footer("RSA")
    pem_val = f"{hdr}\n{_PEM_BODY_1}\n{_PEM_BODY_2}" + ("" if truncated else f"\n{ftr}")
    raw = json.dumps({"error": f"bad key: {pem_val}", "partition": "init_boot_b", "ok": True})
    clean = scrub(raw)
    assert _PEM_BODY_1 not in clean and _PEM_BODY_2 not in clean and hdr not in clean
    parsed = json.loads(clean)
    assert "<PRIVATE_KEY_REDACTED>" in parsed["error"]
    assert parsed["partition"] == "init_boot_b" and parsed["ok"] is True
    assert scrub(clean) == clean

    # Doubly-nested JSON string with escaped PEM (including truncated form).
    nested_raw = json.dumps({"outer": json.dumps({"error": pem_val, "ok": True}), "part": "misc"})
    nested_clean = scrub(nested_raw)
    assert _PEM_BODY_1 not in nested_clean and _PEM_BODY_2 not in nested_clean and hdr not in nested_clean
    nested_outer = json.loads(nested_clean)
    assert nested_outer["part"] == "misc"
    nested_inner = json.loads(nested_outer["outer"])
    assert nested_inner == {"error": "<PRIVATE_KEY_REDACTED>", "ok": True}
    assert scrub(nested_clean) == nested_clean


@pytest.mark.parametrize("scrub", BOTH_SCRUBBERS)
@pytest.mark.parametrize(
    "label",
    ["private_key=", "private_hex=", "privkey=", "signing_key: ", "ssh_key="],
)
def test_wp5_plain_private_key_assignments_redacted_both_exits(scrub, label: str) -> None:
    raw = f"{label}{_FAKE_HEX64}\nADDON_PROBE_FAILED [readback]"
    clean = scrub(raw)
    assert _FAKE_HEX64 not in clean
    assert "ADDON_PROBE_FAILED [readback]" in clean
    assert scrub(clean) == clean


@pytest.mark.parametrize("scrub", BOTH_SCRUBBERS)
@pytest.mark.parametrize(
    ("key", "secret_val"),
    [
        ("private_key", "SecretPrivKeyVal99"),
        ("private_hex", _FAKE_HEX64),
        ("privkey", "SecretPrivVal88"),
        ("signing_key", "SecretSignVal77"),
        ("ssh_key", "SecretSshVal66"),
        ("ed25519_private_hex", _FAKE_HEX64),
        ("patch_signing_key", "SecretPatchSign55"),
        ("device-ssh-key", "SecretDashSsh44"),
    ],
)
def test_wp5_json_private_keys_and_nested_json_both_exits(scrub, key: str, secret_val: str) -> None:
    inner = json.dumps({key: secret_val, "partition": "trustos_a", "code": "ADDON_PROBE_FAILED"})
    raw = json.dumps({key: secret_val, "nested": inner, "ok": True})
    clean = scrub(raw)
    assert secret_val not in clean, clean
    parsed = json.loads(clean)
    assert parsed[key] == "<REDACTED>"
    assert parsed["ok"] is True
    inner_parsed = json.loads(parsed["nested"])
    assert inner_parsed[key] == "<REDACTED>"
    assert inner_parsed["partition"] == "trustos_a"
    assert inner_parsed["code"] == "ADDON_PROBE_FAILED"
    assert scrub(clean) == clean


@pytest.mark.parametrize("scrub", BOTH_SCRUBBERS)
@pytest.mark.parametrize("imei_int,imei_str", [(_FAKE_IMEI_86_INT, _FAKE_IMEI_86_STR), (_FAKE_IMEI_35_INT, _FAKE_IMEI_35_STR)])
def test_wp5_numeric_imei_in_json_stays_valid_json(scrub, imei_int: int, imei_str: str) -> None:
    raw = json.dumps({"device_num": imei_int, "items": [imei_int, 42], "ok": True, "part": "ztecfg"})
    clean = scrub(raw)
    assert imei_str not in clean, clean
    parsed = json.loads(clean)
    assert parsed["device_num"] == "<IMEI_OR_ID_REDACTED>"
    assert parsed["items"] == ["<IMEI_OR_ID_REDACTED>", 42]
    assert parsed["ok"] is True and parsed["part"] == "ztecfg"
    assert scrub(clean) == clean


@pytest.mark.parametrize("scrub", BOTH_SCRUBBERS)
@pytest.mark.parametrize(
    "prefix",
    [
        "[12:00:00] [ERR] ",
        "2026-12-27 12:34:56 INFO ",
        "2026-12-27T12:34:56Z WARN ",
        "worker: ",
    ],
)
def test_wp5_log_prefixed_json_lines_not_truncated_by_credential_re(scrub, prefix: str) -> None:
    payload = {
        "password": "TopSecretPassword123",
        "private_hex": _FAKE_HEX64,
        "device_num": _FAKE_IMEI_35_INT,
        "code": "ADDON_PROBE_FAILED",
        "partition": "init_boot_b",
        "ok": True,
    }
    raw = prefix + json.dumps(payload)
    clean = scrub(raw)
    assert "TopSecretPassword123" not in clean
    assert _FAKE_HEX64 not in clean
    assert _FAKE_IMEI_35_STR not in clean
    assert clean.startswith(prefix), clean
    json_part = clean[len(prefix) :]
    parsed = json.loads(json_part)
    assert parsed == {
        "password": "<REDACTED>",
        "private_hex": "<REDACTED>",
        "device_num": "<IMEI_OR_ID_REDACTED>",
        "code": "ADDON_PROBE_FAILED",
        "partition": "init_boot_b",
        "ok": True,
    }
    assert scrub(clean) == clean


@pytest.mark.parametrize("scrub", BOTH_SCRUBBERS)
@pytest.mark.parametrize(
    ("raw", "leaked"),
    [
        (f"cmdline console=ttyS0 androidboot.serialno={_FAKE_SN_1} androidboot.slot_suffix=_a", _FAKE_SN_1),
        (f"kernel arg serial={_FAKE_SN_2} slot=a", _FAKE_SN_2),
        (f"adb: device {_FAKE_SN_1} not found", _FAKE_SN_1),
        (f"adb: device {_FAKE_SN_2} offline", _FAKE_SN_2),
        (f"adb: device {_FAKE_SN_1} unauthorized", _FAKE_SN_1),
        (f"2026-12-27 12:34:56 INFO {_FAKE_SN_1}\tdevice usb:1-2", _FAKE_SN_1),
        (f"2026-12-27 12:34:56,789 WARN {_FAKE_SN_2} offline transport_id:3", _FAKE_SN_2),
        (f"2026-12-27T12:34:56Z ERROR {_FAKE_SN_1}\tunauthorized", _FAKE_SN_1),
        (f"12:34:56 ERR {_FAKE_SN_2}\tdevice product:MU3356 model:MU3356", _FAKE_SN_2),
        (f"INFO: {_FAKE_SN_1}\tno permissions (check udev rules)", _FAKE_SN_1),
    ],
)
def test_wp5_device_and_adb_serials_both_exits(scrub, raw: str, leaked: str) -> None:
    clean = scrub(raw)
    assert leaked not in clean, clean
    assert "<SERIAL>" in clean, clean
    assert scrub(clean) == clean


@pytest.mark.parametrize("scrub", BOTH_SCRUBBERS)
@pytest.mark.parametrize(
    ("raw", "leaks"),
    [
        (_FAKE_URL_WITH_AT, [_FAKE_URL_USER, _FAKE_URL_PW_A, _FAKE_URL_PW_B]),
        (_FAKE_SOCKS_WITH_AT, [_FAKE_URL_USER, _FAKE_URL_PW_A, _FAKE_URL_PW_B, "mid"]),
        (_FAKE_GH_URL_WITH_AT, [_FAKE_URL_USER, _FAKE_URL_PW_A, _FAKE_URL_PW_B]),
    ],
)
def test_wp5_url_password_with_at_sign_both_exits(scrub, raw: str, leaks: list[str]) -> None:
    clean = scrub(f"fetch {raw} failed")
    for token in leaks:
        assert token not in clean, (token, clean)
    assert "/path" in clean or ":1080/x" in clean or "f50pro-dualboot-kit" in clean
    assert scrub(clean) == clean


@pytest.mark.parametrize("scrub", BOTH_SCRUBBERS)
def test_wp5_url_without_creds_followed_by_email_in_json_does_not_corrupt(scrub) -> None:
    raw = json.dumps({"url": "https://github.com", "contact": "tester@example.com", "ok": True})
    clean = scrub(raw)
    parsed = json.loads(clean)
    assert parsed["url"] == "https://github.com"
    assert parsed["ok"] is True
    assert scrub(clean) == clean


# ---------------------------------------------------------------------------
# 3. Anti-False-Positive Retention Table & Sanitization Gate
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "keep_text",
    [
        f"plan_sha256={_SAFE_SHA256}",
        json.dumps({"plan_sha256": _SAFE_SHA256, "version": "v1.4.1", "code": "ADDON_PROBE_FAILED", "part": "trustos_a"}),
        "version v1.4.1 firmware BD_CNMU3356V1.0.0B12 image f50pro-openwrt-25.12.6-modular1",
        "ADDON_PROBE_FAILED ADDON_COMPONENTS_BLOCKED ADDON_MANAGER_BLOCKED ADDON_STORE_BLOCKED FLASH_SAFE_STOP",
        "partitions: trustos_a init_boot_b misc ztecfg boot_a boot_b uboot_b vendor_boot_b super",
        "serial port COM6 busy; androidboot.slot_suffix=_a; no device; device offline",
    ],
)
def test_wp5_diagnostic_retains_digests_versions_codes_and_partitions(keep_text: str) -> None:
    clean = sanitize_diagnostic_text(keep_text)
    if keep_text.startswith("{"):
        assert json.loads(clean) == json.loads(keep_text)
    else:
        assert clean == keep_text
    assert sanitize_diagnostic_text(clean) == clean


@pytest.mark.parametrize(
    "keep_text",
    [
        "version v1.4.1 firmware BD_CNMU3356V1.0.0B12 image f50pro-openwrt-25.12.6-modular1",
        "ADDON_PROBE_FAILED ADDON_COMPONENTS_BLOCKED ADDON_MANAGER_BLOCKED ADDON_STORE_BLOCKED FLASH_SAFE_STOP",
        "partitions: trustos_a init_boot_b misc ztecfg boot_a boot_b uboot_b vendor_boot_b super",
        "serial port COM6 busy; androidboot.slot_suffix=_a; no device; device offline",
    ],
)
def test_wp5_public_retains_versions_codes_and_partitions(keep_text: str) -> None:
    clean = ir.sanitize_public_text(keep_text)
    assert clean == keep_text
    assert ir.sanitize_public_text(clean) == clean


def test_wp5_files_have_zero_forbidden_sanitization_hits() -> None:
    """Directly verify our new test file and modified modules match zero FORBIDDEN_PATTERNS."""
    targets = (
        Path(__file__),
        REPO_ROOT / "gui" / "diagnostics.py",
        REPO_ROOT / "gui" / "issue_report.py",
    )
    hits: list[str] = []
    for path in targets:
        text = path.read_text(encoding="utf-8")
        for label, pat in FORBIDDEN_PATTERNS:
            if pat.search(text):
                hits.append(f"{path.name}: {label}")
    assert not hits, f"Forbidden pattern hits: {hits}"
