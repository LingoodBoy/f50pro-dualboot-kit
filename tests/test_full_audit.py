"""Regression tests for the full code audit that followed v1.4.1."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import host_network as hn  # noqa: E402
from common import write_json  # noqa: E402
from gui import issue_report as ir  # noqa: E402
from gui.diagnostics import diagnose_failure, sanitize_diagnostic_text  # noqa: E402

FAKE_IMEI = "35-" + "987654-321098-7"
FAKE_ICCID = "89" + "86012345678901234F"


# ---------------------------------------------------------------- diagnosis


@pytest.mark.parametrize(
    ("log", "report", "code"),
    [
        # The write is done and verified, only the reset is unconfirmed: a power cycle, not a repair.
        ("rollback status: ROLLBACK_WRITTEN_RESET_UNCONFIRMED", None, "WRITTEN_RESET_UNCONFIRMED"),
        ("", {"status": "RESCUE_WRITTEN_RESET_UNCONFIRMED", "device_mutated": True}, "WRITTEN_RESET_UNCONFIRMED"),
        # A preview naming the trial mode is no evidence that the trial failed.
        ("mode=android_trial_with_openwrt_fallback; previous step failed", None, None),
        ("device fell back to OpenWrt", None, "ANDROID_TRIAL_FELL_BACK_TO_OPENWRT"),
        ("reading ~/.android/adbkey.pub done", None, None),
        ("Missing ADB RSA public key", None, "MISSING_ADB_KEY"),
        # Only a download makes these a network problem.
        ("Approved flash_plan.json SHA-256 mismatch: aa != bb", None, None),
        ("ssh: Connection reset by peer", None, None),
        ("download from github failed: SSL handshake", None, "GITHUB_NETWORK_ERROR"),
    ],
)
def test_diagnosis_names_the_real_cause(log: str, report: dict[str, Any] | None, code: str | None) -> None:
    got = diagnose_failure(log, failure_report=report)["code"]
    if code is None:
        assert got not in ("ANDROID_TRIAL_FELL_BACK_TO_OPENWRT", "MISSING_ADB_KEY", "GITHUB_NETWORK_ERROR")
    else:
        assert got == code


@pytest.mark.parametrize("log", ["find port failed", "fdl2: 0x8b wrong mode"])
def test_a_recorded_write_is_never_reported_as_a_mere_connection_problem(log: str) -> None:
    before = diagnose_failure(log)["code"]
    after = diagnose_failure(log, failure_report={"status": "FLASH_FAILED", "device_mutated": True, "failed_stage": "write:boot_b"})["code"]
    assert before in ("BROM_HANDSHAKE_FAILED", "FDL2_STUCK_0X8B") and after not in (before, "GENERIC_FAILURE")


# ---------------------------------------------------------------- scrubbing


@pytest.mark.parametrize("secret", ["it's me", 'say "hi"', "反斜杠\\密码", "密码"])
def test_a_secret_is_hidden_however_the_log_spells_it(secret: str) -> None:
    shell = secret.replace("'", "'\"'\"'")
    raw = f"plain {secret} | sh '{shell}' | json {json.dumps(secret)} {json.dumps(secret, ensure_ascii=False)} | repr {secret!r}"
    for clean in (sanitize_diagnostic_text(raw, secrets=[secret]), ir.sanitize_public_text(raw, secrets=[secret])):
        assert secret not in clean and shell not in clean and json.dumps(secret)[1:-1] not in clean, clean


def test_ids_in_less_common_spellings_are_hidden() -> None:
    usb = "USB" + r"\VID_19D2&PID_0246&REV_0504&MI_02" + "\\" + "ZTESERIAL99"
    clean = sanitize_diagnostic_text(f"{usb} imei {FAKE_IMEI} iccid {FAKE_ICCID}")
    assert "ZTESERIAL99" not in clean and "987654" not in clean and "86012345" not in clean, clean


@pytest.mark.parametrize(
    ("raw", "leaked"),
    [
        ("peer 2001:db8::1 refused", "db8"),
        ("peer ::ffff:8.8.4.4 refused", "8.8.4.4"),
        ("get http://user:pw@my-host.example/x failed", "my-host"),
        ("get http://admin@[2001:db8::7]/x failed", "db8"),
        ("SSID: My Home 5G", "Home"),
        ("密码：我的 秘密 口令", "秘密"),
        ("S/N ABC1234567", "ABC1234567"),
    ],
)
def test_public_text_hides_what_the_audit_found(raw: str, leaked: str) -> None:
    clean = ir.sanitize_public_text(raw)
    assert leaked not in clean, clean
    assert ir.sanitize_public_text(clean) == clean


def test_a_two_character_chinese_user_name_is_hidden(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("USERNAME", "王明")
    assert "王明" not in ir.sanitize_public_text("owner 王明 denied")


@pytest.mark.parametrize("useful", ["boot_b write failed at 12:34:56", "listening on ::1", "a::b is a C++ name? no: std::string"])
def test_public_text_keeps_things_that_only_look_like_an_address(useful: str) -> None:
    clean = ir.sanitize_public_text(useful)
    assert "12:34:56" in clean or "::1" in clean or "std::string" in clean


# ---------------------------------------------------------------- restoring the PC's network


def _windows_snapshot(path: Path, **entry: Any) -> Path:
    write_json(
        path,
        {
            "applied_static_ip": "192.168.77.12",
            "entries": [{"platform": "win64", "name": "以太网 6", "pnp_id": "USB" + r"\VID_1D6B&PID_0104&MI_00\1", "dhcp": True, **entry}],
        },
    )
    return path


def test_unplugged_windows_adapter_is_restored_through_the_registry() -> None:
    dhcp = hn._unplugged_windows_restore_script(
        "'以太网 6'", was_dhcp=True, ips=[], gateways=[], dns=[], metric=None, ipv6_enabled=True, register_dns=True
    )
    assert "New-ItemProperty -Path $reg -Name EnableDHCP -PropertyType DWord -Value 1" in dhcp
    for gone in ("IPAddress", "SubnetMask", "DefaultGateway", "NameServer", "InterfaceMetric", "RegistrationEnabled"):
        assert f"Remove-ItemProperty -Path $reg -Name {gone} " in dhcp
    assert "Set-NetIPInterface" not in dhcp and "Enable-NetAdapterBinding" in dhcp

    static = hn._unplugged_windows_restore_script(
        "'x'",
        was_dhcp=False,
        ips=[{"IPAddress": "10.1.2.3", "PrefixLength": 23}],
        gateways=["10.1.2.1"],
        dns=["1.1.1.1", "9.9.9.9"],
        metric=35,
        ipv6_enabled=False,
        register_dns=False,
    )
    for want in ("@('10.1.2.3')", "@('255.255.254.0')", "@('10.1.2.1')", "'1.1.1.1,9.9.9.9'", "InterfaceMetric -PropertyType DWord -Value 35", "Disable-NetAdapterBinding"):
        assert want in static, want


@pytest.mark.parametrize(
    ("live", "result", "status"),
    [
        ({"found": False}, {}, "already_absent_unplugged"),
        ({"found": True, "status": "Not Present", "static_ips": ["192.168.77.12"]}, {"found": True, "errors": [], "ipv6_restored": True}, "restored_dhcp"),
        ({"found": True, "status": "Not Present", "static_ips": ["192.168.77.12"]}, {"found": True, "errors": ["readback_EnableDHCP"]}, None),
        ({"found": True, "status": "Not Present", "static_ips": ["10.0.0.5"]}, {}, "skipped_user_modified"),
    ],
)
def test_restoring_an_unplugged_windows_adapter(tmp_path: Path, live: dict[str, Any], result: dict[str, Any], status: str | None) -> None:
    """It used to run the live-adapter script, which finds no such adapter once the cable is out."""
    snap = _windows_snapshot(tmp_path / "s.json")
    with (
        patch.object(hn, "_check_windows_f50_usb_disconnected", return_value={"query_ok": True, "connected_count": 0}),
        patch.object(hn, "_snapshot_windows_adapter", return_value=live),
        patch.object(hn, "_ps", return_value=json.dumps(result)) as ps,
    ):
        if status is None:
            with pytest.raises(RuntimeError, match="unplugged Windows network adapter"):
                hn.restore_network_snapshot(snap)
            return
        out = hn.restore_network_snapshot(snap)
    assert out["results"][0]["status"] == status
    assert ps.call_count == (1 if status == "restored_dhcp" else 0)


def test_linux_restores_an_unplugged_profile_and_ignores_ipv6_addresses(tmp_path: Path) -> None:
    snap = tmp_path / "linux.json"
    original = {
        "ipv4.method": "auto",
        "ipv4.addresses": "",
        "ipv4.gateway": "",
        "ipv4.never-default": "no",
        "ipv4.ignore-auto-dns": "no",
        "ipv6.method": "auto",
    }
    write_json(
        snap,
        {
            "applied_static_ip": "192.168.77.12",
            "entries": [{"platform": "linux", "iface": "usb0", "nm_connection": "f50", "nm_state": original, "ip_addr_json": []}],
        },
    )
    isolated = {**original, "ipv4.method": "manual", "ipv4.addresses": "192.168.77.12/24", "ipv4.never-default": "yes"}
    state = {"now": isolated}
    ran: list[list[str]] = []

    def priv(cmd: list[str], **_k: Any) -> subprocess.CompletedProcess[str]:
        ran.append(cmd)
        if "mod" in cmd or "modify" in cmd:
            state["now"] = original
        return subprocess.CompletedProcess(cmd, 0, "", "")

    with (
        patch.object(hn, "_check_linux_f50_usb_disconnected", return_value={"query_ok": True, "connected_count": 0}),
        patch.object(hn, "_snapshot_linux_iface", return_value={"platform": "linux", "iface": "usb0", "ip_addr_json": []}),
        patch.object(hn, "_linux_nm_state", side_effect=lambda *_a: dict(state["now"])),
        patch.object(hn.shutil, "which", return_value="/usr/bin/nmcli"),
        patch.object(hn, "_run_priv_posix", side_effect=priv),
    ):
        out = hn.restore_network_snapshot(snap)
    assert out["results"][0]["status"].startswith("restored_"), out
    assert not any("reapply" in c or "up" in c for c in ran), "there is no interface to apply it to"

    # Plugged in: the link-local IPv6 address every interface has does not mean the user changed anything.
    live = {
        "platform": "linux",
        "iface": "usb0",
        "ip_addr_json": [
            {"addr_info": [{"family": "inet", "local": "192.168.77.12"}, {"family": "inet6", "local": "fe80::1"}]}
        ],
        "nm_state": original,
    }
    with (
        patch.object(hn, "_check_linux_f50_usb_disconnected", return_value={"query_ok": True, "connected_count": 0}),
        patch.object(hn, "_snapshot_linux_iface", side_effect=[live, {**live, "ip_addr_json": []}]),
        patch.object(hn.shutil, "which", return_value="/usr/bin/nmcli"),
        patch.object(hn, "_run_priv_posix", return_value=subprocess.CompletedProcess([], 0, "", "")),
    ):
        assert hn.restore_network_snapshot(snap)["results"][0]["status"].startswith("restored_")


# ---------------------------------------------------------------- starting up


def test_a_full_or_locked_disk_starts_the_built_in_version(tmp_path: Path) -> None:
    import shutil

    root = tmp_path / "bundled"
    for sub in ("gui", "scripts", "assets"):
        shutil.copytree(REPO_ROOT / sub, root / sub, ignore=shutil.ignore_patterns("__pycache__"))
    (root / "docs").mkdir()
    shutil.copy2(REPO_ROOT / "docs" / "beginner-guide.md", root / "docs" / "beginner-guide.md")
    (root / "gui" / "flasher_app.py").write_text("def main(argv=None):\n    return 11\n", encoding="utf-8")
    with (root / "gui" / "github_updater.py").open("a", encoding="utf-8") as fh:
        fh.write("\n\n@contextlib.contextmanager\ndef _cross_process_store_lock(_d):\n    raise OSError(28, 'No space left on device')\n    yield\n")
    code = (
        "import sys, gui_bootstrap; from pathlib import Path; "
        "sys.exit(gui_bootstrap.run_bootstrap([], bundled_root=Path(sys.argv[1]), kit_store_dir=Path(sys.argv[2]), pubkey_hex='11' * 32))"
    )
    # In its own process: loading a second copy of the gui package would disturb the other tests.
    res = subprocess.run(
        [sys.executable, "-c", code, str(root), str(tmp_path / "store")],
        cwd=REPO_ROOT, capture_output=True, text=True, encoding="utf-8", timeout=60, env={**os.environ, "PYTHONIOENCODING": "utf-8"},
    )
    assert res.returncode == 11 and "本次使用内置版本" in res.stderr, res.stderr


# ---------------------------------------------------------------- the window


class _Inline:
    def __init__(self, target: Any = None, **_k: Any) -> None:
        self._target = target

    def start(self) -> None:
        self._target()


def _gui(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, hook: Any) -> list[str]:
    """Run ``hook(app)`` in a hidden window; returns the titles of the message boxes that came up."""
    from tkinter import messagebox

    from test_gui_flasher import _run_gui_hook

    boxes: list[str] = []
    for kind in ("showinfo", "showwarning", "showerror"):
        monkeypatch.setattr(messagebox, kind, lambda title, *_a, **_k: boxes.append(title))
    monkeypatch.setattr(messagebox, "askyesno", lambda title, *_a, **_k: boxes.append(title) or True)

    def wrapped(app: Any) -> None:
        app._refresh_env_cards_async = lambda *_a, **_k: None
        app.session_dir_var.set(str(tmp_path / "s"))
        hook(app)

    _run_gui_hook(monkeypatch, tmp_path, wrapped)
    return boxes


@pytest.mark.parametrize("earlier_lock", [False, True])
def test_a_worker_that_cannot_start_leaves_no_false_lock(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, earlier_lock: bool) -> None:
    import gui.flasher_app as fa

    plan = tmp_path / "s" / "build" / "flash_plan.json"
    lock = plan.parent / "rollback-run" / "active_write_intent.json"
    lock.parent.mkdir(parents=True)
    if earlier_lock:
        lock.write_text('{"attempt_id": "earlier", "state": "in_progress"}', encoding="utf-8")

    def hook(app: Any) -> None:
        monkeypatch.setattr(fa.threading, "Thread", _Inline)
        monkeypatch.setattr(app, "_worker_env_from_cfg", lambda _cfg: {})
        monkeypatch.setattr(fa.subprocess, "Popen", lambda *_a, **_k: (_ for _ in ()).throw(PermissionError(5, "Access is denied")))
        app._execute_controlled_rollback(plan, expected_plan_sha="a" * 64, expected_rollback_sha="b" * 64)
        app._drain_ui_queue()
        assert any("没能启动工作进程" in ln for ln in app.full_log_lines)

    _gui(monkeypatch, tmp_path, hook)
    assert lock.exists() is earlier_lock
    if earlier_lock:
        assert json.loads(lock.read_text(encoding="utf-8"))["attempt_id"] == "earlier"


def test_reports_still_work_with_a_mistyped_address_and_hide_saved_passwords(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from tkinter import filedialog

    import gui.flasher_app as fa

    build = tmp_path / "s" / "build"
    build.mkdir(parents=True)
    write_json(build / "openwrt-credentials.json", {"password": "GeneratedRoot77", "wifi_password": "GeneratedWifi88", "wifi_ssid": "ZhangSanHome"})
    write_json(build / "openwrt-credentials.pending.json", {"password": "PendingRoot99"})
    write_json(build / "android-ttyd-credentials.json", {"password": "TtydSecret55"})
    out = tmp_path / "report.txt"
    monkeypatch.setattr(filedialog, "asksaveasfilename", lambda **_k: str(out))

    def hook(app: Any) -> None:
        monkeypatch.setattr(fa.threading, "Thread", _Inline)
        app.custom_mirror_var.set("ftp://not a mirror")
        app.webui_host_var.set("http://user:pw@bad host/")
        with pytest.raises(ValueError):
            app._snapshot_config()
        app.log_ui("root GeneratedRoot77 wifi GeneratedWifi88 old PendingRoot99 tty TtydSecret55", "INFO")
        app._action_export_diag()
        app._drain_ui_queue()
        scrub = app._public_scrub_args(app._snapshot_config(strict=False))
        assert "ZhangSanHome" in scrub["secrets"] and "TtydSecret55" in scrub["secrets"]

    assert _gui(monkeypatch, tmp_path, hook) == ["导出成功"]
    text = out.read_text(encoding="utf-8")
    assert not [s for s in ("GeneratedRoot77", "GeneratedWifi88", "PendingRoot99", "TtydSecret55") if s in text]


def test_the_form_asks_only_for_what_the_operation_needs(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def hook(app: Any) -> None:
        app.gen_root_pw_var.set(False)  # and no password of one's own
        assert app._validate_common_form()
        app.profile_var.set("1-android-ufi")
        assert app._validate_common_form(require_wifi=True)
        app.profile_var.set("3-dual-full")
        assert not app._validate_common_form(require_wifi=True)
        app.gen_root_pw_var.set(True)
        assert app._validate_common_form(require_wifi=True)
        app.wifi_ssid_var.set("中文名称太长了一共十二个")
        assert not app._validate_common_form(require_wifi=True)

    assert _gui(monkeypatch, tmp_path, hook) == ["缺少 root 密码", "Wi-Fi 名称不能用"]


def test_switching_the_mirror_does_not_end_offline_mode(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from gui.flasher_app import PRESET_MIRRORS

    offline = next(name for name, val in PRESET_MIRRORS if val == "__OFFLINE__")

    def hook(app: Any) -> None:
        app._action_full_prepare = lambda: pytest.fail("went online")
        app.mirror_choice_var.set(offline)
        app.last_diag = {"fix_action": "switch_mirror"}
        app._run_diag_fix()
        assert app.mirror_choice_var.get() == offline

    assert _gui(monkeypatch, tmp_path, hook) == ["当前是离线模式"]


def test_a_check_result_for_another_directory_is_dropped(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def hook(app: Any) -> None:
        shown: list[Any] = []
        same = app._for_this_session_dir(shown.append)
        same("one")
        app.session_dir_var.set(str(tmp_path / "other"))
        same("two")
        assert shown == ["one"]

    _gui(monkeypatch, tmp_path, hook)


@pytest.mark.skipif(sys.platform != "win32", reason="needs a Windows desktop session")
def test_a_window_that_fails_to_open_is_closed_and_says_why(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    import tkinter
    from tkinter import messagebox

    import gui.flasher_app as fa

    blocker = tmp_path / "file"
    blocker.write_text("", encoding="utf-8")
    monkeypatch.setattr(fa, "default_workspace_dir", lambda: blocker / "ws")
    boxes: list[str] = []
    monkeypatch.setattr(messagebox, "showerror", lambda title, *_a, **_k: boxes.append(title))
    destroyed: list[bool] = []
    real = tkinter.Tk.destroy
    monkeypatch.setattr(tkinter.Tk, "destroy", lambda self: (destroyed.append(True), real(self)))
    with pytest.raises(OSError):
        fa.launch_gui(smoke_test=True)
    assert boxes == ["不能在这里运行"] and destroyed == [True]


def test_an_update_that_cannot_be_recovered_can_be_cleared(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """agy review 3 P2-2: a damaged journal blocked every later update, and no button touched it."""
    store = tmp_path / "store"
    store.mkdir()
    for name in (".activation_tx.json", "active_patch.json", "version_floor.json"):
        (store / name).write_text("{", encoding="utf-8")

    def hook(app: Any) -> None:
        restarted: list[bool] = []
        app._restart_self = lambda: restarted.append(True)
        assert app.btn_revert_patch.instate(["!disabled"])
        app.btn_revert_patch.invoke()
        assert restarted == [True]

    assert _gui(monkeypatch, tmp_path, hook) == ["上次更新没有完成", "已清除"]
    assert sorted(p.name for p in store.iterdir() if p.suffix == ".json") == ["version_floor.json"]


def test_the_protected_folder_is_checked_again_before_giving_up(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """agy review 3 P1-2: the window that is closing removes its session record while the new one checks the folder."""
    import types

    import gui.flasher_app as fa
    import gui_bootstrap

    for failures, works in ((2, True), (3, False)):
        for mod, check, good in (
            (gui_bootstrap, "_ensure_verified_admin_programdata_root", tmp_path),
            (fa, "_harden_admin_dir_acl", True),
        ):
            results = [None] * failures + [good]
            monkeypatch.setattr(mod, check, lambda *_a, _r=results: _r.pop(0))
            monkeypatch.setattr(mod.time, "sleep", lambda _s: None)
        monkeypatch.setattr(sys, "platform", "win32")
        monkeypatch.setattr(gui_bootstrap, "_is_frozen_exec", lambda: True)
        shell32 = types.SimpleNamespace(IsUserAnAdmin=lambda: 1)
        monkeypatch.setattr(gui_bootstrap.ctypes, "windll", types.SimpleNamespace(shell32=shell32), raising=False)
        store, err = gui_bootstrap._resolve_kit_store_dir(tmp_path)
        assert (store == tmp_path / "trusted-kits", err is None) == (works, works)
        monkeypatch.setattr(sys, "frozen", True, raising=False)
        monkeypatch.setattr(fa, "is_windows_admin", lambda: True)
        monkeypatch.setattr(fa, "_known_program_data_dir", lambda: tmp_path)
        if works:
            assert fa.default_trusted_runtime_dir() == tmp_path / "F50Pro-Flasher"
        else:
            with pytest.raises(RuntimeError):
                fa.default_trusted_runtime_dir()
        monkeypatch.setattr(sys, "frozen", False, raising=False)
