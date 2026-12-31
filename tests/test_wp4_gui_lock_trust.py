"""Offline regression tests for WP4: GUI cross-process write lock, source pubkey, atomic Windows ACL, and addon disables."""
from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import json
import os
import signal
import subprocess
import sys
import types
from pathlib import Path
from typing import Any

import pytest

from gui import flasher_app as fa
from gui import patch_manager as pm
import gui_bootstrap as gb


_SUBPROC_HOLD_LOCK_CODE = r"""
import json, os, sys, pathlib
sys.path.insert(0, sys.argv[1])
from gui import flasher_app as fa

run_dir = pathlib.Path(sys.argv[2])
mode = sys.argv[3]
lock = fa._WriteLock(run_dir, state="flash_state.json", report="flash_failure_report.json", operation="auto_flash")
aid = lock._record["attempt_id"]
print(f"LOCKED:{os.getpid()}:{aid}", flush=True)
if mode == "hold":
    cmd = sys.stdin.readline().strip()
    if cmd == "release":
        lock.release()
    elif cmd == "settle":
        lock.settle_failure(rc=1)
    print("DONE", flush=True)
"""


def _force_kill_pid(pid: int) -> None:
    if sys.platform == "win32":
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
        kernel32.TerminateProcess.restype = wintypes.BOOL
        kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        kernel32.WaitForSingleObject.restype = wintypes.DWORD
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        # PROCESS_TERMINATE (0x0001) | SYNCHRONIZE (0x00100000)
        handle = kernel32.OpenProcess(0x00100001, False, int(pid))
        if handle:
            try:
                kernel32.TerminateProcess(handle, 9)
                kernel32.WaitForSingleObject(handle, 10000)
            finally:
                kernel32.CloseHandle(handle)
    else:
        os.kill(int(pid), signal.SIGKILL)


def _spawn_lock_child(repo_root: Path, run_dir: Path, mode: str) -> subprocess.Popen[str]:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.Popen(
        [sys.executable, "-B", "-c", _SUBPROC_HOLD_LOCK_CODE, str(repo_root), str(run_dir), mode],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
    )


def _current_windows_user_sid(info_class: int = 1) -> str:
    """TokenUser (1), or TokenOwner (4): who owns what this process creates, the Administrators group when elevated."""
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    class _SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]

    class _TOKEN_USER(ctypes.Structure):
        _fields_ = [("User", _SID_AND_ATTRIBUTES)]

    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL

    tok = wintypes.HANDLE()
    assert advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x0008, ctypes.byref(tok))
    try:
        needed = wintypes.DWORD(0)
        advapi32.GetTokenInformation(tok, info_class, None, 0, ctypes.byref(needed))
        buf = ctypes.create_string_buffer(needed.value)
        assert advapi32.GetTokenInformation(tok, info_class, buf, needed.value, ctypes.byref(needed))
        tu = ctypes.cast(buf, ctypes.POINTER(_TOKEN_USER)).contents
        sid_ptr = wintypes.LPWSTR()
        assert advapi32.ConvertSidToStringSidW(tu.User.Sid, ctypes.byref(sid_ptr))
        try:
            return str(sid_ptr.value or "")
        finally:
            kernel32.LocalFree(sid_ptr)
    finally:
        kernel32.CloseHandle(tok)


def _set_windows_unprotected_user_only_acl(path: Path, user_sid: str) -> None:
    """Grant only user_sid in an UNPROTECTED DACL (SE_DACL_PROTECTED cleared)."""
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.ULONG),
    ]
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
    advapi32.GetSecurityDescriptorDacl.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.BOOL),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.BOOL),
    ]
    advapi32.GetSecurityDescriptorDacl.restype = wintypes.BOOL
    advapi32.SetNamedSecurityInfoW.argtypes = [
        wintypes.LPCWSTR,
        ctypes.c_int,
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    advapi32.SetNamedSecurityInfoW.restype = wintypes.DWORD
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]

    sd = ctypes.c_void_p()
    assert advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        f"D:(A;OICI;FA;;;{user_sid})", 1, ctypes.byref(sd), None
    )
    try:
        dacl_pres = wintypes.BOOL()
        dacl = ctypes.c_void_p()
        dacl_def = wintypes.BOOL()
        assert advapi32.GetSecurityDescriptorDacl(sd, ctypes.byref(dacl_pres), ctypes.byref(dacl), ctypes.byref(dacl_def))
        # DACL_SECURITY_INFORMATION (0x4) | UNPROTECTED_DACL_SECURITY_INFORMATION (0x20000000)
        rc = advapi32.SetNamedSecurityInfoW(str(path), 1, 0x00000004 | 0x20000000, None, None, dacl.value, None)
        assert rc == 0
    finally:
        kernel32.LocalFree(sd)


# ---------------------------------------------------------------------------
# P1-8: Cross-process OS write lock & attempt_id ownership
# ---------------------------------------------------------------------------


def test_wp4_dual_process_write_lock_preserves_files_byte_for_byte(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    run_dir = tmp_path / "build" / "flash-run"
    run_dir.mkdir(parents=True)
    state_path = run_dir / "flash_state.json"
    state_bytes = b'{"status":"FLASH_STARTED","device_mutated":false}\n'
    state_path.write_bytes(state_bytes)

    p1 = _spawn_lock_child(repo_root, run_dir, "hold")
    holder_pid: int | None = None
    try:
        assert p1.stdout is not None and p1.stdin is not None
        line = p1.stdout.readline().strip()
        assert line.startswith("LOCKED:"), f"Child 1 failed to lock: {line!r} stderr={p1.stderr.read() if p1.stderr else ''}"
        holder_pid = int(line.split(":", 2)[1])

        # Simulate an existing report on disk while child 1 holds the lock:
        # child 2 MUST fail before renaming report to .prev.json or mutating any file.
        report_path = run_dir / "flash_failure_report.json"
        report_bytes = b'{"reason":"sentinel-report","slot_switched":false}\n'
        report_path.write_bytes(report_bytes)

        intent_path = run_dir / "active_write_intent.json"
        intent_bytes = intent_path.read_bytes()

        # Lock file must live outside run_dir and never reuse .workspace.lock.
        assert not (run_dir / ".workspace.lock").exists()
        assert not (run_dir.parent / ".workspace.lock").exists()
        assert not list(run_dir.glob("*.lock"))

        p2 = _spawn_lock_child(repo_root, run_dir, "probe")
        out2, err2 = p2.communicate(timeout=15)
        assert p2.returncode != 0, f"Second process unexpectedly acquired lock: stdout={out2!r} stderr={err2!r}"

        # Byte-for-byte unchanged: intent, report (not renamed to .prev.json), and state.
        assert intent_path.read_bytes() == intent_bytes
        assert report_path.read_bytes() == report_bytes
        assert not report_path.with_suffix(".prev.json").exists()
        assert state_path.read_bytes() == state_bytes

        p1.stdin.write("release\n")
        p1.stdin.flush()
        out1, _err1 = p1.communicate(timeout=15)
        assert p1.returncode == 0 and "DONE" in out1
        assert not intent_path.exists()
    finally:
        if holder_pid is not None and p1.poll() is None:
            _force_kill_pid(holder_pid)
        if p1.poll() is None:
            p1.kill()
            p1.wait(timeout=10)


def test_wp4_killed_holder_releases_os_lock_but_preserves_unfinished_intent(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    run_dir = tmp_path / "build" / "flash-run"
    run_dir.mkdir(parents=True)

    p1 = _spawn_lock_child(repo_root, run_dir, "hold")
    holder_pid: int | None = None
    try:
        assert p1.stdout is not None
        line = p1.stdout.readline().strip()
        assert line.startswith("LOCKED:")
        _tag, pid_str, killed_aid = line.split(":", 2)
        holder_pid = int(pid_str)
        # While child 1 is alive, another attempt must be refused by the OS lock.
        with pytest.raises((OSError, RuntimeError)):
            fa._WriteLock(run_dir, state="flash_state.json", report="flash_failure_report.json", operation="auto_flash")
    finally:
        # Force-kill the actual Python process holding the OS lock (on Windows venvlauncher spawns a child).
        if holder_pid is not None:
            _force_kill_pid(holder_pid)
        if p1.poll() is None:
            p1.kill()
        p1.wait(timeout=10)

    intent_path = run_dir / "active_write_intent.json"
    assert intent_path.is_file()
    raw_before = intent_path.read_bytes()
    rec_before = json.loads(raw_before.decode("utf-8"))
    assert rec_before["attempt_id"] == killed_aid and rec_before["state"] == "in_progress"

    # A new process/attempt can acquire the OS lock after forced kill,
    # and still observes the unfinished earlier attempt (restoring it if it stops without writing).
    lock2 = fa._WriteLock(run_dir, state="flash_state.json", report="flash_failure_report.json", operation="auto_flash")
    assert lock2._previous is not None
    assert not lock2.settle_failure(rc=1)
    assert intent_path.read_bytes() == raw_before


def test_wp4_release_checks_attempt_id_ownership_and_temp_name_includes_attempt_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_dir = tmp_path / "flash-run"
    seen_tmp_names: list[str] = []
    real_replace = os.replace

    def spy_replace(src: Any, dst: Any) -> None:
        seen_tmp_names.append(Path(src).name)
        real_replace(src, dst)

    monkeypatch.setattr(fa.os, "replace", spy_replace)
    lock = fa._WriteLock(run_dir, state="flash_state.json", report="flash_failure_report.json", operation="auto_flash")
    aid = lock._record["attempt_id"]
    assert f"active_write_intent.{aid}.tmp" in seen_tmp_names

    # Overwrite active_write_intent.json with someone else's attempt_id.
    foreign = '{"attempt_id": "foreign-attempt-0001", "state": "in_progress"}\n'
    lock.path.write_text(foreign, encoding="utf-8")
    lock.release()

    # Foreign intent must NOT be unlinked, yet the OS lock must be released.
    assert lock.path.read_text(encoding="utf-8") == foreign
    lock2 = fa._WriteLock(run_dir, state="flash_state.json", report="flash_failure_report.json", operation="auto_flash")
    lock2.release()
    assert not lock2.path.exists()


def test_wp4_same_process_consecutive_attempts_and_error_releases_os_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_dir = tmp_path / "flash-run"

    # Consecutive release / settle_failure / release cycles in the same process.
    for _ in range(3):
        l1 = fa._WriteLock(run_dir, state="flash_state.json", report="flash_failure_report.json", operation="auto_flash")
        with pytest.raises((OSError, RuntimeError)):
            fa._WriteLock(run_dir, state="flash_state.json", report="flash_failure_report.json", operation="auto_flash")
        l1.release()
        assert not l1.path.exists()

    # Failed __init__ (disk full) must release OS lock so the next attempt can acquire it.
    with monkeypatch.context() as mp:
        mp.setattr(Path, "write_text", lambda *_a, **_k: (_ for _ in ()).throw(OSError(28, "No space left")))
        with pytest.raises(OSError):
            fa._WriteLock(run_dir, state="flash_state.json", report="flash_failure_report.json", operation="auto_flash")
    l_after_init_err = fa._WriteLock(run_dir, state="flash_state.json", report="flash_failure_report.json", operation="auto_flash")

    # Exception raised inside _settle_records must still release OS lock.
    monkeypatch.setattr(l_after_init_err, "_settle_records", lambda **_k: (_ for _ in ()).throw(RuntimeError("boom")))
    with pytest.raises(RuntimeError, match="boom"):
        l_after_init_err.settle_failure(rc=1)

    l_final = fa._WriteLock(run_dir, state="flash_state.json", report="flash_failure_report.json", operation="auto_flash")
    l_final.release()
    assert not l_final.path.exists()


# ---------------------------------------------------------------------------
# P2-17: Atomic CreateDirectoryW + root-only SE_DACL_PROTECTED + LocalFree(sd)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(sys.platform != "win32", reason="Windows NTFS ACL semantics")
def test_wp4_windows_acl_root_protected_and_child_inherited_and_unprotected_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    user_sid = _current_windows_user_sid()
    user_sddl = f"O:{user_sid}D:P(A;OICI;FA;;;{user_sid})"

    for mod in (gb, fa):
        monkeypatch.setattr(mod, "_SAFE_ADMIN_SIDS", frozenset({user_sid, _current_windows_user_sid(4)}))
        monkeypatch.setattr(mod, "_ADMIN_ROOT_SDDL", user_sddl)
    monkeypatch.setattr(fa, "is_windows_admin", lambda: True)

    # 1. Atomic root creation sets SE_DACL_PROTECTED on root in a single CreateDirectoryW call
    # (no mkdir + post-hoc SetNamedSecurityInfoW TOCTOU window); children inherit ACEs without SE_DACL_PROTECTED.
    prog_ok = tmp_path / "prog_ok"
    prog_ok.mkdir()
    monkeypatch.setattr(gb, "_known_program_data_dir", lambda: prog_ok)
    with monkeypatch.context() as mp_atomic:
        for mod in (gb, fa):
            mp_atomic.setattr(mod, "_apply_windows_admin_root_sddl", lambda _p: pytest.fail("must create atomically without post-hoc SDDL"))
        root_ok = gb._ensure_verified_admin_programdata_root()
        assert root_ok == prog_ok / "F50Pro-Flasher"
        root_fa = tmp_path / "prog_fa" / "F50Pro-Flasher"
        root_fa.parent.mkdir()
        assert fa._harden_admin_dir_acl(root_fa)
        assert fa._verify_windows_admin_acl(root_fa, require_protected=True)
    assert gb._verify_windows_admin_acl(root_ok, require_protected=True)
    assert fa._verify_windows_admin_acl(root_ok, require_protected=True)

    child_dir = root_ok / "trusted-kits" / "v1.4.1"
    child_dir.mkdir(parents=True, exist_ok=True)
    child_file = child_dir / "payload.bin"
    child_file.write_bytes(b"ok")
    # Children rely on inheritance (NOT SE_DACL_PROTECTED), so root check passes whole tree!
    assert not gb._verify_windows_admin_acl(child_file, require_protected=True)
    assert gb._verify_windows_admin_acl(child_file, require_protected=False)
    assert fa._verify_windows_admin_acl(child_file, require_protected=False)
    assert gb._ensure_verified_admin_programdata_root() == root_ok
    assert fa._harden_admin_dir_acl(root_ok)

    # 2. Existing root with unprotected DACL MUST be rejected (and never adopted/mutated).
    prog_bad = tmp_path / "prog_bad"
    prog_bad.mkdir()
    bad_root = prog_bad / "F50Pro-Flasher"
    bad_root.mkdir()
    _set_windows_unprotected_user_only_acl(bad_root, user_sid)

    monkeypatch.setattr(gb, "_known_program_data_dir", lambda: prog_bad)
    for mod in (gb, fa):
        monkeypatch.setattr(mod, "_apply_windows_admin_root_sddl", lambda _p: pytest.fail("must not adopt existing dir"))

    assert not gb._verify_windows_admin_acl(bad_root, require_protected=True)
    assert not fa._verify_windows_admin_acl(bad_root, require_protected=True)
    assert gb._ensure_verified_admin_programdata_root() is None
    assert not fa._harden_admin_dir_acl(bad_root)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows NTFS ACL semantics")
def test_wp4_shipped_admin_rules_accept_what_the_kit_creates(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The real SIDs and SDDL. Git Bash makes the user the owner of new files, which these rules rightly refuse."""
    if not fa.is_windows_admin() or _current_windows_user_sid(4) != "S-1-5-32-544":
        pytest.skip("needs an elevated process that was not started from Git Bash")
    prog = tmp_path / "prog"
    prog.mkdir()
    monkeypatch.setattr(gb, "_known_program_data_dir", lambda: prog)
    root = gb._ensure_verified_admin_programdata_root()
    assert root == prog / "F50Pro-Flasher"
    (root / "trusted-kits" / "payload.bin").write_bytes(b"ok")
    assert gb._ensure_verified_admin_programdata_root() == root
    assert fa._harden_admin_dir_acl(root)
    assert fa._harden_admin_dir_acl(prog / "made-by-the-window")


@pytest.mark.skipif(sys.platform != "win32", reason="Windows LocalFree(sd) cleanup")
def test_wp4_verify_windows_admin_acl_frees_sd_on_early_exit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "dir"
    target.mkdir()

    for mod in (gb, fa):
        freed: list[int] = []
        fake_sd_ptr = 0x12345678

        class _FakeAdvapi:
            class _Fn:
                def __init__(self, impl: Any) -> None:
                    self._impl = impl
                    self.argtypes: Any = None
                    self.restype: Any = None

                def __call__(self, *args: Any) -> Any:
                    return self._impl(*args)

            def __init__(self) -> None:
                def _get_sec(_p: Any, _ot: Any, _si: Any, owner_p: Any, _g: Any, dacl_p: Any, _s: Any, sd_p: Any) -> int:
                    # Allocate sd, but return NULL dacl to trigger early-return path!
                    owner_p._obj.value = 0x1111
                    dacl_p._obj.value = 0
                    sd_p._obj.value = fake_sd_ptr
                    return 0

                self.GetNamedSecurityInfoW = self._Fn(_get_sec)
                self.ConvertSidToStringSidW = self._Fn(lambda *_a: 0)
                self.GetSecurityDescriptorControl = self._Fn(lambda *_a: 0)
                self.GetAclInformation = self._Fn(lambda *_a: 0)
                self.GetAce = self._Fn(lambda *_a: 0)

        class _FakeKernel:
            class _Fn:
                def __init__(self, impl: Any) -> None:
                    self._impl = impl
                    self.argtypes: Any = None
                    self.restype: Any = None

                def __call__(self, *args: Any) -> Any:
                    return self._impl(*args)

            def __init__(self) -> None:
                self.LocalFree = self._Fn(lambda ptr: freed.append(ptr.value if hasattr(ptr, "value") else int(ptr)) or 0)

        fake_adv = _FakeAdvapi()
        fake_k32 = _FakeKernel()

        def _fake_windll(name: str, **_kw: Any) -> Any:
            return fake_adv if name.lower() == "advapi32" else fake_k32

        monkeypatch.setattr(mod.ctypes, "WinDLL", _fake_windll)
        assert not mod._verify_windows_admin_acl(target)
        assert freed == [fake_sd_ptr], f"{mod.__name__}._verify_windows_admin_acl leaked sd on early return"


# ---------------------------------------------------------------------------
# P2-11: Source-mode default OpenWrt release pubkey vs explicit empty env vs frozen shell
# ---------------------------------------------------------------------------


def test_wp4_source_pubkey_default_and_explicit_empty_env_and_frozen_compat(monkeypatch: pytest.MonkeyPatch) -> None:
    import provision_openwrt as po

    assert fa._OPENWRT_RELEASE_PUBKEY_HEX == po.OPENWRT_RELEASE_PUBKEY_HEX

    monkeypatch.setattr(sys, "frozen", False, raising=False)
    monkeypatch.delitem(sys.modules, "_f50_shell_pm", raising=False)

    # 1. Source mode with env unset -> falls back to OPENWRT_RELEASE_PUBKEY_HEX.
    monkeypatch.delenv("F50PRO_PATCH_PUBKEY_HEX", raising=False)
    assert fa._resolve_openwrt_updater_pubkey() == bytes.fromhex(po.OPENWRT_RELEASE_PUBKEY_HEX)

    # 2. Source mode with explicit empty env -> returns None (skips OpenWrt updater).
    monkeypatch.setenv("F50PRO_PATCH_PUBKEY_HEX", "")
    assert fa._resolve_openwrt_updater_pubkey() is None

    # 3. Frozen shell without source_default kwarg -> must NOT pass source_default.
    calls: list[Any] = []

    def legacy_shell_resolve(pubkey_hex: str | None = None) -> bytes | None:
        calls.append(pubkey_hex)
        return None

    fake_shell_pm = types.SimpleNamespace(resolve_patch_signing_pubkey=legacy_shell_resolve)
    monkeypatch.delenv("F50PRO_PATCH_PUBKEY_HEX", raising=False)
    monkeypatch.setitem(sys.modules, "_f50_shell_pm", fake_shell_pm)
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    assert fa._resolve_openwrt_updater_pubkey() is None
    assert calls == [None]


def test_wp4_execute_auto_source_pubkey_skip_flag(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from tkinter import messagebox
    from test_gui_flasher import _run_gui_hook

    for env_val, expect_skip in ((None, False), ("", True)):
        seen_args: list[list[str]] = []
        if env_val is None:
            monkeypatch.delenv("F50PRO_PATCH_PUBKEY_HEX", raising=False)
        else:
            monkeypatch.setenv("F50PRO_PATCH_PUBKEY_HEX", env_val)

        def hook(app: Any) -> None:
            app.profile_var.set("2-dual-stock-openwrt")
            app.openclash_var.set(False)
            app.wifi_ssid_var.set("F50Pro-OpenWrt")
            app.auto_wifi_pw_var.set(True)
            app.gen_root_pw_var.set(True)
            app._approved_plan = {
                "profile": "2-dual-stock-openwrt",
                "session_dir": str(Path(app.session_dir_var.get())),
                "openclash": False,
                "kit_root": str(app.active_kit_root),
                "plan_sha256": "c" * 64,
                "unit_identity_sha256": "d" * 64,
                "write_mb": 12.0,
                "operations": [{"partition": "boot_b"}],
            }
            import gui.flasher_app as live_fa

            app._launch_bg_task = lambda _title, fn, **_k: fn(app._snapshot_config())
            monkeypatch.setattr(messagebox, "askyesno", lambda *_a, **_k: True)
            monkeypatch.setattr(live_fa, "build_worker_command", lambda _f, _r, a: seen_args.append(list(a)) or ["echo"])
            monkeypatch.setattr(app, "_run_subprocess_streaming", lambda *_a, **_k: (1, ""))
            try:
                app._action_execute_auto()
            except RuntimeError:
                pass

        _run_gui_hook(monkeypatch, tmp_path / f"case_{expect_skip}", hook)
        assert seen_args
        assert ("--skip-openwrt-updater" in seen_args[0]) is expect_skip


# ---------------------------------------------------------------------------
# SP-4: frpc and storage-pro disabled in GUI and refused in _addon_args
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("blocked", ["frpc", "storage-pro"])
def test_wp4_addon_args_refuses_frpc_and_storage_pro(tmp_path: Path, blocked: str) -> None:
    # Entries MUST remain in _OPTIONAL_ADDONS so catalog parity tests stay green.
    all_addons = {name for ids in fa._OPTIONAL_ADDONS.values() for name in ids}
    assert "frpc" in all_addons and "storage-pro" in all_addons

    cfg = {"profile": "2-dual-stock-openwrt", "addons": [blocked], "addon_dir": str(tmp_path)}
    approved = {"addons": [blocked], "addon_dir": str(tmp_path), "addons_sha256": "a" * 64}
    with pytest.raises(ValueError, match=blocked):
        fa._addon_args(cfg)
    with pytest.raises(ValueError, match=blocked):
        fa._addon_args(cfg, approved)

    mixed_cfg = {"profile": "3-dual-full", "addons": ["vpn-mesh", blocked], "addon_dir": str(tmp_path)}
    mixed_ap = {"addons": ["vpn-mesh", blocked], "addon_dir": str(tmp_path), "addons_sha256": "b" * 64}
    with pytest.raises(ValueError, match=blocked):
        fa._addon_args(mixed_cfg, mixed_ap)

    ok_cfg = {"profile": "2-dual-stock-openwrt", "addons": ["vpn-mesh"], "addon_dir": str(tmp_path)}
    ok_ap = {"addons": ["vpn-mesh"], "addon_dir": str(tmp_path), "addons_sha256": "c" * 64}
    assert fa._addon_args(ok_cfg, ok_ap) == [
        "--addon-dir",
        str(tmp_path),
        "--addon",
        "vpn-mesh",
        "--expected-addons-sha256",
        "c" * 64,
    ]


def test_wp4_gui_disables_frpc_and_storage_pro_with_reasons(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from test_gui_flasher import _run_gui_hook

    def hook(app: Any) -> None:
        assert len(app.addon_vars) == 15
        for blocked in ("frpc", "storage-pro"):
            cb = app.addon_checkbuttons[blocked]
            assert str(cb["state"]) == "disabled" or cb.instate(["disabled"])
            assert app.addon_vars[blocked].get() is False
        assert not app.addon_checkbuttons["vpn-mesh"].instate(["disabled"])
        note_text = str(app.addon_disabled_note_lbl["text"])
        assert "frpc" in note_text and "归档核对" in note_text
        assert "storage-pro" in note_text and "暂停" in note_text

    _run_gui_hook(monkeypatch, tmp_path, hook)
