"""Regression tests for the review of the audit fixes themselves (block 5): reports, large reads, the window's lock."""
from __future__ import annotations

import argparse
import errno
import json
import os
import time
from pathlib import Path
from typing import Any

import pytest

import brom_backup as bb
import kit
from common import write_json
from gui import issue_report as ir
from test_full_audit import _gui, _Inline
from test_full_audit_core import _signed_image
from test_full_audit_writes import PROFILE_1

# ---------------------------------------------------------------- what a public report shows


@pytest.mark.parametrize("name", ["张三", "TANPC", "欧阳小明"])
@pytest.mark.parametrize("raw", ["{}的备份目录找不到", "用户{}目录", "owner {} denied", "（{}）"])
def test_a_user_name_between_chinese_characters_is_hidden(monkeypatch: pytest.MonkeyPatch, name: str, raw: str) -> None:
    monkeypatch.setenv("USERNAME", name)
    clean = ir.sanitize_public_text(raw.format(name))
    assert name not in clean and clean == raw.format("<NAME>")


def test_a_user_name_inside_another_word_and_common_words_stay(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("USERNAME", "boot")
    assert ir.sanitize_public_text("vendor_boot_b reboot2") == "vendor_boot_b reboot2"
    monkeypatch.setenv("USERNAME", "管理员")
    assert ir.sanitize_public_text("请以管理员身份运行") == "请以管理员身份运行"


@pytest.mark.parametrize(
    "raw",
    [
        '热点名称："MyHome 5G"', "Wi-Fi 名称：'MyHome 5G'", '密码："MyHome 5G"', "口令: 'MyHome 5G'", 'SSID："MyHome 5G"',
        "密码：“MyHome 5G”", '密码 = "MyHome 5G"', '密码："MyHome 5G', "WiFi名称: MyHome 5G",
    ],
)  # fmt: skip
def test_a_quoted_value_after_a_chinese_label_is_hidden(raw: str) -> None:
    clean = ir.sanitize_public_text(raw + "\n下一行")
    assert "MyHome" not in clean and "5G" not in clean and clean.endswith("\n下一行"), clean
    assert ir.sanitize_public_text(clean) == clean


@pytest.mark.parametrize(
    "raw",
    [
        "SSID=MyHome 5G", "SSID=“MyHome 5G”", 'SSID="MyHome 5G', "wifi_ssid=MyHome 5G", 'SSID: "a\\"MyHome 5G"', "SSID = 'a\\'MyHome 5G'",
        '密码: "ab\\"MyHome 5G"', "口令：'ab\\'MyHome 5G'", "密码：”MyHome 5G”", "密码：”MyHome 5G", "热点名称：”MyHome 5G", "“密码：MyHome 5G”",
        "SSID “MyHome 5G”", "{'wifi_ssid': 'MyHome 5G'}", "{'root_password': 'MyHome 5G'}", '{"密码": "MyHome 5G"}', "password=“MyHome 5G”",
    ],
)  # fmt: skip
def test_spaces_and_escaped_quotes_do_not_end_a_hidden_value(raw: str) -> None:
    """agy reviews 6 and 7, P0-1."""
    clean = ir.sanitize_public_text(raw)
    assert "MyHome" not in clean and "5G" not in clean, clean
    assert ir.sanitize_public_text(clean) == clean


@pytest.mark.parametrize(
    "raw",
    [
        "请检查原厂后台密码：\nWebUIAuthError: HTTP 401", "“热点名称：”不能为空，“密码：”也不能为空", "热点名称：\nboot_b write failed",
        "“SSID：”不能为空", "KeyError: 'wifi_ssid' in openwrt-credentials.json", "validate_openwrt_wifi_ssid() failed",
    ],
)  # fmt: skip
def test_the_error_after_a_label_stays_readable(raw: str) -> None:
    assert ir.sanitize_public_text(raw) == raw


@pytest.mark.parametrize("label", ["SSID", "SSID ", "密码", "密码："])
def test_a_long_run_of_spaces_after_a_label_takes_no_time(label: str) -> None:
    """agy review 7 P3-1: 20000 spaces took 17 seconds."""
    start = time.perf_counter()
    ir.sanitize_public_text(label + " " * 50000 + "\n")
    assert time.perf_counter() - start < 5


@pytest.mark.parametrize("name, raw", [
    ("root", "需要Root权限 --root-password"), ("User", "a User <NAME> x"), ("HOST", "<HOST> x"), ("NAME", "<NAME> denied"), ("Administrator", "以 administrator 运行"),
])  # fmt: skip
def test_common_account_names_and_placeholders_stay(monkeypatch: pytest.MonkeyPatch, name: str, raw: str) -> None:
    for var in ("USERNAME", "USER", "COMPUTERNAME", "HOSTNAME", "USERDOMAIN"):
        monkeypatch.setenv(var, name)
    assert ir.sanitize_public_text(raw) == raw


def test_a_backup_report_hides_the_saved_password_too(tmp_path: Path) -> None:
    write_json(tmp_path / "build" / "openwrt-credentials.json", {"password": "F50Pro-Saved#1"})
    write_json(tmp_path / "mine.pending.json", {"password": "Pending#2"})
    args = argparse.Namespace(output_dir=tmp_path / "backup", credentials_file=tmp_path / "mine.json")
    assert sorted(kit._failure_secrets(args)) == ["F50Pro-Saved#1", "Pending#2"]


@pytest.mark.parametrize("sub, arg", [("build", "work_dir"), ("", "out_dir"), ("", "plan"), ("", "credentials_file")])
def test_the_command_line_report_hides_generated_passwords(tmp_path: Path, sub: str, arg: str) -> None:
    write_json(tmp_path / sub / "openwrt-credentials.json", {"password": "Generated#1", "wifi_password": "Air#2", "wifi_ssid": "F50Pro-OpenWrt"})
    value = {"plan": tmp_path / "flash_plan.json", "credentials_file": tmp_path / "openwrt-credentials.json"}.get(arg, tmp_path)
    args = argparse.Namespace(**{arg: value}, webui_password="typed", adb_serial=None)
    assert sorted(kit._failure_secrets(args)) == ["Air#2", "Generated#1", "typed"]
    assert kit._failure_secrets(None) == []


# ---------------------------------------------------------------- backups and large reads


@pytest.mark.parametrize("field", [0x30, 0x50])
def test_a_second_certificate_that_is_cut_off_is_noticed(tmp_path: Path, field: int) -> None:
    image = bytearray(_signed_image())
    end, at = len(image), image.index(b"SIMGHDR\x00") + field
    image[at : at + 16] = (0x100).to_bytes(8, "little") + end.to_bytes(8, "little")
    path = tmp_path / "uboot_a"
    path.write_bytes(bytes(image))
    assert bb._signed_image_cut_short(path)
    path.write_bytes(bytes(image) + b"\xc3" * 0x100)
    assert not bb._signed_image_cut_short(path)


class _Reader(bb.SpdSession):
    def __init__(self, work_dir: Path, data: bytes | None) -> None:
        self.work_dir, self.data = work_dir, data

    def _read_part_into(self, _part: str, _offset: int, _size: int, fname: str, *, timeout: int) -> Path:
        (self.work_dir / fname).write_bytes(self.data or b"half")
        if self.data is None:
            raise RuntimeError("Readback incomplete")
        return self.work_dir / fname


def test_a_large_read_leaves_no_second_copy(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    dest = tmp_path / "out" / "fulldumpdb.img"
    assert _Reader(tmp_path, b"data").read_part_to_file("fulldumpdb", 4, dest).read_bytes() == b"data"

    monkeypatch.setattr(bb.shutil, "move", lambda *_a: pytest.fail("copied 2 GiB on the same disk"))
    monkeypatch.setattr(bb, "replace_retrying", lambda *_a: (_ for _ in ()).throw(PermissionError(errno.EACCES, "in use")))
    with pytest.raises(PermissionError):
        _Reader(tmp_path, b"data").read_part_to_file("fulldumpdb", 4, dest)
    with pytest.raises(RuntimeError, match="incomplete"):
        _Reader(tmp_path, None).read_part_to_file("fulldumpdb", 4, dest)
    assert [p.name for p in tmp_path.iterdir()] == ["out"]

    moved: list[Any] = []
    monkeypatch.setattr(bb.shutil, "move", lambda *a: moved.append(a))
    monkeypatch.setattr(bb, "replace_retrying", lambda *_a: (_ for _ in ()).throw(OSError(errno.EXDEV, "other disk")))
    _Reader(tmp_path, b"data").read_part_to_file("fulldumpdb", 4, dest)
    assert len(moved) == 1


def test_every_way_to_name_a_folder_to_spd_dump_is_checked(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(bb, "SPD_PIPE_ENCODING", "ascii")
    monkeypatch.setattr(bb, "refuse_unsupported_model_before_spd_dump", lambda *_a, **_k: pytest.fail("went on"))
    bad = tmp_path / "中兴备份"
    for call in (
        lambda: _Reader(tmp_path, b"").switch_dir(bad),
        lambda: bb.run_brom_backup(bad, authorize_device_reboot=True),
        lambda: bb.run_brom_backup_session(tmp_path / "b", bad, authorize_device_reboot=True),
        lambda: bb.run_brom_backup_session(tmp_path / "b", tmp_path / 'a "quoted" name', authorize_device_reboot=True),
    ):
        with pytest.raises(ValueError, match="纯英文"):
            call()
    assert not bad.exists() and not (tmp_path / "b").exists()


# ---------------------------------------------------------------- the window


def test_a_worker_command_that_cannot_be_built_leaves_no_lock(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """agy review 5 P2-4: nothing had started, yet the lock stayed and was reported as a partial write."""
    import gui.flasher_app as fa

    run = tmp_path / "s" / "build" / "flash-run"

    def hook(app: Any) -> None:
        monkeypatch.setattr(fa, "build_worker_command", lambda *_a: (_ for _ in ()).throw(RuntimeError("no bootstrap")))
        lock = fa._WriteLock(run, state="flash_state.json", report="flash_failure_report.json", operation="auto_flash")
        assert lock.path.is_file()
        with pytest.raises(RuntimeError, match="no bootstrap"):
            app._run_write_worker(app._snapshot_config(), [], {}, lock)
        assert not lock.path.exists()

    _gui(monkeypatch, tmp_path, hook)


def test_the_set_up_can_go_on_right_after_it_failed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """agy review 5 P1-1 and P2-4: the finished flash left a lock behind, so the second click was refused. And P2-1: the
    question named OpenWrt although profile 1 has none."""
    from tkinter import messagebox

    import gui.flasher_app as fa

    session = tmp_path / "s"
    run = session / "build" / "flash-run"
    asked: list[str] = []
    started: list[list[str]] = []

    def worker(_command: Any, **_kw: Any) -> tuple[int, str]:
        for name in ("flash_state.json", "flash_result.json"):
            write_json(run / name, {"status": "FLASH_AND_READBACK_VERIFIED", "plan_sha256": "a" * 64, "reset_sent": False})
        write_json(session / "build" / "android-ttyd-credentials.json", {"password": "Fresh#Secret9"})
        return 1, "RuntimeError: login with Fresh#Secret9 failed"

    def hook(app: Any) -> None:
        monkeypatch.setattr(fa.threading, "Thread", _Inline)
        monkeypatch.setattr(fa, "build_worker_command", lambda _f, _r, args: started.append(list(args)) or ["x"])
        monkeypatch.setattr(messagebox, "askyesnocancel", lambda _t, text, **_k: asked.append(text) or True)
        monkeypatch.setattr(app, "_run_subprocess_streaming", worker)
        monkeypatch.setattr(app, "_take_model_confirmation", lambda: False)
        app.profile_var.set(PROFILE_1)
        app._approved_plan = {
            "android_usb_mode": "rndis,serial_smd,diag,adb",
            "profile": PROFILE_1, "session_dir": str(Path(app.session_dir_var.get())), "openclash": bool(app.openclash_var.get()),
            "kit_root": str(app.active_kit_root), "unit_identity_sha256": "b" * 64, "plan_sha256": "a" * 64, "write_mb": 1,
        }  # fmt: skip
        for _attempt in range(2):
            app._action_execute_auto()
            app._drain_ui_queue()
            app._set_busy(False, "")
            assert not (run / "active_write_intent.json").exists()
        assert "Fresh#Secret9" not in json.dumps(app._last_failure, ensure_ascii=False)
        assert not any("Fresh#Secret9" in line for line in app.full_log_lines)

    _gui(monkeypatch, tmp_path, hook)
    assert ["--resume" in args for args in started] == [False, True]
    assert all(args[args.index("--usb-mode") + 1] == "rndis,serial_smd,diag,adb" for args in started)
    assert len(asked) == 1 and "开机进入安卓" in asked[0] and "OpenWrt" not in asked[0]


def test_a_rescue_record_next_to_build_is_seen_by_the_window(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """agy review 5 P3-1: the command line of v1.4.1 kept it there."""
    from tkinter import messagebox

    write_json(tmp_path / "s" / "rescue-run" / "rescue_state.json", {"status": "RESCUE_WRITING", "device_mutated": True})
    asked: list[str] = []
    seen: list[bool] = []

    def hook(app: Any) -> None:
        monkeypatch.setattr(messagebox, "askyesno", lambda _title, text, **_k: asked.append(text))  # answers "no"
        seen.append(app._check_reconcile_write_intent(tmp_path / "s"))

    _gui(monkeypatch, tmp_path, hook)
    assert seen == [False] and "rescue-run/rescue_state.json" in asked[0]


def test_unlocking_holds_the_session_folder_too(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    import rescue_tools as rt

    session = tmp_path / "s"
    write_json(session / "rescue-run" / "rescue_state.json", {"status": "RESCUE_WRITING", "device_mutated": True})
    (session / "build" / "flash-run").mkdir(parents=True)
    held: list[list[Path]] = []
    real = rt._acquire_workspace_locks
    monkeypatch.setattr(rt, "_acquire_workspace_locks", lambda dirs: held.append(list(dirs)) or real(dirs))
    for given in (session, session / "build"):
        report = rt.reconcile_workspace_state(given)
        with pytest.raises(ValueError, match="mismatch"):
            rt.reconcile_workspace_state(given, clear_locks=True, expected_report_sha256="0" * 64)
        assert report["status"] == "partial_write_detected"
    assert [[os.path.normpath(d) for d in dirs] for dirs in held] == [[str(session / "build"), str(session)]] * 2


@pytest.mark.skipif(os.name != "nt", reason="only Windows limits the length of a path")
def test_a_patch_folder_that_is_too_deep_is_named(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Reported by a user: 13 tests failed with "damaged after unpacking" and WinError 145, on a PC without long paths."""
    import tarfile

    import gui.patch_manager as pm

    arc, store = tmp_path / "payload.tar.gz", tmp_path / "store"
    store.mkdir()
    with tarfile.open(arc, "w:gz") as tf:
        tf.addfile(tarfile.TarInfo("kit/scripts/kit.py"))
    long = store / ("w" * (259 - len(str(store.resolve())) - len("/kit/scripts/kit.py")))
    pm._refuse_too_long_paths(store, long.with_name(long.name[:-1]), arc)

    def refused(*_a: Any, **_k: Any) -> Any:
        raise FileNotFoundError(2, "path too long")

    monkeypatch.setattr(pm.os, "open", refused)
    pm._refuse_too_long_paths(store, long.with_name(long.name[:-1]), arc)
    with pytest.raises(RuntimeError, match="路径太长.*最长 260 个字符"):
        pm._refuse_too_long_paths(store, long, arc)
    assert not list(store.iterdir())


def test_a_python_without_tkinter_is_told_what_to_do(monkeypatch: pytest.MonkeyPatch) -> None:
    import gui.flasher_app as fa

    monkeypatch.setitem(__import__("sys").modules, "tkinter", None)
    with pytest.raises(ImportError, match="tcl/tk and IDLE") as err:
        fa.launch_gui(smoke_test=True)
    assert err.value.name == "tkinter"
