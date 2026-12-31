"""USB gadget settings for an already provisioned Android slot. No partition access."""
from __future__ import annotations

import hashlib
import re
import shlex
import subprocess
import time
from pathlib import Path

from common import (ASSETS_DIR, android_rndis_functions, detect_host_platform, read_verified_asset_bytes,
                    verify_tool_pack, win_no_window_kwargs)
from provision_android import resolve_android_su_bin

IDENTITY = """printf '%s|%s|%s' "$(getprop ro.product.model)" "$(getprop ro.hardware)" "$(getprop sys.boot_completed)" """
_MODES = {"on": "rndis,adb", "off": "charging,adb"}
_HOOK = "99-f50pro-usb-net.sh"
_PREVIOUS_HOOK_SHA256 = "32de3b2c730b987202dc93d15ddcc1c009b8027117cc3b150566c04cb4dc946e"
_GUARD = """
[ "$(id -u)" = 0 ] &&
[ "$(getprop ro.product.model)" = MU3356 ] &&
[ "$(getprop sys.boot_completed)" = 1 ] &&
[ -e /dev/.f50pro-usb-root-ready ] &&
[ -x /data/adb/service.d/90-ufi-tools.sh ] &&
[ -x /data/adb/ufi-tools-daemon.sh ] || exit 1
case "$(getprop ro.hardware)" in ums9632*) ;; *) exit 1 ;; esac
"""
_STATUS = """
pref=default
if [ -f /data/adb/f50pro-usb-net.conf ]; then pref=$(cat /data/adb/f50pro-usb-net.conf); fi
busy=idle
if [ -d /dev/.f50pro-usb-net-switch ]; then busy=busy; fi
state=$(getprop sys.usb.state)
lan=off
case "$state" in
    rndis|rndis,*) if rndis_ready; then lan=ready; else lan=detached; fi ;;
esac
printf '%s|%s|%s|%s|%s|%s' "$pref" "$(getprop persist.sys.usb.config)" "$(getprop sys.usb.config)" "$state" "$busy" "$lan"
"""


def _verified_adb(tools_dir: Path) -> Path:
    platform = detect_host_platform()
    pack = tools_dir / ("host-tools-" + platform)
    program = "platform-tools/adb.exe" if platform == "win64" else "platform-tools/adb"
    if platform == "linux-arm64":
        program = "bin/adb"
    if not (pack / ".verified.manifest.json").is_file():
        raise RuntimeError("缺少已校验的 ADB 工具包，请先完成环境体检。")
    verify_tool_pack(pack, [program], whole=True)
    return pack / program


def _adb_once(exe: Path, args: list[str], *, payload: bytes | None = None) -> str:
    # Never replay a write after the expected USB transport disconnect.
    try:
        result = subprocess.run(
            [str(exe), *args], capture_output=True, input=payload, timeout=8, **win_no_window_kwargs(),
        )
    except (OSError, subprocess.TimeoutExpired):
        raise RuntimeError("ADB 未响应，请检查 USB 数据线与当前电脑的授权。") from None
    if result.returncode:
        raise RuntimeError("请仅用 USB 连接一台已完成方案 1 或 3 的 F50 Pro，确认安卓已启动且这台电脑有 ADB 授权。")
    return result.stdout.decode("utf-8", errors="replace").strip()


def _install(action: str) -> tuple[str, bytes]:
    if action not in _MODES:
        raise ValueError("无效的安卓 USB 网卡选项")
    data = read_verified_asset_bytes(ASSETS_DIR / "android-scripts" / _HOOK).replace(b"\r\n", b"\n")
    digest = hashlib.sha256(data).hexdigest()
    return f"""set -e
umask 077
file=/data/adb/service.d/{_HOOK}
[ ! -L "$file" ] || exit 1
[ ! -d /dev/.f50pro-usb-net-switch ] || exit 1
previous=missing
if [ -e "$file" ]; then
    [ -f "$file" ] || exit 1
    previous=$(sha256sum "$file" | cut -d' ' -f1)
    case "$previous" in {digest}|{_PREVIOUS_HOOK_SHA256}) ;; *) exit 1 ;; esac
fi
if [ "$previous" != {digest} ]; then
    tmp=$(mktemp /data/adb/.usb-net.XXXXXX)
    trap 'rm -f "$tmp"' EXIT
    cat >"$tmp"
    [ "$(sha256sum "$tmp" | cut -d' ' -f1)" = {digest} ] || exit 1
    chmod 700 "$tmp"
    [ ! -L "$file" ] && [ ! -d /dev/.f50pro-usb-net-switch ] || exit 1
    if [ "$previous" = missing ]; then
        [ ! -e "$file" ] || exit 1
    else
        [ -f "$file" ] && [ "$(sha256sum "$file" | cut -d' ' -f1)" = "$previous" ] || exit 1
    fi
    mv -f "$tmp" "$file"
fi
[ -f "$file" ] && [ -x "$file" ] &&
[ "$(sha256sum "$file" | cut -d' ' -f1)" = {digest} ] || exit 1
setsid /system/bin/sh -c 'sleep 1; exec /system/bin/sh "$1" "$2"' sh "$file" {action} </dev/null >/dev/null 2>&1 &
echo scheduled
""", data


def configure(action: str, tools_dir: Path, *, execute: bool = False) -> dict:
    if action != "status" and (action not in _MODES or not execute):
        raise ValueError("修改安卓 USB 网卡需要指定 on 或 off 并确认 --execute")
    adb = _verified_adb(tools_dir)
    serial = _adb_once(adb, ["-d", "get-serialno"])
    if serial == "unknown" or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,128}", serial):
        raise RuntimeError("无法确认唯一 USB 设备。")
    shell = ["-s", serial, "shell"]
    if not re.fullmatch(r"MU3356\|ums9632[\w.-]*\|1", _adb_once(adb, [*shell, IDENTITY])):
        raise RuntimeError("只支持已启动完成的 MU3356。")
    su = resolve_android_su_bin(adb, serial=serial)
    if not re.fullmatch(r"(?:/[\w./-]+/)?su", su):
        raise RuntimeError("未找到安卓授权管理服务。")

    def root(script: str, payload: bytes | None = None) -> str:
        args = [*shell, "-T", f"{su} -c {shlex.quote(_GUARD + script)}"]
        return _adb_once(adb, args, payload=payload)

    status_script = android_rndis_functions(read_only=True) + _STATUS

    def readback() -> dict:
        values = root(status_script).split("|")
        if (len(values) != 6 or values[0] not in ("on", "off", "default") or values[4] not in ("idle", "busy")
                or values[5] not in ("ready", "detached", "off")):
            raise RuntimeError("无法核验安卓 USB 设置。")
        saved, persist, config, state, busy, lan = values
        if not all(re.fullmatch(r"[a-z0-9_,.-]{1,64}", v) for v in values[1:4]):
            raise RuntimeError("安卓 USB 模式尚未就绪。")
        return {"saved": saved, "persist": persist, "config": config, "state": state,
                "enabled": "rndis" in state.split(","), "busy": busy == "busy", "lan_ready": lan == "ready"}

    current = readback()
    if action == "status":
        return current
    if current["busy"] or current["state"] not in (*_MODES.values(), "rndis,serial_smd,diag,adb", "adb"):
        raise RuntimeError("安卓 USB 正在切换或使用了自定义模式，已停止修改。")
    if root(*_install(action)) != "scheduled":
        raise RuntimeError("未确认安卓已接收切换操作，请先读取状态。")
    target = _MODES[action]
    stable = False
    actual = current
    deadline = time.monotonic() + 70
    for _ in range(35):
        if time.monotonic() >= deadline:
            break
        time.sleep(2)
        try:
            actual = readback()
        except RuntimeError:
            stable = False
            continue  # ADB disappears while the gadget re-enumerates.
        if not actual["busy"] and actual["saved"] == action and actual["lan_ready"] == (action == "on") and all(
            actual[k] == target for k in ("persist", "config", "state")
        ):
            if stable:
                return actual
            stable = True
        else:
            stable = False
    if action == "on" and actual["enabled"] and not actual["lan_ready"]:
        raise RuntimeError("已识别 RNDIS，但安卓网卡未启动或未接入局域网网桥。请检查安卓网络设置。")
    raise RuntimeError("安卓 USB 网卡切换未通过核验，请重新读取状态并检查 USB 数据线与 ADB 授权。")
