"""Android _a provisioning over ADB (Profile 1 direct & Profile 3 OpenWrt-assisted dual-boot)."""
from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shlex
import socket
import string
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

from flash_images import LegacyTimerResume, _stage_matches

from common import (
    ANDROID_STAGE_STATE,
    ASSETS_DIR,
    DEFAULT_TOOLS_DIR,
    MISC_BC_OFFSET,
    PROFILE_ALLOWED_OPENWRT_STAGE_OPS,
    REPO_ROOT,
    AuthContext,
    allowed_openwrt_stage_ops,
    android_return_hashes,
    build_android_trial_bcab_with_openwrt_fallback,
    build_slot_bcab_block,
    compute_unit_identity_digest,
    detect_host_platform,
    has_link_or_reparse_in_ancestry,
    is_interrupted_write,
    normalize_sha256,
    opposite_slot,
    parse_boot_control,
    preferred_slot,
    read_json,
    read_verified_asset_bytes,
    resolve_auth_context,
    resolve_tool,
    settle_boot_flag_records,
    settle_unfinished_partitions,
    sha256_bytes,
    sha256_file,
    validate_openwrt_bcab,
    verify_tool_pack,
    win_no_window_kwargs,
    write_json,
)
from provision_openwrt import (
    _apply_usb_net_mode_transition,
    _extract_ssh_host_key,
    _probe_remote_identity_and_usb_mode,
    _read_remote_misc_state,
    _verify_misc_bcab_preimage,
    _verify_openwrt_runtime_slot,
    _verify_persistent_usb_mode,
    resolve_host_usb_net_plan,
    validate_usb_net_request,
    connect_ssh,
    open_remote_fs,
    sftp_get_bytes,
    sftp_put_bytes,
    ssh_run,
    verify_openwrt_target_identity,
    verify_target_identity_with_runner,
    wait_for_openwrt_ssh,
)


def _normalize_ssh_pin(val: str | None) -> str | None:
    if not val:
        return None
    cand = val.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", cand):
        raise ValueError(f"Invalid --ssh-host-key-sha256 fingerprint: {val!r}")
    return cand


def _resolve_saved_openwrt_pin(
    plan: dict[str, Any] | None,
    *,
    explicit_pin: str | None = None,
    auth_context: AuthContext | None = None,
    credentials_file: Path | None = None,
) -> str | None:
    norm = _normalize_ssh_pin(explicit_pin)
    if norm:
        return norm
    if auth_context is not None and auth_context.ssh_host_key_sha256:
        return _normalize_ssh_pin(auth_context.ssh_host_key_sha256)
    cand_dirs: list[Path] = []
    if credentials_file is not None:
        if credentials_file.is_file():
            try:
                rec = read_json(credentials_file)
                if isinstance(rec, dict) and rec.get("ssh_host_key_sha256"):
                    return _normalize_ssh_pin(str(rec["ssh_host_key_sha256"]))
            except Exception:
                pass
        cand_dirs.append(credentials_file.parent)
    if isinstance(plan, dict) and plan.get("out_dir"):
        cand_dirs.append(Path(str(plan["out_dir"])))
    for d in cand_dirs:
        for fn in ("openwrt-credentials.json", "openwrt-host-key.json"):
            fp = d / fn
            if fp.is_file():
                try:
                    rec = read_json(fp)
                    if isinstance(rec, dict) and rec.get("ssh_host_key_sha256"):
                        return _normalize_ssh_pin(str(rec["ssh_host_key_sha256"]))
                except Exception:
                    pass
    return None


def _persist_openwrt_host_key_pin(
    plan: dict[str, Any] | None,
    *,
    host: str,
    host_key: str | None,
    credentials_file: Path | None = None,
) -> None:
    if not host_key:
        return
    pin = _normalize_ssh_pin(host_key)
    out_raw = plan.get("out_dir") if isinstance(plan, dict) else None
    target_dir = Path(str(out_raw)) if out_raw else (credentials_file.parent if credentials_file is not None else None)
    if target_dir is None:
        return
    hk_path = target_dir / "openwrt-host-key.json"
    if not hk_path.is_file():
        target_dir.mkdir(parents=True, exist_ok=True)
        write_json(hk_path, {"host": host, "ssh_host_key_sha256": pin})


_ADB_TRANSIENT_ERR_MARKERS = (
    "not found",
    "device offline",
    "error: closed",
    "protocol fault",
    "broken pipe",
    "cannot connect",
    "still authorizing",
    "no devices/emulators found",
    "usb_read failed",
    "transport error",
)


def _adb(adb_exe: Path, args: list[str], *, serial: str | None = None, check: bool = True, timeout: float = 60.0) -> str:
    cmd = [str(adb_exe)]
    if serial:
        cmd.extend(["-s", serial])
    cmd.extend(args)
    cmd_str = " ".join(args)
    allow_transport_retry = (
        bool(args)
        and args[0] not in ("reboot", "get-state", "connect")
        and not re.search(r"/system/bin/sh /data/adb/switch-to-openwrt\.sh(?! --dry-run)", cmd_str)
        and not re.search(r"(?:^|[;&|\s])(?:/system/bin/)?reboot(?:\s|$)", cmd_str)
    )
    attempts = 8 if allow_transport_retry else 1
    last_res: subprocess.CompletedProcess[str] | None = None
    for attempt in range(attempts):
        try:
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                **win_no_window_kwargs(),
            )
        except subprocess.TimeoutExpired:  # its text quotes the whole command, with the serial number in it
            raise RuntimeError(f"adb {' '.join(args)} timed out after {timeout:g} s") from None
        last_res = res
        if res.returncode == 0:
            return res.stdout.strip()
        combined = f"{res.stderr or ''}\n{res.stdout or ''}".lower()
        transient = any(tok in combined for tok in _ADB_TRANSIENT_ERR_MARKERS)
        if not (allow_transport_retry and transient and attempt + 1 < attempts):
            break
        time.sleep(2.0)
    assert last_res is not None
    if check and last_res.returncode != 0:
        raise RuntimeError(f"adb {' '.join(args)} failed rc={last_res.returncode}: {last_res.stdout}{last_res.stderr}")
    return last_res.stdout.strip()


def resolve_android_su_bin(adb_exe: Path, *, serial: str | None = None) -> str:
    """Locate Magisk/KernelSU su binary on Android even when omitted from default ADB PATH."""
    probe = (
        "if [ -x /debug_ramdisk/su ]; then echo /debug_ramdisk/su; "
        "elif [ -x /sbin/su ]; then echo /sbin/su; "
        "else command -v su 2>/dev/null || echo su; fi"
    )
    for attempt in range(3):
        out = _adb(adb_exe, ["shell", probe], serial=serial, check=False, timeout=10.0)
        cand = out.strip().splitlines()[-1].strip() if out.strip() else ""
        if cand:
            return cand
        if attempt + 1 < 3:
            time.sleep(2.0)
    return "su"


def _su(adb_exe: Path, script: str, *, serial: str | None = None, check: bool = True, timeout: float = 60.0) -> str:
    su_bin = resolve_android_su_bin(adb_exe, serial=serial)
    return _adb(adb_exe, ["shell", f"{su_bin} -c {shlex.quote(script)}"], serial=serial, check=check, timeout=timeout)


def _remove_from_device(adb_exe: Path, paths: list[str], *, serial: str | None) -> None:
    """Best effort: a leftover temporary file is no reason to stop."""
    try:
        _su(adb_exe, "rm -f " + " ".join(paths), serial=serial, check=False)
    except RuntimeError:
        pass


def _install_on_device(adb_exe: Path, files: list[tuple[Path, str, str]], *, serial: str | None) -> None:
    """Install (local file, final path, mode) as root, compared on the device before it replaces what is there.

    _adb repeats a command whose answer was lost when USB dropped, so everything here has to work a second time: the
    pushed copies stay until all files are in place. A new file also gets the owner and label of /data/adb, and
    replaces a program that is running.
    """
    pushed: list[str] = []
    for local, dest, mode in files:
        name = dest.rsplit("/", 1)[-1]
        src, new = f"/data/local/tmp/f50pro-new-{name}", f"/data/adb/.f50pro-new-{name}"
        _adb(adb_exe, ["push", str(local), src], serial=serial)
        pushed.append(src)
        _su(
            adb_exe,
            f"{{ cp {src} {new} && chown 0:0 {new} && chmod {mode} {new} && "
            f"[ \"$(sha256sum < {new} | cut -d ' ' -f 1)\" = {sha256_file(local)} ] && mv -f {new} {dest}; }} || "
            f"{{ echo 'cannot install {dest}'; exit 5; }}",
            serial=serial,
        )
    _remove_from_device(adb_exe, pushed, serial=serial)


def _run_su_with_adb_recovery(
    adb_exe: Path,
    cmd: str,
    *,
    serial: str | None = None,
    expected_slot: str = "_a",
    max_retries: int = 6,
) -> str:
    """Retry empty EOF output caused by boot-time Android USB re-enumeration while never retrying real non-empty mismatches."""
    out = _su(adb_exe, cmd, serial=serial, check=False)
    if out.strip():
        return out
    for _ in range(max_retries):
        time.sleep(2.0)
        wait_for_adb_slot_a(adb_exe, timeout=30, serial=serial, expected_slot=expected_slot)
        out = _su(adb_exe, cmd, serial=serial, check=False)
        if out.strip():
            return out
    return out


def _read_boot_id_with_adb_recovery(
    adb_exe: Path,
    *,
    serial: str | None = None,
    expected_slot: str = "_a",
    max_retries: int = 6,
) -> str:
    """Retry empty boot_id reads across boot-time Android USB bounce without re-reading non-empty responses."""
    boot_id = _adb(adb_exe, ["shell", "cat", "/proc/sys/kernel/random/boot_id"], serial=serial, check=False).strip()
    if boot_id:
        return boot_id
    for _ in range(max_retries):
        time.sleep(2.0)
        wait_for_adb_slot_a(adb_exe, timeout=30, serial=serial, expected_slot=expected_slot)
        boot_id = _adb(adb_exe, ["shell", "cat", "/proc/sys/kernel/random/boot_id"], serial=serial, check=False).strip()
        if boot_id:
            return boot_id
    return boot_id


_OPENWRT_FALLBACK_PROBE_INTERVAL_SEC = 10.0

# What adb says while it is no use waiting any longer, and what to do about it.
_ADB_WAIT_ADVICE = (
    (
        "more than one device",
        "电脑上连着不止一台 ADB 设备，工具不知道该用哪一台：请只留下这台 F50 Pro，"
        "或用 --adb-serial 指定序列号（直接运行 provision_android.py 时用 --serial）",
    ),
    (
        "unauthorized",
        "设备不认这台电脑的 ADB 密钥：请用制作刷机计划的那台电脑（同一个系统用户）继续，或重新制作计划",
    ),
)


def wait_for_adb_slot_a(
    adb_exe: Path,
    *,
    timeout: int = 150,
    serial: str | None = None,
    expected_slot: str = "_a",
    openwrt_fallback_probe: Callable[[], str | None] | None = None,
    fallback_grace_sec: float = 25.0,
) -> str:
    """Wait for USB or TCP ADB online on the active Android slot (_a or _b) with sys.boot_completed=1.

    When openwrt_fallback_probe is given, it is polled every few seconds after fallback_grace_sec; a non-empty
    result means U-Boot already fell back to OpenWrt after a failed Android trial boot, so fail fast.
    """
    def ask_adb(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(adb_exe), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            **win_no_window_kwargs(),
        )

    start = time.monotonic()
    deadline = start + timeout
    next_probe_at = start + max(0.0, float(fallback_grace_sec))
    advice, advice_seen, advice_shown = "", 0, ""
    while time.monotonic() < deadline:
        try:
            if serial and ":" in serial:
                ask_adb("connect", serial)
            res = ask_adb(*(["-s", serial] if serial else []), "get-state")
            if res.returncode == 0 and res.stdout.strip() == "device":
                advice, advice_seen = "", 0
                slot = _adb(adb_exe, ["shell", "getprop", "ro.boot.slot_suffix"], serial=serial, check=False)
                booted = _adb(adb_exe, ["shell", "getprop", "sys.boot_completed"], serial=serial, check=False)
                if slot == expected_slot and booted == "1":
                    uid = _su(adb_exe, "id -u", serial=serial, check=False)
                    if uid.strip() == "0":
                        return slot
            else:
                said = f"{res.stderr or ''}\n{res.stdout or ''}".lower()
                now = next((text for token, text in _ADB_WAIT_ADVICE if token in said), "")
                advice, advice_seen = now, (advice_seen + 1 if now and now == advice else 1)
                # Both can show up for a moment while the device starts.
                if advice and advice_seen >= 4 and advice != advice_shown:
                    print(f"[WARN] {advice}。", file=sys.stderr, flush=True)
                    advice_shown = advice
        except (subprocess.TimeoutExpired, RuntimeError):
            pass  # adb hangs while the device starts or USB reconnects: ask again until the deadline
        if openwrt_fallback_probe is not None and time.monotonic() >= next_probe_at:
            next_probe_at = time.monotonic() + _OPENWRT_FALLBACK_PROBE_INTERVAL_SEC
            try:
                fallback_hit = openwrt_fallback_probe()
            except Exception:
                fallback_hit = None
            if fallback_hit:
                raise RuntimeError(
                    f"Android {expected_slot} trial boot failed: U-Boot automatically fell back to OpenWrt "
                    f"({fallback_hit}). The device is safely back in OpenWrt; stopped waiting for ADB early. "
                    f"安卓 {expected_slot} 硬件试启动失败，U-Boot 已自动安全回退到 OpenWrt，设备当前可正常使用，"
                    "无需继续等待；请导出诊断报告排查后再重试。"
                )
        time.sleep(2.5)
    raise TimeoutError(
        f"Timed out waiting for rooted Android {expected_slot} over ADB / 等待安卓 {expected_slot} 通过 ADB 上线超时"
        + (f"：{advice}" if advice else "")
    )


def _make_openwrt_fallback_probe(
    ctx: AuthContext,
    plan: dict[str, Any],
    *,
    openwrt_slot: str,
    pinned_host_key: str | None,
    confirm_weak_identity: bool = False,
) -> Callable[[], str | None]:
    """Build a read-only probe detecting that U-Boot fell back to the verified OpenWrt slot (ctx.host:22)."""

    def _probe() -> str | None:
        try:
            with socket.create_connection((ctx.host, 22), timeout=2.0):
                pass
        except OSError:
            return None
        pws = ctx.candidate_passwords()
        if pinned_host_key is None:
            # Never send non-default passwords to an unpinned host key.
            pws = tuple(p for p in pws if p in ("", "root"))
            if not pws:
                return None
        ssh = None
        try:
            ssh_kw: dict[str, Any] = {"username": ctx.username, "passwords": pws, "timeout": 5.0}
            if pinned_host_key is not None:
                ssh_kw["pinned_host_key"] = pinned_host_key
            ssh = connect_ssh(ctx.host, **ssh_kw)
            _, model_out, _ = ssh_run(ssh, "cat /etc/mu300/model 2>/dev/null", check=False, timeout=5.0)
            if model_out.strip() != "f50pro":
                return None
            verify_target_identity_with_runner(
                lambda cmd: ssh_run(ssh, cmd, check=False)[1],
                plan,
                confirm_weak_identity=confirm_weak_identity,
                context_label="OpenWrt fallback probe",
            )
            live = _probe_remote_identity_and_usb_mode(ssh)
            if live.get("linux_slot") != openwrt_slot:
                return None
            return f"OpenWrt _{openwrt_slot} answered on {ctx.host}:22 with verified identity"
        except Exception:
            return None
        finally:
            if ssh is not None:
                try:
                    ssh.close()
                except Exception:
                    pass

    return _probe


def _verify_openwrt_target_identity(
    ssh,
    plan: dict[str, Any],
    *,
    confirm_weak_identity: bool = False,
) -> dict[str, Any]:
    """Delegate OpenWrt target identity verification to the shared single-source verifier in provision_openwrt.py."""
    return verify_target_identity_with_runner(
        lambda cmd: ssh_run(ssh, cmd, check=False)[1],
        plan,
        confirm_weak_identity=confirm_weak_identity,
        context_label="OpenWrt",
    )


def _parse_expected_stock_len(spec: dict[str, Any], default_len: int, part: str) -> int:
    """Require expected_stock_first_bytes (when present) to be an exact int (rejecting bool/str/float)."""
    raw = spec.get("expected_stock_first_bytes")
    if raw is None:
        return default_len
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise ValueError(
            f"Plan expected_stock_first_bytes ({raw!r}) must be an exact int for {part}"
        )
    return raw


def _sh_c_quote(inner: str) -> str:
    """Wrap a POSIX script as a single `sh -c '...'` argument (same quoting as the remote misc probe)."""
    return f"sh -c '{inner.replace(chr(39), chr(39) + chr(34) + chr(39) + chr(34) + chr(39))}'"


def _pause_return_timer_command(*, dual_boot: bool) -> str:
    """Resume the timer if init already saw DONE on a prior run of this plan."""
    pause = "touch /data/local/tmp/f50pro-keep-android-test && rm -f /data/adb/f50pro-android-test-complete"
    if not dual_boot:
        return pause
    # The service is a oneshot. Clear its per-boot latch only while stopped,
    # never start a second timer or assume that ctl.start actually succeeded.
    return pause + """ || exit 1
service=f50pro_android_test_return
armed=/dev/.f50pro-return-timer-armed
started=0
for i in 1 2 3 4 5 6; do
    state=$(getprop "init.svc.$service")
    if [ "$state" = running ] && [ -f "$armed" ]; then exit 0; fi
    if [ "$state" = stopped ] && [ "$started" = 0 ]; then
        rm -f "$armed" && setprop ctl.start "$service" || exit 1
        started=1
    fi
    sleep 1 || exit 1
done
echo "Android rollback timer is not armed" >&2
exit 1"""


def _require_return_timer_command(boot_id: str) -> str:
    """The new boot must have armed rollback by itself, with neither override present."""
    return f'[ "$(cat /proc/sys/kernel/random/boot_id)" = {shlex.quote(boot_id)} ] &&\n' + """
    [ "$(getprop init.svc.f50pro_android_test_return)" = running ] &&
    [ -f /dev/.f50pro-return-timer-armed ] &&
    [ ! -e /data/local/tmp/f50pro-keep-android-test ] &&
    [ ! -e /data/adb/f50pro-android-test-complete ] ||
    { echo "Android rollback timer is not armed after cold reboot" >&2; exit 1; }"""


def _guard_bcab_write(before: bytes, after_sha: str) -> str:
    """Check live misc in the writing shell, including every transport retry."""
    return (
        'live=$(dd if="$M" bs=32 skip=64 count=1 2>/dev/null | sha256sum) || exit 8; '
        'live=${live%% *}; '
        f'if [ "$live" = "{after_sha}" ]; then sync; exit $?; fi; '
        f'[ "$live" = "{sha256_bytes(before)}" ] || {{ echo "boot control changed before write" >&2; exit 9; }}; '
    )


def _commit_android_trial_boot_verified(
    exec_fn,
    *,
    android_slot: str,
    openwrt_slot: str,
    plan_obj: dict[str, Any],
    context_label: str = "OpenWrt->Android trial stage",
    tries: int = 3,
) -> dict[str, Any]:
    """From OpenWrt root: arm a U-Boot hardware trial boot of Android with OpenWrt as successful fallback.

    Replaces `mu300-next-boot android` (Android 0xFF permanent / OpenWrt 0x0F), which leaves no way back when the
    freshly rooted Android crashes early. Only the 32-byte BCAB at misc+2048 is written (conv=notrunc); the rest of
    misc is SHA-256 verified unchanged. /etc/mu300/default-boot must say `linux`: after a fallback OpenWrt only keeps
    itself bootable then, and with anything else its next restart would go to the Android that has just failed, for good.
    """
    if android_slot not in ("a", "b") or openwrt_slot != opposite_slot(android_slot):
        raise ValueError(f"Invalid slot roles android={android_slot!r} openwrt={openwrt_slot!r}")
    trial_bcab = build_android_trial_bcab_with_openwrt_fallback(android_slot, openwrt_slot, tries=tries)
    trial_sha = sha256_bytes(trial_bcab)

    pre_chk = _verify_misc_bcab_preimage(
        exec_fn,
        expected_ow_slot=openwrt_slot,
        plan_obj=plan_obj,
        context_label=context_label,
    )
    if pre_chk["backup_bcab"] is None:
        raise RuntimeError(
            f"Refusing Android trial BCAB write on {context_label}: verified backup misc baseline unavailable"
        )
    pre = pre_chk["pre"]

    rc_def, def_out = exec_fn(
        _sh_c_quote(
            'C=/etc/mu300/default-boot; [ "$(cat "$C" 2>/dev/null)" = linux ] && exit 0; '
            'mkdir -p "${C%/*}" && echo linux > "$C.new" && chmod 644 "$C.new" && mv -f "$C.new" "$C" && sync'
        ),
        20.0,
    )
    if rc_def not in (0, None):
        raise RuntimeError(f"Cannot make OpenWrt the default system on {context_label} rc={rc_def}: {def_out!r}")

    _record_android_stage(plan_obj, "ANDROID_BOOT_FLAG_WRITING", [], ["misc+2048"])
    esc = "".join(f"\\{b:03o}" for b in trial_bcab)
    inner = (
        'M=/dev/block/by-name/misc; '
        '[ -e "$M" ] || exit 2; '
        'T=$(mktemp /tmp/.bcab_trial.XXXXXX) || exit 3; '
        'trap \'rm -f "$T"\' EXIT; '
        f"printf '{esc}' > \"$T\" || exit 4; "
        '[ $(wc -c < "$T") -eq 32 ] || exit 5; '
        f'[ "$(sha256sum "$T" | cut -d" " -f1)" = "{trial_sha}" ] || exit 6; '
        f'{_guard_bcab_write(pre["bcab"], trial_sha)}'
        'dd if="$T" of="$M" bs=1 seek=2048 count=32 conv=notrunc 2>/dev/null || exit 7; '
        'sync'
    )
    rc_w, w_out = exec_fn(_sh_c_quote(inner), 20.0)
    if rc_w not in (0, None):
        raise RuntimeError(f"Android trial BCAB write failed on {context_label} rc={rc_w}: {w_out!r}")

    post = _read_remote_misc_state(exec_fn, context_label=context_label)
    if post["size"] != pre["size"] or post["head_sha"] != pre["head_sha"] or post["tail_sha"] != pre["tail_sha"]:
        raise RuntimeError(
            f"misc partition mutated outside BCAB [2048:2080] during Android trial BCAB write on {context_label}!"
        )
    if post["bcab"] != trial_bcab:
        raise RuntimeError(
            f"Post-write misc+2048 BCAB readback mismatch for Android trial (_{android_slot}, tries={tries}) "
            f"on {context_label}: {post['bcab'].hex()} != {trial_bcab.hex()}"
        )
    settle_boot_flag_records(_android_run_dir(plan_obj))
    return {
        "next_boot_mode": "android_trial_with_openwrt_fallback",
        "trial_bcab_sha256": trial_sha,
        "trial_bcab_hex": trial_bcab.hex(),
        "android_slot": android_slot,
        "openwrt_slot": openwrt_slot,
        "tries": tries,
        "preimage_bcab_hex": pre_chk["pre_bcab"].hex(),
    }


def _android_read_misc_state(adb_exe: Path, *, serial: str | None = None) -> dict[str, Any]:
    """Require the same exact read lengths as OpenWrt, using Android's writable temporary directory."""
    def run(cmd: str, timeout: float) -> tuple[int, str]:
        cmd = cmd.replace("/tmp/.misc_probe.", "/data/local/tmp/.misc_probe.")
        return 0, _su(adb_exe, cmd, serial=serial, timeout=timeout)

    return _read_remote_misc_state(run, context_label="Android ADB")


def _read_android_misc_checked(
    adb_exe: Path, *, serial: str | None, android_slot: str, openwrt_slot: str, label: str, accept_permanent: bool
) -> dict[str, Any]:
    """Only accept the exact Android states permitted by the corresponding recovery script."""
    pre = _android_read_misc_state(adb_exe, serial=serial)
    _check_android_bcab(pre["bcab"], android_slot, openwrt_slot, label, accept_permanent=accept_permanent)
    return pre


def _check_android_bcab(bcab: bytes, android_slot: str, openwrt_slot: str, label: str, *, accept_permanent: bool) -> None:
    if openwrt_slot != opposite_slot(android_slot):
        raise ValueError("Invalid Android/OpenWrt slot pair")
    try:
        pre_info = parse_boot_control(b"\x00" * 2048 + bcab)
    except ValueError as exc:
        raise RuntimeError(f"Corrupt live misc+2048 BCAB before {label}: {exc}") from exc
    ow_off = 12 if openwrt_slot == "a" else 14
    if sha256_bytes(bcab) not in android_return_hashes(android_slot, manual=accept_permanent):
        raise RuntimeError(
            f"Unexpected live misc+2048 BCAB before {label} (suffix={pre_info.get('suffix')!r}, "
            f"openwrt_byte=0x{bcab[ow_off]:02x}); expected Android _{android_slot} trial with OpenWrt "
            f"_{openwrt_slot} fallback 0xFE."
        )


def _detect_adb_serial(adb_exe: Path) -> str:
    """Pin the one connected device, so that later commands cannot reach a second one plugged in halfway."""
    for attempt in range(5):
        if attempt:
            time.sleep(2)
        found = _adb(adb_exe, ["get-serialno"], check=False).strip()
        if found and found != "unknown" and not re.search(r"\s", found):
            return found
    raise RuntimeError(
        "读不到这台设备的 ADB 序列号，无法保证后面的操作都针对同一台设备。请只连接这一台设备后重试，"
        "或用 --adb-serial 指定（provision-android 用 --serial）/ Cannot read a unique ADB serial; connect only one device."
    )


def _android_write_bcab_verified(
    adb_exe: Path,
    new_bcab: bytes,
    *,
    serial: str | None,
    stage_file: Path,
    android_slot: str,
    openwrt_slot: str,
    label: str,
    plan_obj: dict[str, Any],
    accept_permanent: bool = False,
) -> dict[str, Any]:
    """Over Android ADB root: rewrite misc+2048 only in a state _read_android_misc_checked accepts.

    Head/tail SHA-256 and the 32 written bytes are read back and verified.
    """
    if len(new_bcab) != 32:
        raise ValueError(f"Invalid BCAB length for {label}: {len(new_bcab)}")
    parse_boot_control(b"\x00" * 2048 + new_bcab)
    pre = _read_android_misc_checked(
        adb_exe, serial=serial, android_slot=android_slot, openwrt_slot=openwrt_slot, label=label, accept_permanent=accept_permanent
    )
    new_sha = sha256_bytes(new_bcab)
    stage_file.parent.mkdir(parents=True, exist_ok=True)
    stage_file.write_bytes(new_bcab)
    remote_tmp = "/data/local/tmp/f50pro-bcab.bin"
    _adb(adb_exe, ["push", str(stage_file), remote_tmp], serial=serial)
    _record_android_stage(plan_obj, "ANDROID_BOOT_FLAG_WRITING", [], ["misc+2048"])
    guard = _guard_bcab_write(pre["bcab"], new_sha)
    if accept_permanent:
        # A power loss after selecting the trial must never leave the old
        # completion token in place. Recheck misc after the durability barrier.
        guard += "rm -f /data/adb/f50pro-android-test-complete && sync || exit 4; " + guard
    _su(
        adb_exe,
        f'S={remote_tmp}; M=/dev/block/by-name/misc; '
        'saved=$(base64 < "$S") || exit 3; '
        f'[ "$saved" = "{base64.b64encode(new_bcab).decode("ascii")}" ] || exit 3; '
        f"{guard}"
        "printf '%s' \"$saved\" | base64 -d | "
        'dd of="$M" bs=1 seek=2048 count=32 conv=notrunc 2>/dev/null || exit 5; sync',
        serial=serial,
    )
    post = _android_read_misc_state(adb_exe, serial=serial)
    if post["size"] != pre["size"] or post["head_sha"] != pre["head_sha"] or post["tail_sha"] != pre["tail_sha"]:
        raise RuntimeError(f"misc partition mutated outside BCAB [2048:2080] during {label}!")
    if post["bcab"] != new_bcab:
        raise RuntimeError(f"misc+2048 BCAB readback mismatch after {label}: {post['bcab'].hex()} != {new_bcab.hex()}")
    settle_boot_flag_records(_android_run_dir(plan_obj))
    _remove_from_device(adb_exe, [remote_tmp], serial=serial)
    return {"label": label, "bcab_sha256": new_sha, "preimage_bcab_hex": pre["bcab"].hex()}


def _switch_to_openwrt(
    adb_exe: Path, *, serial: str | None, boot_id: str, retry_command: str | None = None,
) -> None:
    """Run the switch script on Android and make sure that the device really went down.

    _adb never repeats this command, and the answer is lost when USB drops at the wrong moment. Waiting for OpenWrt
    would then end in a timeout that says nothing about the device still being in Android.
    """
    command = retry_command or "/system/bin/sh /data/adb/switch-to-openwrt.sh"
    for _ in range(2):
        try:
            said = _su(adb_exe, command, serial=serial, check=False)
        except RuntimeError:  # adb hung, as it can when the device goes down
            said = ""
        abort = next((ln.split("ABORT:", 1)[1].strip() for ln in said.splitlines() if "ABORT:" in ln), None)
        if abort is not None:
            raise RuntimeError(
                f"安卓已经配置好，但设备没有切回 OpenWrt（{abort}），现在仍在安卓。请重新运行一次；"
                f"仍然这样请导出诊断报告 / switch-to-openwrt.sh refused: {abort}"
            )
        if "rebooting to OpenWrt" in said:
            return
        # No answer: it is either restarting or never got the command. Asking too early could meet a mere USB dropout.
        time.sleep(30)
        try:
            now = _adb(adb_exe, ["shell", "cat", "/proc/sys/kernel/random/boot_id"], serial=serial, check=False, timeout=10)
        except RuntimeError:
            now = ""
        if now.strip().lower() != boot_id.strip().lower():
            return
    raise RuntimeError(
        "安卓已经配置好，但切回 OpenWrt 的命令两次都没有执行，设备仍在安卓。请重新插拔 USB 线后再运行一次 / "
        "The device is still in Android: the command that switches it to OpenWrt did not run."
    )


def _android_run_dir(plan: dict[str, Any]) -> Path:
    return Path(str(plan.get("out_dir") or Path(plan["backup_dir"]).parent)) / "flash-run"


def _record_android_stage(plan: dict[str, Any], status: str, done: list[str], pending: list[str]) -> None:
    """Let `reconcile-state` see a write that stopped here: flash_state.json only covers the OpenWrt slot."""
    state_dir = _android_run_dir(plan)
    state_dir.mkdir(parents=True, exist_ok=True)
    write_json(
        state_dir / ANDROID_STAGE_STATE,
        {
            "status": status,
            "failed_stage": {"ANDROID_STAGE_WRITING": "android_stage_write", "ANDROID_BOOT_FLAG_WRITING": "boot_flag_write"}.get(status),
            "device_mutated": True,
            "completed_partitions": done,
            "pending_partitions": pending,
        },
    )


def _settle_android_slot_record(plan: dict[str, Any], done: list[str]) -> None:
    """The slot was just verified. A boot flag write that was cut off stays on record until that write succeeds."""
    settle_unfinished_partitions(_android_run_dir(plan), [*done, "android"])
    record = _android_run_dir(plan) / ANDROID_STAGE_STATE
    try:
        if read_json(record).get("status") == "ANDROID_BOOT_FLAG_WRITING":
            return
    except FileNotFoundError:
        pass
    except (OSError, ValueError, AttributeError):
        return  # damaged: it may have been that record
    _record_android_stage(plan, "ANDROID_STAGE_VERIFIED", done, [])


def _detect_completed_slot_stage(
    adb_exe: Path,
    plan: dict[str, Any],
    *,
    serial: str | None,
    android_slot: str,
    legacy: LegacyTimerResume | None = None,
) -> dict[str, Any] | None:
    """Evidence that this plan's OpenWrt-side stage already completed and the device now runs rooted Android on it.

    A Profile 3 run interrupted after the trustos/init_boot write and the switch to Android used to wait for OpenWrt
    SSH until it timed out. Resume only when every check passes: a single ADB device, the plan's Android slot, root,
    and trustos/init_boot identical to this plan or its verified timer supplements. Anything else returns None and the
    normal OpenWrt-side flow runs. Unit identity is still verified over ADB afterwards.
    """
    stage = plan.get("android_a_stage") or {}
    verified: dict[str, str] = {}
    try:
        if _adb(adb_exe, ["get-state"], serial=serial, check=False, timeout=8).strip() != "device":
            return None
        slot = _adb(adb_exe, ["shell", "getprop", "ro.boot.slot_suffix"], serial=serial, check=False, timeout=8).strip()
        if slot != f"_{android_slot}":
            return None
        if _su(adb_exe, "id -u", serial=serial, check=False, timeout=15).strip() != "0":
            return None
        for part in (f"trustos_{android_slot}", f"init_boot_{android_slot}"):
            spec = stage.get(part) or {}
            size = int(spec.get("size_bytes") or 0)
            want = str(spec.get("sha256") or "").strip().lower()
            if size <= 0 or len(want) != 64:
                return None
            out = _su(adb_exe, f"head -c {size} /dev/block/by-name/{part} | sha256sum", serial=serial, check=False, timeout=180)
            got = (out.split() or [""])[0].strip().lower()
            if not _stage_matches(part, android_slot, got, want, legacy):
                return None
            verified[part] = got
    except Exception:
        return None
    return {"slot": f"_{android_slot}", "verified_partitions": verified}


def _validated_resume_image(
    plan: dict[str, Any], plan_path: Path, expected_plan_sha256: str | None, expected_image_sha256: str | None,
) -> LegacyTimerResume | None:
    """Only the original verified plan may produce a supplemental image. Never accept a caller-supplied payload."""
    from flash_images import validate_plan_safety

    if not expected_plan_sha256:
        if expected_image_sha256:
            raise ValueError("Approving a resume init_boot requires --expected-plan-sha256")
        validate_plan_safety(plan)
        return None
    legacy = validate_plan_safety(plan, recorded_plan=(plan_path, expected_plan_sha256))
    if expected_image_sha256 and (not legacy or legacy.digest != expected_image_sha256):
        raise ValueError("Approved resume init_boot SHA-256 mismatch. Repeat the offline preview.")
    return legacy


def apply_slot_a_from_openwrt(
    plan: dict[str, Any],
    *,
    openwrt_host: str = "192.168.77.1",
    root_password: str | None = None,
    auth_context: AuthContext | None = None,
    credentials_file: Path | None = None,
    isolate_host: bool = True,
    confirm_weak_identity: bool = False,
    snapshot_path: Path | None = None,
    target_iface: str | None = None,
    ssh_host_key_sha256: str | None = None,
    expected_plan_sha256: str | None = None,
    expected_resume_init_boot_sha256: str | None = None,
    allow_dirty_target: bool = False,
) -> dict[str, Any]:
    """For Profile 3: verify backup, target identity & stock digests, stage both images, then write trustos_a + init_boot_a."""
    stage = plan.get("android_a_stage")
    if not stage or not stage.get("apply_from_openwrt"):
        raise ValueError("flash_plan.json does not specify android_a_stage apply_from_openwrt")

    # Verify complete backup integrity & checksum manifest before touching OpenWrt or slot _a.
    bdir_raw = plan.get("backup_dir")
    expected_sums_sha = plan.get("backup_sha256sums_sha256")
    if not bdir_raw or not expected_sums_sha:
        raise ValueError(
            "Flash plan missing backup_dir or backup_sha256sums_sha256; verify backup (creating SHA256SUMS.txt) and rebuild flash_plan.json before staging slot _a."
        )
    bdir = Path(bdir_raw)
    sums_path = bdir / "SHA256SUMS.txt"
    from brom_backup import verify_backup_dir
    from common import sha256_file
    from flash_images import _capture_exclusive_pre_overwrite_snapshot

    verify_backup_dir(
        bdir,
        require_complete_table=True,
        require_existing_manifest=True,
    )
    if sha256_file(sums_path) != expected_sums_sha:
        raise ValueError("Backup SHA256SUMS.txt digest changed after flash_plan.json was built")

    # Phase 0 (offline pre-check): validate BOTH non-empty local artifacts + full plan/Magisk provenance BEFORE SSH.
    android_slot = str(stage.get("android_slot") or plan.get("android_slot") or "a").lower()
    openwrt_slot = str(stage.get("openwrt_slot") or plan.get("openwrt_slot") or opposite_slot(android_slot)).lower()
    allowed_stage = allowed_openwrt_stage_ops(android_slot)
    stage_parts = (f"trustos_{android_slot}", f"init_boot_{android_slot}")
    staged_payloads: dict[str, tuple[dict[str, Any], bytes]] = {}
    for part in stage_parts:
        if part not in allowed_stage or part not in stage:
            raise ValueError(f"Disallowed or missing stage partition: {part}")
        spec = stage[part]
        payload = Path(spec["file"]).read_bytes()
        if len(payload) == 0:
            raise ValueError(f"Local staged {part} image is empty (0 bytes)")
        if len(payload) != int(spec["size_bytes"]):
            raise ValueError(f"Size mismatch on local {part} image: {len(payload)} != {spec['size_bytes']}")
        if sha256_bytes(payload) != spec["sha256"]:
            raise ValueError(f"Digest mismatch on local {part} image")
        exp_stock_sha = str(spec.get("expected_stock_sha256") or "").strip().lower()
        if not exp_stock_sha:
            raise ValueError(f"Plan missing mandatory expected_stock_sha256 for {part}")
        bak_part = bdir / part
        if not bak_part.is_file():
            raise ValueError(f"Backup missing expected stock preimage for {part}")
        bak_raw = bak_part.read_bytes()
        if len(bak_raw) == 0:
            raise ValueError(f"Backup stock preimage for {part} is empty (0 bytes)")
        stock_len = _parse_expected_stock_len(spec, len(bak_raw), part)
        if stock_len != len(bak_raw):
            raise ValueError(
                f"Plan expected_stock_first_bytes ({stock_len}) must match full backup preimage length "
                f"({len(bak_raw)}) for {part}"
            )
        if sha256_bytes(bak_raw) != exp_stock_sha:
            raise ValueError(f"Plan expected_stock_sha256 mismatches verified backup for {part}")
        staged_payloads[part] = (spec, payload)

    expected_image_sha256 = normalize_sha256(expected_resume_init_boot_sha256)
    legacy = _validated_resume_image(
        plan, Path(plan["out_dir"]) / "flash_plan.json", normalize_sha256(expected_plan_sha256), expected_image_sha256,
    )
    upgrade = legacy.init_boot if legacy else None
    upgrade_sha256 = legacy.digest if legacy else None

    ctx = auth_context or resolve_auth_context(
        explicit_password=root_password,
        credentials_file=credentials_file,
        host=openwrt_host,
        ssh_host_key_sha256=ssh_host_key_sha256,
    )
    eff_pin = _resolve_saved_openwrt_pin(
        plan,
        explicit_pin=ssh_host_key_sha256,
        auth_context=ctx,
        credentials_file=credentials_file,
    )
    wait_kw: dict[str, Any] = {
        "passwords": ctx.candidate_passwords(),
        "isolate_host": isolate_host,
        "target_iface": target_iface,
        "snapshot_path": snapshot_path,
        "expected_plan": plan,
        "confirm_weak_identity": confirm_weak_identity,
    }
    if eff_pin is not None:
        wait_kw["pinned_host_key"] = eff_pin
    ssh = wait_for_openwrt_ssh(ctx.host, **wait_kw)
    observed_hk: str | None = None
    try:
        # Phase 1: verify live hardware identity + target capacities + stock digests for BOTH partitions BEFORE any write or pin persistence.
        _verify_openwrt_target_identity(ssh, plan, confirm_weak_identity=confirm_weak_identity)
        observed_hk = _extract_ssh_host_key(ssh) or eff_pin
        _persist_openwrt_host_key_pin(
            plan,
            host=ctx.host,
            host_key=observed_hk,
            credentials_file=credentials_file,
        )

        results: dict[str, Any] = {}
        to_write: list[tuple[str, dict[str, Any], bytes]] = []
        to_inspect: list[tuple[str, str, bytes, str, str, str, int]] = []
        for part in stage_parts:
            spec, payload = staged_payloads[part]
            dev = f"/dev/block/by-name/{part}"

            _, cap_out, _ = ssh_run(
                ssh,
                f"blockdev --getsize64 {dev} 2>/dev/null || "
                f"(r=$(readlink -f {dev}); cat \"/sys/class/block/${{r##*/}}/size\" 2>/dev/null | awk '{{print $1*512}}')",
            )
            cap_str = cap_out.strip().splitlines()[-1].strip() if cap_out.strip() else ""
            if not cap_str.isdigit():
                raise RuntimeError(f"Unable to determine live block device capacity for {dev}: {cap_out!r}")
            live_cap = int(cap_str)
            if len(payload) > live_cap:
                raise ValueError(f"Staged {part} ({len(payload)} B) exceeds live block device capacity ({live_cap} B)")

            part_sz = int(spec["size_bytes"])
            _, cur_sha, _ = ssh_run(ssh, f"head -c {part_sz} {dev} | sha256sum | cut -d' ' -f1")
            cur_sha = cur_sha.strip().lower()
            if _stage_matches(part, android_slot, cur_sha, str(spec["sha256"]).lower(), legacy):
                results[part] = {"status": "already_written", "sha256": cur_sha}
                continue
            if part == f"init_boot_{android_slot}" and upgrade is not None:
                if expected_image_sha256 != upgrade_sha256:
                    raise ValueError(
                        "安卓镜像尚未写完。请保留原计划，重新离线预览并确认新版回退脚本对应的 init_boot，"
                        "续跑时加上 --expected-resume-init-boot-sha256 和预览中的 resume_init_boot_sha256。"
                    )
                payload, spec = upgrade, {**spec, "sha256": upgrade_sha256}

            exp_stock_sha = str(spec.get("expected_stock_sha256") or "").strip().lower()
            if not exp_stock_sha:
                raise ValueError(f"Plan missing mandatory expected_stock_sha256 for {part}")
            stock_len = _parse_expected_stock_len(spec, (bdir / part).stat().st_size, part)
            if stock_len <= 0 or stock_len > live_cap:
                raise ValueError(
                    f"Plan expected_stock_first_bytes ({stock_len}) out of valid range (1..{live_cap}) for {part}"
                )
            if stock_len == int(spec["size_bytes"]):
                stock_cur_sha = cur_sha
            else:
                _, stock_out, _ = ssh_run(ssh, f"head -c {stock_len} {dev} | sha256sum | cut -d' ' -f1")
                stock_cur_sha = stock_out.strip().lower()
            if stock_cur_sha != exp_stock_sha or stock_len < part_sz:
                to_inspect.append((part, dev, payload, cur_sha, stock_cur_sha, exp_stock_sha, stock_len))
            to_write.append((part, spec, payload))

        def interrupted_stage_write(part: str, live: bytes, target: bytes, stock: bytes) -> bool:
            if part != f"init_boot_{android_slot}" or upgrade is None:
                return is_interrupted_write(live, target, stock)
            # A second cut can leave sectors from both the original plan and the approved timer upgrade.
            # Each whole sector must match one of those images or the backup at the same offset.
            approved = [stock, staged_payloads[part][1], target]
            if legacy is not None and legacy.previous_init_boot is not None:
                approved.append(legacy.previous_init_boot)
            if not live or any(len(image) != len(live) for image in approved):
                return False
            for offset in range(0, len(live), 512):
                sector = slice(offset, offset + 512)
                if not any(live[sector] == image[sector] for image in approved):
                    return False
            return True

        # Phase 2: save what the backup does not hold, then stage & verify ALL remote /tmp images BEFORE issuing any dd to slot _a.
        staged_remote: list[tuple[str, dict[str, Any], str]] = []
        remote_tmp_cleanup: list[str] = []
        snapshots: dict[str, dict[str, Any]] = {}
        sftp = open_remote_fs(ssh) if to_write else None
        try:
            snap_run_dir = _android_run_dir(plan)
            for part, dev, payload, cur_sha, stock_cur_sha, exp_stock_sha, stock_len in to_inspect:
                part_sz, want = len(payload), max(len(payload), stock_len)
                remote_dirty = f"/tmp/{part}.dirty.prewrite.img"
                remote_tmp_cleanup.append(remote_dirty)
                ssh_run(ssh, f"head -c {want} {dev} > {remote_dirty}", timeout=90)
                live_bytes = sftp_get_bytes(sftp, remote_dirty)
                live_snap_sha = sha256_bytes(live_bytes[:part_sz])
                if len(live_bytes) != want or live_snap_sha != cur_sha:
                    raise RuntimeError(
                        f"Dirty pre-overwrite snapshot verification failed for {dev}: "
                        f"got bytes={len(live_bytes)} sha={live_snap_sha} != expected bytes={want} sha={cur_sha}"
                    )
                before = (bdir / part).read_bytes()
                if stock_cur_sha == exp_stock_sha:
                    if not any(live_bytes[stock_len:]):
                        continue
                    note = {"tail_beyond_backup": True}  # the backup ends with the signed image
                elif live_bytes[part_sz:] == before[part_sz:] and interrupted_stage_write(
                    part, live_bytes[:part_sz], payload, before
                ):
                    note = {"observed_preimage": "interrupted_write"}  # power or cable lost in this very write: finish it
                elif allow_dirty_target:
                    note = {"dirty_target_overwritten": True}
                else:
                    raise RuntimeError(
                        f"Target {dev} stock SHA-256 mismatch before write: live={stock_cur_sha} != expected_stock={exp_stock_sha}; "
                        "take a fresh backup or pass --allow-dirty-target"
                    )
                snap_run_dir.mkdir(parents=True, exist_ok=True)
                snapshots[part] = {
                    **note,
                    "pre_overwrite_snapshot": {
                        **_capture_exclusive_pre_overwrite_snapshot(snap_run_dir, part, live_bytes),
                        "expected_stock_sha256": exp_stock_sha,
                    },
                }

            for part, spec, payload in to_write:
                remote_img = f"/tmp/{part}.new.img"
                remote_tmp_cleanup.append(remote_img)
                sftp_put_bytes(sftp, payload, remote_img, mode=0o644)
                _, up_sha, _ = ssh_run(ssh, f"sha256sum {remote_img} | cut -d' ' -f1")
                if up_sha.strip().lower() != str(spec["sha256"]).lower():
                    raise RuntimeError(
                        f"Remote staged upload SHA mismatch for {remote_img}: {up_sha.strip()} != {spec['sha256']}"
                    )
                staged_remote.append((part, spec, remote_img))

            # Even when both images already match, the trial still changes the boot flag.
            _verify_openwrt_runtime_slot(_probe_remote_identity_and_usb_mode(ssh, require_linux_slot=True), plan)
            if staged_remote:
                # A power cut must not start the slot we are about to overwrite.
                state = _verify_misc_bcab_preimage(
                    lambda c, t: ssh_run(ssh, c, check=False, timeout=t)[:2],
                    expected_ow_slot=openwrt_slot, plan_obj=plan, context_label="before Android partition writes",
                )
                control = parse_boot_control(bytes(2048) + state["pre_bcab"])
                if preferred_slot(control) != openwrt_slot:
                    raise RuntimeError("下次启动目标不是 OpenWrt，拒绝写入安卓。请先完成 OpenWrt 配置并确认默认启动系统。")

            # Phase 3: write & readback-verify only after every precheck, snapshot, and upload succeeded.
            for idx, (part, spec, remote_img) in enumerate(staged_remote):
                dev = f"/dev/block/by-name/{part}"
                part_sz = int(spec["size_bytes"])
                _record_android_stage(plan, "ANDROID_STAGE_WRITING", [p for p, _, _ in staged_remote[:idx]], [p for p, _, _ in staged_remote[idx:]])
                ssh_run(ssh, f"dd if={remote_img} of={dev} bs=65536 conv=fsync && sync", timeout=90)
                _, rb_sha, _ = ssh_run(ssh, f"head -c {part_sz} {dev} | sha256sum | cut -d' ' -f1")
                rb_sha = rb_sha.strip().lower()
                if rb_sha != str(spec["sha256"]).lower():
                    raise RuntimeError(f"Readback SHA mismatch writing {dev} from OpenWrt: {rb_sha} != {spec['sha256']}")
                results[part] = {"status": "written_verified", "sha256": rb_sha, **snapshots.get(part, {})}
            # Also when everything was already in place: that settles an earlier interrupted record.
            _settle_android_slot_record(plan, list(results))
        finally:
            if remote_tmp_cleanup:
                rm_targets = " ".join(remote_tmp_cleanup)
                ssh_run(ssh, f"rm -f {rm_targets}", check=False)

        # Arm a U-Boot hardware TRIAL boot of Android (tries=3, successful=0) keeping OpenWrt successful=1 as
        # fallback, with preimage + readback verification before rebooting (never a permanent 0xFF/0x0F switch).
        results["android_trial_boot"] = _commit_android_trial_boot_verified(
            lambda c, t: ssh_run(ssh, c, check=False, timeout=t)[:2],
            android_slot=android_slot,
            openwrt_slot=openwrt_slot,
            plan_obj=plan,
            context_label="OpenWrt->Android trial stage",
            tries=3,
        )
        if observed_hk:
            results["ssh_host_key_sha256"] = observed_hk
        ssh_run(ssh, "reboot", check=False, timeout=10)
    finally:
        ssh.close()
    return results


def _known_good_openwrt_bcab(out_dir: Path, openwrt_slot: str) -> Path:
    live_bc = out_dir / f"known-good-{openwrt_slot}-bcab.bin"
    if not live_bc.is_file():
        live_bc = out_dir / "stage3" / f"known-good-{openwrt_slot}-bcab.bin"
    if not live_bc.is_file():
        raise FileNotFoundError(
            f"Missing slot-matched known-good-{openwrt_slot}-bcab.bin in {out_dir} or {out_dir / 'stage3'}; "
            "re-run provision-openwrt so the verified OpenWrt boot-control block is captured before installing switch-to-openwrt.sh."
        )
    validate_openwrt_bcab(live_bc.read_bytes(), openwrt_slot)
    return live_bc


def _render_switch_script(android_slot: str, target: bytes, *, stock: bytes | None = None) -> str:
    other = opposite_slot(android_slot)
    validate_openwrt_bcab(target, other)
    source = read_verified_asset_bytes(ASSETS_DIR / "android-scripts/switch-to-openwrt.sh").decode("utf-8")
    return (source.replace("\r\n", "\n")
            .replace("__ANDROID_SLOT_SUFFIX__", f"_{android_slot}")
            .replace("__OPENWRT_SLOT_SUFFIX__", f"_{other}")
            .replace("__SWITCH_HASHES__", "|".join(android_return_hashes(android_slot, manual=True, stock=stock)))
            .replace("__SWITCH_BASE64__", base64.b64encode(target).decode("ascii"))
            .replace("__SWITCH_SHA256__", sha256_bytes(target)))


def _android_rollback_token(plan: dict[str, Any], android_slot: str) -> str:
    stage = plan.get("android_a_stage")
    if not isinstance(stage, dict):
        return ""
    key = str(stage.get("init_boot_part") or f"init_boot_{android_slot}")
    image = stage.get(key) or stage.get("init_boot_a") or {}
    return str(stage.get("rollback_token") or image.get("meta", {}).get("rollback_token") or "").strip()


def _pending_return_command(
    adb_exe: Path, *, serial: str, plan: dict[str, Any], plan_sha: str, live: bytes, android_slot: str,
) -> tuple[str, str]:
    """Resume a completed Android setup without admitting OpenWrt to the Android write allowlist."""
    folder = Path(plan["out_dir"])
    state = folder / "android_provision_state.json"
    used = folder / ".rollback_token_disarmed"
    token = _android_rollback_token(plan, android_slot)
    other = opposite_slot(android_slot)
    fail = "无法核实上次切回 OpenWrt 的进度，已停止，未改写启动选择。请核对原计划、完成记录和设备当前状态。"
    if not token or any(not p.is_file() or has_link_or_reparse_in_ancestry(p) for p in (state, used)):
        raise RuntimeError(fail)
    record = read_json(state)
    if (not isinstance(record, dict) or record.get("profile") != plan["profile"]
            or record.get("plan_sha256") != plan_sha or record.get("status") != "ANDROID_RETURN_PENDING"
            or record.get("openwrt_bcab_sha256") != sha256_bytes(live)
            or token not in used.read_text(encoding="utf-8").splitlines()
            or _known_good_openwrt_bcab(folder, other).read_bytes() != live):
        raise RuntimeError(fail)
    boot_id = _read_boot_id_with_adb_recovery(adb_exe, serial=serial, expected_slot=f"_{android_slot}")
    if (not boot_id or boot_id != record.get("return_boot_id")
            or _su(adb_exe, "cat /data/adb/f50pro-android-test-complete", serial=serial) != token):
        raise RuntimeError(fail)
    # Execute the verified template directly. An older installed script could
    # ignore --reboot-only and perform another write if misc changed meanwhile.
    done_sha = sha256_bytes((token + "\n").encode())
    guard = (
        f'[ "$(cat /proc/sys/kernel/random/boot_id)" = {shlex.quote(boot_id)} ] && '
        'done_hash=$(sha256sum < /data/adb/f50pro-android-test-complete) && '
        f'[ "${{done_hash%% *}}" = "{done_sha}" ] || '
        '{ echo "ABORT: Android completion changed"; exit 1; }\n'
        'set -- --reboot-only\n'
    )
    return boot_id, guard + _render_switch_script(android_slot, live)


def _verify_approved_backup(plan: dict[str, Any]) -> None:
    from brom_backup import verify_backup_dir

    backup_dir = plan.get("backup_dir")
    expected_sums = plan.get("backup_sha256sums_sha256")
    if not backup_dir or not expected_sums:
        raise ValueError("Android provisioning requires an approved backup manifest")
    backup_path = Path(backup_dir)
    verify_backup_dir(backup_path, require_complete_table=True, require_existing_manifest=True)
    if sha256_file(backup_path / "SHA256SUMS.txt") != expected_sums:
        raise ValueError("Backup SHA256SUMS.txt digest changed after flash_plan.json was built")


_TTYD_INTERFACES = {"br0", "wlan0", "ap0", "rndis0", "usb0", "ncm0", "lo", "127.0.0.1"}
# Discard partial stdout before a fallback. A successful grep must not hide a failed ps/ss.
ANDROID_SERVICE_LISTENERS = (
    '{ rows=$(ss -tlnp 2>/dev/null) || rows=$(netstat -tlnp 2>/dev/null); } && '
    """printf '%s\\n' "$rows" | grep -E ':(2333|1146)([[:space:]]|$)'"""
)
ANDROID_SERVICE_PROCESSES = (
    'rows=$(ps -ef 2>/dev/null) && '
    """printf '%s\\n' "$rows" | grep -E '[t]tyd|[c]om[.]minikano[.]f50_sms'"""
)


def _probe_android_services(adb_exe: Path, *, serial: str | None) -> bool:
    try:
        listeners = _su(adb_exe, ANDROID_SERVICE_LISTENERS, serial=serial, check=True, timeout=10)
        processes = _su(adb_exe, ANDROID_SERVICE_PROCESSES, serial=serial, check=True, timeout=10)
    except (OSError, RuntimeError, subprocess.SubprocessError):
        return False
    return android_services_verified(listeners, processes)
# Both tools print the local endpoint before the peer. Only ss puts the
# listening state before the queue sizes. Never match a port in the peer column.
_SERVICE_COLUMNS = r"\d+\s+\d+\s+([0-9a-fA-F:.*\[\]]+(?:%[\w.-]+\]?)?):(2333|1146)\s+\S+"
_SS_LISTENER = re.compile(rf"(?:tcp[46]?\s+)?LISTEN\s+{_SERVICE_COLUMNS}(?:\s+(.+))?")
_NETSTAT_LISTENER = re.compile(rf"tcp[46]?\s+{_SERVICE_COLUMNS}\s+LISTEN(?:\s+(.+))?")
_PS_ENTRY = re.compile(
    r"^\S+\s+(?P<pid>\d+)\s+\d+\s+\d+"
    r"(?:\s+(?:\d{2}:\d{2}(?::\d{2})?|[A-Z][a-z]{2}\d{2}|\d{4}-\d{2}-\d{2})"
    r"\s+(?:\?|tty\S*|pts/\S*|console)\s+(?:\d+-)?\d{2}:\d{2}:\d{2})?"
    r"\s+(?P<command>.+)$"
)


def _specific_bind_address(host: str, expected: str | None = None) -> bool:
    """Match numeric listener evidence against its owner's --interface when available."""
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]  # [fe80::1%br0]
    address, scoped, interface = host.partition("%")
    if scoped and address.startswith("[") and address.endswith("]"):
        address = address[1:-1]  # [fe80::1]%br0
    if scoped and (interface not in _TTYD_INTERFACES or interface == "127.0.0.1"):
        return False
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_unspecified:
        return False
    if expected == "127.0.0.1":
        if str(ip) != expected:
            return False
        expected = "lo"
    if scoped and expected and interface != expected:
        return False
    # Even an unscoped numeric address distinguishes loopback from LAN.
    bind = expected or interface
    return not bind or ip.is_loopback == (bind == "lo")


def ttyd_listeners_are_bound(ports: str) -> bool:
    """Apply the same numeric bind check before disarming rollback and in verify-e2e."""
    hosts = re.findall(r"(?<!\S)(\S*):1146(?=\s|$)", ports)
    return bool(hosts) and all(_specific_bind_address(host) for host in hosts)


def _service_listener(line: str) -> re.Match[str] | None:
    line = line.strip()
    return _SS_LISTENER.fullmatch(line) or _NETSTAT_LISTENER.fullmatch(line)


def android_service_endpoints(ports: str) -> str:
    """Keep only the local addresses, without process names, PIDs or file descriptors."""
    return "\n".join(f"{m[1]}:{m[2]}" for line in ports.splitlines() if (m := _service_listener(line)))


def android_services_verified(ports: str, processes: str) -> bool:
    """Each listener needs an owner. Never put the process command lines into the report."""
    ufi_pids: set[str] = set()
    ttyd_interfaces: dict[str, str] = {}
    for line in processes.splitlines():
        match = _PS_ENTRY.fullmatch(line.strip())
        if not match:
            continue
        command, pid = match["command"], match["pid"]
        if re.fullmatch(r"com\.minikano\.f50_sms(?::[\w.]+)?", command):
            ufi_pids.add(pid)
        elif re.match(r"(?:\S*/)?ttyd(?:\s|$)", command):
            args = command.split()
            # Match the same two argv[0] forms as ufi-tools-daemon.sh.tpl.
            if (len(args) != 7 or args[0] not in ("ttyd", "/data/data/com.minikano.f50_sms/files/ttyd")
                    or args[1:5] != ["--writable", "--port", "1146", "--interface"]
                    or args[5] not in _TTYD_INTERFACES or args[6] != "/data/adb/ufi-ttyd-login.sh"):
                return False
            ttyd_interfaces[pid] = args[5]
    observed = set()
    for line in ports.splitlines():
        if not re.search(r":(?:2333|1146)(?=\s|$)", line):
            continue
        listener = _service_listener(line)
        if not listener or not listener[3]:
            return False
        host, port, owners = listener.groups()
        if listener.re is _SS_LISTENER:
            pids = set(re.findall(r"\bpid=(\d+)\b", owners))
        else:
            pids = set(re.findall(r"^(\d+)/[^\s/]+$", owners))
        if not pids:
            return False
        if port == "2333":
            if not pids.issubset(ufi_pids):
                return False
        else:
            for pid in pids:
                interface = ttyd_interfaces.get(pid)
                if not interface or not _specific_bind_address(host, interface):
                    return False
        observed.add(port)
    return observed == {"2333", "1146"}


def _ensure_ttyd_password(path: Path, unit_id: str | None) -> str:
    """Preserve unbound older credentials locally without reusing them on another unit."""
    from common import has_link_or_reparse_in_ancestry

    if has_link_or_reparse_in_ancestry(path):
        raise ValueError("Refusing linked ttyd credentials")
    if path.is_file():
        saved = read_json(path)
        if unit_id and saved.get("unit_identity_sha256") == unit_id and saved.get("password"):
            return str(saved["password"])
        previous = Path(tempfile.mkdtemp(prefix=".previous-ttyd-", dir=path.parent))
        write_json(previous / path.name, saved)
    alphabet = string.ascii_letters + string.digits
    password = "".join(secrets.choice(alphabet) for _ in range(16))
    write_json(path, {
        "service": "ufi-tools-ttyd", "unit_identity_sha256": unit_id, "port": 1146, "password": password,
        "note": "Per-device fallback password when UFI-TOOLS app login_token is unset",
    })
    return password


def provision_android(
    *,
    plan_path: Path,
    tools_dir: Path = DEFAULT_TOOLS_DIR,
    openwrt_host: str = "192.168.77.1",
    root_password: str | None = None,
    auth_context: AuthContext | None = None,
    credentials_file: Path | None = None,
    isolate_host: bool = True,
    return_to_openwrt: bool = True,
    expected_usb_net_mode: str = "auto",
    usb_net_persist: bool = False,
    serial: str | None = None,
    target_iface: str | None = None,
    confirm_weak_identity: bool = False,
    ssh_host_key_sha256: str | None = None,
    expected_plan_sha256: str | None = None,
    expected_resume_init_boot_sha256: str | None = None,
    allow_dirty_target: bool = False,
) -> dict[str, Any]:
    """Provision Magisk runtime, UFI-TOOLS, 5s return daemon (Profile 3), and verify cold reboot."""
    validate_usb_net_request(expected_usb_net_mode, usb_net_persist)
    if serial is not None and not serial.strip():
        raise ValueError("ADB serial must not be blank")
    plan_raw = plan_path.read_bytes()
    expected_plan_sha256 = normalize_sha256(expected_plan_sha256)
    if expected_plan_sha256 and sha256_bytes(plan_raw) != expected_plan_sha256:
        raise ValueError(
            f"Approved flash_plan.json SHA-256 mismatch in provision_android: {sha256_bytes(plan_raw)} != {expected_plan_sha256}"
        )
    plan = json.loads(plan_raw.decode("utf-8"))
    profile_id = plan["profile"]
    if profile_id not in ("1-android-ufi", "3-dual-full"):
        raise ValueError(f"Profile {profile_id!r} does not permit Android provisioning")
    if profile_id == "1-android-ufi":
        _verify_approved_backup(plan)
    from build_images import verify_magisk_runtime
    expected_image_sha256 = normalize_sha256(expected_resume_init_boot_sha256)
    legacy = _validated_resume_image(plan, plan_path, expected_plan_sha256, expected_image_sha256)
    manifest_path, entries = verify_magisk_runtime(plan)
    out_dir = Path(plan["out_dir"])
    android_slot = str(plan.get("android_slot") or "a").lower()
    if android_slot not in ("a", "b"):
        raise ValueError(f"Invalid android_slot in plan: {android_slot!r}")
    openwrt_slot = str(plan.get("openwrt_slot") or opposite_slot(android_slot)).lower()
    if openwrt_slot != opposite_slot(android_slot):
        raise ValueError(f"Invalid openwrt_slot={openwrt_slot!r} for android_slot={android_slot!r}")
    android_suffix = f"_{android_slot}"
    adb_exe = resolve_tool("adb", tools_dir)
    # These get root on the device: a missing or damaged one must not turn up when half of the work is done.
    verify_tool_pack(tools_dir / "android-pkgs", ["Magisk-canary-28103.apk", "UFI-TOOLS.apk"])
    if profile_id == "3-dual-full":
        verify_tool_pack(tools_dir / "openwrt-base", ["mu300-keys"])

    cred_path = credentials_file
    if cred_path is None and (out_dir / "openwrt-credentials.json").is_file():
        cred_path = out_dir / "openwrt-credentials.json"
    eff_pin = _resolve_saved_openwrt_pin(
        plan,
        explicit_pin=ssh_host_key_sha256,
        auth_context=auth_context,
        credentials_file=cred_path,
    )
    ctx = auth_context or resolve_auth_context(
        explicit_password=root_password,
        credentials_file=cred_path,
        host=openwrt_host,
        ssh_host_key_sha256=eff_pin,
    )
    if eff_pin is not None and ctx.ssh_host_key_sha256 is None:
        cred_str = str(ctx.credentials_file or "").strip()
        ctx = resolve_auth_context(
            explicit_password=ctx.password,
            credentials_file=Path(cred_str) if cred_str else None,
            host=ctx.host,
            username=ctx.username,
            ssh_host_key_sha256=eff_pin,
        )

    from_owrt_res = None
    dual_boot = profile_id == "3-dual-full"
    if not dual_boot and (plan.get("non_fresh_detected") or {}).get("openwrt_active_in_misc"):
        raise ValueError(
            "Target backup indicates OpenWrt is currently active in misc BCAB; "
            "Profile '1-android-ufi' cannot provision Android without a boot-selector transition."
        )
    snap_path = out_dir / "host_network_snapshot.json"
    resumed_stage: dict[str, Any] | None = None
    if dual_boot:
        resumed_stage = _detect_completed_slot_stage(
            adb_exe, plan, serial=serial, android_slot=android_slot,
            legacy=legacy,
        )
        if resumed_stage is not None:
            print(
                f"[INFO] 设备已在安卓 {android_suffix} 槽运行，Root 正常，trustos / init_boot 与计划一致："
                "跳过已完成的 OpenWrt 阶段，继续通过 ADB 配置。",
                file=sys.stderr,
                flush=True,
            )
            _verify_approved_backup(plan)  # otherwise done by the stage that is skipped here
    if dual_boot and resumed_stage is None:
        from_owrt_res = apply_slot_a_from_openwrt(
            plan,
            openwrt_host=ctx.host,
            auth_context=ctx,
            credentials_file=cred_path,
            isolate_host=isolate_host,
            confirm_weak_identity=confirm_weak_identity,
            snapshot_path=snap_path,
            target_iface=target_iface,
            ssh_host_key_sha256=ctx.ssh_host_key_sha256,
            expected_plan_sha256=expected_plan_sha256,
            expected_resume_init_boot_sha256=expected_image_sha256,
            allow_dirty_target=allow_dirty_target,
        )
        time.sleep(8)

    fallback_probe: Callable[[], str | None] | None = None
    trial_bcab: bytes | None = None
    probe_pin = None
    if dual_boot:
        probe_pin = _resolve_saved_openwrt_pin(
            plan,
            explicit_pin=(
                ssh_host_key_sha256
                or ((from_owrt_res or {}).get("ssh_host_key_sha256") if isinstance(from_owrt_res, dict) else None)
            ),
            auth_context=ctx,
            credentials_file=cred_path,
        )
        fallback_probe = _make_openwrt_fallback_probe(
            ctx,
            plan,
            openwrt_slot=openwrt_slot,
            pinned_host_key=probe_pin,
            confirm_weak_identity=confirm_weak_identity,
        )
        trial_bcab = build_android_trial_bcab_with_openwrt_fallback(android_slot, openwrt_slot, tries=3)

    wait_for_adb_slot_a(
        adb_exe,
        timeout=180,
        serial=serial,
        expected_slot=android_suffix,
        openwrt_fallback_probe=fallback_probe,
    )
    if serial is None:
        serial = _detect_adb_serial(adb_exe)
    # Verify per-unit hardware identity over ADB root BEFORE pushing APKs, scripts, or known-good-b-bcab.bin!
    verify_target_identity_with_runner(
        lambda cmd: _run_su_with_adb_recovery(adb_exe, cmd, serial=serial, expected_slot=android_suffix),
        plan,
        confirm_weak_identity=confirm_weak_identity,
        context_label="Android ADB",
    )
    setup_state = out_dir / "android_provision_state.json"
    setup = {"profile": profile_id, "plan_sha256": sha256_bytes(plan_raw), "device_mutated": True}

    def return_and_verify(boot_id: str, retry_command: str | None = None) -> None:
        _switch_to_openwrt(adb_exe, serial=serial, boot_id=boot_id, retry_command=retry_command)
        time.sleep(10)
        ret_wait_kw: dict[str, Any] = {
            "passwords": ctx.candidate_passwords(),
            "isolate_host": isolate_host,
            "target_iface": target_iface,
            "snapshot_path": snap_path,
            "expected_plan": plan,
            "confirm_weak_identity": confirm_weak_identity,
        }
        if probe_pin is not None:
            ret_wait_kw["pinned_host_key"] = probe_pin
        ssh_b = wait_for_openwrt_ssh(ctx.host, **ret_wait_kw)
        try:
            verify_openwrt_target_identity(ssh_b, plan, confirm_weak_identity=confirm_weak_identity)
            live = _probe_remote_identity_and_usb_mode(ssh_b)
            _verify_openwrt_runtime_slot(live, plan)
            live_mode = (live.get("usb_mode") or "unknown").strip().lower()
            if expected_usb_net_mode not in ("auto", "preserve") and live_mode != expected_usb_net_mode:
                if usb_net_persist or live_mode not in ("ncm", "ecm", "rndis"):
                    raise RuntimeError(f"Cannot verify USB network mode {expected_usb_net_mode!r} on return to OpenWrt.")
                trans_kw: dict[str, Any] = {
                    "plan": resolve_host_usb_net_plan(
                        host_platform=detect_host_platform(),
                        current_mode=live_mode,
                        requested_mode=expected_usb_net_mode,
                        persist_mode=False,
                    ),
                    "pre_identity": {"board_id": "unknown", "host_hash": "unknown", **live},
                    "openwrt_host": ctx.host,
                    "pw_candidates": ctx.candidate_passwords(),
                    "isolate_host": isolate_host,
                    "target_iface": target_iface,
                    "usb_topology": None,
                    "out_dir": out_dir,
                    "snapshot_path": snap_path,
                    "expected_plan": plan,
                    "confirm_weak_identity": confirm_weak_identity,
                }
                eff_pin = _extract_ssh_host_key(ssh_b) or probe_pin
                if eff_pin is not None:
                    trans_kw["pinned_host_key"] = eff_pin
                ssh_b, _ = _apply_usb_net_mode_transition(ssh_b, **trans_kw)
                verify_openwrt_target_identity(ssh_b, plan, confirm_weak_identity=confirm_weak_identity)
                live = _probe_remote_identity_and_usb_mode(ssh_b)
                _verify_openwrt_runtime_slot(live, plan)
                live_mode = (live.get("usb_mode") or "unknown").strip().lower()
                if live_mode != expected_usb_net_mode:
                    raise RuntimeError(f"Cannot verify USB network mode {expected_usb_net_mode!r} on return to OpenWrt.")
            if usb_net_persist:
                _verify_persistent_usb_mode(ssh_b, expected_usb_net_mode)
        finally:
            ssh_b.close()

    def completed(details: dict[str, Any]) -> dict[str, Any]:
        result = {
            "status": "ANDROID_PROVISIONED", "profile": profile_id, "auth_context": ctx.to_public_metadata(),
            "resumed_after_slot_stage": resumed_stage, **details,
        }
        write_json(out_dir / "android_provision_report.json", result)
        write_json(setup_state, {**setup, "status": "ANDROID_PROVISIONED"})
        return result

    permanent_resume = False
    if resumed_stage is not None:
        # Both partitions were just compared with the plan: that settles an earlier interrupted record.
        _settle_android_slot_record(plan, sorted(resumed_stage["verified_partitions"]))
        live = _android_read_misc_state(adb_exe, serial=serial)["bcab"]
        if return_to_openwrt and live[:4] == f"_{openwrt_slot}\0\0".encode():
            boot_id, retry = _pending_return_command(
                adb_exe, serial=serial, plan=plan, plan_sha=setup["plan_sha256"], live=live, android_slot=android_slot,
            )
            return_and_verify(boot_id, retry)
            return completed({"returned_to_openwrt": True, "resumed_openwrt_return": True})
        _check_android_bcab(live, android_slot, openwrt_slot, "Android provisioning", accept_permanent=True)
        # Old return scripts only test for BCAB magic. Never reactivate them on a
        # permanent Android boot, even if provisioning fails before the next trial.
        permanent_resume = live[12 if openwrt_slot == "a" else 14] == 0x0F
    unit_id = (plan.get("device_identity") or {}).get("unit_identity_sha256")
    write_json(setup_state, {**setup, "status": "ANDROID_PROVISIONING"})
    if dual_boot:
        _known_good_openwrt_bcab(out_dir, openwrt_slot)
        # If this run is cut off, the pause marker must not outlive the next boot: it holds back the return to OpenWrt.
        _su(
            adb_exe,
            "mkdir -p /data/adb/service.d && F=/data/adb/service.d/00-f50pro-clear-pause.sh && "
            "printf '%s\\n' '#!/system/bin/sh' 'K=/data/local/tmp/f50pro-keep-android-test' "
            "'[ \"$(getprop sys.boot_completed)\" = 1 ] || rm -f \"$K\"' > \"$F\" && chmod 755 \"$F\"",
            serial=serial,
        )
    # Keep DONE through setup. Invalidate it inside the guarded trial write,
    # and only reactivate the current boot's timer after verified readback.
    pause_marker_active = not permanent_resume
    switched_to_openwrt = False
    try:
        if pause_marker_active:
            _su(adb_exe, _pause_return_timer_command(dual_boot=dual_boot), serial=serial)
        # 1. Stage complete Magisk 10+1 runtime in /data/adb/magisk
        _su(adb_exe, "mkdir -p /data/adb/magisk /data/adb/service.d && chmod 700 /data/adb", serial=serial)
        _install_on_device(
            adb_exe,
            [(manifest_path.parent / name, f"/data/adb/magisk/{name}", item["mode"]) for name, item in entries.items()],
            serial=serial,
        )
        _su(adb_exe, "ln -sf /data/adb/magisk/magisk /data/adb/magisk/resetprop", serial=serial)

        # The boot timer grants another pause window only on actual progress.
        # /dev is volatile, so a previous boot cannot renew this one.
        if dual_boot:
            _su(adb_exe, "echo packages > /dev/.f50pro-provision-step", serial=serial)
        # 2. Install Magisk manager & UFI-TOOLS APKs
        pkgs_dir = tools_dir / "android-pkgs"
        _adb(adb_exe, ["install", "-r", str(pkgs_dir / "Magisk-canary-28103.apk")], serial=serial, timeout=120)
        _adb(adb_exe, ["install", "-r", str(pkgs_dir / "UFI-TOOLS.apk")], serial=serial, timeout=120)

        pkg_line = _adb(adb_exe, ["shell", "pm", "list", "packages", "-U", "com.minikano.f50_sms"], serial=serial)
        m = re.search(r"^package:com\.minikano\.f50_sms\s+uid:(\d+)\s*$", pkg_line, re.M)
        if not m:
            raise RuntimeError(f"Could not determine exact UID for com.minikano.f50_sms: {pkg_line!r}")
        ufi_uid = int(m.group(1))

        # 3. Seed Magisk SQLite root policy for ADB shell (2000) and UFI-TOOLS
        for uid in (2000, ufi_uid):
            _su(
                adb_exe,
                f"/data/adb/magisk/magisk --sqlite "
                f"\"INSERT OR REPLACE INTO policies (uid,policy,until,logging,notification) VALUES ({uid},2,0,1,1);\"",
                serial=serial,
            )

        if dual_boot:
            _su(adb_exe, "echo services > /dev/.f50pro-provision-step", serial=serial)
        # 4. Deploy service.d boot automation, daemon, and hardened zero-backdoor ttyd login script
        scr_dir = ASSETS_DIR / "android-scripts"
        s90 = read_verified_asset_bytes(scr_dir / "90-ufi-tools.sh").decode("utf-8").replace("\r\n", "\n")
        daemon_tpl = read_verified_asset_bytes(scr_dir / "ufi-tools-daemon.sh.tpl").decode("utf-8").replace("\r\n", "\n")
        daemon_txt = daemon_tpl.replace("__ENABLE_KEY_SWITCH_DAEMON__", "1" if dual_boot else "0")
        ttyd_login_txt = read_verified_asset_bytes(scr_dir / "ufi-ttyd-login.sh").decode("utf-8").replace("\r\n", "\n")

        # Generate per-device random ttyd fallback password (eliminating APK hardcoded BACKUP_PASS)
        ttyd_cred_path = out_dir / "android-ttyd-credentials.json"
        ttyd_pw = _ensure_ttyd_password(ttyd_cred_path, unit_id)
        ttyd_pw_sha256 = hashlib.sha256(ttyd_pw.encode("utf-8")).hexdigest()

        stage3_dir = out_dir / "stage3"
        stage3_dir.mkdir(parents=True, exist_ok=True)
        tmp_90 = stage3_dir / "90-ufi-tools.sh"
        tmp_dm = stage3_dir / "ufi-tools-daemon.sh"
        tmp_login = stage3_dir / "ufi-ttyd-login.sh"
        tmp_hash = stage3_dir / "ufi-ttyd.sha256"
        tmp_90.write_text(s90, encoding="utf-8", newline="\n")
        tmp_dm.write_text(daemon_txt, encoding="utf-8", newline="\n")
        tmp_login.write_text(ttyd_login_txt, encoding="utf-8", newline="\n")
        tmp_hash.write_text(ttyd_pw_sha256 + "\n", encoding="utf-8", newline="\n")

        _install_on_device(
            adb_exe,
            [
                (tmp_90, "/data/adb/service.d/90-ufi-tools.sh", "755"),
                (tmp_dm, "/data/adb/ufi-tools-daemon.sh", "755"),
                (tmp_login, "/data/adb/ufi-ttyd-login.sh", "700"),
                (tmp_hash, "/data/adb/ufi-ttyd.sha256", "600"),
            ],
            serial=serial,
        )

        if dual_boot:
            keys_bin = tools_dir / "openwrt-base" / "mu300-keys"
            live_bc = _known_good_openwrt_bcab(out_dir, openwrt_slot)
            # Normalize CRLF -> LF and substitute active slot layout before pushing to Android /system/bin/sh.
            tmp_key_dm = out_dir / "stage3" / "ufi-key-daemon.sh"
            tmp_sw = out_dir / "stage3" / "switch-to-openwrt.sh"
            tmp_key_dm.write_text(
                read_verified_asset_bytes(scr_dir / "ufi-key-daemon.sh").decode("utf-8").replace("\r\n", "\n"),
                encoding="utf-8",
                newline="\n",
            )
            stock = None
            if plan.get("backup_dir"):
                # Both fresh and resumed provisioning verified the backup manifest above.
                with (Path(plan["backup_dir"]) / "misc").open("rb") as misc:
                    misc.seek(MISC_BC_OFFSET)
                    stock = misc.read(32)
            return_target = live_bc.read_bytes()
            sw_txt = _render_switch_script(android_slot, return_target, stock=stock)
            tmp_sw.write_text(sw_txt, encoding="utf-8", newline="\n")
            _install_on_device(
                adb_exe,
                [
                    (keys_bin, "/data/adb/mu300-keys", "755"),
                    (tmp_key_dm, "/data/adb/ufi-key-daemon.sh", "755"),
                    (tmp_sw, "/data/adb/switch-to-openwrt.sh", "755"),
                    (live_bc, "/data/adb/known-good-b-bcab.bin", "644"),
                ],
                serial=serial,
            )
            _su(adb_exe, "/system/bin/sh /data/adb/switch-to-openwrt.sh --dry-run", serial=serial)

        trial_rearm_res: dict[str, Any] | None = None
        if dual_boot and trial_bcab is not None:
            _su(adb_exe, "echo trial > /dev/.f50pro-provision-step", serial=serial)
            # Re-arm the identical Android trial BCAB (tries=3, OpenWrt successful=1) so the cold-boot re-test below
            # still has U-Boot hardware fallback to OpenWrt even though this first boot consumed trial tries.
            trial_rearm_res = _android_write_bcab_verified(
                adb_exe,
                trial_bcab,
                serial=serial,
                stage_file=out_dir / "stage3" / f"android-trial-{android_slot}-bcab.bin",
                android_slot=android_slot,
                openwrt_slot=openwrt_slot,
                label="Android trial BCAB re-arm before cold reboot",
                plan_obj=plan,
                accept_permanent=permanent_resume,
            )
            if permanent_resume:
                pause_marker_active = True
                _su(adb_exe, _pause_return_timer_command(dual_boot=True), serial=serial)

        # Keep 480s auto-rollback ARMED across the cold reboot by removing only the temporary pause marker;
        # NEVER write f50pro-android-test-complete until AFTER verified cold-boot ADB, root, and hardened services pass!
        _su(adb_exe, "rm -f /data/local/tmp/f50pro-keep-android-test", serial=serial)
        pause_marker_active = False

        # 5. Cold reboot verification on Android _a (require two valid, distinct RFC-4122 UUID boot_ids)
        uuid_re = re.compile(
            r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
            re.I,
        )
        pre_boot_id = _read_boot_id_with_adb_recovery(adb_exe, serial=serial, expected_slot=android_suffix)
        _adb(adb_exe, ["reboot"], serial=serial, check=True)
        time.sleep(10)
        wait_for_adb_slot_a(
            adb_exe,
            timeout=180,
            serial=serial,
            expected_slot=android_suffix,
            openwrt_fallback_probe=fallback_probe,
        )
        verify_target_identity_with_runner(
            lambda cmd: _run_su_with_adb_recovery(adb_exe, cmd, serial=serial, expected_slot=android_suffix),
            plan,
            confirm_weak_identity=confirm_weak_identity,
            context_label="Android ADB post-reboot",
        )
        post_boot_id = _read_boot_id_with_adb_recovery(adb_exe, serial=serial, expected_slot=android_suffix)
        if (
            not uuid_re.match(pre_boot_id)
            or not uuid_re.match(post_boot_id)
            or pre_boot_id.lower() == post_boot_id.lower()
        ):
            raise RuntimeError(
                f"Android cold reboot verification failed: invalid or unchanged /proc/sys/kernel/random/boot_id "
                f"(pre={pre_boot_id!r}, post={post_boot_id!r})"
            )

        services_ok = False
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            if _probe_android_services(adb_exe, serial=serial):
                services_ok = True
                break
            time.sleep(2.5)
        if not services_ok:
            raise RuntimeError(
                "UFI-TOOLS (:2333) or hardened bound ttyd (:1146 with /data/adb/ufi-ttyd-login.sh and --interface) did not come up after cold reboot"
            )

        # Disarm the 480s failsafe rollback ONLY after verified cold-boot root + hardened services pass.
        rollback_token = _android_rollback_token(plan, android_slot)
        if rollback_token:
            # Record disarmed token locally BEFORE writing the device marker so future rebuilds NEVER reuse a disarmed token.
            disarmed_p = out_dir / ".rollback_token_disarmed"
            existing_toks = (
                {ln.strip() for ln in disarmed_p.read_text(encoding="utf-8").splitlines() if ln.strip()}
                if disarmed_p.is_file()
                else set()
            )
            existing_toks.add(rollback_token)
            disarmed_p.write_text("\n".join(sorted(existing_toks)) + "\n", encoding="utf-8")
            mark_done = f"printf '%s\\n' {shlex.quote(rollback_token)} > /data/adb/f50pro-android-test-complete"
        else:
            mark_done = "touch /data/adb/f50pro-android-test-complete"
        if dual_boot:
            # Each transport retry must verify this boot and its own live timer.
            mark_done = _require_return_timer_command(post_boot_id) + "\n" + mark_done
        _su(adb_exe, mark_done, serial=serial)

        usb_cfg = _adb(adb_exe, ["shell", "getprop", "persist.sys.usb.config"], serial=serial)
        returned_to_openwrt = False
        if dual_boot and return_to_openwrt:
            write_json(setup_state, {
                **setup, "status": "ANDROID_RETURN_PENDING", "return_boot_id": post_boot_id,
                "openwrt_bcab_sha256": sha256_bytes(return_target),
            })
            return_and_verify(post_boot_id)
            switched_to_openwrt = True
            returned_to_openwrt = True
        permanent_android_res: dict[str, Any] | None = None
        if dual_boot and not return_to_openwrt:
            # --stay-android: verified cold boot passed, so promote the trial to the permanent Android BCAB.
            permanent_android_res = _android_write_bcab_verified(
                adb_exe,
                build_slot_bcab_block(android_slot, trial=False),
                serial=serial,
                stage_file=out_dir / "stage3" / f"android-permanent-{android_slot}-bcab.bin",
                android_slot=android_slot,
                openwrt_slot=openwrt_slot,
                label="Android permanent BCAB commit (--stay-android)",
                plan_obj=plan,
            )

        return completed({
            "ufi_uid": ufi_uid,
            "ttyd_credentials_file": str(ttyd_cred_path),
            "hardened_ttyd_verified": services_ok,
            "from_openwrt_flash": from_owrt_res,
            "cold_reboot_ports_verified": services_ok,
            "usb_config": usb_cfg,
            "returned_to_openwrt": returned_to_openwrt,
            "android_trial_rearm": trial_rearm_res,
            "android_permanent_bcab": permanent_android_res,
        })
    except BaseException:  # Ctrl+C too
        if pause_marker_active and not switched_to_openwrt:
            try:
                _su(adb_exe, "rm -f /data/local/tmp/f50pro-keep-android-test", serial=serial, check=False)
            except Exception:
                pass
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--tools-dir", type=Path, default=DEFAULT_TOOLS_DIR)
    parser.add_argument("--openwrt-host", default="192.168.77.1")
    parser.add_argument("--root-password")
    parser.add_argument("--credentials-file", type=Path)
    parser.add_argument("--no-host-isolate", action="store_true")
    parser.add_argument("--stay-android", action="store_true")
    parser.add_argument("--serial")
    parser.add_argument("--target-iface")
    parser.add_argument("--ssh-host-key-sha256")
    parser.add_argument("--expected-resume-init-boot-sha256", help="Approve the previewed Profile 3 timer upgrade for an unfinished Android stage")
    parser.add_argument(
        "--expected-plan-sha256",
        required=True,
        help="Require flash_plan.json SHA-256 to match an approved dry-run digest",
    )
    parser.add_argument(
        "--allow-dirty-target",
        action="store_true",
        help="Allow overwriting Android slot partitions that differ from backup baseline after snapshotting live preimage",
    )
    args = parser.parse_args()

    if not str(args.expected_plan_sha256).strip():
        raise ValueError("--expected-plan-sha256 must not be empty")
    p = args.plan if args.plan.is_absolute() else (REPO_ROOT / args.plan)
    res = provision_android(
        plan_path=p,
        tools_dir=args.tools_dir,
        openwrt_host=args.openwrt_host,
        root_password=args.root_password,
        credentials_file=args.credentials_file,
        isolate_host=not args.no_host_isolate,
        return_to_openwrt=not args.stay_android,
        serial=args.serial,
        target_iface=args.target_iface,
        ssh_host_key_sha256=args.ssh_host_key_sha256,
        expected_plan_sha256=args.expected_plan_sha256,
        expected_resume_init_boot_sha256=args.expected_resume_init_boot_sha256,
        allow_dirty_target=bool(getattr(args, "allow_dirty_target", False)),
    )
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
