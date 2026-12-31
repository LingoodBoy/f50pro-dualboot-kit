"""OpenWrt provisioning over SSH: 2–24 GiB rootfs grow, board_id=6, capacity UI, LEDs, 5s button, Wi-Fi repeater UI, optional OpenClash."""
from __future__ import annotations

import argparse
import base64
import errno
import gzip
import hashlib
import io
import json
import posixpath
import py_compile
import re
import secrets
import string
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import zlib
from pathlib import Path
from typing import Any

from common import (
    ASSETS_DIR,
    DEFAULT_CACHE_DIR,
    DEFAULT_TOOLS_DIR,
    MISC_BC_OFFSET,
    OPENWRT_BOOT_FLAG_STATE,
    PROFILES,
    REPO_ROOT,
    AuthContext,
    android_trial_fallback_bcab_variants,
    build_slot_bcab_block,
    build_trial_bcab,
    compute_unit_identity_digest,
    derive_expected_rollback_bcab,
    detect_host_platform,
    has_link_or_reparse_in_ancestry,
    is_link_or_reparse,
    opposite_slot,
    parse_boot_control,
    preferred_slot,
    read_json,
    read_verified_asset_bytes,
    read_verified_json,
    resolve_auth_context,
    settle_boot_flag_records,
    sha256_bytes,
    sha256_file,
    shell_hash_identity_partition_cmd,
    win_no_window_kwargs,
    windows_system_exe,
    write_json,
)
from host_network import (
    audit_default_routes,
    bind_inbox_rndis_driver,
    clear_negative_usbflags_rndis,
    isolate_usb_rndis_adapter,
    public_route_audit,
)

BOARD6_BEFORE_SHA256 = "f012519ac05c10e1f5ccdaa3dddb86eafe78c2ae11fc0ddb37a9eb8ae79c5b47"
BOARD6_AFTER_SHA256 = "d283d5a7388d05cae7f2645e6bf9a9f5a7ddee5d09c12a5e69d6f5c56663af47"


def _paramiko():
    import paramiko  # type: ignore

    return paramiko


def _host_key_fingerprint(key) -> tuple[str, str] | None:
    try:
        ktype = str(key.get_name())
        raw = key.asbytes()
    except Exception:
        return None
    if not ktype or not isinstance(raw, (bytes, bytearray)) or not raw:
        return None
    return (ktype, sha256_bytes(bytes(raw)))


class SSHHostKeyError(RuntimeError):
    """Terminal SSH host-key verification or pin-policy error (must never retry or fall back to serial)."""


class _PinnedHostKeyPolicy:
    """Reject SSH connections whose server host key mismatches a pinned SHA-256 or initial handshake key."""

    def __init__(self, expected: str | tuple[str, str] | None = None) -> None:
        self.expected = expected
        self.observed: tuple[str, str] | None = None
        self.rejected: bool = False

    def missing_host_key(self, client, hostname, key) -> None:
        fp = _host_key_fingerprint(key)
        if fp is None:
            self.rejected = True
            raise _paramiko().SSHException(f"Unreadable SSH server host key for {hostname}")
        if self.expected is not None:
            if isinstance(self.expected, tuple):
                ok = fp[0] == self.expected[0] and fp[1] == self.expected[1].lower()
            else:
                ok = fp[1] == str(self.expected).strip().lower()
            if not ok:
                self.rejected = True
                raise _paramiko().SSHException(
                    f"SSH host key mismatch for {hostname}: expected={self.expected!r}, got={fp!r}"
                )
        elif self.observed is None:
            self.observed = fp
        elif fp != self.observed:
            self.rejected = True
            raise _paramiko().SSHException(
                f"SSH host key changed mid-handshake for {hostname}: expected={self.observed!r}, got={fp!r}"
            )
        client._host_keys.add(hostname, key.get_name(), key)


def _enable_ssh_keepalive(client: Any, *, transport: Any = None, interval: int = 15) -> None:
    """Enable SSH transport keepalive so a dropped USB/Wi-Fi peer surfaces promptly."""
    if transport is None:
        get_tr = getattr(client, "get_transport", None)
        if callable(get_tr):
            transport = get_tr()
    if transport is not None:
        set_ka = getattr(transport, "set_keepalive", None)
        if callable(set_ka):
            set_ka(interval)


def connect_ssh(
    host: str = "192.168.77.1",
    *,
    username: str = "root",
    passwords: tuple[str, ...] = ("", "root"),
    timeout: float = 8.0,
    pinned_host_key: str | tuple[str, str] | None = None,
    allow_unpinned_password: bool = False,
):
    """Connect to OpenWrt dropbear via Paramiko with host-key pinning across retries."""
    pm = _paramiko()
    last_exc: Exception | None = None
    seen: list[str] = []
    for pw in passwords:
        if pw not in seen:
            seen.append(pw)
    pin_target: str | tuple[str, str] | None = pinned_host_key
    for pw in seen:
        if pw not in ("", "root") and pinned_host_key is None and not allow_unpinned_password:
            raise SSHHostKeyError(
                f"Refusing to send non-default SSH password to {username}@{host} without a trusted pinned_host_key "
                "(supply --ssh-host-key-sha256 or saved credentials host-key pin)."
            )
        client = pm.SSHClient()
        policy = _PinnedHostKeyPolicy(pin_target)
        client.set_missing_host_key_policy(policy)
        try:
            client.connect(
                host,
                port=22,
                username=username,
                password=pw,
                timeout=timeout,
                banner_timeout=timeout,
                auth_timeout=timeout,
                look_for_keys=False,
                allow_agent=False,
            )
            if pin_target is None and policy.observed is not None:
                pin_target = policy.observed
            setattr(client, "_f50pro_auth_password", pw)
            if pin_target is not None:
                setattr(client, "_f50pro_host_key", pin_target[1] if isinstance(pin_target, tuple) else pin_target)
            _enable_ssh_keepalive(client)
            return client
        except Exception as exc:
            last_exc = exc
            if policy.rejected:
                client.close()
                raise SSHHostKeyError(f"SSH host key verification failed for {username}@{host}: {exc}") from exc
            if pin_target is None and policy.observed is not None:
                pin_target = policy.observed
            if pw == "":
                # Paramiko may need auth_none on Dropbear accounts without a password.
                try:
                    transport = client.get_transport()
                    if not policy.rejected and transport is not None and transport.is_active():
                        if pin_target is not None:
                            fp = _host_key_fingerprint(transport.get_remote_server_key())
                            ok = (
                                fp is not None
                                and (
                                    (isinstance(pin_target, tuple) and fp[0] == pin_target[0] and fp[1] == pin_target[1].lower())
                                    or (not isinstance(pin_target, tuple) and fp[1] == str(pin_target).strip().lower())
                                )
                            )
                            if not ok:
                                policy.rejected = True
                                raise SSHHostKeyError(
                                    f"SSH host key mismatch before auth_none for {host}: expected={pin_target!r}, got={fp!r}"
                                )
                        transport.auth_none(username)
                        setattr(client, "_f50pro_auth_password", pw)
                        if pin_target is not None:
                            setattr(
                                client,
                                "_f50pro_host_key",
                                pin_target[1] if isinstance(pin_target, tuple) else pin_target,
                            )
                        _enable_ssh_keepalive(client, transport=transport)
                        return client
                except Exception as exc2:
                    last_exc = exc2
                    if policy.rejected:
                        client.close()
                        raise SSHHostKeyError(f"SSH host key verification failed for {username}@{host}: {exc2}") from exc2
            client.close()
    raise RuntimeError(f"Unable to connect SSH to {username}@{host}: {last_exc}")


def _redact_text(text: str, secrets_seq: tuple[str, ...] = ()) -> str:
    out = text
    for sec in secrets_seq:
        if sec:
            for variant in (
                _shq(sec),
                sec.replace("'", "'\"'\"'"),
                repr(sec)[1:-1],
                sec,
            ):
                if variant:
                    out = out.replace(variant, "***REDACTED***")
    return out


def ssh_run(
    ssh,
    cmd: str,
    *,
    check: bool = True,
    timeout: float = 60.0,
) -> tuple[int, str, str]:
    """Execute a shell command over SSH and capture (exit_code, stdout, stderr)."""
    if type(ssh).__module__.startswith("paramiko") and hasattr(ssh, "get_transport"):
        transport = ssh.get_transport()
        if transport is not None:
            ch = transport.open_session(timeout=timeout)
            try:
                ch.settimeout(timeout)
                ch.exec_command(cmd)
                with ch.makefile("rb", -1) as f_out, ch.makefile_stderr("rb", -1) as f_err:
                    out = f_out.read().decode("utf-8", "replace")
                    err = f_err.read().decode("utf-8", "replace")
                rc = ch.recv_exit_status()
            finally:
                ch.close()
            if rc < 0:
                raise OSError(f"SSH command ended without remote exit status (rc={rc}): {cmd}\nstdout={out}\nstderr={err}")
            if check and rc != 0:
                raise RuntimeError(f"SSH command failed rc={rc}: {cmd}\nstdout={out}\nstderr={err}")
            return rc, out, err

    _, stdout, stderr = ssh.exec_command(cmd, timeout=timeout)
    try:
        out = stdout.read().decode("utf-8", "replace")
        err = stderr.read().decode("utf-8", "replace")
        rc = stdout.channel.recv_exit_status()
    except BaseException:
        ch = getattr(stdout, "channel", None)
        if ch is not None and hasattr(ch, "close"):
            try:
                ch.close()
            except BaseException:
                pass
        raise
    if rc < 0:
        raise OSError(f"SSH command ended without remote exit status (rc={rc}): {cmd}\nstdout={out}\nstderr={err}")
    if check and rc != 0:
        raise RuntimeError(f"SSH command failed rc={rc}: {cmd}\nstdout={out}\nstderr={err}")
    return rc, out, err


def sftp_put_bytes(sftp, data: bytes, remote_path: str, *, mode: int = 0o644) -> None:
    """Upload raw bytes atomically over SFTP and apply UNIX file mode."""
    parent = posixpath.dirname(remote_path)
    tmp = f"{parent}/.{posixpath.basename(remote_path)}.tmp"
    with sftp.open(tmp, "wb") as f:
        f.write(data)
    sftp.chmod(tmp, mode)
    sftp.posix_rename(tmp, remote_path)


def sftp_get_bytes(sftp, remote_path: str) -> bytes:
    """Download a remote file cleanly over SFTP."""
    with sftp.open(remote_path, "rb") as f:
        return f.read()


class _SshBase64WriteFile:
    """Writable file-like buffer that streams base64 over SSH stdin to BusyBox base64 -d."""

    def __init__(self, ssh, remote_path: str) -> None:
        self._ssh = ssh
        self._remote_path = remote_path
        self._buf = io.BytesIO()
        self.closed = False

    def write(self, data: bytes | bytearray | memoryview) -> int:
        return self._buf.write(data)

    def flush(self) -> None:
        pass

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        raw = self._buf.getvalue()
        parent = posixpath.dirname(self._remote_path) or "/"
        q_parent = _shq(parent)
        q_path = _shq(self._remote_path)
        if not raw:
            ssh_run(self._ssh, f"mkdir -p {q_parent} && : > {q_path}")
            return
        timeout = max(120.0, len(raw) / 50000.0 + 30.0)
        stdin, stdout, stderr = self._ssh.exec_command(
            f"mkdir -p {q_parent} && base64 -d > {q_path}",
            timeout=timeout,
        )
        b64 = base64.b64encode(raw).decode("ascii")
        # Stream wrapped base64 chunks via stdin so multi-MB uploads never hit ARG_MAX or line limits.
        for off in range(0, len(b64), 49152):
            stdin.write(b64[off : off + 49152] + "\n")
        stdin.flush()
        if getattr(stdin, "channel", None) is not None:
            stdin.channel.shutdown_write()
        raw_out = stdout.read()
        raw_err = stderr.read()
        out = raw_out.decode("utf-8", "replace") if isinstance(raw_out, (bytes, bytearray)) else str(raw_out)
        err = raw_err.decode("utf-8", "replace") if isinstance(raw_err, (bytes, bytearray)) else str(raw_err)
        rc = stdout.channel.recv_exit_status()
        if rc != 0:
            raise RuntimeError(
                f"SSH base64 upload failed rc={rc} path={self._remote_path}: stdout={out} stderr={err}"
            )

    def __enter__(self) -> "_SshBase64WriteFile":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if exc_type is None:
            self.close()
        else:
            self.closed = True


class SshBase64FS:
    """Duck-typed SFTP fallback over SSH stdin/stdout base64 when Dropbear lacks sftp-server."""

    def __init__(self, ssh) -> None:
        self._ssh = ssh

    def open(self, remote_path: str, mode: str = "rb"):
        if "w" in mode:
            return _SshBase64WriteFile(self._ssh, remote_path)
        _, stdout, stderr = self._ssh.exec_command(
            f"base64 {_shq(remote_path)}",
            timeout=120.0,
        )
        raw_out = stdout.read()
        raw_err = stderr.read()
        rc = stdout.channel.recv_exit_status()
        if rc != 0:
            err_s = raw_err.decode("utf-8", "replace") if isinstance(raw_err, (bytes, bytearray)) else str(raw_err)
            raise FileNotFoundError(f"Remote read failed rc={rc} ({remote_path}): {err_s.strip()}")
        b64_bytes = raw_out if isinstance(raw_out, (bytes, bytearray)) else str(raw_out).encode("ascii", "ignore")
        return io.BytesIO(base64.b64decode(b64_bytes))

    def chmod(self, remote_path: str, mode: int) -> None:
        ssh_run(self._ssh, f"chmod {mode & 0o777:03o} {_shq(remote_path)}")

    def posix_rename(self, src_path: str, dst_path: str) -> None:
        ssh_run(self._ssh, f"mv -f {_shq(src_path)} {_shq(dst_path)}")

    def close(self) -> None:
        pass


def open_remote_fs(ssh):
    """Return native SFTP client or fall back to SshBase64FS when Dropbear rejects SFTP subsystem."""
    try:
        return ssh.open_sftp()
    except Exception as exc:
        msg = str(exc).lower()
        if (
            isinstance(exc, EOFError)
            or exc.__class__.__name__ in ("SSHException", "ChannelException")
            or any(tok in msg for tok in ("eof", "negotiation", "subsystem", "sftp"))
        ):
            return SshBase64FS(ssh)
        raise


def _shq(val: str) -> str:
    return "'" + val.replace("'", "'\\''") + "'"


class UsbNetModeSwitchTimeoutError(TimeoutError):
    """Raised when an intentional USB gadget mode transition times out re-enumerating (not a flash failure)."""


VALID_USB_NET_MODES = ("auto", "preserve", "ncm", "ecm", "rndis")


def validate_usb_net_request(requested_mode: str, persist_mode: bool) -> None:
    if requested_mode not in VALID_USB_NET_MODES:
        raise ValueError(f"Unsupported USB net mode {requested_mode!r}; expected {VALID_USB_NET_MODES}")
    if persist_mode and requested_mode in ("auto", "preserve"):
        raise ValueError("--usb-net-persist 需要显式指定 --usb-net-mode 为 ncm、ecm 或 rndis。")


def resolve_host_usb_net_plan(
    *,
    host_platform: str,
    current_mode: str,
    requested_mode: str = "auto",
    persist_mode: bool = False,
) -> dict[str, Any]:
    """Host-adapter layer decision for OpenWrt USB network mode.

    Defaults to preserving whichever USB gadget mode (ncm/ecm/rndis) is already working over SSH,
    never forcing permanent RNDIS across macOS/Linux/Android/Windows unless explicitly requested.
    """
    validate_usb_net_request(requested_mode, persist_mode)
    norm_cur = current_mode.strip().lower() or "unknown"
    if requested_mode in ("auto", "preserve"):
        return {
            "host_platform": host_platform,
            "install_usb_net_mode": norm_cur,
            "final_usb_net_mode": norm_cur,
            "switch_required": False,
            "permanent": False,
            "expected_disconnect": False,
            "reason": f"Preserving already-working USB gadget mode ({norm_cur}) on host '{host_platform}'",
        }
    switch_req = requested_mode != norm_cur
    return {
        "host_platform": host_platform,
        "install_usb_net_mode": norm_cur,
        "final_usb_net_mode": requested_mode,
        "switch_required": switch_req or persist_mode,
        "permanent": bool(persist_mode),
        "expected_disconnect": switch_req,
        "reason": (
            f"Explicit host-requested USB mode transition {norm_cur} -> {requested_mode} (permanent={bool(persist_mode)})"
        ),
    }


def _prepare_host_rndis(
    static_ip: str = "192.168.77.12",
    *,
    target_iface: str | None = None,
    usb_topology: dict[str, Any] | None = None,
    snapshot_path: Path | None = None,
) -> dict[str, Any]:
    res: dict[str, Any] = {}
    res["usbflags_cleared"] = clear_negative_usbflags_rndis()
    try:
        res["driver_bind"] = bind_inbox_rndis_driver(install=True)
    except Exception as exc:
        res["driver_bind_note"] = str(exc)
    res["network_isolation"] = isolate_usb_rndis_adapter(
        static_ip=static_ip,
        target_iface=target_iface,
        usb_topology=usb_topology,
        snapshot_path=snapshot_path,
    )
    return res


def _extract_win_broken_ncm_com_port(
    pnp_devices: list[dict[str, Any]],
    *,
    usb_topology: dict[str, Any] | None = None,
) -> str | None:
    """Detect Windows broken U30PRO CDC NCM + working MI_02 COM port without hijacking healthy NICs."""
    target_devs = [
        d for d in pnp_devices
        if "VID_1D6B&PID_0104" in str(d.get("InstanceId", "")).upper()
    ]
    if not target_devs:
        return None
    if usb_topology and usb_topology.get("serial"):
        tok = str(usb_topology["serial"]).strip().upper()
        filtered = [d for d in target_devs if tok in str(d.get("InstanceId", "")).upper()]
        if filtered:
            target_devs = filtered

    if any(
        str(d.get("Class", "")).lower() == "net" and str(d.get("Status", "")).lower() == "ok"
        for d in target_devs
    ):
        return None

    has_broken_ncm = any(
        str(d.get("Status", "")).lower() != "ok"
        and (
            str(d.get("Class", "")).lower() == "net"
            or "MI_00" in str(d.get("InstanceId", "")).upper()
            or "NCM" in str(d.get("FriendlyName", "")).upper()
        )
        for d in target_devs
    )
    if not has_broken_ncm:
        return None

    ports: set[str] = set()
    for d in target_devs:
        inst = str(d.get("InstanceId", "")).upper()
        cls = str(d.get("Class", "")).lower()
        status = str(d.get("Status", "")).lower()
        name = str(d.get("FriendlyName", ""))
        if status == "ok" and (cls == "ports" or "COM" in name.upper()) and "MI_02" in inst:
            m = re.search(r"\((COM\d+)\)", name, re.IGNORECASE)
            if m:
                ports.add(m.group(1).upper())
    return ports.pop() if len(ports) == 1 else None  # two devices: never guess which one is meant


def _find_win_broken_ncm_serial_port(*, usb_topology: dict[str, Any] | None = None) -> str | None:
    """Query Windows PnP once for a broken VID_1D6B&PID_0104 CDC NCM interface paired with MI_02 COM port."""
    if detect_host_platform() != "win64":
        return None
    ps_cmd = (
        "@(Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -like 'USB\\VID_1D6B&PID_0104*' } | "
        "Select-Object InstanceId,Status,Class,FriendlyName) | ConvertTo-Json -Compress"
    )
    try:
        ps_exe = windows_system_exe(r"WindowsPowerShell\v1.0\powershell.exe")
        res = subprocess.run(
            [ps_exe, "-NoProfile", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            **win_no_window_kwargs(),
        )
        if res.returncode != 0 or not res.stdout.strip():
            return None
        parsed = json.loads(res.stdout.strip())
        devs = [parsed] if isinstance(parsed, dict) else list(parsed)
    except Exception:
        return None
    return _extract_win_broken_ncm_com_port(devs, usb_topology=usb_topology)


def _recover_broken_ncm_via_serial(
    com_port: str,
    *,
    passwords: tuple[str, ...] = ("", "root"),
    expected_plan: dict[str, Any] | None = None,
    confirm_weak_identity: bool = False,
    retire_reports_in: tuple[Path, ...] = (),
) -> dict[str, Any]:
    """Switch broken Win10 CDC NCM device to RNDIS over MI_02 serial console and commit _b boot."""
    import serial  # type: ignore

    ser = serial.Serial(com_port, baudrate=115200, timeout=0.4, write_timeout=2.0)
    try:
        def _read_for(dur: float) -> str:
            end = time.monotonic() + dur
            chunks: list[str] = []
            while time.monotonic() < end:
                n = ser.in_waiting
                data = ser.read(n if n > 0 else 1)
                if data:
                    chunks.append(data.decode("utf-8", "replace"))
                else:
                    time.sleep(0.05)
            return "".join(chunks)

        def _read_until(dur: float, *marks: str) -> str:
            end = time.monotonic() + dur
            buf = ""
            while time.monotonic() < end and not any(mark in buf.lower() for mark in marks):
                n = ser.in_waiting
                data = ser.read(n if n > 0 else 1)
                if data:
                    buf += data.decode("utf-8", "replace")
                else:
                    time.sleep(0.05)
            return buf

        ser.reset_input_buffer()
        ser.write(b"\r\n")
        ser.flush()
        banner = _read_for(1.2)
        if "press enter to activate" in banner.lower():
            ser.write(b"\r\n")
            ser.flush()
            banner += _read_for(0.8)
        if "login:" in banner.lower():
            # Nothing has shown yet that this port is the F50 Pro, so it only ever gets to see the default passwords.
            for pw in (p for p in passwords if p in ("", "root")):
                ser.write(b"root\r\n")
                ser.flush()
                prompt = _read_until(3.0, "password:", "#").lower()
                if "#" in prompt:
                    break
                if "password:" not in prompt:
                    continue
                ser.write((pw + "\r\n").encode("utf-8"))
                ser.flush()
                # A wrong password costs three seconds, and what is typed before the next prompt is thrown away.
                if "#" in _read_until(8.0, "#", "login:"):
                    break
            else:
                raise RuntimeError(
                    f"{com_port} 需要登录，而 OpenWrt 已设置过密码；为安全起见不会通过串口发送自定义密码，"
                    "请让电脑连上 F50 Pro 的 Wi-Fi 后重试 / "
                    f"The console on {com_port} asks for a password that is not a default one, and a custom password is never sent "
                    "over a serial port; connect this computer to the F50 Pro Wi-Fi and try again"
                )

        def _exec(cmd: str, wait_sec: float = 3.0) -> tuple[int | None, str]:
            tag = f"__F50SER_{secrets.token_hex(4)}__"
            ser.reset_input_buffer()
            ser.write(f"echo {tag}_B; {cmd}; echo {tag}_E:$?\r\n".encode("utf-8"))
            ser.flush()
            end = time.monotonic() + wait_sec
            buf = ""
            m_end = None
            while time.monotonic() < end:
                n = ser.in_waiting
                data = ser.read(n if n > 0 else 1)
                if data:
                    buf += data.decode("utf-8", "replace")
                    m_end = re.search(rf"{tag}_E:(\d+)", buf)
                    if m_end:
                        break
                else:
                    time.sleep(0.05)
            rc_val = int(m_end.group(1)) if m_end else None
            # The console echoes the command line, which also contains `<tag>_B`; only the marker that ends a line is output.
            m_body = re.search(rf"{tag}_B[ \t]*[\r\n]\s*(.*?)\s*{tag}_E:\d+", buf, re.DOTALL) or re.search(
                rf"{tag}_B\s*(.*?)\s*{tag}_E:\d+", buf, re.DOTALL
            )
            return rc_val, (m_body.group(1) if m_body else buf)

        _, model_out = _exec("cat /etc/mu300/model 2>/dev/null || echo unknown", wait_sec=2.5)
        if not any(ln.strip() == "f50pro" for ln in model_out.splitlines()):
            raise RuntimeError(f"Serial port {com_port} did not identify as f50pro: {model_out!r}")

        if expected_plan is None:
            raise RuntimeError("Refusing serial NCM recovery mutation without a verified flash_plan.json")
        verify_target_identity_with_runner(
            lambda cmd: _exec(cmd, wait_sec=10.0)[1],
            expected_plan,
            confirm_weak_identity=confirm_weak_identity,
            context_label="OpenWrt serial recovery",
        )

        _, slot_probe_out = _exec(
            "printf 'linux_slot=%s\\nandroid_slot=%s\\ncmdline=%s\\nbootargs=%s\\n' "
            "\"$(cat /run/mu300/linux-slot 2>/dev/null || true)\" "
            "\"$(cat /run/mu300/android-slot 2>/dev/null || true)\" "
            "\"$(tr '\\r\\n' '  ' </proc/cmdline 2>/dev/null || true)\" "
            "\"$(tr '\\0\\r\\n' '   ' </proc/device-tree/chosen/bootargs 2>/dev/null || true)\"",
            wait_sec=3.0,
        )
        runtime_slot = ""
        ser_kv: dict[str, str] = {}
        for sln in slot_probe_out.splitlines():
            if "=" in sln:
                sk, sv = sln.split("=", 1)
                ser_kv[sk.strip()] = sv.strip()
        cand_ser_slot = (ser_kv.get("linux_slot") or "").lower()
        cand_and_slot = (ser_kv.get("android_slot") or "").lower()
        ser_sources: list[str] = []
        if cand_ser_slot in ("a", "b"):
            ser_sources.append(cand_ser_slot)
        m_ser_slots = re.findall(
            r"(?:(?:androidboot|sprdboot)\.)?slot_suffix=_([ab])\b",
            f"{ser_kv.get('cmdline', '')} {ser_kv.get('bootargs', '')}",
        )
        ser_sources.extend(s.lower() for s in m_ser_slots)
        if cand_and_slot in ("a", "b"):
            ser_sources.append(opposite_slot(cand_and_slot))
        # The kernel command line itself contains the serial number.
        slot_evidence = f"linux_slot={cand_ser_slot!r} android_slot={cand_and_slot!r} kernel={m_ser_slots!r}"
        if len(set(ser_sources)) > 1:
            raise RuntimeError(
                f"Contradictory OpenWrt A/B slot evidence over serial ({slot_evidence}); refusing mu300-next-boot write."
            )
        if ser_sources:
            runtime_slot = ser_sources[0]
        if runtime_slot not in ("a", "b"):
            raise RuntimeError(
                f"Cannot verify live OpenWrt A/B runtime slot over serial ({slot_evidence}); refusing mu300-next-boot write."
            )
        exp_ow = str(expected_plan.get("openwrt_slot") or "").strip().lower()
        if exp_ow not in ("a", "b") or runtime_slot != exp_ow:
            raise RuntimeError(
                f"Live OpenWrt runtime slot _{runtime_slot} over serial mismatches flash_plan openwrt_slot _{exp_ow}; refusing boot-control write."
            )

        # This can be the first write of provisioning, even if SSH never connects.
        for folder in retire_reports_in:
            _retire_provision_report(folder)
        _commit_openwrt_next_boot_verified(
            lambda c, t: _exec(c, wait_sec=t),
            expected_ow_slot=runtime_slot,
            plan_obj=expected_plan,
            context_label="OpenWrt serial recovery",
        )
        rc_usb, usb_out = _exec(
            "/usr/libexec/unisoc-modem/device-usb set-net rndis permanent 1 && "
            "uci set u30pro.usb=usb && uci set u30pro.usb.mode=rndis && uci commit u30pro",
            wait_sec=6.0,
        )
        if rc_usb is None:
            rc_chk, usb_chk = _exec("uci -q get u30pro.usb.mode || true", wait_sec=3.0)
            if rc_chk != 0 or usb_chk.strip() != "rndis":
                raise RuntimeError(
                    f"Timed out persisting RNDIS mode over serial and readback returned {usb_chk!r} (rc={rc_chk})"
                )
        elif rc_usb != 0:
            raise RuntimeError(f"Failed to persist RNDIS mode over serial rc={rc_usb}: {usb_out!r}")
        # Never invoke `u30pro-usb stop` while /dev/ttyGS0 is actively held open by askfirst/this serial shell;
        # doing so deadlocks in kernel gserial_free_port. Persist RNDIS and trigger a clean reboot instead.
        try:
            ser.write(DETACHED_REBOOT_CMD.encode("ascii") + b"\r\n")
            ser.flush()
        except OSError:
            # Composite USB/ttyGS0 may already be re-enumerating after device-usb set-net.
            pass
        time.sleep(0.5)
        return {"recovered": True, "com_port": com_port, "target_mode": "rndis"}
    finally:
        try:
            ser.close()
        except Exception:
            pass


def wait_for_openwrt_ssh(
    host: str = "192.168.77.1",
    *,
    passwords: tuple[str, ...] = ("", "root"),
    timeout: int = 120,
    isolate_host: bool = True,
    static_ip: str = "192.168.77.12",
    target_iface: str | None = None,
    usb_topology: dict[str, Any] | None = None,
    snapshot_path: Path | None = None,
    auto_recover_broken_ncm_serial: bool = True,
    retire_reports_in: tuple[Path, ...] = (),
    expected_plan: dict[str, Any] | None = None,
    confirm_weak_identity: bool = False,
    pinned_host_key: str | tuple[str, str] | None = None,
):
    """Poll until target F50 Pro USB interface is isolated and OpenWrt SSH responds cleanly."""
    deadline = time.monotonic() + timeout
    serial_next_at = time.monotonic() + 5.0
    serial_tries_left = 4
    serial_note = ""
    iso_done = False
    route_audit_ok = not isolate_host
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        if isolate_host and not iso_done:
            route_audit_ok = False
            try:
                iso_res = _prepare_host_rndis(
                    static_ip=static_ip,
                    target_iface=target_iface,
                    usb_topology=usb_topology,
                    snapshot_path=snapshot_path,
                )
                net_iso = iso_res.get("network_isolation") if isinstance(iso_res, dict) else None
                net_audit = net_iso.get("audit") if isinstance(net_iso, dict) else None
                if isinstance(net_iso, dict) and net_iso.get("skipped") == "android-host":
                    iso_done = True
                    route_audit_ok = True
                elif isinstance(net_iso, dict) and net_iso.get("status") == "no_target_matched":
                    # Immediately audit default routes BEFORE SSH or Windows serial recovery so a stale
                    # --target-iface or active F50 Pro route leak / broken route query is caught early.
                    no_match_audit = audit_default_routes(target_iface=target_iface, usb_topology=usb_topology)
                    if no_match_audit.get("usb_default_route_leak") or no_match_audit.get("audit_incomplete"):
                        raise RuntimeError(
                            f"Host route isolation incomplete or leaking (no_target_matched): {public_route_audit(no_match_audit)}"
                        )
                    route_audit_ok = True
                else:
                    if not isinstance(net_audit, dict):
                        net_audit = audit_default_routes(target_iface=target_iface, usb_topology=usb_topology)
                    if net_audit.get("usb_default_route_leak") or net_audit.get("audit_incomplete"):
                        raise RuntimeError(f"Host route isolation incomplete or leaking: {public_route_audit(net_audit)}")
                    iso_done = True
                    route_audit_ok = True
            except Exception as exc_iso:
                last_err = exc_iso
                route_audit_ok = False
        ssh = None
        if not isolate_host or route_audit_ok:
            try:
                # Never send non-default passwords until host-key pinning is established.
                has_non_default_pw = any(p not in ("", "root") for p in passwords)
                if pinned_host_key is None:
                    default_pws = tuple(p for p in passwords if p in ("", "root"))
                    if not default_pws:
                        raise SSHHostKeyError(
                            f"Refusing to send non-default SSH password to {host} without a trusted pinned_host_key "
                            "(supply --ssh-host-key-sha256 or saved credentials host-key pin)."
                        )
                    probe_pws = default_pws
                else:
                    probe_pws = passwords
                ssh_kw: dict[str, Any] = {"passwords": probe_pws, "timeout": 5.0}
                if pinned_host_key is not None:
                    ssh_kw["pinned_host_key"] = pinned_host_key
                ssh = connect_ssh(host, **ssh_kw)
                rc, out, _ = ssh_run(ssh, "cat /etc/mu300/model 2>/dev/null", check=False, timeout=5.0)
                if rc == 0 and out.strip() == "f50pro":
                    if isolate_host and not iso_done:
                        iso_res2 = _prepare_host_rndis(
                            static_ip=static_ip,
                            target_iface=target_iface,
                            usb_topology=usb_topology,
                            snapshot_path=snapshot_path,
                        )
                        net_iso2 = iso_res2.get("network_isolation") if isinstance(iso_res2, dict) else None
                        net_audit2 = net_iso2.get("audit") if isinstance(net_iso2, dict) else None
                        if isinstance(net_iso2, dict) and net_iso2.get("skipped") == "android-host":
                            iso_done = True
                        elif isinstance(net_iso2, dict) and net_iso2.get("status") == "no_target_matched":
                            audit_res = audit_default_routes(target_iface=target_iface, usb_topology=usb_topology)
                            if audit_res.get("usb_default_route_leak") or audit_res.get("audit_incomplete"):
                                route_audit_ok = False
                                ssh.close()
                                raise RuntimeError(
                                    f"Refusing un-isolated OpenWrt SSH session (leak or incomplete route audit): {public_route_audit(audit_res)}"
                                )
                        else:
                            if not isinstance(net_audit2, dict):
                                net_audit2 = audit_default_routes(target_iface=target_iface, usb_topology=usb_topology)
                            if net_audit2.get("usb_default_route_leak") or net_audit2.get("audit_incomplete"):
                                route_audit_ok = False
                                ssh.close()
                                raise RuntimeError(
                                    f"Refusing OpenWrt SSH session with incomplete or leaking host route audit: {public_route_audit(net_audit2)}"
                                )
                            iso_done = True
                    return ssh
                ssh.close()
                ssh = None
            except SSHHostKeyError:
                if ssh is not None:
                    try:
                        ssh.close()
                    except Exception:
                        pass
                raise
            except Exception as exc:
                last_err = exc
                if ssh is not None:
                    try:
                        ssh.close()
                    except Exception:
                        pass
                if (
                    pinned_host_key is None
                    and has_non_default_pw
                    and any(tok in str(exc).lower() for tok in ("authentication", "bad authentication", "permission denied"))
                ):
                    raise SSHHostKeyError(
                        f"OpenWrt SSH on {host} rejected default passwords and refuses non-default password "
                        "without a pinned_host_key (supply --ssh-host-key-sha256 or openwrt-host-key.json)."
                    ) from exc
        if (
            auto_recover_broken_ncm_serial
            and expected_plan is not None
            and (not isolate_host or route_audit_ok)
            and serial_tries_left > 0
            and detect_host_platform() == "win64"
            and time.monotonic() >= serial_next_at
        ):
            com_port = _find_win_broken_ncm_serial_port(usb_topology=usb_topology)
            if com_port:
                try:
                    _recover_broken_ncm_via_serial(
                        com_port,
                        passwords=passwords,
                        expected_plan=expected_plan,
                        confirm_weak_identity=confirm_weak_identity,
                        retire_reports_in=retire_reports_in,
                    )
                    serial_tries_left = 0
                    serial_note = ""
                    iso_done = False
                    time.sleep(6.0)
                    continue
                except Exception as exc_ser:
                    # The port is there before its shell is, so a first attempt may simply come too early.
                    serial_tries_left -= 1
                    serial_next_at = time.monotonic() + 8.0
                    serial_note = f"; serial recovery: {exc_ser}"
        time.sleep(2.5)
    raise TimeoutError(f"Timed out waiting for OpenWrt SSH at {host}: {last_err}{serial_note}")


def _ensure_rootfs_grown(ssh, sftp) -> dict[str, Any]:
    ow_dir = ASSETS_DIR / "openwrt-patch"
    grow_py = read_verified_asset_bytes(ow_dir / "f50pro-rootfs-grow.py").replace(b"\r\n", b"\n")
    grow_init = read_verified_asset_bytes(ow_dir / "f50pro-rootfs-grow-init").replace(b"\r\n", b"\n")
    sftp_put_bytes(sftp, grow_py, "/usr/sbin/f50pro-rootfs-grow.py", mode=0o755)
    sftp_put_bytes(sftp, grow_init, "/etc/init.d/f50pro-rootfs-grow", mode=0o755)
    ssh_run(ssh, "/etc/init.d/f50pro-rootfs-grow enable >/dev/null 2>&1 || true", check=False)
    _, out, _ = ssh_run(ssh, "/usr/bin/python3 /usr/sbin/f50pro-rootfs-grow.py")
    return json.loads(out.strip().splitlines()[-1])


def _ensure_board6_card_patch(ssh, sftp) -> str:
    remote_card = "/opt/mu300/lib/f50pro-card.sh"
    current = sftp_get_bytes(sftp, remote_card)
    cur_sha = sha256_bytes(current)
    if cur_sha == BOARD6_AFTER_SHA256:
        return cur_sha
    if cur_sha != BOARD6_BEFORE_SHA256:
        raise ValueError(f"Unexpected {remote_card} SHA-256: {cur_sha}")
    patch_bytes = read_verified_asset_bytes(ASSETS_DIR / "openwrt-patch" / "f50pro-board6.patch").replace(b"\r\n", b"\n")
    sftp_put_bytes(sftp, patch_bytes, "/tmp/f50pro-board6.patch", mode=0o644)
    ssh_run(ssh, "cd / && patch -p1 -N -i /tmp/f50pro-board6.patch && rm -f /tmp/f50pro-board6.patch")
    new_sha = sha256_bytes(sftp_get_bytes(sftp, remote_card))
    if new_sha != BOARD6_AFTER_SHA256:
        raise RuntimeError(f"board_id=6 patch digest mismatch: {new_sha}")
    return new_sha


def _ensure_capacity_ui(sftp) -> dict[str, str]:
    ow_dir = ASSETS_DIR / "openwrt-patch"
    hashes = read_verified_json(ow_dir / "ui-hashes.json")
    sftp_put_bytes(
        sftp,
        read_verified_asset_bytes(ow_dir / "f50pro-capacity.uc").replace(b"\r\n", b"\n"),
        "/usr/share/ucode/mu300/f50pro-capacity.uc",
        mode=0o644,
    )
    results: dict[str, str] = {}
    for rel, pair in hashes.items():
        rpath = "/" + rel.lstrip("/")
        cur_sha = sha256_bytes(sftp_get_bytes(sftp, rpath))
        if cur_sha == pair["after"]:
            results[rel] = cur_sha
            continue
        if cur_sha not in (pair["before"], pair.get("previous")):
            raise ValueError(f"Unexpected revision of {rpath}: {cur_sha}")
        local_name = "dash.uc" if rel.endswith("dash.uc") else "home.js"
        payload = read_verified_asset_bytes(ow_dir / local_name).replace(b"\r\n", b"\n")
        if sha256_bytes(payload) != pair["after"]:
            raise ValueError(f"Bundled UI asset digest mismatch for {local_name}")
        sftp_put_bytes(sftp, payload, rpath, mode=0o644)
        results[rel] = pair["after"]
    return results


def _merge_rc_local_hook(existing_txt: str, hook_script_txt: str) -> bytes:
    """Insert the F50 Pro cache-switch hook into /etc/rc.local without erasing user commands."""
    norm_existing = existing_txt.replace("\r\n", "\n")
    cur_lines = norm_existing.splitlines()
    has_active_hook = "# BEGIN f50pro-switch-linux" in norm_existing or any(
        ".f50pro-switch-linux" in ln and not ln.lstrip().startswith("#") for ln in cur_lines
    )
    if has_active_hook:
        return (norm_existing.rstrip("\n") + "\n").encode("utf-8") if norm_existing else b""
    hook_lines = [
        ln
        for ln in hook_script_txt.replace("\r\n", "\n").splitlines()
        if not ln.startswith("# Put your custom commands")
        and not ln.startswith("# the system init finished")
        and not re.match(r"^\s*exit\s+0(?:\s*(?:#.*)?)?$", ln)
    ]
    hook_body = "\n".join(hook_lines).strip()
    managed_block = f"# BEGIN f50pro-switch-linux\n{hook_body}\n# END f50pro-switch-linux\n"
    if not cur_lines:
        return (managed_block + "\nexit 0\n").encode("utf-8")
    # Insert right before the final `exit 0` (even if followed by an inline comment) if present.
    insert_at = len(cur_lines)
    for idx in range(len(cur_lines) - 1, -1, -1):
        if re.match(r"^\s*exit\s+0(?:\s*(?:#.*)?)?$", cur_lines[idx]):
            insert_at = idx
            break
    merged = cur_lines[:insert_at] + ["", managed_block.rstrip("\n"), ""] + cur_lines[insert_at:]
    if insert_at == len(cur_lines):
        merged.append("exit 0")
    return ("\n".join(merged).rstrip("\n") + "\n").encode("utf-8")


def _ensure_5s_buttons(ssh, sftp, *, tools_dir: Path) -> dict[str, Any]:
    btn_dir = ASSETS_DIR / "openwrt-patch" / "buttons"
    keys_bin = tools_dir / "openwrt-base" / "mu300-keys"
    if not keys_bin.is_file():
        raise FileNotFoundError(f"Missing {keys_bin}; run fetch_assets.py first.")

    # Validate mu300-sysd revision BEFORE mutating any remote files (especially /etc/rc.local).
    meta = read_verified_json(btn_dir / "mu300-sysd-5s-meta.json")
    sysd_path = "/opt/mu300/bin/mu300-sysd"
    sysd_raw = sftp_get_bytes(sftp, sysd_path)
    sysd_txt = sysd_raw.decode("utf-8")
    patched_sysd: bytes | None = None
    if "MU300_KEYS_LONG_MS" in sysd_txt:
        sysd_state = "already_patched"
    else:
        if sha256_bytes(sysd_raw) != meta["orig_sha256"]:
            raise ValueError(f"Unexpected {sysd_path} SHA-256: {sha256_bytes(sysd_raw)}")
        if sysd_txt.count(meta["target"]) != 1:
            raise ValueError("5s timeout hook marker not unique in mu300-sysd")
        patched_sysd = sysd_txt.replace(meta["target"], meta["replacement"]).encode("utf-8")
        sysd_state = "patched"

    sftp_put_bytes(sftp, keys_bin.read_bytes(), "/usr/sbin/mu300-keys", mode=0o755)
    sftp_put_bytes(sftp, read_verified_asset_bytes(btn_dir / "f50pro-key-action").replace(b"\r\n", b"\n"), "/opt/mu300/bin/f50pro-key-action", mode=0o755)
    sftp_put_bytes(sftp, read_verified_asset_bytes(btn_dir / "buttons").replace(b"\r\n", b"\n"), "/usr/libexec/unisoc-modem/buttons", mode=0o755)
    sftp_put_bytes(sftp, read_verified_asset_bytes(btn_dir / "buttons.js").replace(b"\r\n", b"\n"), "/www/luci-static/resources/mu300/buttons.js", mode=0o644)

    try:
        existing_rc = sftp_get_bytes(sftp, "/etc/rc.local").decode("utf-8", errors="replace")
    except FileNotFoundError:
        existing_rc = ""
    except OSError as exc:
        if getattr(exc, "errno", None) == errno.ENOENT:
            existing_rc = ""
        else:
            raise
    hook_txt = read_verified_asset_bytes(btn_dir / "rc.local").decode("utf-8")
    merged_rc = _merge_rc_local_hook(existing_rc, hook_txt)
    if merged_rc != existing_rc.encode("utf-8"):
        sftp_put_bytes(sftp, merged_rc, "/etc/rc.local", mode=0o755)

    if patched_sysd is not None:
        sftp_put_bytes(sftp, patched_sysd, sysd_path, mode=0o755)

    ssh_run(
        ssh,
        "uci set unisoc_modem.main.f50pro_button_long='system-switch' && uci commit unisoc_modem",
    )
    return {"mu300_sysd": sysd_state, "long_action": "system-switch"}


WIFI_REPEATER_FILES: tuple[tuple[str, str, int], ...] = (
    ("f50pro-wifi-repeater.sh", "/usr/libexec/f50pro-wifi-repeater.sh", 0o755),
    ("95-f50pro-wwan-ap", "/etc/hotplug.d/iface/95-f50pro-wwan-ap", 0o755),
    ("f50pro-repeater.init", "/etc/init.d/f50pro-repeater", 0o755),
    ("f50pro-repeater.rpcd", "/usr/libexec/rpcd/f50pro-repeater", 0o755),
    ("luci-app-f50pro-repeater.menu.json", "/usr/share/luci/menu.d/luci-app-f50pro-repeater.json", 0o644),
    ("luci-app-f50pro-repeater.acl.json", "/usr/share/rpcd/acl.d/luci-app-f50pro-repeater.json", 0o644),
    ("wifi-repeater.js", "/www/luci-static/resources/view/network/wifi-repeater.js", 0o644),
)


def _ensure_wifi_repeater(ssh, sftp) -> dict[str, Any]:
    """Install F50 Pro concurrent AP+STA Wi-Fi repeater daemon, hotplug hook, rpcd backend, and mobile-friendly LuCI UI."""
    rep_dir = ASSETS_DIR / "openwrt-patch" / "wifi-repeater"
    uploaded: list[str] = []
    for local_name, remote_path, mode in WIFI_REPEATER_FILES:
        src = rep_dir / local_name
        try:
            data = read_verified_asset_bytes(src).replace(b"\r\n", b"\n")
        except FileNotFoundError as exc:
            raise FileNotFoundError(f"Missing Wi-Fi repeater asset {src}") from exc
        sftp_put_bytes(sftp, data, remote_path, mode=mode)
        uploaded.append(remote_path)

    ssh_run(
        ssh,
        "sh -n /usr/libexec/f50pro-wifi-repeater.sh && "
        "sh -n /etc/hotplug.d/iface/95-f50pro-wwan-ap && "
        "sh -n /etc/init.d/f50pro-repeater && "
        "rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache && "
        "(/etc/init.d/f50pro-repeater enable >/dev/null 2>&1 || true) && "
        "(/etc/init.d/f50pro-repeater restart >/dev/null 2>&1 || true)",
        timeout=30,
    )
    return {
        "installed": True,
        "files": uploaded,
        "luci_path": "admin/network/wifi-repeater",
    }


OPENWRT_UPDATER_FILES: tuple[tuple[str, str, int], ...] = (
    ("f50pro-patch-updater.py", "/usr/libexec/f50pro-patch-updater.py", 0o755),
    ("f50pro-updater.init", "/etc/init.d/f50pro-updater", 0o755),
    ("f50pro-updater.rpcd", "/usr/libexec/rpcd/f50pro-updater", 0o755),
    ("luci-app-f50pro-updater.menu.json", "/usr/share/luci/menu.d/luci-app-f50pro-updater.json", 0o644),
    ("luci-app-f50pro-updater.acl.json", "/usr/share/rpcd/acl.d/luci-app-f50pro-updater.json", 0o644),
    ("f50pro-updater.js", "/www/luci-static/resources/view/system/f50pro-updater.js", 0o644),
)


def _openwrt_patch_version() -> str:
    """The release whose `assets/openwrt-patch` files this kit installs: the version the device records and compares."""
    return str(read_verified_json(ASSETS_DIR / "release-manifest.json")["release_tag"])


def _check_remote_newer_core_version(ssh, base_version: str | None = None) -> str | None:
    """Return remote `core_version` if device already runs a strictly newer OpenWrt patch core than `base_version`."""
    base_version = base_version or _openwrt_patch_version()
    if not any(getattr(f, "_f50_verified_mem_finder", False) for f in sys.meta_path):
        if str(REPO_ROOT) not in sys.path:
            sys.path.insert(0, str(REPO_ROOT))
    upd_mod = sys.modules.get("_f50_shell_upd")
    if upd_mod is None:
        from gui import github_updater as upd_mod  # type: ignore[no-redef]

    res = ssh_run(ssh, "cat /etc/f50pro-updater/version.json 2>/dev/null || true", check=False, timeout=10)
    raw = res[1] if isinstance(res, tuple) and len(res) >= 2 else (res if isinstance(res, str) else "")
    if not raw or not raw.strip():
        return None
    try:
        doc = json.loads(raw)
        if not isinstance(doc, dict):
            return None
        cur_core = str(doc.get("core_version") or "").strip()
        cur_sv = upd_mod.parse_semver(cur_core)
        base_sv = upd_mod.parse_semver(base_version)
        if cur_sv is not None and base_sv is not None and cur_sv > base_sv:
            return cur_core
    except Exception:
        return None
    return None


# Official Release pubkey.usign (raw Ed25519 public key). Never fetch trust material at install time.
OPENWRT_RELEASE_PUBKEY_HEX = "26d1441d95296b9d457e36dc14027b51bdffa6b0200b9c25d9a9821e466ea058"


def _assert_openwrt_updater_pubkey_ready(patch_pubkey_hex: str | None = None) -> bytes:
    """Ensure publisher Ed25519 signing pubkey is available BEFORE mutating target flash or OpenWrt state."""
    if not any(getattr(f, "_f50_verified_mem_finder", False) for f in sys.meta_path):
        if str(REPO_ROOT) not in sys.path:
            sys.path.insert(0, str(REPO_ROOT))
    pm_mod = sys.modules.get("_f50_shell_pm")
    if pm_mod is None:
        from gui import patch_manager as pm_mod  # type: ignore[no-redef]

        pub_bytes = pm_mod.resolve_patch_signing_pubkey(patch_pubkey_hex, source_default=OPENWRT_RELEASE_PUBKEY_HEX)
    else:
        # The sealed GUI shell owns its trust policy, including older versions without source_default.
        pub_bytes = pm_mod.resolve_patch_signing_pubkey(patch_pubkey_hex)
    if pub_bytes is None:
        raise RuntimeError(
            "未配置发布者 Ed25519 公钥（F50PRO_PATCH_PUBKEY_HEX / 内置构建公钥），拒绝安装缺少验签锚点的 OpenWrt 补丁更新器。"
            "源码版请移除空的 F50PRO_PATCH_PUBKEY_HEX 或按 docs/beginner-guide.md 步骤 A3 指定公钥，"
            "或在命令后加 --skip-openwrt-updater（以后不能在 OpenWrt 后台在线更新）。设备还没有被写入。"
        )
    return pm_mod.ed25519_pubkey_to_usign(pub_bytes.hex())


def _detect_modular_openwrt(ssh) -> dict[str, Any]:
    """Detect hardened modular OpenWrt BSP (f50pro-openwrt-modular) on target without mutating state."""
    probe = (
        "MOD=0; RID=''; IMGVER=''; BIN=''; "
        "[ -f /etc/f50pro-rootfs-id ] && RID=$(cat /etc/f50pro-rootfs-id 2>/dev/null | tr -d '\\r\\n'); "
        "[ -f /etc/mu300/image-version ] && IMGVER=$(cat /etc/mu300/image-version 2>/dev/null | tr -d '\\r\\n'); "
        "[ -x /mnt/mu300-disk/addons/bin/f50pro-addon ] && BIN=/mnt/mu300-disk/addons/bin/f50pro-addon; "
        "if [ -n \"$RID\" ] && [ -n \"$BIN\" ]; then MOD=1; "
        "elif [ -e /etc/f50pro-rootfs-id ] || [ -e /mnt/mu300-disk/addons/bin/f50pro-addon ] "
        "|| [ -e /usr/libexec/f50pro-addon-store.py ]; then MOD=incomplete; "
        "else case \"$IMGVER\" in *modular*) MOD=incomplete;; *) exit 0;; esac; fi; "
        "printf 'F50PRO_MODULAR=%s\\nROOTFS_ID=%s\\nIMAGE_VER=%s\\nADDON_BIN=%s\\n' \"$MOD\" \"$RID\" \"$IMGVER\" \"$BIN\""
    )
    info = {"is_modular": False, "rootfs_id": "", "image_version": "", "addon_bin": ""}
    # Only a completed probe without any modular markers permits installing the legacy overlays.
    rc, raw, _ = ssh_run(ssh, probe, check=False, timeout=10)
    if rc != 0:
        raise RuntimeError("无法确认 OpenWrt 是否为模块化底包，已停止配置。")
    if not raw:
        return info
    kv: dict[str, str] = {}
    for line in (raw or "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            kv[k.strip()] = v.strip()
    if kv.get("F50PRO_MODULAR") == "1" and kv.get("ROOTFS_ID") and kv.get("ADDON_BIN"):
        info["is_modular"] = True
        info["rootfs_id"] = kv["ROOTFS_ID"]
        info["image_version"] = kv.get("IMAGE_VER", "")
        info["addon_bin"] = kv["ADDON_BIN"]
    else:
        raise RuntimeError("OpenWrt 模块化底包标识或扩展工具不完整，请检查挂载状态后重试。")
    return info


def _register_modular_builtin_kmods(ssh) -> dict[str, list[str]]:
    """Mirror the modular sysupgrade virtual packages, only with proof from this running kernel."""
    required = {
        "kmod-tun": {"tun"},
        "kmod-nf-conntrack-netlink": {"nf_conntrack_netlink"},
        "kmod-nf-tproxy": {"nf_tproxy_ipv4", "nf_tproxy_ipv6"},
        "kmod-nft-tproxy": {"nft_tproxy"},
        "kmod-inet-diag": {"inet_diag", "tcp_diag", "udp_diag"},
    }
    _, output, _ = ssh_run(
        ssh,
        'command -v apk >/dev/null || exit 1; '
        'MB="/lib/modules/$(uname -r)/modules.builtin"; '
        'for pkg in ' + " ".join(required) + '; do '
        'if apk info -e "$pkg" >/dev/null 2>&1; then echo "installed=$pkg"; fi; done; '
        'if [ -r "$MB" ]; then cat "$MB"; fi',
    )
    lines = output.splitlines()
    modules = {Path(line).stem for line in lines if line.startswith("kernel/") and line.endswith(".ko")}
    result: dict[str, list[str]] = {"installed": [], "registered": [], "unverified": []}
    for pkg, names in required.items():
        if f"installed={pkg}" in lines:
            result["installed"].append(pkg)
        elif not names.issubset(modules):
            result["unverified"].append(pkg)
        else:
            # apk -t creates an empty virtual package. Do not download vendor-incompatible kernel modules.
            ssh_run(ssh, f"apk add --no-network --no-scripts --repositories-file /dev/null -t {pkg} "
                         f"&& apk info -e {pkg} >/dev/null")
            result["registered"].append(pkg)
    if result["unverified"]:
        print("[WARN] 未确认内核内置以下扩展依赖，已跳过登记：" + ", ".join(result["unverified"]), file=sys.stderr)
    return result


def _has_legacy_addon_panel(ssh) -> bool:
    """Require a running pre-store panel matching its installed addon-ui manifest."""
    rc, raw, _ = ssh_run(
        ssh,
        "panel=/usr/libexec/rpcd/f50pro-addons; "
        "manifest=/mnt/mu300-disk/addons/packs/addon-ui/manifest.json; "
        "[ -x \"$panel\" ] && [ -f \"$manifest\" ] || exit 1; "
        "for f in /usr/libexec/f50pro-addon-store.py /etc/init.d/f50pro-addon-store; do "
        "[ ! -e \"$f\" ] && [ ! -L \"$f\" ] || exit 1; done; "
        "api=$(ubus -v list f50pro-addons) || exit 1; "
        "printf '%s' \"$api\" | grep -q '\"status\"' || exit 1; "
        "printf '%s' \"$api\" | grep -q 'store_status'; [ $? -eq 1 ] || exit 1; "
        "grep -q 'store_status' \"$panel\"; [ $? -eq 1 ] || exit 1; "
        "sha256sum \"$panel\" && head -c 65536 \"$manifest\"",
        check=False, timeout=10,
    )
    digest_line, _, payload = raw.partition("\n")
    digest = digest_line.partition(" ")[0]
    if rc != 0 or not re.fullmatch(r"[0-9a-f]{64}", digest):
        return False
    try:
        manifest = json.loads(payload)
    except (ValueError, RecursionError):
        return False
    if not isinstance(manifest, dict) or manifest.get("addon") != "addon-ui":
        return False
    version, files = manifest.get("version"), manifest.get("files")
    if not isinstance(version, str) or not version.strip() or "unified" in version.lower() or not isinstance(files, list):
        return False
    hashes = []
    for entry in files:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            return False
        path = entry["path"].lstrip("/")
        if "f50pro-addon-store" in path:
            return False
        if path == "usr/libexec/rpcd/f50pro-addons":
            hashes.append(entry.get("sha256"))
    return hashes == [digest]


def _verify_remote_modular_store_ubus(ssh, *, required: bool = False, allow_legacy: bool = False) -> bool:
    """Only the initial probe may tolerate an unregistered method without checking the panel."""
    wait = (
        'i=0; while ! has_store && [ "$i" -lt 10 ]; do i=$((i+1)); sleep 1; done; '
        if required else ""
    )
    _, out, _ = ssh_run(
        ssh,
        "has_store() { ubus -v list f50pro-addons 2>/dev/null | grep -q 'store_status'; }; "
        + wait + "if has_store; then "
        "reply=$(ubus call f50pro-addons store_status) && printf '%s' \"$reply\" | /usr/bin/python3 -c "
        "'import json,sys; d=json.load(sys.stdin); sys.exit(0 if isinstance(d, dict) and d.get(\"ok\") in (1, True) "
        "and d.get(\"pubkey_installed\") is True else 1)' && echo store_verified; fi",
        timeout=30 if required else 20,
    )
    verified = out.strip() == "store_verified"
    if required and not verified:
        if allow_legacy and _has_legacy_addon_panel(ssh):
            return False
        raise RuntimeError("rpcd 重启后未能验证扩展商店 store_status。")
    return verified


def _ensure_modular_store_pubkey(
    ssh,
    sftp,
    *,
    patch_pubkey_hex: str | None = None,
    _rollback_ctx: dict[str, str] | None = None,
) -> dict[str, Any]:
    """On modular OpenWrt, ONLY provision/verify /etc/f50pro-updater/pubkey.usign (never overwrite hardened L4 addons)."""
    if not any(getattr(f, "_f50_verified_mem_finder", False) for f in sys.meta_path):
        if str(REPO_ROOT) not in sys.path:
            sys.path.insert(0, str(REPO_ROOT))
    pm_mod = sys.modules.get("_f50_shell_pm")
    if pm_mod is None:
        from gui import patch_manager as pm_mod  # type: ignore[no-redef]

    usign_pub_bytes: bytes = _assert_openwrt_updater_pubkey_ready(patch_pubkey_hex)
    priv_test, pub_test = pm_mod.generate_ed25519_keypair()
    selftest_pub_bytes = pm_mod.ed25519_pubkey_to_usign(pub_test, comment="f50pro selftest")
    selftest_msg_bytes = b"f50pro-usign-selftest\n"
    selftest_sig_bytes = pm_mod.sign_usign_ed25519(priv_test, pub_test, selftest_msg_bytes, comment="f50pro selftest")

    mk_res = ssh_run(ssh, "umask 077 && mktemp -d /tmp/.f50pro-modpub-XXXXXX", timeout=10)
    raw_stage = mk_res[1] if isinstance(mk_res, tuple) and len(mk_res) >= 2 else (mk_res if isinstance(mk_res, str) else "")
    stage_remote = raw_stage.strip().splitlines()[-1].strip() if raw_stage and raw_stage.strip() else ""
    if not re.fullmatch(r"/tmp/\.f50pro-modpub-[A-Za-z0-9._-]+", stage_remote):
        raise RuntimeError(f"Unexpected remote staging directory from mktemp: {raw_stage!r}")
    stage_q = _shq(stage_remote)
    preserve_stage = False
    try:
        ssh_run(
            ssh,
            f"chmod 700 {stage_q} && "
            "mkdir -p /etc/f50pro-updater/backups /etc/f50pro-updater/inbox /tmp/run/f50pro-updater/uploads && "
            "chmod 700 /etc/f50pro-updater/inbox /tmp/run/f50pro-updater /tmp/run/f50pro-updater/uploads",
            timeout=10,
        )
        sftp_put_bytes(sftp, usign_pub_bytes, f"{stage_remote}/pubkey.usign", mode=0o644)
        sftp_put_bytes(sftp, selftest_pub_bytes, f"{stage_remote}/selftest.pub", mode=0o644)
        sftp_put_bytes(sftp, selftest_msg_bytes, f"{stage_remote}/selftest.msg", mode=0o644)
        sftp_put_bytes(sftp, selftest_sig_bytes, f"{stage_remote}/selftest.sig", mode=0o644)

        restore_cmd = (
            f"if [ -f {stage_q}/prev/.snap_complete ]; then rc=0; "
            f"if [ -f {stage_q}/prev/pubkey.usign ]; then "
            f"(cp -p {stage_q}/prev/pubkey.usign /etc/f50pro-updater/.pubkey.usign.f50rb && "
            "chmod 644 /etc/f50pro-updater/.pubkey.usign.f50rb && "
            "mv -f /etc/f50pro-updater/.pubkey.usign.f50rb /etc/f50pro-updater/pubkey.usign) || "
            "{ rm -f /etc/f50pro-updater/.pubkey.usign.f50rb >/dev/null 2>&1 || true; rc=1; }; "
            f"elif [ -f {stage_q}/prev/pubkey.usign.absent ]; then "
            "rm -f /etc/f50pro-updater/pubkey.usign || rc=1; fi; "
            f"exit $rc; elif [ -d {stage_q}/prev.tmp ] || [ -d {stage_q}/prev ]; then exit 2; fi"
        )
        mut_done = False
        try:
            ssh_run(
                ssh,
                f"usign -F -p {stage_q}/pubkey.usign >/dev/null && "
                f"usign -V -q -p {stage_q}/selftest.pub -x {stage_q}/selftest.sig -m {stage_q}/selftest.msg && "
                f"mkdir -p {stage_q}/prev.tmp && "
                "if [ -e /etc/f50pro-updater/pubkey.usign ]; then "
                f"cp -p /etc/f50pro-updater/pubkey.usign {stage_q}/prev.tmp/pubkey.usign; "
                f"else : > {stage_q}/prev.tmp/pubkey.usign.absent; fi && "
                f"mv {stage_q}/prev.tmp {stage_q}/prev && "
                f": > {stage_q}/prev/.snap_complete && "
                f"mv -f {stage_q}/pubkey.usign /etc/f50pro-updater/pubkey.usign && "
                "chmod 644 /etc/f50pro-updater/pubkey.usign",
                timeout=15,
            )
            mut_done = True
            store_verified = _verify_remote_modular_store_ubus(ssh)
        except BaseException as exc:
            if not mut_done and not isinstance(exc, RuntimeError):
                preserve_stage = True
                raise
            try:
                ssh_run(ssh, restore_cmd, timeout=15)
            except BaseException as rec_exc:
                preserve_stage = True
                if isinstance(exc, Exception):
                    raise RuntimeError(f"{exc}; failed restoring /etc/f50pro-updater/pubkey.usign: {rec_exc}") from exc
                raise exc from None
            raise
        if _rollback_ctx is not None:
            _rollback_ctx["stage_remote"] = stage_remote
            _rollback_ctx["stage_q"] = stage_q
            _rollback_ctx["restore_cmd"] = restore_cmd
            preserve_stage = True
        return {
            "installed": False,
            "modular_store_pubkey_synced": True,
            "store_verified": store_verified,
            "pubkey_installed": True,
            "usign_selftest": True,
            "luci_path": "admin/system/f50pro-addons",
        }
    finally:
        if not preserve_stage:
            _remove_remote_stage(ssh, stage_q)


def _verify_remote_openwrt_updater_ubus(ssh) -> None:
    """Wait for rpcd registration and verify live `ubus call f50pro-updater status` reports healthy + pubkey_installed."""
    ssh_run(
        ssh,
        'i=0; while [ "$i" -lt 10 ]; do ubus list f50pro-updater >/dev/null 2>&1 && break; i=$((i+1)); sleep 1; done; '
        "ubus list f50pro-updater >/dev/null && "
        "ubus call f50pro-updater status | /usr/bin/python3 -c "
        "'import json,sys; d=json.load(sys.stdin); assert isinstance(d, dict) and d.get(\"ok\") is True and d.get(\"pubkey_installed\") is True'",
        timeout=30,
    )


def _ensure_openwrt_updater(
    ssh,
    sftp,
    *,
    base_version: str | None = None,
    patch_pubkey_hex: str | None = None,
    force: bool = False,
    known_newer_core: str | None = None,
    _rollback_ctx: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Install F50 Pro OpenWrt in-device GitHub patch updater with staged usign key, native usign self-test, and live ubus check."""
    base_version = base_version or _openwrt_patch_version()
    if not any(getattr(f, "_f50_verified_mem_finder", False) for f in sys.meta_path):
        if str(REPO_ROOT) not in sys.path:
            sys.path.insert(0, str(REPO_ROOT))
    pm_mod = sys.modules.get("_f50_shell_pm")
    if pm_mod is None:
        from gui import patch_manager as pm_mod  # type: ignore[no-redef]

    upd_dir = ASSETS_DIR / "openwrt-patch" / "updater"
    staged_blobs: list[tuple[str, str, int, bytes]] = []
    for local_name, remote_path, mode in OPENWRT_UPDATER_FILES:
        src = upd_dir / local_name
        try:
            data = read_verified_asset_bytes(src).replace(b"\r\n", b"\n")
        except FileNotFoundError as exc:
            raise FileNotFoundError(f"Missing OpenWrt updater asset {src}") from exc
        if local_name.endswith(".py"):
            with tempfile.TemporaryDirectory(prefix="f50prov_pyc_") as td:
                py_p = Path(td) / local_name
                py_p.write_bytes(data)
                py_compile.compile(str(py_p), cfile=str(Path(td) / "chk.pyc"), doraise=True)
        elif local_name.endswith(".json"):
            json.loads(data.decode("utf-8"))
        staged_blobs.append((local_name, remote_path, mode, data))

    usign_pub_bytes: bytes = _assert_openwrt_updater_pubkey_ready(patch_pubkey_hex)

    # Throwaway in-memory keypair strictly to prove device native `usign -V` works before committing pubkey/files.
    priv_test, pub_test = pm_mod.generate_ed25519_keypair()
    selftest_pub_bytes = pm_mod.ed25519_pubkey_to_usign(pub_test, comment="f50pro selftest")
    selftest_msg_bytes = b"f50pro-usign-selftest\n"
    selftest_sig_bytes = pm_mod.sign_usign_ed25519(priv_test, pub_test, selftest_msg_bytes, comment="f50pro selftest")

    mk_res = ssh_run(ssh, "umask 077 && mktemp -d /tmp/.f50pro-upd-XXXXXX", timeout=10)
    raw_stage = mk_res[1] if isinstance(mk_res, tuple) and len(mk_res) >= 2 else (mk_res if isinstance(mk_res, str) else "")
    stage_remote = raw_stage.strip().splitlines()[-1].strip() if raw_stage and raw_stage.strip() else ""
    if not re.fullmatch(r"/tmp/\.f50pro-upd-[A-Za-z0-9._-]+", stage_remote):
        raise RuntimeError(f"Unexpected remote staging directory from mktemp: {raw_stage!r}")
    stage_q = _shq(stage_remote)

    newer_core = None if force else (known_newer_core or _check_remote_newer_core_version(ssh, base_version=base_version))
    preserve_stage = False
    try:
        ssh_run(
            ssh,
            f"chmod 700 {stage_q} && "
            "mkdir -p /etc/f50pro-updater/backups /etc/f50pro-updater/inbox /tmp/run/f50pro-updater/uploads && "
            "chmod 700 /etc/f50pro-updater/inbox /tmp/run/f50pro-updater /tmp/run/f50pro-updater/uploads",
            timeout=10,
        )
        sftp_put_bytes(sftp, usign_pub_bytes, f"{stage_remote}/pubkey.usign", mode=0o644)
        sftp_put_bytes(sftp, selftest_pub_bytes, f"{stage_remote}/selftest.pub", mode=0o644)
        sftp_put_bytes(sftp, selftest_msg_bytes, f"{stage_remote}/selftest.msg", mode=0o644)
        sftp_put_bytes(sftp, selftest_sig_bytes, f"{stage_remote}/selftest.sig", mode=0o644)

        if newer_core:
            restore_newer_cmd = (
                f"if [ -f {stage_q}/prev/.snap_complete ]; then rc=0; "
                f"if [ -f {stage_q}/prev/pubkey.usign ]; then "
                f"(cp -p {stage_q}/prev/pubkey.usign /etc/f50pro-updater/.pubkey.usign.f50rb && "
                "chmod 644 /etc/f50pro-updater/.pubkey.usign.f50rb && "
                "mv -f /etc/f50pro-updater/.pubkey.usign.f50rb /etc/f50pro-updater/pubkey.usign) || "
                "{ rm -f /etc/f50pro-updater/.pubkey.usign.f50rb >/dev/null 2>&1 || true; rc=1; }; "
                f"elif [ -f {stage_q}/prev/pubkey.usign.absent ]; then "
                "rm -f /etc/f50pro-updater/pubkey.usign || rc=1; fi; "
                f"exit $rc; elif [ -d {stage_q}/prev.tmp ] || [ -d {stage_q}/prev ]; then exit 2; fi"
            )
            mutating_cmd_done = False
            try:
                ssh_run(
                    ssh,
                    f"usign -F -p {stage_q}/pubkey.usign >/dev/null && "
                    f"usign -V -q -p {stage_q}/selftest.pub -x {stage_q}/selftest.sig -m {stage_q}/selftest.msg && "
                    f"mkdir -p {stage_q}/prev.tmp && "
                    "if [ -e /etc/f50pro-updater/pubkey.usign ]; then "
                    f"cp -p /etc/f50pro-updater/pubkey.usign {stage_q}/prev.tmp/pubkey.usign; "
                    f"else : > {stage_q}/prev.tmp/pubkey.usign.absent; fi && "
                    f"mv {stage_q}/prev.tmp {stage_q}/prev && "
                    f": > {stage_q}/prev/.snap_complete && "
                    f"mv -f {stage_q}/pubkey.usign /etc/f50pro-updater/pubkey.usign && "
                    "chmod 644 /etc/f50pro-updater/pubkey.usign",
                    timeout=15,
                )
                mutating_cmd_done = True
                _verify_remote_openwrt_updater_ubus(ssh)
            except BaseException as exc:
                if not mutating_cmd_done and not isinstance(exc, RuntimeError):
                    preserve_stage = True
                    raise
                try:
                    ssh_run(ssh, restore_newer_cmd, timeout=15)
                except BaseException as rec_exc:
                    preserve_stage = True
                    if isinstance(exc, Exception):
                        raise RuntimeError(
                            f"{exc}; failed restoring /etc/f50pro-updater/pubkey.usign (preserved backup at {stage_remote}/prev): {rec_exc}"
                        ) from exc
                    raise exc from None
                raise
            if _rollback_ctx is not None:
                _rollback_ctx["stage_remote"] = stage_remote
                _rollback_ctx["stage_q"] = stage_q
                _rollback_ctx["restore_cmd"] = restore_newer_cmd
                preserve_stage = True
            return {
                "installed": False,
                "skipped_newer_version": newer_core,
                "pubkey_installed": True,
                "usign_selftest": True,
                "luci_path": "admin/system/f50pro-updater",
            }

        move_cmds: list[str] = []
        uploaded: list[str] = []
        snap_targets: list[tuple[str, str]] = []
        init_prev_key = ""
        for idx, (local_name, remote_path, mode, data) in enumerate(staged_blobs):
            st_path = f"{stage_remote}/{local_name}"
            sftp_put_bytes(sftp, data, st_path, mode=mode)
            r_dir = posixpath.dirname(remote_path)
            move_cmds.append(f"mkdir -p {_shq(r_dir)} && mv -f {_shq(st_path)} {_shq(remote_path)}")
            key = f"t{idx}"
            if remote_path == "/etc/init.d/f50pro-updater":
                init_prev_key = key
            snap_targets.append((key, remote_path))
            uploaded.append(remote_path)
        snap_targets.extend(
            [
                ("pubkey.usign", "/etc/f50pro-updater/pubkey.usign"),
                ("version.json", "/etc/f50pro-updater/version.json"),
            ]
        )
        snap_cmds = (
            [f"mkdir -p {stage_q}/prev.tmp"]
            + [
                f"if [ -x /etc/init.d/f50pro-updater ] && /etc/init.d/f50pro-updater enabled >/dev/null 2>&1; then "
                f": > {stage_q}/prev.tmp/updater.enabled; else : > {stage_q}/prev.tmp/updater.disabled; fi"
            ]
            + [
                f"if [ -e {_shq(rp)} ]; then cp -p {_shq(rp)} {stage_q}/prev.tmp/{key}; else : > {stage_q}/prev.tmp/{key}.absent; fi"
                for key, rp in snap_targets
            ]
            + [f"mv {stage_q}/prev.tmp {stage_q}/prev", f": > {stage_q}/prev/.snap_complete"]
        )
        stop_absent_init = (
            f"if [ -x /etc/init.d/f50pro-updater ] && [ -f {stage_q}/prev/{init_prev_key}.absent ]; then "
            "/etc/init.d/f50pro-updater stop >/dev/null 2>&1 || rc=1; fi; "
            if init_prev_key
            else ""
        )
        restore_fresh_cmds: list[str] = []
        for key, rp in snap_targets:
            rdir = posixpath.dirname(rp)
            rb_tmp = f"{rdir}/.{posixpath.basename(rp)}.f50rb"
            restore_fresh_cmds.append(
                f"if [ -f {stage_q}/prev/{key} ]; then "
                f"(mkdir -p {_shq(rdir)} && cp -p {stage_q}/prev/{key} {_shq(rb_tmp)} && mv -f {_shq(rb_tmp)} {_shq(rp)}) || "
                f"{{ rm -f {_shq(rb_tmp)} >/dev/null 2>&1 || true; rc=1; }}; "
                f"elif [ -f {stage_q}/prev/{key}.absent ]; then rm -f {_shq(rp)} || rc=1; fi"
            )
        restore_fresh_script = (
            f"if [ -f {stage_q}/prev/.snap_complete ]; then rc=0; "
            + stop_absent_init
            + "; ".join(restore_fresh_cmds)
            + "; rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache >/dev/null 2>&1 || true"
            + f"; if [ -x /etc/init.d/f50pro-updater ]; then "
            + f"if [ -f {stage_q}/prev/updater.enabled ]; then "
            + "/etc/init.d/f50pro-updater enable >/dev/null 2>&1 || rc=1; "
            + "/etc/init.d/f50pro-updater restart >/dev/null 2>&1 || rc=1; "
            + "else "
            + "/etc/init.d/f50pro-updater disable >/dev/null 2>&1 || rc=1; "
            + "/etc/init.d/f50pro-updater stop >/dev/null 2>&1 || rc=1; "
            + "fi; "
            + "else rm -f /etc/rc.d/*f50pro-updater >/dev/null 2>&1 || rc=1; fi"
            + f"; /etc/init.d/rpcd reload >/dev/null 2>&1 || rc=1; exit $rc; elif [ -d {stage_q}/prev.tmp ] || [ -d {stage_q}/prev ]; then exit 2; fi"
        )

        ver_json = json.dumps(
            {
                "core_version": base_version,
                "core_floor": base_version,
                "optional_packs": {},
                "optional_floors": {},
                "optional_pack_files": {},
                "updated_at": "",
            },
            indent=2,
            ensure_ascii=False,
        ) + "\n"
        mutating_cmd_done = False
        try:
            ssh_run(
                ssh,
                f"usign -F -p {stage_q}/pubkey.usign >/dev/null && "
                f"usign -V -q -p {stage_q}/selftest.pub -x {stage_q}/selftest.sig -m {stage_q}/selftest.msg && "
                f"PYTHONPYCACHEPREFIX={stage_q}/.f50pyc /usr/bin/python3 -m py_compile {stage_q}/f50pro-patch-updater.py && "
                f"sh -n {stage_q}/f50pro-updater.init && "
                f"/usr/bin/python3 -m json.tool {stage_q}/luci-app-f50pro-updater.menu.json >/dev/null && "
                f"/usr/bin/python3 -m json.tool {stage_q}/luci-app-f50pro-updater.acl.json >/dev/null && "
                f"command -v ucode >/dev/null 2>&1 && ucode -c -o /dev/null {stage_q}/f50pro-updater.rpcd && "
                + " && ".join(snap_cmds)
                + " && "
                + " && ".join(move_cmds)
                + f" && mv -f {stage_q}/pubkey.usign /etc/f50pro-updater/pubkey.usign"
                + " && chmod 644 /etc/f50pro-updater/pubkey.usign"
                + " && if [ ! -s /etc/f50pro-updater/version.json ]; then "
                + f"printf '%s' {_shq(ver_json)} > /etc/f50pro-updater/version.json; fi"
                + " && rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache"
                + " && /etc/init.d/f50pro-updater enable"
                + " && /etc/init.d/f50pro-updater restart"
                + " && /etc/init.d/rpcd reload",
                timeout=45,
            )
            mutating_cmd_done = True
            _verify_remote_openwrt_updater_ubus(ssh)
        except BaseException as exc:
            if not mutating_cmd_done and not isinstance(exc, RuntimeError):
                preserve_stage = True
                raise
            try:
                ssh_run(ssh, restore_fresh_script, timeout=25)
            except BaseException as rec_exc:
                preserve_stage = True
                if isinstance(exc, Exception):
                    raise RuntimeError(
                        f"{exc}; failed restoring previous remote updater files (preserved backup at {stage_remote}/prev): {rec_exc}"
                    ) from exc
                raise exc from None
            raise
        if _rollback_ctx is not None:
            _rollback_ctx["stage_remote"] = stage_remote
            _rollback_ctx["stage_q"] = stage_q
            _rollback_ctx["restore_cmd"] = restore_fresh_script
            preserve_stage = True
        return {
            "installed": True,
            "files": uploaded,
            "pubkey_installed": True,
            "usign_selftest": True,
            "luci_path": "admin/system/f50pro-updater",
        }
    finally:
        if not preserve_stage:
            _remove_remote_stage(ssh, stage_q)


def _build_builtin_kmods_apk_v2(kver: str, provides: list[str]) -> bytes:
    """Build a deterministic APK v2 (.tar.gz) providing verified built-in kernel modules for apk-tools v3."""
    data_buf = io.BytesIO()
    with gzip.GzipFile(fileobj=data_buf, mode="wb", mtime=0) as gz_data:
        with tarfile.open(fileobj=gz_data, mode="w", format=tarfile.USTAR_FORMAT):
            pass
    data_gz = data_buf.getvalue()
    datahash = hashlib.sha256(data_gz).hexdigest()

    # Alpine apk-tools version parser rejects arbitrary localversion suffixes like '-u30pro-p1';
    # keep the strict numeric upstream kernel version (e.g. '6.12.94-u30pro-p1' -> '6.12.94-r1').
    m_ver = re.match(r"^(\d+(?:\.\d+)*)", kver.strip())
    clean_kver = m_ver.group(1) if m_ver else "6.12.94"
    pkgver = f"{clean_kver}-r1"
    pkginfo_lines = [
        "pkgname = f50pro-builtin-kmods",
        f"pkgver = {pkgver}",
        "pkgdesc = Virtual provides for verified F50 Pro built-in kernel modules",
        "url = https://github.com/tanjiu90/f50pro-dualboot-kit",
        "builddate = 1735689600",
        "packager = f50pro-dualboot-kit",
        "size = 0",
        "arch = noarch",
        "origin = f50pro-builtin-kmods",
        "license = GPL-2.0-only",
        *[f"provides = {p}={pkgver}" for p in provides],
        f"datahash = {datahash}",
    ]
    pkginfo_bytes = ("\n".join(pkginfo_lines) + "\n").encode("utf-8")

    ctrl_buf = io.BytesIO()
    with gzip.GzipFile(fileobj=ctrl_buf, mode="wb", mtime=0) as gz_ctrl:
        with tarfile.open(fileobj=gz_ctrl, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            ti = tarfile.TarInfo(name=".PKGINFO")
            ti.size = len(pkginfo_bytes)
            ti.mode = 0o644
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "root"
            ti.mtime = 0
            tf.addfile(ti, io.BytesIO(pkginfo_bytes))
    return ctrl_buf.getvalue() + data_gz


# Puts the packaged dnsmasq back, with its start link; the archive stays until the service really runs.
_DNSMASQ_RESTORE_SH = (
    "if tar -xf /tmp/oc-dnsmasq-bak.tar -C / && /etc/init.d/dnsmasq start && { "
    "_n=0; while [ $_n -lt 10 ] && ! pidof dnsmasq >/dev/null 2>&1; do sleep 1; _n=$((_n + 1)); done; "
    "pidof dnsmasq >/dev/null 2>&1; }; then rm -f /tmp/oc-dnsmasq-bak.tar; "
    "else echo 'ERROR: dnsmasq rollback failed; archive preserved at /tmp/oc-dnsmasq-bak.tar' >&2; fi"
)


def _install_openclash_offline(
    ssh,
    sftp,
    *,
    cache_dir: Path | None = None,
    tools_dir: Path = DEFAULT_TOOLS_DIR,
) -> dict[str, Any]:
    del cache_dir  # retained in signature for backward compatibility
    oc_dir = tools_dir / "openclash-offline"
    if is_link_or_reparse(oc_dir):
        raise ValueError(f"Refusing symlinked/junction OpenClash offline directory {oc_dir}")
    if not oc_dir.is_dir():
        raise FileNotFoundError(f"Missing OpenClash offline directory {oc_dir}; run fetch_assets.py without --no-openclash.")
    if any(is_link_or_reparse(p) for p in oc_dir.rglob("*")):
        raise ValueError(f"Refusing symlinked/junction entry inside OpenClash offline directory {oc_dir}")
    ipks = sorted(oc_dir.glob("**/*.apk")) or sorted(oc_dir.glob("**/*.ipk"))
    cores = sorted(oc_dir.glob("**/mihomo-linux-arm64*.gz"))
    geosite = next(oc_dir.glob("**/GeoSite.dat"), None)
    mmdb = next(oc_dir.glob("**/Country.mmdb"), None)
    if not cores or not geosite or not mmdb:
        raise FileNotFoundError(f"Incomplete OpenClash offline pack in {oc_dir}")

    ssh_run(ssh, "rm -rf /tmp/oc-pkgs && mkdir -p /tmp/oc-pkgs /etc/openclash/core /etc/openclash/config")
    pkg_paths: list[str] = []
    for p in ipks:
        dst = f"/tmp/oc-pkgs/{p.name}"
        sftp_put_bytes(sftp, p.read_bytes(), dst, mode=0o644)
        pkg_paths.append(_shq(dst))

    synthesized_provides: list[str] = []
    if pkg_paths:
        # Handle either apk (OpenWrt 25.12+) or opkg cleanly.
        # Use exact `apk info | grep -qx` for dnsmasq vs dnsmasq-full because `apk info -e dnsmasq` matches
        # dnsmasq-full's virtual `provides=dnsmasq` and would falsely trigger `apk del dnsmasq` on re-runs.
        _, probe_out, _ = ssh_run(
            ssh,
            "KREL=\"$(uname -r 2>/dev/null || echo 6.12.94)\"; "
            "MB=\"/lib/modules/$KREL/modules.builtin\"; "
            "printf 'has_apk=%s\\nkver=%s\\nhas_dnsmasq=%s\\nhas_dnsmasq_full=%s\\nhas_kmod_tun=%s\\nhas_kmod_ct=%s\\n"
            "builtin_tun=%s\\nbuiltin_ct=%s\\n' "
            "\"$(command -v apk >/dev/null 2>&1 && echo 1 || echo 0)\" "
            "\"$KREL\" "
            "\"$(apk info 2>/dev/null | grep -qx dnsmasq && echo 1 || echo 0)\" "
            "\"$(apk info 2>/dev/null | grep -qx dnsmasq-full && echo 1 || echo 0)\" "
            "\"$(apk info -e kmod-tun >/dev/null 2>&1 && echo 1 || echo 0)\" "
            "\"$(apk info -e kmod-nf-conntrack-netlink >/dev/null 2>&1 && echo 1 || echo 0)\" "
            "\"$(grep -Eq '(^|/)tun\\.ko(\\.|$)' \"$MB\" 2>/dev/null && echo 1 || echo 0)\" "
            "\"$(grep -Eq '(^|/)nf_conntrack_netlink\\.ko(\\.|$)' \"$MB\" 2>/dev/null && echo 1 || echo 0)\"",
            check=False,
        )
        pinfo: dict[str, str] = {}
        for ln in probe_out.splitlines():
            if "=" in ln:
                k, v = ln.split("=", 1)
                pinfo[k.strip()] = v.strip()

        if pinfo.get("has_apk") == "1":
            # Satisfy kmod-tun / kmod-nf-conntrack-netlink ONLY when verified built into kernel modules.builtin.
            # Note: luci-app-openclash depends on kmod-tun; dnsmasq-full -> libnetfilter-conntrack3 depends on kmod-nf-conntrack-netlink.
            required_builtins = [
                ("kmod-tun", "has_kmod_tun", "builtin_tun"),
                ("kmod-nf-conntrack-netlink", "has_kmod_ct", "builtin_ct"),
            ]
            for pkg_name, has_key, builtin_key in required_builtins:
                if pinfo.get(has_key) != "1" and not any(pkg_name in p.name for p in ipks):
                    if pinfo.get(builtin_key) != "1":
                        raise RuntimeError(
                            f"OpenClash offline dependency '{pkg_name}' is neither packaged nor built into kernel {pinfo.get('kver')}"
                        )
                    synthesized_provides.append(pkg_name)

            if synthesized_provides:
                kver = pinfo.get("kver") or "6.12.94"
                m_ver = re.match(r"^(\d+(?:\.\d+)*)", kver.strip())
                safe_ver = m_ver.group(1) if m_ver else "6.12.94"
                virt_bytes = _build_builtin_kmods_apk_v2(kver, synthesized_provides)
                virt_dst = f"/tmp/oc-pkgs/f50pro-builtin-kmods-{safe_ver}-r1.apk"
                sftp_put_bytes(sftp, virt_bytes, virt_dst, mode=0o644)
                pkg_paths.insert(0, _shq(virt_dst))

            # dnsmasq-full provides `dnsmasq`, so bare `!dnsmasq` would exclude dnsmasq-full itself.
            # Before removing stock dnsmasq on the live root, pre-validate the full swap+install against a
            # cloned apk DB (/tmp/oc-sim) with `--simulate --force-non-repository --repositories-file /dev/null`
            # (required by apk-tools 3.0.5 on tmpfs --root), and keep a rollback tarball restoring stock
            # dnsmasq + apk DB + service if live `apk add` fails mid-commit.
            joined_pkgs = " ".join(pkg_paths)
            apk_offline_flags = "--no-network --allow-untrusted --force-non-repository --repositories-file /dev/null"
            if (
                pinfo.get("has_dnsmasq") == "1"
                and pinfo.get("has_dnsmasq_full") != "1"
                and any("dnsmasq-full" in p.name for p in ipks)
            ):
                ssh_run(
                    ssh,
                    "rm -rf /tmp/oc-sim && mkdir -p /tmp/oc-sim/etc /tmp/oc-sim/lib && "
                    "cp -a /etc/apk /tmp/oc-sim/etc/ && cp -a /lib/apk /tmp/oc-sim/lib/ && "
                    "apk --root /tmp/oc-sim --no-network --no-scripts --repositories-file /dev/null del dnsmasq && "
                    f"apk --root /tmp/oc-sim --no-scripts {apk_offline_flags} --simulate add {joined_pkgs}; "
                    "sim_rc=$?; rm -rf /tmp/oc-sim; exit $sim_rc",
                    timeout=120,
                )
                dnsmasq_bak_paths = (
                    "BAK_PATHS=''; for _p in etc/apk lib/apk usr/sbin/dnsmasq etc/init.d/dnsmasq etc/dnsmasq.conf etc/config/dhcp "
                    "$(cd / && ls -d etc/rc.d/*dnsmasq 2>/dev/null) $(apk info -L dnsmasq 2>/dev/null | grep /); do "
                    "[ -e \"/$_p\" ] && BAK_PATHS=\"$BAK_PATHS $_p\"; done; "
                    "[ -n \"$BAK_PATHS\" ] && tar -cf /tmp/oc-dnsmasq-bak.tar.tmp -C / $BAK_PATHS"
                )
                ssh_run(
                    ssh,
                    "( ([ -s /tmp/oc-dnsmasq-bak.tar ] && tar -tf /tmp/oc-dnsmasq-bak.tar >/dev/null 2>&1) || "
                    f"(rm -f /tmp/oc-dnsmasq-bak.tar.tmp && {dnsmasq_bak_paths} && "
                    "[ -s /tmp/oc-dnsmasq-bak.tar.tmp ] && tar -tf /tmp/oc-dnsmasq-bak.tar.tmp >/dev/null && "
                    "mv -f /tmp/oc-dnsmasq-bak.tar.tmp /tmp/oc-dnsmasq-bak.tar) ) && "
                    f"( (apk del --no-network --repositories-file /dev/null dnsmasq && apk add {apk_offline_flags} {joined_pkgs} && "
                    "apk info -e luci-app-openclash dnsmasq-full >/dev/null && rm -f /tmp/oc-dnsmasq-bak.tar) || "
                    f"{{ {_DNSMASQ_RESTORE_SH}; exit 1; }} )",
                    timeout=180,
                )
            else:
                exp_pkgs = "luci-app-openclash dnsmasq-full" if any("dnsmasq-full" in p.name for p in ipks) else "luci-app-openclash"
                ssh_run(
                    ssh,
                    f"(apk add {apk_offline_flags} {joined_pkgs} && "
                    f"apk info -e {exp_pkgs} >/dev/null && rm -f /tmp/oc-dnsmasq-bak.tar) || "
                    # An attempt that broke off may have removed dnsmasq already.
                    "{ if [ -s /tmp/oc-dnsmasq-bak.tar ] && ! apk info 2>/dev/null | grep -Eqx 'dnsmasq(-full)?'; then "
                    f"{_DNSMASQ_RESTORE_SH}; fi; exit 1; }}",
                    timeout=180,
                )
        else:
            ssh_run(
                ssh,
                f"if command -v apk >/dev/null 2>&1; then apk add --no-network --allow-untrusted {' '.join(pkg_paths)}; "
                f"else opkg install {' '.join(pkg_paths)}; fi",
                timeout=180,
            )

    import gzip as _gzip  # alias kept clear; gzip already imported at module level

    core_bin = _gzip.decompress(cores[0].read_bytes())
    sftp_put_bytes(sftp, core_bin, "/etc/openclash/core/clash_meta", mode=0o755)
    sftp_put_bytes(sftp, geosite.read_bytes(), "/etc/openclash/GeoSite.dat", mode=0o644)
    sftp_put_bytes(sftp, mmdb.read_bytes(), "/etc/openclash/Country.mmdb", mode=0o644)

    tpl_dir = ASSETS_DIR / "openwrt-patch" / "openclash-clean"
    sftp_put_bytes(
        sftp,
        read_verified_asset_bytes(tpl_dir / "template.yaml").replace(b"\r\n", b"\n"),
        "/tmp/openclash-template.yaml",
        mode=0o644,
    )
    apply_sh = read_verified_asset_bytes(tpl_dir / "openclash-uci-apply.sh").replace(b"\r\n", b"\n")
    sftp_put_bytes(sftp, apply_sh, "/tmp/openclash-uci-apply.sh", mode=0o755)
    ssh_run(ssh, "/bin/sh /tmp/openclash-uci-apply.sh && rm -rf /tmp/oc-pkgs /tmp/openclash-uci-apply.sh", timeout=120)

    oc_addons_cmd = (
        "if [ -x /mnt/mu300-disk/addons/bin/f50pro-addon ] && [ -d /mnt/mu300-disk/addons/packs ]; then\n"
        "/usr/bin/python3 - <<'__F50_OC_ADDONS_EOF__'\n"
        "import glob, json, os, subprocess\n"
        "en_p = '/mnt/mu300-disk/addons/state/enabled.list'\n"
        "enabled = set(open(en_p, encoding='utf-8').read().split()) if os.path.isfile(en_p) else set()\n"
        "req_bin = '/etc/openclash/core/clash_meta'\n"
        "for mp in sorted(glob.glob('/mnt/mu300-disk/addons/packs/*/manifest.json')):\n"
        "    with open(mp, encoding='utf-8') as fh:\n"
        "        m = json.load(fh)\n"
        "    aid = str(m.get('addon') or os.path.basename(os.path.dirname(mp)))\n"
        "    if aid not in enabled and req_bin in (m.get('requires_paths') or []):\n"
        "        subprocess.run(['/mnt/mu300-disk/addons/bin/f50pro-addon', 'enable', aid], check=True)\n"
        "        print(f'OC_ADDON_ENABLED={aid}')\n"
        "__F50_OC_ADDONS_EOF__\n"
        "fi"
    )
    _, oc_addons_out, _ = ssh_run(ssh, oc_addons_cmd, timeout=120)
    openclash_addons_enabled = [
        ln.split("=", 1)[1].strip()
        for ln in (oc_addons_out or "").splitlines()
        if ln.startswith("OC_ADDON_ENABLED=") and ln.split("=", 1)[1].strip()
    ]
    return {
        "packages": len(pkg_paths),
        "builtin_kmod_provides": synthesized_provides,
        "core_bytes": len(core_bin),
        "template": "/etc/openclash/config/template.yaml",
        "openclash_addons_enabled": openclash_addons_enabled,
    }


def generate_strong_password(length: int = 16) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


# Keep one line per probe field. A failing helper may print a partial result
# before it exits. Only emit its output when the helper itself succeeded.
USB_STATUS_FIELD = (
    "\"$(reply=$(/usr/libexec/unisoc-modem/device-usb get 2>/dev/null) && "
    "printf '%s' \"$reply\" | tr '\\r\\n' '  ')\" "
)


def _usb_status(usb_get_raw: str) -> dict[str, Any]:
    try:
        data = json.loads(usb_get_raw)
    except (ValueError, TypeError, RecursionError):
        return {}
    if not isinstance(data, dict) or str(data.get("ok", 1)).lower() not in ("1", "true"):
        return {}
    mode = str(data.get("net_current") or "").strip().lower()
    return {
        "net_current": mode if mode in ("ncm", "ecm", "rndis") else "unknown",
        "net_next": str(data.get("net_next") or "").strip().lower(),
        "net_scope": str(data.get("net_scope") or "").strip().lower(),
        "net_policy_error": str(data.get("net_policy_error", 0)).lower() not in ("0", "false"),
    }


def live_usb_mode(usb_get_raw: str) -> str:
    """Only net_current identifies the active gadget. Other fields describe saved policy."""
    return _usb_status(usb_get_raw).get("net_current", "unknown")


def _probe_remote_identity_and_usb_mode(ssh, *, require_linux_slot: bool = False) -> dict[str, str]:
    """Read non-PII hardware board_id, hashed machine marker, live A/B slot markers, and active USB net mode over SSH."""
    rc, out, _ = ssh_run(
        ssh,
        "printf 'board_id=%s\\ncmdline=%s\\nbootargs=%s\\nlinux_slot=%s\\nandroid_slot=%s\\nusb_get=%s\\nhost_hash=%s\\n' "
        "\"$(cat /proc/driver/board_id 2>/dev/null || echo unknown)\" "
        "\"$(tr '\\r\\n' '  ' </proc/cmdline 2>/dev/null || true)\" "
        "\"$(tr '\\0\\r\\n' '   ' </proc/device-tree/chosen/bootargs 2>/dev/null || true)\" "
        "\"$(cat /run/mu300/linux-slot 2>/dev/null || true)\" "
        "\"$(cat /run/mu300/android-slot 2>/dev/null || true)\" "
        f"{USB_STATUS_FIELD}"
        "\"$(sha256sum /etc/dropbear/dropbear_ed25519_host_key 2>/dev/null | cut -d' ' -f1 || cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo unknown)\"",
        check=False,
    )
    res: dict[str, str] = {"board_id": "unknown", "host_hash": "unknown", "usb_mode": "unknown"}
    if rc:
        if require_linux_slot:
            raise RuntimeError("Cannot verify OpenWrt runtime slot: failed to read /run/mu300/linux-slot.")
        return res
    cmdline = ""
    bootargs = ""
    usb_get_raw = ""
    raw_linux_slot = ""
    raw_android_slot = ""
    seen_slot_fields: set[str] = set()
    for ln in out.splitlines():
        if "=" in ln:
            k, v = ln.split("=", 1)
            key = k.strip()
            val = v.strip()
            if require_linux_slot and key in ("cmdline", "bootargs", "linux_slot", "android_slot"):
                if key in seen_slot_fields or (key.endswith("_slot") and val and val.lower() not in ("a", "b")):
                    raise RuntimeError(f"Cannot verify OpenWrt runtime slot: invalid or duplicate {key}.")
                seen_slot_fields.add(key)
            if key == "cmdline":
                cmdline = val
            elif key == "bootargs":
                bootargs = val
            elif key == "usb_get":
                usb_get_raw = val
            elif key == "linux_slot" and val.lower() in ("a", "b"):
                raw_linux_slot = val.lower()
            elif key == "android_slot" and val.lower() in ("a", "b"):
                raw_android_slot = val.lower()
            elif key in ("board_id", "host_hash") and val:
                res[key] = val
    if require_linux_slot and not raw_linux_slot:
        raise RuntimeError("Cannot verify OpenWrt runtime slot: failed to read /run/mu300/linux-slot.")
    evidence_txt = f"{cmdline} {bootargs}"
    if res["board_id"] == "unknown" and evidence_txt.strip():
        m_bid = re.search(r"\bzteboot\.zte_boardid=(\d+)\b", evidence_txt)
        if m_bid:
            res["board_id"] = m_bid.group(1)
    kernel_slots = (
        [
            s.lower()
            for s in re.findall(r"(?:(?:androidboot|sprdboot)\.)?slot_suffix=_([ab])\b", evidence_txt)
        ]
        if evidence_txt.strip()
        else []
    )
    slot_candidates: list[str] = []
    if raw_linux_slot in ("a", "b"):
        slot_candidates.append(raw_linux_slot)
    slot_candidates.extend(kernel_slots)
    if raw_android_slot in ("a", "b"):
        slot_candidates.append(opposite_slot(raw_android_slot))
    if len(set(slot_candidates)) > 1:
        res["slot_evidence_conflict"] = True
        res["linux_slot"] = "conflict"
        res["android_slot"] = "conflict"
    else:
        resolved_linux = slot_candidates[0] if slot_candidates else ""
        if resolved_linux:
            res["linux_slot"] = resolved_linux
            res["android_slot"] = opposite_slot(resolved_linux)
    usb = _usb_status(usb_get_raw)
    res["usb_mode"] = usb.get("net_current", "unknown")
    if usb.get("net_policy_error"):
        res["usb_net_policy_error"] = True
    elif usb.get("net_next") in ("ncm", "ecm", "rndis"):
        res["usb_net_next"] = usb["net_next"]
    return res


def _verify_openwrt_runtime_slot(live: dict[str, str], plan: dict[str, Any]) -> None:
    """The same device and a new boot ID do not establish which slot started."""
    expected = str(plan.get("openwrt_slot") or "").strip().lower()
    observed = live.get("linux_slot") or "unknown"
    if live.get("slot_evidence_conflict") or expected not in ("a", "b") or observed != expected:
        raise RuntimeError(
            f"Cannot verify OpenWrt runtime slot: observed {observed!r}, expected {expected!r}."
        )


def _is_ssh_transport_drop(exc: BaseException) -> bool:
    if isinstance(exc, (EOFError, OSError)):
        return True
    cls_names = {c.__name__ for c in type(exc).__mro__}
    return "SSHException" in cls_names


DETACHED_REBOOT_CMD = "setsid sh -c 'sleep 1; sync; reboot' </dev/null >/dev/null 2>&1 &"
_BOOT_ID_CMD = "cat /proc/sys/kernel/random/boot_id 2>/dev/null"


def _boot_id(ssh) -> str:
    rc, out, _ = ssh_run(ssh, _BOOT_ID_CMD, check=False, timeout=10)
    if rc:
        return ""
    m = re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", str(out).strip())
    return m.group(0) if m else ""


def _save_and_reboot(ssh, *, before: tuple[str, ...] = ()) -> str:
    """Restart OpenWrt from a process of its own, so that the answer still arrives; if it does not, that is no failure.

    Returns the boot ID of the system that is going down.
    """
    boot_id = _boot_id(ssh)
    if not boot_id:
        raise RuntimeError("无法取得重启前的 boot_id，不能确认重启结果。")
    for cmd in (*before, "sync", DETACHED_REBOOT_CMD):
        try:
            rc, _, _ = ssh_run(ssh, cmd, check=False, timeout=60 if cmd == "sync" else 25)
        except Exception as exc:
            if not _is_ssh_transport_drop(exc):
                raise
            continue  # A dropped reply must be checked against the new boot ID.
        if rc:
            raise RuntimeError(f"OpenWrt 重启步骤失败 / reboot step failed (rc={rc})")
    return boot_id


def _reconnect_after_reboot(host: str, old_boot_id: str, **wait_kw: Any):
    """The system that is going down answers for a few more seconds: wait for the one that started after it."""
    tries = 20
    while True:
        ssh = wait_for_openwrt_ssh(host, **wait_kw)
        try:
            # A live USB mode change need not reboot. A requested restart needs two distinct valid IDs.
            if not old_boot_id or ((current := _boot_id(ssh)) and current != old_boot_id):
                return ssh
        except Exception as exc:
            if not _is_ssh_transport_drop(exc):
                ssh.close()
                raise
        tries -= 1
        ssh.close()
        if tries <= 0:
            raise TimeoutError("无法确认 OpenWrt 已重启，请检查设备状态。 / OpenWrt reboot not confirmed.")
        time.sleep(3)


def _reconnect_for_setup_check(
    host: str, wait_kw: dict[str, Any], pin: str | None, boot_id: str, before: dict[str, str],
):
    """A stage under /tmp belongs only to the original device and boot."""
    if not pin or not boot_id:
        raise RuntimeError("缺少 SSH 指纹或 boot_id，无法安全重连。")
    print(
        "SSH 已中断，正在重连原设备。通过 Wi-Fi 配置时，请重新连接这台设备的热点。"
        "请先查看本次工作目录中的 openwrt-credentials.pending.json，若已完成保存则查看 "
        "openwrt-credentials.json。不要公开凭据文件。",
        file=sys.stderr, flush=True,
    )
    opts = dict(wait_kw, pinned_host_key=pin, timeout=90, auto_recover_broken_ncm_serial=False)
    ssh = wait_for_openwrt_ssh(host, **opts)
    try:
        if _extract_ssh_host_key(ssh) != pin or _boot_id(ssh) != boot_id:
            raise RuntimeError("SSH 指纹或 boot_id 已改变，设备可能已重启或更换。")
        after = _probe_remote_identity_and_usb_mode(ssh)
        if any(after.get(k) != before.get(k) for k in ("board_id", "host_hash", "linux_slot")):
            raise RuntimeError("重连后设备身份或运行槽位发生变化。")
        if opts["expected_plan"] is not None:
            verify_openwrt_target_identity(
                ssh, opts["expected_plan"], confirm_weak_identity=opts["confirm_weak_identity"],
            )
        return ssh
    except BaseException:
        ssh.close()
        raise


def _confirm_wifi_reload(ssh, marker: str) -> None:
    """The previous shell may still be finishing the reload. Never repeat its writes."""
    rc, out, _ = ssh_run(
        ssh,
        f"i=0; while [ ! -d {marker} ] && [ \"$i\" -lt 15 ]; do i=$((i+1)); sleep 1; done; "
        f"[ -d {marker} ] && [ ! -L {marker} ] && echo wifi_reloaded",
        check=False, timeout=20,
    )
    if rc != 0 or out.strip() != "wifi_reloaded":
        raise RuntimeError("未找到本次 Wi-Fi 重载成功的记录，不能确认设置是否完成。")


def _remove_remote_stage(ssh, stage_q: str) -> None:
    """Best effort: a temporary directory that stays behind must not hide the error that came first."""
    try:
        ssh_run(ssh, f"rm -rf {stage_q}", check=False, timeout=10)
    except Exception:
        pass


def _credential_targets(credentials_file: Path | None, out_dir: Path | None) -> list[Path]:
    targets = [credentials_file] if credentials_file is not None else []
    if out_dir is not None:
        default_cfile = out_dir / "openwrt-credentials.json"
        if all(t.resolve() != default_cfile.resolve() for t in targets):
            targets.append(default_cfile)
    return targets


def _read_credentials(path: Path) -> dict[str, Any]:
    try:
        rec = read_json(path) if path.is_file() else {}
    except (OSError, ValueError):
        rec = {}
    return dict(rec) if isinstance(rec, dict) else {}


def _merge_credentials(path: Path, changes: dict[str, Any], *, host: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    write_json(path, {"host": host, "username": "root", **_read_credentials(path), **changes})


def _extract_ssh_host_key(ssh) -> str | None:
    hk = getattr(ssh, "_f50pro_host_key", None)
    if isinstance(hk, str) and re.fullmatch(r"[0-9a-f]{64}", hk.strip().lower()):
        return hk.strip().lower()
    try:
        tr = ssh.get_transport()
        if tr is not None:
            fp = _host_key_fingerprint(tr.get_remote_server_key())
            if fp is not None:
                return fp[1]
    except Exception:
        pass
    return None


def _read_saved_usb_net_policy(ssh) -> dict[str, Any]:
    """Read the USB network mode the firmware will apply at the next boot (`device-usb get` net_next)."""
    rc, out, _ = ssh_run(ssh, "/usr/libexec/unisoc-modem/device-usb get 2>/dev/null", check=False, timeout=15)
    return {} if rc else _usb_status(out)


def _verify_persistent_usb_mode(ssh, requested: str) -> None:
    """A live once-only mode can match even if the permanent setting was never saved."""
    policy = _read_saved_usb_net_policy(ssh)
    if (policy.get("net_current") != requested or policy.get("net_next") != requested
            or policy.get("net_scope") != "permanent" or policy.get("net_policy_error")):
        raise RuntimeError(f"Cannot confirm permanent USB network mode {requested!r} for this and the next boot.")


def _apply_usb_net_mode_transition(
    ssh,
    *,
    plan: dict[str, Any],
    pre_identity: dict[str, str],
    openwrt_host: str,
    pw_candidates: tuple[str, ...],
    isolate_host: bool,
    target_iface: str | None,
    usb_topology: dict[str, Any] | None,
    out_dir: Path | None,
    snapshot_path: Path | None = None,
    reconnect_timeout: int = 120,
    expected_plan: dict[str, Any] | None = None,
    confirm_weak_identity: bool = False,
    pinned_host_key: str | None = None,
) -> tuple[Any, dict[str, Any]]:
    """Apply an explicit USB gadget mode change cleanly, handling expected disconnect, reboot, and post-mode verification."""
    target_mode = plan["final_usb_net_mode"]
    scope = "permanent" if plan["permanent"] else "once"
    intent = {
        "from_mode": plan["install_usb_net_mode"],
        "to_mode": target_mode,
        "scope": scope,
        "permanent": plan["permanent"],
        "expected_disconnect": plan["expected_disconnect"],
        "pre_board_id": pre_identity["board_id"],
        "pre_host_hash": pre_identity["host_hash"],
        "expected_disconnect_observed": False,
        "reconnected": False,
    }
    if out_dir is not None:
        write_json(out_dir / "usb_net_transition.json", intent)

    # Step 1: Apply device-usb set-net synchronously first; persist u30pro.usb.mode ONLY for permanent changes.
    cfg_cmd = f"/usr/libexec/unisoc-modem/device-usb set-net {_shq(target_mode)} {scope} 1 >/dev/null"
    if plan["permanent"]:
        cfg_cmd += f" && uci set u30pro.usb=usb && uci set u30pro.usb.mode={_shq(target_mode)} && uci commit u30pro"
    try:
        rc_cfg, out_cfg, err_cfg = ssh_run(ssh, cfg_cmd, check=False, timeout=25)
        if rc_cfg == -1:
            # Paramiko returns -1 when the SSH channel closes abruptly during live USB re-enumeration.
            intent["expected_disconnect_observed"] = True
        elif rc_cfg != 0:
            raise RuntimeError(f"USB mode config command failed rc={rc_cfg}: {cfg_cmd}\nstdout={out_cfg}\nstderr={err_cfg}")
    except Exception as exc:
        if _is_ssh_transport_drop(exc):
            intent["expected_disconnect_observed"] = True
        else:
            raise

    if not plan["expected_disconnect"] and not intent["expected_disconnect_observed"]:
        intent["reconnected"] = True
        if out_dir is not None:
            write_json(out_dir / "usb_net_transition.json", intent)
        return ssh, intent

    # Step 2: If transport stayed open for a permanent change, trigger a clean detached reboot
    # instead of calling `u30pro-usb stop` (which deadlocks in kernel gserial_free_port while ttyGS0 is open).
    # A once-only change needs a restart only if it was saved for the next boot.
    old_boot_id = ""
    if not intent["expected_disconnect_observed"]:
        if not plan["permanent"]:
            # `device-usb set-net` only saves the policy: initramfs applies the mode at the next boot and consumes a
            # once-only mode after that boot. So a reboot is what applies it; older firmware that switched at once
            # needs none.
            time.sleep(2.0)
            try:
                cur_chk = _probe_remote_identity_and_usb_mode(ssh)
                cur_m = (cur_chk.get("usb_mode") or "unknown").strip().lower()
                if cur_m == target_mode:
                    intent["post_usb_mode"] = cur_m
                    intent["reconnected"] = True
                    if out_dir is not None:
                        write_json(out_dir / "usb_net_transition.json", intent)
                    return ssh, intent
                saved = _read_saved_usb_net_policy(ssh)
                if (saved.get("net_next") != target_mode or saved.get("net_policy_error")
                        or saved.get("net_scope") not in ("", "once")):
                    raise RuntimeError(
                        f"Once-only USB network mode {target_mode!r} was not saved for the next boot "
                        f"(live mode={cur_m!r}, next boot={saved.get('net_next') or 'unknown'!r}); not rebooting"
                    )
                intent["applied_on_reboot"] = True
            except Exception as exc:
                if _is_ssh_transport_drop(exc):
                    intent["expected_disconnect_observed"] = True
                else:
                    raise
        if not intent["expected_disconnect_observed"]:
            old_boot_id = _save_and_reboot(ssh)

    try:
        ssh.close()
    except Exception:
        pass
    time.sleep(3.0)

    try:
        re_kw: dict[str, Any] = {
            "passwords": pw_candidates,
            "timeout": reconnect_timeout,
            "isolate_host": isolate_host,
            "target_iface": target_iface,
            "usb_topology": usb_topology,
            "snapshot_path": snapshot_path,
            "expected_plan": expected_plan,
            "confirm_weak_identity": confirm_weak_identity,
        }
        if pinned_host_key is not None:
            re_kw["pinned_host_key"] = pinned_host_key
        ssh2 = _reconnect_after_reboot(openwrt_host, old_boot_id, **re_kw)
    except TimeoutError as exc:
        if out_dir is not None:
            intent["timeout_error"] = str(exc)
            write_json(out_dir / "usb_net_transition.json", intent)
        raise UsbNetModeSwitchTimeoutError(
            f"Timed out waiting for F50 Pro USB re-enumeration after {intent['from_mode']} -> {target_mode} switch: {exc}"
        ) from exc

    try:
        if expected_plan is not None:
            verify_openwrt_target_identity(ssh2, expected_plan, confirm_weak_identity=confirm_weak_identity)
        post_identity = _probe_remote_identity_and_usb_mode(ssh2)
        if expected_plan is not None:
            _verify_openwrt_runtime_slot(post_identity, expected_plan)
    except BaseException:
        ssh2.close()
        raise
    if (
        (pre_identity["board_id"] != "unknown" and post_identity["board_id"] == "unknown")
        or (pre_identity["host_hash"] != "unknown" and post_identity["host_hash"] == "unknown")
        or (
            pre_identity["board_id"] != "unknown"
            and post_identity["board_id"] != "unknown"
            and pre_identity["board_id"] != post_identity["board_id"]
        )
        or (
            pre_identity["host_hash"] != "unknown"
            and post_identity["host_hash"] != "unknown"
            and pre_identity["host_hash"] != post_identity["host_hash"]
        )
    ):
        ssh2.close()
        raise RuntimeError(
            f"Target device swapped or identity unreadable during USB network mode re-enumeration: "
            f"expected board={pre_identity['board_id']}/host={pre_identity['host_hash'][:12]} "
            f"got board={post_identity['board_id']}/host={post_identity['host_hash'][:12]}"
        )

    post_mode = (post_identity.get("usb_mode") or "unknown").strip().lower()
    intent["reconnected"] = True
    intent["device_rebooted"] = bool(old_boot_id)
    intent["post_usb_mode"] = post_mode
    if post_mode != target_mode:
        intent["mode_mismatch"] = True
        if out_dir is not None:
            write_json(out_dir / "usb_net_transition.json", intent)
        ssh2.close()
        raise RuntimeError(
            f"USB network mode transition did not take effect: requested {target_mode!r}, live device reports {post_mode!r}"
        )

    if out_dir is not None:
        write_json(out_dir / "usb_net_transition.json", intent)
    return ssh2, intent


def _set_root_password_ssh(ssh, applied_pw: str) -> None:
    """Set OpenWrt root password reliably with interactive PTY fallback and strict secret redaction."""
    cmd = f"printf '%s\\n%s\\n' {_shq(applied_pw)} {_shq(applied_pw)} | passwd root >/dev/null"
    pipe_err: str | None = None
    try:
        ssh_run(ssh, cmd, check=True, timeout=30.0)
        return
    except Exception as exc:
        pipe_err = _redact_text(str(exc), (applied_pw,))

    # Execute PTY fallback OUTSIDE the `except` block so Python never attaches the unredacted initial
    # exception as `__context__` if PTY setup or I/O raises.
    exec_fn = getattr(ssh, "exec_command", None)
    if not callable(exec_fn):
        raise RuntimeError(pipe_err or "passwd root failed")
    pty_err: str | None = None
    try:
        stdin, stdout, stderr = exec_fn("passwd root", timeout=30.0, get_pty=True)
        stdin.write(f"{applied_pw}\n")
        stdin.flush()
        time.sleep(0.3)
        stdin.write(f"{applied_pw}\n")
        stdin.flush()
        if getattr(stdin, "channel", None) is not None:
            stdin.channel.shutdown_write()
        rc = stdout.channel.recv_exit_status()
        if rc != 0:
            dec_out = _redact_text(stdout.read().decode("utf-8", "replace"), (applied_pw,))
            dec_err = _redact_text(stderr.read().decode("utf-8", "replace"), (applied_pw,))
            pty_err = f"passwd root PTY fallback failed rc={rc}: out={dec_out!r} err={dec_err!r}"
    except Exception as pty_exc:
        pty_err = _redact_text(str(pty_exc), (applied_pw,))
    if pty_err is not None:
        raise RuntimeError(pty_err)


def verify_target_identity_with_runner(
    exec_cmd,
    plan: dict[str, Any],
    *,
    confirm_weak_identity: bool = False,
    context_label: str = "OpenWrt",
) -> dict[str, Any]:
    """Verify live hardware identity against flash_plan.json via a command runner (SSH, serial, or ADB root)."""
    identity = plan.get("device_identity")
    if not identity or not isinstance(identity, dict):
        raise RuntimeError(f"Flash plan missing target device_identity binding; refusing to mutate {context_label} target")

    unit_specs = identity.get("unit_identity_partitions") or {}
    if identity.get("identity_strength") != "strong" or not unit_specs or not identity.get("unit_identity_sha256"):
        legacy = " Legacy manual confirmation cannot replace per-unit evidence." if confirm_weak_identity else ""
        raise RuntimeError(f"Target device identity is weak/insufficient for {context_label}.{legacy}")

    def _extract_hex64(out: str) -> str:
        for ln in reversed(out.splitlines()):
            tok = ln.strip().split()[0].lower() if ln.strip() else ""
            if re.fullmatch(r"[0-9a-f]{64}", tok):
                return tok
        return ""

    if identity.get("board_id"):
        bid_out = str(
            exec_cmd(
                "cat /proc/driver/board_id 2>/dev/null || "
                "sed -n 's/.*zteboot\\.zte_boardid=\\([0-9]*\\).*/\\1/p' /proc/cmdline 2>/dev/null || true"
            )
            or ""
        )
        bid_lines = [ln.strip() for ln in bid_out.splitlines() if re.fullmatch(r"\d+", ln.strip())]
        live_bid = bid_lines[-1] if bid_lines else bid_out.strip()
        if not live_bid or str(live_bid) != str(identity["board_id"]):
            raise RuntimeError(
                f"Target board_id mismatch or unreadable on {context_label}: plan={identity['board_id']} vs live={live_bid!r}"
            )

    live_part_records: dict[str, dict[str, Any]] = {}
    for pname, spec in sorted(unit_specs.items()):
        if not re.fullmatch(r"[A-Za-z0-9_]+", pname):
            raise ValueError(f"Unsafe identity partition name: {pname!r}")
        sz = int(spec["size_bytes"])
        dev = f"/dev/block/by-name/{pname}"
        sha_out = str(exec_cmd(shell_hash_identity_partition_cmd(dev, sz, spec.get("volatile_mask"))) or "")
        digest = _extract_hex64(sha_out)
        if not digest or digest != str(spec["sha256"]).lower():
            raise RuntimeError(
                f"Target device identity mismatch on {context_label} '{pname}': connected unit does NOT match flash_plan.json"
            )
        live_part_records[pname] = {"size_bytes": sz, "sha256": digest}

    if unit_specs:
        live_unit = compute_unit_identity_digest(live_part_records)
        if live_unit["unit_identity_sha256"] != identity["unit_identity_sha256"]:
            raise RuntimeError(f"Target unit_identity_sha256 mismatch on {context_label}")

    fw = identity.get("firmware_build") or {}
    android_slot = str(plan.get("android_slot") or identity.get("android_slot") or fw.get("android_slot") or "a").lower()
    if android_slot not in ("a", "b"):
        raise ValueError(f"Invalid android_slot in plan/identity: {android_slot!r}")
    vb_part = "vendor_boot_a" if android_slot == "a" else "vendor_boot_b"
    expected_vb_sha = fw.get(f"{vb_part}_sha256")
    if not expected_vb_sha:
        raise RuntimeError(
            f"flash_plan.json device_identity.firmware_build is missing required {vb_part}_sha256 digest"
        )
    bdir = plan.get("backup_dir")
    vb_file = (Path(bdir) / vb_part) if bdir else None
    vb_sz = int(fw[f"{vb_part}_size_bytes"]) if fw.get(f"{vb_part}_size_bytes") else (
        vb_file.stat().st_size if (vb_file and vb_file.is_file()) else 0
    )
    if vb_sz <= 0:
        raise RuntimeError(
            f"Unable to verify target {vb_part} firmware build digest: missing {vb_part} size in plan/backup_dir"
        )
    vb_out = str(exec_cmd(f"head -c {vb_sz} /dev/block/by-name/{vb_part} | sha256sum | cut -d' ' -f1") or "")
    if _extract_hex64(vb_out) != str(expected_vb_sha).lower():
        raise RuntimeError(f"Target {vb_part} firmware build digest mismatch on {context_label}")

    return {
        "verified": True,
        "verified_sources": sorted(live_part_records.keys()),
        "unit_identity_sha256": identity.get("unit_identity_sha256"),
    }


def verify_openwrt_target_identity(
    ssh,
    plan: dict[str, Any],
    *,
    confirm_weak_identity: bool = False,
) -> dict[str, Any]:
    """Verify the running OpenWrt device matches flash_plan.json device_identity before mutating the target."""
    return verify_target_identity_with_runner(
        lambda cmd: ssh_run(ssh, cmd, check=False)[1],
        plan,
        confirm_weak_identity=confirm_weak_identity,
        context_label="OpenWrt",
    )


def _read_remote_misc_state(exec_fn, *, context_label: str = "OpenWrt") -> dict[str, Any]:
    """Read pre/post misc size, head SHA-256, 32-byte BCAB hex, tail SHA-256, and exact byte counts."""
    inner = (
        'M=/dev/block/by-name/misc; '
        '[ -e "$M" ] || exit 2; '
        'TD=$(mktemp -d /tmp/.misc_probe.XXXXXX) || exit 3; '
        'trap \'rm -rf "$TD"\' EXIT; '
        'SZ=$(blockdev --getsize64 "$M" 2>/dev/null || '
        '(r=$(readlink -f "$M"); [ -n "$r" ] && [ -r "/sys/class/block/${r##*/}/size" ] && awk \'{print $1*512}\' "/sys/class/block/${r##*/}/size") || '
        'wc -c < "$M"); '
        '[ -n "$SZ" ] || exit 4; '
        'dd if="$M" bs=2048 count=1 of="$TD/head" 2>/dev/null || exit 5; '
        'dd if="$M" bs=1 skip=2048 count=32 of="$TD/bcab" 2>/dev/null || exit 6; '
        'dd if="$M" bs=1 skip=2080 count=2016 of="$TD/tail_lo" 2>/dev/null || exit 7; '
        'dd if="$M" bs=4096 skip=1 of="$TD/tail_hi" 2>/dev/null || exit 8; '
        'HL=$(wc -c < "$TD/head"); '
        'BL=$(wc -c < "$TD/bcab"); '
        'TL=$(cat "$TD/tail_lo" "$TD/tail_hi" | wc -c); '
        'H=$(sha256sum "$TD/head" | awk \'{print $1}\'); '
        'B=$(hexdump -ve \'1/1 "%02x"\' "$TD/bcab" 2>/dev/null || od -An -tx1 -v "$TD/bcab" | tr -d \' \\n\\r\\t\'); '
        'T=$(cat "$TD/tail_lo" "$TD/tail_hi" | sha256sum | awk \'{print $1}\'); '
        'printf \'MISC_SIZE=%s\\nMISC_HEAD_LEN=%s\\nMISC_BCAB_LEN=%s\\nMISC_TAIL_LEN=%s\\nMISC_HEAD=%s\\nMISC_BCAB=%s\\nMISC_TAIL=%s\\n\' '
        '"$SZ" "$HL" "$BL" "$TL" "$H" "$B" "$T"'
    )
    probe_cmd = f"sh -c '{inner.replace(chr(39), chr(39) + chr(34) + chr(39) + chr(34) + chr(39))}'"
    rc, out = exec_fn(probe_cmd, 15.0)
    if rc not in (0, None):
        raise RuntimeError(f"Failed probing misc boot-control partition on {context_label} rc={rc}: {out!r}")
    kv: dict[str, str] = {}
    for ln in out.splitlines():
        if "=" in ln:
            k, v = ln.split("=", 1)
            kv[k.strip().upper()] = v.strip().lower()
    head_sha = kv.get("MISC_HEAD", "")
    bcab_hex = kv.get("MISC_BCAB", "")
    tail_sha = kv.get("MISC_TAIL", "")
    sz_s = kv.get("MISC_SIZE", "")
    hl_s = kv.get("MISC_HEAD_LEN", "")
    bl_s = kv.get("MISC_BCAB_LEN", "")
    tl_s = kv.get("MISC_TAIL_LEN", "")
    if not (
        sz_s.isdigit()
        and hl_s.isdigit()
        and bl_s.isdigit()
        and tl_s.isdigit()
        and re.fullmatch(r"[0-9a-f]{64}", head_sha)
        and re.fullmatch(r"[0-9a-f]{64}", bcab_hex)
        and re.fullmatch(r"[0-9a-f]{64}", tail_sha)
    ):
        raise RuntimeError(
            f"Incomplete or malformed misc boot-control probe on {context_label}: "
            f"size={sz_s!r} head_len={hl_s!r} bcab_len={bl_s!r} tail_len={tl_s!r} "
            f"head={head_sha!r} bcab={bcab_hex!r} tail={tail_sha!r}"
        )
    misc_sz = int(sz_s)
    if misc_sz < 4096 or int(hl_s) != 2048 or int(bl_s) != 32 or int(tl_s) != (misc_sz - 2080):
        raise RuntimeError(
            f"Truncated or inconsistent misc partition read lengths on {context_label}: "
            f"size={misc_sz} head={hl_s} bcab={bl_s} tail={tl_s}"
        )
    return {"size": misc_sz, "head_sha": head_sha, "bcab": bytes.fromhex(bcab_hex), "tail_sha": tail_sha}


def _expected_valid_bcabs(
    target_slot: str,
    other_slot: str,
    *,
    base_bcabs: list[bytes],
    include_canonical_fallback: bool = False,
) -> set[bytes]:
    """Derive exact 32-byte CRC-checked BCAB blocks permitted from verified base block(s)."""
    expected: set[bytes] = set()
    if include_canonical_fallback:
        expected.add(build_slot_bcab_block(target_slot, trial=False))
    # This firmware's /opt/mu300/bin/mu300-next-boot arm_linux() keeps the Linux slot at
    # (prio=15, tries=N+1, successful=0) -- exactly build_slot_bcab_block(trial=True) -- and
    # never sets the 0x80 successful bit, so the canonical trial block is a legitimate live
    # preimage for a freshly booted OpenWrt slot.
    for _canonical_t in range(1, 8):
        expected.add(build_slot_bcab_block(target_slot, trial=True, tries=_canonical_t))
    active_off, other_off = (12, 14) if target_slot == "a" else (14, 12)
    for base in base_bcabs:
        if len(base) != 32 or base[4:8] != b"BCAB":
            continue
        for t in range(1, 8):
            expected.add(build_trial_bcab(base, target_slot, tries=t))
        fb_byte = base[other_off]
        fb_succ = fb_byte & 0x80
        fb_tries = (fb_byte >> 4) & 0x07
        if not (fb_succ or fb_tries):
            continue
        fb_cands = {fb_byte, fb_succ | (fb_tries << 4) | 14, fb_succ | (fb_tries << 4) | 15}
        if fb_succ:
            fb_cands.update(
                {fb_succ | (0 << 4) | 14, fb_succ | (1 << 4) | 14, fb_succ | (0 << 4) | 15, fb_succ | (1 << 4) | 15}
            )
        for fb_val in fb_cands:
            # The OpenWrt slot may still be on trial (successful=0, tries left) when provisioning is resumed
            # after an interruption; only successful=0 with no tries left is unbootable (#14).
            for cur_succ in (0x80, 0x00):
                for cur_tries in range(0, 8):
                    if cur_succ == 0 and cur_tries == 0:
                        continue
                    blk = bytearray(base)
                    blk[:4] = f"_{target_slot}".encode("ascii") + b"\x00\x00"
                    blk[active_off] = 15 | (cur_tries << 4) | cur_succ
                    blk[active_off + 1] &= ~1
                    blk[other_off] = fb_val
                    struct.pack_into("<I", blk, 28, zlib.crc32(blk[:28]) & 0xFFFFFFFF)
                    expected.add(bytes(blk))
    return expected


def _matches_openwrt_rescue(plan: dict[str, Any] | None, slot: str, bcab: bytes) -> bool:
    """Only accept the exact no-fallback block verified by this unit's slot rescue."""
    if not plan or plan.get("profile") != "3-dual-full" or not plan.get("out_dir") or not plan.get("backup_dir"):
        return False
    if plan.get("openwrt_slot") != slot or len(bcab) != 32:
        return False
    try:
        info = parse_boot_control(b"\x00" * MISC_BC_OFFSET + bcab)
    except ValueError:
        return False
    other = opposite_slot(slot)
    active = info["slots"][slot]
    inactive = info["slots"][other]
    if (
        info.get("suffix") != f"_{slot}"
        or preferred_slot(info) != slot
        or active["raw_byte"] != 0xFF
        or active["verity_corrupted"]
        or inactive["raw_byte"] != 0x0F
    ):
        return False
    from rescue_tools import _load_verified_preview

    run = Path(plan["out_dir"]) / "rescue-run"
    try:
        rec = read_json(run / "rescue_state.json")
        if not isinstance(rec, dict) or rec.get("status") not in ("RESCUE_SLOT_VERIFIED", "RESCUE_WRITTEN_RESET_UNCONFIRMED"):
            return False
        if (rec.get("target_os") != "openwrt" or rec.get("target_slot") != slot
                or rec.get("mode") != "openwrt_permanent_no_empty_fallback"
                or rec.get("bcab_sha256") != sha256_bytes(bcab)):
            return False
        preview = _load_verified_preview(run, rec["preview_sha256"])
        if rec.get("backup_sha256sums_sha256") is not None:
            rec_sums = rec.get("backup_sha256sums_sha256")
            plan_sums = plan.get("backup_sha256sums_sha256")
            return isinstance(rec_sums, str) and isinstance(plan_sums, str) and bool(rec_sums) and rec_sums == plan_sums
        unit = compute_unit_identity_digest(preview["unit_identity"])["unit_identity_sha256"]
        return bool(unit and unit == plan["device_identity"]["unit_identity_sha256"])
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return False


def _verify_misc_bcab_preimage(
    exec_fn,
    *,
    expected_ow_slot: str,
    plan_obj: dict[str, Any] | None = None,
    context_label: str = "OpenWrt",
) -> dict[str, Any]:
    """Read live misc and require its BCAB preimage to match backup/plan-derived OpenWrt or Android states.

    Also accepts the Android hardware-trial block (Android successful=0, tries 0..3; OpenWrt 0xFE) left behind
    when U-Boot automatically fell back to OpenWrt after a failed Android trial boot.
    """
    if expected_ow_slot not in ("a", "b"):
        raise ValueError(f"Invalid expected OpenWrt slot: {expected_ow_slot!r}")
    expected_ow_suffix = f"_{expected_ow_slot}"
    expected_ow_prefix = expected_ow_suffix.encode("ascii") + b"\x00\x00"
    android_slot = opposite_slot(expected_ow_slot)
    android_suffix = f"_{android_slot}"
    android_prefix = android_suffix.encode("ascii") + b"\x00\x00"

    pre = _read_remote_misc_state(exec_fn, context_label=context_label)
    pre_bcab = pre["bcab"]
    try:
        pre_info = parse_boot_control(b"\x00" * 2048 + pre_bcab)
    except Exception as exc:
        raise RuntimeError(f"Corrupt preimage misc+2048 BCAB on {context_label}: {exc}") from exc
    pre_matches_ow = pre_bcab[:4] == expected_ow_prefix and pre_info.get("suffix") == expected_ow_suffix
    pre_matches_and = pre_bcab[:4] == android_prefix and pre_info.get("suffix") == android_suffix
    if not (pre_matches_ow or pre_matches_and):
        raise RuntimeError(
            f"Unexpected preimage misc+2048 slot on {context_label}: prefix={pre_bcab[:4]!r}, "
            f"suffix={pre_info.get('suffix')!r}, expected={expected_ow_suffix!r}"
        )
    # Android trial (successful=0) with proven OpenWrt fallback (0xFE): OpenWrt itself is the bootable fallback.
    pre_is_android_trial = pre_bcab in android_trial_fallback_bcab_variants(android_slot, expected_ow_slot)
    pre_and = (pre_info.get("slots") or {}).get(android_slot) or {}
    if pre_and.get("verity_corrupted"):
        raise RuntimeError(f"Android fallback _{android_slot} marked verity_corrupted on {context_label}")
    rescued = _matches_openwrt_rescue(plan_obj, expected_ow_slot, pre_bcab)
    if not (pre_and.get("successful") or pre_and.get("tries_remaining")) and not pre_is_android_trial and not rescued:
        raise RuntimeError(
            f"Preimage misc+2048 lacks bootable Android fallback slot _{android_slot} on {context_label}"
        )

    bak_bcab: bytes | None = None
    planned_trial_bcab: bytes | None = None
    if plan_obj:
        for op_m in plan_obj.get("operations") or []:
            if op_m.get("partition") == "misc" and op_m.get("op") == "wof":
                mf = Path(str(op_m.get("file") or ""))
                if mf.is_file():
                    m_bytes = mf.read_bytes()
                    if len(m_bytes) == 32:
                        planned_trial_bcab = m_bytes
                break
    if plan_obj and plan_obj.get("backup_dir"):
        bak_misc_p = Path(str(plan_obj["backup_dir"])) / "misc"
        if bak_misc_p.is_file():
            bak_raw = bak_misc_p.read_bytes()
            if len(bak_raw) != pre["size"]:
                raise RuntimeError(
                    f"Preimage misc byte length ({pre['size']}) mismatches backup misc ({len(bak_raw)}) on {context_label}"
                )
            if len(bak_raw) >= 2080:
                bak_bcab = bak_raw[2048:2080]
                if pre_matches_ow:
                    base_cands = [b for b in (bak_bcab, planned_trial_bcab) if b is not None]
                    allowed_pre = _expected_valid_bcabs(
                        expected_ow_slot,
                        android_slot,
                        base_bcabs=base_cands,
                        include_canonical_fallback=False,
                    )
                else:
                    # On fresh first-boot OpenWrt, initramfs resets misc+2048 to the Android safety-net BCAB before mu300-next-boot commits linux.
                    allowed_pre = {
                        build_slot_bcab_block(android_slot, trial=False),
                        derive_expected_rollback_bcab(bak_bcab, android_slot),
                    }
                    if bak_bcab[:4] == android_prefix:
                        allowed_pre.add(bak_bcab)
                if pre_bcab not in allowed_pre and not pre_is_android_trial and not rescued:
                    raise RuntimeError(
                        f"Preimage misc+2048 BCAB mismatches backup/plan-derived state on {context_label}"
                    )
    return {
        "pre": pre,
        "pre_bcab": pre_bcab,
        "backup_bcab": bak_bcab,
        "planned_trial_bcab": planned_trial_bcab,
        "pre_is_android_trial": pre_is_android_trial,
        "rescued_openwrt": rescued,
    }


def _record_openwrt_boot_flag_write(run_dir: Path) -> None:
    """Let `reconcile-state` see a write of the 32 bytes at misc+2048 that was cut off here."""
    run_dir.mkdir(parents=True, exist_ok=True)
    write_json(
        run_dir / OPENWRT_BOOT_FLAG_STATE,
        {
            "status": "OPENWRT_BOOT_FLAG_WRITING",
            "failed_stage": "boot_flag_write",
            "device_mutated": True,
            "completed_partitions": [],
            "pending_partitions": ["misc+2048"],
        },
    )


def _commit_openwrt_next_boot_verified(
    exec_fn,
    *,
    read_fn=None,
    expected_ow_slot: str,
    target: str = "linux",
    plan_obj: dict[str, Any] | None = None,
    context_label: str = "OpenWrt",
) -> bytes:
    """Verify misc preimage, execute mu300-next-boot linux|android, and confirm full size/SHA/BCAB readback."""
    if target not in ("linux", "android"):
        raise ValueError(f"Invalid mu300-next-boot target: {target!r}")
    if expected_ow_slot not in ("a", "b"):
        raise ValueError(f"Invalid expected OpenWrt slot: {expected_ow_slot!r}")
    android_slot = opposite_slot(expected_ow_slot)
    # A transport retry is safe only for the two reads, never the boot command.
    read_fn = read_fn if read_fn is not None else exec_fn
    pre_chk = _verify_misc_bcab_preimage(
        read_fn,
        expected_ow_slot=expected_ow_slot,
        plan_obj=plan_obj,
        context_label=context_label,
    )
    pre = pre_chk["pre"]
    pre_bcab = pre_chk["pre_bcab"]
    bak_bcab = pre_chk["backup_bcab"]
    planned_trial_bcab = pre_chk["planned_trial_bcab"]

    if pre_chk.get("rescued_openwrt"):
        if target != "linux" or bak_bcab is None:
            raise RuntimeError("急救后请先按原计划完成安卓补写和读回校验，再试启动安卓。")
        # Already permanently on Linux. Do not make the interrupted Android slot bootable again.
        return pre_bcab

    run_dir = Path(str(plan_obj["out_dir"])) / "flash-run" if plan_obj and plan_obj.get("out_dir") else None
    if run_dir:
        _record_openwrt_boot_flag_write(run_dir)
    nb_cmd = "/opt/mu300/bin/mu300-next-boot linux" if target == "linux" else "/opt/mu300/bin/mu300-next-boot android && sync"
    rc_boot, boot_out = exec_fn(nb_cmd, 20.0 if target == "android" else 10.0)
    if rc_boot not in (0, None):
        raise RuntimeError(f"mu300-next-boot {target} failed on {context_label} rc={rc_boot}: {boot_out!r}")

    post = _read_remote_misc_state(read_fn, context_label=context_label)
    if post["size"] != pre["size"] or post["head_sha"] != pre["head_sha"] or post["tail_sha"] != pre["tail_sha"]:
        raise RuntimeError(
            f"misc partition mutated outside BCAB [2048:2080] during mu300-next-boot on {context_label}!"
        )
    post_bcab = post["bcab"]
    try:
        parse_boot_control(b"\x00" * 2048 + post_bcab)
    except Exception as exc:
        raise RuntimeError(f"Corrupt post-write misc+2048 BCAB on {context_label}: {exc}") from exc
    target_slot = expected_ow_slot if target == "linux" else android_slot
    other_slot = opposite_slot(target_slot)
    post_bases = [pre_bcab]
    if bak_bcab is not None:
        post_bases.append(bak_bcab)
    if target == "linux":
        if planned_trial_bcab is not None:
            post_bases.append(planned_trial_bcab)
        post_bases.append(build_slot_bcab_block(expected_ow_slot, trial=True, tries=2))
    allowed_post = _expected_valid_bcabs(
        target_slot,
        other_slot,
        base_bcabs=post_bases,
        include_canonical_fallback=(target == "android"),
    )
    if target == "android" and bak_bcab is not None:
        allowed_post.add(derive_expected_rollback_bcab(bak_bcab, android_slot))
    if post_bcab not in allowed_post:
        raise RuntimeError(
            f"Post-write misc+2048 BCAB failed exact verification for {target} (_{target_slot}) on {context_label}"
        )
    if run_dir:
        settle_boot_flag_records(run_dir)
    return post_bcab


def validate_openwrt_wifi_password(wifi_password: str | None) -> None:
    """Reject a Wi-Fi key OpenWrt cannot use before anything is written to the device."""
    if wifi_password is None or wifi_password == "":
        return
    if not (8 <= len(wifi_password) <= 63) or any(not (32 <= ord(c) <= 126) for c in wifi_password):
        raise ValueError("OpenWrt Wi-Fi password must be 8..63 printable ASCII characters.")


def validate_openwrt_wifi_ssid(wifi_ssid: str | None) -> None:
    """Reject a Wi-Fi name the hotspot cannot start with before anything is written to the device."""
    if wifi_ssid is None:
        return
    size = len(wifi_ssid.encode("utf-8", "surrogatepass"))
    if not 1 <= size <= 32 or not wifi_ssid.isprintable():
        raise ValueError(
            f"OpenWrt Wi-Fi 名称须为 1~32 字节且不含控制字符（一个汉字占 3 字节），当前 {size} 字节 / "
            "OpenWrt Wi-Fi name must be 1..32 UTF-8 bytes without control characters."
        )


def _retire_provision_report(folder: Path) -> None:
    """Only a completed run may leave the success file used by auto --resume."""
    report = folder / "openwrt_provision_report.json"
    try:
        report.lstat()
    except FileNotFoundError:
        return
    if has_link_or_reparse_in_ancestry(report) or not report.is_file():
        raise ValueError(f"Refusing linked or non-file OpenWrt report: {report}")
    report.rename(folder / f"openwrt_provision_report.replaced-{time.time_ns()}.json")


def provision_openwrt(
    *,
    profile_id: str,
    openwrt_host: str = "192.168.77.1",
    wifi_ssid: str = "F50Pro-OpenWrt",
    wifi_password: str | None = None,
    root_password: str | None = None,
    generate_password: bool = False,
    zonename: str = "Asia/Shanghai",
    timezone: str = "CST-8",
    usb_net_mode: str = "auto",
    usb_net_persist: bool = False,
    target_iface: str | None = None,
    usb_topology: dict[str, Any] | None = None,
    tools_dir: Path = DEFAULT_TOOLS_DIR,
    cache_dir: Path = DEFAULT_CACHE_DIR,
    include_openclash: bool = False,
    isolate_host: bool = True,
    out_dir: Path | None = None,
    reboot_after: bool = True,
    auth_context: AuthContext | None = None,
    credentials_file: Path | None = None,
    plan_path: Path | None = None,
    expected_plan: dict[str, Any] | None = None,
    confirm_weak_identity: bool = False,
    skip_openwrt_updater: bool = False,
    allow_planless_dev: bool = False,
    ssh_host_key_sha256: str | None = None,
) -> dict[str, Any]:
    """Configure OpenWrt after flashing, binding target backup/unit identity unless allow_planless_dev=True."""
    if profile_id not in PROFILES or not PROFILES[profile_id]["openwrt"]:
        raise ValueError(f"Profile {profile_id} does not include OpenWrt")
    validate_usb_net_request(usb_net_mode, usb_net_persist)
    validate_openwrt_wifi_password(wifi_password)
    validate_openwrt_wifi_ssid(wifi_ssid)
    if generate_password and not root_password and out_dir is None and credentials_file is None:
        raise ValueError(
            "--generate-password requires --out-dir or --credentials-file so the generated OpenWrt root password can be persisted"
        )
    if expected_plan is None and plan_path is None and not allow_planless_dev:
        raise ValueError(
            "provision_openwrt requires a verified flash_plan.json (--plan) to bind backup manifest and target device identity."
        )
    if not skip_openwrt_updater:
        _assert_openwrt_updater_pubkey_ready()

    host_plat = detect_host_platform()
    cred_file = credentials_file or ((out_dir / "openwrt-credentials.json") if out_dir is not None else None)
    saved_pw: str | None = None
    pending_pw: str | None = None
    pending_wifi: dict[str, str] = {}
    saved_host_key: str | None = None
    if ssh_host_key_sha256:
        hk_arg = ssh_host_key_sha256.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", hk_arg):
            raise ValueError(f"Invalid --ssh-host-key-sha256 fingerprint: {ssh_host_key_sha256!r}")
        saved_host_key = hk_arg
    elif auth_context is not None and auth_context.ssh_host_key_sha256:
        saved_host_key = auth_context.ssh_host_key_sha256
    if cred_file is not None:
        if cred_file.is_file():
            try:
                saved_rec = read_json(cred_file)
                if isinstance(saved_rec, dict):
                    if isinstance(saved_rec.get("password"), str) and saved_rec["password"]:
                        saved_pw = saved_rec["password"]
                    if not saved_host_key:
                        hk_val = str(saved_rec.get("ssh_host_key_sha256") or "").strip().lower()
                        if re.fullmatch(r"[0-9a-f]{64}", hk_val):
                            saved_host_key = hk_val
            except Exception:
                saved_pw = None
        pend_file = cred_file.with_suffix(".pending.json")
        if pend_file.is_file():
            try:
                pend_rec = read_json(pend_file)
                if isinstance(pend_rec, dict):
                    if isinstance(pend_rec.get("password"), str) and pend_rec["password"]:
                        pending_pw = pend_rec["password"]
                    pending_wifi = {k: str(pend_rec[k]) for k in ("wifi_ssid", "wifi_password") if pend_rec.get(k)}
                    if not saved_host_key:
                        hk_val = str(pend_rec.get("ssh_host_key_sha256") or "").strip().lower()
                        if re.fullmatch(r"[0-9a-f]{64}", hk_val):
                            saved_host_key = hk_val
            except Exception:
                pending_pw = None
    plan_supplied = expected_plan is not None or plan_path is not None
    plan_obj: dict[str, Any] | None = expected_plan
    plan_sha256 = None
    if plan_path is not None:
        # Bind the resume receipt to precisely the bytes verified in this run.
        plan_bytes = read_verified_asset_bytes(plan_path, allow_unauthenticated_external=True)
        file_plan = json.loads(plan_bytes.decode("utf-8"))
        if plan_obj is not None and file_plan != plan_obj:
            raise ValueError("Flash plan content mismatch between plan_path and expected_plan")
        plan_obj = file_plan
        plan_sha256 = sha256_bytes(plan_bytes)
    cand_hk_dirs = [
        cred_file.parent if cred_file is not None else None,
        out_dir,
        Path(str(plan_obj["out_dir"])) if isinstance(plan_obj, dict) and plan_obj.get("out_dir") else None,
        plan_path.parent if plan_path is not None else None,
    ]
    if not saved_host_key:
        for hk_d in cand_hk_dirs:
            if hk_d is None:
                continue
            hk_file = hk_d / "openwrt-host-key.json"
            if hk_file.is_file():
                try:
                    hk_rec = read_json(hk_file)
                    if isinstance(hk_rec, dict):
                        hk_val = str(hk_rec.get("ssh_host_key_sha256") or "").strip().lower()
                        if re.fullmatch(r"[0-9a-f]{64}", hk_val):
                            saved_host_key = hk_val
                            break
                except Exception:
                    pass

    # Order: explicit root_password -> saved credentials_file password -> staged pending password ->
    #        non-default auth_context passwords -> defaults ("", "root")
    raw_cands: list[str] = []
    if root_password:
        raw_cands.append(root_password)
    if saved_pw:
        raw_cands.append(saved_pw)
    if pending_pw:
        raw_cands.append(pending_pw)
    if auth_context is not None:
        for pw in auth_context.candidate_passwords():
            if pw not in ("", "root"):
                raw_cands.append(pw)
    raw_cands.extend(["", "root"])
    pw_candidates = tuple(dict.fromkeys(raw_cands))

    if plan_supplied:
        if not isinstance(plan_obj, dict):
            raise ValueError("Flash plan must be a JSON object (dict); refusing null/invalid flash_plan.json")
        if plan_obj.get("profile") != profile_id:
            raise ValueError(
                f"Flash plan profile mismatch: plan={plan_obj.get('profile')!r} != requested={profile_id!r}"
            )
        # Enforce full backup manifest integrity whenever provisioning with a flash plan.
        bdir_raw = plan_obj.get("backup_dir")
        exp_sums = plan_obj.get("backup_sha256sums_sha256")
        if not bdir_raw or not exp_sums:
            raise ValueError(
                "Flash plan missing backup_dir or backup_sha256sums_sha256; rebuild flash_plan.json from a verified backup."
            )
        bdir = Path(bdir_raw)
        from brom_backup import verify_backup_dir

        verify_backup_dir(bdir, require_complete_table=True, require_existing_manifest=True)
        if sha256_file(bdir / "SHA256SUMS.txt") != exp_sums:
            raise ValueError("Backup SHA256SUMS.txt digest changed after flash_plan.json was built")

    # The plan may be a copy. Never rename files solely on the strength of a
    # path inside its JSON, or leave a separate auto workspace claiming success.
    report_dirs = {out_dir} if out_dir is not None else set()
    if plan_path is not None:
        report_dirs.add(plan_path.parent)
    if plan_obj and plan_obj.get("out_dir"):
        original = Path(plan_obj["out_dir"])
        if (all(original.resolve() != folder.resolve() for folder in report_dirs)
                and (original / "openwrt_provision_report.json").is_file()):
            raise ValueError("原计划目录仍有 OpenWrt 成功报告，请使用原计划文件或用 --out-dir 指定原目录。")

    host_key_dir = (
        out_dir
        or (cred_file.parent if cred_file is not None else None)
        or (Path(str(plan_obj["out_dir"])) if isinstance(plan_obj, dict) and plan_obj.get("out_dir") else None)
        or (plan_path.parent if plan_path is not None else None)
    )
    snap_path = (host_key_dir / "host_network_snapshot.json") if host_key_dir is not None else None
    wait_kw: dict[str, Any] = {
        "retire_reports_in": tuple(report_dirs),
        "passwords": pw_candidates,
        "isolate_host": isolate_host,
        "target_iface": target_iface,
        "usb_topology": usb_topology,
        "snapshot_path": snap_path,
        "expected_plan": plan_obj,
        "confirm_weak_identity": confirm_weak_identity,
    }
    if saved_host_key is not None:
        wait_kw["pinned_host_key"] = saved_host_key
    ssh = wait_for_openwrt_ssh(openwrt_host, **wait_kw)
    applied_pw = root_password
    if not applied_pw and generate_password:
        # On retries after a previous password rotation, reuse the persisted generated password idempotently.
        applied_pw = saved_pw or generate_strong_password()

    effective_wifi_pw = wifi_password
    if effective_wifi_pw is not None and effective_wifi_pw != "":
        if not (8 <= len(effective_wifi_pw) <= 63) or any(not (32 <= ord(c) <= 126) for c in effective_wifi_pw):
            raise ValueError("OpenWrt Wi-Fi password must be 8..63 printable ASCII characters.")
    elif out_dir is not None or credentials_file is not None:
        # Never leave the shared public default Wi-Fi key active when provisioning with a credentials/output path.
        existing_wifi_pw = None
        cand_creds = [c for c in (credentials_file, (out_dir / "openwrt-credentials.json") if out_dir is not None else None) if c is not None]
        # A *.pending.json is left by a run cut off after it had set the Wi-Fi key, so it is the newer of the two.
        for cand_cred in [f for c in cand_creds for f in (c.with_suffix(".pending.json"), c)]:
            if cand_cred.is_file():
                try:
                    existing_wifi_pw = read_json(cand_cred).get("wifi_password")
                    if existing_wifi_pw:
                        break
                except Exception:
                    pass
        effective_wifi_pw = str(existing_wifi_pw) if existing_wifi_pw else generate_strong_password(16)

    transition_meta: dict[str, Any] | None = None
    device_identity_verified: dict[str, Any] | None = None
    session_host_key: str | None = saved_host_key
    try:
        remote_pre = _probe_remote_identity_and_usb_mode(ssh)
        if plan_obj is not None:
            device_identity_verified = verify_openwrt_target_identity(
                ssh,
                plan_obj,
                confirm_weak_identity=confirm_weak_identity,
            )
        runtime_ow_slot = str(remote_pre.get("linux_slot") or "unknown").strip().lower()
        if runtime_ow_slot not in ("a", "b"):
            raise RuntimeError(
                f"Cannot verify live OpenWrt A/B runtime slot ({runtime_ow_slot!r}); refusing boot-control write."
            )
        if plan_obj is not None:
            expected_ow_slot = str(plan_obj.get("openwrt_slot") or "").strip().lower()
            if expected_ow_slot not in ("a", "b"):
                raise ValueError(f"Invalid openwrt_slot in flash plan: {expected_ow_slot!r}")
            if runtime_ow_slot != expected_ow_slot:
                raise RuntimeError(
                    f"Live OpenWrt runtime slot _{runtime_ow_slot} mismatches flash_plan openwrt_slot "
                    f"_{expected_ow_slot}; refusing boot-control write."
                )
        else:
            expected_ow_slot = runtime_ow_slot
        session_host_key = _extract_ssh_host_key(ssh) or session_host_key
        setup_boot_id = _boot_id(ssh) if session_host_key else ""
        if session_host_key is not None and host_key_dir is not None:
            host_key_dir.mkdir(parents=True, exist_ok=True)
            write_json(host_key_dir / "openwrt-host-key.json", {"host": openwrt_host, "ssh_host_key_sha256": session_host_key})
        cred_targets = _credential_targets(credentials_file, out_dir)
        host_key_rec = {"ssh_host_key_sha256": session_host_key} if session_host_key is not None else {}
        if pending_pw and getattr(ssh, "_f50pro_auth_password", None) == pending_pw:
            # The run that broke off did change the password: from now on this is the one on record.
            for ct in cred_targets:
                _merge_credentials(ct, {"password": pending_pw, **pending_wifi, **host_key_rec}, host=openwrt_host)
                ct.with_suffix(".pending.json").unlink(missing_ok=True)
        wifi_rec = {"wifi_ssid": wifi_ssid, "wifi_password": effective_wifi_pw, **host_key_rec} if effective_wifi_pw else {}
        if wifi_rec:
            # Before the device gets it: if this run breaks off later, nobody would know the generated password.
            for ct in cred_targets:
                _merge_credentials(ct.with_suffix(".pending.json"), wifi_rec, host=openwrt_host)
        board_id = remote_pre["board_id"]
        usb_plan = resolve_host_usb_net_plan(
            host_platform=host_plat,
            current_mode=remote_pre["usb_mode"],
            requested_mode=usb_net_mode,
            persist_mode=usb_net_persist,
        )

        # A standalone retry may direct output elsewhere or omit --out-dir altogether.
        # Retire the old result after identity checks but before the first device write.
        for folder in report_dirs:
            _retire_provision_report(folder)

        # Commit permanent boot to OpenWrt ONLY AFTER per-unit identity, runtime A/B slot, and misc preimage/readback verification.
        _ssh_exec_fn = lambda c, t: ssh_run(ssh, c, check=False, timeout=t)[:2]
        _commit_openwrt_next_boot_verified(
            _ssh_exec_fn,
            expected_ow_slot=expected_ow_slot,
            plan_obj=plan_obj,
            context_label="OpenWrt SSH",
        )

        sftp = open_remote_fs(ssh)
        grow_res = _ensure_rootfs_grown(ssh, sftp)
        modular_info = _detect_modular_openwrt(ssh)
        updater_rb_ctx: dict[str, str] = {}
        if modular_info["is_modular"]:
            modular_info["builtin_kmods"] = _register_modular_builtin_kmods(ssh)
            board6_sha = f"skipped_modular:{modular_info['rootfs_id']}"
            ui_res = {"skipped_modular": True, "rootfs_id": modular_info["rootfs_id"]}
            btn_res = {"skipped_modular": True, "rootfs_id": modular_info["rootfs_id"]}
            repeater_res = {"skipped_modular": True, "rootfs_id": modular_info["rootfs_id"]}
            updater_res = (
                {"installed": False, "skipped_by_flag": True, "modular": True}
                if skip_openwrt_updater
                else _ensure_modular_store_pubkey(ssh, sftp, _rollback_ctx=updater_rb_ctx)
            )
        else:
            board6_sha = _ensure_board6_card_patch(ssh, sftp)
            newer_core = _check_remote_newer_core_version(ssh)
            if newer_core:
                ui_res = {"skipped_newer_version": newer_core}
                btn_res = {"skipped_newer_version": newer_core}
                repeater_res = {"skipped_newer_version": newer_core}
                updater_res = (
                    {"installed": False, "skipped_by_flag": True, "skipped_newer_version": newer_core}
                    if skip_openwrt_updater
                    else _ensure_openwrt_updater(ssh, sftp, known_newer_core=newer_core, _rollback_ctx=updater_rb_ctx)
                )
            else:
                ui_res = _ensure_capacity_ui(sftp)
                btn_res = _ensure_5s_buttons(ssh, sftp, tools_dir=tools_dir)
                repeater_res = _ensure_wifi_repeater(ssh, sftp)
                updater_res = (
                    {"installed": False, "skipped_by_flag": True}
                    if skip_openwrt_updater
                    else _ensure_openwrt_updater(ssh, sftp, _rollback_ctx=updater_rb_ctx)
                )

        cmds = [
            "uci set system.@system[0].hostname='F50Pro'",
            f"uci set system.@system[0].zonename={_shq(zonename)}",
            f"uci set system.@system[0].timezone={_shq(timezone)}",
            "uci set unisoc_modem.main.at_port='/dev/stty_nr2'",
            "uci set unisoc_modem.main.sim_slots='2'",
            "uci set unisoc_modem.main.platform_defaults='u30pro'",
            "uci set unisoc_modem.main.wifi_device='phy0-ap0'",
            "uci set luci.main.lang='zh_cn'",
            (
                "if ! uci -q get luci.main.mediaurlbase >/dev/null 2>&1; then uci set luci.main.mediaurlbase='/luci-static/aurora'; fi"
                if modular_info["is_modular"]
                else "uci set luci.main.mediaurlbase='/luci-static/aurora'"
            ),
            "(uci -q delete network.wan.device || true)",
            "{ WIFI_SEC=default_radio0; uci -q get wireless.default_radio0 >/dev/null || WIFI_SEC=@wifi-iface[0]; }",
            f"uci set wireless.$WIFI_SEC.ssid={_shq(wifi_ssid)}",
            f"if [ -f /etc/mu300/hotspot.conf ]; then (grep -v '^SSID=' /etc/mu300/hotspot.conf; printf 'SSID=%s\\n' {_shq(wifi_ssid)}) > /tmp/hotspot.conf.new && mv /tmp/hotspot.conf.new /etc/mu300/hotspot.conf; fi",
        ]
        if effective_wifi_pw:
            cmds.extend([
                "uci set wireless.$WIFI_SEC.encryption='psk2+ccmp'",
                f"uci set wireless.$WIFI_SEC.key={_shq(effective_wifi_pw)}",
                f"if [ -f /etc/mu300/hotspot.conf ]; then (grep -v '^PSK=' /etc/mu300/hotspot.conf; printf 'PSK=%s\\n' {_shq(effective_wifi_pw)}) > /tmp/hotspot.conf.new && mv /tmp/hotspot.conf.new /etc/mu300/hotspot.conf; fi",
            ])
        # A fresh, empty directory acknowledges this command only. It contains no credentials.
        stage = updater_rb_ctx.get("stage_remote") or "/tmp"
        marker = _shq(f"{stage}/.f50pro-wifi-{secrets.token_hex(16)}")
        cmds.extend([
            "uci commit system",
            "uci commit unisoc_modem",
            "uci commit luci",
            "uci commit network",
            "uci commit wireless",
            "(/etc/init.d/f50pro-leds enable >/dev/null 2>&1 || true)",
            "(/etc/init.d/f50pro-leds restart >/dev/null 2>&1 || true)",
            "/etc/init.d/rpcd restart" if not skip_openwrt_updater else "(/etc/init.d/rpcd restart >/dev/null 2>&1 || true)",
            "(/etc/init.d/uhttpd restart >/dev/null 2>&1 || true)",
            f"(trap '' HUP; wifi reload >/dev/null 2>&1 && mkdir -m 700 {marker})",
        ])
        rb_preserve = False
        outer_cmd_done = False
        outer_remote_exited = False
        reconnected = False
        lost_reply: str | None = None

        def reconnect_once() -> None:
            nonlocal ssh, sftp, reconnected
            if reconnected:
                raise RuntimeError("重新连接后 SSH 再次中断。")
            ssh.close()
            ssh = _reconnect_for_setup_check(
                openwrt_host, dict(wait_kw, passwords=pw_candidates), session_host_key, setup_boot_id, remote_pre,
            )
            sftp = None
            reconnected = True

        try:
            try:
                ssh_run(ssh, " && ".join(cmds), timeout=90)
            except Exception as exc:
                detail = _redact_text(str(exc), (effective_wifi_pw or "", wifi_ssid))
                if _is_ssh_transport_drop(exc):
                    lost_reply = detail
                else:
                    outer_remote_exited = isinstance(exc, RuntimeError)
                    raise RuntimeError(detail) from None
            if lost_reply is not None:
                rb_preserve = True
                reconnect_once()
                _confirm_wifi_reload(ssh, marker)
                rb_preserve = False
            outer_cmd_done = True
            if wifi_rec:
                for ct in cred_targets:
                    _merge_credentials(ct, wifi_rec, host=openwrt_host)
                    if not _read_credentials(ct.with_suffix(".pending.json")).get("password"):
                        ct.with_suffix(".pending.json").unlink(missing_ok=True)
            while True:
                try:
                    if skip_openwrt_updater:
                        # First channel after reload. Removing this one empty receipt is
                        # idempotent, but a dead connection must not reach later writes.
                        ssh_run(ssh, f"rmdir {marker}", check=False, timeout=5)
                    elif modular_info["is_modular"]:
                        updater_res["store_verified"] = _verify_remote_modular_store_ubus(
                            ssh, required=True, allow_legacy=not updater_res.get("store_verified"),
                        )
                        if not updater_res["store_verified"]:
                            updater_res["store_skipped"] = "legacy_panel"
                    else:
                        _verify_remote_openwrt_updater_ubus(ssh)
                    break
                except Exception as exc:
                    if not _is_ssh_transport_drop(exc):
                        raise
                    rb_preserve = True
                    reconnect_once()
                    rb_preserve = False
        except BaseException as outer_exc:
            if rb_preserve:
                if isinstance(outer_exc, Exception):
                    stage_note = f" 已保留原设备的恢复目录 {stage}。" if updater_rb_ctx else ""
                    reason = f"{lost_reply}。{outer_exc}" if lost_reply else str(outer_exc)
                    raise RuntimeError(
                        f"OpenWrt 配置时 SSH 中断，未能安全完成复查，已停止。{stage_note}请勿重刷。{reason}"
                    ) from outer_exc
                raise
            if not outer_cmd_done and not outer_remote_exited:
                rb_preserve = True
                raise
            if updater_rb_ctx.get("restore_cmd"):
                try:
                    ssh_run(ssh, updater_rb_ctx["restore_cmd"], timeout=25)
                except BaseException as rec_exc:
                    rb_preserve = True
                    if isinstance(outer_exc, Exception):
                        raise RuntimeError(
                            f"{outer_exc}; failed rolling back updater after outer acceptance failure "
                            f"(preserved at {updater_rb_ctx.get('stage_remote')}/prev): {rec_exc}"
                        ) from outer_exc
                    raise outer_exc from None
            raise
        finally:
            if not rb_preserve and updater_rb_ctx.get("stage_q"):
                _remove_remote_stage(ssh, updater_rb_ctx["stage_q"])
            elif not skip_openwrt_updater and not rb_preserve and outer_cmd_done:
                try:
                    ssh_run(ssh, f"rmdir {marker}", check=False, timeout=5)
                except Exception:
                    pass  # Empty receipt in /tmp, cleared on reboot.

        if usb_plan["switch_required"]:
            trans_kw: dict[str, Any] = {
                "plan": usb_plan,
                "pre_identity": remote_pre,
                "openwrt_host": openwrt_host,
                "pw_candidates": pw_candidates,
                "isolate_host": isolate_host,
                "target_iface": target_iface,
                "usb_topology": usb_topology,
                "out_dir": out_dir,
                "snapshot_path": snap_path,
                "expected_plan": plan_obj,
                "confirm_weak_identity": confirm_weak_identity,
            }
            if session_host_key is not None:
                trans_kw["pinned_host_key"] = session_host_key
            prev_ssh = ssh
            ssh, transition_meta = _apply_usb_net_mode_transition(ssh, **trans_kw)
            session_host_key = _extract_ssh_host_key(ssh) or session_host_key
            # A verified USB transition may have deliberately rebooted the device.
            setup_boot_id = _boot_id(ssh) if session_host_key else ""
            if (
                ssh is not prev_ssh
                or transition_meta.get("device_rebooted")
                or transition_meta.get("expected_disconnect_observed")
            ):
                reconnected = False
            sftp = open_remote_fs(ssh)

        if usb_net_persist and not reboot_after:
            _verify_persistent_usb_mode(ssh, usb_net_mode)

        oc_res = None
        if include_openclash:
            if sftp is None:
                sftp = open_remote_fs(ssh)
            oc_res = _install_openclash_offline(ssh, sftp, cache_dir=cache_dir, tools_dir=tools_dir)

        cred_path: str | None = None
        if applied_pw:
            # Stage new credentials to *.pending.json BEFORE mutating the remote password so:
            #  - if remote passwd fails, the existing working credentials file is NOT overwritten/erased;
            #  - if the link drops right after remote passwd succeeds, *.pending.json still holds the new secret
            #    and retries automatically try both the existing and pending credentials.
            cred_payload: dict[str, Any] = {"host": openwrt_host, "username": "root", "password": applied_pw, "wifi_ssid": wifi_ssid}
            if effective_wifi_pw:
                cred_payload["wifi_password"] = effective_wifi_pw
            if session_host_key is not None:
                cred_payload["ssh_host_key_sha256"] = session_host_key
            pending_targets: list[Path] = []
            for ct in cred_targets:
                ct.parent.mkdir(parents=True, exist_ok=True)
                pt = ct.with_suffix(".pending.json")
                write_json(pt, cred_payload)
                pending_targets.append(pt)
            _set_root_password_ssh(ssh, applied_pw)
            for ct, pt in zip(cred_targets, pending_targets):
                write_json(ct, cred_payload)
                pt.unlink(missing_ok=True)
            pw_candidates = (applied_pw,)
        if cred_targets and (applied_pw or effective_wifi_pw):
            cred_path = str(cred_targets[0])

        def read_final_misc(cmd: str, timeout: float) -> tuple[int, str]:
            try:
                return _ssh_exec_fn(cmd, timeout)
            except Exception as exc:
                if not _is_ssh_transport_drop(exc):
                    raise
            reconnect_once()
            return _ssh_exec_fn(cmd, timeout)

        # Confirm permanent boot to OpenWrt (slot _b or _a) with full non-BCAB misc SHA-256 readback check
        bc_bytes = _commit_openwrt_next_boot_verified(
            _ssh_exec_fn,
            read_fn=read_final_misc,
            expected_ow_slot=expected_ow_slot,
            plan_obj=plan_obj,
            context_label="OpenWrt SSH final",
        )
        bc_info = parse_boot_control(b"\x00" * 2048 + bc_bytes)

        if out_dir is not None:
            out_dir.mkdir(parents=True, exist_ok=True)
            (out_dir / f"known-good-{expected_ow_slot}-bcab.bin").write_bytes(bc_bytes)
            if expected_ow_slot != "b":
                (out_dir / "known-good-openwrt-bcab.bin").write_bytes(bc_bytes)

        if reboot_after:
            # A mode already active at entry can itself be a one-boot override.
            # Renew only an explicit request when the next boot would undo it.
            once = (
                not usb_plan["permanent"]
                and usb_net_mode not in ("auto", "preserve")
                and (
                    usb_plan["switch_required"]
                    or bool(remote_pre.get("usb_net_policy_error"))
                    or remote_pre.get("usb_net_next", usb_net_mode) != usb_net_mode
                )
            )
            set_net = f"/usr/libexec/unisoc-modem/device-usb set-net {_shq(usb_plan['final_usb_net_mode'])} once 1 >/dev/null"
            old_boot_id = _save_and_reboot(ssh, before=(set_net,) if once else ())
    finally:
        ssh.close()

    # Never copy the requested mode from the plan into a verification receipt.
    final_live_usb_mode = (transition_meta or {}).get("post_usb_mode", remote_pre["usb_mode"])
    if reboot_after:
        time.sleep(10)
        wait_post_kw: dict[str, Any] = {
            "passwords": pw_candidates,
            "timeout": 150,
            "isolate_host": isolate_host,
            "target_iface": target_iface,
            "usb_topology": usb_topology,
            "snapshot_path": snap_path,
            "expected_plan": plan_obj,
            "confirm_weak_identity": confirm_weak_identity,
        }
        if session_host_key is not None:
            wait_post_kw["pinned_host_key"] = session_host_key
        ssh2 = _reconnect_after_reboot(openwrt_host, old_boot_id, **wait_post_kw)
        try:
            if plan_obj is not None:
                verify_openwrt_target_identity(ssh2, plan_obj, confirm_weak_identity=confirm_weak_identity)
            post_reboot_id = _probe_remote_identity_and_usb_mode(ssh2)
            if plan_obj is not None:
                _verify_openwrt_runtime_slot(post_reboot_id, plan_obj)
            live_after = (post_reboot_id.get("usb_mode") or "").strip().lower()
            final_live_usb_mode = live_after if live_after in ("ncm", "ecm", "rndis") else "unknown"
            if usb_net_mode not in ("auto", "preserve") and final_live_usb_mode != usb_net_mode:
                raise RuntimeError(
                    f"USB network mode after final reboot: requested {usb_net_mode!r}, observed {final_live_usb_mode!r}"
                )
            if usb_net_persist:
                _verify_persistent_usb_mode(ssh2, usb_net_mode)
        finally:
            ssh2.close()

    result = {
        "status": "OPENWRT_PROVISIONED",
        "device_rebooted": bool(reboot_after or (transition_meta or {}).get("device_rebooted")),
        "plan_sha256": plan_sha256,
        "board_id": board_id,
        "device_identity_verified": device_identity_verified,
        "rootfs_grow": grow_res,
        "board6_card_sha256": board6_sha,
        "ui_patches": ui_res,
        "buttons": btn_res,
        "wifi_repeater": repeater_res,
        "openwrt_updater": updater_res,
        "modular_openwrt": modular_info,
        "wifi_ssid": wifi_ssid,
        "wifi_device": "phy0-ap0",
        "zonename": zonename,
        "timezone": timezone,
        "install_usb_net_mode": usb_plan["install_usb_net_mode"],
        "final_usb_net_mode": final_live_usb_mode,
        "usb_mode": final_live_usb_mode,
        "usb_mode_verified": final_live_usb_mode in ("ncm", "ecm", "rndis"),
        "usb_persistence_verified": usb_net_persist,
        "usb_net_plan": usb_plan,
        "usb_net_transition": transition_meta,
        "openclash": oc_res,
        "slot_b_bcab": bc_info,
        "password_updated": bool(applied_pw),
        "credentials_file": cred_path,
    }
    if out_dir is not None:
        write_json(out_dir / "openwrt_provision_report.json", result)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True, choices=[p for p, v in PROFILES.items() if v["openwrt"]])
    parser.add_argument("--host", default="192.168.77.1")
    parser.add_argument("--wifi-ssid", default="F50Pro-OpenWrt")
    parser.add_argument("--wifi-password")
    parser.add_argument("--root-password")
    parser.add_argument("--generate-password", action="store_true")
    parser.add_argument("--zonename", default="Asia/Shanghai")
    parser.add_argument("--timezone", default="CST-8")
    parser.add_argument("--usb-net-mode", default="auto", choices=list(VALID_USB_NET_MODES))
    parser.add_argument("--usb-net-persist", action="store_true", help="Persist USB net mode switch across reboots")
    parser.add_argument("--target-iface", help="Explicit USB network interface/service name to isolate")
    parser.add_argument("--openclash", action="store_true")
    parser.add_argument("--no-host-isolate", action="store_true")
    parser.add_argument("--no-reboot", action="store_true")
    parser.add_argument("--tools-dir", type=Path, default=DEFAULT_TOOLS_DIR)
    parser.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE_DIR)
    parser.add_argument("--out-dir", type=Path)
    parser.add_argument("--plan", type=Path, required=True, help="Verified flash_plan.json to bind backup manifest and target unit identity")
    parser.add_argument("--credentials-file", type=Path, help="Optional openwrt-credentials.json for retries after password rotation")
    parser.add_argument("--ssh-host-key-sha256", help="Optional pinned SHA-256 host key hex digest for OpenWrt SSH")
    parser.add_argument("--skip-openwrt-updater", action="store_true", help="Skip installing OpenWrt in-device patch updater")
    args = parser.parse_args()

    out = None
    if args.out_dir:
        out = args.out_dir if args.out_dir.is_absolute() else (REPO_ROOT / args.out_dir)
    plan_p = None
    if args.plan:
        plan_p = args.plan if args.plan.is_absolute() else (REPO_ROOT / args.plan)
    cred_p = None
    if args.credentials_file:
        cred_p = args.credentials_file if args.credentials_file.is_absolute() else (REPO_ROOT / args.credentials_file)
    res = provision_openwrt(
        profile_id=args.profile,
        openwrt_host=args.host,
        wifi_ssid=args.wifi_ssid,
        wifi_password=args.wifi_password,
        root_password=args.root_password,
        generate_password=args.generate_password,
        zonename=args.zonename,
        timezone=args.timezone,
        usb_net_mode=args.usb_net_mode,
        usb_net_persist=args.usb_net_persist,
        target_iface=args.target_iface,
        tools_dir=args.tools_dir,
        cache_dir=args.cache_dir,
        include_openclash=args.openclash,
        isolate_host=not args.no_host_isolate,
        out_dir=out,
        reboot_after=not args.no_reboot,
        credentials_file=cred_p,
        plan_path=plan_p,
        skip_openwrt_updater=bool(args.skip_openwrt_updater),
        ssh_host_key_sha256=args.ssh_host_key_sha256,
    )
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
