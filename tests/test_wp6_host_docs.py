"""WP6 offline regression tests: host_network USB disconnect & IPv6 fallback, repeater hardening, mirror URL validation, bootstrap/CI pins, and doc consistency."""
from __future__ import annotations

import importlib.util
import json
import os
import plistlib
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
ASSETS_DIR = REPO_ROOT / "assets"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import fetch_assets as fa  # noqa: E402
import host_network as hn  # noqa: E402
from common import write_json  # noqa: E402
from gui import github_updater as gu  # noqa: E402


def _load_device_updater():
    path = ASSETS_DIR / "openwrt-patch" / "updater" / "f50pro-patch-updater.py"
    spec = importlib.util.spec_from_file_location("_wp6_device_updater", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _find_posix_bash() -> str | None:
    if os.name != "nt":
        return shutil.which("bash") or ("/bin/bash" if Path("/bin/bash").is_file() else None)
    git = shutil.which("git")
    if git:
        cand = Path(git).parents[1] / "bin" / "bash.exe"
        if cand.is_file():
            return str(cand)
    return None


def _find_posix_sh() -> str | None:
    if os.name != "nt":
        return "/bin/sh" if Path("/bin/sh").is_file() else shutil.which("sh")
    git = shutil.which("git")
    if git:
        cand = Path(git).parents[1] / "bin" / "sh.exe"
        if cand.is_file():
            return str(cand)
    return None


# ---------------------------------------------------------------------------
# P2-8: Linux / macOS USB disconnect fail-closed gate & Linux iproute2 IPv6
# ---------------------------------------------------------------------------


def _linux_snapshot(path: Path, *, with_nm: bool = True, ipv6_disable: str | None = None) -> Path:
    entry: dict[str, Any] = {
        "platform": "linux",
        "iface": "usb0",
        "ip_addr_json": [{"ifname": "usb0", "addr_info": [{"family": "inet", "local": "10.0.0.5", "prefixlen": 24}]}],
        "nm_connection": "F50" if with_nm else "",
        "nm_state": {
            "ipv4.method": "auto",
            "ipv4.addresses": "",
            "ipv4.gateway": "",
            "ipv4.never-default": "no",
            "ipv4.ignore-auto-dns": "no",
            "ipv6.method": "auto",
        }
        if with_nm
        else {},
    }
    if ipv6_disable is not None:
        entry["ipv6_disable_ipv6"] = ipv6_disable
    write_json(path, {"applied_static_ip": "192.168.77.12", "entries": [entry]})
    return path


def _macos_snapshot(path: Path) -> Path:
    write_json(
        path,
        {
            "applied_static_ip": "192.168.77.12",
            "entries": [
                {
                    "platform": "macos",
                    "network_service": "F50 USB",
                    "device": "en9",
                    "getinfo": "DHCP Configuration\nIP address: 192.168.77.50\nIPv6: Automatic",
                    "getdnsservers": "There aren't any DNS Servers set on F50 USB.",
                }
            ],
        },
    )
    return path


@pytest.mark.parametrize("state", ["connected_openwrt", "connected_zte", "disconnected", "query_failed"])
@pytest.mark.parametrize("force", [False, True])
@pytest.mark.parametrize("allow_connected", [False, True])
def test_linux_restore_usb_disconnect_gate(
    tmp_path: Path, state: str, force: bool, allow_connected: bool
) -> None:
    snap = _linux_snapshot(tmp_path / "linux_snap.json", with_nm=False)
    sys_usb = tmp_path / "sys_usb"
    if state != "query_failed":
        sys_usb.mkdir()
        other = sys_usb / "1-1"
        other.mkdir()
        (other / "idVendor").write_text("05ac\n", encoding="ascii")
        (other / "idProduct").write_text("12a8\n", encoding="ascii")
        # Interface dir without idVendor/idProduct must be ignored cleanly.
        (sys_usb / "usb-iface-0").mkdir()
        if state == "connected_openwrt":
            f50 = sys_usb / "1-2"
            f50.mkdir()
            (f50 / "idVendor").write_text("1d6b\n", encoding="ascii")
            (f50 / "idProduct").write_text("0104\n", encoding="ascii")
        elif state == "connected_zte":
            f50 = sys_usb / "1-3"
            f50.mkdir()
            (f50 / "idVendor").write_text("19d2\n", encoding="ascii")
            (f50 / "idProduct").write_text("0246\n", encoding="ascii")

    ran: list[list[str]] = []
    live_state = {
        "platform": "linux",
        "iface": "usb0",
        "ip_addr_json": [{"ifname": "usb0", "addr_info": [{"family": "inet", "local": "192.168.77.12"}]}],
        "nm_connection": "",
        "nm_state": {},
    }
    with (
        patch.object(hn, "_LINUX_SYS_USB_DEVICES", sys_usb, create=True),
        patch.object(hn, "_snapshot_linux_iface", return_value=live_state),
        patch.object(hn.shutil, "which", return_value=None),
        patch.object(
            hn,
            "_run_priv_posix",
            side_effect=lambda cmd, **_k: ran.append(cmd) or subprocess.CompletedProcess(cmd, 0, "", ""),
        ),
    ):
        should_block = (not allow_connected) and state != "disconnected"
        if should_block:
            with pytest.raises(RuntimeError, match="Linux network snapshot"):
                hn.restore_network_snapshot(snap, force=force, allow_connected=allow_connected)
            assert ran == []
        else:
            res = hn.restore_network_snapshot(snap, force=force, allow_connected=allow_connected)
            assert res["all_restored"] is True
            assert ran


@pytest.mark.parametrize("state", ["connected_openwrt", "connected_zte", "disconnected", "query_failed", "malformed_plist"])
@pytest.mark.parametrize("force", [False, True])
@pytest.mark.parametrize("allow_connected", [False, True])
def test_macos_restore_usb_disconnect_gate(
    tmp_path: Path, state: str, force: bool, allow_connected: bool
) -> None:
    snap = _macos_snapshot(tmp_path / "macos_snap.json")

    def fake_ioreg(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[bytes]:
        assert cmd[:3] == ["ioreg", "-r", "-c"]
        if state == "query_failed":
            return subprocess.CompletedProcess(cmd, 1, b"", b"ioreg failed")
        if state == "malformed_plist":
            return subprocess.CompletedProcess(cmd, 0, b"<not-a-valid-plist", b"")
        nodes: list[dict[str, Any]] = [
            {"idVendor": 0x05AC, "idProduct": 0x12A8, "locationID": 100},
        ]
        if state == "connected_openwrt":
            nodes.append({"idVendor": 0x1D6B, "idProduct": 0x0104, "locationID": 200})
        elif state == "connected_zte":
            nodes.append({"idVendor": 0x19D2, "idProduct": 0x0246, "locationID": 300})
        return subprocess.CompletedProcess(cmd, 0, plistlib.dumps(nodes), b"")

    ran: list[list[str]] = []
    with (
        patch.object(hn.subprocess, "run", side_effect=fake_ioreg),
        patch.object(
            hn,
            "_snapshot_macos_service",
            return_value={"platform": "macos", "network_service": "F50 USB", "device": "en9", "getinfo": "IP address: 192.168.77.12"},
        ),
        patch.object(
            hn,
            "_run_priv_posix",
            side_effect=lambda cmd, **_k: ran.append(cmd) or subprocess.CompletedProcess(cmd, 0, "", ""),
        ),
    ):
        should_block = (not allow_connected) and state != "disconnected"
        if should_block:
            with pytest.raises(RuntimeError, match="macOS network snapshot"):
                hn.restore_network_snapshot(snap, force=force, allow_connected=allow_connected)
            assert ran == []
        else:
            res = hn.restore_network_snapshot(snap, force=force, allow_connected=allow_connected)
            assert res["all_restored"] is True
            assert any("-setdhcp" in c for c in ran)


@pytest.mark.parametrize("orig_disable_ipv6", ["0", "1"])
def test_linux_iproute2_fallback_saves_disables_and_restores_ipv6(
    tmp_path: Path, orig_disable_ipv6: str
) -> None:
    snap = tmp_path / "iproute2_snap.json"
    proc_conf = tmp_path / "proc_ipv6_conf"
    (proc_conf / "usb0").mkdir(parents=True)
    (proc_conf / "usb0" / "disable_ipv6").write_text(f"{orig_disable_ipv6}\n", encoding="ascii")

    sys_usb = tmp_path / "empty_sys_usb"
    sys_usb.mkdir()

    live_addrs: list[dict[str, Any]] = [{"family": "inet", "local": "10.0.0.5", "prefixlen": 24}]
    priv_cmds: list[list[str]] = []

    def fake_run_cmd(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        if cmd[:3] == ["ip", "-j", "addr"]:
            return subprocess.CompletedProcess(cmd, 0, json.dumps([{"ifname": "usb0", "addr_info": live_addrs}]), "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    def fake_priv(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        priv_cmds.append(cmd)
        if len(cmd) >= 4 and cmd[0] == "ip" and cmd[1] == "addr" and cmd[2] == "replace":
            ip_s, plen_s = cmd[3].split("/", 1)
            live_addrs[:] = [{"family": "inet", "local": ip_s, "prefixlen": int(plen_s)}]
        elif cmd[:3] == ["ip", "-4", "addr"] and "flush" in cmd:
            live_addrs[:] = []
        return subprocess.CompletedProcess(cmd, 0, "", "")

    nic = {"name": "usb0", "device": "usb0", "vid": "1d6b", "pid": "0104"}
    with (
        patch.object(hn, "detect_host_platform", return_value="linux-x64"),
        patch.object(hn, "_detect_linux_net_candidates", return_value=[nic]),
        patch.object(hn, "_LINUX_PROC_NET_IPV6_CONF", proc_conf, create=True),
        patch.object(hn, "_LINUX_SYS_USB_DEVICES", sys_usb, create=True),
        patch.object(hn.shutil, "which", side_effect=lambda t: None if t == "nmcli" else f"/usr/sbin/{t}"),
        patch.object(hn, "_run_cmd", side_effect=fake_run_cmd),
        patch.object(hn, "_run_priv_posix", side_effect=fake_priv),
        patch.object(hn, "audit_default_routes", return_value={"usb_default_route_leak": False}),
    ):
        iso = hn.isolate_usb_rndis_adapter(static_ip="192.168.77.12", snapshot_path=snap)
        assert iso["isolated"][0]["method"] == "iproute2"
        saved = json.loads(snap.read_text(encoding="utf-8"))
        assert saved["entries"][0]["ipv6_disable_ipv6"] == orig_disable_ipv6
        assert any("net.ipv6.conf.usb0.disable_ipv6=1" in " ".join(c) for c in priv_cmds)

        priv_cmds.clear()
        rest = hn.restore_network_snapshot(snap)
        assert rest["all_restored"] is True
        assert any(f"net.ipv6.conf.usb0.disable_ipv6={orig_disable_ipv6}" in " ".join(c) for c in priv_cmds)


# ---------------------------------------------------------------------------
# P2-9: Wi-Fi repeater hardening (random AP key, umask 027, non-zero lock fail)
# ---------------------------------------------------------------------------


def test_repeater_rpcd_generates_random_ap_key_without_hardcoded_default() -> None:
    rpcd = (ASSETS_DIR / "openwrt-patch" / "wifi-repeater" / "f50pro-repeater.rpcd").read_text(encoding="utf-8")
    assert "openwrt1234" not in rpcd
    assert "/dev/urandom" in rpcd

    node = shutil.which("node")
    if node:
        start = rpcd.index("function generate_random_ap_key(")
        end = rpcd.index("\n}\n", start) + 3
        fn_src = rpcd[start:end]
        bad_start = rpcd.index("function has_ctrl(")
        bad_end = rpcd.index("function valid_channel(", bad_start)
        helper_src = rpcd[bad_start:bad_end]
        js_harness = (
            "const crypto = require('crypto');\n"
            "const fs = { open: () => ({ read: (n) => crypto.randomBytes(n), close: () => {} }) };\n"
            "const length = s => (typeof s === 'string' ? Buffer.byteLength(s) : s.length);\n"
            "const ord = (s, i) => (Buffer.isBuffer(s) ? s[i] : Buffer.from(s)[i]) ?? null;\n"
            "const substr = (s, i, n) => s.slice(i, i + n);\n"
            + helper_src
            + fn_src
            + "const a = generate_random_ap_key();\n"
            "const b = generate_random_ap_key();\n"
            "if (!a || !b || a === b || a.length < 12 || bad_key(a) || bad_key(b)) throw Error('bad key: ' + a + ' ' + b);\n"
            "console.log(JSON.stringify([a, b]));\n"
        )
        res = subprocess.run([node, "-e", js_harness], capture_output=True, text=True, timeout=20, check=True)
        keys = json.loads(res.stdout)
        assert len(keys) == 2 and keys[0] != keys[1] and len(keys[0]) >= 12


@pytest.mark.parametrize("subcmd", ["ensure_ap", "fallback_ap"])
def test_repeater_sh_umask_027_and_nonzero_on_lock_failure(tmp_path: Path, subcmd: str) -> None:
    sh_path = ASSETS_DIR / "openwrt-patch" / "wifi-repeater" / "f50pro-wifi-repeater.sh"
    sh_txt = sh_path.read_text(encoding="utf-8")
    assert "umask 027" in sh_txt

    shell = _find_posix_sh()
    if not shell:
        pytest.skip("POSIX sh not available")
    before, case, after = sh_txt.replace("/tmp/f50pro-repeater.lock", "./lock").partition('case "$' + '{1:-}" in')
    assert case
    script = (
        before
        + "\nmkdir lock\nmkdir lock/owner.$$\nsleep() { :; }\nfind_iface_by_mode() { echo entered >> calls; }\n"
        + f"set -- {subcmd}\n"
        + case
        + after
    )
    res = subprocess.run([shell, "-s"], input=script, text=True, cwd=tmp_path, capture_output=True, timeout=30)
    assert res.returncode != 0, f"{subcmd} must return non-zero when acquire_lock fails"
    assert not (tmp_path / "calls").exists()


# ---------------------------------------------------------------------------
# P2-16: Mirror URL strict validation & zero-echo across all 3 call sites
# ---------------------------------------------------------------------------

CANARY = "canary_secret_val_91827"

VALID_MIRRORS = [
    ("https://ghfast.top", "https://ghfast.top/"),
    ("https://ghfast.top/", "https://ghfast.top/"),
    ("https://gh-proxy.com/prefix", "https://gh-proxy.com/prefix/"),
    ("https://mirror.example:8443/sub/", "https://mirror.example:8443/sub/"),
]

SHARED_INVALID_MIRRORS = [
    f"http://{CANARY}.example/",
    "https://",
    f"https:///{CANARY}",
    f"https://:443/{CANARY}",
    f"https://user:{CANARY}@ghfast.top/",
    f"https://:{CANARY}@ghfast.top/",
    f"https://{CANARY}@ghfast.top/",
    f"https://ghfast.top/?token={CANARY}",
    f"https://ghfast.top/#{CANARY}",
    f"https://ghfast.top:{CANARY}/",
    f"https://ghfast.top:99999/{CANARY}",
    f"https://[bad-ipv6/{CANARY}",
]

WHITESPACE_INVALID_MIRRORS = [
    f"https://ghfast.top/a {CANARY}",
    f"https://ghfast.top/\t{CANARY}",
    f"https://ghfast.top/\n{CANARY}",
    f"https://ghfast.top/\x00{CANARY}",
]


def test_mirror_url_validation_shared_vectors_and_no_echo(monkeypatch: pytest.MonkeyPatch) -> None:
    dev_upd = _load_device_updater()
    sample_gh = "https://github.com/tanjiu90/f50pro-dualboot-kit/releases/download/v1.4.1/a.zip"

    for raw, norm in VALID_MIRRORS:
        assert gu.normalize_mirror_prefix(raw) == norm
        assert dev_upd._normalize_mirror_prefix(raw) == norm
        monkeypatch.setenv("F50PRO_GITHUB_MIRROR", raw)
        assert fa._build_download_urls(sample_gh) == [f"{norm}{sample_gh}", sample_gh]

    for bad in SHARED_INVALID_MIRRORS:
        with pytest.raises(ValueError) as e_gui:
            gu.normalize_mirror_prefix(bad)
        assert CANARY not in str(e_gui.value), f"gui_updater leaked rejected mirror: {e_gui.value}"

        with pytest.raises(ValueError) as e_dev:
            dev_upd._normalize_mirror_prefix(bad)
        assert CANARY not in str(e_dev.value), f"device updater leaked rejected mirror: {e_dev.value}"

        monkeypatch.setenv("F50PRO_GITHUB_MIRROR", bad)
        with pytest.raises(ValueError) as e_fa:
            fa._build_download_urls(sample_gh)
        assert CANARY not in str(e_fa.value), f"fetch_assets leaked rejected mirror: {e_fa.value}"

    for bad_ws in WHITESPACE_INVALID_MIRRORS:
        with pytest.raises(ValueError) as e_gui:
            gu.normalize_mirror_prefix(bad_ws)
        assert CANARY not in str(e_gui.value)

        with pytest.raises(ValueError) as e_dev:
            dev_upd._normalize_mirror_prefix(bad_ws)
        assert CANARY not in str(e_dev.value)


# ---------------------------------------------------------------------------
# P2-18 & S-2: bootstrap.sh >= 3.11.4, bootstrap.ps1 try-wrapped Get-Item,
# shared requirements-host.txt, and CI fix/** trigger
# ---------------------------------------------------------------------------


def _write_fake_python(path: Path, version_tuple: tuple[int, int, int], marker_file: Path | None = None) -> None:
    real_py = Path(sys.executable).as_posix()
    maj, min_, mic = version_tuple
    marker_line = f'echo "RUN:$*" >> "{marker_file.as_posix()}"\n' if marker_file else ""
    body = (
        "#!/bin/sh\n"
        f"{marker_line}"
        'if [ "$1" = "-c" ]; then\n'
        f'  exec "{real_py}" -B -c "import sys; from collections import namedtuple; '
        f'V = namedtuple(\'v\', \'major minor micro releaselevel serial\'); '
        f'sys.version_info = V({maj}, {min_}, {mic}, \'final\', 0); exec(sys.argv[1])" "$2"\n'
        "fi\n"
        'if [ "$1" = "-m" ] && [ "$2" = "pip" ]; then\n'
        "  exit 0\n"
        "fi\n"
        "exit 0\n"
    )
    path.write_bytes(body.encode("utf-8"))
    if os.name != "nt":
        path.chmod(0o755)


def test_bootstrap_sh_enforces_python_3_11_4_on_system_and_existing_venv(tmp_path: Path) -> None:
    bash = _find_posix_bash()
    if not bash:
        pytest.skip("bash not available")

    fake_root = tmp_path / "repo"
    (fake_root / "scripts").mkdir(parents=True)
    shutil.copy2(REPO_ROOT / "scripts" / "bootstrap.sh", fake_root / "scripts" / "bootstrap.sh")
    (fake_root / "scripts" / "fetch_assets.py").write_text("print('OK')\n", encoding="utf-8")
    (fake_root / "requirements-host.txt").write_text("paramiko==5.1.0\npyserial==3.5\npytest==9.2.0\n", encoding="utf-8")

    # 1. System python3 = 3.11.3 -> rejected
    bin_3113 = tmp_path / "bin_3113"
    bin_3113.mkdir()
    _write_fake_python(bin_3113 / "python3", (3, 11, 3))
    env_3113 = os.environ.copy()
    env_3113["PATH"] = f"{bin_3113}{os.pathsep}{env_3113.get('PATH', '')}"
    r_bad = subprocess.run(
        [bash, str(fake_root / "scripts" / "bootstrap.sh"), "--list-packs"],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        env=env_3113,
        timeout=30,
    )
    assert r_bad.returncode != 0
    assert "3.11.4" in (r_bad.stderr + r_bad.stdout)

    # 2. System python3 = 3.11.4 -> accepted
    bin_3114 = tmp_path / "bin_3114"
    bin_3114.mkdir()
    _write_fake_python(bin_3114 / "python3", (3, 11, 4))
    env_3114 = os.environ.copy()
    env_3114["PATH"] = f"{bin_3114}{os.pathsep}{env_3114.get('PATH', '')}"
    r_ok = subprocess.run(
        [bash, str(fake_root / "scripts" / "bootstrap.sh"), "--list-packs"],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        env=env_3114,
        timeout=30,
    )
    assert r_ok.returncode == 0, r_ok.stderr

    # 3. System python3 = 3.11.4, but pre-existing .venv/bin/python = 3.11.3 -> rejected
    venv_bin = fake_root / ".venv" / "bin"
    venv_bin.mkdir(parents=True)
    _write_fake_python(venv_bin / "python", (3, 11, 3))
    r_venv_bad = subprocess.run(
        [bash, str(fake_root / "scripts" / "bootstrap.sh"), "--profile", "none"],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        env=env_3114,
        timeout=30,
    )
    assert r_venv_bad.returncode != 0
    assert "3.11.4" in (r_venv_bad.stderr + r_venv_bad.stdout)

    # 4. System python3 = 3.11.4 AND pre-existing .venv/bin/python = 3.11.4 -> accepted
    marker = tmp_path / "venv_calls.log"
    _write_fake_python(venv_bin / "python", (3, 11, 4), marker_file=marker)
    r_venv_ok = subprocess.run(
        [bash, str(fake_root / "scripts" / "bootstrap.sh"), "--profile", "none"],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        env=env_3114,
        timeout=30,
    )
    assert r_venv_ok.returncode == 0, r_venv_ok.stderr
    assert "fetch_assets.py" in marker.read_text(encoding="utf-8")


def test_bootstrap_ps1_try_wraps_get_item_and_uses_shared_pinned_requirements() -> None:
    req_path = REPO_ROOT / "requirements-host.txt"
    assert req_path.is_file(), "Shared pinned requirements-host.txt is missing"
    req_lines = [
        ln.strip()
        for ln in req_path.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    build_yml = (REPO_ROOT / ".github" / "workflows" / "build-windows-gui.yml").read_text(encoding="utf-8")
    for pkg in ("paramiko", "pyserial", "pytest"):
        m_build = re.search(rf"\b{pkg}==([0-9][0-9A-Za-z._-]*)", build_yml)
        assert m_build, f"{pkg} pin missing in build-windows-gui.yml"
        assert f"{pkg}=={m_build.group(1)}" in req_lines
    # Do not pin Termux system crypto libraries directly in requirements-host.txt.
    req_low = "\n".join(req_lines).lower()
    for sys_crypto in ("cryptography==", "bcrypt==", "pynacl=="):
        assert sys_crypto not in req_low

    ps1 = (REPO_ROOT / "scripts" / "bootstrap.ps1").read_text(encoding="utf-8")
    m_loop = re.search(r"foreach \(\$candidate in .*?\n(.*?)catch \{ continue \}", ps1, re.S)
    assert m_loop, "Candidate lookup loop not found in bootstrap.ps1"
    body = m_loop.group(1)
    assert "try {" in body
    assert body.index("try {") < body.index("Get-Item -LiteralPath $candidate.Source")
    assert "(3, 11, 4)" in ps1
    assert "requirements-host.txt" in ps1

    sh_txt = (REPO_ROOT / "scripts" / "bootstrap.sh").read_text(encoding="utf-8")
    assert "requirements-host.txt" in sh_txt

    ci_yml = (REPO_ROOT / ".github" / "workflows" / "ci-host-tests.yml").read_text(encoding="utf-8")
    assert "-r requirements-host.txt" in ci_yml
    assert "fix/**" in ci_yml


# ---------------------------------------------------------------------------
# S-1, SP-3, SP-6: Documentation alignment & policy completeness
# ---------------------------------------------------------------------------


def test_agents_and_gemini_policy_strictly_identical_and_complete() -> None:
    agents = (REPO_ROOT / "AGENTS.md").read_text(encoding="utf-8").replace("\r\n", "\n")
    gemini = (REPO_ROOT / "GEMINI.md").read_text(encoding="utf-8").replace("\r\n", "\n")
    assert agents == gemini, "GEMINI.md body must match AGENTS.md strictly"
    for required in (
        "docs/releases/<发布编号>/review.md",
        "backups/<发布编号>/",
        "docs/backup-records.md",
        "SHA-256",
        "48 小时",
        "回滚",
    ):
        assert required in agents, f"AGENTS.md missing required policy item: {required}"


def test_recovery_doc_restores_scenario_a_method_1_after_safety_premise() -> None:
    doc = (REPO_ROOT / "docs" / "recovery-and-safety.md").read_text(encoding="utf-8")
    scen_a = doc[doc.index("### 场景 A") : doc.index("### 场景 B")]
    idx_premise = scen_a.index("两种方法都要求安卓启动分区完整")
    idx_m1 = scen_a.index("方法 1")
    idx_m2 = scen_a.index("方法 2")
    assert idx_premise < idx_m1 < idx_m2
    m1_block = scen_a[idx_m1:idx_m2]
    assert "OpenWrt 正常运行" in m1_block
    assert "5 秒" in m1_block
    assert "/opt/mu300/bin/mu300-next-boot android && reboot" in m1_block


def test_docs_issue_tracker_readme_and_beginner_guide_alignment() -> None:
    tracker = (REPO_ROOT / "docs" / "issue-tracker.md").read_text(encoding="utf-8")
    m_12 = re.search(r"^\|\s*KIT-ADDON-12\s*\|.*$", tracker, re.M)
    assert m_12, "KIT-ADDON-12 row missing in docs/issue-tracker.md"
    assert "仅通过实机预检" in m_12.group(0)
    assert "待②复核" in m_12.group(0)
    assert "tests/test_addon_probe_stdin.py" in tracker
    assert "ufi-ttyd-login.sh" in tracker and "P2-10" in tracker

    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    for token in ("scripts/optional_addons.py", "docs/optional-addons.md", "kit.py addons"):
        assert token in readme, f"README.md missing optional add-on reference: {token}"
    assert "UNVERIFIED" in readme

    guide = (REPO_ROOT / "docs" / "beginner-guide.md").read_text(encoding="utf-8")
    assert "上游同源" in guide and "UNVERIFIED" in guide
