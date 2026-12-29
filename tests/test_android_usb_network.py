"""Android USB network selection. Run Android shell logic only against fake properties."""

from pathlib import Path
import shutil
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "assets/android-scripts"
SH = shutil.which("sh") or str(Path(shutil.which("git")).parents[1] / "bin" / "sh.exe")


@pytest.mark.parametrize("compiled,choice,refuse,want", [
    ("charging,adb", "on", False, "rndis,adb"),
    ("rndis,adb", "off", False, "charging,adb"),
    ("rndis,adb", None, False, "rndis,adb"),
    ("rndis,adb", None, True, "charging,adb"),
    ("charging,adb", "rndis,diag,adb", False, "charging,adb"),
    ("rndis,serial_smd,diag,adb", None, False, "rndis,serial_smd,diag,adb"),
])
def test_android_boot_honours_saved_rndis(tmp_path, compiled, choice, refuse, want):
    template = (SCRIPTS / "overlay-onboot.sh.tpl").read_text(encoding="utf-8")
    boot = template[template.index('TARGET_USB='):template.index('touch /dev/.f50pro-usb-root-ready')]
    boot = boot.replace('__USB_MODE__', compiled).replace('/data/adb/', './')
    if choice is not None:
        (tmp_path / "f50pro-usb-net.conf").write_text(choice + "\n", encoding="ascii")
    result = subprocess.run(
        [SH, "-s", "--", str(int(refuse))], cwd=tmp_path, text=True, capture_output=True, timeout=8,
        input="""set -eu
refuse=$1
setprop() {
    case "$1" in
        sys.usb.config) if [ "$refuse/$2" != "1/rndis,adb" ]; then state=$2; fi;;
        persist.sys.usb.config) persist=$2;;
    esac
}
getprop() { echo "$state"; }
start() { :; }
sleep() { :; }
""" + boot + 'echo "$persist $state"\n',
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == f"{want} {want}"



def test_gui_usb_mode_preview_and_execute_must_match(monkeypatch, tmp_path):
    from test_gui_flasher import _run_gui_hook
    from gui import flasher_app as fa

    def hook(app):
        def mode():
            return app._snapshot_config(strict=False)["android_usb_mode"]

        assert app.profile_var.get() == "3-dual-full"
        assert not app.android_usb_var.get()
        assert mode() == "charging,adb"
        assert fa._android_usb_args(app._snapshot_config(strict=False)) == ["--usb-mode", "charging,adb"]
        app.profile_var.set("1-android-ufi")
        assert mode() == "rndis,serial_smd,diag,adb"
        app.profile_var.set("3-dual-full")
        assert mode() == "charging,adb"
        app.android_usb_check.invoke()
        assert mode() == "rndis,adb"
        assert "电脑可能使用 SIM 流量" in app.android_usb_hint.cget("text")
        app.profile_var.set("2-dual-stock-openwrt")
        assert mode() is None
        app.profile_var.set("3-dual-full")
        assert mode() == "rndis,adb"
        actions = []
        monkeypatch.setattr(app, "_action_android_usb", actions.append)
        for btn in app.android_usb_buttons.values():
            btn.invoke()
        assert actions == ["status", "on", "off"]
        old = app._snapshot_config(strict=False)
        assert fa._android_usb_args(old) == ["--usb-mode", "rndis,adb"]
        assert fa._android_usb_args(old, old) == fa._android_usb_args(old)
        app._approved_plan = {"example": True}
        app.android_usb_check.invoke()
        assert app._approved_plan is None
        assert mode() == "charging,adb"
        with pytest.raises(ValueError, match="重新预览"):
            fa._android_usb_args(app._snapshot_config(strict=False), old)
        app.profile_var.set("2-dual-stock-openwrt")
        assert app.android_usb_check.instate(["disabled"])
        assert mode() is None
        assert fa._android_usb_args(app._snapshot_config(strict=False)) == []
        app.profile_var.set("1-android-ufi")
        assert not app.android_usb_check.instate(["disabled"])
        assert mode() == "rndis,serial_smd,diag,adb"
        app.android_usb_var.set(True)
        assert mode() == "rndis,serial_smd,diag,adb"
        app.android_usb_check.invoke()
        assert mode() == "charging,adb"

    _run_gui_hook(monkeypatch, tmp_path, hook)



@pytest.mark.parametrize("mode,start,want", [
    ("on", "charging,adb", "rndis,adb"),
    ("off", "rndis,adb", "charging,adb"),
])
def test_usb_setting_and_legacy_boot(tmp_path, mode, start, want):
    assert run_switch(tmp_path, mode, start) == (0, want, want)
    pref = tmp_path / "f50pro-usb-net.conf"
    assert pref.read_text().strip() == mode
    # An unmodified legacy ramdisk will always reset both properties on boot.
    assert run_switch(tmp_path, "boot", start) == (0, want, want)


def fake_rndis(tmp_path, name="usb1"):
    gadget = tmp_path / "g1"
    (gadget / "functions/rndis.gs4").mkdir(parents=True, exist_ok=True)
    (gadget / "functions/rndis.gs4/ifname").write_text(name + "\n")
    (gadget / "configs/b.1").mkdir(parents=True, exist_ok=True)
    (gadget / "configs/b.1/f1").touch()
    (tmp_path / "net/br0/bridge").mkdir(parents=True, exist_ok=True)
    (tmp_path / "net/br0/brif").mkdir(exist_ok=True)
    for interface in ("usb0", "usb1"):
        nic = tmp_path / "net" / interface
        nic.mkdir(exist_ok=True)
        if not (nic / "flags").exists():
            (nic / "flags").write_text("0x1002\n")
        (nic / "ifindex").write_text("42\n" if interface == "usb0" else "45\n")


NETWORK = """
readlink() {
    case "$1" in
        ./g1/configs/b.1/f1) echo ../../../../usb_gadget/g1/functions/rndis.gs4;;
        *) return 1;;
    esac
}
ip() {
    case "$*" in
        "-o -4 addr show dev usb"?) return 0;;
        "link set dev usb"?*) echo "$*" >> operations;;
        *) return 1;;
    esac
    case "$5" in
        up) echo 0x1003 > "net/$4/flags";;
        down) echo 0x1002 > "net/$4/flags";;
        master) [ "$6" = br0 ] && [ ! -e reject ] || return 1
                touch "net/$4/master" "net/br0/brif/$4";;
        nomaster) rm -f "net/$4/master" "net/br0/brif/$4";;
        *) return 1;;
    esac
}
"""


def mock_paths(source):
    return (source.replace("/data/adb/", "./").replace("/dev/.f50pro-", "./.f50pro-")
            .replace("/config/usb_gadget/g1", "./g1").replace("/sys/class/net", "./net"))


def test_enumerated_rndis_needs_real_port_up_and_attached_before_success(tmp_path):
    assert run_switch(tmp_path, "on", "rndis,adb") == (0, "rndis,adb", "rndis,adb")
    assert (tmp_path / "net/br0/brif/usb1").exists()
    assert (tmp_path / "net/usb1/flags").read_text().strip() == "0x1003"
    assert not (tmp_path / "net/br0/brif/usb0").exists()
    assert (tmp_path / "net/usb0/flags").read_text().strip() == "0x1002"
    operations = (tmp_path / "operations").read_text()
    assert run_switch(tmp_path, "on", "rndis,adb") == (0, "rndis,adb", "rndis,adb")
    assert (tmp_path / "operations").read_text() == operations


def test_earlier_boot_image_with_usb_preference_still_repairs_the_bridge(tmp_path):
    (tmp_path / ".f50pro-usb-net-aware").touch()
    (tmp_path / "f50pro-usb-net.conf").write_text("on\n")
    assert run_switch(tmp_path, "boot", "rndis,adb", name="usb0") == (0, "rndis,adb", "rndis,adb")
    assert (tmp_path / "net/br0/brif/usb0").exists()
    assert not (tmp_path / "net/br0/brif/usb1").exists()


@pytest.mark.parametrize("mode", ["rndis,adb", "rndis,serial_smd,diag,adb", "charging,adb"])
def test_rendered_boot_connects_only_the_selected_usb_network(tmp_path, mode):
    import build_images
    fake_rndis(tmp_path)
    rendered = build_images._render_template(SCRIPTS / "overlay-onboot.sh.tpl", {
        "__USB_MODE__": mode, "__ANDROID_SLOT_SUFFIX__": "_b",
    }).decode()
    # Run the actual USB portion, excluding Magisk startup and access policy.
    block = rendered[rendered.index("TARGET_USB="):rendered.index('echo "usb_adb_requested=')]
    result = subprocess.run([SH, "-s"], input=NETWORK + """
set -eu
setprop() { if [ "$1" = sys.usb.config ]; then state=$2; fi; }
getprop() { if [ "$1" = sys.boot_completed ]; then echo 1; else echo "$state"; fi; }
start() { :; }
sleep() { :; }
""" + mock_paths(block) + "\nwait\n", cwd=tmp_path, text=True, capture_output=True, timeout=8)
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "net/br0/brif/usb1").exists() == mode.startswith("rndis,")
    assert not (tmp_path / "net/br0/brif/usb0").exists()


@pytest.mark.parametrize("problem", ["reject", "other_master", "unknown_port"])
def test_failed_rndis_attachment_preserves_previous_preference_and_adb(tmp_path, problem):
    fake_rndis(tmp_path)
    (tmp_path / "f50pro-usb-net.conf").write_text("off\n")
    if problem == "reject":
        (tmp_path / "reject").touch()
    if problem == "other_master":
        (tmp_path / "net/usb1/master").touch()
    rc, persist, state = run_switch(tmp_path, "on", "charging,adb", name="wlan0" if problem == "unknown_port" else "usb1")
    assert rc != 0
    assert persist == state == "charging,adb"
    assert (tmp_path / "f50pro-usb-net.conf").read_text().strip() == "off"
    assert (tmp_path / "net/usb1/flags").read_text().strip() == "0x1002"
    assert not (tmp_path / "net/br0/brif/usb1").exists()
    if problem != "reject":
        assert not (tmp_path / "operations").exists()


def run_switch(tmp_path, mode, initial, fail=False, name="usb1"):
    fake_rndis(tmp_path, name)
    hook = (SCRIPTS / "99-f50pro-usb-net.sh").read_text(encoding="utf-8")
    mock = """set -eu
start() { :; }
sleep() { :; }
getprop() {
    case "$1" in
        persist.sys.usb.config) echo "$persist";;
        sys.usb.config) echo "$cfg";;
        sys.usb.state) echo "$state";;
        sys.boot_completed) echo 1;;
    esac
}
setprop() {
    case "$1" in
        persist.sys.usb.config) persist=$2;;
        sys.usb.config) cfg=$2; if [ "$fail/$cfg" != 1/rndis,adb ]; then state=$cfg; fi;;
        *) exit 91;;
    esac
    echo "$persist $state" > last
}
"""
    (tmp_path / "last").write_text(initial + " " + initial)
    (tmp_path / ".f50pro-usb-root-ready").touch()
    source = mock_paths(hook)
    run = subprocess.run(
        [SH, "-s", "--", mode, initial, str(int(fail))], cwd=tmp_path,
        input=mock + NETWORK + 'persist=$2; cfg=$2; state=$2; fail=$3; set -- "$1"\n'
        + source,
        capture_output=True, timeout=10, text=True,
    )
    assert not run.stderr, run.stderr
    assert not (tmp_path / ".f50pro-usb-net-switch").exists()
    persist, state = (tmp_path / "last").read_text().strip().split()
    return run.returncode, persist, state


def test_failed_switch_restores_previous_choice_and_live_adb(tmp_path):
    pref = tmp_path / "f50pro-usb-net.conf"
    pref.write_text("off\n")
    rc, persist, state = run_switch(tmp_path, "on", "charging,adb", fail=True)
    assert rc != 0
    assert state == persist == "charging,adb"
    assert pref.read_text().strip() == "off"



@pytest.fixture
def adb_target(monkeypatch):
    import android_usb as usb

    calls = []
    device = {"identity": "MU3356|ums9632_1h10|1", "status": "off|charging,adb|charging,adb|charging,adb|idle|off"}

    def adb(exe, args, *, payload=None):
        calls.append(args)
        if args == ["-d", "get-serialno"]:
            return "usb-fixture"
        assert args[:3] == ["-s", "usb-fixture", "shell"]
        if args[3] == usb.IDENTITY:
            return device["identity"]
        assert args[3] == "-T"
        if "setsid " in args[-1]:
            assert payload == (SCRIPTS / usb._HOOK).read_bytes().replace(b"\r\n", b"\n")
            return "scheduled"
        return device["status"]

    monkeypatch.setattr(usb, "_verified_adb", lambda *_: Path("fake"))
    monkeypatch.setattr(usb, "_adb_once", adb)
    monkeypatch.setattr(usb, "resolve_android_su_bin", lambda *a, **kw: "/debug_ramdisk/su")
    monkeypatch.setattr(usb.time, "sleep", lambda *_: None)
    return usb, device, calls


@pytest.mark.parametrize("identity", ["MU3353|ums9632|1", "MU5353|ums9632|1", "MU3356|other|1", "MU3356|ums9632|0"])
def test_reject_foreign_or_unready_before_root(adb_target, identity):
    usb, device, calls = adb_target
    device["identity"] = identity
    with pytest.raises(RuntimeError):
        usb.configure("on", Path("."), execute=True)
    assert len(calls) == 2 and calls[-1][-1] == usb.IDENTITY


def test_status_is_read_only_and_change_requires_confirmation(adb_target):
    usb, device, calls = adb_target
    with pytest.raises(ValueError):
        usb.configure("on", Path("."))
    assert not calls
    assert usb.configure("status", Path("."))["enabled"] is False
    assert all("setsid " not in c[-1] and "setprop " not in c[-1] for c in calls)


def test_usb_switch_waits_for_config_and_state_readback(adb_target):
    usb, device, calls = adb_target
    device["status"] = "on|rndis,adb|rndis,adb|charging,adb|idle|off"
    with pytest.raises(RuntimeError, match="核验"):
        usb.configure("on", Path("."), execute=True)
    assert sum("setsid " in c[-1] for c in calls) == 1
    device["status"] = "on|rndis,adb|rndis,adb|rndis,adb|idle|ready"
    assert usb.configure("on", Path("."), execute=True)["enabled"] is True


def test_usb_switch_rejects_missing_lan_even_if_properties_match(adb_target):
    usb, device, calls = adb_target
    device["status"] = "on|rndis,adb|rndis,adb|rndis,adb|idle|detached"
    assert usb.configure("status", Path("."))["lan_ready"] is False
    assert all("ip link set" not in c[-1] for c in calls)
    with pytest.raises(RuntimeError, match="网桥"):
        usb.configure("on", Path("."), execute=True)
    assert sum("setsid " in c[-1] for c in calls) == 1


def test_installer_replaces_only_the_known_legacy_hook(tmp_path, monkeypatch):
    import android_usb as usb
    import hashlib

    service = tmp_path / "service.d"
    service.mkdir()
    hook = service / usb._HOOK
    old = b"known old fixture\n"
    hook.write_bytes(old)
    monkeypatch.setattr(usb, "_PREVIOUS_HOOK_SHA256", hashlib.sha256(old).hexdigest())
    installer, data = usb._install("on")
    (tmp_path / "upgrade.sh").write_text("setsid() { :; }\n" + mock_paths(installer), newline="\n")
    def install(content):
        return subprocess.run([SH, "upgrade.sh"], input=content, cwd=tmp_path, capture_output=True, timeout=8)

    assert install(data + b"bad").returncode != 0
    assert hook.read_bytes() == old
    assert install(data).stdout.strip() == b"scheduled"
    assert hook.read_bytes() == data



def test_verified_installer_rejects_corruption_or_conflicting_file(tmp_path):
    import android_usb as usb

    service = tmp_path / "service.d"
    service.mkdir()
    hook = service / usb._HOOK
    installer, data = usb._install("on")
    # No Android paths, no daemon launch and no USB access in the harness.
    script = installer.replace("/data/adb/", "./").replace("/dev/.f50pro-", "./.f50pro-")
    (tmp_path / "install.sh").write_text("setsid() { :; }\n" + script, newline="\n")
    def install(content):
        return subprocess.run([SH, "install.sh"], input=content, cwd=tmp_path, capture_output=True, timeout=8)

    assert install(data + b"bad").returncode != 0
    assert not hook.exists()
    assert install(data).stdout.strip() == b"scheduled"
    assert hook.read_bytes() == data
    hook.write_bytes(b"unrelated\n")
    assert install(data).returncode != 0
    assert hook.read_bytes() == b"unrelated\n"


def test_cli_on_off_and_status_are_explicit(monkeypatch, tmp_path):
    import android_usb as usb
    import kit

    seen = []
    monkeypatch.setattr(usb, "configure", lambda action, tools, execute: seen.append((action, execute)) or {})
    for action in ("status", "on", "off"):
        flags = [] if action == "status" else ["--execute"]
        assert kit.main(["android-usb", action, "--tools-dir", str(tmp_path), *flags]) == 0
    assert seen == [("status", False), ("on", True), ("off", True)]


def test_legacy_guard_releases_user_selection(tmp_path):
    script = (SCRIPTS / "ufi-tools-daemon.sh.tpl").read_text(encoding="utf-8")
    logic = script[script.index("usb_isolated()"):script.index("if usb_isolated; then")]
    logic = logic.replace("/data/adb/", "./").replace("/dev/.f50pro-", "./.f50pro-")
    mock = """getprop() { echo "$persist"; }
persist=charging,adb
"""
    check = """
usb_isolated || exit 1
echo on > f50pro-usb-net.conf
if usb_isolated; then exit 2; fi
echo off > f50pro-usb-net.conf
persist=rndis,adb
if usb_isolated; then exit 3; fi
"""
    result = subprocess.run([SH, "-s"], cwd=tmp_path, text=True, input=mock + logic + check, timeout=8)
    assert result.returncode == 0


@pytest.mark.parametrize("profile,enabled,expected", [
    ("1-android-ufi", True, "rndis,serial_smd,diag,adb"),
    ("1-android-ufi", False, "charging,adb"),
    ("2-dual-stock-openwrt", True, None),
    ("3-dual-full", True, "rndis,adb"),
    ("3-dual-full", False, "charging,adb"),
])
def test_gui_mode_reaches_the_approved_boot_image(synthetic_env, tmp_path, profile, enabled, expected):
    import json
    import struct

    import kit
    from common import decompress_lz4_legacy, parse_newc_cpio
    from gui.flasher_app import _android_usb_args, _android_usb_mode

    session = tmp_path / "new"
    shutil.copytree(synthetic_env["backup_dir"], session / "backup")
    cfg = {"profile": profile, "android_usb_mode": _android_usb_mode(profile, enabled)}
    args = kit.build_parser().parse_args([
        "plan", "--profile", profile, "--work-dir", str(session),
        "--tools-dir", str(synthetic_env["tools_dir"]), "--adb-pubkey", str(synthetic_env["adb_pubkey"]),
        *_android_usb_args(cfg),
    ])
    report = kit.run_offline_plan(args)
    assert report["status"] == "DRY_RUN_READY"
    assert report["build"]["android_usb_mode"] == expected
    plan = json.loads(Path(report["build"]["flash_plan"]).read_bytes())
    if expected is None:
        assert not plan.get("magisk_runtime") and not plan.get("android_a_stage")
        assert not any(op["partition"] == "init_boot_a" for op in plan["operations"])
        return
    assert plan["magisk_runtime"]["usb_mode"] == expected
    if profile == "3-dual-full":
        init = plan["android_a_stage"]["init_boot_a"]
    else:
        init = next(op for op in plan["operations"] if op["partition"] == "init_boot_a")
    img = Path(init["file"]).read_bytes()
    size = struct.unpack_from("<I", img, 12)[0]
    entries = parse_newc_cpio(decompress_lz4_legacy(img[4096:4096 + size]))
    boot = next(e["data"] for e in entries if e["name"] == "overlay.d/sbin/f50pro-root-onboot.sh")
    assert f'TARGET_USB="{expected}"'.encode() in boot
    assert b"/data/adb/f50pro-usb-net.conf" in boot


def test_live_rndis_pid_disabled_never_reads_as_a_working_windows_adapter():
    from gui.diagnostics import parse_pnp_usb_devices
    import host_network as hn

    dev = r"USB\VID_19D2&PID_1373"
    nic = dev + r"&MI_00\test"
    rows = [
        {"PNPDeviceID": dev + r"\test", "Service": "usbccgp", "ConfigManagerErrorCode": 0},
        {"PNPDeviceID": nic, "Service": "usbrndis6", "ConfigManagerErrorCode": 22},
        {"PNPDeviceID": dev + r"&MI_02\test", "Service": "WINUSB", "ConfigManagerErrorCode": 0},
    ]
    live = parse_pnp_usb_devices(rows)
    assert live["state"] == "stock_android"
    assert live["error_codes"] == [22]
    assert any(i["code"] == "STOCK_RNDIS_DRIVER_ERROR" and "禁用" in i["message"] for i in live["issues"])
    assert not live["webui_usb_correlated"]
    assert hn._is_f50_usb_vid_pid("19d2", "1373")
    valid = {"pnp_id": nic, "name": "USB"}
    assert hn.select_target_usb_adapters([valid])["targets"] == []
    assert hn.select_target_usb_adapters([valid], zte_android_only=True)["targets"] == [valid]


@pytest.mark.parametrize("pid", ["13730", "1352", "1405", "1374"])
def test_only_exact_live_rndis_pid_is_newly_recognised(pid):
    from gui.diagnostics import parse_pnp_usb_devices
    import host_network as hn

    nic = f"USB\\VID_19D2&PID_{pid}&MI_00\\test"
    assert parse_pnp_usb_devices([{"PNPDeviceID": nic}])["state"] != "stock_android"
    assert not hn._is_f50_usb_vid_pid("19d2", pid)
    assert not hn.select_target_usb_adapters([{"pnp_id": nic, "name": "USB"}], zte_android_only=True)["targets"]


@pytest.mark.parametrize("problem,state", [(0, "present"), (22, "disabled"), (10, "error")])
def test_real_windows_adapter_state_requires_the_network_interface(problem, state):
    from gui.diagnostics import parse_pnp_usb_devices

    composite = {"PNPDeviceID": r"USB\VID_19D2&PID_1373\fixture", "Service": "usbccgp"}
    adb = {"PNPDeviceID": r"USB\VID_19D2&PID_1373&MI_02\fixture", "Service": "WINUSB"}
    assert parse_pnp_usb_devices([composite, adb])["android_rndis"] == "unknown"
    net = {"PNPDeviceID": r"USB\VID_19D2&PID_1373&MI_00\fixture",
           "Service": "usbrndis6", "ConfigManagerErrorCode": problem}
    info = parse_pnp_usb_devices([composite, net, adb])
    assert info["android_rndis"] == state
    assert not info["webui_usb_correlated"]
