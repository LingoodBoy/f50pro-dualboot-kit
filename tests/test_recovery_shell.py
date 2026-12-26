"""Run shipped shell logic with fake clocks and no device or network access."""
import os
from pathlib import Path
import shutil
import subprocess

import pytest

ASSETS = Path(__file__).resolve().parents[1] / "assets"


def run_shell(tmp_path, script):
    if os.name == "nt":
        git = shutil.which("git")
        shell = Path(git).parents[1] / "bin/bash.exe" if git else None
        if not shell or not shell.is_file():
            pytest.skip("Git Bash not installed")
    else:
        shell = "/bin/sh"
    return subprocess.run([str(shell), "-s"], input=script, text=True, cwd=tmp_path,
                          capture_output=True, timeout=45, check=True).stdout.splitlines()


@pytest.mark.parametrize("outcome", ["completed", "failed", "disconnected", "renewed"])
def test_rollback_paused_at_timeout_resumes_unless_completed(tmp_path, outcome):
    source = (ASSETS / "android-scripts/overlay-return-b.sh.tpl").read_text(encoding="utf8")
    # Stop before any block-device operations. Model an active provisioner at 480s.
    prefix, boundary, _ = source.partition("MISC=/dev/block/by-name/misc")
    assert boundary
    prefix = (prefix.replace("__ENABLE_RETURN_B_TIMER__", "1").replace("__ANDROID_SLOT_SUFFIX__", "_a")
              .replace("__ROLLBACK_TOKEN__", "sample").replace("/dev/", "./").replace("/data/local/tmp/", "./")
              .replace("/data/adb/", "./").replace("TASK_DIR=$" + "{0%/*}", "TASK_DIR=."))
    (tmp_path / "f50pro-known-good-b-bcab.bin").touch()
    script = """
getprop() { echo _a; }
touch f50pro-keep-android-test
ticks=0
sleep() {
    ticks=$((ticks+1))
    [ "$ticks" -lt 220 ] || exit 3
    ACTION
}
""".replace("ACTION", {
        "completed": "if [ $ticks = 2 ]; then rm -f f50pro-keep-android-test; echo sample > f50pro-android-test-complete; fi",
        "failed": "if [ $ticks = 2 ]; then rm -f f50pro-keep-android-test; fi",
        "disconnected": ":",
        "renewed": """if [ $ticks = 80 ]; then echo trial > .f50pro-provision-step; fi
                     if [ $ticks = 110 ]; then echo sample > f50pro-android-test-complete; fi""",
    }[outcome])
    result = run_shell(tmp_path, script + prefix + "echo rollback\n")
    assert result == ([] if outcome in ("completed", "renewed") else ["rollback"])


@pytest.mark.parametrize("stale", ["empty", "empty_pid", "dead_owner", "live", "legacy_live"])
def test_repeater_recovers_interrupted_lock_but_respects_live_owner(tmp_path, stale):
    source = (ASSETS / "openwrt-patch/wifi-repeater/f50pro-wifi-repeater.sh").read_text(encoding="utf8")
    source = source.replace("/tmp/f50pro-repeater.lock", "./lock")
    setup = {
        "empty": ":",
        "empty_pid": "touch lock/pid",
        "dead_owner": "mkdir lock/owner.99999999",
        "live": "mkdir lock/owner.$$",
        "legacy_live": "echo $$ >lock/pid",
    }
    # Use the real command dispatch, stopping at the first radio query.
    before, case, after = source.partition('case "$' + '{1:-}" in')
    assert case
    fake = """
mkdir lock
SETUP
sleep() { :; }
find_iface_by_mode() { echo entered >> calls; }
set -- ensure_ap
""".replace("SETUP", setup[stale])
    run_shell(tmp_path, before + fake + case + after)
    if "live" in stale:
        assert (tmp_path / "lock").is_dir()
        assert not (tmp_path / "calls").exists()
    else:
        assert not (tmp_path / "lock").exists()
        assert (tmp_path / "calls").read_text().strip() == "entered"


@pytest.mark.parametrize("case", [
    "short", "damaged", "foreign", "wrong_live", "bad_crc", "wrong_suffix", "cancel",
    "write_failure", "readback_failure", "valid_a", "valid_b", "valid_success",
])
def test_rollback_checks_both_blocks_before_writing_regular_file(tmp_path, case):
    from common import build_android_trial_bcab_with_openwrt_fallback, build_slot_bcab_block, build_trial_bcab
    import build_images as bi

    android, other = ("b", "a") if case == "valid_b" else ("a", "b")
    expected = build_trial_bcab(build_slot_bcab_block(android), other, tries=6)
    live = build_android_trial_bcab_with_openwrt_fallback(android, other, tries=2)
    if case in ("valid_success", "wrong_suffix"):
        import zlib

        block = bytearray(live)
        if case == "valid_success":
            block[12] = 0x8F
        else:
            block[:2] = b"_b"
        live = bytes(block[:28]) + zlib.crc32(block[:28]).to_bytes(4, "little")
    if case == "wrong_live":
        live = build_slot_bcab_block(android)
    if case == "bad_crc":
        live = live[:-1] + bytes([live[-1] ^ 1])
    saved = {"short": expected[:16], "damaged": expected[:12] + bytes(20),
             "foreign": build_slot_bcab_block(other)}.get(case, expected)
    (tmp_path / "f50pro-known-good-b-bcab.bin").write_bytes(saved)
    misc = tmp_path / "mock-misc"
    before = bytes(2048) + live + b"tail"
    misc.write_bytes(before)
    source = bi._render_return_script(android, "sample", expected).decode()
    _, boundary, body = source.partition("MISC=/dev/block/by-name/misc")
    assert boundary
    body = body.replace('[ -b "$MISC" ]', '[ -f "$MISC" ]').replace("/system/bin/", "")
    assert "/dev/block" not in body
    script = """
TASK_DIR=.
MISC=./mock-misc
is_disarmed() { return 1; }
sync() { :; }
reboot() { echo reboot; }
"""
    if case == "cancel":
        script += "is_disarmed() { return 0; }\n"
    elif case == "write_failure":
        script += 'dd() { case "$1" in of=*) return 1 ;; *) command dd "$@" ;; esac; }\n'
    elif case == "readback_failure":
        script += 'sync() { printf X | dd of="$MISC" bs=1 seek=2048 conv=notrunc 2>/dev/null; }\n'
    output = run_shell(tmp_path, script + "(\n" + body + "\n) || echo stopped\n")
    if case == "cancel":
        assert not output and misc.read_bytes() == before
    elif case == "readback_failure":
        assert output == ["stopped"] and misc.read_bytes()[2048:2049] == b"X"
    elif case.startswith("valid"):
        assert output == ["reboot"]
        assert misc.read_bytes() == before[:2048] + expected + b"tail"
    else:
        assert misc.read_bytes() == before
        assert output == ["stopped"]
