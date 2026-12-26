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
