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
    if "live" in stale:
        with pytest.raises(subprocess.CalledProcessError) as exc_info:
            run_shell(tmp_path, before + fake + case + after)
        assert exc_info.value.returncode != 0
        assert (tmp_path / "lock").is_dir()
        assert not (tmp_path / "calls").exists()
    else:
        run_shell(tmp_path, before + fake + case + after)
        assert not (tmp_path / "lock").exists()
        assert (tmp_path / "calls").read_text().strip() == "entered"


@pytest.mark.parametrize("case", [
    "short", "damaged", "foreign", "wrong_live", "bad_crc", "wrong_suffix", "cancel",
    "write_failure", "readback_failure", "valid_a", "valid_b", "valid_success", "changed_live",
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
    elif case == "changed_live":
        script += 'is_disarmed() { printf X | dd of="$MISC" bs=1 seek=2048 conv=notrunc 2>/dev/null; return 1; }\n'
    elif case == "write_failure":
        script += 'dd() { case "$1" in of=*) return 1 ;; *) command dd "$@" ;; esac; }\n'
    elif case == "readback_failure":
        script += 'sync() { printf X | dd of="$MISC" bs=1 seek=2048 conv=notrunc 2>/dev/null; }\n'
    output = run_shell(tmp_path, script + "(\n" + body + "\n) || echo stopped\n")
    if case == "cancel":
        assert not output and misc.read_bytes() == before
    elif case in ("readback_failure", "changed_live"):
        assert output == ["stopped"] and misc.read_bytes()[2048:2049] == b"X"
    elif case.startswith("valid"):
        assert output == ["reboot"]
        assert misc.read_bytes() == before[:2048] + expected + b"tail"
    else:
        assert misc.read_bytes() == before
        assert output == ["stopped"]


@pytest.mark.parametrize("slot", ["a", "b"])
@pytest.mark.parametrize("bad", ["disabled", "lower", "invalid_version", "invalid_slot_count", "verity", "no_fallback", "fallback_verity"])
def test_return_target_must_actually_boot_openwrt(tmp_path, slot, bad):
    import zlib
    import build_images as bi
    import provision_android as pa
    from common import build_slot_bcab_block, opposite_slot

    android = opposite_slot(slot)
    raw = bytearray(build_slot_bcab_block(slot))
    target, other = (12, 14) if slot == "a" else (14, 12)
    if bad == "disabled":
        raw[target], raw[other] = 15, 255
    elif bad == "lower":
        raw[target], raw[other] = 254, 255
    elif bad == "invalid_version":
        raw[8] = 0
    elif bad == "invalid_slot_count":
        raw[9] = 1
    elif bad == "no_fallback":
        raw[target] = 0x1F
    elif bad == "fallback_verity":
        raw[target], raw[other] = 0x1F, 0x9E
        raw[other + 1] |= 1
    else:
        raw[target + 1] |= 1
    data = bytes(raw[:28]) + zlib.crc32(raw[:28]).to_bytes(4, "little")
    (tmp_path / f"known-good-{slot}-bcab.bin").write_bytes(data)
    with pytest.raises(ValueError):
        pa._known_good_openwrt_bcab(tmp_path, slot)
    with pytest.raises(ValueError):
        pa._render_switch_script(android, data)
    with pytest.raises(ValueError):
        bi._render_return_script(android, "sample", data)


@pytest.mark.parametrize("slot", ["a", "b"])
def test_trial_cannot_be_built_from_corrupted_android_fallback(slot):
    import zlib
    from common import build_slot_bcab_block, build_trial_bcab, opposite_slot, parse_boot_control, preferred_slot

    raw = bytearray(build_slot_bcab_block(opposite_slot(slot)))
    raw[15 if slot == "a" else 13] |= 1
    block = bytes(raw[:28]) + zlib.crc32(raw[:28]).to_bytes(4, "little")
    assert preferred_slot(parse_boot_control(bytes(2048) + block)) is None
    with pytest.raises(ValueError, match="verity"):
        build_trial_bcab(block, slot)


@pytest.mark.parametrize("android,other", [("a", "b"), ("b", "a")])
@pytest.mark.parametrize("case", [
    "trial", "permanent", "dry", "short", "bad_target_crc", "replaced_target", "wrong_live",
    "bad_live_crc", "changed_live", "readback_failure", "write_failure", "unreadable_boot",
    "stock", "stock_decrement", "stock_success", "unapproved_stock", "sync_failure", "changed_source", "already_selected",
    "retry_selected", "retry_changed",
])
def test_manual_switch_regular_files(tmp_path, case, android, other):
    from common import build_android_trial_bcab_with_openwrt_fallback, build_slot_bcab_block, build_trial_bcab

    expected = build_trial_bcab(build_slot_bcab_block(android), other, tries=6)
    live = build_android_trial_bcab_with_openwrt_fallback(android, other, tries=2)
    if case == "permanent":
        live = build_slot_bcab_block(android)
    stock = None
    if case in ("already_selected", "retry_selected"):
        live = expected
    if case in ("stock", "stock_decrement", "stock_success", "unapproved_stock"):
        import zlib

        raw = bytearray(build_slot_bcab_block(android))
        raw[11] = 1  # a reserved byte specific to this synthetic backup
        active = 12 if android == "a" else 14
        if case == "stock_success":
            raw[active] = 0x2F
        if case != "unapproved_stock":
            stock = bytes(raw[:28]) + zlib.crc32(raw[:28]).to_bytes(4, "little")
        if case in ("stock_decrement", "stock_success"):
            raw[active] = 0xEF
        live = bytes(raw[:28]) + zlib.crc32(raw[:28]).to_bytes(4, "little")
    if case == "wrong_live":
        live = build_slot_bcab_block(other)
    if case == "bad_live_crc":
        live = live[:-1] + bytes([live[-1] ^ 1])
    saved = {"short": expected[:16], "bad_target_crc": expected[:-1] + bytes([expected[-1] ^ 1]),
             "replaced_target": build_slot_bcab_block(other)}.get(case, expected)
    (tmp_path / "known-good-b-bcab.bin").write_bytes(saved)
    (tmp_path / f"boot_{android}").write_bytes(b"" if case == "unreadable_boot" else b"ANDROID!stock".ljust(65536, b"A"))
    (tmp_path / f"boot_{other}").write_bytes(b"ANDROID!linux".ljust(65536, b"B"))
    misc = tmp_path / "misc"
    before = bytes(2048) + live + b"tail"
    misc.write_bytes(before)
    from provision_android import _render_switch_script

    source = _render_switch_script(android, expected, stock=stock)
    body = (source.replace("/dev/block/by-name/", "./").replace("/data/adb/", "./")
            .replace("/cache/", "./").replace("/sys/class/leds/", "./mock-leds/")
            .replace("-b ", "-f ").replace("exec /system/bin/reboot", "echo mock-reboot"))
    assert all(s not in body for s in ("/dev/block", "/data/adb/", "/sys/", "/cache/", "/system/bin/reboot"))
    setup = "getprop() { echo _" + android + "; }\nsync() { :; }\n"
    if case == "dry":
        setup += "set -- --dry-run\n"
    if case.startswith("retry_"):
        setup += "set -- --reboot-only\n"
    if case == "sync_failure":
        setup += "sync() { return 1; }\n"
    if case == "changed_source":
        setup += "sync() { printf X > known-good-b-bcab.bin; }\n"
    if case == "changed_live":
        setup += "sync() { printf X | dd of=./misc bs=1 seek=2048 conv=notrunc 2>/dev/null; }\n"
    if case == "readback_failure":
        setup += 'dd() { command dd "$@" || return 1; case " $* " in *" of=./misc "*) printf X | command dd of=./misc bs=1 seek=2048 conv=notrunc 2>/dev/null ;; esac; }\n'
    if case in ("write_failure", "already_selected", "retry_selected"):
        setup += 'dd() { case " $* " in *" of=./misc "*) return 1 ;; esac; command dd "$@"; }\n'
    output = run_shell(tmp_path, setup + "(\n" + body + "\n) || echo stopped\n")
    if case in ("trial", "permanent", "stock", "changed_source", "stock_decrement", "stock_success", "already_selected", "retry_selected"):
        assert output[-1] == "mock-reboot"
        assert misc.read_bytes() == before[:2048] + expected + b"tail"
    elif case == "dry":
        assert output[-1].startswith("DRY_RUN_OK") and misc.read_bytes() == before
    else:
        assert output[-1] == "stopped" and "mock-reboot" not in output
        if case == "changed_live":
            assert misc.read_bytes() == before[:2048] + b"X" + before[2049:]
        else:
            assert not (tmp_path / ".f50pro-switch-linux").exists()
            if case != "readback_failure":
                assert misc.read_bytes() == before


@pytest.mark.parametrize("profile", ["1-android-ufi", "3-dual-full"])
def test_previous_pinned_timer_needs_matching_receipts(monkeypatch, synthetic_env, tmp_path, profile):
    import build_images
    import flash_images
    from common import read_json, sha256_file
    from test_resume_compat import _record
    from test_rollback_old_plan import _flash

    render = build_images._render_return_script

    def previous(*args):
        return render(*args).replace(b'[ "$(block_hash)" = "$before" ] || exit 1\n', b"")

    with monkeypatch.context() as old:
        old.setattr(build_images, "_render_return_script", previous)
        path, _ = _flash(synthetic_env, tmp_path / "build", profile)
        digest = sha256_file(path)
    plan = read_json(path)
    with pytest.raises(ValueError, match="overlay script"):
        flash_images.validate_plan_safety(plan)
    with pytest.raises(ValueError):
        flash_images.validate_plan_safety(plan, recorded_plan=(path, digest))
    with monkeypatch.context() as old:
        old.setattr(build_images, "_render_return_script", previous)
        assert _record(synthetic_env, path.parent) == digest
    upgrade = flash_images.validate_plan_safety(plan, recorded_plan=(path, digest))
    assert upgrade is not None and bool(upgrade.digest) == (profile == "3-dual-full")


@pytest.mark.parametrize("status", ["stopped", "running", "denied", "no_marker"])
def test_resume_restarts_stopped_rollback_after_clearing_old_completion(tmp_path, status):
    import provision_android as pa

    # Simulate init's two start events: an old DONE token stopped the service
    # on this boot, leaving the volatile one-shot marker behind.
    arm = tmp_path / ".f50pro-return-timer-armed"
    done = tmp_path / "f50pro-android-test-complete"
    arm.touch()
    done.write_text("sample")
    command = pa._pause_return_timer_command(dual_boot=True)
    command = command.replace("/data/local/tmp/", "./").replace("/data/adb/", "./").replace("/dev/", "./")
    script = """
state=STATE
getprop() { [ "$1" = init.svc.f50pro_android_test_return ] && echo "$state"; }
setprop() {
    [ "$1 $2" = "ctl.start f50pro_android_test_return" ] || exit 2
    [ ! -e .f50pro-return-timer-armed ] && [ ! -e f50pro-android-test-complete ] || exit 3
    echo restart
    ACTION
}
sleep() { :; }
""".replace("STATE", "running" if status == "running" else "stopped").replace("ACTION", {
        "denied": "return 1",
        "no_marker": "state=running",
    }.get(status, "touch .f50pro-return-timer-armed; state=running"))
    result = run_shell(tmp_path, script + "(\n" + command + "\n) || echo refused\n")
    assert result == {"stopped": ["restart"], "running": []}.get(status, ["restart", "refused"])
    assert not done.exists() and (tmp_path / "f50pro-keep-android-test").exists()
    assert arm.exists() == (status in ("stopped", "running"))


@pytest.mark.parametrize("case", ["power_loss", "sync_failed", "changed", "staging_error"])
def test_permanent_rearm_invalidates_completion_before_trial_is_durable(tmp_path, monkeypatch, case):
    import provision_android as pa
    from common import build_android_trial_bcab_with_openwrt_fallback, build_slot_bcab_block

    old = build_slot_bcab_block("a", trial=False)
    trial = build_android_trial_bcab_with_openwrt_fallback("a", "b", tries=3)
    misc = tmp_path / "misc"
    misc.write_bytes(bytes(2048) + old + b"tail")
    done = tmp_path / "f50pro-android-test-complete"
    done.write_text("same-plan")
    monkeypatch.setattr(pa, "_android_read_misc_state", lambda *a, **kw: {"bcab": old})
    monkeypatch.setattr(pa, "_adb", lambda *a, **kw: "")

    def interrupt(adb, cmd, **kwargs):
        script = cmd.replace("/dev/block/by-name/misc", "./misc").replace("/data/local/tmp/", "./").replace("/data/adb/", "./")
        if case == "staging_error":
            (tmp_path / "f50pro-bcab.bin").write_bytes(old)
        sync = {
            "power_loss": 'if [ ! -f f50pro-android-test-complete ]; then echo cleared; fi',
            "sync_failed": "return 1",
            "changed": 'printf X | dd of=./misc bs=1 seek=2048 conv=notrunc 2>/dev/null',
            "staging_error": ":",
        }[case]
        output = run_shell(tmp_path, "sync() { " + sync + "; }\n(\n" + script + "\n) || echo refused\n")
        assert output == (["cleared", "cleared"] if case == "power_loss" else ["refused"])
        raise InterruptedError

    monkeypatch.setattr(pa, "_su", interrupt)
    with pytest.raises(InterruptedError):
        pa._android_write_bcab_verified(
            tmp_path / "adb", trial, serial=None, stage_file=tmp_path / "f50pro-bcab.bin",
            android_slot="a", openwrt_slot="b", label="rearm", plan_obj={"out_dir": str(tmp_path)},
            accept_permanent=True,
        )
    expected = {"power_loss": trial, "changed": b"X" + old[1:]}.get(case, old)
    assert misc.read_bytes() == bytes(2048) + expected + b"tail"
    assert done.exists() == (case == "staging_error")


@pytest.mark.parametrize("state", ["running", "stopped", "missing", "paused", "completed", "restarted"])
def test_second_boot_requires_a_live_unpaused_timer(tmp_path, state):
    import provision_android as pa

    if state != "missing":
        (tmp_path / ".f50pro-return-timer-armed").touch()
    if state == "completed":
        (tmp_path / "f50pro-android-test-complete").touch()
    if state == "paused":
        (tmp_path / "f50pro-keep-android-test").touch()
    (tmp_path / "boot_id").write_text("other" if state == "restarted" else "second")
    check = pa._require_return_timer_command("second").replace("/proc/sys/kernel/random/boot_id", "./boot_id")
    assert "ctl.start" not in check
    check = check.replace("/data/local/tmp/", "./").replace("/data/adb/", "./").replace("/dev/", "./")
    service = "stopped" if state == "stopped" else "running"
    script = 'getprop() { [ "$1" = init.svc.f50pro_android_test_return ] && echo ' + service + '; }\n'
    result = run_shell(tmp_path, script + "(\n" + check + "\ntouch accepted\n) || echo refused\n")
    assert result == ([] if state == "running" else ["refused"])
    assert (tmp_path / "accepted").exists() == (state == "running")
