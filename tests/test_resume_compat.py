"""Only a completed flash may continue across Android return-timer template changes."""
from pathlib import Path

import pytest

import build_images
import flash_images as fi
import kit
import provision_android as pa
from common import read_json, sha256_bytes, sha256_file, write_json
from test_full_audit import _gui
from test_full_audit_core import _no_device
from test_full_audit_writes import PROFILE_1, FlashSession, _run_flash, android_stage
from test_interrupted_writes import PowerCut
from test_rollback_old_plan import PROFILE_3, Device, _flash
from test_review_v130 import _fake_android


def _legacy_script(android_slot, token, known_good):
    template = (Path(__file__).parent / "fixtures" / "return-timer-v141.txt").read_text(encoding="utf-8")
    return (template.replace("__ENABLE_RETURN_B_TIMER__", "1" if token else "0")
            .replace("__ANDROID_SLOT_SUFFIX__", "_" + android_slot)
            .replace("__ROLLBACK_TOKEN__", token).encode())


def _record(env, out):
    path = out / "flash_plan.json"
    _run_flash(path, FlashSession(Device(env["backup_dir"]), out))
    return sha256_file(path)


@pytest.mark.parametrize("profile", [PROFILE_1, PROFILE_3])
def test_old_preview_and_resume_keep_original_plan_and_receipts(monkeypatch, synthetic_env, tmp_path, profile):
    session = tmp_path / "s"
    out = session / "build"
    with monkeypatch.context() as old:
        old.setattr(build_images, "_render_return_script", _legacy_script)
        path, _ = _flash(synthetic_env, out, profile)
        sha = _record(synthetic_env, out)
    receipts = [out / "flash-run" / name for name in ("flash_state.json", "flash_result.json")]
    before = [p.read_bytes() for p in receipts]
    with pytest.raises(ValueError, match="overlay script"):
        fi.validate_plan_safety(read_json(path))
    done = _no_device(monkeypatch)
    argv = ["auto", "--profile", profile, "--work-dir", str(session), "--backup-dir", str(synthetic_env["backup_dir"]),
            "--tools-dir", str(synthetic_env["tools_dir"]), "--adb-pubkey", str(synthetic_env["adb_pubkey"]), "--reuse-backup"]
    monkeypatch.setattr(kit, "build_profile", lambda **kw: pytest.fail("rebuilt"))
    assert kit.main(argv) == 0
    report = read_json(session / "auto_dry_run_report.json")
    assert report["already_flashed"] and report["build"]["plan_sha256"] == sha
    monkeypatch.setattr(kit, "execute_flash", lambda *a, **kw: pytest.fail("flashed twice"))
    with pytest.raises(ValueError, match="--resume"):
        kit.main([*argv, "--expected-plan-sha256", sha, "--execute"])
    argv.extend(["--resume", "--expected-plan-sha256", sha, "--execute"])
    if profile == PROFILE_3:
        digest = report["flash"]["resume_init_boot_sha256"]
        assert len(digest) == 64 and digest != read_json(path)["android_a_stage"]["init_boot_a"]["sha256"]
        with pytest.raises(ValueError, match="init_boot"):
            kit.main([*argv, "--expected-resume-init-boot-sha256", "0" * 64])
        assert not done
        argv.extend(["--expected-resume-init-boot-sha256", digest])
        with monkeypatch.context() as capture:
            final = []
            capture.setattr(kit, "provision_android", lambda **kw: final.append(kw) or {"returned_to_openwrt": True})
            capture.setattr(kit, "verify_environment", lambda **kw: final.append(kw) or {"overall_status": "PASS"})
            assert kit.main([*argv, "--usb-net-mode", "rndis"]) == 0
            assert [kw["expected_usb_net_mode"] for kw in final] == ["rndis", "rndis"]
            assert not final[0]["usb_net_persist"]
            done.clear()
    assert kit.main(argv) == 0
    assert done == (["android"] if profile == PROFILE_1 else ["openwrt", "android"])
    current = read_json(session / "auto_execution_report.json")
    assert current["flash"]["resumed_from_verified_flash"] is True
    assert not any(op.startswith("brom_flash") for op in current["device_mutations"])
    assert current["device_mutated"] is True and current["device_rebooted"] is False
    assert sha256_file(path) == sha and [p.read_bytes() for p in receipts] == before
    if profile == PROFILE_3:
        # In v1.4.1 the OpenWrt success report did not carry the plan hash.
        plan = read_json(path)
        proof = {"verified": True, "unit_identity_sha256": plan["device_identity"]["unit_identity_sha256"]}
        settings = {"wifi_ssid": "SavedNetwork", "zonename": "Asia/Singapore", "timezone": "SGT-8"}
        receipt = out / "openwrt_provision_report.json"
        report = {"status": "OPENWRT_PROVISIONED", "device_identity_verified": proof, **settings}
        write_json(receipt, report)
        stage = plan["android_a_stage"]
        adb, su = _fake_android({**stage, "init_boot_a": {**stage["init_boot_a"], "sha256": digest}})
        monkeypatch.setattr(pa, "_adb", adb)
        monkeypatch.setattr(pa, "_su", su)
        monkeypatch.setattr(kit, "resolve_tool", lambda *a: out / "adb")
        monkeypatch.setattr(kit, "provision_android", lambda **kw: done.append("android") or {"returned_to_openwrt": True})
        applied = []

        def configure(**kw):
            done.append("openwrt")
            applied.append({k: kw[k] for k in settings})
            return {"status": "OPENWRT_PROVISIONED"}

        monkeypatch.setattr(kit, "provision_openwrt", configure)
        done.clear()
        with pytest.raises(ValueError, match="provision-android"):
            kit.main([*argv, "--stay-android"])
        assert not done
        assert kit.main(argv) == 0
        assert done == ["android", "openwrt"]
        assert applied == [settings]
        assert read_json(session / "auto_execution_report.json")["device_rebooted"] is True
        assert kit.main([*argv, "--wifi-ssid", "NewNetwork"]) == 0
        assert applied[-1] == {**settings, "wifi_ssid": "NewNetwork"}
        done.clear()
        for mode in ("auto", "preserve"):
            with pytest.raises(ValueError, match="--usb-net-persist"):
                kit.main([*argv, "--usb-net-mode", mode, "--usb-net-persist"])
        assert not done
        with monkeypatch.context() as back:
            back.setattr(kit, "_detect_completed_slot_stage", lambda *a, **kw: None)
            assert kit.main(argv) == 0
            assert applied[-1] == settings
            assert done == ["openwrt", "android"]
            done.clear()
            receipt.rename(out / "openwrt_provision_report.replaced-12345.json")
            assert kit.main(argv) == 0
            assert applied[-1] == settings
            assert done == ["openwrt", "android"]
            done.clear()
        write_json(receipt, {**report, "timezone": "bad\nvalue"})
        with pytest.raises(ValueError, match="--timezone"):
            kit.main(argv)
        assert not done
    write_json(receipts[0], {**read_json(receipts[0]), "plan_sha256": "0" * 64})
    with pytest.raises(ValueError, match="cannot resume") as error:
        kit.main(argv)
    assert "flash again without" not in str(error.value)
    with pytest.raises(ValueError, match="flash_state"):
        fi.execute_flash(path, execute=False)
    with pytest.raises(ValueError, match="flash_state"):
        kit.main(argv[:argv.index("--resume")])
    assert sha256_file(path) == sha


def test_resume_after_switch_selected_openwrt_but_sync_failed(monkeypatch, synthetic_env, tmp_path):
    from unittest.mock import Mock
    from common import build_android_trial_bcab_with_openwrt_fallback, build_slot_bcab_block, build_trial_bcab

    out = tmp_path / "s" / "build"
    path, _ = _flash(synthetic_env, out, PROFILE_3)
    plan = read_json(path)
    stage = plan["android_a_stage"]
    good = build_trial_bcab(build_slot_bcab_block("a"), "b", tries=6)
    (out / "known-good-b-bcab.bin").write_bytes(good)
    live = {"bcab": build_android_trial_bcab_with_openwrt_fallback("a", "b")}
    boot = {"id": "11111111-1111-4111-8111-111111111111"}
    second = "22222222-2222-4222-8222-222222222222"
    events = []
    fake_adb, fake_su = _fake_android(stage)

    def adb(exe, args, **kw):
        if args == ["reboot"]:
            boot["id"] = second
        if "install" in args or "push" in args or "reboot" in args:
            events.append(args[0])
        if args[-1] == "/proc/sys/kernel/random/boot_id":
            return boot["id"]
        if "pm" in args:
            return "package:com.minikano.f50_sms uid:10123"
        return fake_adb(exe, args, **kw)

    def su(exe, cmd, **kw):
        if cmd == "/system/bin/sh /data/adb/switch-to-openwrt.sh":
            live["bcab"] = good
            return "ABORT: misc sync failed"
        if "--reboot-only" in cmd:
            events.append("retry")
            return "misc+2048 verified OK; rebooting to OpenWrt _b"
        if cmd == "cat /data/adb/f50pro-android-test-complete":
            return boot.get("done", "")
        if "> /data/adb/f50pro-android-test-complete" in cmd:
            boot["done"] = stage["rollback_token"]
        if "ss -tlnp" in cmd:
            return ('LISTEN 0 1 127.0.0.1:2333 *:* users:(("ufi",pid=43,fd=4))\n'
                    'LISTEN 0 1 127.0.0.1:1146 *:* users:(("ttyd",pid=44,fd=5))')
        if "ps -ef" in cmd:
            return ("u0 43 1 0 com.minikano.f50_sms\n"
                    "root 44 1 0 ttyd --writable --port 1146 --interface lo /data/adb/ufi-ttyd-login.sh")
        return fake_su(exe, cmd, **kw)

    ssh = Mock()
    monkeypatch.setattr(pa, "resolve_tool", lambda *_: tmp_path / "adb")
    monkeypatch.setattr(pa, "_adb", adb)
    monkeypatch.setattr(pa, "_su", su)
    monkeypatch.setattr(pa, "_android_read_misc_state", lambda *a, **k: live)
    monkeypatch.setattr(pa, "_android_write_bcab_verified", lambda *a, **k: events.append("write") or {})
    monkeypatch.setattr(pa, "apply_slot_a_from_openwrt", lambda *a, **kw: pytest.fail("unexpected flash"))
    monkeypatch.setattr(pa, "wait_for_adb_slot_a", lambda *a, **kw: "_a")
    monkeypatch.setattr(pa, "verify_target_identity_with_runner", lambda *a, **kw: {})
    monkeypatch.setattr(pa, "wait_for_openwrt_ssh", lambda *a, **kw: ssh)
    monkeypatch.setattr(pa, "verify_openwrt_target_identity", lambda *a, **kw: events.append("unit"))
    monkeypatch.setattr(pa, "_probe_remote_identity_and_usb_mode", lambda *_: {"linux_slot": "b"})
    monkeypatch.setattr(pa.time, "sleep", lambda _: None)

    def provision(**kw):
        return pa.provision_android(plan_path=path, tools_dir=synthetic_env["tools_dir"], serial="S", **kw)

    with pytest.raises(RuntimeError, match="misc sync failed"):
        provision()
    events.clear()
    state = out / "android_provision_state.json"
    record = read_json(state)
    assert record["status"] == "ANDROID_RETURN_PENDING"
    for key in ("plan_sha256", "openwrt_bcab_sha256", "return_boot_id"):
        write_json(state, {**record, key: "incorrect"})
        with pytest.raises(RuntimeError):
            provision()
    write_json(state, record)
    with pytest.raises(RuntimeError):
        provision(return_to_openwrt=False)
    boot["done"] = "stale"
    with pytest.raises(RuntimeError):
        provision()
    boot["done"] = stage["rollback_token"]
    live["bcab"] = build_slot_bcab_block("b")
    with pytest.raises(RuntimeError):
        provision()
    assert not events and read_json(state) == record
    live["bcab"] = good
    with monkeypatch.context() as wrong:
        wrong.setattr(pa, "_probe_remote_identity_and_usb_mode", lambda *_: {"linux_slot": "a"})
        with pytest.raises(RuntimeError):
            provision()
    assert events == ["retry", "unit"] and not (out / "android_provision_report.json").exists()
    assert read_json(state) == record
    events.clear()
    with pytest.raises(RuntimeError, match="USB network mode"):
        provision(expected_usb_net_mode="rndis")
    assert read_json(state) == record and not (out / "android_provision_report.json").exists()
    events.clear()
    monkeypatch.setattr(pa, "_probe_remote_identity_and_usb_mode", lambda *_: {"linux_slot": "b", "usb_mode": "rndis"})
    result = provision(expected_usb_net_mode="rndis")
    assert result["returned_to_openwrt"] and result["resumed_openwrt_return"]
    assert events == ["retry", "unit"] and ssh.close.call_count == 3
    assert read_json(state)["status"] == "ANDROID_PROVISIONED"


def test_linked_receipt_never_triggers_rebuild(monkeypatch, synthetic_env, tmp_path):
    session = tmp_path / "s"
    out = session / "build"
    path, _ = _flash(synthetic_env, out, PROFILE_1)
    sha = _record(synthetic_env, out)
    real_check = fi._has_unsafe_link
    monkeypatch.setattr(fi, "_has_unsafe_link", lambda p: p.name == "flash_result.json" or real_check(p))
    with pytest.raises(ValueError, match="linked flash record"):
        kit.main(["auto", "--profile", PROFILE_1, "--work-dir", str(session), "--backup-dir", str(synthetic_env["backup_dir"]),
                  "--tools-dir", str(synthetic_env["tools_dir"]), "--adb-pubkey", str(synthetic_env["adb_pubkey"]), "--reuse-backup"])
    assert sha256_file(path) == sha


def test_unknown_timer_cannot_resume_even_with_matching_receipts(monkeypatch, synthetic_env, tmp_path):
    out = tmp_path / "build"
    with monkeypatch.context() as old:
        old.setattr(build_images, "_render_return_script", lambda *a: _legacy_script(*a) + b"# modified\n")
        path, _ = _flash(synthetic_env, out, PROFILE_3)
        _record(synthetic_env, out)
    with pytest.raises(ValueError, match="overlay script"):
        fi.execute_flash(path, execute=False)


def test_pending_old_stage_never_writes_an_obsolete_timer(monkeypatch, synthetic_env, request):
    with monkeypatch.context() as old:
        old.setattr(build_images, "_render_return_script", _legacy_script)
        out, plan, dev, _, stage = request.getfixturevalue("android_stage")
        sha = _record(synthetic_env, out)
    path = out / "flash_plan.json"
    original = Path(plan["android_a_stage"]["init_boot_a"]["file"])
    old_image = original.read_bytes()
    digest = fi.execute_flash(path, execute=False)["resume_init_boot_sha256"]
    dev.writes.clear()
    with pytest.raises(ValueError, match="expected-resume-init-boot-sha256"):
        stage(expected_plan_sha256=sha)
    with pytest.raises(ValueError, match="init_boot"):
        stage(expected_plan_sha256=sha, expected_resume_init_boot_sha256="0" * 64)
    assert dev.writes == []
    stock = dev.parts["init_boot_a"]
    dev.parts["init_boot_a"] = old_image[:4096] + stock[4096:]
    result = stage(expected_plan_sha256=sha, expected_resume_init_boot_sha256=digest)
    assert result["init_boot_a"]["sha256"] == digest
    assert result["init_boot_a"]["observed_preimage"] == "interrupted_write"
    assert sha256_bytes(dev.parts["init_boot_a"][:len(old_image)]) == digest
    assert original.read_bytes() == old_image and sha256_file(path) == sha
    assert stage(expected_plan_sha256=sha)["init_boot_a"]["status"] == "already_written"
    dev.parts["init_boot_a"] = old_image.ljust(dev.table["init_boot_a"], b"\0")
    assert stage(expected_plan_sha256=sha)["init_boot_a"]["status"] == "already_written"


def test_cut_during_timer_upgrade_can_resume_only_known_sectors(monkeypatch, synthetic_env, request):
    with monkeypatch.context() as old:
        old.setattr(build_images, "_render_return_script", _legacy_script)
        out, _, dev, ow, stage = request.getfixturevalue("android_stage")
        sha = _record(synthetic_env, out)
        ow.cut_at = "init_boot_a"
        with pytest.raises(PowerCut):
            stage()
    ow.cut_at = ""
    path = out / "flash_plan.json"
    digest = fi.execute_flash(path, execute=False)["resume_init_boot_sha256"]
    approved = dict(expected_plan_sha256=sha, expected_resume_init_boot_sha256=digest)

    # The second interruption leaves the new header, part of the old ramdisk and the stock tail.
    write = dev.write

    def cut_after_header(part, data):
        assert part == "init_boot_a" and sha256_bytes(data) == digest
        write(part, data[:4096])
        raise PowerCut

    with monkeypatch.context() as again:
        again.setattr(dev, "write", cut_after_header)
        with pytest.raises(PowerCut):
            stage(**approved)
    mixed = dev.parts["init_boot_a"]
    dev.writes.clear()
    with pytest.raises(ValueError, match="requires --expected-plan-sha256"):
        stage(expected_resume_init_boot_sha256=digest)
    with pytest.raises(ValueError, match="flash_plan.json mismatch"):
        stage(**{**approved, "expected_plan_sha256": "0" * 64})
    with pytest.raises(ValueError, match="expected-resume-init-boot-sha256"):
        stage(expected_plan_sha256=sha)
    with pytest.raises(ValueError, match="init_boot"):
        stage(**{**approved, "expected_resume_init_boot_sha256": "0" * 64})
    dev.parts["init_boot_a"] = mixed[:4096] + b"?" * 512 + mixed[4608:]
    with pytest.raises(RuntimeError, match="stock SHA-256 mismatch"):
        stage(**approved)
    assert dev.writes == []

    dev.parts["init_boot_a"] = mixed
    result = stage(**approved)["init_boot_a"]
    assert result["observed_preimage"] == "interrupted_write"
    assert Path(result["pre_overwrite_snapshot"]["file"]).read_bytes() == mixed
    assert dev.writes == ["init_boot_a"] and sha256_bytes(dev.parts["init_boot_a"]) == digest
    assert sha256_file(path) == sha


@pytest.mark.parametrize("finished", [True, False])
def test_v141_plan_resumes_across_0aa48ab_timer_upgrade(monkeypatch, synthetic_env, request, finished):
    with monkeypatch.context() as old:
        old.setattr(build_images, "_render_return_script", _legacy_script)
        out, plan, dev, ow, stage = request.getfixturevalue("android_stage")
        sha = _record(synthetic_env, out)
    path = out / "flash_plan.json"
    render = build_images._render_return_script

    def previous(*args):
        return render(*args).replace(b'[ "$(block_hash)" = "$before" ] || exit 1\n', b"")

    # 0aa48ab wrote a supplement but kept the v1.4.1 plan and receipts unchanged.
    with monkeypatch.context() as bridge:
        bridge.setattr(build_images, "_render_return_script", previous)
        previous_sha = fi.execute_flash(path, execute=False)["resume_init_boot_sha256"]
        ow.cut_at = "misc+2048" if finished else "init_boot_a"
        with pytest.raises(PowerCut):
            stage(expected_plan_sha256=sha, expected_resume_init_boot_sha256=previous_sha)
    ow.cut_at = ""
    live = dev.parts["init_boot_a"]
    assert (sha256_bytes(live) == previous_sha) is finished
    dev.writes.clear()
    current = fi.validate_plan_safety(plan, recorded_plan=(path, sha))
    assert current.digest and current.digest != previous_sha
    if finished:
        result = stage(expected_plan_sha256=sha)["init_boot_a"]
        assert result == {"status": "already_written", "sha256": previous_sha}
        assert dev.writes == []
        spec = plan["android_a_stage"]
        adb, su = _fake_android({**spec, "init_boot_a": {**spec["init_boot_a"], "sha256": previous_sha}})
        monkeypatch.setattr(pa, "_adb", adb)
        monkeypatch.setattr(pa, "_su", su)
        observed = pa._detect_completed_slot_stage(Path("adb"), plan, serial=None, android_slot="a", legacy=current)
        assert observed["verified_partitions"]["init_boot_a"] == previous_sha
    else:
        with pytest.raises(ValueError, match="expected-resume-init-boot-sha256"):
            stage(expected_plan_sha256=sha)
        with pytest.raises(ValueError, match="init_boot"):
            stage(expected_plan_sha256=sha, expected_resume_init_boot_sha256=previous_sha)
        approved = dict(expected_plan_sha256=sha, expected_resume_init_boot_sha256=current.digest)
        dev.parts["init_boot_a"] = live[:4096] + b"?" * 512 + live[4608:]
        with pytest.raises(RuntimeError, match="stock SHA-256 mismatch"):
            stage(**approved)
        assert dev.writes == []
        dev.parts["init_boot_a"] = live
        result = stage(**approved)["init_boot_a"]
        assert result["observed_preimage"] == "interrupted_write"
        assert dev.writes == ["init_boot_a"] and dev.parts["init_boot_a"] == current.init_boot
    assert sha256_file(path) == sha


def test_unbound_ttyd_credentials_are_preserved_without_reuse(tmp_path):
    path = tmp_path / "android-ttyd-credentials.json"
    write_json(path, {"service": "ufi-tools-ttyd", "password": "test-only"})
    original = path.read_bytes()
    current = pa._ensure_ttyd_password(path, "b" * 64)
    assert current != "test-only" and current == pa._ensure_ttyd_password(path, "b" * 64)
    assert [p.read_bytes() for p in tmp_path.glob("*/android-ttyd-credentials.json")] == [original]


@pytest.mark.parametrize("approve", [False, True])
def test_window_gets_explicit_consent_for_supplement_only(monkeypatch, tmp_path, approve):
    from tkinter import messagebox

    run = tmp_path / "s" / "build" / "flash-run"
    run.mkdir(parents=True)
    for name in ("flash_state.json", "flash_result.json"):
        write_json(run / name, {"status": "FLASH_AND_READBACK_VERIFIED", "plan_sha256": "a" * 64})
    started, prompts = [], []

    def hook(app):
        monkeypatch.setattr(messagebox, "askyesnocancel", lambda *a, **kw: pytest.fail("offered BROM reflash"))
        monkeypatch.setattr(messagebox, "askyesno", lambda title, msg, **kw: prompts.append(msg) or approve)
        app.profile_var.set(PROFILE_3)
        app.android_usb_var.set(True)
        app._approved_plan = {
            "android_usb_mode": "rndis,adb",
            "profile": PROFILE_3, "session_dir": str(Path(app.session_dir_var.get())), "openclash": bool(app.openclash_var.get()),
            "kit_root": str(app.active_kit_root), "unit_identity_sha256": "b" * 64, "plan_sha256": "a" * 64, "write_mb": 1,
            "resume_only": True, "resume_init_boot_sha256": "c" * 64,
        }
        app._run_write_worker = lambda cfg, args, *a: started.append(args) or (0, "")
        app._launch_bg_task = lambda title, task, **kw: task(app._snapshot_config())
        app._action_execute_auto()

    _gui(monkeypatch, tmp_path, hook)
    assert len(prompts) == 1 and "c" * 64 in prompts[0]
    assert len(started) == int(approve)
    if approve:
        args = started[0]
        assert "--resume" in args and args[args.index("--expected-resume-init-boot-sha256") + 1] == "c" * 64
        assert args[args.index("--usb-mode") + 1] == "rndis,adb"
        assert "--wifi-ssid" not in args
