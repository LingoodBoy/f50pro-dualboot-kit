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
    assert kit.main(argv) == 0
    assert done == (["android"] if profile == PROFILE_1 else ["openwrt", "android"])
    assert sha256_file(path) == sha and [p.read_bytes() for p in receipts] == before
    if profile == PROFILE_3:
        # In v1.4.1 the OpenWrt success report did not carry the plan hash.
        plan = read_json(path)
        proof = {"verified": True, "unit_identity_sha256": plan["device_identity"]["unit_identity_sha256"]}
        write_json(out / "openwrt_provision_report.json", {"status": "OPENWRT_PROVISIONED", "device_identity_verified": proof})
        stage = plan["android_a_stage"]
        adb, su = _fake_android({**stage, "init_boot_a": {**stage["init_boot_a"], "sha256": digest}})
        monkeypatch.setattr(pa, "_adb", adb)
        monkeypatch.setattr(pa, "_su", su)
        monkeypatch.setattr(kit, "resolve_tool", lambda *a: out / "adb")
        monkeypatch.setattr(kit, "provision_android", lambda **kw: done.append("android") or {"returned_to_openwrt": True})
        done.clear()
        with pytest.raises(ValueError, match="provision-android"):
            kit.main([*argv, "--stay-android"])
        assert not done
        assert kit.main(argv) == 0
        assert done == ["android", "openwrt"]
    write_json(receipts[0], {**read_json(receipts[0]), "plan_sha256": "0" * 64})
    with pytest.raises(ValueError, match="cannot resume") as error:
        kit.main(argv)
    assert "flash again without" not in str(error.value)
    with pytest.raises(ValueError, match="flash_state"):
        fi.execute_flash(path, execute=False)
    with pytest.raises(ValueError, match="flash_state"):
        kit.main(argv[:argv.index("--resume")])
    assert sha256_file(path) == sha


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
        app._approved_plan = {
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
