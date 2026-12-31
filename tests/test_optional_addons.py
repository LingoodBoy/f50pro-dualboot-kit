"""Offline coverage for opt-in signed modules; no SSH, network or device access."""
from copy import deepcopy
import ast
import contextlib
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import sys
import tarfile
import traceback
from types import SimpleNamespace
from unittest.mock import Mock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, PublicFormat, NoEncryption
import pytest

from gui import patch_manager as pm
import kit
import optional_addons as oa
from test_full_audit_core import flashed, _no_device

PROFILE = "2-dual-stock-openwrt"
INERT = b"Offline fixture. Plain text only.\n"


def test_old_index_and_prerequisite():
    assert len(oa.CATALOG) == 16
    assert oa.resolve(["bt-pan", "bt-extras", "bt-pan"]) == ["bluetooth", "bt-pan", "bt-extras"]
    assert oa.resolve([]) == []
    for name in ("unknown", "../frpc", "addon-ui", "kernel", "frpc;reboot"):
        with pytest.raises(ValueError):
            oa.resolve([name])


def test_without_selection_no_external_io():
    args = kit.build_parser().parse_args(["auto", "--profile", "2-dual-stock-openwrt"])
    assert oa.from_args(args) == []
    with pytest.raises(ValueError, match="OpenWrt"):
        oa.from_args(kit.build_parser().parse_args(["auto", "--profile", "1-android-ufi", "--addon", "frpc"]))


def test_wrong_package_before_fetch(tmp_path, monkeypatch):
    monkeypatch.setattr(kit, "fetch_and_extract", lambda **kw: pytest.fail("started base download"))
    with pytest.raises(ValueError, match="frpc"):
        kit.main(["auto", "--execute", "--work-dir", str(tmp_path), "--profile", "2-dual-stock-openwrt",
                  "--addon", "frpc", "--addon-dir", str(tmp_path), "--offline-only"])


@pytest.fixture
def bundle(tmp_path, monkeypatch):
    private = Ed25519PrivateKey.generate()
    pub = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    priv = private.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex()
    monkeypatch.setattr(oa.po, "OPENWRT_RELEASE_PUBKEY_HEX", pub)
    monkeypatch.setenv("F50PRO_PATCH_PUBKEY_HEX", pub)

    def sign(data):
        return pm.sign_usign_ed25519(priv, pub, data)

    def create(name="frpc", fault=None):
        version = oa.CATALOG[name].version
        payload = INERT
        path = "/opt/mu300/lib/frpc/bin/frpc" if name == "frpc" else "/usr/libexec/" + name
        entry = dict(path=path, mode="0644", size=len(payload), sha256=hashlib.sha256(payload).hexdigest())
        doc = dict(schema_version=1, addon=name, version=version, requires_model="f50pro", default_in_base=False,
                   files=[entry], file_count=1, total_bytes=len(payload), requires_paths=["/usr/bin/python3"],
                   requires_addons=["bluetooth"] if name in oa.BT else [])
        if fault == "dependency":
            doc["requires_addons"].append("unknown")
        if fault == "version":
            doc["version"] = "2.0.0"
        raw = json.dumps(doc).encode()
        buf = io.BytesIO()
        with tarfile.open(mode="w:gz", fileobj=buf) as tf:
            def add(label, data):
                item = tarfile.TarInfo(label)
                item.mode, item.size = 0o644, len(data)
                tf.addfile(item, io.BytesIO(data))
            add("pack-manifest.json", raw)
            add("pack-manifest.json.sig", sign(b"" if fault == "inner" else raw))
            add("files" + path, b"X" * len(payload) if fault == "payload" else payload)
            if fault == "extra":
                add("../elsewhere", payload)
            if fault == "duplicate":
                add("files" + path, payload)
        archive = buf.getvalue()
        sha = hashlib.sha256(archive).hexdigest()
        monkeypatch.setitem(oa.CATALOG, name, oa.Pin(version, len(archive), sha))
        local = tmp_path / f"f50pro-addon-{name}-{version}.tar.gz"
        local.write_bytes(archive)
        Path(str(local) + ".sha256").write_text("0" * 64 if fault == "checksum" else sha)
        Path(str(local) + ".sig").write_bytes(sign(b"" if fault == "outer" else archive))
        return local
    return create


@pytest.mark.parametrize("fault", ["inner", "outer", "dependency", "version", "payload", "extra", "duplicate", "checksum"])
def test_approved_archive_still_requires_manifest_and_payload(bundle, tmp_path, fault):
    bundle(fault=fault)
    with pytest.raises(ValueError):
        oa.load_package(tmp_path, "frpc")


def test_no_untrusted_key_or_version_substitution(bundle, tmp_path, monkeypatch):
    local = bundle()
    oa.load_package(tmp_path, "frpc")
    with monkeypatch.context() as mp:
        mp.setattr(oa.po, "OPENWRT_RELEASE_PUBKEY_HEX", "00" * 32)
        with pytest.raises(ValueError, match="签名"):
            oa.load_package(tmp_path, "frpc")
    body = bytearray(local.read_bytes())
    body[-1] ^= 1
    local.write_bytes(body)
    Path(str(local) + ".sha256").write_text(hashlib.sha256(body).hexdigest())
    with pytest.raises(ValueError, match="SHA-256"):
        oa.load_package(tmp_path, "frpc")


def test_cli_offline_preview_and_dependency(bundle, tmp_path, monkeypatch, capsys):
    bundle("bt-pan")
    args = ["addons", "--addon", "bt-pan", "--addon-dir", str(tmp_path)]
    monkeypatch.setattr(oa.po, "wait_for_openwrt_ssh", lambda *a, **kw: pytest.fail("SSH during preview"))
    with pytest.raises(ValueError, match="bluetooth"):
        kit.main(args)
    bundle("bluetooth")
    assert kit.main(args) == 0
    report = json.loads(capsys.readouterr().out)
    assert [x["id"] for x in report["packages"]] == ["bluetooth", "bt-pan"]
    assert report["network_downloads"] == [] and not report["activation_requested"] and not report["runtime_verified"]
    with pytest.raises(ValueError, match="--plan"):
        kit.main([*args, "--execute"])
    with pytest.raises(ValueError, match="OpenWrt"):
        kit.main([*args, "--profile", "1-android-ufi"])


def _runtime(packages, count=268):
    image, btf, modules = oa.KERNEL_BUILDS[count]
    return dict(arch="aarch64", kernel=oa.KERNEL, release=True, count=count, btf=btf, modules=modules,
                udc=True, image=image, store=list(oa.STORE_LIMITS)[-1], manager=sorted(oa.MANAGERS)[0], missing=[],
                key=hashlib.sha256(oa._publisher()).hexdigest(), root="a"*64, boot="boot", enabled="f"*64, mount="e"*64,
                items={p.name: dict(active=False, floor="", pack=None) for p in packages},
                free=[100 * oa.MIB, 100 * oa.MIB])


def _existing(p):
    return dict(version=p.pin.version, payload=oa._payload_digest(p.manifest["files"]),
                requires=p.manifest["requires_addons"], paths=p.manifest["requires_paths"])


def _packages(bundle, folder, *names):
    for name in names:
        bundle(name)
    return [oa.load_package(folder, n) for n in names]


def test_same_release_old_kernel_and_store_limits(bundle, tmp_path, monkeypatch):
    hw, bt, dae = _packages(bundle, tmp_path, "hw-lab", "bluetooth", "dae-proxy")
    monkeypatch.setattr(oa, "sha256_file", lambda p: oa.OLD_BASE_IMAGE)
    for p in (hw, bt):
        with pytest.raises(ValueError, match="模块"):
            oa.check_base([p], tmp_path)
    oa._check_runtime(_runtime([bt], 256), [bt])
    with pytest.raises(ValueError, match="268"):
        oa._check_runtime(_runtime([hw], 256), [hw])
    with pytest.raises(ValueError, match="20 MiB"):
        oa.check_base([dae._replace(unpacked=21 * oa.MIB)], tmp_path)
    legacy = dict(_runtime([dae], 248), btf="", modules=oa.LEGACY_MODULES)
    with pytest.raises(ValueError, match="268"):
        oa._check_runtime(legacy, [dae])
    oa._check_runtime(_runtime([hw]), [hw])


@pytest.mark.parametrize("change", [
    dict(arch="arm"), dict(kernel="6.12"), dict(count=248), dict(btf="other"), dict(modules="other"),
    dict(store="other"), dict(manager="other"), dict(key="unknown"), dict(udc=False), dict(release=False),
    dict(missing=["/usr/bin/python3"]), dict(free=[0, 0]), dict(image="different"),
])
def test_runtime_refusals_before_upload(bundle, tmp_path, monkeypatch, change):
    packs = _packages(bundle, tmp_path, "hw-lab")
    monkeypatch.setattr(oa, "_probe", lambda *a: dict(_runtime(packs), **change))
    monkeypatch.setattr(oa, "_transfer", lambda *a: pytest.fail("uploaded"))
    with pytest.raises((RuntimeError, ValueError)):
        oa.install(None, packs, tmp_path / "report.json", PROFILE, "1"*64, "b")


@pytest.mark.parametrize("problem", ["higher", "modified", "floor", "inconsistent", "paths"])
def test_conflict_in_last_item_blocks_whole_selection(bundle, tmp_path, monkeypatch, problem):
    packs = _packages(bundle, tmp_path, "frpc", "vpn-mesh")
    info = _runtime(packs)
    item = info["items"]["vpn-mesh"]
    item.update(pack=_existing(packs[1]), floor=packs[1].pin.version)
    if problem == "floor":
        item["floor"] = "2.0.0"
    elif problem == "inconsistent":
        item.update(active=True, pack=None)
    else:
        item["pack"][{"higher":"version", "modified":"payload", "paths":"paths"}[problem]] = "changed"
    monkeypatch.setattr(oa, "_probe", lambda *a: info)
    monkeypatch.setattr(oa, "_transfer", lambda *a: pytest.fail("partial upload"))
    with pytest.raises(RuntimeError):
        oa.install(None, packs, tmp_path / "report.json", PROFILE, "1"*64, "b")


@pytest.mark.parametrize("lost_ack", [False, True])
def test_restart_after_failed_import_no_overwrite(bundle, tmp_path, monkeypatch, lost_ack):
    packs = _packages(bundle, tmp_path, "frpc", "task-scheduler")
    info = _runtime(packs)
    calls = []
    report = tmp_path / "report.json"

    def put(ssh, p, initial):
        calls.append(p.name)
        if len(calls) != 2 or lost_ack:
            info["items"][p.name].update(pack=_existing(p), floor=p.pin.version)
        if len(calls) == 2:
            raise TimeoutError("simulated")
    monkeypatch.setattr(oa, "_probe", lambda *a: deepcopy(info))
    monkeypatch.setattr(oa, "_transfer", put)
    with pytest.raises(TimeoutError):
        oa.install(None, packs, report, PROFILE, "1"*64, "b")
    result = json.loads(report.read_bytes())
    assert result["status"] == "INCOMPLETE" and result["pending"] == ["task-scheduler"]
    info["boot"] = "after reboot"
    info["items"]["frpc"]["active"] = True
    final = oa.install(None, packs, report, PROFILE, "1"*64, "b")
    assert final["status"] == "ADDONS_IMPORTED" and final["previously_active"] == ["frpc"]
    assert calls == (["frpc", "task-scheduler"] if lost_ack else ["frpc", "task-scheduler", "task-scheduler"])
    assert final["pending"] == [] and not final["activation_requested"]


@pytest.mark.parametrize("fault", ["missing", "boot", "root", "enabled", "active", "floor", "mount"])
def test_no_success_on_ambiguous_readback(bundle, tmp_path, monkeypatch, fault):
    packs = _packages(bundle, tmp_path, "frpc", "vpn-mesh")
    info = _runtime(packs)
    def put(ssh, p, initial):
        assert p.name == "frpc"
        if fault != "missing":
            info["items"][p.name].update(pack=_existing(p), active=fault == "active",
                                         floor="" if fault == "floor" else p.pin.version)
        if fault in ("root", "boot", "enabled", "mount"):
            info[fault] = "other"
    monkeypatch.setattr(oa, "_probe", lambda *a: deepcopy(info))
    monkeypatch.setattr(oa, "_transfer", put)
    with pytest.raises(RuntimeError, match="读回"):
        oa.install(None, packs, tmp_path / "report.json", PROFILE, "1"*64, "b")


@pytest.mark.parametrize("failure", ["", "resync", "changed", "failed", "unsafe"])
def test_store_protocol_never_activates_or_falls_back_online(bundle, tmp_path, monkeypatch, failure):
    p, = _packages(bundle, tmp_path, "frpc")
    calls = []
    put = Mock()
    fs = Mock()
    def run(ssh, cmd, **kw):
        calls.append(cmd)
        if "mktemp" in cmd:
            return 0, ("/tmp/../elsewhere" if failure == "unsafe" else "/tmp/f50pro-addon.1234567890"), ""
        if " apply " in cmd:
            assert "--file /tmp/f50pro-addon.1234567890/pack.tar.gz" in cmd
            assert "apply --pack frpc" in cmd and p.pin.sha256 in cmd
            assert "allow-unsigned" not in cmd and " enable " not in cmd and "reboot" not in cmd
            return int(failure == "failed"), json.dumps(dict(
                ok=1, id="frpc", action="upgraded_pack", previous_version="old" if failure=="changed" else "",
                version=p.pin.version, active_resynced=failure=="resync")), ""
        assert cmd.startswith("rm -f ") and "rmdir" in cmd
        return 0, "", ""
    monkeypatch.setattr(oa.po, "ssh_run", run)
    monkeypatch.setattr(oa.po, "open_remote_fs", lambda s: fs)
    monkeypatch.setattr(oa.po, "sftp_put_bytes", put)
    if failure:
        with pytest.raises(RuntimeError):
            oa._transfer(None, p, _runtime([p]))
    else:
        oa._transfer(None, p, _runtime([p]))
    if failure == "unsafe":
        assert len(calls) == 1 and not put.called
    else:
        put.assert_called_once_with(fs, p.archive, "/tmp/f50pro-addon.1234567890/pack.tar.gz", mode=0o600)
        fs.close.assert_called_once()
        assert len(calls) == 3


def test_probe_read_only(monkeypatch, bundle, tmp_path):
    packs = _packages(bundle, tmp_path, "frpc")
    compile(oa._PROBE, "<remote-probe>", "exec")
    run = Mock(return_value=(1, "", "raw detail"))
    monkeypatch.setattr(oa.po, "ssh_run", run)
    with pytest.raises(RuntimeError, match="商店") as error:
        oa._probe(None, packs, True)
    assert "raw detail" not in str(error.value)
    cmd = run.call_args.args[1]
    assert "python3 -I -B - " in cmd and "pack-switch.json" in cmd and "frpc" in cmd
    assert cmd.endswith(f"<<'PY'\n{oa._PROBE}\nPY")
    assert " enable " not in cmd and " apply " not in cmd and "subprocess" not in cmd


@pytest.mark.parametrize("stage", [0, 1, 2])
@pytest.mark.parametrize("fault", [
    "boot", "empty_boot", "blank_boot", "root", "bad_root", "key", "bad_key", "enabled", "bad_enabled",
    "items", "bad_items", "missing_item", "invalid_active", "no_pack", "manager", "store",
])
def test_floor_response_snapshot_required(tmp_path, monkeypatch, stage, fault):
    _broken_snapshot(tmp_path, monkeypatch, stage, fault)


@pytest.mark.parametrize("fault", [
    "arch", "kernel", "count", "release", "modules", "udc", "btf", "image", "free", "missing",
    "bad_arch", "bad_release", "bad_count", "bad_udc", "bad_modules", "bad_btf", "bad_image",
    "short_free", "bool_free", "negative_free", "foreign_missing", "bad_missing", "nested_missing",
])
def test_floor_response_full_required(tmp_path, monkeypatch, fault):
    _broken_snapshot(tmp_path, monkeypatch, 0, fault)


def _broken_snapshot(tmp_path, monkeypatch, stage, fault):
    packs, info = _dependency_snapshot()
    packs = [packs[1], packs[0], packs[5], packs[2]]
    names = [p.name for p in packs]
    calls, reads = [], []
    marker = "private-unexpected-path"
    overrides = {
        "empty_boot": ("boot", ""), "blank_boot": ("boot", "  "), "bad_items": ("items", []),
        "bad_root": ("root", "short"), "bad_key": ("key", 1), "bad_enabled": ("enabled", False),
        "bad_release": ("release", 1), "bad_count": ("count", 268.0), "bad_udc": ("udc", 1),
        "bad_arch": ("arch", []), "bad_modules": ("modules", "short"), "bad_btf": ("btf", None),
        "bad_image": ("image", False), "short_free": ("free", [0]), "negative_free": ("free", [0, -1]),
        "bool_free": ("free", [True, 100]), "foreign_missing": ("missing", [marker]),
        "bad_missing": ("missing", marker), "nested_missing": ("missing", [[marker]]),
    }

    def probe(ssh, cmd, **kwargs):
        assert oa._PROBE in cmd
        reads.append(len(calls))
        snapshot = deepcopy(info)
        if len(calls) == stage:
            if fault in overrides:
                name, value = overrides[fault]
                snapshot[name] = value
            elif fault == "missing_item":
                del snapshot["items"][names[0]]
            elif fault == "invalid_active":
                snapshot["items"][names[0]]["active"] = 0
            elif fault == "no_pack":
                del snapshot["items"][names[0]]["pack"]
            else:
                del snapshot[fault]
        return 0, json.dumps(snapshot), marker

    def sent(ssh, p, initial):
        calls.append(p.name)
        info["items"][p.name].update(pack=_existing(p), floor=p.pin.version)

    monkeypatch.setattr(oa.po, "ssh_run", probe)
    monkeypatch.setattr(oa, "_transfer", sent)
    path = tmp_path / "report.json"
    with pytest.raises(RuntimeError, match="ADDON_PROBE_FAILED") as exc:
        oa.install(None, packs, path, PROFILE, "1"*64, "a")
    report = json.loads(path.read_bytes())
    assert report["failure_phase"] == ("readback" if stage else "preflight")
    assert not report["runtime_verified"] and report["status"] == "INCOMPLETE"
    assert report["notice"] == str(exc.value) and marker not in str(report)
    assert marker not in "".join(traceback.format_exception(exc.type, exc.value, exc.tb))
    assert report["already_present"] == ([names[0], names[3]] if stage else [])
    assert report["imported"] == (names[1:2] if stage == 2 else [])
    assert report["pending"] == (names[stage:3] if stage else names)
    assert not set(report).intersection(("version_conflicts", "floor_review", "package_errors"))
    assert calls == names[1:stage+1] and reads == list(range(stage+1))


@pytest.mark.parametrize("case", ["full", "minimal", "missing", "changed", "component", "unavailable", "conflict"])
def test_floor_response_complete_evidence(tmp_path, monkeypatch, case):
    packs, info = _dependency_snapshot()
    pending, existing = packs[:2]
    pending.manifest["requires_paths"] = ["/usr/bin/fixture"]
    calls = []

    def run(ssh, cmd, **kwargs):
        if oa._PROBE in cmd:
            if not calls:
                if case == "missing":
                    info["missing"] = ["/usr/bin/fixture"]
                return 0, json.dumps(info), ""
            current = {k: info[k] for k in ("root", "key", "boot", "enabled", "mount", "items", "manager", "store")}
            if case == "changed":
                current["root"] = "b"*64
            if case in ("component", "unavailable"):
                current["manager"] = None if case == "unavailable" else "0"*64
            if case in ("component", "unavailable", "conflict"):
                current["items"][existing.name]["pack"]["version"] = "1.0.1"
            return 0, json.dumps(current), ""
        if "mktemp -d" in cmd:
            return 0, "/tmp/f50pro-addon.1234567890", ""
        if cmd.startswith("rm -f "):
            return 0, "", ""
        assert "apply --pack " in cmd
        calls.append(pending.name)
        info["items"][pending.name].update(pack=_existing(pending), floor=pending.pin.version)
        receipt = dict(ok=1, id=pending.name, action="upgraded_pack", version=pending.pin.version, active_resynced=False)
        if case != "minimal":
            receipt.update(previous_version="", backup_id="", touched_luci=False, touched_rpcd=False,
                           pending_finalize_intent="", pending_finalize_tx="", error="")
        return 0, json.dumps(receipt), ""

    monkeypatch.setattr(oa.po, "ssh_run", run)
    monkeypatch.setattr(oa, "_upload_archive", lambda *args: None)
    path = tmp_path / "report.json"
    if case in ("full", "minimal"):
        report = oa.install(None, packs[:2], path, PROFILE, "1"*64, "a")
        assert report["status"] == "ADDONS_IMPORTED" and report["imported"] == [pending.name]
    else:
        expected = dict(missing="/usr/bin/fixture", changed="环境有变", conflict="ADDON_VERSION_CONFLICT",
                        component="ADDON_MANAGER_BLOCKED", unavailable="ADDON_MANAGER_BLOCKED")
        with pytest.raises(RuntimeError, match=expected[case]) as exc:
            oa.install(None, packs[:2], path, PROFILE, "1"*64, "a")
        report = json.loads(path.read_bytes())
        if case == "changed":
            assert report["status"] == "INCOMPLETE" and report["failure_phase"] == "readback"
            assert report["runtime_verified"] is False and report["notice"] == str(exc.value)
            assert "ADDON_PROBE_FAILED [readback]" in str(exc.value)
        else:
            assert "failure_phase" not in report and report["status"] == "INCOMPLETE"
        if case in ("conflict", "component", "unavailable"):
            assert report["version_conflicts"] == [existing.name] and report["pending"] == [pending.name, existing.name]
    assert calls == ([] if case == "missing" else [pending.name])


def test_floor_response_truncated_final_marker():
    from gui.diagnostics import diagnose_failure

    log = "ADDON_PROBE_FAILED [preflight]\nADDON_PROBE_FAILED [app"
    cause = diagnose_failure(log)["cause"]
    assert "可能已写入" in cause and "尚未开始" not in cause


@pytest.mark.parametrize("first", ["preflight", "before_apply", "apply_unknown", "readback"])
@pytest.mark.parametrize("last", ["preflight", "before_apply", "apply_unknown", "readback"])
def test_floor_response_latest_stage_and_priority(first, last):
    from gui.diagnostics import diagnose_failure

    earlier, latest = (str(oa._ProbeRefused(stage, "fixture")) for stage in (first, last))
    log = earlier + "\n" + latest
    assert diagnose_failure(log)["cause"] == diagnose_failure(latest)["cause"]
    for priority in ("ADDON_MANAGER_BLOCKED", "ADDON_STORE_BLOCKED", "ADDON_VERSION_CONFLICT"):
        assert diagnose_failure(earlier + "\n" + priority + "\n" + latest)["code"] == priority
    assert diagnose_failure(log, failure_report={"boots_half_written": True})["code"] == "FLASH_SAFE_STOP"


@pytest.mark.parametrize("stage", ["preflight", "first", "second"])
@pytest.mark.parametrize("fault", ["timeout", "eof", "noexit", "channel", "negative", "missing_rc", "truncated"])
def test_floor_probe_transport_failures(tmp_path, monkeypatch, stage, fault):
    _transport_failure(tmp_path, monkeypatch, ["preflight", "first", "second"].index(stage), "probe", fault)


@pytest.mark.parametrize("position", [1, 2])
@pytest.mark.parametrize("mode,fault", [
    ("prepare", "noexit"), ("prepare", "failed"), ("upload", "channel"), ("upload", "eof"),
    ("guard", "digest"), ("guard", "reader"), ("guard", "mount"), ("guard", "transaction"),
    ("apply", "noexit"), ("apply", "timeout"), ("apply", "eof"), ("apply", "channel"),
    ("apply", "failed"), ("apply", "truncated"), ("apply", "incomplete"), ("apply", "array"),
    ("apply", "resynced"), ("apply", "wrong_id"), ("apply", "negative"), ("apply", "missing_rc"),
    ("apply", "bool_ok"), ("apply", "float_ok"), ("apply", "prev_list"), ("apply", "intent_dict"),
    ("apply", "pending_tx"), ("apply", "pending_tx_false"), ("apply", "reported_error"),
    ("apply", "null_error"), ("apply", "backup"), ("apply", "touched_luci"), ("apply", "touched_rpcd"),
    ("apply", "rollback_incomplete"), ("apply", "duplicate_ok"),
])
def test_floor_store_transport_failures(tmp_path, monkeypatch, position, mode, fault):
    _transport_failure(tmp_path, monkeypatch, position, mode, fault)


def _transport_failure(tmp_path, monkeypatch, position, mode, fault):
    from gui.diagnostics import diagnose_failure

    packs, info = _dependency_snapshot()
    # One existing package, two transfer positions and a later selection.
    packs = [packs[2], packs[0], packs[5], packs[3]]
    names = [p.name for p in packs]
    probes, uploads, attempts, cleanups = [], [], [], []
    marker = "synthetic-private-response"
    original = oa.po.ssh_run

    class NoExit:
        def exec_command(self, cmd, timeout):
            stdout = io.BytesIO((marker + "-stdout").encode())
            stdout.channel = Mock()
            stdout.channel.recv_exit_status.return_value = -1
            return None, stdout, io.BytesIO((marker + "-stderr").encode())

    def fail(cmd):
        if fault in ("timeout", "eof", "channel"):
            raise {"timeout": TimeoutError, "eof": EOFError, "channel": RuntimeError}[fault](marker + cmd)
        if fault == "noexit":
            return original(NoExit(), cmd, check=False)
        if fault in ("truncated", "array", "incomplete"):
            return 0, {"truncated": "{", "array": "[]", "incomplete": '{"ok":1}'}[fault], marker
        code = dict(negative=-1, missing_rc=None, digest=1, reader=41, mount=42, transaction=43, failed=44)[fault]
        return code, marker, marker

    def run(ssh, cmd, **kwargs):
        assert ssh is None
        if oa._PROBE in cmd:
            probes.append(len(attempts))
            if mode == "probe" and len(attempts) == position:
                return fail(cmd)
            return 0, json.dumps(info), ""
        if "mktemp -d" in cmd:
            if mode == "prepare" and len(uploads) + 1 == position:
                return fail(cmd)
            return 0, "/tmp/f50pro-addon.1234567890", ""
        if cmd.startswith("rm -f "):
            cleanups.append(True)
            return 0, "", ""
        assert "apply --pack " in cmd
        p = packs[len(uploads)]
        if len(uploads) == position and mode == "guard":
            return fail(cmd)
        attempts.append(p.name)
        info["items"][p.name].update(pack=_existing(p), floor=p.pin.version)
        reply = dict(ok=1, id=p.name, version=p.pin.version, action="upgraded_pack", active_resynced=False)
        if len(uploads) == position and mode == "apply":
            mutations = {
                "resynced": dict(active_resynced=True), "wrong_id": dict(id=marker),
                "bool_ok": dict(ok=True), "float_ok": dict(ok=1.0), "prev_list": dict(previous_version=[]),
                "intent_dict": dict(pending_finalize_intent={}), "pending_tx": dict(pending_finalize_tx=marker),
                "pending_tx_false": dict(pending_finalize_tx=False), "reported_error": dict(error=marker),
                "null_error": dict(error=None), "backup": dict(backup_id=marker), "touched_luci": dict(touched_luci=True),
                "touched_rpcd": dict(touched_rpcd=0), "rollback_incomplete": dict(rollback_incomplete=True),
            }
            if fault == "duplicate_ok":
                return 0, '{"ok":0,' + json.dumps(reply)[1:], marker
            if fault not in mutations:
                return fail(cmd)
            reply.update(mutations[fault])
        return 0, json.dumps(reply), ""

    def put(*args, **kwargs):
        uploads.append(True)
        if len(uploads) == position and mode == "upload":
            fail("upload")

    monkeypatch.setattr(oa.po, "ssh_run", run)
    monkeypatch.setattr(oa.po, "open_remote_fs", lambda ssh: io.BytesIO())
    monkeypatch.setattr(oa.po, "sftp_put_bytes", put)
    path = tmp_path / "report.json"
    with pytest.raises(RuntimeError, match="ADDON_PROBE_FAILED") as exc:
        oa.install(None, packs, path, PROFILE, "1"*64, "a")
    saved = json.loads(path.read_bytes())
    detail = diagnose_failure(str(exc.value))
    rendered = "".join(traceback.format_exception(exc.type, exc.value, exc.tb))
    assert marker not in rendered + str(saved) + str(detail)
    assert exc.value.__context__ is None
    assert "sha256sum" not in rendered and oa._PROBE not in rendered
    assert saved["notice"] == str(exc.value) and "续跑" not in saved["notice"]
    assert detail["code"] == "ADDON_PROBE_FAILED" and detail["fix_action"] == "export_diag"
    assert "驱动" not in str(detail) and not saved["runtime_verified"]
    assert saved["status"] == "INCOMPLETE" and not saved["activation_requested"]
    phase = ("preflight" if position == 0 else "readback" if mode == "probe" else
             "apply_unknown" if mode == "apply" else "before_apply")
    assert saved["failure_phase"] == phase
    assert ("可能已写入" in str(detail)) == (phase in ("apply_unknown", "readback"))
    assert saved["already_present"] + saved["imported"] == names[:position]
    assert saved["pending"] == names[position:] and "package_errors" not in saved and "floor_review" not in saved
    assert probes == list(range(position + int(mode == "probe")))
    assert len(uploads) == len(cleanups) == position - int(mode == "prepare")
    assert attempts == names[1:position + int(mode in ("apply", "probe"))]


@pytest.mark.parametrize("fault", ["clean", "optional_missing", "switch", "intent", "other_root", "switch_io",
                                   "switch_denied", "intents_io", "intents_denied", "rootfs_denied", "marker",
                                   "modules", "udc", "btf", "manager", "enabled", "no_current"])
def test_floor_probe_read_only_guide(tmp_path, fault):
    # Exercise the exact documented checks with every absolute path mapped to
    # an inert fixture. No shell or device commands are executed.
    doc = (Path(oa.__file__).resolve().parents[1] / "docs/optional-addons.md").read_text("utf8")
    source = doc.split("import hashlib, os, re, stat\nfrom pathlib import Path\n", 1)[1].split("\nPY\n", 1)[0]
    assert "import " not in source and "glob(" not in source and "lexists" not in source

    def path(name):
        assert name.startswith("/") and ".." not in name
        return tmp_path / name[1:]

    def write(p, data=INERT):
        p.parent.mkdir(exist_ok=True, parents=True)
        p.write_bytes(data)

    state = path("/mnt/mu300-disk/addons/state")
    marker = path("/etc/f50pro-rootfs-id")
    rid = "1"*16
    current = state / "rootfs" / rid
    intents = current / "intents"
    switch = state / "pack-switch.json"
    modules = path("/lib/modules/test")
    btf, udc = path("/sys/kernel/btf/vmlinux"), path("/sys/class/udc")
    manager, enabled = state.parent / "bin/f50pro-addon", state / "enabled.list"
    write(marker, rid.encode())
    write(path("/etc/openwrt_release"), b"DISTRIB_RELEASE='25.12.6'")
    for p in (modules / "fixture.ko", manager, enabled, path("/usr/libexec/f50pro-addon-store.py")):
        write(p)
    if fault != "no_current":
        current.mkdir(parents=True)
    if fault != "optional_missing":
        write(btf)
        write(udc / "controller")
    if fault.startswith("switch"):
        write(switch)
    if fault.startswith("intent"):
        write(intents / ".test.json")
    if fault in ("other_root", "no_current"):
        write(current.parent / ("2"*16) / "intents/other.json")
    targets = dict(switch_io=switch, switch_denied=switch, intents_io=intents, intents_denied=intents,
                   rootfs_denied=current.parent, marker=marker, modules=modules, udc=udc, btf=btf,
                   manager=manager, enabled=enabled)
    hits, output = [], []

    def checked(fn, p):
        assert tmp_path in p.parents
        if p == targets.get(fault) and not hits:
            if (fn == os.scandir) == (p in (intents, modules, udc, current.parent)):
                hits.append(p)
                raise OSError(errno.EACCES if fault.endswith("denied") else errno.EIO, "private detail")
        return fn(p)

    api = SimpleNamespace(lstat=lambda p: checked(os.lstat, p), scandir=lambda p: checked(os.scandir, p),
                          uname=lambda: SimpleNamespace(machine="fixture", release="test"))
    env = dict(os=api, Path=path, hashlib=hashlib, re=re, stat=stat, print=lambda *args: output.append(args))
    if fault in targets or fault == "no_current":
        with pytest.raises(SystemExit, match="停止"):
            exec(source, env)
        assert not any(args[0] == "pending" for args in output)
        assert len(hits) == int(fault in targets)
    else:
        exec(source, env)
        assert output[-1] == ("pending", fault in ("switch", "intent", "other_root"))
    assert rid not in str(output) and "private detail" not in str(output)


def test_gui_binds_dependency_and_digest(bundle, tmp_path):
    from gui.flasher_app import _OPTIONAL_ADDONS, _addon_args, _addon_approval
    assert set(_OPTIONAL_ADDONS["Stage 3"]) == set(oa.STAGE3)
    assert set(_OPTIONAL_ADDONS["Stage 2"]) == set(oa.CATALOG) - set(oa.STAGE3) - {"bluetooth"}
    cfg = dict(profile=PROFILE, addons=["bt-extras"], addon_dir=str(tmp_path))
    packages = _packages(bundle, tmp_path, "bluetooth", "bt-extras")
    data = oa.preview(packages, PROFILE, "a"*64)
    ap = _addon_approval(cfg, {"optional_addons": data})
    assert "bluetooth" in ap["addon_note"]
    cli = _addon_args(cfg, ap)
    assert cli == ["--addon-dir", str(tmp_path), "--addon", "bt-extras",
                   "--expected-addons-sha256", data["addons_sha256"]]
    for new in (dict(addons=[]), dict(addon_dir="changed")):
        with pytest.raises(ValueError):
            _addon_args({**cfg, **new}, ap)
    data["packages"].pop(0)
    with pytest.raises(ValueError):
        _addon_approval(cfg, {"optional_addons": data})


def test_gui_default_and_reapproval(monkeypatch, tmp_path):
    from test_gui_flasher import _run_gui_hook

    def hook(app):
        cfg = app._snapshot_config(strict=False)
        assert not cfg["addons"] and cfg["addon_dir"] == "" and len(app.addon_vars) == 15
        app.addon_dir_var.set(str(tmp_path))
        app.addon_vars["vpn-mesh"].set(True)
        current = app._snapshot_config(strict=False)
        assert current["addons"] == ["vpn-mesh"] and current["addon_dir"] == str(tmp_path)
        current.update(session_dir=str(current["session_dir"]), kit_root=str(current["kit_root"]))
        assert app._matches_selection(current)
        app._approved_plan = current
        app.addon_vars["vpn-mesh"].set(False)
        assert not app._matches_selection(current) and app._approved_plan is None
    _run_gui_hook(monkeypatch, tmp_path, hook)


def test_auto_resume_unchanged_old_plan_and_reordered_approval(monkeypatch, bundle, tmp_path, flashed):
    session, sha, argv = flashed
    done = _no_device(monkeypatch)
    monkeypatch.setenv("F50PRO_PATCH_PUBKEY_HEX", oa.po.OPENWRT_RELEASE_PUBKEY_HEX)
    bundle()
    opts = ["--addon-dir", str(tmp_path), "--addon", "frpc"]
    assert kit.main([*argv, *opts]) == 0
    preview = json.loads((session / "auto_dry_run_report.json").read_bytes())
    assert preview["already_flashed"] and preview["build"]["plan_sha256"] == sha
    args = [*argv, "--execute", "--resume", "--expected-plan-sha256", sha, *opts]
    monkeypatch.setattr(kit, "execute_flash", lambda *a, **k: pytest.fail("flashed again"))
    monkeypatch.setattr(kit, "build_profile", lambda **k: pytest.fail("replaced plan"))
    with pytest.raises(ValueError, match="--expected-addons"):
        kit.main(args)
    assert not done
    confirmed = [*args, "--expected-addons-sha256", preview["optional_addons"]["addons_sha256"]]
    bundle("task-scheduler")
    with pytest.raises(ValueError, match="批准"):
        kit.main([*confirmed, "--addon", "task-scheduler"])
    assert not done
    def install(args, packages, path, digest, auth):
        assert [p.name for p in packages] == ["frpc"] and digest == sha
        assert kit._check_addon_plan(args, path, digest)["profile"] == args.profile
        done.append("addons")
        return {"imported": ["frpc"]}
    monkeypatch.setattr(kit, "_install_addons", install)
    assert kit.main(confirmed) == 0
    assert done == ["openwrt", "android", "addons"]
    assert kit._plan_digest(session / "build/flash_plan.json") == sha
    monkeypatch.setattr(kit, "verify_environment", lambda **kw: {"overall_status": "FAIL"})
    with pytest.raises(RuntimeError, match="基础系统"):
        kit.main(confirmed)
    assert done.count("addons") == 1


@pytest.mark.parametrize("slot", ["a", "b"])
def test_standalone_rechecks_original_device_and_slot(monkeypatch, bundle, tmp_path, flashed, slot):
    session, sha, _ = flashed
    packages = _packages(bundle, tmp_path, "frpc")
    path = session / "build/flash_plan.json"
    profile = json.loads(path.read_bytes())["profile"]
    digest = oa.preview(packages, profile, sha)["addons_sha256"]
    argv = ["addons", "--profile", profile, "--plan", str(path), "--addon-dir", str(tmp_path), "--addon", "frpc",
            "--expected-plan-sha256", sha, "--expected-addons-sha256", digest, "--execute"]
    ssh = Mock()
    connect = Mock(return_value=ssh)
    monkeypatch.setattr(oa.po, "wait_for_openwrt_ssh", connect)
    monkeypatch.setattr(oa.po, "verify_openwrt_target_identity", Mock())
    monkeypatch.setattr(oa.po, "_probe_remote_identity_and_usb_mode", lambda *a, **k: {"linux_slot":slot})
    monkeypatch.setattr(oa.po, "_detect_modular_openwrt", lambda s: {"is_modular": True})
    call = Mock(return_value={"status":"ADDONS_IMPORTED"})
    monkeypatch.setattr(oa, "install", call)
    with pytest.raises(ValueError, match="SSH"):
        kit.main(argv)
    assert not connect.called
    argv += ["--ssh-host-key-sha256", "7"*64]
    if slot == json.loads(path.read_bytes())["openwrt_slot"]:
        assert kit.main(argv) == 0 and call.call_count == 1
    else:
        with pytest.raises(RuntimeError, match="slot"):
            kit.main(argv)
        assert not call.called
    ssh.close.assert_called_once()
    assert connect.call_args.kwargs["pinned_host_key"] == "7"*64
    assert not connect.call_args.kwargs["auto_recover_broken_ncm_serial"]


@pytest.mark.parametrize("name", oa.STAGE3)
def test_all_stage3_need_signed_reference_and_268(name, tmp_path, bundle):
    packs = _packages(bundle, tmp_path, *oa.resolve([name]))
    with pytest.raises(ValueError, match="内核参考包"):
        kit.main(["addons", "--addon", name, "--addon-dir", str(tmp_path)])
    for count in (248, 256):
        with pytest.raises(ValueError, match="268"):
            oa._check_runtime(_runtime(packs, count), packs)
    oa._check_runtime(_runtime(packs), packs)
    assert oa.preview(packs, PROFILE)["packages"][-1]["kernel_reference_sha256"] == oa.KERNEL_SHA


@pytest.mark.parametrize("problem", ["btf", "image", "modules", "release", "abi", "ok"])
def test_signed_kernel_reference_in_memory(monkeypatch, tmp_path, problem):
    def sha(data):
        return hashlib.sha256(data).hexdigest()
    image = b"reference"
    btf = "0" * 64
    data = b"\x7fELF\x02\x01" + b"\x00"*12 + b"\xb7\x00" + f"vermagic={oa.KERNEL} SMP mod_unload aarch64\x00".encode()
    mods = {f"sample{i}.ko":sha(data) for i in range(268)}
    monkeypatch.setitem(oa.KERNEL_BUILDS, 268, (sha(image), btf, oa._modules_digest(mods)))
    archive = io.BytesIO()
    with tarfile.open(mode="w:gz", fileobj=archive) as tf:
        def add(path, raw):
            t = tarfile.TarInfo("./" + path)
            t.size = len(raw)
            tf.addfile(t, io.BytesIO(raw))
        add("Image", image if problem != "image" else b"wrong")
        add("btf.sha256", btf.encode() if problem != "btf" else b"wrong")
        add("kernel.release", oa.KERNEL.encode() if problem != "release" else b"other")
        for name in mods:
            add("modules/" + name, b"missing" if problem=="abi" else data + (b"extra" if problem=="modules" else b""))
    monkeypatch.setattr(oa, "_archive", lambda *a: archive.getvalue())
    if problem == "ok":
        oa.verify_kernel_reference(tmp_path)
    else:
        with pytest.raises(ValueError, match="内核"):
            oa.verify_kernel_reference(tmp_path)


def test_reflash_unavailable_before_preflight_or_backup(monkeypatch, tmp_path, bundle):
    bundle("adguardhome")
    monkeypatch.setattr(kit, "fetch_and_extract", lambda **kw: {})
    monkeypatch.setattr(kit, "assert_preflight_ready", lambda **kw: pytest.fail("started device work"))
    monkeypatch.setattr(oa, "sha256_file", lambda p: "unrecognized")
    args = ["auto", "--profile", PROFILE, "--execute", "--work-dir", str(tmp_path),
            "--addon-dir", str(tmp_path), "--addon", "adguardhome"]
    with pytest.raises(ValueError, match="内核"):
        kit.main(args)
    with pytest.raises(ValueError, match="公钥"):
        kit.main([*args, "--skip-openwrt-updater"])
    with pytest.raises(ValueError, match="OpenWrt"):
        kit.main([*args, "--stay-android"])


def test_key_override_and_old_store_refusal(tmp_path, bundle):
    oa.check_updater(pm.ed25519_pubkey_to_usign(oa.po.OPENWRT_RELEASE_PUBKEY_HEX))
    with pytest.raises(ValueError, match="公钥"):
        oa.check_updater(pm.ed25519_pubkey_to_usign("11" * 32))
    packs = _packages(bundle, tmp_path, "frpc", "cloudflared")
    info = dict(_runtime(packs, 248), modules=oa.LEGACY_MODULES, store=list(oa.STORE_LIMITS)[0])
    oa._check_runtime(info, packs[:1])
    with pytest.raises(ValueError, match="20 MiB"):
        oa._check_runtime(info, [packs[1]._replace(unpacked=21 * oa.MIB)])
    with pytest.raises(RuntimeError, match="BTF"):
        oa._check_runtime(dict(info, btf="other"), packs[:1])


def test_archive_audit_cannot_unpack_approve_or_connect(bundle, tmp_path, monkeypatch, capsys):
    bundle()
    before = set(tmp_path.rglob("*"))

    def forbidden(*args, **kwargs):
        pytest.fail("archive-only audit must not open the payload or contact a device")

    monkeypatch.setattr(oa, "_unpack", forbidden)
    monkeypatch.setattr(oa.gzip, "GzipFile", forbidden)
    monkeypatch.setattr(tarfile, "open", forbidden)
    monkeypatch.setattr(oa.po, "wait_for_openwrt_ssh", forbidden)
    monkeypatch.setattr(oa, "_transfer", forbidden)
    args = ["check-addon-archives", "--addon-dir", str(tmp_path), "--addon", "frpc"]
    assert kit.main(args) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "ARCHIVES_VERIFIED_ONLY"
    assert result["packages"] == [dict(id="frpc", **oa.CATALOG["frpc"]._asdict())]
    assert not result["payload_checked"] and not result["inner_signature_checked"]
    assert not result["device_checked"] and not result["install_approved"]
    assert "addons_sha256" not in result and "plan_sha256" not in result
    assert set(tmp_path.rglob("*")) == before
    for option in ("--execute", "--plan", "--expected-addons-sha256"):
        with pytest.raises(SystemExit) as exc:
            kit.main([*args, option, "unusable"] if option != "--execute" else [*args, option])
        assert exc.value.code == 2


@pytest.mark.parametrize("fault", ["checksum", "outer", "tampered", "missing"])
def test_archive_audit_still_checks_trust(bundle, tmp_path, fault):
    if fault != "missing":
        path = bundle(fault=fault)
        if fault == "tampered":
            raw = path.read_bytes()
            path.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
            Path(str(path) + ".sha256").write_text(hashlib.sha256(path.read_bytes()).hexdigest())
    with pytest.raises(ValueError):
        kit.main(["check-addon-archives", "--addon-dir", str(tmp_path), "--addon", "frpc"])


def test_archive_audit_never_replaces_full_install_checks(bundle, tmp_path, capsys):
    bundle(fault="inner")
    opts = ["--addon-dir", str(tmp_path), "--addon", "frpc"]
    assert kit.main(["check-addon-archives", *opts]) == 0
    assert not json.loads(capsys.readouterr().out)["inner_signature_checked"]
    with pytest.raises(ValueError, match="manifest"):
        kit.main(["addons", *opts])


def test_inert_frpc_member_checked_without_filesystem_extraction(bundle, tmp_path, monkeypatch):
    bundle()
    before = set(tmp_path.rglob("*"))
    deny = lambda *a, **kw: pytest.fail("unexpected disk extraction")
    monkeypatch.setattr(tarfile.TarFile, "extract", deny)
    monkeypatch.setattr(tarfile.TarFile, "extractall", deny)
    package = oa.load_package(tmp_path, "frpc")
    assert package.manifest["files"] == [{
        "path": "/opt/mu300/lib/frpc/bin/frpc", "mode": "0644",
        "size": len(INERT), "sha256": hashlib.sha256(INERT).hexdigest(),
    }]
    assert set(tmp_path.rglob("*")) == before


@pytest.mark.parametrize("event,args", [
    ("os.mkdir", ("work/packstage_frpc_sample", 0o700, -1)),
    ("open", (r"work\files\opt\mu300\lib\frpc\bin\frpc", "w", os.O_WRONLY | os.O_CREAT)),
    ("open", (b"files/usr/sbin/frpc", None, os.O_RDWR)),
    ("os.rename", ("inert.txt", "work/FRPC.EXE", -1, -1)),
    ("os.link", ("inert.txt", "work/frpc", -1, -1)),
    ("os.symlink", ("inert.txt", "work/frpc", -1)),
])
def test_no_host_frpc_staging(event, args):
    # Emit the audit event only. No filesystem operation, even on regression.
    with pytest.raises(PermissionError, match="FRP host staging forbidden"):
        sys.audit(event, *args)


def test_synthetic_archive_is_not_the_publisher_input(bundle, tmp_path):
    pinned = oa.CATALOG["frpc"]
    bundle()
    assert oa.CATALOG["frpc"].sha256 != pinned.sha256
    assert oa.CATALOG["frpc"].size < 4096
    assert oa.load_package(tmp_path, "frpc").manifest["total_bytes"] == len(INERT)


@pytest.mark.parametrize("floor", ["", "0.9.0", "1.0.0-hardened", None, False, 0, [], {}, 1,
                                   ["1.0.2-hardened"], "2.0.0"])
def test_floor_retry_never_certifies_a_partial_import(tmp_path, bundle, monkeypatch, floor):
    """The store can replace a pack and then fail before saving its floor."""
    packs = _packages(bundle, tmp_path, "task-scheduler")
    p, = packs
    info = _runtime(packs)
    report = tmp_path / "report.json"
    calls = []

    def partial(ssh, package, initial):
        calls.append(package.name)
        info["items"][p.name].update(pack=_existing(p), floor=floor)

    monkeypatch.setattr(oa, "_probe", lambda *a: deepcopy(info))
    monkeypatch.setattr(oa, "_transfer", partial)
    for phase in ("readback", "preflight"):
        with pytest.raises(RuntimeError, match="版本下限"):
            oa.install(None, packs, report, PROFILE, "1"*64, "a")
        saved = json.loads(report.read_bytes())
        assert saved["status"] == "INCOMPLETE"
        assert saved["pending"] == [p.name] and saved["already_present"] == [] and saved["imported"] == []
        assert info["items"][p.name]["floor"] == floor
        if floor == "":
            review = saved["floor_review"]
            assert review["phase"] == phase and review["missing_floor"] == [p.name]
            assert not review["new_batch_candidates"] and not review["active_without_floor"]
        else:
            assert "floor_review" not in saved
    assert calls == [p.name]


@pytest.mark.parametrize("active", [False, True])
@pytest.mark.parametrize("floor", ["absent", "", "0.9.0", "1.0.0-hardened", "1.0.2-hardened", "v1.0.2-hardened",
                                   "1.0.2", "1.1.0", "bad", None, False, 0, 1, [], {}])
def test_floor_for_existing_pack_requires_exact_record(tmp_path, bundle, monkeypatch, active, floor):
    packs = _packages(bundle, tmp_path, "task-scheduler")
    p, = packs
    assert p.pin.version == "1.0.2-hardened"  # Keeps the exact-match case above live.
    info = _runtime(packs)
    item = info["items"][p.name]
    item.update(pack=_existing(p), active=active, floor=floor)
    if floor == "absent":
        del item["floor"]
    before = deepcopy(info)
    report = tmp_path / "report.json"
    monkeypatch.setattr(oa, "_probe", lambda *a: info)
    monkeypatch.setattr(oa, "_transfer", lambda *a: pytest.fail("attempted to repair an existing pack"))
    if floor == p.pin.version:
        result = oa.install(None, packs, report, PROFILE, "1"*64, "a")
        assert result["status"] == "ADDONS_IMPORTED" and result["already_present"] == [p.name]
        assert result["previously_active"] == ([p.name] if active else [])
        assert not result["imported"] and not result["activation_requested"]
    else:
        with pytest.raises(RuntimeError, match="版本下限"):
            oa.install(None, packs, report, PROFILE, "1"*64, "a")
        assert json.loads(report.read_bytes())["status"] == "INCOMPLETE"
    assert info == before


@pytest.mark.parametrize("floor", ["absent", "", "0.9.0", "v0.9.1-hardened", "1.0.0-hardened", "1.0.2-hardened"])
def test_floor_compatibility_only_before_first_install(tmp_path, bundle, monkeypatch, floor):
    packs = _packages(bundle, tmp_path, "task-scheduler")
    p, = packs
    info = _runtime(packs)
    item = info["items"][p.name]
    item["floor"] = floor
    if floor == "absent":
        del item["floor"]
    before = deepcopy(item)
    calls = []

    def install(ssh, package, initial):
        calls.append(package.name)
        assert initial["items"][p.name] == before
        item.update(pack=_existing(p), floor=p.pin.version)

    monkeypatch.setattr(oa, "_probe", lambda *a: deepcopy(info))
    monkeypatch.setattr(oa, "_transfer", install)
    args = (None, packs, tmp_path / "report.json", PROFILE, "1"*64, "a")
    assert oa.install(*args)["imported"] == [p.name]
    assert oa.install(*args)["already_present"] == [p.name]
    assert calls == [p.name]


@pytest.mark.parametrize("floor", [False, 0, None, [], {}, 1, ["0.9.0"], "bad", "0.9.0-bad..suffix",
                                   "1.0.2", "1.1.0"])
def test_floor_invalid_even_for_missing_pack(tmp_path, bundle, monkeypatch, floor):
    packs = _packages(bundle, tmp_path, "task-scheduler")
    info = _runtime(packs)
    info["items"]["task-scheduler"]["floor"] = floor
    monkeypatch.setattr(oa, "_probe", lambda *a: deepcopy(info))
    monkeypatch.setattr(oa, "_transfer", lambda *a: pytest.fail("upload despite invalid floor"))
    with pytest.raises(RuntimeError, match="版本下限"):
        oa.install(None, packs, tmp_path / "report.json", PROFILE, "1"*64, "a")


@pytest.mark.parametrize("state", [None, {}, {"active": False}, {"active": 0, "pack": None},
                                   {"active": True, "pack": None}, {"active": True, "pack": ["bad"]}])
def test_floor_cannot_turn_broken_records_into_install_or_success(tmp_path, bundle, monkeypatch, state):
    packs = _packages(bundle, tmp_path, "task-scheduler")
    info = _runtime(packs)
    info["items"]["task-scheduler"] = state
    monkeypatch.setattr(oa, "_probe", lambda *a: info)
    monkeypatch.setattr(oa, "_transfer", lambda *a: pytest.fail("uploaded over incomplete state"))
    with pytest.raises(RuntimeError):
        oa.install(None, packs, tmp_path / "report.json", PROFILE, "1"*64, "a")


@pytest.mark.parametrize("broken_index", [0, 1])
def test_multi_pack_rechecks_all_floors_then_retry_preserves_state(tmp_path, bundle, monkeypatch, broken_index):
    packs = _packages(bundle, tmp_path, "task-scheduler", "net-toolkit", "nas-share")
    first, second, last = packs
    info = _runtime(packs)
    calls = []
    report = tmp_path / "report.json"
    args = (None, packs, report, PROFILE, "1"*64, "a")
    broken = packs[broken_index]

    def put(ssh, p, initial):
        calls.append(p.name)
        info["items"][p.name].update(pack=_existing(p), floor=p.pin.version)
        if p == second:
            info["items"][broken.name]["floor"] = "0.9.0"

    monkeypatch.setattr(oa, "_probe", lambda *a: deepcopy(info))
    monkeypatch.setattr(oa, "_transfer", put)
    with pytest.raises(RuntimeError, match=broken.name):
        oa.install(*args)
    assert json.loads(report.read_bytes())["status"] == "INCOMPLETE"
    info["boot"] = "new boot"
    info["items"][first.name]["active"] = True
    before = deepcopy(info)
    with pytest.raises(RuntimeError, match=broken.name):
        oa.install(None, list(reversed(packs)), report, PROFILE, "1"*64, "a")
    assert info == before and calls == [first.name, second.name]
    assert json.loads(report.read_bytes())["status"] == "INCOMPLETE"

    # Simulate independent reconciliation. The tool never writes a floor.
    info["items"][broken.name]["floor"] = broken.pin.version
    result = oa.install(*args)
    assert result["status"] == "ADDONS_IMPORTED"
    assert result["previously_active"] == [first.name]
    assert result["already_present"] == [first.name, second.name]
    assert result["imported"] == [last.name] and calls == [p.name for p in packs]


# ③'s read-only Stage 2 observation. Only shape and file counts are used.
# Every path and byte in this test is synthetic. Versions follow the current
# pins. The observed 1.0.0-hardened device versions are covered separately.
LEGACY_COUNTS = {
    "task-scheduler": 7, "terminal-qos": 8, "bt-pan": 7, "nfc-writer": 8,
    "nas-share": 11, "net-toolkit": 20, "adguardhome": 9, "cloudflared": 9,
}


def _legacy_selection():
    packages = []
    paths = {"terminal-qos": ["/usr/bin/python3", "/usr/sbin/nft"],
             "bluetooth": ["/usr/bin/ucode"], "nfc-writer": ["/usr/bin/python3", "/usr/sbin/i2ctransfer"]}
    for name in oa.resolve(list(LEGACY_COUNTS)):
        files = [dict(path=f"/example/{name}/{i}", size=len(INERT), mode="0644",
                      sha256=hashlib.sha256(INERT).hexdigest()) for i in range(LEGACY_COUNTS.get(name, 47))]
        manifest = dict(files=files, requires_addons=["bluetooth"] if name == "bt-pan" else [],
                        requires_paths=paths.get(name, ["/usr/bin/python3"]))
        packages.append(oa.Package(name, oa.CATALOG[name], INERT, manifest, len(files)*len(INERT)))
    info = _runtime(packages)
    for p in packages:
        bt = p.name == "bluetooth"
        info["items"][p.name].update(active=True, floor=p.pin.version if bt else "",
                                     pack=_existing(p), backups=3 if bt else 0)
    assert sum(len(p.manifest["files"]) for p in packages if p.name in LEGACY_COUNTS) == 79
    return packages, info


def test_legacy_floor_lists_all_eight_and_preserves_active_state(tmp_path, monkeypatch):
    from gui.diagnostics import diagnose_failure

    packs, info = _legacy_selection()
    before = deepcopy(info)
    path = tmp_path / "optional-addons.json"
    monkeypatch.setattr(oa, "_probe", lambda *a: info)
    monkeypatch.setattr(oa, "_transfer", lambda *a: pytest.fail("reinstalled a historical package"))
    for selected in (packs, list(reversed(packs))):
        with pytest.raises(RuntimeError, match="版本下限") as error:
            oa.install(None, selected, path, PROFILE, "1"*64, "a")
        saved = json.loads(path.read_bytes())
        review = saved["floor_review"]
        assert saved["status"] == "INCOMPLETE" and not saved["imported"] and not saved["already_present"]
        assert review["phase"] == "preflight"
        assert review["missing_floor"] == [p.name for p in selected if p.name != "bluetooth"]
        assert review["active_without_floor"] == review["missing_floor"]
        assert not review["new_batch_candidates"] and not review["blocked_by_dependency"]
        message = str(error.value)
        assert all(k in message for k in LEGACY_COUNTS) and "bluetooth" not in message
        assert "只读" in message and "addon_floors" in message and "历史" in message
        diag = diagnose_failure(message)
        assert diag["code"] == "ADDON_FLOOR_MISSING" and diag["fix_action"] == "export_diag"
        assert diagnose_failure(message, failure_report={"boots_half_written": True})["code"] == "FLASH_SAFE_STOP"
        assert info == before


def test_legacy_floor_observed_versions_do_not_match_current_pins(tmp_path, monkeypatch):
    from gui.diagnostics import diagnose_failure

    packs, info = _legacy_selection()
    for name in LEGACY_COUNTS:
        info["items"][name]["pack"]["version"] = "1.0.0-hardened"
    before = deepcopy(info)
    path = tmp_path / "optional-addons.json"
    monkeypatch.setattr(oa, "_probe", lambda *a: info)
    monkeypatch.setattr(oa, "_transfer", lambda *a: pytest.fail("overwrote a historical package"))
    with pytest.raises(RuntimeError, match="不会覆盖") as error:
        oa.install(None, packs, path, PROFILE, "1"*64, "a")
    saved = json.loads(path.read_bytes())
    assert saved["status"] == "INCOMPLETE" and not saved["imported"] and not saved["already_present"]
    assert set(saved["package_errors"]) == {"task-scheduler", "terminal-qos"}
    assert saved["floor_review"]["missing_floor"] == [p.name for p in packs if p.name != "bluetooth"]
    assert not saved["floor_review"]["new_batch_candidates"]
    assert diagnose_failure(str(error.value))["code"] == "ADDON_PACKAGE_ERROR"
    assert info == before


@pytest.mark.parametrize("new_first", [True, False])
def test_legacy_floor_requires_explicit_new_batch(tmp_path, monkeypatch, bundle, new_first):
    legacy, fresh = _packages(bundle, tmp_path, "nas-share", "vpn-mesh")
    selection = [fresh, legacy] if new_first else [legacy, fresh]
    info = _runtime(selection)
    info["items"][legacy.name].update(pack=_existing(legacy), active=True)
    before = deepcopy(info)
    path = tmp_path / "optional-addons.json"
    calls = []

    def put(ssh, p, initial):
        calls.append(p.name)
        info["items"][p.name].update(pack=_existing(p), floor=p.pin.version)

    monkeypatch.setattr(oa, "_probe", lambda *a: deepcopy(info))
    monkeypatch.setattr(oa, "_transfer", put)
    with pytest.raises(RuntimeError, match="单独") as err:
        oa.install(None, selection, path, PROFILE, "1"*64, "a")
    saved = json.loads(path.read_bytes())
    assert legacy.name in str(err.value) and fresh.name in str(err.value)
    assert saved["floor_review"]["missing_floor"] == [legacy.name]
    assert saved["floor_review"]["new_batch_candidates"] == [fresh.name]
    assert saved["status"] == "INCOMPLETE" and calls == [] and info == before
    assert oa.preview([fresh], PROFILE, "1"*64)["addons_sha256"] != saved["addons_sha256"]
    # Only a separate, explicit selection is allowed to import the absent package.
    result = oa.install(None, [fresh], path, PROFILE, "1"*64, "a")
    assert result["status"] == "ADDONS_IMPORTED" and calls == [fresh.name]
    assert "floor_review" not in result
    assert info["items"][legacy.name] == before["items"][legacy.name]


def test_legacy_floor_dependency_does_not_become_a_retry_candidate(tmp_path, monkeypatch, bundle):
    packs = _packages(bundle, tmp_path, "bluetooth", "bt-pan", "bt-extras", "task-scheduler")
    info = _runtime(packs)
    info["items"]["bluetooth"].update(pack=_existing(packs[0]), active=False)
    del info["items"]["bluetooth"]["floor"]
    before = deepcopy(info)
    monkeypatch.setattr(oa, "_probe", lambda *a: info)
    monkeypatch.setattr(oa, "_transfer", lambda *a: pytest.fail("auto split mixed batch"))
    path = tmp_path / "report.json"
    with pytest.raises(RuntimeError, match="bluetooth"):
        oa.install(None, packs, path, PROFILE, "1"*64, "a")
    review = json.loads(path.read_bytes())["floor_review"]
    assert review["missing_floor"] == ["bluetooth"] and not review["active_without_floor"]
    assert review["blocked_by_dependency"] == ["bt-pan", "bt-extras"]
    assert review["new_batch_candidates"] == ["task-scheduler"]
    assert info == before


def _dependency_snapshot():
    names = ["task-scheduler", "storage-pro", "bluetooth", "bt-pan", "bt-extras", "nas-share"]
    packs = [oa.Package(n, oa.CATALOG[n], INERT,
                        dict(files=[], requires_paths=[], requires_addons=["bluetooth"] if n in oa.BT else []),
                        len(INERT)) for n in names]
    info = _runtime(packs)
    for p in packs[1:3]:
        info["items"][p.name].update(pack=_existing(p), floor=p.pin.version)
    return packs, info


@pytest.fixture
def probe_store(tmp_path):
    # Execute only the remote helpers and store reads against a synthetic tree.
    # Never evaluate the mount, boot or kernel paths on the test host.
    source = oa._PROBE
    functions = [n for n in ast.parse(source).body if isinstance(n, ast.FunctionDef)]
    checks = source.split("root = current_root(state)\n", 1)[1].split("check(os.access(", 1)[0]
    checks += "floors = " + source.split("floors = ", 1)[1].split("out = dict(root=", 1)[0]
    base, cfg = tmp_path / "store", tmp_path / "cfg"
    state = base / "state"
    root = state / "rootfs" / "test"
    for directory in (root, cfg, base / "packs"):
        directory.mkdir(parents=True)
    env = dict(os=os, stat=stat, hashlib=hashlib, json=json, Path=Path,
               base=base, state=state, root=root, cfg=cfg, active=set())
    exec(compile(ast.Module(body=functions, type_ignores=[]), "<store-helpers>", "exec"), env)
    env["checks"] = compile(checks, "<store-snapshot>", "exec")
    return env


@pytest.mark.parametrize("phase", [0, 1, 2], ids=["preflight", "first_readback", "second_readback"])
@pytest.mark.parametrize("error", [errno.EIO, errno.EACCES, errno.ENOTDIR])
@pytest.mark.parametrize("target", ["parent", "child", "floor", "receipt", "transaction", "intents"])
def test_floor_probe_io_never_infers_absence(probe_store, monkeypatch, tmp_path, phase, error, target):
    from gui.diagnostics import diagnose_failure

    env = probe_store
    packs, runtime = _dependency_snapshot()
    names = [p.name for p in packs]
    env["params"] = dict(names=names)
    env["files_for"] = lambda p: runtime["items"][p.name]["pack"]
    folders = env["base"] / "packs"
    root = env["root"]
    (root / "installed").mkdir()
    (root / "intents").mkdir()
    for p in packs[1:3]:
        (folders / p.name).mkdir()
    version = env["cfg"] / "version.json"
    paths = dict(parent=folders / "bluetooth", child=folders / "bt-pan", floor=version,
                 receipt=root / "installed/bt-pan.json", transaction=env["state"] / "pack-switch.json",
                 intents=root / "intents")
    calls, hits = [], []
    method = "scandir" if target == "intents" else "lstat"
    original = getattr(os, method)

    def fault(path, *args, **kwargs):
        if len(calls) == phase and Path(path) == paths[target] and not hits:
            hits.append(target)
            raise OSError(error, "private detail")
        return original(path, *args, **kwargs)

    def read(ssh, cmd, **kwargs):
        assert oa._PROBE in cmd
        floors = {n: item["floor"] for n, item in runtime["items"].items() if item["floor"]}
        if len(calls) == phase:
            if not phase and target in ("parent", "child"):
                floors.pop("bluetooth")
            if target == "child" and not (folders / "bt-pan").exists():
                (folders / "bt-pan").mkdir()
                runtime["items"]["bt-pan"]["pack"] = _existing(packs[3])
            if target == "floor":
                floors["nas-share"] = "9.0.0"
            if target in ("receipt", "transaction"):
                paths[target].write_text("{}")
            if target == "intents":
                (paths[target] / "case.json").write_text("{}")
        version.write_text(json.dumps(dict(addon_floors=floors)))
        with monkeypatch.context() as patch:
            patch.setattr(os, method, fault)
            try:
                exec(env["checks"], env)
            except OSError as exc:
                assert exc.errno == error
                return 1, "", str(exc)
        return 0, json.dumps(dict(runtime, items=env["items"])), ""

    def put(ssh, p, initial):
        calls.append(p.name)
        (folders / p.name).mkdir()
        runtime["items"][p.name].update(pack=_existing(p), floor=p.pin.version)

    monkeypatch.setattr(oa.po, "ssh_run", read)
    monkeypatch.setattr(oa, "_transfer", put)
    report = tmp_path / "report.json"
    with pytest.raises(RuntimeError, match="只读核查") as exc:
        oa.install(None, packs, report, PROFILE, "1"*64, "a")
    saved = json.loads(report.read_bytes())
    assert hits == [target] and calls == ["task-scheduler", "bt-pan"][:phase]
    assert saved["status"] == "INCOMPLETE" and not saved["runtime_verified"]
    assert saved["notice"] == str(exc.value) and "new_batch_candidates" not in saved["notice"]
    detail = diagnose_failure(saved["notice"])
    assert detail["code"] == "ADDON_PROBE_FAILED" and detail["fix_action"] == "export_diag"
    assert "驱动" not in str(detail)
    assert saved["already_present"] == (["storage-pro", "bluetooth"] if phase else [])
    assert saved["imported"] == (["task-scheduler"] if phase == 2 else [])
    assert saved["pending"] == [n for n in names if n not in saved["already_present"] + saved["imported"]]
    assert not {"floor_review", "package_errors", "version_conflicts"}.intersection(saved)
    assert "private detail" not in str(exc.value) + str(saved)


@pytest.mark.parametrize("fault", ["clean", "extra", "duplicate", "io", "denied", "vanished", "partial", "stat"])
def test_floor_probe_io_manifest_enumeration(probe_store, monkeypatch, fault):
    # A subtree omitted from a glob can hide an unlisted file even when the
    # count of visible files agrees with the manifest.
    pack = probe_store["base"] / "packs/bluetooth"
    files = pack / "files"
    nested = files / "nested"
    nested.mkdir(parents=True)
    item = files / "listed"
    item.write_bytes(INERT)
    spec = dict(path="/listed", mode=oct(stat.S_IMODE(item.stat().st_mode)), size=len(INERT),
                sha256=hashlib.sha256(INERT).hexdigest())
    manifest = dict(addon=pack.name, version="1.0.0", requires_model="f50pro", default_in_base=False,
                    files=[spec, spec] if fault == "duplicate" else [spec])
    (pack / "manifest.json").write_text(json.dumps(manifest))
    if fault != "clean":
        (nested / "extra").write_bytes(INERT)
    scan, lstat = os.scandir, Path.lstat
    hits = []

    @contextlib.contextmanager
    def interrupted():
        def rows():
            yield item
            raise OSError(errno.EIO, "partial listing")
        yield rows()

    def listdir(directory):
        if directory == files and fault == "partial":
            hits.append(fault)
            return interrupted()
        if directory == nested and fault in ("io", "denied", "vanished"):
            hits.append(fault)
            raise OSError(dict(io=errno.EIO, denied=errno.EACCES, vanished=errno.ENOENT)[fault], "unreadable")
        return scan(directory)

    def metadata(path):
        if path == nested and fault == "stat":
            hits.append(fault)
            raise PermissionError()
        return lstat(path)

    with monkeypatch.context() as patch:
        patch.setattr(os, "scandir", listdir)
        patch.setattr(Path, "lstat", metadata)
        if fault == "clean":
            assert probe_store["files_for"](pack)["version"] == manifest["version"]
        elif fault in ("extra", "duplicate"):
            with pytest.raises(ValueError):
                probe_store["files_for"](pack)
        else:
            with pytest.raises(OSError):
                probe_store["files_for"](pack)
            assert hits == [fault]


@pytest.mark.parametrize("error", [errno.EACCES, errno.EIO, errno.ENOTDIR])
def test_floor_probe_io_archive_source_unknown_stops(tmp_path, monkeypatch, error):
    target = tmp_path / "exports/sample"
    original = Path.lstat

    def fault(path):
        if path == target:
            raise OSError(error, "unavailable")
        return original(path)

    (tmp_path / "sample").write_bytes(INERT)
    monkeypatch.setattr(Path, "lstat", fault)
    monkeypatch.setattr(oa, "_read", lambda *a: pytest.fail("ambiguous fallback"))
    with pytest.raises(ValueError, match="本地包来源") as exc:
        oa._archive(tmp_path, "exports", "sample", "sample", "")
    assert "unavailable" not in str(exc.value)


@pytest.mark.parametrize("state", ["new", "legacy", "enabled", "transaction", "intent", "orphan", "wrong_type"])
def test_floor_probe_io_real_absence_and_store_controls(probe_store, state):
    env = probe_store
    packs, runtime = _dependency_snapshot()
    env["params"] = dict(names=["bluetooth", "bt-pan"])
    env["files_for"] = lambda p: runtime["items"][p.name]["pack"]
    root = env["root"]
    if state in ("legacy", "enabled"):
        (env["base"] / "packs/bluetooth").mkdir()
    if state in ("orphan", "enabled"):
        (root / "installed").mkdir()
        (root / "installed/bluetooth.json").write_text("{}")
    if state == "enabled":
        env["active"].add("bluetooth")
    if state == "transaction":
        (env["state"] / "pack-switch.json").write_text("{}")
    if state == "intent":
        (root / "intents").mkdir()
        (root / "intents/.pending.json").write_text("{}")
    if state == "wrong_type":
        (root / "intents").write_text("{}")
    if state in ("transaction", "intent", "orphan", "wrong_type"):
        with pytest.raises(ValueError):
            exec(env["checks"], env)
        return
    exec(env["checks"], env)
    runtime["items"] = env["items"]
    if state == "new":
        assert oa._check_items(runtime, packs[2:4]) == packs[2:4]
    else:
        with pytest.raises(oa._PackageReviewRequired) as exc:
            oa._check_items(runtime, packs[2:4])
        assert exc.value.review["missing_floor"] == ["bluetooth"]
        assert exc.value.review["blocked_by_dependency"] == ["bt-pan"]


@pytest.mark.parametrize("fault", ["payload", "version", "paths", "requires", "child_floor", "child_type",
                                   "both", "no_conflict"])
@pytest.mark.parametrize("blocked", [False, True])
@pytest.mark.parametrize("readback", [False, True])
@pytest.mark.parametrize("active", [False, True])
def test_floor_dependency_facts_survive_independent_errors(tmp_path, monkeypatch, fault, blocked, readback, active):
    from gui.diagnostics import diagnose_failure

    packs, initial = _dependency_snapshot()
    initial["items"]["bluetooth"]["active"] = active
    observed = deepcopy(initial)
    items = observed["items"]
    if blocked:
        observed["manager"] = OBSERVED_MANAGER
    if readback:
        items["task-scheduler"].update(pack=_existing(packs[0]), floor=packs[0].pin.version)
    if fault != "no_conflict":
        items["storage-pro"]["pack"]["version"] = items["storage-pro"]["floor"] = "1.0.3-hardened"
    parent = items["bluetooth"]
    if active:
        del parent["floor"]
    else:
        parent["floor"] = ""
    errors = set()
    if fault in ("payload", "version", "paths", "requires", "both", "no_conflict"):
        key = fault if fault in ("version", "paths", "requires") else "payload"
        parent["pack"][key] = dict(version="1.0.1-hardened", payload="f"*64, paths=["/old"],
                                   requires=["legacy"])[key]
        errors.add("bluetooth")
    if fault in ("child_floor", "child_type", "both", "no_conflict"):
        items["bt-pan"]["floor"] = ["private detail"] if fault == "child_type" else "9.0.0-hardened"
        errors.add("bt-pan")
    if fault == "both":
        items["bt-extras"]["floor"] = "invalid"
        errors.add("bt-extras")
    before = deepcopy(observed)
    calls = []
    monkeypatch.setattr(oa, "_probe", lambda *a: deepcopy(initial) if readback and not calls else observed)
    monkeypatch.setattr(oa, "_transfer", lambda ssh, p, info: calls.append(p.name))
    path = tmp_path / "report.json"
    for order in (packs, [packs[0], *reversed(packs[1:])]):
        calls.clear()
        for retry in (False, True):
            with pytest.raises(RuntimeError) as exc:
                oa.install(None, order, path, PROFILE, "1"*64, "a")
            saved = json.loads(path.read_bytes())
            assert saved["status"] == "INCOMPLETE" and saved["notice"] == str(exc.value)
            assert "单独选择" not in saved["notice"] and "private detail" not in path.read_text("utf8")
            assert set(saved["package_errors"]) == errors
            if fault != "no_conflict":
                assert saved["version_conflicts"] == ["storage-pro"]
                assert diagnose_failure(saved["notice"])["code"] == (
                    "ADDON_MANAGER_BLOCKED" if blocked else "ADDON_VERSION_CONFLICT")
            else:
                assert "version_conflicts" not in saved
                detail = diagnose_failure(saved["notice"])
                assert detail["code"] == ("ADDON_MANAGER_BLOCKED" if blocked else "ADDON_PACKAGE_ERROR")
                assert detail["fix_action"] == "export_diag"
                assert "package_errors" in str(detail) and "floor_review" in str(detail)
                assert "驱动" not in str(detail) and "单独选择" not in str(detail)
            review = saved["floor_review"]
            assert review["phase"] == ("readback" if readback and not retry else "preflight")
            assert review["missing_floor"] == ["bluetooth"]
            assert review["active_without_floor"] == (["bluetooth"] if active else [])
            assert review["blocked_by_dependency"] == [p.name for p in order if p.name in oa.BT]
            assert not review["new_batch_candidates"]
            assert "bluetooth" in saved["pending"] and "bluetooth" not in saved["already_present"]
            assert not saved["imported"] and observed == before
            assert calls == (["task-scheduler"] if readback else [])


@pytest.mark.parametrize("fault", ["absent", "active_without_pack", "missing_pack", "bad_active", "bad_pack",
                                   "version", "payload", "requires", "paths", "missing_payload", "floor_type"])
@pytest.mark.parametrize("name", ["bluetooth", "storage-pro"])
def test_floor_dependency_facts_require_valid_installed_record(tmp_path, monkeypatch, fault, name):
    packs, info = _dependency_snapshot()
    state = info["items"][name]
    state["floor"] = ""
    state["pack"]["version"] = "1.0.1-hardened"
    if fault in ("absent", "active_without_pack"):
        state.update(pack=None, active=fault == "active_without_pack")
    elif fault == "bad_active":
        state["active"] = 0
    elif fault == "missing_pack":
        del state["pack"]
    elif fault == "bad_pack":
        state["pack"] = []
    elif fault == "missing_payload":
        del state["pack"]["payload"]
    elif fault == "floor_type":
        state["floor"] = False
    else:
        state["pack"][fault] = dict(version="", payload="not-a-digest", requires=[False], paths=None)[fault]
    # A separate blocker prevents a genuinely absent package from being transferred.
    info["items"]["nas-share"]["floor"] = "9.0.0"
    monkeypatch.setattr(oa, "_probe", lambda *a: deepcopy(info))
    monkeypatch.setattr(oa, "_transfer", lambda *a: pytest.fail("unconfirmed installation"))
    path = tmp_path / "report.json"
    with pytest.raises(RuntimeError):
        oa.install(None, packs, path, PROFILE, "1"*64, "a")
    saved = json.loads(path.read_bytes())
    assert saved["status"] == "INCOMPLETE" and "floor_review" not in saved
    assert name in saved["pending"] and (name in saved["package_errors"]) == (fault != "absent")
    if name == "storage-pro" and fault in ("payload", "paths", "requires", "missing_payload", "floor_type"):
        assert saved["version_conflicts"] == [name] and saved["notice"].startswith("ADDON_VERSION_CONFLICT")


@pytest.mark.parametrize("state", [None, {}, dict(active=True, pack=None), dict(active=0, pack=None),
                                   dict(active=False, pack={}), dict(active=False, pack=[])])
def test_floor_dependency_facts_require_confirmed_absence_for_child(state):
    packs, info = _dependency_snapshot()
    info["items"]["bluetooth"]["floor"] = ""
    info["items"]["bt-pan"] = state
    with pytest.raises(oa._PackageReviewRequired) as exc:
        oa._check_items(info, packs)
    assert "bt-pan" in exc.value.errors
    assert exc.value.review["blocked_by_dependency"] == ["bt-extras"]
    assert exc.value.review["missing_floor"] == ["bluetooth"]
    assert not exc.value.review["new_batch_candidates"]


@pytest.mark.parametrize("preexisting", [True, False])
def test_legacy_floor_loss_during_readback_stops_batch(tmp_path, monkeypatch, bundle, preexisting):
    packs = _packages(bundle, tmp_path, "nas-share", "terminal-qos", "task-scheduler")
    first, second, last = packs
    info = _runtime(packs)
    if preexisting:
        info["items"][first.name].update(pack=_existing(first), floor=first.pin.version, active=True)
    calls = []

    def put(ssh, p, initial):
        calls.append(p.name)
        info["items"][p.name].update(pack=_existing(p), floor=p.pin.version)
        if p == second:
            info["items"][first.name]["floor"] = ""

    path = tmp_path / "report.json"
    monkeypatch.setattr(oa, "_probe", lambda *a: deepcopy(info))
    monkeypatch.setattr(oa, "_transfer", put)
    with pytest.raises(RuntimeError, match="本轮读回"):
        oa.install(None, packs, path, PROFILE, "1"*64, "a")
    saved = json.loads(path.read_bytes())
    assert calls == ([second.name] if preexisting else [first.name, second.name])
    assert saved["status"] == "INCOMPLETE" and saved["pending"] == [p.name for p in packs]
    assert saved["imported"] == saved["already_present"] == []
    assert saved["floor_review"]["phase"] == "readback"
    assert saved["floor_review"]["missing_floor"] == [first.name]
    assert not saved["floor_review"]["new_batch_candidates"]
    # Only another complete preflight can identify the still absent last pack.
    before = deepcopy(info)
    with pytest.raises(RuntimeError, match=last.name):
        oa.install(None, packs, path, PROFILE, "1"*64, "a")
    assert json.loads(path.read_bytes())["floor_review"]["new_batch_candidates"] == [last.name]
    assert info == before


# Observation for rejection tests only. The store is pinned, the manager isn't.
OBSERVED_MANAGER = "3dfadf73ae9298873b335c6fde5a3b2641d9dc5d1d7e331c048dca282d61314d"
OBSERVED_STORE = "88b0f9340ee38283aa64b30acc04166824287c8d0068a7574d6ef06c5aff5416"


@pytest.mark.parametrize("legacy", [True, False])
def test_component_refusal_preserves_independent_package_evidence(tmp_path, monkeypatch, legacy):
    from gui.diagnostics import diagnose_failure

    assert OBSERVED_MANAGER not in oa.MANAGERS and OBSERVED_STORE in oa.STORE_LIMITS
    if legacy:
        packs, info = _legacy_selection()
        # A new selection must not be recommended while the runtime is blocked.
        extra = oa.Package("vpn-mesh", oa.CATALOG["vpn-mesh"], INERT,
                           dict(files=[], requires_paths=[], requires_addons=[]), 7)
        packs.append(extra)
        info["items"][extra.name] = dict(pack=None, active=False, floor="")
    else:
        packs = [oa.Package(name, oa.CATALOG[name], INERT,
                            dict(files=[], requires_paths=[], requires_addons=["bluetooth"] if name in oa.BT else []),
                            len(INERT)) for name in oa.resolve(list(oa.STAGE3))]
        info = _runtime(packs)
        for p in packs:
            info["items"][p.name].update(pack=_existing(p), floor=p.pin.version)
    info.update(manager=OBSERVED_MANAGER, store=OBSERVED_STORE)
    before = deepcopy(info)
    probe = Mock(return_value=info)
    monkeypatch.setattr(oa, "_probe", probe)
    monkeypatch.setattr(oa, "_transfer", lambda *a: pytest.fail("unrecognized manager"))
    with pytest.raises(RuntimeError, match="管理器") as direct:
        oa._check_runtime(info, packs)
    assert "商店摘要匹配" in str(direct.value)
    path = tmp_path / "report.json"
    with pytest.raises(RuntimeError, match="ADDON_MANAGER_BLOCKED") as error:
        oa.install(None, packs, path, PROFILE, "1"*64, "a")
    saved = json.loads(path.read_bytes())
    assert saved["status"] == "INCOMPLETE" and not saved["runtime_verified"]
    assert not saved["already_present"] and not saved["imported"]
    assert saved["pending"] == [p.name for p in packs]
    review = saved["component_review"]
    assert review["manager"]["status"] == "UNRECOGNIZED" and review["store"]["status"] == "MATCHED"
    assert review["manager"]["sha256_prefix"] == "3dfadf73ae92" and review["phase"] == "preflight"
    assert saved["notice"] == str(error.value) and "单独选择" not in saved["notice"]
    assert review["package_evidence"] == ("MISSING_FLOOR" if legacy else "MATCHED")
    if legacy:
        assert saved["floor_review"]["missing_floor"] == list(LEGACY_COUNTS)
        assert not saved["floor_review"]["new_batch_candidates"]
        assert "单独选择" not in str(error.value)
    else:
        assert "floor_review" not in saved
    diag = diagnose_failure(str(error.value))
    assert diag["code"] == "ADDON_MANAGER_BLOCKED" and diag["fix_action"] == "export_diag"
    assert "管理器" in diag["title"]
    assert diagnose_failure(str(error.value), failure_report={"boots_half_written": True})["code"] == "FLASH_SAFE_STOP"
    assert info == before and probe.call_count == 1


@pytest.mark.parametrize("manager,store,code", [
    (sorted(oa.MANAGERS)[0], "a"*64, "ADDON_STORE_BLOCKED"),
    (OBSERVED_MANAGER, "a"*64, "ADDON_COMPONENTS_BLOCKED"),
    (OBSERVED_MANAGER, OBSERVED_STORE, "ADDON_MANAGER_BLOCKED"),
    (None, OBSERVED_STORE, "ADDON_MANAGER_BLOCKED"),
    (["private detail"], {"private detail": 1}, "ADDON_COMPONENTS_BLOCKED"),
    ("private detail", OBSERVED_STORE, "ADDON_MANAGER_BLOCKED"),
    (sorted(oa.MANAGERS)[1], OBSERVED_STORE, "ADDON_COMPONENTS_MATCHED"),
], ids=["store-only", "both", "manager-only", "missing", "wrong-types", "invalid", "both-known"])
def test_component_cli_read_only(tmp_path, monkeypatch, capsys, manager, store, code):
    from gui.diagnostics import diagnose_failure

    for attr in ("_probe", "_transfer", "install", "load_package"):
        monkeypatch.setattr(oa, attr, lambda *a, **k: pytest.fail("unexpected operation"))
    monkeypatch.setattr(oa.po, "ssh_run", lambda *a, **k: pytest.fail("SSH"))
    path = tmp_path / "evidence.json"
    data = dict(manager=manager, store=store, runtime=True, manager_recognized=True, store_recognized=True,
                root="private detail", boot="private detail", items={"private detail": {}})
    blob = json.dumps(data).encode()
    path.write_bytes(blob)
    args = ["check-addon-components", "--evidence", str(path)]
    success = code == "ADDON_COMPONENTS_MATCHED"
    assert kit.main(args) == (0 if success else 1)
    raw = capsys.readouterr().out
    result = json.loads(raw)
    assert "private detail" not in raw and path.read_bytes() == blob
    assert result["code"] == code and not result["runtime_verified"] and not result["install_approved"]
    if not success:
        assert diagnose_failure(result["notice"])["code"] == code
        with pytest.raises(RuntimeError, match=code):
            oa._check_runtime(dict(_runtime([]), **data), [])
    if manager is None or not isinstance(manager, str) or len(manager) != 64:
        assert result["manager"]["status"] == "UNAVAILABLE"
    with pytest.raises(SystemExit) as rejected:
        kit.main([*args, "--execute"])
    assert rejected.value.code == 2


@pytest.mark.parametrize("field", ["store", "manager"])
def test_component_change_even_between_pinned_versions_stops_readback(tmp_path, monkeypatch, bundle, field):
    packs = _packages(bundle, tmp_path, "task-scheduler", "nas-share")
    info = _runtime(packs)
    other = next(s for s in (oa.MANAGERS if field == "manager" else oa.STORE_LIMITS) if s != info[field])
    path = tmp_path / "report.json"
    calls = []

    def put(ssh, p, initial):
        calls.append(p.name)
        info["items"][p.name].update(pack=_existing(p), floor=p.pin.version)
        info[field] = other

    monkeypatch.setattr(oa, "_probe", lambda *a: deepcopy(info))
    monkeypatch.setattr(oa, "_transfer", put)
    with pytest.raises(RuntimeError, match="已变化"):
        oa.install(None, packs, path, PROFILE, "1"*64, "a")
    saved = json.loads(path.read_bytes())
    review = saved["component_review"]
    assert review[field]["status"] == "CHANGED" and review["phase"] == "readback"
    assert saved["status"] == "INCOMPLETE" and not saved["runtime_verified"] and not saved["imported"]
    assert calls == ["task-scheduler"]


@pytest.mark.parametrize("payload", [b"[]", b"{", b'{"manager":"a","manager":"b"}', b" "*65537])
def test_component_evidence_rejects_ambiguous_or_invalid_json(tmp_path, payload):
    path = tmp_path / "evidence.json"
    path.write_bytes(payload)
    with pytest.raises(ValueError, match="JSON"):
        oa.check_component_file(path)


@pytest.mark.parametrize("issue", ["content", "floor_type", "public_key", "absent"])
def test_component_block_never_recommends_install_or_overrides_conflicts(tmp_path, monkeypatch, bundle, issue):
    packs = _packages(bundle, tmp_path, "task-scheduler")
    p, = packs
    info = dict(_runtime(packs), manager=OBSERVED_MANAGER, store="0"*64)
    item = info["items"][p.name]
    if issue != "absent":
        item.update(pack=_existing(p), floor=p.pin.version)
    if issue == "content":
        item["pack"]["payload"] = "private detail"
    if issue == "floor_type":
        item["floor"] = {"private detail": True}
    if issue == "public_key":
        info["key"] = "private detail"
    path = tmp_path / "report.json"
    monkeypatch.setattr(oa, "_probe", lambda *a: deepcopy(info))
    monkeypatch.setattr(oa, "_transfer", lambda *a: pytest.fail("blocked components"))
    with pytest.raises(RuntimeError, match="ADDON_COMPONENTS_BLOCKED") as err:
        oa.install(None, packs, path, PROFILE, "1"*64, "a")
    saved = json.loads(path.read_bytes())
    assert saved["component_review"]["package_evidence"] == ("ABSENT" if issue == "absent" else "UNVERIFIED")
    assert "floor_review" not in saved and "private detail" not in path.read_text(encoding="utf-8")
    assert "private detail" not in str(err.value) and "单独选择" not in saved["notice"]


def test_component_and_floor_change_together_revokes_prior_confirmation(tmp_path, monkeypatch, bundle):
    packs = _packages(bundle, tmp_path, "task-scheduler", "nas-share")
    first, second = packs
    info = _runtime(packs)
    info["items"][first.name].update(pack=_existing(first), floor=first.pin.version, active=True)
    path = tmp_path / "report.json"

    def put(ssh, package, initial):
        assert package == second
        info["items"][first.name]["floor"] = ""
        info["items"][second.name].update(pack=_existing(second), floor=second.pin.version)
        info["manager"] = OBSERVED_MANAGER

    monkeypatch.setattr(oa, "_probe", lambda *a: deepcopy(info))
    monkeypatch.setattr(oa, "_transfer", put)
    with pytest.raises(RuntimeError, match="ADDON_MANAGER_BLOCKED"):
        oa.install(None, packs, path, PROFILE, "1"*64, "a")
    saved = json.loads(path.read_bytes())
    assert saved["component_review"]["phase"] == "readback"
    assert saved["floor_review"]["missing_floor"] == [first.name]
    assert saved["pending"] == [first.name, second.name] and not saved["already_present"] and not saved["imported"]


@pytest.mark.parametrize("fault", ["missing", "link", "no_exec", "read_error", "normal"])
def test_component_probe_keeps_regular_file_and_executable_checks(fault):
    # Exercise the exact remote helpers without evaluating the device paths.
    functions = [node for node in ast.parse(oa._PROBE).body
                 if isinstance(node, ast.FunctionDef) and node.name in {"sha", "regular", "component"}]
    fake_os = Mock(X_OK=os.X_OK)
    fake_os.access.return_value = fault != "no_exec"
    env = {"os": fake_os, "hashlib": hashlib, "stat": stat}
    exec(compile(ast.Module(body=functions, type_ignores=[]), "<component-probe>", "exec"), env)
    target = Mock()
    target.lstat.return_value.st_mode = stat.S_IFLNK if fault == "link" else stat.S_IFREG
    if fault == "missing":
        target.lstat.side_effect = FileNotFoundError()
    target.read_bytes.return_value = INERT
    if fault == "read_error":
        target.read_bytes.side_effect = OSError("private detail")
    digest = hashlib.sha256(INERT).hexdigest()
    assert env["component"](target, executable=True) == (digest if fault == "normal" else None)
    fake_os.access.assert_called_once_with(target, os.X_OK)
    if fault in ("missing", "link", "no_exec"):
        target.read_bytes.assert_not_called()
    assert env["component"](target) == (digest if fault in ("normal", "no_exec") else None)


OWNERSHIP_IDS = ("storage-pro", "vpn-mesh")
OWNERSHIP_VERSIONS = {"storage-pro": "1.0.9-hardened", "vpn-mesh": "1.0.10-hardened"}
# The eight packages replaced between modular b58da90 and 7eb515f.
CURRENT_PINS = {
    "task-scheduler": oa.Pin("1.0.2-hardened", 23636, "1f776636f4891cff150c2936d6a295eb5fe602072cc9ad31e8f429a36e5461ce"),
    "terminal-qos": oa.Pin("1.0.2-hardened", 20569, "af27e4da30a8dc1d75df77060c40ec71f65b7c5fa94d4ce703a914c373786bf5"),
    "dae-proxy": oa.Pin("1.0.3-hardened", 12381131, "35fd931633d33ba25348e188984e6476bcd1e0225d3976c75e0fd934778386a3"),
    "vpn-mesh": oa.Pin("1.0.10-hardened", 1097942, "fd8fd89dc0d1ae695796187120c2004326a9bce441e1211dd5dae619cde3d15d"),
    "bt-extras": oa.Pin("1.0.7-hardened", 20381, "91fa95131e77aeddaa913dbd1f33e4d9f3c0f5b3f98660f3c44f8c32ac951f3d"),
    "usb-peripherals": oa.Pin("1.0.7-hardened", 677629, "acf1e4ef4a24815aaee0fbf5f98938eef72d5077f2737e59c41cb20a24a09c62"),
    "storage-pro": oa.Pin("1.0.9-hardened", 4104558, "b81850591eb7bef86f2923b6a0eb259d9d15d1edd8c252dc8d60f9ba6b0c237f"),
    "hw-lab": oa.Pin("1.0.6-hardened", 546810, "4926fa9cf573e8b10bc59184b654c2335807e5334d3297ac391eebde8bddf064"),
}
PREVIOUS_CATALOG_SHA256 = "20056fcb553cb670256a147fb009fa81a68437f722f1a924a4f0b8cae66f9bf4"
PREVIOUS_PINS = {
    "task-scheduler": oa.Pin("1.0.0-hardened", 21140, "8b4e0c4a19cf6f78e44be83bfb3ec3c718c7bf6245667a4ae6fe8b5111a8f451"),
    "terminal-qos": oa.Pin("1.0.0-hardened", 18186, "670f612b7227be55652cc8d0d6d122bdefe11a8fd6d0e9ad5c77f4d3079fc0bf"),
    "dae-proxy": oa.Pin("1.0.1-hardened", 12378803, "e9010bd8a42c1b4552320c752ca069b72372d526fcab5dc79954c0a0e30f876c"),
    "vpn-mesh": oa.Pin("1.0.3-hardened", 1092866, "b12f215688cd26cefc70af7a4945022fd5b093add27ae98ae5c0086e38484498"),
    "bt-extras": oa.Pin("1.0.2-hardened", 16275, "862332706ddea7f1571f526e6fc8d567ca69af44f46eb5727913c38c8bc329ac"),
    "usb-peripherals": oa.Pin("1.0.2-hardened", 668099, "f99abe9d19052b3c0e9ae0d0545c021f22ee1bdd28333d120604fb9b39073464"),
    "storage-pro": oa.Pin("1.0.4-hardened", 4098651, "dde8d8a2b4ef8f42dd2841e46c1ce3b734d7f3ca130023098ff99bcec3e362ab"),
    "hw-lab": oa.Pin("1.0.1-hardened", 542216, "2623d9ceea7a78a12da50fc149c09a46b8d373909498908be56e57699db3ab50"),
}


def test_ownership_catalog_and_empty_plan(monkeypatch, capsys):
    monkeypatch.setattr(oa, "_archive", lambda *a: pytest.fail("archive read without selection"))
    assert kit.main(["addons"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert not data["packages"] and not data["activation_requested"]
    assert data["catalog_sha256"] == "2da94ee6af5a5f0dfad35c9e84a704a1c2bdfb0a46184839d5bd8b2443b040dd"
    assert len(data["catalog"]) == 16
    for name, pin in CURRENT_PINS.items():
        assert data["catalog"][name] == pin._asdict()
        assert not set(pin).intersection(PREVIOUS_PINS[name])
    assert all(CURRENT_PINS[name].version == version for name, version in OWNERSHIP_VERSIONS.items())
    for name in set(data["catalog"]) - set(CURRENT_PINS):
        assert data["catalog"][name]["version"] == ("1.0.2-hardened" if name == "bluetooth" else "1.0.0-hardened")


@pytest.mark.parametrize("selection", [("storage-pro",), ("vpn-mesh",), OWNERSHIP_IDS,
                                       ("vpn-mesh", "storage-pro", "vpn-mesh")])
def test_ownership_preview_cli_gui_and_prior_approval(selection, tmp_path, bundle, monkeypatch, capsys):
    from gui.flasher_app import _addon_approval, _addon_args

    unique = list(dict.fromkeys(selection))
    for name in unique:
        bundle(name)
    kernel = Mock()
    monkeypatch.setattr(oa, "verify_kernel_reference", kernel)
    monkeypatch.setattr(oa, "_probe", lambda *a: pytest.fail("device probe during preview"))
    args = ["addons", "--profile", PROFILE, "--addon-dir", str(tmp_path)]
    for name in selection:
        args.extend(["--addon", name])
    assert kit.main(args) == 0
    data = json.loads(capsys.readouterr().out)
    kernel.assert_called_once_with(tmp_path)
    assert [p["id"] for p in data["packages"]] == unique
    assert data["install_only"] and not data["activation_requested"] and not data["runtime_verified"]
    cfg = dict(profile=PROFILE, addons=unique, addon_dir=str(tmp_path))
    approval = _addon_approval(cfg, {"optional_addons": data})
    if "storage-pro" in unique:
        with pytest.raises(ValueError, match="storage-pro"):
            _addon_args(cfg, approval)
    else:
        assert _addon_args(cfg, approval)[-1] == data["addons_sha256"]
    assert "归属" in approval["addon_note"]
    for row in data["packages"]:
        expected = "nfs_exports_owned" if row["id"] == "storage-pro" else "plugin_link_owned"
        assert row["ownership_check"] == expected and row["version"] == OWNERSHIP_VERSIONS[row["id"]]
        assert f"{row['id']} {row['version']} " in approval["addon_note"]
        assert row["requires_modules"] == [268] and row["requires_paths"] == ["/usr/bin/python3"]
        assert row["requires"] == [] and row["legacy_store_supported"] is True
    packs = [oa.load_package(tmp_path, name) for name in unique]
    historical = [p._replace(pin=oa.Pin("1.0.2-hardened", 19, "a"*64)) for p in packs]
    old = oa.preview(historical, PROFILE)["addons_sha256"]
    opts = kit.build_parser().parse_args([*args, "--expected-addons-sha256", old])
    with pytest.raises(ValueError, match="重新预览"):
        oa.check_approval(opts, packs, "")


@pytest.mark.parametrize("profile", [PROFILE, "3-dual-full"])
@pytest.mark.parametrize("selection", [("storage-pro",), ("vpn-mesh",), OWNERSHIP_IDS, OWNERSHIP_IDS[::-1],
                                       ("task-scheduler", "nas-share"), ("bt-extras",), oa.STAGE3,
                                       ("nas-share",), ("bt-pan", "net-toolkit")])
def test_ownership_only_replaced_packages_invalidate_approval(tmp_path, bundle, monkeypatch, profile, selection):
    from gui.flasher_app import _addon_approval, _addon_args

    packs = _packages(bundle, tmp_path, *oa.resolve(list(selection)))
    plan = "9"*64
    current = oa.preview(packs, profile, plan)
    previous = [p._replace(pin=PREVIOUS_PINS.get(p.name, p.pin)) for p in packs]
    with monkeypatch.context() as past:
        past.setattr(oa, "CATALOG_SHA256", PREVIOUS_CATALOG_SHA256)
        old = oa.preview(previous, profile, plan)
    cfg = dict(profile=profile, addons=list(selection), addon_dir=str(tmp_path))
    approval = _addon_approval(cfg, {"optional_addons": old})
    if "storage-pro" in selection:
        with pytest.raises(ValueError, match="storage-pro"):
            _addon_args(cfg, approval)
        cli_args = [
            "--addon-dir", str(tmp_path),
            *(x for n in selection for x in ("--addon", n)),
            "--expected-addons-sha256", old["addons_sha256"],
        ]
    else:
        cli_args = _addon_args(cfg, approval)
    opts = kit.build_parser().parse_args(["addons", "--profile", profile, *cli_args])
    assert old["catalog_sha256"] != current["catalog_sha256"]
    assert opts.expected_addons_sha256 == old["addons_sha256"]
    if PREVIOUS_PINS.keys() & set(selection):
        assert old["addons_sha256"] != current["addons_sha256"]
        with pytest.raises(ValueError, match="重新预览"):
            oa.check_approval(opts, packs, plan)
    else:
        assert old["addons_sha256"] == current["addons_sha256"]
        oa.check_approval(opts, packs, plan)
    # Vary only the plan, so an obsolete package digest cannot mask a missing plan check.
    opts.expected_addons_sha256 = current["addons_sha256"]
    oa.check_approval(opts, packs, plan)
    with pytest.raises(ValueError, match="重新预览"):
        oa.check_approval(opts, packs, "8"*64)


@pytest.mark.parametrize("name", OWNERSHIP_IDS)
@pytest.mark.parametrize("fault", ["missing", "old_only", "no_sig", "no_sha", "truncated", "replaced",
                                   "outer", "inner", "version", "dependency", "payload"])
def test_ownership_incomplete_or_substituted_archive(tmp_path, bundle, name, fault):
    if fault == "old_only":
        old = f"{name}-1.0.2-hardened"
        (tmp_path / old).mkdir()
        (tmp_path / old / f"f50pro-addon-{old}.tar.gz").write_bytes(INERT)
    elif fault != "missing":
        archive = bundle(name, fault=fault)
        if fault in ("no_sig", "no_sha"):
            Path(str(archive) + (".sig" if fault == "no_sig" else ".sha256")).unlink()
        if fault in ("truncated", "replaced"):
            data = archive.read_bytes()
            body = data[:-1] if fault == "truncated" else data[:-1] + bytes([data[-1] ^ 1])
            archive.write_bytes(body)
            Path(str(archive) + ".sha256").write_text(hashlib.sha256(body).hexdigest())
    with pytest.raises(ValueError):
        oa.load_package(tmp_path, name)


# Spans older versions, each current pin in turn, and one newer than both.
@pytest.mark.parametrize("version", [f"1.0.{patch}-hardened" for patch in range(12)])
@pytest.mark.parametrize("active", [True, False])
@pytest.mark.parametrize("known_manager", [True, False])
def test_ownership_no_overwrite_or_implicit_upgrade(tmp_path, bundle, monkeypatch, version, active, known_manager):
    from gui.diagnostics import diagnose_failure

    packs = _packages(bundle, tmp_path, "task-scheduler", *OWNERSHIP_IDS)
    info = _runtime(packs)
    if not known_manager:
        info["manager"] = OBSERVED_MANAGER
    for p in packs[1:]:
        info["items"][p.name].update(active=active, floor=version, pack=dict(_existing(p), version=version))
    before = deepcopy(info)
    monkeypatch.setattr(oa, "_probe", lambda *a: deepcopy(info))
    monkeypatch.setattr(oa, "_transfer", lambda *a: pytest.fail("unexpected upload"))
    path = tmp_path / "report.json"
    for order in (packs, list(reversed(packs))):
        with pytest.raises(RuntimeError, match="不会覆盖") as err:
            oa.install(None, order, path, PROFILE, "1"*64, "a")
        saved = json.loads(path.read_bytes())
        conflicts = [p.name for p in order if p.name in OWNERSHIP_IDS and version != OWNERSHIP_VERSIONS[p.name]]
        assert conflicts and saved["version_conflicts"] == conflicts
        assert "floor_review" not in saved
        assert all((name in str(err.value)) == (name in conflicts) for name in OWNERSHIP_IDS)
        assert saved["status"] == "INCOMPLETE" and not saved["imported"] and not saved["already_present"]
        code = diagnose_failure(str(err.value))["code"]
        assert code == ("ADDON_VERSION_CONFLICT" if known_manager else "ADDON_MANAGER_BLOCKED")
        if not known_manager:
            assert saved["component_review"]["code"] == "ADDON_MANAGER_BLOCKED"
            assert saved["component_review"]["package_evidence"] == "VERSION_CONFLICT"
        assert info == before


@pytest.mark.parametrize("order", [OWNERSHIP_IDS, OWNERSHIP_IDS[::-1]])
@pytest.mark.parametrize("failure", ["before_second", "lost_ack", "missing_floor"])
def test_ownership_batch_resume_and_repeat(tmp_path, bundle, monkeypatch, failure, order):
    packs = _packages(bundle, tmp_path, *order)
    info = _runtime(packs)
    calls = []

    def put(ssh, p, initial):
        calls.append(p.name)
        if failure == "before_second" and len(calls) == 2:
            raise TimeoutError("simulated interruption")
        item = info["items"][p.name]
        assert item["pack"] is None and not item["active"]
        item.update(pack=_existing(p), floor=p.pin.version)
        if len(calls) == 2:
            if failure == "lost_ack":
                raise TimeoutError("simulated lost acknowledgement")
            if failure == "missing_floor":
                item["floor"] = ""

    monkeypatch.setattr(oa, "_probe", lambda *a: deepcopy(info))
    monkeypatch.setattr(oa, "_transfer", put)
    path = tmp_path / "report.json"
    args = (None, packs, path, PROFILE, "1"*64, "a")
    with pytest.raises((TimeoutError, RuntimeError)):
        oa.install(*args)
    assert json.loads(path.read_bytes())["status"] == "INCOMPLETE"
    if failure == "missing_floor":
        with pytest.raises(RuntimeError, match="版本下限"):
            oa.install(*args)
        assert calls == list(order) and json.loads(path.read_bytes())["status"] == "INCOMPLETE"
        return
    resumed = oa.install(*args)
    assert resumed["imported"] == ([order[1]] if failure == "before_second" else [])
    done = oa.install(*args)
    assert done["status"] == "ADDONS_IMPORTED" and done["already_present"] == list(order)
    assert {name: item["floor"] for name, item in info["items"].items()} == OWNERSHIP_VERSIONS
    assert not done["imported"] and not done["activation_requested"] and not done["previously_active"]
    assert calls == list(order) + resumed["imported"]


@pytest.mark.parametrize("blocked", [True, False])
def test_ownership_mixed_version_conflicts_and_missing_floor(tmp_path, bundle, monkeypatch, blocked):
    packs = _packages(bundle, tmp_path, "task-scheduler", "nas-share", *OWNERSHIP_IDS)
    info = _runtime(packs)
    if blocked:
        info["manager"] = OBSERVED_MANAGER
    info["items"]["nas-share"].update(pack=_existing(packs[1]), active=True)
    for p in packs[2:]:
        info["items"][p.name].update(pack=dict(_existing(p), version="1.0.1-hardened"), floor="1.0.1-hardened")
    before = deepcopy(info)
    monkeypatch.setattr(oa, "_probe", lambda *a: info)
    monkeypatch.setattr(oa, "_transfer", lambda *a: pytest.fail("batch must stop before transfer"))
    path = tmp_path / "report.json"
    with pytest.raises(RuntimeError, match="版本下限"):
        oa.install(None, packs, path, PROFILE, "1"*64, "a")
    saved = json.loads(path.read_bytes())
    assert saved["version_conflicts"] == list(OWNERSHIP_IDS)
    assert saved["floor_review"]["missing_floor"] == ["nas-share"]
    assert saved["floor_review"]["new_batch_candidates"] == []
    assert saved["status"] == "INCOMPLETE" and info == before


@pytest.mark.parametrize("name", OWNERSHIP_IDS)
@pytest.mark.parametrize("active", [True, False])
@pytest.mark.parametrize("readback", [True, False])
@pytest.mark.parametrize("omit_floor", [False, True])
def test_ownership_same_package_version_conflict_and_missing_floor(
        tmp_path, monkeypatch, name, active, readback, omit_floor):
    from gui.diagnostics import diagnose_failure

    names = [name, "task-scheduler", "nas-share"]
    packs = [oa.Package(n, oa.CATALOG[n], INERT, dict(files=[], requires_paths=[], requires_addons=[]),
                        len(INERT)) for n in names]
    initial = _runtime(packs)
    initial["items"][name].update(active=active, pack=_existing(packs[0]), floor=packs[0].pin.version)
    observed = deepcopy(initial)
    item = observed["items"][name]
    item["pack"]["version"] = "1.0.1-hardened"
    if omit_floor:
        del item["floor"]
    else:
        item["floor"] = ""
    if readback:
        observed["items"][names[1]].update(pack=_existing(packs[1]), floor=packs[1].pin.version)
    before = deepcopy(observed)
    transfers = []
    monkeypatch.setattr(oa, "_probe", lambda *a: initial if readback and not transfers else observed)
    monkeypatch.setattr(oa, "_transfer", lambda ssh, p, info: transfers.append(p.name))
    path = tmp_path / "report.json"
    for attempt in range(2):
        with pytest.raises(oa._PackageReviewRequired) as error:
            oa.install(None, packs, path, PROFILE, "1"*64, "a")
        saved = json.loads(path.read_bytes())
        assert saved["status"] == "INCOMPLETE" and saved["version_conflicts"] == [name]
        assert saved["notice"] == str(error.value) and "单独选择" not in saved["notice"]
        assert diagnose_failure(saved["notice"])["code"] == "ADDON_VERSION_CONFLICT"
        assert saved["already_present"] == saved["imported"] == [] and saved["pending"] == names
        assert transfers == (["task-scheduler"] if readback else []) and observed == before
        review = saved["floor_review"]
        assert review["phase"] == ("readback" if readback and not attempt else "preflight")
        assert review["missing_floor"] == [name]
        assert review["active_without_floor"] == ([name] if active else [])
        assert review["new_batch_candidates"] == []


@pytest.mark.parametrize("order,preexisting", [(OWNERSHIP_IDS, True), (OWNERSHIP_IDS[::-1], True),
                                                (OWNERSHIP_IDS, False)])
@pytest.mark.parametrize("fault", ["low", "high", "content"])
@pytest.mark.parametrize("blocked", [False, True])
def test_ownership_intersection_readback_and_retry(tmp_path, bundle, monkeypatch, order, preexisting, fault, blocked):
    from gui.diagnostics import diagnose_failure

    names = ["nas-share", *order, "task-scheduler"]
    packs = _packages(bundle, tmp_path, *names)
    info = _runtime(packs)
    items = info["items"]
    for p in packs:
        if p.name == "nas-share" or (preexisting and p.name == "storage-pro"):
            items[p.name].update(pack=_existing(p), floor=p.pin.version)
    calls = []

    def put(ssh, p, initial):
        assert items[p.name]["pack"] is None and p.name in OWNERSHIP_IDS
        calls.append(p.name)
        items[p.name].update(pack=_existing(p), floor=p.pin.version)
        if p.name == "vpn-mesh":
            items["storage-pro"]["pack"]["version"] = items["storage-pro"]["floor"] = "1.0.1-hardened"
            if fault == "content":
                items[p.name]["pack"]["payload"] = "private detail"
            else:
                items[p.name]["floor"] = "0.9.0-hardened" if fault == "low" else "9.0.0-hardened"
            if blocked:
                info["manager"] = OBSERVED_MANAGER

    monkeypatch.setattr(oa, "_probe", lambda *a: deepcopy(info))
    monkeypatch.setattr(oa, "_transfer", put)
    path = tmp_path / "report.json"
    for retry in (False, True):
        with pytest.raises(RuntimeError) as exc:
            oa.install(None, packs, path, PROFILE, "1"*64, "a")
        saved = json.loads(path.read_bytes())
        assert saved["status"] == "INCOMPLETE" and saved["version_conflicts"] == ["storage-pro"]
        assert saved["pending"] == (names if retry else names[1:])
        assert saved["already_present"] == ([] if retry else ["nas-share"]) and not saved["imported"]
        assert list(saved["package_errors"]) == ["vpn-mesh"] and "floor_review" not in saved
        assert ("内容" if fault == "content" else "版本下限") in saved["package_errors"]["vpn-mesh"]
        assert "private detail" not in path.read_text("utf8") and "单独选择" not in saved["notice"]
        assert saved["notice"] == str(exc.value)
        assert diagnose_failure(saved["notice"])["code"] == (
            "ADDON_MANAGER_BLOCKED" if blocked else "ADDON_VERSION_CONFLICT")
        if blocked:
            assert saved["component_review"]["package_evidence"] == "VERSION_CONFLICT"
        assert calls == (["vpn-mesh"] if preexisting else list(OWNERSHIP_IDS))


@pytest.mark.parametrize("blocked", [False, True])
@pytest.mark.parametrize("readback", [False, True])
def test_ownership_intersection_dependency_without_candidates(tmp_path, bundle, monkeypatch, blocked, readback):
    from gui.diagnostics import diagnose_failure

    names = ["bluetooth", "storage-pro", "vpn-mesh", "bt-pan", "bt-extras", "task-scheduler"]
    packs = _packages(bundle, tmp_path, *names)
    initial = _runtime(packs)
    for p in packs[:2]:
        initial["items"][p.name].update(pack=_existing(p), active=True, floor=p.pin.version)
    observed = deepcopy(initial)
    items = observed["items"]
    items["bluetooth"]["floor"] = ""
    items["storage-pro"]["pack"]["version"] = items["storage-pro"]["floor"] = "1.0.1-hardened"
    if readback:
        items["vpn-mesh"].update(pack=_existing(packs[2]), floor=packs[2].pin.version)
    if blocked:
        observed["manager"] = OBSERVED_MANAGER
    calls = []
    monkeypatch.setattr(oa, "_probe", lambda *a: deepcopy(initial if readback and not calls else observed))
    monkeypatch.setattr(oa, "_transfer", lambda ssh, p, info: calls.append(p.name))
    path = tmp_path / "report.json"
    with pytest.raises(RuntimeError) as exc:
        oa.install(None, packs, path, PROFILE, "1"*64, "a")
    saved = json.loads(path.read_bytes())
    assert saved["status"] == "INCOMPLETE" and saved["version_conflicts"] == ["storage-pro"]
    assert not saved["already_present"] and not saved["imported"] and saved["pending"] == names
    review = saved["floor_review"]
    assert review["phase"] == ("readback" if readback else "preflight")
    assert review["missing_floor"] == review["active_without_floor"] == ["bluetooth"]
    assert review["blocked_by_dependency"] == ["bt-pan", "bt-extras"]
    assert review["new_batch_candidates"] == [] and "单独选择" not in str(exc.value)
    assert diagnose_failure(str(exc.value))["code"] == (
        "ADDON_MANAGER_BLOCKED" if blocked else "ADDON_VERSION_CONFLICT")
    assert calls == (["vpn-mesh"] if readback else [])


@pytest.mark.parametrize("fault", ["floor_type", "content", "missing_record", "low"])
@pytest.mark.parametrize("conflict", [False, True])
def test_ownership_intersection_revokes_invalid_prior_pack(tmp_path, bundle, monkeypatch, fault, conflict):
    names = ["vpn-mesh", "storage-pro", "bluetooth", "task-scheduler", "bt-pan", "nas-share"]
    packs = _packages(bundle, tmp_path, *names)
    info = _runtime(packs)
    items = info["items"]
    for p in packs[1:3]:
        items[p.name].update(pack=_existing(p), floor=p.pin.version)
    calls = []

    def put(ssh, p, initial):
        calls.append(p.name)
        items[p.name].update(pack=_existing(p), floor=p.pin.version)
        if p.name != "task-scheduler":
            return
        items["bluetooth"]["floor"] = ""
        if conflict:
            items["storage-pro"]["pack"]["version"] = "1.0.1-hardened"
        if fault == "content":
            items["vpn-mesh"]["pack"]["paths"] = ["private detail"]
        elif fault == "missing_record":
            del items["vpn-mesh"]
        else:
            items["vpn-mesh"]["floor"] = {"private detail": True} if fault == "floor_type" else "0.9.0"

    monkeypatch.setattr(oa, "_probe", lambda *a: deepcopy(info))
    monkeypatch.setattr(oa, "_transfer", put)
    path = tmp_path / "report.json"
    for retry in (False, True):
        with pytest.raises(RuntimeError):
            oa.install(None, packs, path, PROFILE, "1"*64, "a")
        saved = json.loads(path.read_bytes())
        assert saved["status"] == "INCOMPLETE" and not saved["imported"]
        keep = [] if conflict or retry else ["storage-pro"]
        assert saved["already_present"] == keep and saved["pending"] == [n for n in names if n not in keep]
        assert saved.get("version_conflicts", []) == (["storage-pro"] if conflict else [])
        assert list(saved["package_errors"]) == ["vpn-mesh"] and "private detail" not in path.read_text("utf8")
        assert saved["floor_review"]["missing_floor"] == ["bluetooth"]
        assert saved["floor_review"]["blocked_by_dependency"] == ["bt-pan"]
        assert not saved["floor_review"]["new_batch_candidates"] and "单独选择" not in saved["notice"]
        assert calls == ["vpn-mesh", "task-scheduler"]


@pytest.mark.parametrize("blocked", [False, True])
@pytest.mark.parametrize("invalid", ["key", "items"])
def test_ownership_untrusted_snapshot_has_no_package_findings(tmp_path, bundle, monkeypatch, invalid, blocked):
    packs = _packages(bundle, tmp_path, "storage-pro", "bluetooth", "bt-pan")
    info = _runtime(packs)
    info["items"]["storage-pro"].update(pack=dict(_existing(packs[0]), version="1.0.1-hardened"))
    info["items"]["bluetooth"].update(pack=_existing(packs[1]))
    info[invalid] = "private detail"
    if blocked:
        info["manager"] = OBSERVED_MANAGER
    monkeypatch.setattr(oa, "_probe", lambda *a: deepcopy(info))
    monkeypatch.setattr(oa, "_transfer", lambda *a: pytest.fail("untrusted snapshot"))
    path = tmp_path / "report.json"
    with pytest.raises(RuntimeError):
        oa.install(None, packs, path, PROFILE, "1"*64, "a")
    saved = json.loads(path.read_bytes())
    assert saved["status"] == "INCOMPLETE" and saved["pending"] == [p.name for p in packs]
    assert not {"version_conflicts", "package_errors", "floor_review"}.intersection(saved)
    assert "private detail" not in path.read_text("utf8") and "单独选择" not in saved["notice"]
    if blocked:
        assert saved["component_review"]["package_evidence"] == "UNVERIFIED"


def _stopped_readback(tmp_path, monkeypatch, packs, info, put):
    monkeypatch.setattr(oa, "_probe", lambda *a: deepcopy(info))
    monkeypatch.setattr(oa, "_transfer", put)
    path = tmp_path / "report.json"
    with pytest.raises(RuntimeError) as exc:
        oa.install(None, packs, path, PROFILE, "1"*64, "a")
    saved = json.loads(path.read_bytes())
    assert saved["status"] == "INCOMPLETE" and not saved["activation_requested"]
    assert not saved.get("floor_review", {}).get("new_batch_candidates")
    return saved, str(exc.value)


@pytest.mark.parametrize("order", [OWNERSHIP_IDS, OWNERSHIP_IDS[::-1]])
@pytest.mark.parametrize("existing", [True, False])
@pytest.mark.parametrize("floor", ["matching", "empty", "omitted", "older", "high", "malformed"])
def test_ownership_vanished_pack_is_pending_again(tmp_path, bundle, monkeypatch, order, existing, floor):
    packs = _packages(bundle, tmp_path, *order)
    first, last = packs
    info = _runtime(packs)
    victim = info["items"][first.name]
    if existing:
        victim.update(pack=_existing(first), floor=first.pin.version)
    calls = []

    def put(ssh, p, initial):
        calls.append(p.name)
        info["items"][p.name].update(pack=_existing(p), floor=p.pin.version)
        if p is last:
            victim["pack"] = None
            if floor == "omitted":
                del victim["floor"]
            else:
                victim["floor"] = {"matching": first.pin.version, "older": "0.9.0", "empty": "",
                                   "high": "9.0.0", "malformed": ["private detail"]}[floor]

    saved, message = _stopped_readback(tmp_path, monkeypatch, packs, info, put)
    assert saved["pending"] == list(order) and "读回" in message
    assert not saved["imported"] and not saved["already_present"] and not saved["activation_requested"]
    assert list(saved["package_errors"]) == [first.name] and "未找到" in saved["package_errors"][first.name]
    assert saved["notice"] == message and "单独选择" not in message and "private detail" not in str(saved)
    assert ("版本下限" in saved["package_errors"][first.name]) == (floor in ("high", "malformed"))
    assert "floor_review" not in saved and "version_conflicts" not in saved
    assert calls == ([last.name] if existing else list(order))
    assert victim["pack"] is None and not victim["active"]


@pytest.mark.parametrize("current_visible", [True, False])
@pytest.mark.parametrize("future_visible", [True, False])
def test_ownership_vanished_multiple_preserves_unaffected_confirmations(
        tmp_path, bundle, monkeypatch, current_visible, future_visible):
    names = ["vpn-mesh", "task-scheduler", "storage-pro", "nas-share", "net-toolkit", "terminal-qos"]
    packs = _packages(bundle, tmp_path, *names)
    info = _runtime(packs)
    items = info["items"]
    for p in (packs[2], packs[3]):
        items[p.name].update(pack=_existing(p), floor=p.pin.version, active=p.name == "nas-share")
    calls = []

    def put(ssh, p, initial):
        calls.append(p.name)
        if p is not packs[4] or current_visible:
            items[p.name].update(pack=_existing(p), floor=p.pin.version)
        if p is packs[4]:
            items["vpn-mesh"]["pack"] = None
            items["storage-pro"].update(pack=None, floor="")
            if future_visible:
                items["terminal-qos"].update(pack=_existing(packs[5]), floor=packs[5].pin.version)

    saved, message = _stopped_readback(tmp_path, monkeypatch, packs, info, put)
    assert "读回" in message
    assert saved["pending"] == ["vpn-mesh", "storage-pro", "net-toolkit", "terminal-qos"]
    assert saved["already_present"] == saved["previously_active"] == ["nas-share"]
    assert saved["imported"] == ["task-scheduler"]
    assert set(saved["package_errors"]) == {"vpn-mesh", "storage-pro"}
    assert calls == ["vpn-mesh", "task-scheduler", "net-toolkit"]


@pytest.mark.parametrize("fault", ["root", "boot", "mount", "enabled", "no_mount", "no_root", "both_no_mount", "manager",
                                   "store", "key", "items", "active", "future_present", "just_sent_absent"])
def test_ownership_vanished_requires_trusted_same_environment(tmp_path, bundle, monkeypatch, fault):
    packs = _packages(bundle, tmp_path, *OWNERSHIP_IDS, "task-scheduler")
    first, current, future = packs
    info = _runtime(packs)
    if fault == "both_no_mount":
        del info["mount"]
    items = info["items"]
    items[first.name].update(pack=_existing(first), floor=first.pin.version)
    calls = []

    def put(ssh, p, initial):
        assert p is current
        calls.append(p.name)
        if fault != "just_sent_absent":
            items[p.name].update(pack=_existing(p), floor=p.pin.version)
        if fault == "future_present":
            items[future.name].update(pack=_existing(future), floor=future.pin.version)
        elif fault != "just_sent_absent":
            items[first.name]["pack"] = None
            if fault.startswith("no_"):
                del info[fault[3:]]
            elif fault == "active":
                items[current.name]["active"] = True
            elif fault != "both_no_mount":
                info[fault] = "0"*64

    saved, _ = _stopped_readback(tmp_path, monkeypatch, packs, info, put)
    assert not saved["imported"]
    assert saved["pending"] == [current.name, future.name] and saved["already_present"] == [first.name]
    assert "未找到" not in saved["notice"] and "package_errors" not in saved
    assert calls == [current.name]


@pytest.mark.parametrize("existing", [True, False])
@pytest.mark.parametrize("environment", ["same", "manager", "store", "trusted_store", "no_mount", "bad_mount",
                                         "active", "invalid_active"])
@pytest.mark.parametrize("fault", ["missing", "payload", "conflict", "future_floor", "combined"])
def test_ownership_vanished_mixed_readback(tmp_path, monkeypatch, existing, environment, fault):
    from gui.diagnostics import diagnose_failure

    names = ["nas-share", "storage-pro", "vpn-mesh", "net-toolkit", "task-scheduler"]
    keep, lost, other, sent, future = names
    packs = [oa.Package(n, oa.CATALOG[n], INERT, dict(files=[], requires_paths=[], requires_addons=[]),
                        len(INERT)) for n in names]
    info = _runtime(packs)
    items = info["items"]
    items[keep].update(active=True, pack=_existing(packs[0]), floor=packs[0].pin.version)
    # The second package has its own prior confirmation, independent of the loss.
    first, second = (1, 2) if existing else (2, 1)
    items[names[first]].update(pack=_existing(packs[first]), floor=packs[first].pin.version)
    if environment == "no_mount":
        del info["mount"]
    if environment == "bad_mount":
        info["mount"] = "invalid"
    calls = []

    def put(ssh, p, initial):
        calls.append(p.name)
        items[p.name].update(pack=_existing(p), floor=p.pin.version)
        if p.name != sent:
            return
        items[lost]["pack"] = None
        if environment in ("manager", "store"):
            info[environment] = "0"*64
        elif environment == "trusted_store":
            info["store"] = next(d for d in oa.STORE_LIMITS if d != initial["store"])
        elif environment == "active":
            items[keep]["active"] = False
        elif environment == "invalid_active":
            items[sent]["active"] = 0
        if fault in ("missing", "combined"):
            items[other]["floor"] = ""
        if fault in ("conflict", "combined"):
            items[other]["pack"]["version"] = "1.0.1-hardened"
        if fault == "payload":
            items[other]["pack"]["payload"] = "0"*64
        if fault in ("future_floor", "combined"):
            items[future]["floor"] = "9.0.0"

    saved, message = _stopped_readback(tmp_path, monkeypatch, packs, info, put)
    assert calls == [names[second], sent] and saved["previously_active"] == [keep]
    assert saved["notice"] == message and "单独选择" not in message
    revoked = {lost} if environment == "same" else set()
    if fault != "future_floor":
        revoked.add(other)
    assert saved["pending"] == [n for n in names if n in revoked or n in (sent, future)]
    assert saved["already_present"] == [n for n in (keep, names[first]) if n not in revoked]
    assert saved["imported"] == ([] if names[second] in revoked else [names[second]])
    errors = saved.get("package_errors", {})
    assert ("未找到" in errors.get(lost, "")) == (environment == "same")
    assert (lost in errors) == (environment == "same")
    assert ("内容" in errors.get(other, "")) == (fault == "payload")
    assert (future in errors) == (fault in ("future_floor", "combined"))
    assert (sent in errors) == (environment == "invalid_active")
    assert saved.get("version_conflicts", []) == ([other] if fault in ("conflict", "combined") else [])
    assert saved.get("floor_review", {}).get("missing_floor", []) == ([other] if fault in ("missing", "combined") else [])
    if environment in ("manager", "store", "trusted_store"):
        code = "ADDON_MANAGER_BLOCKED" if environment == "manager" else "ADDON_STORE_BLOCKED"
        assert saved["component_review"]["code"] == code
    elif fault in ("conflict", "combined"):
        code = "ADDON_VERSION_CONFLICT"
    else:
        code = "ADDON_PACKAGE_ERROR" if errors else "ADDON_FLOOR_MISSING"
    assert diagnose_failure(message)["code"] == code


def test_ownership_readback_revokes_disputed_pack(tmp_path, bundle, monkeypatch):
    packs = _packages(bundle, tmp_path, *OWNERSHIP_IDS)
    first, second = packs
    info = _runtime(packs)
    info["items"][first.name].update(pack=_existing(first), floor=first.pin.version)
    path = tmp_path / "report.json"

    def put(ssh, p, initial):
        assert p is second
        info["items"][p.name].update(pack=_existing(p), floor=p.pin.version)
        info["items"][first.name]["pack"]["version"] = "1.0.2-hardened"

    monkeypatch.setattr(oa, "_probe", lambda *a: deepcopy(info))
    monkeypatch.setattr(oa, "_transfer", put)
    with pytest.raises(RuntimeError, match="不会覆盖"):
        oa.install(None, packs, path, PROFILE, "1"*64, "a")
    saved = json.loads(path.read_bytes())
    assert saved["status"] == "INCOMPLETE" and saved["version_conflicts"] == [first.name]
    assert saved["pending"] == list(OWNERSHIP_IDS) and saved["already_present"] == saved["imported"] == []


@pytest.mark.parametrize("name,version", [("storage-pro", "1.0.2-hardened"), ("storage-pro", "1.0.3-hardened"),
                                           ("vpn-mesh", "1.0.2-hardened"), ("vpn-mesh", "1.0.9-hardened"),
                                           *((name, pin.version) for name, pin in PREVIOUS_PINS.items())])
def test_ownership_signed_history_cannot_replace_candidate(tmp_path, bundle, monkeypatch, name, version):
    # The historical example has valid signatures from the very same test key.
    # Give it its own catalog so the fixture cannot change the current pin.
    if name in oa.BT:
        bundle("bluetooth")
    current = bundle(name)
    expected = oa.load_package(tmp_path, name)
    with monkeypatch.context() as past:
        past.setattr(oa, "CATALOG", dict(oa.CATALOG))
        oa.CATALOG[name] = oa.CATALOG[name]._replace(version=version)
        historic = bundle(name)
        previous = oa.load_package(tmp_path, name)
        assert previous.pin.version == version
    assert expected.pin.version == CURRENT_PINS[name].version
    assert oa.load_package(tmp_path, name) == expected
    old_digest = oa.preview([previous], PROFILE)["addons_sha256"]
    opts = kit.build_parser().parse_args(["addons", "--profile", PROFILE, "--expected-addons-sha256", old_digest])
    with pytest.raises(ValueError, match="重新预览"):
        oa.check_approval(opts, [expected], "")
    for suffix in ("", ".sig", ".sha256"):
        Path(str(current) + suffix).write_bytes(Path(str(historic) + suffix).read_bytes())
    # Random test signatures affect gzip length. Oversized input stops in
    # _read before _archive can compare the pinned length and digest.
    assert current.read_bytes() == previous.archive
    reason = "大小超限" if len(previous.archive) > expected.pin.size else "SHA-256"
    with pytest.raises(ValueError, match=reason):
        oa.check_archives(tmp_path, [name])
    with pytest.raises(ValueError, match=reason):
        oa.load_package(tmp_path, name)
    # A valid historical archive under its own name is never a fallback.
    for suffix in ("", ".sig", ".sha256"):
        Path(str(current) + suffix).unlink()
    assert historic.is_file()
    with pytest.raises(ValueError, match="缺包"):
        oa.load_package(tmp_path, name)


@pytest.mark.parametrize("order", [OWNERSHIP_IDS, OWNERSHIP_IDS[::-1]])
@pytest.mark.parametrize("active", [False, True])
@pytest.mark.parametrize("missing", [False, True])
def test_ownership_storage_103_during_mixed_retry(tmp_path, bundle, monkeypatch, order, active, missing):
    packs = _packages(bundle, tmp_path, *order, "bluetooth", "bt-pan")
    info = _runtime(packs)
    items = info["items"]
    storage = next(p for p in packs if p.name == "storage-pro")
    items["storage-pro"].update(pack=_existing(storage), floor=storage.pin.version, active=active)
    items["bluetooth"].update(pack=_existing(packs[2]), floor=packs[2].pin.version)
    calls = []

    def put(ssh, p, initial):
        assert p.name == "vpn-mesh"
        calls.append(p.name)
        # The VPN floor incorrectly carries the storage target. The installed
        # storage pack has meanwhile reverted to a historical version.
        items[p.name].update(pack=_existing(p), floor=storage.pin.version)
        items["storage-pro"]["pack"]["version"] = "1.0.3-hardened"
        items["storage-pro"]["floor"] = "" if missing else "1.0.3-hardened"
        items["bluetooth"]["floor"] = ""

    monkeypatch.setattr(oa, "_probe", lambda *a: deepcopy(info))
    monkeypatch.setattr(oa, "_transfer", put)
    path = tmp_path / "report.json"
    for phase in ("readback", "preflight"):
        with pytest.raises(RuntimeError, match="ADDON_VERSION_CONFLICT"):
            oa.install(None, packs, path, PROFILE, "1"*64, "a")
        saved = json.loads(path.read_bytes())
        assert saved["status"] == "INCOMPLETE" and saved["pending"] == [p.name for p in packs]
        assert not saved["imported"] and not saved["already_present"]
        assert saved["version_conflicts"] == ["storage-pro"]
        assert list(saved["package_errors"]) == ["vpn-mesh"] and "版本下限" in saved["package_errors"]["vpn-mesh"]
        review = saved["floor_review"]
        assert review["phase"] == phase and review["blocked_by_dependency"] == ["bt-pan"]
        assert review["missing_floor"] == (["storage-pro", "bluetooth"] if missing else ["bluetooth"])
        assert review["active_without_floor"] == (["storage-pro"] if missing and active else [])
        assert not review["new_batch_candidates"] and calls == ["vpn-mesh"]


@pytest.mark.parametrize("order", [OWNERSHIP_IDS, OWNERSHIP_IDS[::-1]])
@pytest.mark.parametrize("active", [False, True])
def test_ownership_102_appears_during_interruption(tmp_path, bundle, monkeypatch, order, active):
    packs = _packages(bundle, tmp_path, *order)
    first, second = packs
    info = _runtime(packs)
    calls = []

    def put(ssh, p, initial):
        calls.append(p.name)
        if p == second:
            raise TimeoutError("simulated interruption before the second import")
        info["items"][p.name].update(pack=_existing(p), floor=p.pin.version)

    monkeypatch.setattr(oa, "_probe", lambda *a: deepcopy(info))
    monkeypatch.setattr(oa, "_transfer", put)
    path = tmp_path / "report.json"
    args = (None, packs, path, PROFILE, "1"*64, "a")
    with pytest.raises(TimeoutError):
        oa.install(*args)
    info["items"][second.name].update(pack=dict(_existing(second), version="1.0.2-hardened"),
                                      floor="1.0.2-hardened", active=active)
    before = deepcopy(info)
    for _ in range(2):
        with pytest.raises(RuntimeError, match="不会覆盖"):
            oa.install(*args)
        saved = json.loads(path.read_bytes())
        assert saved["status"] == "INCOMPLETE" and saved["version_conflicts"] == [second.name]
        assert not saved["imported"] and not saved["already_present"]
    assert calls == list(order) and info == before


@pytest.mark.parametrize("env_field", ["root", "boot", "enabled", "mount"])
@pytest.mark.parametrize("combo", ["pure", "manager", "store", "both_components", "conflict", "payload", "missing_floor"])
def test_readback_env_change_does_not_short_circuit_and_persists_report(tmp_path, bundle, monkeypatch, env_field, combo):
    from gui.diagnostics import diagnose_failure

    packs = _packages(bundle, tmp_path, "nas-share", "storage-pro", "task-scheduler", "net-toolkit")
    keep, storage, sent, future = packs
    info = _runtime(packs)
    items = info["items"]
    items[keep.name].update(pack=_existing(keep), floor=keep.pin.version, active=True)
    items[storage.name].update(pack=_existing(storage), floor=storage.pin.version)
    calls = []

    def put(ssh, p, initial):
        assert p is sent
        calls.append(p.name)
        items[p.name].update(pack=_existing(p), floor=p.pin.version)
        # Environment changes simultaneously with an absent prior pack (must NOT
        # be falsely revoked by absence) and optional component/package errors.
        info[env_field] = "new-boot" if env_field == "boot" else "0" * 64
        items[keep.name]["pack"] = None
        items[keep.name]["active"] = False
        if combo == "manager":
            info["manager"] = OBSERVED_MANAGER
        elif combo == "store":
            info["store"] = "1" * 64
        elif combo == "both_components":
            info["manager"] = OBSERVED_MANAGER
            info["store"] = "1" * 64
        elif combo == "conflict":
            items[storage.name]["pack"]["version"] = "1.0.1-hardened"
            items[storage.name]["floor"] = "1.0.1-hardened"
        elif combo == "payload":
            items[storage.name]["pack"]["payload"] = "2" * 64
        elif combo == "missing_floor":
            items[storage.name]["floor"] = ""

    monkeypatch.setattr(oa, "_probe", lambda *a: deepcopy(info))
    monkeypatch.setattr(oa, "_transfer", put)
    path = tmp_path / "optional-addons.json"
    with pytest.raises(RuntimeError) as exc:
        oa.install(None, packs, path, PROFILE, "1" * 64, "a")

    saved = json.loads(path.read_bytes())
    assert calls == [sent.name]
    assert saved["status"] == "INCOMPLETE" and saved["notice"] == str(exc.value)
    assert not saved["runtime_verified"]
    # Confirmed set was cleared due to env change, so absent keep is NOT revoked as "未找到".
    assert keep.name in saved["already_present"]
    assert keep.name not in saved.get("package_errors", {})
    assert "未找到" not in saved["notice"]

    if combo == "pure":
        assert isinstance(exc.value, oa._ProbeRefused) and exc.value.phase == "readback"
        assert saved["failure_phase"] == "readback"
        assert "ADDON_PROBE_FAILED [readback]" in saved["notice"]
        assert diagnose_failure(saved["notice"])["code"] == "ADDON_PROBE_FAILED"
    elif combo in ("manager", "store", "both_components"):
        expected_code = {
            "manager": "ADDON_MANAGER_BLOCKED",
            "store": "ADDON_STORE_BLOCKED",
            "both_components": "ADDON_COMPONENTS_BLOCKED",
        }[combo]
        assert saved["component_review"]["code"] == expected_code
        assert saved["component_review"]["phase"] == "readback"
        assert diagnose_failure(saved["notice"])["code"] == expected_code
    elif combo == "conflict":
        assert saved["version_conflicts"] == [storage.name]
        assert storage.name not in saved["already_present"] and storage.name in saved["pending"]
        assert diagnose_failure(saved["notice"])["code"] == "ADDON_VERSION_CONFLICT"
    elif combo == "payload":
        assert storage.name in saved["package_errors"]
        assert storage.name not in saved["already_present"] and storage.name in saved["pending"]
        assert diagnose_failure(saved["notice"])["code"] == "ADDON_PACKAGE_ERROR"
    elif combo == "missing_floor":
        assert saved["floor_review"]["missing_floor"] == [storage.name]
        assert storage.name not in saved["already_present"] and storage.name in saved["pending"]
        assert diagnose_failure(saved["notice"])["code"] == "ADDON_FLOOR_MISSING"


@pytest.mark.parametrize("fault", ["pubkey", "active", "just_sent_missing", "future_appeared"])
def test_readback_failure_exits_uniformly_persist_report(tmp_path, bundle, monkeypatch, fault):
    packs = _packages(bundle, tmp_path, "task-scheduler", "nas-share")
    sent, future = packs
    info = _runtime(packs)

    def put(ssh, p, initial):
        assert p is sent
        if fault != "just_sent_missing":
            info["items"][p.name].update(pack=_existing(p), floor=p.pin.version)
        if fault == "pubkey":
            info["key"] = "0" * 64
        elif fault == "active":
            info["items"][p.name]["active"] = True
        elif fault == "future_appeared":
            info["items"][future.name].update(pack=_existing(future), floor=future.pin.version)

    monkeypatch.setattr(oa, "_probe", lambda *a: deepcopy(info))
    monkeypatch.setattr(oa, "_transfer", put)
    path = tmp_path / "optional-addons.json"
    with pytest.raises(oa._ProbeRefused) as exc:
        oa.install(None, packs, path, PROFILE, "1" * 64, "a")

    saved = json.loads(path.read_bytes())
    assert exc.value.phase == "readback"
    assert saved["status"] == "INCOMPLETE"
    assert saved["runtime_verified"] is False
    assert saved["failure_phase"] == "readback"
    assert saved["notice"] == str(exc.value)
    assert "ADDON_PROBE_FAILED [readback]" in saved["notice"]


def test_older_floor_adds_repo_root_to_sys_path(monkeypatch):
    repo_root = str(oa.po.REPO_ROOT)
    monkeypatch.delitem(sys.modules, "_f50_shell_upd", raising=False)
    for mod in list(sys.modules):
        if mod == "gui" or mod.startswith("gui."):
            monkeypatch.delitem(sys.modules, mod)
    monkeypatch.setattr(sys, "path", [p for p in sys.path if os.path.normcase(os.path.abspath(p or ".")) != os.path.normcase(os.path.abspath(repo_root))])
    assert oa._older_floor("1.0.0-hardened", "1.0.2-hardened") is True
    assert oa._older_floor("1.0.2-hardened", "1.0.2-hardened") is False
    assert repo_root in sys.path


def test_kit_addons_keep_awake_and_preflight_only_on_execute(tmp_path, bundle, monkeypatch, capsys, flashed):
    session, sha, _ = flashed
    packages = _packages(bundle, tmp_path, "task-scheduler")
    plan_path = session / "build/flash_plan.json"
    profile = json.loads(plan_path.read_bytes())["profile"]
    digest = oa.preview(packages, profile, sha)["addons_sha256"]

    awake_calls = []
    preflight_calls = []
    monkeypatch.setattr(kit, "_keep_computer_awake", lambda: awake_calls.append(True))
    real_preflight = kit.assert_preflight_ready

    def spy_preflight(**kw):
        preflight_calls.append(kw)
        return real_preflight(**kw)

    monkeypatch.setattr(kit, "assert_preflight_ready", spy_preflight)

    # Offline preview without --execute: neither awake nor preflight is called.
    assert kit.main(["addons", "--profile", profile, "--plan", str(plan_path),
                     "--addon-dir", str(tmp_path), "--addon", "task-scheduler"]) == 0
    capsys.readouterr()
    assert not awake_calls and not preflight_calls

    # Execute mode: runs strict preflight and keeps computer awake before install.
    install_order = []

    def fake_install(*a, **k):
        install_order.append(("install", len(preflight_calls), len(awake_calls)))
        return {"status": "ADDONS_IMPORTED"}

    monkeypatch.setattr(kit, "_install_addons", fake_install)
    exec_argv = ["addons", "--profile", profile, "--plan", str(plan_path),
                 "--addon-dir", str(tmp_path), "--addon", "task-scheduler",
                 "--expected-plan-sha256", sha, "--expected-addons-sha256", digest, "--execute"]
    assert kit.main(exec_argv) == 0
    capsys.readouterr()
    assert len(awake_calls) == 1 and len(preflight_calls) == 1
    assert preflight_calls[0]["operation"] == "addons"
    assert install_order == [("install", 1, 1)]

    # Missing paramiko blocks addons --execute before _install_addons.
    monkeypatch.setattr(kit, "_install_addons", lambda *a, **k: pytest.fail("ran install despite preflight failure"))
    orig_import = kit.importlib.import_module

    def fail_paramiko(name, *a, **k):
        if name == "paramiko":
            raise ImportError("no paramiko")
        return orig_import(name, *a, **k)

    monkeypatch.setattr(kit.importlib, "import_module", fail_paramiko)
    with pytest.raises(RuntimeError, match="Preflight check failed"):
        kit.main(exec_argv)

    # run_preflight(operation="addons") requires paramiko only (no spd_dump/adb).
    monkeypatch.setattr(kit.importlib, "import_module", orig_import)
    rep = kit.run_preflight(operation="addons", tools_dir=tmp_path / "empty-tools", profile=profile)
    assert rep["ready"] is True and rep["missing_tools"] == [] and rep["missing_modules"] == []
