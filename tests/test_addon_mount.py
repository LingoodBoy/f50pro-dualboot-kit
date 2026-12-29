"""Run the exact OpenWrt mount probe on a synthetic, read-only Linux view."""
import contextlib
import errno
import hashlib
import io
import json
from pathlib import PurePosixPath
import re
import shlex
import stat
from types import SimpleNamespace

import pytest

import kit
import optional_addons as oa


DISK = "/mnt/mu300-disk"
ROOT = DISK + "/openwrt"
STORE = DISK + "/addons"
MARKER = "/etc/f50pro-rootfs-id"
RID = "1"*16
STATE_ROOT = STORE + "/state/rootfs/" + RID
ARCHIVE = "/tmp/f50pro-addon.1234567890/pack.tar.gz"
CHECKED = (ARCHIVE, oa.STORE, STORE + "/bin/f50pro-addon", STORE + "/state/enabled.list")


class View:
    def __init__(self):
        # kit-os-mount.json: target and / use the same device, parent inode differs.
        self.rows = [
            f"45 24 259:54 / {DISK} rw,relatime shared:2 - ext4 /dev/test rw,noatime",
            "24 1 259:54 /openwrt / rw,relatime - ext4 /dev/test rw",
            r"56 24 0:51 / /other\040data ro - tmpfs tmpfs ro",
        ]
        self.numbers = {"/": (259, 54, 615), "/mnt": (259, 54, 1953),
                        DISK: (259, 54, 2), ROOT: (259, 54, 615)}
        self.links = set()
        self.fdinfo = {"/": "mnt_id:\t24", DISK: "mnt_id:\t45"}
        self.missing = set()
        self.readonly = set()
        self.no_access = set()
        self.store_paths = {MARKER: stat.S_IFREG, STORE + "/state/rootfs": stat.S_IFDIR, STATE_ROOT: stat.S_IFDIR}
        self.store_paths.update(dict.fromkeys(CHECKED, stat.S_IFREG))
        self.file_bytes = dict.fromkeys(CHECKED, b"sample")
        self.open_counts = {}
        self.swap_after_open = None
        self.rid = RID
        self.intents = []

    def execute(self, source, args=()):
        view = self
        fds = {}
        next_fd = [10]
        view.open_counts = {}

        def fake_open(path, flags):
            key = str(path)
            if flags == 3:
                assert 4 not in fds
                fds[4] = ("dir", key, None, b"", 0)
                return 4
            assert flags == 6, f"expected O_RDONLY|O_NOFOLLOW|O_NONBLOCK (6), got {flags}"
            result = view.store_paths.get(key, FileNotFoundError())
            if isinstance(result, OSError):
                raise result
            if result == stat.S_IFLNK:
                raise OSError(errno.ELOOP, "Too many levels of symbolic links")
            view.open_counts[key] = view.open_counts.get(key, 0) + 1
            data = view.file_bytes.get(key, b"")
            if view.swap_after_open == key:
                view.store_paths[key] = stat.S_IFLNK
                view.file_bytes[key] = b"tampered-after-open"
            fd = next_fd[0]
            next_fd[0] += 1
            fds[fd] = ("file", key, result, data, 0)
            return fd

        def fake_fstat(fd):
            kind, _, mode, _, _ = fds[fd]
            assert kind == "file"
            return SimpleNamespace(st_mode=mode)

        def fake_read(fd, size):
            kind, key, mode, data, pos = fds[fd]
            assert kind == "file"
            if isinstance(data, OSError):
                raise data
            chunk = data[pos : pos + size]
            fds[fd] = (kind, key, mode, data, pos + len(chunk))
            return chunk

        class Path(PurePosixPath):
            def read_bytes(self):
                assert str(self) == MARKER
                if isinstance(view.rid, OSError):
                    raise view.rid
                return view.rid.encode()

            def read_text(self, **kw):
                if str(self) in view.missing:
                    raise OSError("sensitive detail")
                if str(self) == "/proc/self/fdinfo/4":
                    return "pos:\t0\n" + view.fdinfo[fds[4][1]] + "\n"
                assert str(self) == "/proc/self/mountinfo"
                return "\n".join(view.rows) + "\n"

            def is_symlink(self):
                return str(self) in view.links

            def is_dir(self):
                return str(self) not in view.missing

            def stat(self):
                major, minor, ino = view.numbers.get(str(self), (*view.numbers[DISK][:2], 2000))
                return SimpleNamespace(st_dev=(major, minor), st_ino=ino)

        def samefile(a, b):
            return Path(a).stat() == Path(b).stat()

        def lstat(path):
            result = view.store_paths.get(str(path), FileNotFoundError())
            if isinstance(result, OSError):
                raise result
            return SimpleNamespace(st_mode=result)

        def scandir(path):
            assert str(path) == STATE_ROOT + "/intents"
            if isinstance(view.intents, OSError):
                raise view.intents
            return contextlib.nullcontext(iter(SimpleNamespace(name=n) for n in view.intents))

        fake_os = SimpleNamespace(
            lstat=lstat, scandir=scandir, fstat=fake_fstat, read=fake_read,
            open=fake_open, close=fds.pop, O_RDONLY=0, O_DIRECTORY=1, O_NOFOLLOW=2, O_NONBLOCK=4,
            major=lambda d: d[0], minor=lambda d: d[1], ST_RDONLY=1, W_OK=2, X_OK=1,
            path=SimpleNamespace(samefile=samefile, ismount=lambda p: False),
            access=lambda p, flags: str(p) not in view.no_access,
            statvfs=lambda p: SimpleNamespace(f_flag=int(str(p) in view.readonly)),
        )
        libs = dict(os=fake_os, re=re, stat=stat, hashlib=hashlib, json=json, pathlib=SimpleNamespace(Path=Path),
                    sys=SimpleNamespace(argv=["-c", *args]))
        sandbox = {"__builtins__": {**vars(__import__("builtins")), "__import__": lambda name, *a: libs[name]}}
        out = io.StringIO()
        rc = 0
        with contextlib.redirect_stdout(out):
            try:
                exec(compile(source, "<mount-check>", "exec"), sandbox)
            except SystemExit as exc:
                rc = exc.code
        assert not fds
        return rc, out.getvalue(), sandbox.get("mount_token")


def test_same_ext4_root_is_valid():
    view = View()
    rc, output, token = view.execute(oa._MOUNT_PROBE)
    assert rc == 0 and not output and len(token) == 64
    assert oa._PROBE.startswith(oa._MOUNT_PROBE)
    view.rows.reverse()
    assert view.execute(oa._MOUNT_PROBE)[2] == token
    view.rows[-1] = view.rows[-1].replace("45 24", "46 24")
    view.fdinfo[DISK] = "mnt_id:\t46"
    rc, _, new_token = view.execute(oa._MOUNT_PROBE)
    assert rc == 0 and new_token != token


def test_mount_uses_runtime_identifiers():
    view = View()
    view.rows = [row.replace("259:54", "8:17") for row in view.rows]
    for path in ("/", DISK, ROOT):
        view.numbers[path] = (8, 17, view.numbers[path][2] + 5)
    assert view.execute(oa._MOUNT_PROBE)[0] == 0


def check_refused(view, reason):
    rc, out, token = view.execute(oa._MOUNT_PROBE)
    assert rc == 42 and token is None
    assert json.loads(out) == {"status": "MOUNT_REFUSED", "reason": reason}


@pytest.mark.parametrize("index,old,new,reason", [
    (0, DISK, DISK + "2", "missing_mount"),
    (0, DISK, DISK + "/packs", "missing_mount"),
    (0, " / ", " /openwrt ", "wrong_layout"),
    (1, " /openwrt ", " /ubuntu ", "wrong_layout"),
    (1, "ext4", "overlay", "wrong_layout"),
    (0, "ext4", "tmpfs", "wrong_layout"),
    (0, "259:54", "259:53", "wrong_device"),
    (1, "259:54", "0:0", "wrong_device"),
    (0, "rw,", "ro,", "not_read_write"),
    (0, "rw,noatime", "ro,noatime", "not_read_write"),
    (1, "rw,", "ro,rw,", "not_read_write"),
    (1, "/dev/test rw", "/dev/test ro", "not_read_write"),
    (0, "rw,relatime", "relatime", "not_read_write"),
    (0, " - ", " ", "invalid_mountinfo"),
    (0, "45 24", "24 24", "ambiguous_mount"),
    (0, "45 24", "x 24", "ambiguous_mount"),
])
def test_mountinfo_rejections(index, old, new, reason):
    view = View()
    view.rows[index] = view.rows[index].replace(old, new)
    check_refused(view, reason)


@pytest.mark.parametrize("index", [0, 1])
def test_missing_or_stacked_mount(index):
    view = View()
    row = view.rows.pop(index)
    check_refused(view, "missing_mount")
    view.rows.extend([row, row])
    check_refused(view, "ambiguous_mount")


@pytest.mark.parametrize("target", [ROOT, STORE, STORE + "/state", STORE + "/packs/foo"])
def test_nested_mount(target):
    view = View()
    view.rows.append(f"55 45 259:54 /other {target} rw - ext4 /dev/test rw")
    check_refused(view, "nested_mount")


@pytest.mark.parametrize("path", ["/mnt", DISK, ROOT, STORE, STORE + "/state", STORE + "/bin", STORE + "/packs"])
def test_links_and_missing_directories(path):
    view = View()
    view.links.add(path)
    check_refused(view, "unsafe_path")
    view.links.clear()
    view.missing.add(path)
    check_refused(view, "unsafe_path")


@pytest.mark.parametrize("path", ["/", DISK, STORE, STORE + "/state", STORE + "/packs"])
def test_readonly_or_inaccessible(path):
    view = View()
    view.readonly.add(path)
    check_refused(view, "not_writable")
    view.readonly.clear()
    view.no_access.add(path)
    check_refused(view, "not_writable")


@pytest.mark.parametrize("path", ["/", DISK])
def test_visible_target_must_match_mount_table(path):
    view = View()
    view.numbers[path] = (259, 55, 2)
    check_refused(view, "wrong_device")
    view = View()
    view.fdinfo[path] = "mnt_id:\t999"
    check_refused(view, "hidden_mount")
    view.fdinfo[path] = "ino:\t2"
    check_refused(view, "missing_mount_id")


def test_different_tree_and_missing_evidence():
    view = View()
    view.numbers[ROOT] = (259, 54, 614)
    check_refused(view, "wrong_running_root")
    for p in ("/proc/self/mountinfo", "/proc/self/fdinfo/4"):
        view = View()
        view.missing.add(p)
        check_refused(view, "unavailable_evidence")


def test_print_addon_mount_check(capsys, monkeypatch):
    monkeypatch.setattr(oa.po, "ssh_run", lambda *a, **kw: pytest.fail("unexpected SSH"))
    assert kit.main(["print-addon-mount-check"]) == 0
    script = capsys.readouterr().out
    assert script == oa.mount_check_script() + "\n"
    assert script.startswith("/usr/bin/python3 -I -B - <<'PY'\n") and script.endswith("\nPY\n")
    source = script.split("\n", 1)[1].rsplit("\nPY", 1)[0]
    view = View()
    rc, out, _ = view.execute(source)
    assert rc == 0 and json.loads(out) == {"status": "MOUNT_VERIFIED", "same_root": True, "writable": True}
    view.rows.pop(0)
    rc, out, _ = view.execute(source)
    assert rc == 42 and json.loads(out)["status"] == "MOUNT_REFUSED"
    with pytest.raises(SystemExit) as exc:
        kit.main(["print-addon-mount-check", "--execute"])
    assert exc.value.code == 2


@pytest.mark.parametrize("reply", [{}, [], {"mount": 10**63}, {"mount": "g"*64}, {"mount": "0"*63}])
def test_remote_probe_missing_mount_proof(monkeypatch, reply):
    monkeypatch.setattr(oa.po, "ssh_run", lambda *a, **kw: (0, json.dumps(reply), ""))
    with pytest.raises(RuntimeError, match="挂载证据"):
        oa._probe(None, [], False)


def test_remote_mount_refusal(monkeypatch):
    monkeypatch.setattr(oa.po, "ssh_run", lambda *a, **kw: (42, "sensitive detail", "sensitive detail"))
    with pytest.raises(RuntimeError, match="print-addon-mount-check") as exc:
        oa._probe(None, [], True)
    assert "sensitive" not in str(exc.value)


def test_incomplete_probe_output_is_not_package_evidence(monkeypatch):
    monkeypatch.setattr(oa.po, "ssh_run", lambda *a, **kw: (0, "{sensitive", "sensitive"))
    with pytest.raises(RuntimeError, match="ADDON_PROBE_FAILED") as exc:
        oa._probe(None, [], False)
    assert "sensitive" not in str(exc.value)


@pytest.mark.parametrize("path", CHECKED)
@pytest.mark.parametrize("fault", [stat.S_IFLNK, stat.S_IFDIR, stat.S_IFIFO, FileNotFoundError(), OSError("EIO"), PermissionError()])
def test_before_apply_requires_regular_files(path, fault):
    view = View()
    digests = [hashlib.sha256(view.file_bytes[p]).hexdigest() for p in CHECKED]
    args = [view.execute(oa._MOUNT_PROBE)[2], hashlib.sha256(RID.encode()).hexdigest(), "task-scheduler", ARCHIVE, *digests]
    assert view.execute(oa._BEFORE_APPLY, args)[0] == oa._BEFORE_APPLY_OK
    view.store_paths[path] = fault
    assert view.execute(oa._BEFORE_APPLY, args)[0] == 43


@pytest.mark.parametrize("fault", ["clean", "absent", "intent", "hidden", "denied", "io", "vanished",
                                   "link", "wrong_type", "marker_link", "marker_missing", "marker_denied",
                                   "changed_root", "invalid_root", "root_link", "parent_link", "root_missing"])
def test_transaction_guard_after_upload(fault):
    view = View()
    token = view.execute(oa._MOUNT_PROBE)[2]
    digests = [hashlib.sha256(view.file_bytes[p]).hexdigest() for p in CHECKED]
    args = [token, hashlib.sha256(RID.encode()).hexdigest(), "task-scheduler", ARCHIVE, *digests]
    intents = STATE_ROOT + "/intents"
    if fault != "absent":
        view.store_paths[intents] = stat.S_IFDIR
    view.intents = {
        "intent": ["new.json"], "hidden": [".pending.json"], "denied": PermissionError(),
        "io": OSError("synthetic failure"), "vanished": FileNotFoundError(),
    }.get(fault, ["note"])
    if fault in ("link", "wrong_type"):
        view.store_paths[intents] = stat.S_IFLNK if fault == "link" else stat.S_IFREG
    if fault in ("marker_link", "marker_missing"):
        view.store_paths[MARKER] = stat.S_IFLNK if fault == "marker_link" else FileNotFoundError()
    if fault == "marker_denied":
        view.rid = PermissionError()
    if fault in ("changed_root", "invalid_root"):
        view.rid = "2"*16 if fault == "changed_root" else "../outside"
        view.store_paths[STORE + "/state/rootfs/" + view.rid] = stat.S_IFDIR
    if fault in ("root_link", "root_missing"):
        view.store_paths[STATE_ROOT] = stat.S_IFLNK if fault == "root_link" else FileNotFoundError()
    if fault == "parent_link":
        view.store_paths[STORE + "/state/rootfs"] = stat.S_IFLNK
    rc, output, _ = view.execute(oa._BEFORE_APPLY, args)
    assert rc == (oa._BEFORE_APPLY_OK if fault in ("clean", "absent") else 43)
    assert not output


def test_changed_mount_after_upload_stops_before_apply(monkeypatch):
    view = View()
    name = "task-scheduler"
    pack = oa.Package(name, oa.CATALOG[name], b"sample", {}, 6)
    view.file_bytes = {
        ARCHIVE: b"pack-bytes",
        oa.STORE: b"store-bytes",
        STORE + "/bin/f50pro-addon": b"manager-bytes",
        STORE + "/state/enabled.list": b"enabled-bytes",
    }
    pack = pack._replace(pin=pack.pin._replace(sha256=hashlib.sha256(view.file_bytes[ARCHIVE]).hexdigest()))
    initial = dict(
        store=hashlib.sha256(view.file_bytes[oa.STORE]).hexdigest(),
        manager=hashlib.sha256(view.file_bytes[STORE + "/bin/f50pro-addon"]).hexdigest(),
        enabled=hashlib.sha256(view.file_bytes[STORE + "/state/enabled.list"]).hexdigest(),
        mount=view.execute(oa._MOUNT_PROBE)[2],
    )
    initial["root"] = hashlib.sha256(RID.encode()).hexdigest()
    calls = []

    def ssh_run(ssh, command, **kw):
        calls.append(command)
        if "mktemp" in command:
            return 0, "/tmp/f50pro-addon.1234567890", ""
        if command.startswith("rm -f "):
            return 0, "", ""
        head_line, rest = command.split(" <<'PY'\n", 1)
        source, tail = rest.split("\nPY\n", 1)
        guard_tokens = shlex.split(head_line)
        assert guard_tokens[:4] == ["/usr/bin/python3", "-I", "-B", "-"]
        guard_args = guard_tokens[4:]
        assert f'-ne {oa._BEFORE_APPLY_OK}' in tail
        tail_tokens = shlex.split(tail)
        apply_idx = tail_tokens.index(oa.STORE)
        assert tail_tokens[apply_idx - 2 : apply_idx + 2] == ["/usr/bin/python3", "-B", oa.STORE, "apply"]
        assert source == oa._BEFORE_APPLY and guard_args == [
            initial["mount"], initial["root"], name, ARCHIVE,
            pack.pin.sha256, initial["store"], initial["manager"], initial["enabled"],
        ]
        assert tail_tokens[tail_tokens.index("--file") + 1] == ARCHIVE
        assert view.execute(source, guard_args)[0] == oa._BEFORE_APPLY_OK
        for path, kind in (("state/pack-switch.json", stat.S_IFREG), ("packs/" + name, stat.S_IFDIR)):
            key = STORE + "/" + path
            for fault in (PermissionError(), OSError("I/O error"), NotADirectoryError(), stat.S_IFLNK):
                view.store_paths[key] = fault
                assert view.execute(source, guard_args)[0] == 43
            view.store_paths[key] = kind
            assert view.execute(source, guard_args)[0] == 43
            del view.store_paths[key]
        view.rows[0] = view.rows[0].replace("45 24", "98 24")
        view.fdinfo[DISK] = "mnt_id:\t98"
        assert view.execute(source, guard_args)[0] == 42
        return 42, "", ""

    monkeypatch.setattr(oa.po, "ssh_run", ssh_run)
    monkeypatch.setattr(oa.po, "open_remote_fs", lambda s: io.BytesIO())
    monkeypatch.setattr(oa.po, "sftp_put_bytes", lambda *a, **kw: None)
    with pytest.raises(RuntimeError, match="挂载已变化"):
        oa._transfer(None, pack, initial)
    assert len(calls) == 3 and calls[-1].startswith("rm -f ")


@pytest.mark.parametrize("target_index", [0, 1, 2, 3])
def test_before_apply_single_open_rejects_fifo_symlink_dir_and_bad_digest(target_index):
    assert hasattr(oa, "_BEFORE_APPLY_OK") and oa._BEFORE_APPLY_OK not in (0, 1, 41, 42, 43, 44)
    assert "O_NONBLOCK" in oa._BEFORE_APPLY and "fstat" in oa._BEFORE_APPLY
    view = View()
    token = view.execute(oa._MOUNT_PROBE)[2]
    root_hash = hashlib.sha256(RID.encode()).hexdigest()
    contents = {p: f"content-{i}".encode() for i, p in enumerate(CHECKED)}
    digests = [hashlib.sha256(contents[p]).hexdigest() for p in CHECKED]
    view.file_bytes = dict(contents)
    args = [token, root_hash, "task-scheduler", ARCHIVE, *digests]

    assert view.execute(oa._BEFORE_APPLY, args)[0] == oa._BEFORE_APPLY_OK
    assert view.open_counts == {p: 1 for p in CHECKED}

    # Digest mismatch -> 41 (before_apply)
    bad_args = list(args)
    bad_args[4 + target_index] = "0" * 64
    assert view.execute(oa._BEFORE_APPLY, bad_args)[0] == 41

    # FIFO, symlink, directory -> 43 immediately via O_NOFOLLOW | O_NONBLOCK + fstat
    for bad_mode in (stat.S_IFIFO, stat.S_IFLNK, stat.S_IFDIR):
        view.store_paths[CHECKED[target_index]] = bad_mode
        assert view.execute(oa._BEFORE_APPLY, args)[0] == 43
    view.store_paths[CHECKED[target_index]] = stat.S_IFREG

    # TOCTOU: swapping path after os.open cannot alter hash read from the already-opened fd
    view.swap_after_open = CHECKED[target_index]
    assert view.execute(oa._BEFORE_APPLY, args)[0] == oa._BEFORE_APPLY_OK
    assert view.open_counts[CHECKED[target_index]] == 1
