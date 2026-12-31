"""Regression tests for Issue #28: chsize-trimmed readback when spd_dump outputs are read-only (e.g. sudo/su)."""
from __future__ import annotations

import errno
import hashlib
import os
import queue
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable

import pytest

import brom_backup as bb
from common import windows_system_exe


def _make_root_readonly_file(path: Path) -> None:
    """Simulate a root-owned read-only file inside a user-writable directory.

    - On POSIX (non-root user), ``0o444`` rejects ``open('r+b')`` with ``PermissionError`` while
      still allowing directory-level ``os.replace`` and ``unlink``.
    - On Windows NTFS, ``os.chmod(0o444)`` sets ``FILE_ATTRIBUTE_READONLY`` which also blocks
      ``os.replace`` and ``unlink``; denying write/append/attribute-write via ``icacls`` instead
      models POSIX root ownership accurately: ``open('r+b')`` raises ``PermissionError(13)``
      while ``open('rb')``, ``replace_retrying``, and ``unlink_retrying`` work unmodified.
    """
    if sys.platform == "win32":
        icacls = windows_system_exe("icacls.exe")
        res = subprocess.run(
            [icacls, str(path), "/deny", "*S-1-1-0:(WD,AD,WEA,WA)"],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            raise RuntimeError(f"icacls failed ({res.returncode}): {res.stderr or res.stdout}")
    else:
        os.chmod(path, 0o444)

    with pytest.raises(PermissionError):
        with path.open("r+b"):
            pass


class _FakeStdin:
    def __init__(self, on_line: Callable[[str], None], on_close: Callable[[], None]) -> None:
        self._buf = ""
        self._on_line = on_line
        self._on_close = on_close
        self.closed = False

    def write(self, data: str) -> int:
        if self.closed:
            raise ValueError("I/O operation on closed file.")
        self._buf += data
        while "\n" in self._buf:
            line, self._buf = self._buf.split("\n", 1)
            if line.strip():
                self._on_line(line)
        return len(data)

    def flush(self) -> None:
        pass

    def close(self) -> None:
        if not self.closed:
            self.closed = True
            self._on_close()


class _FakeSpdProc:
    """Minimal interactive spd_dump subprocess double driving real _run_read_part_cmd + _read_part_into."""

    def __init__(
        self,
        work_dir: Path,
        partitions: dict[str, bytes],
        *,
        trim_rules: dict[tuple[str, int], int] | None = None,
        tail_mutator: Callable[[str, int, bytes], bytes] | None = None,
        readonly_outputs: bool = True,
    ) -> None:
        self.work_dir = work_dir
        self.partitions = partitions
        self.trim_rules = trim_rules or {}
        self.tail_mutator = tail_mutator
        self.readonly_outputs = readonly_outputs
        self.empties_short_reads = False
        self.commands: list[list[str]] = []
        self._out_q: queue.Queue[str | None] = queue.Queue()
        self._rc: int | None = None
        self.stdin = _FakeStdin(self._handle_line, self._close_pipe)
        self.stdout = iter(self._out_q.get, None)

    def _close_pipe(self) -> None:
        if self._rc is None:
            self._rc = 0
        self._out_q.put(None)

    def _handle_line(self, raw_line: str) -> None:
        tokens = shlex.split(raw_line)
        self.commands.append(tokens)
        if not tokens:
            return
        cmd = tokens[0]
        if cmd == "read_part":
            part, off_s, size_s, fname = tokens[1], tokens[2], tokens[3], tokens[4]
            offset = int(off_s, 0)
            size = int(size_s, 0)
            if "downloadnv" in part or "factorynv" in part:
                size -= 512  # what every spd_dump does, whatever length is asked for
            data = self.partitions[part][offset : offset + size]
            assert len(data) == size, f"Fixture partition {part} too short for {offset}+{size}"
            if self.tail_mutator is not None and offset > 0:
                data = self.tail_mutator(part, offset, data)
            trimmed = self.trim_rules.get((part, offset))
            out_path = self.work_dir / fname
            if trimmed is not None and trimmed > size and self.empties_short_reads:
                out_path.write_bytes(b"")
            elif trimmed is not None:
                out_path.write_bytes(data[:trimmed])
            else:
                out_path.write_bytes(data)
            if self.readonly_outputs:
                _make_root_readonly_file(out_path)
            self._out_q.put(f"Read Part Done: {part}+{off_s}\n")
            self._out_q.put("recv: type = 0x80\n")
            if trimmed is not None:
                self._out_q.put(f"chsize bsp image: 0x{trimmed:x}\n")
        elif cmd == "path":
            self.work_dir = Path(tokens[1])
            self._out_q.put(f"save dir is {tokens[1]}\n")
        elif cmd == "reset":
            self._rc = 0
            self._out_q.put(None)

    def poll(self) -> int | None:
        return self._rc

    def terminate(self) -> None:
        if self._rc is None:
            self._rc = -15
        self._out_q.put(None)

    kill = terminate

    def wait(self, timeout: float | None = None) -> int:
        if self._rc is None:
            raise subprocess.TimeoutExpired("spd_dump", timeout or 0)
        return self._rc


def _open_fake_session(
    tmp_path: Path,
    partitions: dict[str, bytes],
    *,
    trim_rules: dict[tuple[str, int], int] | None = None,
    tail_mutator: Callable[[str, int, bytes], bytes] | None = None,
    readonly_outputs: bool = True,
) -> tuple[bb.SpdSession, Path, _FakeSpdProc]:
    work_dir = tmp_path / "work"
    work_dir.mkdir(parents=True, exist_ok=True)
    log_path = tmp_path / "spd_dump_test.log"
    created: list[_FakeSpdProc] = []

    def popen_factory(*_a: Any, **_k: Any) -> _FakeSpdProc:
        proc = _FakeSpdProc(
            work_dir,
            partitions,
            trim_rules=trim_rules,
            tail_mutator=tail_mutator,
            readonly_outputs=readonly_outputs,
        )
        created.append(proc)
        return proc

    sess = bb.SpdSession(
        tmp_path / "spd_dump",
        work_dir,
        log_path=log_path,
        popen_factory=popen_factory,
    )
    return sess, work_dir, created[-1]


@pytest.fixture(autouse=True)
def _stub_model_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(bb, "refuse_unsupported_model_before_spd_dump", lambda *_a, **_k: "MU3356")


def _pattern_bytes(size: int, seed: int = 0) -> bytes:
    return bytes(((i * 37 + (i >> 8) * 13 + seed) & 0xFF) for i in range(size))


@pytest.mark.parametrize(
    ("part", "part_size", "offset", "read_size", "chsize_len"),
    [
        ("trustos_b", 0x10000, 0, 0x10000, 0x2328),  # 9000 B -> rel=8192 (4 KiB page align)
        ("sml_b", 0x10000, 0x2000, 0x8000, 0x4400),  # non-zero offset + 17408 B trim -> rel=16384
        ("teecfg_b", 0x4000, 0, 0x2000, 0x700),  # 1792 B (<4 KiB) -> rel=1536 (512 B fallback align)
    ],
)
def test_read_part_into_restores_chsize_trimmed_readonly_readback(
    tmp_path: Path,
    part: str,
    part_size: int,
    offset: int,
    read_size: int,
    chsize_len: int,
) -> None:
    """Issue #28: _read_part_into completes chsize-trimmed readbacks even when spd_dump files are read-only."""
    full_part = _pattern_bytes(part_size, seed=7)
    fname = f"{part}_dump.bin"
    sess, work_dir, proc = _open_fake_session(
        tmp_path,
        {part: full_part},
        trim_rules={(part, offset): chsize_len},
        readonly_outputs=True,
    )
    try:
        out_path = sess._read_part_into(part, offset, read_size, fname, timeout=30)
        assert out_path == work_dir / fname
        assert out_path.read_bytes() == full_part[offset : offset + read_size]
        assert [p.name for p in work_dir.iterdir()] == [fname]
        expected_rel = bb.bsp_tail_reread_offset(chsize_len)
        read_cmds = [c for c in proc.commands if c and c[0] == "read_part"]
        assert read_cmds == [
            ["read_part", part, str(offset), str(read_size), fname],
            ["read_part", part, str(offset + expected_rel), str(read_size - expected_rel), f".{fname}.tail"],
        ]
    finally:
        sess.close(reboot=False)


def test_read_part_and_read_part_to_file_succeed_with_readonly_chsize_readback(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Public read_part and read_part_to_file (including EXDEV move) succeed cleanly on read-only outputs."""
    sml_data = _pattern_bytes(0xC000, seed=19)
    tos_data = _pattern_bytes(0xE000, seed=41)
    boot_data = _pattern_bytes(0x6000, seed=53)
    sess, work_dir, _ = _open_fake_session(
        tmp_path,
        {"sml_a": sml_data, "trustos_a": tos_data, "boot_a": boot_data},
        trim_rules={("sml_a", 0): 0x2500, ("trustos_a", 0): 0x3123},
        readonly_outputs=True,
    )
    try:
        assert sess.read_part("sml_a", len(sml_data), "sml_a.bin") == sml_data
        assert [p.name for p in work_dir.iterdir()] == ["sml_a.bin"]

        dest = tmp_path / "out" / "trustos_a.img"
        got = sess.read_part_to_file("trustos_a", len(tos_data), dest)
        assert got == dest
        assert dest.read_bytes() == tos_data
        assert [p.name for p in work_dir.iterdir()] == ["sml_a.bin"]

        # Untrimmed read-only file over EXDEV fallback in read_part_to_file.
        monkeypatch.setattr(bb, "replace_retrying", lambda *_a: (_ for _ in ()).throw(OSError(errno.EXDEV, "cross-fs")))
        dest_exdev = tmp_path / "out" / "boot_a.img"
        got_exdev = sess.read_part_to_file("boot_a", len(boot_data), dest_exdev)
        assert got_exdev == dest_exdev
        assert dest_exdev.read_bytes() == boot_data
        assert [p.name for p in work_dir.iterdir()] == ["sml_a.bin"]
    finally:
        sess.close(reboot=False)


@pytest.mark.parametrize("readonly", [True, False])
@pytest.mark.parametrize("mismatch_pos", ["first", "middle", "last"])
def test_read_part_into_rejects_overlap_mismatch_and_cleans_temp_files(
    tmp_path: Path,
    readonly: bool,
    mismatch_pos: str,
) -> None:
    """Overlapping bytes mismatch must raise RuntimeError and remove .tail and .joined temp files."""
    full_part = _pattern_bytes(0x10000, seed=91)
    chsize_len = 0x2328  # 9000 -> rel=8192, overlap=808 B
    rel = bb.bsp_tail_reread_offset(chsize_len)
    overlap = chsize_len - rel
    flip_idx = {"first": 0, "middle": overlap // 2, "last": overlap - 1}[mismatch_pos]

    def corrupt_overlap(_part: str, _off: int, data: bytes) -> bytes:
        buf = bytearray(data)
        buf[flip_idx] ^= 0xFF
        return bytes(buf)

    fname = "trustos_mismatch.bin"
    sess, work_dir, _ = _open_fake_session(
        tmp_path,
        {"trustos_b": full_part},
        trim_rules={("trustos_b", 0): chsize_len},
        tail_mutator=corrupt_overlap,
        readonly_outputs=readonly,
    )
    try:
        with pytest.raises(RuntimeError, match="overlap mismatch"):
            sess._read_part_into("trustos_b", 0, len(full_part), fname, timeout=30)

        assert not (work_dir / f".{fname}.tail").exists()
        assert not (work_dir / f".{fname}.joined").exists()
        assert [p.name for p in work_dir.iterdir()] == [fname]
        assert (work_dir / fname).read_bytes() == full_part[:chsize_len]
    finally:
        sess.close(reboot=False)


def test_read_part_to_file_overlap_mismatch_cleans_all_temp_files(tmp_path: Path) -> None:
    """read_part_to_file removes .rtf.bin, .tail, and .joined when overlap mismatch occurs on read-only files."""
    full_part = _pattern_bytes(0x10000, seed=99)
    chsize_len = 0x2328

    def corrupt_first(_part: str, _off: int, data: bytes) -> bytes:
        return bytes([data[0] ^ 0xFF]) + data[1:]

    sess, work_dir, _ = _open_fake_session(
        tmp_path,
        {"trustos_b": full_part},
        trim_rules={("trustos_b", 0): chsize_len},
        tail_mutator=corrupt_first,
        readonly_outputs=True,
    )
    try:
        dest = tmp_path / "dest" / "trustos_b.img"
        with pytest.raises(RuntimeError, match="overlap mismatch"):
            sess.read_part_to_file("trustos_b", len(full_part), dest)
        assert not dest.exists()
        assert list(work_dir.iterdir()) == []
    finally:
        sess.close(reboot=False)


def test_read_part_into_cleans_stale_joined_temp_file(tmp_path: Path) -> None:
    """Pre-existing stale .joined file is unlinked before opening xb and never leaks after success."""
    full_part = _pattern_bytes(0x10000, seed=123)
    chsize_len = 0x2400  # 9216 -> rel=8192
    sess, work_dir, _ = _open_fake_session(
        tmp_path,
        {"trustos_b": full_part},
        trim_rules={("trustos_b", 0): chsize_len},
        readonly_outputs=True,
    )
    try:
        fname = "tos.bin"
        (work_dir / f".{fname}.joined").write_bytes(b"stale")
        out_path = sess._read_part_into("trustos_b", 0, len(full_part), fname, timeout=30)
        assert out_path.read_bytes() == full_part
        assert [p.name for p in work_dir.iterdir()] == [fname]
    finally:
        sess.close(reboot=False)


def test_read_part_into_rejects_trimmed_tail_and_cleans_temp_files(tmp_path: Path) -> None:
    """If spd_dump unexpectedly chsize-trims the tail re-read itself, allow_bsp_tail=False rejects and cleans up."""
    full_part = _pattern_bytes(0x10000, seed=125)
    chsize_len = 0x2400
    rel = bb.bsp_tail_reread_offset(chsize_len)
    sess, work_dir, _ = _open_fake_session(
        tmp_path,
        {"trustos_b": full_part},
        trim_rules={("trustos_b", 0): chsize_len, ("trustos_b", rel): 0x1200},
        readonly_outputs=True,
    )
    try:
        fname = "tos2.bin"
        with pytest.raises(RuntimeError, match="trimmed the trustos_b tail read"):
            sess._read_part_into("trustos_b", 0, len(full_part), fname, timeout=30)
        assert not (work_dir / f".{fname}.tail").exists()
        assert not (work_dir / f".{fname}.joined").exists()
        assert [p.name for p in work_dir.iterdir()] == [fname]
    finally:
        sess.close(reboot=False)


@pytest.mark.parametrize("empties", [True, False])
def test_a_read_shorter_than_the_signed_image_keeps_the_requested_bytes(tmp_path: Path, empties: bool) -> None:
    """MU3356 restore: a 5047960 B read of trustos_b, whose own image says 0x4f4270 B. spd_dump v234 emptied the file."""
    size, image_len = (1 << 20) - 4096 - 104, (1 << 20) - 512
    content = _pattern_bytes(2 << 20)
    sess, work_dir, proc = _open_fake_session(
        tmp_path, {"trustos_b": content}, trim_rules={("trustos_b", 0): image_len}, readonly_outputs=False)
    proc.empties_short_reads = empties
    try:
        assert sess.read_part("trustos_b", size, "t.bin") == content[:size]
        assert sorted(p.name for p in work_dir.iterdir() if p.name.startswith(".")) == []
        reads = [c for c in proc.commands if c[0] == "read_part"]
        assert len(reads) == (3 if empties else 1)
    finally:
        sess.close(reboot=False)


def test_nv_partitions_are_read_as_far_as_spd_dump_can(tmp_path: Path) -> None:
    """MU3356 restore stopped at nr_factorynv: 35 MiB asked, 35 MiB - 512 B returned, before the table was changed."""
    import repartition_tools as rp

    capacity = 1 << 20
    parts = {n: _pattern_bytes(capacity, i) for i, n in enumerate(("misc", "nr_factorynv", "nr_runtimenv2", "nr_downloadnv_a"))}
    sess, work_dir, proc = _open_fake_session(tmp_path, parts, readonly_outputs=False)
    names = ["misc", "nr_factorynv", "nr_runtimenv1", "nr_runtimenv2", "nr_downloadnv_a", "super"]
    plan = {"partition_table": [{"partition": n, "before_mib": 1} for n in names]}
    try:
        got = rp._snapshot_prefix(sess, plan, work_dir)
        assert got == {n + ("#compared" if "factory" in n else ""):
                       hashlib.sha256(d[: capacity - (512 if "factory" in n or "download" in n else 0)]).hexdigest()
                       for n, d in parts.items()}
        asked = {c[1]: int(c[3]) for c in proc.commands if c[0] == "read_part"}
        assert max(asked.values()) == capacity, "never past the end of the partition"
        # The file of a full backup is 512 B short as well and must read back in full.
        assert sess.read_part("nr_factorynv", capacity - 512, "n.bin") == parts["nr_factorynv"][:-512]
    finally:
        sess.close(reboot=False)


def test_what_flashing_changes_by_itself_is_no_damage(tmp_path: Path) -> None:
    """MU3356 restore stopped after super and 27 more partitions had verified: only these three had 'changed'."""
    import repartition_tools as rp

    mib = 1 << 20
    parts = {"persist": _pattern_bytes(mib, 1), "miscdata": _pattern_bytes(mib, 2), "uboot_log": _pattern_bytes(mib, 3),
             "nr_factorynv": _pattern_bytes(10 * mib, 4)}
    sess, work_dir, _ = _open_fake_session(tmp_path, parts, readonly_outputs=False)
    plan = {"partition_table": [{"partition": n, "before_mib": len(d) // mib} for n, d in parts.items()]
            + [{"partition": "super", "before_mib": 1}]}

    def flip(name: str, at: int) -> None:
        data = bytearray(parts[name])
        data[at] ^= 0xFF
        parts[name] = bytes(data)

    try:
        before = rp._snapshot_prefix(sess, plan, work_dir)
        # The journal of a run that stopped before this fix: whole digests, compared as far as possible.
        old = {n: "0" * 64 for n in parts} | {"persist": before["persist"]}
        for name, at in (("miscdata", 0x2800), ("miscdata", 0x821FF), ("uboot_log", 5), ("nr_factorynv", 9 * mib)):
            flip(name, at)
        now = rp._snapshot_prefix(sess, plan, work_dir)
        assert rp._prefix_changes(before, now) == rp._prefix_changes(old, now) == []
        for name, at in (("miscdata", 0x27FF), ("miscdata", 0x2A00), ("nr_factorynv", 8 * mib - 1), ("persist", 0)):
            flip(name, at)
            assert rp._prefix_changes(before, rp._snapshot_prefix(sess, plan, work_dir)) == [name]
            flip(name, at)
        flip("persist", 0)
        now = rp._snapshot_prefix(sess, plan, work_dir)
        assert rp._prefix_changes(old, now) == ["persist"]
        assert rp._prefix_changes({}, now) == ["persist", "miscdata", "nr_factorynv"], "an empty journal proves nothing"
        with pytest.raises(RuntimeError, match="persist"):
            rp._require_same_prefix(sess, plan, work_dir, {"prefix": before}, "x")
    finally:
        sess.close(reboot=False)
