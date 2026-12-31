"""Offline tests: universal storage repartition + dual-slot Android normalizer (synthetic data, zero hardware, zero PII).

All partition images, partition tables and liblp super images are generated at runtime inside ``tmp_path``.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import struct
import sys
import tracemalloc
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest

import repartition_tools as rp
from brom_backup import parse_partition_xml, verify_backup_dir
from common import MISC_BC_OFFSET, encode_lz4_legacy_stored, encode_newc_cpio, parse_boot_control, sha256_bytes
from conftest import make_synthetic_boot_v4, make_synthetic_misc
from inspect_backup import inspect_backup_dir, inspect_super_slots

MIB = 1 << 20
LP_GEO_MAGIC = 0x616C4467
LP_HDR_MAGIC = 0x414C5030
LP_BASES = ("odm", "product", "system", "system_ext", "vendor", "vendor_dlkm")
LP_SIZES = {
    "odm": 64 * 1024,
    "product": 300 * 1024,
    "system": 2 * MIB + 4096,
    "system_ext": 128 * 1024,
    "vendor": MIB + 512,
    "vendor_dlkm": 8 * 1024,
}
OLD_SUPER_MIB = 16
REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
CAP_32G_MIB = 29800
CAP_64G_MIB = 59600


# ----------------------------------------------------------------------------------------------------------------------
# Synthetic builders
# ----------------------------------------------------------------------------------------------------------------------
def _pattern(tag: str, n: int) -> bytes:
    seed = hashlib.sha256(tag.encode("utf-8")).digest()
    return (seed * (n // 32 + 1))[:n]


def make_lp_super(
    path: Path,
    *,
    total_bytes: int,
    data_slots: tuple[str, ...] = ("a",),
    sizes: dict[str, int] | None = None,
    slot_count: int = 3,
    max_size: int = 65536,
    tag: str = "fw1",
) -> dict[str, bytes]:
    """Write a liblp v10.2 super image (geometry x2, 2*slot_count metadata copies) laid out like factory F50 Pro."""
    sizes = sizes or LP_SIZES
    names = [f"{b}_{s}" for b in sizes for s in ("a", "b")]
    cursor = 2048
    exts_by_name: dict[str, list[tuple[int, int, int, int]]] = {}
    payload: list[tuple[int, bytes]] = []
    contents: dict[str, bytes] = {}
    for slot in ("a", "b"):
        if slot not in data_slots:
            continue
        for base, nbytes in sizes.items():
            cursor = (cursor + 2047) // 2048 * 2048
            nsec = nbytes // 512
            exts_by_name[f"{base}_{slot}"] = [(nsec, 0, cursor, 0)]
            data = _pattern(f"{tag}:{base}", nbytes)
            contents[base] = data
            payload.append((cursor * 512, data))
            cursor += nsec
    assert cursor * 512 <= total_bytes
    p_tbl = b""
    e_list: list[tuple[int, int, int, int]] = []
    for nm in names:
        ex = exts_by_name.get(nm, [])
        p_tbl += struct.pack("<36sIIII", nm.encode(), 1, len(e_list), len(ex), 1 if nm.endswith("_a") else 2)
        e_list.extend(ex)
    e_tbl = b"".join(struct.pack("<QIQI", *e) for e in e_list)
    g_tbl = b"".join(
        struct.pack("<36sIQ", n.encode(), 0, m)
        for n, m in (("default", 0), ("group_unisoc_a", total_bytes - 4 * MIB), ("group_unisoc_b", total_bytes - 4 * MIB))
    )
    b_tbl = struct.pack("<QIIQ36sI", 2048, MIB, 0, total_bytes, b"super", 0)
    tables = p_tbl + e_tbl + g_tbl + b_tbl
    hdr = bytearray(256)
    struct.pack_into("<IHHI", hdr, 0, LP_HDR_MAGIC, 10, 2, 256)
    struct.pack_into("<I", hdr, 44, len(tables))
    hdr[48:80] = hashlib.sha256(tables).digest()
    struct.pack_into("<III", hdr, 80, 0, len(names), 52)
    struct.pack_into("<III", hdr, 92, len(p_tbl), len(e_list), 24)
    struct.pack_into("<III", hdr, 104, len(p_tbl) + len(e_tbl), 3, 48)
    struct.pack_into("<III", hdr, 116, len(p_tbl) + len(e_tbl) + len(g_tbl), 1, 64)
    struct.pack_into("<I", hdr, 128, 1)
    hdr[12:44] = hashlib.sha256(bytes(hdr)).digest()
    blob = bytes(hdr) + tables
    geo = bytearray(52)
    struct.pack_into("<II", geo, 0, LP_GEO_MAGIC, 52)
    struct.pack_into("<III", geo, 40, max_size, slot_count, 4096)
    geo[8:40] = hashlib.sha256(bytes(geo)).digest()
    with path.open("wb") as fh:
        fh.truncate(total_bytes)
        for off in (4096, 8192):
            fh.seek(off)
            fh.write(bytes(geo))
        for i in range(2 * slot_count):
            fh.seek(12288 + i * max_size)
            fh.write(blob)
        for off, data in payload:
            fh.seek(off)
            fh.write(data)
    return contents


def _mini_rows(super_mib: int = OLD_SUPER_MIB, fulldumpdb_mib: int = 1) -> list[tuple[str, int]]:
    pre: list[tuple[str, int]] = [("prodnv", 1), ("calinv", 1), ("miscdata", 1), ("misc", 1)]
    for base in ("trustos", "sml", "uboot"):
        pre += [(f"{base}_a", 1), (f"{base}_b", 1)]
    pre += [("esp_a", 1), ("esp_b", 1), ("logo_a", 1), ("logo_b", 1), ("fbootlogo_a", 1), ("fbootlogo_b", 1), ("nr_factorynv", 1)]
    pre += [("nr_downloadnv_a", 1), ("nr_downloadnv_b", 1), ("persist", 1), ("ztecfg", 1)]
    for base in ("nr_modem", "l_agdsp", "teecfg", "hypervsior"):
        pre += [(f"{base}_a", 1), (f"{base}_b", 1)]
    for base in ("boot", "vendor_boot", "init_boot"):
        pre += [(f"{base}_a", 2), (f"{base}_b", 2)]
    pre += [("dtb_a", 1), ("dtb_b", 1), ("dtbo_a", 1), ("dtbo_b", 1)]
    post: list[tuple[str, int]] = [("super", super_mib), ("cache", 1), ("blackbox", 1), ("sd_klog", 1), ("vbmeta_a", 1), ("vbmeta_b", 1)]
    post += [("metadata", 1), ("sysdumpdb", 1), ("fulldumpdb", fulldumpdb_mib)]
    for base in ("vbmeta_system", "vbmeta_vendor", "vbmeta_system_ext", "vbmeta_product", "vbmeta_odm"):
        post += [(f"{base}_a", 1), (f"{base}_b", 1)]
    post += [("avbmeta_rs_a", 1), ("avbmeta_rs_b", 1), ("common_rs1_a", 1), ("common_rs1_b", 1), ("reserve1", 1)]
    return pre + post + [("userdata", 0xFFFFFFFF)]


def _xml_text(rows: list[tuple[str, int]]) -> str:
    return rp._rows_to_xml_text(rows)


def _real_f50_rows(super_mib: int = 3088, fulldumpdb_mib: int = 2048) -> list[tuple[str, int]]:
    """83-entry F50 Pro table shape with factory MiB sizes (sizes are public layout facts, no unit data)."""
    sizes = [
        ("prodnv", 63), ("calinv", 32), ("miscdata", 1), ("misc", 1), ("trustos_a", 6), ("trustos_b", 6), ("sml_a", 1),
        ("sml_b", 1), ("uboot_a", 9), ("uboot_b", 9), ("uboot_log", 16), ("esp_a", 3), ("esp_b", 3), ("logo_a", 60),
        ("logo_b", 60), ("fbootlogo_a", 8), ("fbootlogo_b", 8), ("nr_factorynv", 35), ("nr_runtimenv1", 35),
        ("nr_runtimenv2", 35), ("nr_downloadnv_a", 35), ("nr_downloadnv_b", 35), ("persist", 2), ("ztecfg", 8),
        ("ztepersist", 32), ("nr_modem_a", 50), ("nr_modem_b", 50), ("nr_deltanv_a", 3), ("nr_deltanv_b", 3),
        ("nr_phy_a", 50), ("nr_phy_b", 50), ("nr_phy_npi_a", 50), ("nr_phy_npi_b", 50), ("l_agdsp_a", 15),
        ("l_agdsp_b", 15), ("pm_sys_a", 1), ("pm_sys_b", 1), ("ch_sys_a", 16), ("ch_sys_b", 16), ("teecfg_a", 1),
        ("teecfg_b", 1), ("hypervsior_a", 10), ("hypervsior_b", 10), ("boot_a", 64), ("boot_b", 64),
        ("vendor_boot_a", 100), ("vendor_boot_b", 100), ("init_boot_a", 8), ("init_boot_b", 8), ("dtb_a", 8),
        ("dtb_b", 8), ("dtbo_a", 8), ("dtbo_b", 8), ("super", super_mib), ("cache", 64), ("blackbox", 500),
        ("sd_klog", 10), ("vbmeta_a", 1), ("vbmeta_b", 1), ("metadata", 64), ("sysdumpdb", 60),
        ("fulldumpdb", fulldumpdb_mib),
    ]
    for base in ("vbmeta_system", "vbmeta_vendor", "vbmeta_system_ext", "vbmeta_product", "vbmeta_odm", "avbmeta_rs"):
        sizes += [(f"{base}_a", 1), (f"{base}_b", 1)]
    sizes += [("common_rs1_a", 8), ("common_rs1_b", 8), ("common_rs2_a", 16), ("common_rs2_b", 16)]
    sizes += [("common_rs3_a", 32), ("common_rs3_b", 32), ("reserve1", 8), ("reserve2", 16), ("userdata", 0xFFFFFFFF)]
    return sizes


def make_backup(
    root: Path,
    env: dict[str, Path],
    *,
    src_slot: str = "a",
    misc_suffix: str | None = None,
    openwrt_other: bool = False,
    android_both: bool = False,
) -> Path:
    """Miniature F50-shaped verified backup: real partition names/order, 1-16 MiB sizes, synthetic content."""
    bdir = root
    bdir.mkdir(parents=True, exist_ok=True)
    rows = _mini_rows(super_mib=24 if android_both else OLD_SUPER_MIB)
    opp = "b" if src_slot == "a" else "a"
    env_b = env["backup_dir"]
    files: dict[str, bytes] = {}
    for name, sz in rows:
        if name in ("userdata", "cache", "blackbox"):
            continue
        files[name] = b"\x00" * (sz * MIB)
    for name in ("prodnv", "calinv", "miscdata", "persist", "ztecfg", "nr_factorynv"):
        files[name] = _pattern(f"unit:{name}", MIB)
    files["misc"] = make_synthetic_misc(f"_{misc_suffix or src_slot}", total_size=MIB)
    for base in ("sml", "trustos"):
        files[f"{base}_{src_slot}"] = (env_b / f"{base}_a").read_bytes()
    for base in ("boot", "vendor_boot", "init_boot"):
        files[f"{base}_{src_slot}"] = (env_b / f"{base}_a").read_bytes()
    for base in ("uboot", "teecfg", "logo", "fbootlogo", "dtbo", "nr_modem", "l_agdsp", "nr_downloadnv"):
        files[f"{base}_{src_slot}"] = _pattern(f"fw:{base}", MIB)
    for part in ("sd_klog", "metadata", "sysdumpdb", "reserve1", "avbmeta_rs_a", "common_rs1_b"):
        files[part] = _pattern(f"misc:{part}", MIB)
    for base in ("vbmeta", "vbmeta_system", "vbmeta_vendor", "vbmeta_system_ext", "vbmeta_product"):
        files[f"{base}_{src_slot}"] = _pattern(f"avb:{base}", MIB)
    if openwrt_other or android_both:
        for base in ("sml", "trustos", "uboot", "teecfg", "logo", "fbootlogo", "dtbo", "vbmeta", "vbmeta_system", "vbmeta_vendor",
                     "vbmeta_system_ext", "vbmeta_product", "nr_modem", "nr_downloadnv"):
            files[f"{base}_{opp}"] = files[f"{base}_{src_slot}"]
        files[f"vendor_boot_{opp}"] = files[f"vendor_boot_{src_slot}"]
        files[f"init_boot_{opp}"] = files[f"init_boot_{src_slot}"]
        files[f"boot_{opp}"] = files[f"boot_{src_slot}"]
    if openwrt_other:
        ow_banner = b"Linux version 6.12.94-u30pro-p1 (openwrt@builder) #1 SMP\x00"
        files[f"boot_{opp}"] = make_synthetic_boot_v4(encode_lz4_legacy_stored(encode_newc_cpio([])), kernel=ow_banner.ljust(1024, b"\x00"))
        fdb = bytearray(MIB)
        fdb[0x438:0x43A] = b"\x53\xef"
        files["fulldumpdb"] = bytes(fdb)
    files["l_agdsp_" + opp] = _pattern("populated inactive dsp", MIB)
    for name, data in files.items():
        (bdir / name).write_bytes(data)
    (bdir / "splloader").write_bytes(b"\x00" * 4096)
    make_lp_super(bdir / "super", total_bytes=dict(rows)["super"] * MIB, data_slots=("a", "b") if android_both else (src_slot,))
    (bdir / "partition_list.xml").write_text(_xml_text(rows), encoding="utf-8")
    assert verify_backup_dir(bdir, require_complete_table=True)["checks_passed"]
    return bdir


# ----------------------------------------------------------------------------------------------------------------------
# Fake FDL2 device
# ----------------------------------------------------------------------------------------------------------------------
SIGNED_BASES = {
    "sml", "teecfg", "uboot", "trustos", "boot", "vendor_boot", "init_boot", "dtbo", "dtb", "esp", "hypervsior",
    "l_agdsp", "nr_modem", "nr_phy", "nr_phy_npi", "pm_sys", "ch_sys",
    "vbmeta", "vbmeta_system", "vbmeta_vendor", "vbmeta_system_ext", "vbmeta_product", "vbmeta_odm",
}


def _base_of(part: str) -> str:
    return part[:-2] if part[-2:] in ("_a", "_b") else part


class FakeFDL2:
    """Sparse in-memory F50 Pro FDL2 device modelling GPT rewrite shifts, erase, w / w_force / wof and the zero-write stall."""

    def __init__(self, seed_backup: Path, work_dir: Path, *, total_mib: int = CAP_32G_MIB) -> None:
        self.rows = rp._read_partition_rows(seed_backup / "partition_list.xml")
        self.parts: dict[str, bytearray] = {}
        for name, _raw in self.rows:
            f = seed_backup / name
            if f.is_file():
                self.parts[name] = bytearray(f.read_bytes())
        self.total_mib = total_mib
        self.work_dir = work_dir
        work_dir.mkdir(parents=True, exist_ok=True)
        self.writes: list[tuple[str, str, int]] = []
        self.erased: list[str] = []
        self.commands: list[list[str]] = []
        self.closed: list[bool] = []
        self._reset_written = False
        self.on_reset_written = None
        self.proc = SimpleNamespace(poll=lambda: None)
        self.launch_meta = {"mode": "fake"}
        self.repartition_calls = 0
        self.prints_given_table = False
        self.skip_confirm = False

    # -- geometry
    def cap(self, part: str) -> int:
        tbl = dict(self.rows)
        raw = tbl[part]
        if raw == 0xFFFFFFFF:
            return (self.total_mib - sum(v for n, v in self.rows if v != 0xFFFFFFFF)) * MIB
        return raw * MIB

    def _read(self, part: str, off: int, size: int) -> bytes:
        if off + size > self.cap(part):
            raise RuntimeError(f"read beyond {part} capacity")
        data = bytes(self.parts.get(part, b"")[off : off + size])
        return data + b"\x00" * (size - len(data))

    def _write(self, part: str, off: int, data: bytes) -> None:
        if off + len(data) > self.cap(part):
            raise RuntimeError(f"write beyond {part} capacity")
        buf = self.parts.setdefault(part, bytearray())
        if len(buf) < off + len(data):
            buf.extend(b"\x00" * (off + len(data) - len(buf)))
        buf[off : off + len(data)] = data

    # -- session API
    def table(self, fname: str) -> list[tuple[str, int]]:
        if fname in ("before.xml", "rp_before.xml"):
            self.prints_given_table = False  # each run opens with this read, on a connection of its own
        self.commands.append(["partition_list", fname])
        return [(n, 0 if raw == 0xFFFFFFFF else raw * MIB) for n, raw in self.rows]

    def read_partition_sizes_mb(self) -> dict[str, int]:
        out = {n: raw for n, raw in self.rows if raw != 0xFFFFFFFF}
        # Real v251: only the first partition_list asks the device. After repartition it prints the table it was given.
        out["userdata"] = 0xFFFFFFFF if self.prints_given_table else self.total_mib - sum(out.values())
        return out

    def measure_partition(self, part: str) -> int:
        self.commands.append(["part_size", part])
        return self.cap(part)

    def read_part(self, part: str, size: int, fname: str) -> bytes:
        self.commands.append(["read_part", part, str(size)])
        return self._read(part, 0, size)

    def read_part_to_file(self, part: str, size: int, dest_path: Path, offset: int = 0, timeout: int = 900) -> Path:
        self.commands.append(["read_part", part, str(size), f"+{offset}"])
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        dest_path.write_bytes(self._read(part, offset, size))
        return dest_path

    def safe_unlink(self, fname: str) -> None:
        (self.work_dir / fname).unlink(missing_ok=True)

    def switch_dir(self, new_dir: Path) -> None:
        new_dir.mkdir(parents=True, exist_ok=True)
        self.work_dir = new_dir

    def send_line(self, args: list[object]) -> None:
        self._exec([str(a) for a in args])

    def cmd(self, args: list[object], ok: str, errs: tuple[str, ...] = (), timeout: int = 240) -> str:
        toks = [str(a) for a in args]
        if toks[0] == "path":
            self.switch_dir(Path(toks[1]))
            return ok
        self._exec(toks)
        return ok

    def _exec(self, toks: list[str]) -> None:
        self.commands.append(toks)
        op = toks[0]
        if op == "skip_confirm":
            self.skip_confirm = len(toks) > 1 and toks[1] == "1"
        elif op == "e":
            assert self.skip_confirm, "fake FDL2: e without skip_confirm 1 would prompt stdin"
            assert toks[1] != "userdata", "upstream spd_dump 'e userdata' rewrites misc and erases persist; forbidden!"
            self.erased.append(toks[1])
            self.parts[toks[1]] = bytearray()
        elif op == "repartition":
            assert self.skip_confirm, "fake FDL2: repartition without skip_confirm 1 would prompt stdin"
            self.repartition_calls += 1
            self.prints_given_table = True
            new_rows = rp._read_partition_rows(Path(toks[1]))
            names = [n for n, _ in self.rows]
            s_idx = names.index("super")
            assert new_rows[:s_idx] == self.rows[:s_idx], "fake FDL2: prefix must never change"
            self.rows = new_rows
            for name, _ in new_rows[s_idx + 1 :]:
                self.parts[name] = bytearray(b"\xee" * 4096)  # data at the shifted offsets is unrelated garbage
        elif op in ("w", "w_force"):
            part = toks[1]
            data = Path(toks[2]).read_bytes()
            if not any(data) and _base_of(part) in SIGNED_BASES:
                raise RuntimeError("Fatal spd_dump output: LIBUSB_ERROR_PIPE (FDL2 stalled on all-zero signed image)")
            self._write(part, 0, data)
            self.writes.append((op, part, len(data)))
        elif op == "wof":
            self._write(toks[1], int(toks[2]), Path(toks[3]).read_bytes())
            self.writes.append(("wof", toks[1], int(toks[2])))
        elif op == "partition_list":
            return
        else:
            raise AssertionError(f"fake FDL2: unexpected command {toks}")

    def close(self, reboot: bool = True) -> None:
        self.closed.append(reboot)
        self.prints_given_table = False  # the next connection asks the device again
        if reboot:
            self._reset_written = True
            if callable(self.on_reset_written):
                self.on_reset_written()

    def dump_backup(self, out_dir: Path) -> None:
        """Emulate 'partition_list + r all' (skips userdata/cache/blackbox like spd_dump)."""
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "partition_list.xml").write_text(_xml_text(self.rows), encoding="utf-8")
        for name, _raw in self.rows:
            if name in ("userdata", "cache", "blackbox"):
                continue
            (out_dir / name).write_bytes(self._read(name, 0, self.cap(name)))
        (out_dir / "splloader").write_bytes(b"\x00" * 4096)


def _measured(bdir, total=CAP_64G_MIB):
    rows = rp._read_partition_rows(bdir / "partition_list.xml")
    userdata = total - sum(v for _, v in rows[:-1])
    (bdir / "spd_dump_backup.log").write_text("\n".join(
        f" {i}  {n}  {userdata if n == 'userdata' else v}MB" for i, (n, v) in enumerate(rows, 1)
    ), encoding="utf8")


def _scale():
    """MiB-sized transfer fixtures. Arithmetic for real devices is tested separately."""
    return patch.multiple(rp, GIB_MIB=1, DEFAULT_DUAL_SUPER_MIB=24, SUPER_HEADROOM_MIB=0,
                          FACTORY_SUPER_MIB=16, MIN_USERDATA_DEFAULT_MIB=8, READ_WINDOW=3*MIB)


def _intent(bdir, out, size="8", *, total_mib=126):
    _measured(bdir, total_mib)
    plan = rp.plan_repartition(bdir, out, size=size)
    post = rp.prepare(bdir, out, plan)
    facts = inspect_backup_dir(post)
    args = SimpleNamespace(openwrt_size=size, profile=rp.PROFILE, reuse_backup=True, expected_plan_sha256="1"*64,
                           expected_repartition_plan_sha256=plan["plan_sha256"],
                           confirm_android_reset=rp.CONFIRM_TEXT, accept_android_reset=True)
    flash = dict(backup_dir=str(post), device_identity=facts["device_identity"], android_slot=facts["android_slot"],
                 profile=rp.PROFILE, backup_sha256sums_sha256=rp.sha256_file(post / "SHA256SUMS.txt"))
    return args, flash


def test_erased_fulldumpdb_checks_both_edges_on_write_and_resume(tmp_path, synthetic_env, monkeypatch):
    backup = make_backup(tmp_path / "original", synthetic_env)
    out = tmp_path / "out"
    dev = FakeFDL2(backup, tmp_path / "dev", total_mib=300)
    original_read = dev._read
    save = rp.write_json
    bad_byte = 160*MIB - 1

    def read(part, off, size):
        data = original_read(part, off, size)
        if part == "fulldumpdb" and off <= bad_byte < off + size:
            at = bad_byte - off
            return data[:at] + b"\x01" + data[at+1:]
        return data

    def pause(path, state):
        save(path, state)
        if state.get("phase") == "verified_fulldumpdb":
            raise InterruptedError("verified_fulldumpdb")

    def edges(start):
        return [(int(c[3]), int(c[2])) for c in dev.commands[start:] if c[:2] == ["read_part", "fulldumpdb"]]

    # Use real 64 MiB windows with a 32 MiB gap on the scaled device.
    windows = [(0, 64*MIB), (96*MIB, 64*MIB)]
    with _scale(), patch.multiple(rp, GIB_MIB=20, READ_WINDOW=128*MIB):
        args, flash = _intent(backup, out, total_mib=dev.total_mib)
        monkeypatch.setattr(dev, "_read", read)
        with pytest.raises(RuntimeError, match="fulldumpdb"):
            rp.execute_repartition(dev, backup, out, args, flash)
        assert "fulldumpdb" not in rp.pending(out)["verified"]
        assert edges(0) == windows

        bad_byte = 80*MIB  # the middle must not be read
        start = len(dev.commands)
        with monkeypatch.context() as cut:
            cut.setattr(rp, "write_json", pause)
            with pytest.raises(InterruptedError, match="verified_fulldumpdb"):
                rp.execute_repartition(dev, backup, out, args, flash)
        assert edges(start) == windows
        bad_byte = 0
        with pytest.raises(RuntimeError, match="fulldumpdb"):
            rp.execute_repartition(dev, backup, out, args, flash)
        assert not dev.closed and not any(c[0] == "wof" for c in dev.commands)

        bad_byte = -1
        start = len(dev.commands)
        result = rp.execute_repartition(dev, backup, out, args, flash)
        assert edges(start) == windows and dev.erased.count("fulldumpdb") == 2
        assert "首尾各 64 MiB" in result["readback_scope"]["fulldumpdb"]
        assert result["readback_sha256"]["fulldumpdb"] == sha256_bytes(bytes(128*MIB))


def _check_userdata_io(commands, *, written):
    # Include both inline reads and file transfers, in order, across every window.
    ops = [c for c in commands if len(c) > 1 and c[1] == "userdata" and c[0] != "part_size"]
    if written:
        assert ops[0][0] == "w"
        ops = ops[1:]
    end = 0
    for op in ops:
        assert op[0] == "read_part"
        assert (int(op[3]) if len(op) > 3 else 0) == end
        end += int(op[2])
    assert end == 4 * MIB


def _run(bdir: Path, out: Path, fake: FakeFDL2, *, openwrt_mib=8192) -> dict[str, Any]:
    fake.total_mib = 126
    with _scale():
        args, flash = _intent(bdir, out, str(openwrt_mib // 1024))
        return rp.execute_repartition(fake, bdir, out, args, flash)

# 1. Partition table planner / sacred prefix guard
# ----------------------------------------------------------------------------------------------------------------------
def test_build_repartition_xml_preserves_prefix_and_only_resizes_super_and_fulldumpdb(tmp_path: Path) -> None:
    src = tmp_path / "factory_table.xml"
    rows = _real_f50_rows()
    src.write_text(_xml_text(rows), encoding="utf-8")
    assert len(rows) == 83 and [n for n, _ in rows].index("super") == 53
    text, meta = rp.build_repartition_xml(src, 4032, 8192)
    new_rows = [(e.attrib["id"], int(e.attrib["size"], 0)) for e in __import__("xml.etree.ElementTree").etree.ElementTree.fromstring(text).iter("Partition")]
    assert new_rows[:53] == rows[:53] and meta["prefix_partition_count"] == 53 and meta["prefix_end_mib"] == 1272
    assert [n for n, _ in new_rows] == [n for n, _ in rows]
    changed = {n for (n, s), (_n2, s2) in zip(new_rows, rows) if s != s2}
    assert changed == {"super", "fulldumpdb"} and dict(new_rows)["super"] == 4032 and dict(new_rows)["fulldumpdb"] == 8192
    assert new_rows[-1] == ("userdata", 0xFFFFFFFF) and meta["delta_mib"] == {"super": 944, "fulldumpdb": 6144}
    assert set(rp.SACRED_PREFIX_PARTITIONS) <= {n for n, _ in rows[:53]}
    assert meta["prefix_sha256"] == rp._prefix_digest(rows[:53])

    # Any sacred partition after super / missing / duplicates / userdata not last -> refused
    bad_cases = {
        "sacred_after_super": [r for r in rows if r[0] != "persist"][:60] + [("persist", 2)] + [r for r in rows if r[0] != "persist"][60:],
        "missing_sacred": [r for r in rows if r[0] != "ztecfg"],
        "dup": rows[:5] + [rows[3]] + rows[5:],
        "userdata_not_last": rows[:-1][:70] + [("userdata", 0xFFFFFFFF)] + rows[:-1][70:],
        "fulldumpdb_before_super": [("fulldumpdb", 2048)] + [r for r in rows if r[0] != "fulldumpdb"],
    }
    for label, bad in bad_cases.items():
        p = tmp_path / f"bad_{label}.xml"
        if label == "dup":
            p.write_text(_xml_text(rows).replace('<Partition id="misc" size="1"/>', '<Partition id="misc" size="1"/>\n    <Partition id="misc" size="1"/>'), encoding="utf-8")
        else:
            p.write_text(_xml_text(bad), encoding="utf-8")
        with pytest.raises(ValueError):
            rp.build_repartition_xml(p, 4032, 8192)
    with pytest.raises(ValueError):
        rp.build_repartition_xml(src, 0, 8192)


def test_capacity_planning_32g_64g_and_userdata_floor() -> None:
    rows = _real_f50_rows()
    fixed_no_full = sum(s for n, s in rows if n not in ("userdata", "fulldumpdb", "super")) + 4032
    assert fixed_no_full == rp.F50PRO_FIXED_NON_USERDATA_MIB
    assert rp.compute_auto_openwrt_mib(CAP_32G_MIB) == 8192 == rp.DEFAULT_OPENWRT_MIB_32G
    assert rp.compute_auto_openwrt_mib(CAP_64G_MIB) == 12288 == rp.DEFAULT_OPENWRT_MIB_64G
    assert rp.compute_auto_openwrt_mib(20000) == 5120  # scaled, keeps >= 8 GiB userdata
    assert rp.compute_auto_openwrt_mib(12000) == rp.OPENWRT_MIN_MIB
    ud32 = rp.compute_userdata_mib(rows, 4032, 8192, CAP_32G_MIB)
    ud64 = rp.compute_userdata_mib(rows, 4032, 12288, CAP_64G_MIB)
    assert ud32 == CAP_32G_MIB - fixed_no_full - 8192 >= rp.MIN_USERDATA_DEFAULT_MIB
    assert ud64 == CAP_64G_MIB - fixed_no_full - 12288 >= rp.MIN_USERDATA_DEFAULT_MIB
    with pytest.raises(ValueError, match="Repartition storage too small") as ei:
        rp.compute_userdata_mib(rows, 4032, 16384, CAP_32G_MIB)
    assert "userdata" in str(ei.value) and "存储空间不足" in str(ei.value)
    with pytest.raises(ValueError, match="存储空间不足"):
        rp.compute_userdata_mib(rows, 4032, 16384, CAP_32G_MIB, min_userdata_mib=6144)
    for ok in ("auto", 4096, 8192, 12288, 16384, 2048, 24576, "12288 (12 GiB)"):
        assert rp.resolve_openwrt_mib(ok, CAP_32G_MIB) in (8192, 4096, 12288, 16384, 2048, 24576)
    for bad in (1024, 24577, "lots", True):
        with pytest.raises(ValueError):
            rp.resolve_openwrt_mib(bad, CAP_32G_MIB)
    # Live FDL2 print -> exact capacity
    printed = "  0   splloader   256KB\n  1   prodnv   63MB\n 54   super   3088MB\n 83   userdata   52389MB\nsprd partition list"
    assert rp.parse_spd_partition_print(printed) == {"prodnv": 63, "super": 3088, "userdata": 52389}
    assert rp.estimate_total_usable_mib({"a": 100, "userdata": 900}) == 1000
    with pytest.raises(ValueError):
        rp.estimate_total_usable_mib({"a": 100})
    # super sizing: 4032 default, grows in 64 MiB steps, explicit too-small rejected, >= 4 GiB warns
    assert rp.required_dual_super_mib(1901) == (4032, [])
    big, warn = rp.required_dual_super_mib(2040)
    assert big == 4160 and big % 64 == 0 and warn
    with pytest.raises(ValueError):
        rp.required_dual_super_mib(1901, 3000)
    assert rp.DEFAULT_DUAL_SUPER_MIB * MIB == 0xFC000000


# ----------------------------------------------------------------------------------------------------------------------
# 2. liblp v10.2 dual-slot builder & verifier
# ----------------------------------------------------------------------------------------------------------------------
def test_dual_slot_super_builder_and_verifier(tmp_path: Path) -> None:
    src = tmp_path / "super_src.img"
    contents = make_lp_super(src, total_bytes=OLD_SUPER_MIB * MIB, data_slots=("a",))
    assert inspect_super_slots(src)["bootable_slots"] == ["a"]
    dst = tmp_path / "super_dual.img"
    rep = rp.build_dual_slot_super_image(src, dst, source_slot="a", target_super_mib=rp.DEFAULT_DUAL_SUPER_MIB)
    assert rep["metadata_slots_written"] == 6 and rep["image_bytes"] == dst.stat().st_size
    assert rep["image_bytes"] % MIB == 0 and rep["image_bytes"] < rp.DEFAULT_DUAL_SUPER_MIB * MIB
    ver = rp.verify_dual_slot_super_image(dst, rp.DEFAULT_DUAL_SUPER_MIB)
    assert ver["checks_passed"] and ver["metadata_slots_valid"] == 6 and ver["overlaps"] == 0
    assert ver["bootable_slots"] == ["a", "b"] == inspect_super_slots(dst)["bootable_slots"]
    for base, data in contents.items():
        assert ver["bases"][base] == {"bytes": len(data), "sha256": sha256_bytes(data)}
        assert rep["partitions"][base]["a_start_sector"] % 2048 == 0 and rep["partitions"][base]["b_start_sector"] % 2048 == 0
    meta = rp.read_lp_metadata(dst)
    assert meta["major"] == 10 and meta["minor"] == 2 and meta["header_size"] == 256 and meta["flags"] == 1
    bdev = meta["block_devices"][0]
    assert bdev["size"] == 0xFC000000 and bdev["first_logical_sector"] == 2048 and bdev["alignment"] == MIB
    groups = {g["name"]: g["maximum_size"] for g in meta["groups"]}
    assert groups == {"default": 0, "group_unisoc_a": (4032 - 4) * MIB, "group_unisoc_b": (4032 - 4) * MIB}
    # all _a extents precede all _b extents
    starts = {p["name"]: meta["extents"][p["first_extent_index"]]["target_data"] for p in meta["partitions"] if p["num_extents"]}
    assert max(v for k, v in starts.items() if k.endswith("_a")) < min(v for k, v in starts.items() if k.endswith("_b"))

    # post-OTA source _b builds the same content
    src_b = tmp_path / "super_src_b.img"
    make_lp_super(src_b, total_bytes=OLD_SUPER_MIB * MIB, data_slots=("b",))
    dst_b = tmp_path / "super_dual_b.img"
    rp.build_dual_slot_super_image(src_b, dst_b, source_slot="b", target_super_mib=64)
    assert rp.verify_dual_slot_super_image(dst_b, 64)["bases"] == ver["bases"]

    # Corruption: any single metadata slot, geometry, overlap or _b content drift is rejected
    for off, label in ((339968 + 300, "metadata"), (8192 + 20, "geometry")):
        bad = tmp_path / f"bad_{label}.img"
        shutil.copy2(dst, bad)
        with bad.open("r+b") as fh:
            fh.seek(off)
            b0 = fh.read(1)
            fh.seek(off)
            fh.write(bytes([b0[0] ^ 0xFF]))
        with pytest.raises(ValueError):
            rp.verify_dual_slot_super_image(bad, rp.DEFAULT_DUAL_SUPER_MIB)
    drift = tmp_path / "bad_content.img"
    shutil.copy2(dst, drift)
    sys_b = rep["partitions"]["system"]["b_start_sector"] * 512
    with drift.open("r+b") as fh:
        fh.seek(sys_b + 77)
        fh.write(b"\x99")
    with pytest.raises(ValueError, match="Content mismatch between system_a and system_b"):
        rp.verify_dual_slot_super_image(drift, rp.DEFAULT_DUAL_SUPER_MIB)
    with pytest.raises(ValueError):
        rp.verify_dual_slot_super_image(dst, 2048)  # wrong expected block device size
    # Refusals: empty source slot, bad slot, too-small target
    with pytest.raises(ValueError, match="no data for system_b"):
        rp.build_dual_slot_super_image(src, tmp_path / "x.img", source_slot="b", target_super_mib=4032)
    with pytest.raises(ValueError):
        rp.build_dual_slot_super_image(src, tmp_path / "x.img", source_slot="c", target_super_mib=4032)
    with pytest.raises(ValueError, match="raise --super-mib"):
        rp.build_dual_slot_super_image(src, tmp_path / "x.img", source_slot="a", target_super_mib=8)
    bad_primary = tmp_path / "bad_primary_geometry.img"
    shutil.copy2(dst, bad_primary)
    with bad_primary.open("r+b") as fh:
        fh.seek(4096 + 44)
        fh.write(b"\x07")
    with pytest.raises(ValueError, match="geometry"):
        rp.read_lp_metadata(bad_primary)
    with pytest.raises(ValueError, match="geometry"):
        rp.build_dual_slot_super_image(bad_primary, tmp_path / "y.img", source_slot="a", target_super_mib=4032)


def test_dual_slot_super_streams_with_bounded_memory(tmp_path: Path) -> None:
    sizes = {"product": 6 * MIB, "system": 40 * MIB + 512, "system_ext": 3 * MIB, "vendor": 24 * MIB}
    src = tmp_path / "big_super.img"
    make_lp_super(src, total_bytes=80 * MIB, data_slots=("a",), sizes=sizes, tag="big")
    dst = tmp_path / "big_dual.img"
    tracemalloc.start()
    try:
        rep = rp.build_dual_slot_super_image(src, dst, source_slot="a", target_super_mib=4032)
        ver = rp.verify_dual_slot_super_image(dst, 4032)
        _cur, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 32 * MIB, f"peak Python memory {peak} B"
    assert rep["copy_chunk_bytes"] == 4 << 20 and ver["bases"]["system"]["bytes"] == 40 * MIB + 512
    assert dst.stat().st_size == rep["image_bytes"] <= 4032 * MIB


# ----------------------------------------------------------------------------------------------------------------------
# 3. Source detection / idempotency / plan for the 6 incoming states
# ----------------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "label,kw,expect_src",
    [
        ("factory_a", {"src_slot": "a"}, "a"),
        ("post_ota_b", {"src_slot": "b"}, "b"),
        ("dual_boot_openwrt_b", {"src_slot": "a", "misc_suffix": "b", "openwrt_other": True}, "a"),
        ("bricked_misc_empty_b", {"src_slot": "a", "misc_suffix": "b"}, "a"),
    ],
)
def test_detect_source_slot_and_plan_for_incoming_states(
    tmp_path: Path, synthetic_env: dict[str, Path], label: str, kw: dict[str, Any], expect_src: str
) -> None:
    bdir = make_backup(tmp_path / label, synthetic_env, **kw)
    det = rp.detect_source_android_slot(bdir)
    assert det["source_slot"] == expect_src and det["candidates"] == [expect_src]
    if label == "bricked_misc_empty_b":
        assert det["misc_points_to_unbootable_slot"] is True
    _measured(bdir, CAP_32G_MIB)
    plan = rp.plan_repartition(bdir, tmp_path / f"{label}_out", size="8")
    assert plan["source_android_slot"] == expect_src and plan["target_android_slot"] == expect_src
    assert plan["target_super_mib"] == 4032 and plan["target_openwrt_mib"] == 8192 and not plan["userdata_estimated"]
    assert plan["sacred_prefix_verified"] and plan["userdata_will_be_erased"] and len(plan["plan_sha256"]) == 64
    assert plan["status"] == "needs_repartition"
    larger = rp.plan_repartition(bdir, tmp_path / f"{label}_out2", size="12")
    assert larger["plan_sha256"] != plan["plan_sha256"] and larger["target_openwrt_mib"] == 12288


def test_detect_refuses_unit_without_complete_android(tmp_path: Path, synthetic_env: dict[str, Path]) -> None:
    bdir = make_backup(tmp_path / "b", synthetic_env, src_slot="a")
    make_lp_super(bdir / "super", total_bytes=OLD_SUPER_MIB * MIB, data_slots=())
    with pytest.raises(ValueError, match="No slot holds a complete Android"):
        rp.detect_source_android_slot(bdir)


@pytest.mark.parametrize("kw", [
    {"src_slot":"a"}, {"src_slot":"b"}, {"src_slot":"a", "openwrt_other":True, "misc_suffix":"b"},
    {"src_slot":"b","android_both":True}, {"src_slot":"a", "misc_suffix":"b"},
])
def test_execute_repartition_factory_ota_and_dual_boot(tmp_path, synthetic_env, kw):
    backup = make_backup(tmp_path / "bak", synthetic_env, **kw)
    fake = FakeFDL2(backup, tmp_path / "dev", total_mib=126)
    pre = {n: bytes(fake.parts[n]) for n, _ in fake.rows if n in fake.parts}
    out = tmp_path / "out"
    res = _run(backup, out, fake)
    assert res["status"] == "REPARTITION_VERIFIED"
    assert fake.repartition_calls == 1 and not fake.closed
    names = [n for n, _ in fake.rows]
    prefix, tail = names[:names.index("super")], names[names.index("super"):]
    assert all(bytes(fake.parts[n]) == pre[n] for n in prefix)
    assert not set(prefix) & (set(fake.erased) | {n for _, n, _ in fake.writes})
    assert dict(fake.rows)["super"] == 24 and dict(fake.rows)["fulldumpdb"] == 8
    assert not any(cmd[0] == "wof" for cmd in fake.commands)
    assert "userdata" not in fake.erased and ("w", "userdata", 4*MIB) in fake.writes
    _check_userdata_io(fake.commands, written=True)
    assert "头部 4 MiB" in res["readback_scope"]["userdata"]
    assert set(res["readback_sha256"]) == set(tail)
    for name in tail:
        length = 4*MIB if name == "userdata" else fake.cap(name)
        assert res["readback_sha256"][name] == sha256_bytes(fake._read(name, 0, length))
    post = Path(res["post_repartition_backup_dir"])
    assert verify_backup_dir(post, require_existing_manifest=True)["checks_passed"]
    assert (post / "fulldumpdb").stat().st_size == 8*MIB
    assert inspect_super_slots(post / "super")["bootable_slots"] == ["a","b"]
    assert (out / rp.RUN_DIR_NAME / "pre_partition_table.xml").read_bytes() == (backup / "partition_list.xml").read_bytes()
    _measured(post, 126)
    with _scale():
        for size in ("keep","8"):
            skip = rp.plan_repartition(post, out, size=size)
            assert skip["status"] == "already_repartitioned" and not skip["userdata_will_be_erased"]
            assert rp.prepare(post, out, skip) == post
            assert rp.execute_repartition(fake, post, out, SimpleNamespace(profile=rp.PROFILE, openwrt_size=size), {}) == skip
    assert fake.repartition_calls == 1


@pytest.mark.parametrize("slot", ["a","b"])
def test_stock_layout_roundtrip(tmp_path, synthetic_env, slot):
    bdir = make_backup(tmp_path / "factory", synthetic_env, src_slot=slot)
    fake = FakeFDL2(bdir, tmp_path / "dev", total_mib=126)
    res = _run(bdir, tmp_path / "larger", fake)
    changed = Path(res["post_repartition_backup_dir"])
    out = tmp_path / "stock"
    with _scale():
        args, flash = _intent(changed, out, "stock")
        res = rp.execute_repartition(fake, changed, out, args, flash)
        assert fake.repartition_calls == 2
        dst = Path(res["post_repartition_backup_dir"])
        assert dict(fake.rows)["super"] == 16 and dict(fake.rows)["fulldumpdb"] == 2
        assert inspect_super_slots(dst / "super")["bootable_slots"] == [slot]
        assert rp.plan_repartition(dst, out, size="stock")["status"] == "already_repartitioned"


def test_session_read_partition_sizes_and_read_part_to_file(tmp_path: Path) -> None:
    import brom_backup as bb

    class _Sess(bb.SpdSession):
        def __init__(self, work: Path) -> None:  # noqa: D401 - bypass process spawning
            self.work_dir = work
            self.sent: list[list[object]] = []

        def send_line(self, args: list[object]) -> None:
            self.sent.append(args)

        def expect_any(self, markers: tuple[str, ...], timeout: int = 240) -> tuple[str, list[str]]:
            if "userdata" in markers:
                return "userdata", [
                    "Reading Partition List",
                    "  0   splloader   256KB",
                    " 54   super   4032MB",
                    " 62   fulldumpdb   8192MB",
                    " 83   userdata   17410MB",
                ]
            return markers[0], []

        def cmd(self, args: list[object], ok: str, errs: tuple[str, ...] = (), timeout: int = 240) -> str:
            self.sent.append(args)
            if args[0] == "read_part":
                (self.work_dir / str(args[4])).write_bytes(b"\x01" * int(args[3]))
            return ok

    s = _Sess(tmp_path)
    assert s.read_partition_sizes_mb() == {"super": 4032, "fulldumpdb": 8192, "userdata": 17410}
    dest = tmp_path / "sub" / "head.bin"
    assert s.read_part_to_file("super", 4096, dest, offset=MIB) == dest and dest.read_bytes() == b"\x01" * 4096
    assert s.sent[-2][:4] == ["read_part", "super", str(MIB), 4096]
    assert s.sent[-1] == ["path", str(tmp_path)]
    assert issubclass(_Sess, bb.SpdSession)
    # r all timeout scales only for enlarged layouts
    xml = tmp_path / "t.xml"
    xml.write_text(_xml_text(_real_f50_rows()), encoding="utf-8")
    assert bb.compute_r_all_timeout(xml) == 900
    xml.write_text(_xml_text(_real_f50_rows(4032, 12288)), encoding="utf-8")
    assert bb.compute_r_all_timeout(xml) == 900 + (4032 + 12288 - 3088 - 2048) // 8
    assert bb.compute_r_all_timeout(None) == 900


# ----------------------------------------------------------------------------------------------------------------------
# 9. kit.py CLI integration (fake session)
# ----------------------------------------------------------------------------------------------------------------------
def test_diagnostics_repartition_rules() -> None:
    from gui.diagnostics import diagnose_failure

    pre = diagnose_failure(f"ValueError: {rp.PREFIX_GUARD_TOKEN}: factory partition 'persist' is not located before super")
    assert pre["code"] == "REPARTITION_PREFIX_MISMATCH"
    small = diagnose_failure(f"ValueError: {rp.STORAGE_GUARD_TOKEN}: userdata would be 7000 MiB")
    assert small["code"] == "REPARTITION_INSUFFICIENT_STORAGE"
    lock = diagnose_failure("RuntimeError: Refusing repartition: interrupted repartition-run/repartition_state.json write-lock present")
    assert lock["code"] == "REPARTITION_INTERRUPTED_LOCK" and lock["fix_action"] == "open_fault_interrupted_lock"
    report = {"failed_stage": "repartition", "safe_abort_reboot": False}
    for item in (diagnose_failure(rp.NEXT_STEP), diagnose_failure("USB disconnected", failure_report=report)):
        assert item["code"] == "REPARTITION_INTERRUPTED_LOCK"
        assert any("供电" in msg and "不要重启" in msg for msg in item["steps"])
        assert any("同一" in msg and "重新预览" in msg for msg in item["steps"])
    # pre-existing mappings untouched
    assert diagnose_failure("Refusing new write: build/flash-run/active_write_intent.json still present")["code"] == "INTERRUPTED_WRITE_LOCK"


def test_repartition_module_is_bundled_and_audited() -> None:
    gui_src = (REPO / "gui" / "flasher_app.py").read_text(encoding="utf-8")
    from gui.flasher_app import _WORKER_KIT_SCRIPT_MODULES

    assert "repartition_tools" in _WORKER_KIT_SCRIPT_MODULES and "rescue_tools" in _WORKER_KIT_SCRIPT_MODULES
    bw = (REPO / "scripts" / "build_windows_gui.py").read_text(encoding="utf-8")
    assert '"F50Pro-Flasher/_internal/scripts/repartition_tools.py"' in bw
    assert "_repartition_cli_args(" in gui_src
    # sanitization: the new module must not carry personal tokens
    src = (REPO / "scripts" / "repartition_tools.py").read_text(encoding="utf-8").lower()
    from build_windows_gui import FORBIDDEN_PERSONAL_POLICY_TOKENS

    assert not any(tok in src for tok in FORBIDDEN_PERSONAL_POLICY_TOKENS)


def _make_synthetic_ztecfg_with_fw_size(size_label: bytes, *, iccid_val: bytes = b"SYNTH_ICCID_UNIT_A", total_size: int = MIB) -> bytes:
    buf = bytearray(total_size)
    records = [
        (b"euicc_iccid1", iccid_val),
        (b"vendor.system_firmware_size", size_label),
    ]
    for idx, (key, val) in enumerate(records):
        off = 0x1000 + idx * 0x80
        buf[off : off + len(b"this-is-cfg-head")] = b"this-is-cfg-head"
        buf[off + 0x20 : off + 0x20 + len(key)] = key
        buf[off + 0x40 : off + 0x40 + len(b"cfg-signature-is-here")] = b"cfg-signature-is-here"
        buf[off + 0x60 : off + 0x60 + len(val)] = val
    return bytes(buf)


def test_ztecfg_volatile_mask_and_identity_verification(tmp_path: Path, synthetic_env: dict[str, Path]) -> None:
    import re
    from common import (
        build_backup_identity_record,
        find_ztecfg_volatile_mask,
        hash_identity_partition_bytes,
        shell_hash_identity_partition_cmd,
    )
    from flash_images import _verify_live_target_identity
    from provision_openwrt import verify_target_identity_with_runner

    # Synthetic fixture without ZTE cfg records returns None mask and untouched raw SHA
    bdir = make_backup(tmp_path / "bak", synthetic_env, src_slot="a")
    synth_raw = (bdir / "ztecfg").read_bytes()
    assert find_ztecfg_volatile_mask(synth_raw) is None
    assert shell_hash_identity_partition_cmd("/dev/block/by-name/ztecfg", 1024, None) == (
        "head -c 1024 /dev/block/by-name/ztecfg | sha256sum | cut -d' ' -f1"
    )

    # Real ZTE record layout: U-Boot mutating vendor.system_firmware_size 7608MB -> 15040MB keeps digest identical,
    # while mutating any per-unit key (euicc_iccid1) or non-masked byte fails verification.
    zte_7608 = _make_synthetic_ztecfg_with_fw_size(b"7608MB")
    zte_15040 = _make_synthetic_ztecfg_with_fw_size(b"15040MB")
    zte_other_unit = _make_synthetic_ztecfg_with_fw_size(b"15040MB", iccid_val=b"SYNTH_ICCID_UNIT_B")
    mask = find_ztecfg_volatile_mask(zte_7608)
    # The one present volatile value slot, plus 4 blank record slots reserved for the volatile keys this image lacks.
    assert mask == [{"offset": 0x1080 + 0x60, "length": 0x20}] + [
        {"offset": 0x1100 + i * 0x80, "length": 0x80} for i in range(4)
    ]
    h_7608, m1 = hash_identity_partition_bytes("ztecfg", zte_7608, auto_detect=True)
    h_15040, m2 = hash_identity_partition_bytes("ztecfg", zte_15040, volatile_mask=mask, auto_detect=False)
    h_other, _ = hash_identity_partition_bytes("ztecfg", zte_other_unit, volatile_mask=mask, auto_detect=False)
    assert m1 == mask and m2 == mask and h_7608 == h_15040 and h_7608 != h_other

    # Shell hash pipeline avoids "dd if=" and matches exact output byte size (including unaligned sizes)
    for sz in (8 * MIB, 8 * MIB + 123):
        m_real = {"offset": 5344, "length": 32}
        cmd = shell_hash_identity_partition_cmd("/dev/block/by-name/ztecfg", sz, m_real)
        assert "dd if=" not in cmd and "</dev/block/by-name/ztecfg" in cmd and "sha256sum" in cmd
        emitted = 0
        for bs_s, cnt_s, tail in re.findall(r"dd bs=(\d+) count=(\d+)([^\n;]*)", cmd):
            if " >/dev/null" in tail:
                continue  # discarded skip
            emitted += int(bs_s) * int(cnt_s)
        assert emitted == sz

    # End-to-end across repartition_tools._verify_identity, flash_images._verify_live_target_identity, and provision_openwrt
    bdir_zte = make_backup(tmp_path / "bak_zte", synthetic_env, src_slot="a")
    (bdir_zte / "ztecfg").write_bytes(zte_7608)
    fake = FakeFDL2(bdir_zte, tmp_path / "dev_zte")
    fake.parts["ztecfg"] = bytearray(zte_15040)
    assert rp._verify_identity(fake, bdir_zte, "post")["ztecfg"] == h_7608

    rec = build_backup_identity_record(bdir_zte)
    assert rec["unit_identity_partitions"]["ztecfg"]["volatile_mask"] == mask
    fake_plan = {
        "backup_dir": str(bdir_zte),
        "android_slot": "a",
        "device_identity": {
            **rec,
            "firmware_build": {
                "android_slot": "a",
                "vendor_boot_a_sha256": sha256_bytes((bdir_zte / "vendor_boot_a").read_bytes()),
            },
        },
    }
    res_flash = _verify_live_target_identity(fake, fake_plan)
    assert res_flash["verified"] is True and res_flash["unit_identity_sha256"] == rec["unit_identity_sha256"]

    seen_cmds: list[str] = []

    def _mock_cmd(cmd: str) -> str:
        seen_cmds.append(cmd)
        if "/dev/block/by-name/ztecfg" in cmd:
            return h_15040 + "\n"
        if "/dev/block/by-name/persist" in cmd:
            return rec["unit_identity_partitions"]["persist"]["sha256"] + "\n"
        if "/dev/block/by-name/vendor_boot_a" in cmd:
            return fake_plan["device_identity"]["firmware_build"]["vendor_boot_a_sha256"] + "\n"
        return ""

    verify_target_identity_with_runner(_mock_cmd, fake_plan)
    zte_cmd = next(c for c in seen_cmds if "/dev/block/by-name/ztecfg" in c)
    assert "dd if=" not in zte_cmd and "</dev/zero" in zte_cmd

    fake.parts["ztecfg"] = bytearray(zte_other_unit)
    with pytest.raises(RuntimeError, match="Live ztecfg SHA-256 differs"):
        rp._verify_identity(fake, bdir_zte, "tampered")
    with pytest.raises(RuntimeError, match="identity mismatch on read-only 'ztecfg'"):
        _verify_live_target_identity(fake, fake_plan)

    # No firmware or NV may be mirrored, even if the inactive copy differs.
    bdir_drift = make_backup(tmp_path / "bak_drift", synthetic_env, src_slot="a")
    shutil.copy2(bdir_drift / "uboot_a", bdir_drift / "uboot_b")
    shutil.copy2(bdir_drift / "nr_downloadnv_a", bdir_drift / "nr_downloadnv_b")
    (bdir_drift / "SHA256SUMS.txt").unlink()
    verify_backup_dir(bdir_drift, require_complete_table=True)
    fake_drift = FakeFDL2(bdir_drift, tmp_path / "dev_drift")
    fake_drift.parts["uboot_b"][0] ^= 0xFF
    fake_drift.parts["nr_downloadnv_b"][0] ^= 0xFF
    expected_live_uboot = bytes(fake_drift.parts["uboot_b"])
    expected_live_nr = bytes(fake_drift.parts["nr_downloadnv_b"])
    res_drift = _run(bdir_drift, tmp_path / "out_drift", fake_drift, openwrt_mib=8192)
    assert res_drift["status"] == "REPARTITION_VERIFIED"
    assert bytes(fake_drift.parts["uboot_b"]) == expected_live_uboot
    assert bytes(fake_drift.parts["nr_downloadnv_b"]) == expected_live_nr
    assert not any(part in ("uboot_b", "nr_downloadnv_b") for _, part, _ in fake_drift.writes)


def test_spd_session_userdata_read_confirms_and_fences(tmp_path: Path) -> None:
    import queue
    import shlex
    from brom_backup import SpdSession

    work_dir = tmp_path / "spd_work"
    work_dir.mkdir(parents=True, exist_ok=True)
    fake_spd = tmp_path / "spd_dump.exe"
    fake_spd.write_bytes(b"")

    out_q: queue.Queue[str | None] = queue.Queue()
    sent_lines: list[str] = []
    pending_userdata: dict[str, tuple[int, str]] = {}
    payload_bytes = b"\x00" * 64
    persist_bytes = b"\xab" * 32
    trustos_full = bytes((i * 17 + 3) & 0xFF for i in range(0x2000))
    corrupt_overlap = False

    class _FakeStdout:
        def __iter__(self):
            while True:
                item = out_q.get()
                if item is None:
                    return
                yield item

    class _FakeStdin:
        def write(self, chunk: str) -> int:
            for ln in chunk.splitlines():
                ln_s = ln.strip()
                if not ln_s:
                    continue
                sent_lines.append(ln_s)
                if pending_userdata:
                    assert ln_s == "y", f"Expected 'y' confirmation for read userdata, got {ln_s!r}"
                    sz, fname = pending_userdata.pop("cmd")
                    (work_dir / fname).write_bytes(payload_bytes[:sz])
                    out_q.put(f"Read Part Done: userdata+0x0, target: 0x{sz:x}, read: 0x{sz:x}\n")
                    out_q.put("recv: type = 0x80, size = 0\n")
                    continue
                toks = shlex.split(ln_s)
                if toks and toks[0] == "read_part":
                    part, off_s, sz_s, fname = toks[1], toks[2], toks[3], toks[4]
                    off = int(off_s)
                    sz = int(sz_s)
                    if part == "userdata":
                        pending_userdata["cmd"] = (sz, fname)
                    elif part == "trustos_a":
                        if off == 0:
                            (work_dir / fname).write_bytes(trustos_full[:0x1200])
                            out_q.put(f"Read Part Done: {part}+0x0, target: 0x{sz:x}, read: 0x{sz:x}\n")
                            out_q.put("recv: type = 0x80, size = 0\n")
                            out_q.put("chsize bsp image: 0x1200\n")
                        else:
                            chunk_data = bytearray(trustos_full[off : off + sz])
                            if corrupt_overlap:
                                chunk_data[0] ^= 0xFF
                            (work_dir / fname).write_bytes(bytes(chunk_data))
                            out_q.put(f"Read Part Done: {part}+0x{off:x}, target: 0x{sz:x}, read: 0x{sz:x}\n")
                            out_q.put("recv: type = 0x80, size = 0\n")
                    else:
                        (work_dir / fname).write_bytes(persist_bytes[:sz])
                        out_q.put(f"Read Part Done: {part}+0x0, target: 0x{sz:x}, read: 0x{sz:x}\n")
                        out_q.put("recv: type = 0x80, size = 0\n")
                        out_q.put(f"chsize bsp image: 0x{sz:x}\n")
                elif toks and toks[0] == "path":
                    out_q.put(f"save dir is {toks[1]}\n")
            return len(chunk)

        def flush(self) -> None:
            return None

    class _FakeProc:
        def __init__(self) -> None:
            self.stdin = _FakeStdin()
            self.stdout = _FakeStdout()
            self._rc: int | None = None

        def poll(self) -> int | None:
            return self._rc

        def terminate(self) -> None:
            self._rc = 0
            out_q.put(None)

        def wait(self, timeout: float | None = None) -> int:
            self._rc = 0
            out_q.put(None)
            return 0

    sess = SpdSession(fake_spd, work_dir, wait_sec=5, popen_factory=lambda *a, **kw: _FakeProc())
    try:
        # Non-userdata read must NOT send 'y', and MUST fence with 'path' so post-0x80 chsize output is drained.
        got_p = sess.read_part("persist", 32, "_p.bin")
        assert got_p == persist_bytes
        assert len(sent_lines) == 2
        assert sent_lines[0] == '"read_part" "persist" "0" "32" "_p.bin"'
        assert sent_lines[1].startswith('"path" ')
        assert "y" not in sent_lines
        assert sess.tail[-1].startswith("save dir is ")

        # BSP chsize trim (e.g. trustos_a trimmed to 0x1200 on 0x2000 read): stitch real aligned flash tail at 4096.
        sent_lines.clear()
        got_tos = sess.read_part("trustos_a", 0x2000, "_tos.bin")
        assert got_tos == trustos_full
        assert sent_lines[0] == '"read_part" "trustos_a" "0" "8192" "_tos.bin"'
        assert sent_lines[2] == '"read_part" "trustos_a" "4096" "4096" "._tos.bin.tail"'
        assert not (work_dir / "._tos.bin.tail").exists()

        corrupt_overlap = True
        with pytest.raises(RuntimeError, match="BSP tail readback overlap mismatch on trustos_a"):
            sess.read_part("trustos_a", 0x2000, "_tos_bad.bin")
        assert not (work_dir / "._tos_bad.bin.tail").exists()
        corrupt_overlap = False

        sent_lines.clear()
        got_u = sess.read_part("userdata", 64, "_u.bin")
        assert got_u == payload_bytes
        assert sent_lines[0] == '"read_part" "userdata" "0" "64" "_u.bin"'
        assert sent_lines[1] == "y"
        assert sent_lines[2].startswith('"path" ')

        sent_lines.clear()
        dest = tmp_path / "u_file.bin"
        sess.read_part_to_file("userdata", 48, dest, offset=0)
        assert dest.read_bytes() == payload_bytes[:48]
        assert sent_lines[0].startswith('"read_part" "userdata" "0" "48" ')
        assert sent_lines[1] == "y"
        assert sent_lines[2].startswith('"path" ')
    finally:
        sess.close(reboot=False)


def _simulate_dd_mask_pipeline(cmd: str, stdin_bytes: bytes) -> bytes:
    """Interpret the exact { dd ...; } <dev | sha256sum pipeline generated by shell_hash_identity_partition_cmd."""
    import re

    out = bytearray()
    pos = 0
    inner = cmd.split("{", 1)[1].split("}", 1)[0]
    for stage in (part.strip() for part in inner.split(";") if part.strip()):
        m = re.fullmatch(r"dd bs=(\d+) count=(\d+)(.*)", stage)
        assert m is not None, f"Unexpected pipeline stage: {stage!r}"
        n = int(m.group(1)) * int(m.group(2))
        redir = m.group(3).strip()
        if " >/dev/null" in (" " + redir) or redir.startswith(">/dev/null"):
            assert pos + n <= len(stdin_bytes), "Pipeline skipped past end of stdin"
            pos += n
        elif "</dev/zero" in redir:
            out.extend(b"\x00" * n)
        else:
            assert pos + n <= len(stdin_bytes), "Pipeline read past end of stdin"
            out.extend(stdin_bytes[pos : pos + n])
            pos += n
    assert pos == len(stdin_bytes), f"Pipeline consumed {pos} B != stdin {len(stdin_bytes)} B"
    return bytes(out)


def test_ztecfg_multi_key_volatile_mask_and_dd_simulation(tmp_path: Path, synthetic_env: dict[str, Path]) -> None:
    from common import (
        build_backup_identity_record,
        find_ztecfg_volatile_mask,
        find_ztecfg_volatile_masks,
        hash_identity_partition_bytes,
        shell_hash_identity_partition_cmd,
    )
    from flash_images import _verify_live_target_identity

    def _build_full_ztecfg(
        *,
        fw_size: bytes = b"7608MB",
        sim_switch: bytes = b"1",
        locale: bytes = b"zh-CN",
        tz: bytes = b"GMT+8",
        emodem_lock: bytes = b"0",
        iccid1: bytes = b"SYNTH_ICCID_001",
        usb_mac: bytes = b"020000000001",
        total_size: int = MIB,
    ) -> bytes:
        buf = bytearray(total_size)
        records = [
            (b"euicc_iccid1", iccid1),
            (b"zte.usb.pc.mac", usb_mac),
            (b"persist.sys.locale", locale),
            (b"zte.emodemenu.lock", emodem_lock),
            (b"vendor.system_firmware_size", fw_size),
            (b"zte.poweroff.timezone", tz),
            (b"zte.sim.switch", sim_switch),
        ]
        for idx, (key, val) in enumerate(records):
            off = 0x1000 + idx * 0x80
            buf[off : off + len(b"this-is-cfg-head")] = b"this-is-cfg-head"
            buf[off + 0x20 : off + 0x20 + len(key)] = key
            buf[off + 0x40 : off + 0x40 + len(b"cfg-signature-is-here")] = b"cfg-signature-is-here"
            buf[off + 0x60 : off + 0x60 + len(val)] = val
        return bytes(buf)

    zte_orig = _build_full_ztecfg()
    zte_drifted = _build_full_ztecfg(
        fw_size=b"15040MB",
        sim_switch=b"0",
        locale=b"en-US",
        tz=b"UTC+0",
        emodem_lock=b"1",
    )
    zte_bad_iccid = _build_full_ztecfg(iccid1=b"SYNTH_ICCID_002")
    zte_bad_mac = _build_full_ztecfg(usb_mac=b"020000000002")

    masks = find_ztecfg_volatile_masks(zte_orig)
    assert masks == [
        {"offset": 0x1000 + 2 * 0x80 + 0x60, "length": 0x20},
        {"offset": 0x1000 + 3 * 0x80 + 0x60, "length": 0x20},
        {"offset": 0x1000 + 4 * 0x80 + 0x60, "length": 0x20},
        {"offset": 0x1000 + 5 * 0x80 + 0x60, "length": 0x20},
        {"offset": 0x1000 + 6 * 0x80 + 0x60, "length": 0x20},
    ]
    assert find_ztecfg_volatile_mask(zte_orig) == masks

    h_orig, norm_orig = hash_identity_partition_bytes("ztecfg", zte_orig, auto_detect=True)
    h_drift, norm_drift = hash_identity_partition_bytes("ztecfg", zte_drifted, volatile_mask=masks, auto_detect=False)
    h_bad_iccid, _ = hash_identity_partition_bytes("ztecfg", zte_bad_iccid, volatile_mask=masks, auto_detect=False)
    h_bad_mac, _ = hash_identity_partition_bytes("ztecfg", zte_bad_mac, volatile_mask=masks, auto_detect=False)
    assert norm_orig == masks and norm_drift == masks
    assert h_orig == h_drift
    assert h_orig != h_bad_iccid and h_orig != h_bad_mac

    # Pipeline simulation must emit exact size bytes, avoid "dd if=", and yield the exact same SHA-256
    for sz in (MIB, MIB + 123):
        raw_sz = _build_full_ztecfg(total_size=sz)
        drifted_sz = _build_full_ztecfg(fw_size=b"15040MB", sim_switch=b"0", locale=b"en-US", tz=b"UTC+0", emodem_lock=b"1", total_size=sz)
        exp_sha, det_masks = hash_identity_partition_bytes("ztecfg", raw_sz, auto_detect=True)
        cmd = shell_hash_identity_partition_cmd("/dev/block/by-name/ztecfg", sz, det_masks)
        assert "dd if=" not in cmd and "</dev/block/by-name/ztecfg" in cmd and "sha256sum" in cmd
        piped_orig = _simulate_dd_mask_pipeline(cmd, raw_sz)
        piped_drift = _simulate_dd_mask_pipeline(cmd, drifted_sz)
        assert len(piped_orig) == sz and len(piped_drift) == sz
        assert sha256_bytes(piped_orig) == exp_sha and sha256_bytes(piped_drift) == exp_sha

    # End-to-end across repartition_tools._verify_identity, flash_images._verify_live_target_identity, build_backup_identity_record
    bdir = make_backup(tmp_path / "bak_multi", synthetic_env, src_slot="a")
    (bdir / "ztecfg").write_bytes(zte_orig)
    fake = FakeFDL2(bdir, tmp_path / "dev_multi")
    fake.parts["ztecfg"] = bytearray(zte_drifted)
    assert rp._verify_identity(fake, bdir, "post")["ztecfg"] == h_orig

    rec = build_backup_identity_record(bdir)
    assert rec["unit_identity_partitions"]["ztecfg"]["volatile_mask"] == masks
    fake_plan = {
        "backup_dir": str(bdir),
        "android_slot": "a",
        "device_identity": {
            **rec,
            "firmware_build": {
                "android_slot": "a",
                "vendor_boot_a_sha256": sha256_bytes((bdir / "vendor_boot_a").read_bytes()),
            },
        },
    }
    res_flash = _verify_live_target_identity(fake, fake_plan)
    assert res_flash["verified"] is True and res_flash["unit_identity_sha256"] == rec["unit_identity_sha256"]

    fake.parts["ztecfg"] = bytearray(zte_bad_iccid)
    with pytest.raises(RuntimeError, match="Live ztecfg SHA-256 differs"):
        rp._verify_identity(fake, bdir, "bad_iccid")
    with pytest.raises(RuntimeError, match="identity mismatch on read-only 'ztecfg'"):
        _verify_live_target_identity(fake, fake_plan)

    fake.parts["ztecfg"] = bytearray(zte_bad_mac)
    with pytest.raises(RuntimeError, match="Live ztecfg SHA-256 differs"):
        rp._verify_identity(fake, bdir, "bad_mac")
    with pytest.raises(RuntimeError, match="identity mismatch on read-only 'ztecfg'"):
        _verify_live_target_identity(fake, fake_plan)

    # Reject empty list, overlapping masks, and out-of-bounds masks
    with pytest.raises(ValueError, match="Empty volatile_mask"):
        hash_identity_partition_bytes("ztecfg", zte_orig, volatile_mask=[])
    with pytest.raises(ValueError, match="Overlapping volatile_mask"):
        hash_identity_partition_bytes("ztecfg", zte_orig, volatile_mask=[{"offset": 100, "length": 32}, {"offset": 116, "length": 32}])
    with pytest.raises(ValueError, match="Out-of-bounds volatile_mask"):
        hash_identity_partition_bytes("ztecfg", zte_orig, volatile_mask=[{"offset": len(zte_orig) - 16, "length": 32}])
    with pytest.raises(ValueError, match="Overlapping volatile_mask"):
        shell_hash_identity_partition_cmd("/dev/block/by-name/ztecfg", len(zte_orig), [{"offset": 100, "length": 32}, {"offset": 116, "length": 32}])
    with pytest.raises(ValueError, match="Empty volatile_mask"):
        shell_hash_identity_partition_cmd("/dev/block/by-name/ztecfg", len(zte_orig), [])
    with pytest.raises(ValueError, match="Out-of-bounds volatile_mask"):
        shell_hash_identity_partition_cmd("/dev/block/by-name/ztecfg", len(zte_orig), [{"offset": len(zte_orig) - 16, "length": 32}])


def _fresh_backup(dev: FakeFDL2, folder: Path) -> Path:
    """A separate, later ordinary install uses a real readback, never the resize staging tree."""
    dev.dump_backup(folder)
    verify_backup_dir(folder, require_complete_table=True)
    return folder


def test_flash_erases_must_zero_l_agdsp_and_preserves_original_error_on_locked_unlink(
    tmp_path: Path, synthetic_env: dict[str, Path]
) -> None:
    from build_images import build_profile
    from flash_images import execute_flash

    bdir = make_backup(tmp_path / "bak", synthetic_env, src_slot="a")
    fake = FakeFDL2(bdir, tmp_path / "dev")
    _run(bdir, tmp_path / "out", fake, openwrt_mib=8192)
    post = _fresh_backup(fake, tmp_path / "readback")
    assert any((post / "l_agdsp_b").read_bytes()), "expected populated l_agdsp_b unchanged from device"

    plan_dir = tmp_path / "plan"
    build_profile(backup_dir=post, profile_id="2-dual-stock-openwrt", out_dir=plan_dir, tools_dir=synthetic_env["tools_dir"])
    fake.commands.clear()
    fake.erased.clear()
    fake.writes.clear()
    out = execute_flash(plan_dir / "flash_plan.json", tools_dir=synthetic_env["tools_dir"], execute=True, active_session=fake)
    assert out["status"] == "FLASH_AND_READBACK_VERIFIED"
    assert "l_agdsp_b" in fake.erased
    assert not any(w[1] == "l_agdsp_b" for w in fake.writes)
    assert out["results"]["l_agdsp_b"]["method"] == "e"
    assert not any(fake.parts["l_agdsp_b"])

    # Locked staged_img unlink under Windows must never mask the real FDL2 LIBUSB_ERROR_PIPE exception
    bdir2 = make_backup(tmp_path / "bak2", synthetic_env, src_slot="a")
    fake2 = FakeFDL2(bdir2, tmp_path / "dev2")
    _run(bdir2, tmp_path / "out2", fake2, openwrt_mib=8192)
    post2 = _fresh_backup(fake2, tmp_path / "dump2")
    plan_dir2 = tmp_path / "plan2"
    build_profile(backup_dir=post2, profile_id="2-dual-stock-openwrt", out_dir=plan_dir2, tools_dir=synthetic_env["tools_dir"])

    orig_cmd = fake2.cmd
    orig_unlink = Path.unlink

    def _failing_cmd(args: list[object], ok: str, errs: tuple[str, ...] = (), timeout: int = 240) -> str:
        toks = [str(a) for a in args]
        if toks[:2] == ["w", "fulldumpdb"]:
            raise RuntimeError("Fatal spd_dump output: usb_recv failed : LIBUSB_ERROR_PIPE")
        return orig_cmd(args, ok, errs=errs, timeout=timeout)

    def _locked_unlink(self: Path, missing_ok: bool = False) -> None:
        if self.name.endswith(".verified.img"):
            raise PermissionError(13, "WinError 32 locked by spd_dump")
        return orig_unlink(self, missing_ok=missing_ok)

    fake2.cmd = _failing_cmd  # type: ignore[method-assign]
    with patch.object(Path, "unlink", _locked_unlink):
        with pytest.raises(RuntimeError, match="LIBUSB_ERROR_PIPE"):
            execute_flash(plan_dir2 / "flash_plan.json", tools_dir=synthetic_env["tools_dir"], execute=True, active_session=fake2)
    fail_rep = json.loads((plan_dir2 / "flash-run" / "flash_failure_report.json").read_text(encoding="utf-8"))
    assert "LIBUSB_ERROR_PIPE" in fail_rep["error"]


# ----------------------------------------------------------------------------------------------------------------------
# pass8 FDL2 regressions: chsize race, interrupted zero-wipe resume, fenced erase, ztecfg mask bounds
# ----------------------------------------------------------------------------------------------------------------------
def _chsize_session(work: Path, flash: dict[str, bytes], trims: dict[tuple[str, int], int]) -> Any:
    """SpdSession stand-in that trims BSP reads like spd_dump v251: only AFTER the READ_END ACK (0x80), while the
    next command is pending, so a read that skipped the 'path' fence would see the untrimmed file."""
    import brom_backup as bb

    class _S(bb.SpdSession):
        def __init__(self) -> None:  # bypass process spawning
            self.work_dir = work
            self.sent: list[list[object]] = []
            self._pending: list[str] = []
            self._trim_on_fence: tuple[Path, int] | None = None

        def send_line(self, args: list[object]) -> None:
            self.sent.append(list(args))
            if args[0] == "read_part":
                part, off, sz, fname = str(args[1]), int(str(args[2])), int(str(args[3])), str(args[4])
                (work / fname).write_bytes(flash[part][off : off + sz])
                self._pending = [f"Read Part Done: {part}+0x{off:x}", "recv: type = 0x80, size = 0"]
                cut = trims.get((part, off))
                if cut is not None:
                    self._pending.append(f"chsize bsp image: 0x{cut:x}")
                    self._trim_on_fence = (work / fname, cut)
            elif args[0] == "path":
                if self._trim_on_fence is not None:
                    p, cut = self._trim_on_fence
                    p.write_bytes(p.read_bytes()[:cut])
                    self._trim_on_fence = None
                self._pending.append(f"save dir is {args[1]}")

        def expect_any(self, markers: tuple[str, ...], timeout: int = 240) -> tuple[str, list[str]]:
            buf: list[str] = []
            while self._pending:
                ln = self._pending.pop(0)
                buf.append(ln)
                hit = next((m for m in markers if m in ln), None)
                if hit is not None:
                    return hit, buf
            raise TimeoutError(f"fake: no {markers}")

        def cmd(self, args: list[object], ok: str, errs: tuple[str, ...] = (), timeout: int = 240) -> str:
            self.send_line(args)
            if args[0] in ("skip_confirm", "e"):
                return ok
            return self.expect_any((ok, *errs), timeout=timeout)[0]

    return _S()


def test_bsp_chsize_trim_is_restored_after_fence_for_read_part_and_read_part_to_file(tmp_path: Path) -> None:
    from brom_backup import bsp_tail_reread_offset

    assert bsp_tail_reread_offset(0x4D0698) == 0x4D0000  # stock trustos_a
    assert bsp_tail_reread_offset(0x4F4708) == 0x4F4000  # trustos_noavb
    assert bsp_tail_reread_offset(0x3000) == 0x2000  # page-aligned trim still keeps >= 1 overlapping byte
    assert bsp_tail_reread_offset(0x1000) == 0xE00
    with pytest.raises(RuntimeError, match="cannot re-read its tail"):
        bsp_tail_reread_offset(0x200)

    size = 6 * MIB
    trustos = bytes((i * 131 + 7) & 0xFF for i in range(size))
    sess = _chsize_session(tmp_path, {"trustos_a": trustos}, {("trustos_a", 0): 0x4D0698})
    assert sess.read_part("trustos_a", size, "_tos.bin") == trustos
    assert sess.sent[2][:4] == ["read_part", "trustos_a", str(0x4D0000), size - 0x4D0000]
    assert not list(tmp_path.glob(".*.tail"))

    # read_part_to_file (large/streamed readbacks) restores the trimmed tail too instead of timing out.
    dest = tmp_path / "out" / "tos.bin"
    sess2 = _chsize_session(tmp_path, {"trustos_a": trustos}, {("trustos_a", 0): 0x4F4708})
    assert sess2.read_part_to_file("trustos_a", size, dest) == dest and dest.read_bytes() == trustos

    # A trimmed tail re-read is never stitched silently.
    sess3 = _chsize_session(tmp_path, {"trustos_a": trustos}, {("trustos_a", 0): 0x4D0698, ("trustos_a", 0x4D0000): 0x10})
    with pytest.raises(RuntimeError, match="trimmed the trustos_a tail read"):
        sess3.read_part("trustos_a", size, "_tos3.bin")
    assert not list(tmp_path.glob(".*.tail"))


def test_erase_partition_fenced_refuses_userdata_and_fences_skip_confirm(tmp_path: Path) -> None:
    from brom_backup import erase_partition_fenced, erase_partition_verified_zero

    sess = _chsize_session(tmp_path, {"l_agdsp_a": b"\x00" * 8192}, {})
    with pytest.raises(ValueError, match="Refusing 'e userdata'"):
        erase_partition_fenced(sess, "userdata")
    with pytest.raises(ValueError, match="Refusing 'e userdata'"):
        erase_partition_verified_zero(sess, "userdata", 4096, tmp_dir=tmp_path)
    assert sess.sent == []
    assert erase_partition_verified_zero(sess, "l_agdsp_a", 8192, tmp_dir=tmp_path) == sha256_bytes(b"\x00" * 8192)
    assert [a[0] for a in sess.sent[:3]] == ["skip_confirm", "path", "e"] and sess.sent[2] == ["e", "l_agdsp_a"]
    assert sess.sent[3][:2] == ["read_part", "l_agdsp_a"]


def test_flash_resumes_interrupted_l_agdsp_zero_wipe_but_refuses_unknown_bytes(
    tmp_path: Path, synthetic_env: dict[str, Path]
) -> None:
    from build_images import build_profile
    from flash_images import _is_interrupted_zero_wipe, execute_flash

    bak_p = tmp_path / "bak.bin"
    bak_p.write_bytes(b"\x00\x11" + b"\x5a" * 4094)
    assert _is_interrupted_zero_wipe(b"\x00" * 3000 + b"\x5a" * 1096, bak_p)
    assert not _is_interrupted_zero_wipe(b"\x00" * 4096, bak_p)  # fully zero is "already verified", not a resume
    assert not _is_interrupted_zero_wipe(b"\x00" * 3000 + b"\x5b" * 1096, bak_p)
    assert not _is_interrupted_zero_wipe(b"\x00" * 3000 + b"\x5a" * 1095, bak_p)

    for case in ("interrupted", "garbage"):
        bdir = make_backup(tmp_path / f"bak_{case}", synthetic_env, src_slot="a")
        fake = FakeFDL2(bdir, tmp_path / f"dev_{case}")
        _run(bdir, tmp_path / f"out_{case}", fake, openwrt_mib=8192)
        post = _fresh_backup(fake, tmp_path / f"readback_{case}")
        stock = (post / "l_agdsp_b").read_bytes()
        assert any(stock)
        plan_dir = tmp_path / f"plan_{case}"
        build_profile(backup_dir=post, profile_id="2-dual-stock-openwrt", out_dir=plan_dir, tools_dir=synthetic_env["tools_dir"])
        half = len(stock) // 2
        live = bytearray(b"\x00" * half + stock[half:])
        if case == "garbage":
            live[-1] ^= 0xFF
        fake.parts["l_agdsp_b"][: len(live)] = live
        fake.erased.clear()
        if case == "interrupted":
            out = execute_flash(plan_dir / "flash_plan.json", tools_dir=synthetic_env["tools_dir"], execute=True, active_session=fake)
            assert out["status"] == "FLASH_AND_READBACK_VERIFIED"
            assert out["results"]["l_agdsp_b"]["method"] == "e"
            assert out["results"]["l_agdsp_b"]["observed_preimage"] == "interrupted_zero_wipe"
            assert "l_agdsp_b" in fake.erased and not any(fake.parts["l_agdsp_b"])
        else:
            with pytest.raises(RuntimeError, match="differs from verified backup baseline"):
                execute_flash(plan_dir / "flash_plan.json", tools_dir=synthetic_env["tools_dir"], execute=True, active_session=fake)
            assert "l_agdsp_b" not in fake.erased


def test_ztecfg_real_12_record_layout_masks_and_rejects_overbroad_masks() -> None:
    from common import (
        ZTECFG_VOLATILE_KEYS,
        find_ztecfg_volatile_masks,
        hash_identity_partition_bytes,
        shell_hash_identity_partition_cmd,
    )

    def _rec(key: bytes, val: bytes) -> bytes:
        r = bytearray(0x80)
        r[0:17] = b"this-is-cfg-head\x00"
        r[0x20 : 0x20 + len(key)] = key
        r[0x40 : 0x40 + 22] = b"cfg-signature-is-here\x00"
        r[0x60 : 0x60 + len(val)] = val
        return bytes(r)

    ident = [b"synthetic_ident_%d\x00" % i for i in range(7)]

    def _zt(vals: dict[bytes, bytes], keys: tuple[bytes, ...] = ZTECFG_VOLATILE_KEYS, ident_val: bytes = b"SYNTH") -> bytes:
        buf = bytearray(8 * MIB)
        off = 0x1000
        for k in ident:
            buf[off : off + 0x80] = _rec(k, ident_val)
            off += 0x80
        for k in keys:
            buf[off : off + 0x80] = _rec(k, vals.get(k, b"v"))
            off += 0x80
        return bytes(buf)

    fw, sim = ZTECFG_VOLATILE_KEYS[2], ZTECFG_VOLATILE_KEYS[4]
    stock = _zt({fw: b"7608MB", sim: b"1"})
    booted = _zt({fw: b"15040MB", sim: b"0"})
    # 12 records at 0x1000..0x15ff; the 5 volatile ones sit at 0x1380..0x15ff and only their value slots are masked.
    assert find_ztecfg_volatile_masks(stock) == [{"offset": 0x1380 + i * 0x80 + 0x60, "length": 0x20} for i in range(5)]
    exp, vmask = hash_identity_partition_bytes("ztecfg", stock, auto_detect=True)
    assert hash_identity_partition_bytes("ztecfg", booted, volatile_mask=vmask)[0] == exp
    assert hash_identity_partition_bytes("ztecfg", _zt({}, ident_val=b"OTHER"), volatile_mask=vmask)[0] != exp
    cmd = shell_hash_identity_partition_cmd("/dev/block/by-name/ztecfg", len(stock), vmask)
    assert "dd if=" not in cmd
    assert sha256_bytes(_simulate_dd_mask_pipeline(cmd, booted)) == exp

    # Backup lacking zte.sim.switch: the record appended later (blank slot at backup time) must not break identity.
    partial = _zt({}, keys=ZTECFG_VOLATILE_KEYS[:4])
    p_exp, p_mask = hash_identity_partition_bytes("ztecfg", partial, auto_detect=True)
    assert isinstance(p_mask, list) and p_mask[-1] == {"offset": 0x1580, "length": 0x80}
    assert hash_identity_partition_bytes("ztecfg", _zt({sim: b"0"}), volatile_mask=p_mask)[0] == p_exp
    p_cmd = shell_hash_identity_partition_cmd("/dev/block/by-name/ztecfg", len(partial), p_mask)
    assert sha256_bytes(_simulate_dd_mask_pipeline(p_cmd, _zt({sim: b"0"}))) == p_exp

    # A plan can never mask away the identity: oversized, too many, or non-integer ranges are rejected.
    with pytest.raises(ValueError, match="Oversized volatile_mask"):
        hash_identity_partition_bytes("ztecfg", stock, volatile_mask={"offset": 0, "length": len(stock)})
    with pytest.raises(ValueError, match="Too many volatile_mask ranges"):
        hash_identity_partition_bytes("ztecfg", stock, volatile_mask=[{"offset": i * 0x80, "length": 0x20} for i in range(17)])
    with pytest.raises(ValueError, match="Non-integer volatile_mask"):
        shell_hash_identity_partition_cmd("/dev/block/by-name/ztecfg", len(stock), {"offset": "0; true", "length": 32})



# ----------------------------------------------------------------------------------------------------------------------
# pass8 2026-12-05: 22 s zero-USB idle after the last FDL2 read (offline hashing) -> FDL2 timeout / device removed
# ----------------------------------------------------------------------------------------------------------------------
def _keepalive_session(work: Path, misc: bytes, trims: dict[tuple[str, int], int] | None = None) -> Any:
    sess = _chsize_session(work, {"misc": misc}, trims or {})
    sess.proc = SimpleNamespace(poll=lambda: None)
    sess._closed = False
    sess._keepalive_active = False
    sess._last_usb_cmd_ts = None
    sess.keepalive_pings = 0
    return sess


def test_spd_session_keepalive_ping_is_throttled_read_only_and_cleans_up(tmp_path: Path) -> None:
    import time as _time

    import brom_backup as bb

    misc = bytes((i * 7 + 3) & 0xFF for i in range(1 * MIB))
    sess = _keepalive_session(tmp_path, misc)

    # Never-used (or idle >= 4 s) session: exactly one fenced 4 KiB misc read, nothing else, temp file removed.
    assert sess.keepalive_ping() is True
    assert sess.sent == [
        ["read_part", "misc", "0", 4096, bb.KEEPALIVE_PROBE_FNAME],
        ["path", str(tmp_path)],
    ]
    assert all(cmd[0] in ("read_part", "path") for cmd in sess.sent)  # read-only: no w / e / wof / repartition
    assert not (tmp_path / "_keepalive_ping.bin").exists()
    assert sess.keepalive_pings == 1

    # Throttled: a second ping right away sends nothing.
    assert sess.keepalive_ping() is False and len(sess.sent) == 2
    assert sess.keepalive_ping(min_interval_sec=4.0) is False and len(sess.sent) == 2
    # Idle past the interval -> pings again.
    sess._last_usb_cmd_ts = _time.monotonic() - 4.5
    assert sess.keepalive_ping() is True and len(sess.sent) == 4

    # A real command resets the idle clock (SpdSession.send_line / expect_any stamp _last_usb_cmd_ts).
    real = bb.SpdSession.__new__(bb.SpdSession)
    real.proc = SimpleNamespace(stdin=SimpleNamespace(write=lambda _s: None, flush=lambda: None))
    real._last_usb_cmd_ts = _time.monotonic() - 100.0
    bb.SpdSession.send_line(real, ["path", str(tmp_path)])
    assert _time.monotonic() - real._last_usb_cmd_ts < 1.0

    # Closed session / dead spd_dump: no-op (the next real command reports the failure).
    sess._last_usb_cmd_ts = _time.monotonic() - 60.0
    sess._closed = True
    assert sess.keepalive_ping() is False
    sess._closed = False
    sess.proc = SimpleNamespace(poll=lambda: 1)
    assert sess.keepalive_ping() is False and len(sess.sent) == 4

    # misc is never chsize-trimmed by spd_dump; if it ever were, the 4 KiB probe fails loudly (no stitched re-read,
    # no tail file) and still removes its temp file.
    trimmed = _keepalive_session(tmp_path, misc, {("misc", 0): 0x800})
    with pytest.raises(RuntimeError, match="trimmed the misc tail read"):
        trimmed.keepalive_ping()
    assert not (tmp_path / "_keepalive_ping.bin").exists() and not list(tmp_path.glob(".*.tail"))
    assert trimmed._keepalive_active is False

    # A full-partition read of misc is unaffected by the keepalive's partial-read path.
    full = _keepalive_session(tmp_path, misc)
    assert full.read_part("misc", len(misc), "_full_misc.bin") == misc


def test_session_heartbeat_is_compatible_with_mocks_and_pulses_backup_hashing(
    tmp_path: Path, synthetic_env: dict[str, Path]
) -> None:
    import time as _time

    from common import heartbeat_scope, pulse_heartbeat, session_heartbeat

    # Sessions without keepalive_ping (FakeFDL2 / plain mocks) and None: silently no heartbeat.
    assert session_heartbeat(None) is None
    assert session_heartbeat(FakeFDL2(make_backup(tmp_path / "bk0", synthetic_env), tmp_path / "dev0")) is None
    assert session_heartbeat(SimpleNamespace(keepalive_ping="not callable")) is None
    pulse_heartbeat()  # no ambient heartbeat -> no-op
    with heartbeat_scope(None):
        pulse_heartbeat()

    bdir = make_backup(tmp_path / "bk", synthetic_env)
    calls: list[int] = []
    rep = verify_backup_dir(bdir, require_complete_table=True, heartbeat_fn=lambda: calls.append(1))
    assert rep["checks_passed"] and len(calls) >= rep["checked_files"]
    # Scope is restored afterwards (no leaked heartbeat).
    n = len(calls)
    pulse_heartbeat()
    assert len(calls) == n

    # Real keepalive through verify_backup_dir: throttled to one probe for a fast hash pass, temp file removed.
    (tmp_path / "ka").mkdir(exist_ok=True)
    sess = _keepalive_session(tmp_path / "ka", bytes(64 * 1024))
    sess._last_usb_cmd_ts = _time.monotonic() - 10.0
    verify_backup_dir(bdir, require_complete_table=True, heartbeat_fn=session_heartbeat(sess))
    assert sess.keepalive_pings == 1
    assert [c[0] for c in sess.sent] == ["read_part", "path"]
    assert not (tmp_path / "ka" / "_keepalive_ping.bin").exists()


def _post_repartition_plan(tmp_path: Path, synthetic_env: dict[str, Path]) -> tuple[FakeFDL2, Path]:
    from build_images import build_profile

    bdir = make_backup(tmp_path / "bak", synthetic_env, src_slot="a")
    fake = FakeFDL2(bdir, tmp_path / "dev")
    _run(bdir, tmp_path / "out", fake, openwrt_mib=8192)
    post = _fresh_backup(fake, tmp_path / "readback")
    plan_dir = tmp_path / "plan"
    build_profile(backup_dir=post, profile_id="2-dual-stock-openwrt", out_dir=plan_dir, tools_dir=synthetic_env["tools_dir"])
    return fake, plan_dir / "flash_plan.json"


def test_execute_flash_finishes_offline_prechecks_before_arming_brom_with_wait_sec(
    tmp_path: Path, synthetic_env: dict[str, Path]
) -> None:
    import inspect as _inspect

    import brom_backup as bb
    import flash_images as fi

    sig = _inspect.signature(fi.execute_flash)
    assert sig.parameters["wait_sec"].default == 90 and sig.parameters["on_wait_brom"].default is None
    assert sig.parameters["wait_sec"].kind is _inspect.Parameter.KEYWORD_ONLY
    assert _inspect.signature(fi.validate_plan_safety).parameters["heartbeat_fn"].default is None
    assert _inspect.signature(bb.verify_backup_dir).parameters["heartbeat_fn"].default is None

    fake, plan_path = _post_repartition_plan(tmp_path, synthetic_env)
    events: list[tuple[str, Any]] = []
    orig_verify, orig_validate = bb.verify_backup_dir, fi.validate_plan_safety

    def _verify(*a: Any, **kw: Any) -> Any:
        events.append(("verify_backup_dir", kw.get("heartbeat_fn")))
        return orig_verify(*a, **kw)

    def _validate(plan: Any, **kw: Any) -> Any:
        events.append(("validate_plan_safety", kw.get("heartbeat_fn")))
        return orig_validate(plan, **kw)

    def _open(_spd: Path, run_dir: Path, **kw: Any) -> tuple[Any, None]:
        events.append(("open_sprd4_session", kw.get("wait_sec")))
        fake.switch_dir(run_dir)
        return fake, None

    fake.commands.clear()
    with (
        patch.object(bb, "verify_backup_dir", _verify),
        patch.object(fi, "validate_plan_safety", _validate),
        patch.object(fi, "open_sprd4_session", _open),
        patch.object(fi, "resolve_tool", return_value=tmp_path / "spd_dump"),
    ):
        out = fi.execute_flash(
            plan_path,
            tools_dir=synthetic_env["tools_dir"],
            execute=True,
            wait_sec=1800,
            on_wait_brom=lambda: events.append(("on_wait_brom", len(fake.commands))),
        )
    assert out["status"] == "FLASH_AND_READBACK_VERIFIED"
    assert [e[0] for e in events] == ["verify_backup_dir", "validate_plan_safety", "on_wait_brom", "open_sprd4_session"]
    # No held session -> no keepalive wrapper; nothing was sent to the device before BROM was armed.
    assert events[0][1] is None and events[1][1] is None and events[2][1] == 0
    assert events[3][1] == 1800
    # The first device command after the handshake is the before.xml GPT check (zero idle gap).
    assert fake.commands[0] == ["partition_list", "before.xml"]


def test_execute_flash_with_held_session_pulses_keepalive_through_offline_prechecks(
    tmp_path: Path, synthetic_env: dict[str, Path]
) -> None:
    import brom_backup as bb
    import flash_images as fi

    fake, plan_path = _post_repartition_plan(tmp_path, synthetic_env)
    pings: list[tuple[float, int]] = []

    def _keepalive_ping(min_interval_sec: float = 4.0) -> bool:
        pings.append((min_interval_sec, len(fake.commands)))
        return False

    fake.keepalive_ping = _keepalive_ping  # type: ignore[attr-defined]
    seen_hb: list[Any] = []
    orig_verify, orig_validate = bb.verify_backup_dir, fi.validate_plan_safety

    def _verify(*a: Any, **kw: Any) -> Any:
        seen_hb.append(kw.get("heartbeat_fn"))
        return orig_verify(*a, **kw)

    def _validate(plan: Any, **kw: Any) -> Any:
        seen_hb.append(kw.get("heartbeat_fn"))
        return orig_validate(plan, **kw)

    on_wait: list[int] = []
    fake.commands.clear()
    with patch.object(bb, "verify_backup_dir", _verify), patch.object(fi, "validate_plan_safety", _validate):
        out = fi.execute_flash(
            plan_path,
            tools_dir=synthetic_env["tools_dir"],
            execute=True,
            active_session=fake,
            on_wait_brom=lambda: on_wait.append(1),
        )
    assert out["status"] == "FLASH_AND_READBACK_VERIFIED"
    assert len(seen_hb) == 2 and all(callable(h) for h in seen_hb)
    assert pings and all(iv == 4.0 and ncmd == 0 for iv, ncmd in pings)  # every pulse precedes before.xml
    assert on_wait == []  # held session: BROM is never re-armed


def test_read_lp_metadata_and_repartition_divergent_ota_slot_b(
    tmp_path: Path, synthetic_env: dict[str, Path]
) -> None:
    """Divergent Virtual A/B super (slot 0 stale _a vs slot 1 post-OTA _b) reads/builds/plans cleanly from _b."""
    sup_a = tmp_path / "ota_a.img"
    sup_b = tmp_path / "ota_b.img"
    make_lp_super(sup_a, total_bytes=OLD_SUPER_MIB * MIB, data_slots=("a",), tag="stale-a")
    b_contents = make_lp_super(sup_b, total_bytes=OLD_SUPER_MIB * MIB, data_slots=("b",), tag="ota-b")

    a_raw = sup_a.read_bytes()
    b_raw = bytearray(sup_b.read_bytes())
    max_size = 65536
    slot_count = 3
    for idx in (0, slot_count):
        off = 12288 + idx * max_size
        b_raw[off : off + max_size] = a_raw[off : off + max_size]
    sp = tmp_path / "divergent_ota.img"
    sp.write_bytes(bytes(b_raw))

    meta_0 = rp.read_lp_metadata(sp)
    meta_a = rp.read_lp_metadata(sp, slot="a")
    meta_b = rp.read_lp_metadata(sp, slot="b")
    assert meta_0["metadata_slot_index"] == 0 and meta_0["metadata_from_backup"] is False
    assert meta_a["metadata_slot_index"] == 0
    assert meta_b["metadata_slot_index"] == 1 and meta_b["metadata_from_backup"] is False
    assert next(p for p in meta_0["partitions"] if p["name"] == "system_b")["num_extents"] == 0
    assert next(p for p in meta_b["partitions"] if p["name"] == "system_b")["num_extents"] == 1

    for bad_slot in ("c", True, -1, 3):
        with pytest.raises(ValueError, match="slot"):
            rp.read_lp_metadata(sp, slot=bad_slot)

    sp_bad_p1 = tmp_path / "divergent_bad_p1.img"
    bad_p1 = bytearray(b_raw)
    bad_p1[12288 + max_size + 300] ^= 0xFF
    sp_bad_p1.write_bytes(bytes(bad_p1))
    meta_b_bak = rp.read_lp_metadata(sp_bad_p1, slot="b")
    assert meta_b_bak["metadata_slot_index"] == 1 and meta_b_bak["metadata_from_backup"] is True

    dst = tmp_path / "dual_from_ota_b.img"
    rp.build_dual_slot_super_image(sp, dst, source_slot="b", target_super_mib=64)
    ver = rp.verify_dual_slot_super_image(dst, 64)
    assert ver["bases"] == {base: {"bytes": len(data), "sha256": sha256_bytes(data)} for base, data in b_contents.items()}

    bdir = make_backup(tmp_path / "ota_b_backup", synthetic_env, src_slot="b")
    for base in ("boot", "vendor_boot", "init_boot", "sml", "trustos"):
        (bdir / f"{base}_a").write_bytes((bdir / f"{base}_b").read_bytes())
    (bdir / "super").write_bytes(bytes(b_raw))
    lines = [
        f"{sha256_bytes(p.read_bytes())}  {p.name}"
        for p in sorted(bdir.iterdir())
        if p.is_file() and p.name not in ("SHA256SUMS.txt", "verification_report.json")
    ]
    (bdir / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (bdir / "verification_report.json").unlink(missing_ok=True)
    assert verify_backup_dir(bdir, require_complete_table=True)["checks_passed"]

    _measured(bdir)
    plan = rp.plan_repartition(bdir, tmp_path / "ota_b_plan", size="8")
    assert plan["source_android_slot"] == "b"
    assert plan["status"] == "needs_repartition"


def test_table_check_after_repartition_trusts_the_device_not_the_print(tmp_path: Path, synthetic_env: dict[str, Path]) -> None:
    """v251 sends 0x2d once per connection. After ``repartition`` it prints its own table, whatever the device did."""
    dev = FakeFDL2(make_backup(tmp_path / "original", synthetic_env), tmp_path / "dev", total_mib=126)
    plan = {"total_usable_mib": dev.total_mib}
    dev.prints_given_table = True
    with pytest.raises((ValueError, RuntimeError)):
        rp._table(dev, "x", plan)
    rows = rp._table(dev, "x", plan, rewritten=True)
    assert rows == dev.table("y") and ["part_size", "userdata"] in dev.commands
    dev.measure_partition = lambda part: dev.cap(part) + (MIB if part == "userdata" else 0)
    with pytest.raises(RuntimeError, match="实测"):
        rp._table(dev, "x", plan, rewritten=True)


def test_measured_size_comes_from_the_device_reply(tmp_path: Path) -> None:
    from brom_backup import SpdSession

    sess = object.__new__(SpdSession)
    sess.work_dir, sent = tmp_path, []
    sess.send_line = sent.append
    reply = ["partition_size_pc: userdata, 0xb0f500000", "47501541376", "FDL2 >save dir is x"]
    sess.expect_any = lambda *_a, **_k: ("save dir is", reply)
    assert sess.measure_partition("userdata") == 45301 * MIB
    assert sent == [["part_size", "userdata"], ["path", str(tmp_path)]]
    for bad in (["partition_size_pc: super, 0x100"], ["partition_size_pc: userdata, 0x0"], []):
        reply[:] = bad
        with pytest.raises(RuntimeError, match="did not report"):
            sess.measure_partition("userdata")
