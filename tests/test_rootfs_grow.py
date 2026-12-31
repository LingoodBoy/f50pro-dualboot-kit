"""Offline tests: universal storage repartition + dual-slot Android normalizer (synthetic data, zero hardware, zero PII).

All partition images, partition tables and liblp super images are generated at runtime inside ``tmp_path``.
"""
from __future__ import annotations

import importlib.util
import struct
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO = Path(__file__).resolve().parents[1]


def _load_grow():
    spec = importlib.util.spec_from_file_location("f50pro_rootfs_grow", REPO / "assets" / "openwrt-patch" / "f50pro-rootfs-grow.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def _ext4_dev(path: Path, *, blocks: int, log_bs: int = 2) -> None:
    buf = bytearray(4096)
    sb = 1024
    struct.pack_into("<I", buf, sb + 4, blocks & 0xFFFFFFFF)
    struct.pack_into("<I", buf, sb + 24, log_bs)
    struct.pack_into("<H", buf, sb + 56, 0xEF53)
    struct.pack_into("<I", buf, sb + 96, 0x80)
    struct.pack_into("<I", buf, sb + 336, blocks >> 32)
    path.write_bytes(bytes(buf))


def _sysfs(root: Path, part: str, size_bytes: int, partname: str = "fulldumpdb") -> None:
    d = root / part
    d.mkdir(parents=True, exist_ok=True)
    (d / "uevent").write_text(f"MAJOR=179\nMINOR=62\nDEVNAME={part}\nDEVTYPE=partition\nPARTN=62\nPARTNAME={partname}\n")
    (d / "size").write_text(str(size_bytes // 512))


def test_rootfs_grow_accepts_2_to_24_gib_and_rejects_others(tmp_path: Path) -> None:
    grow = _load_grow()
    for gib in range(2, 25):
        assert grow.validate_target_bytes(gib << 30) == gib << 30
    for bad in ((2 << 30) - (1 << 20), (24 << 30) + (1 << 20), (8 << 30) + 4096, 0):
        with pytest.raises(SystemExit):
            grow.validate_target_bytes(bad)

    for gib, part in ((2, "mmcblk0p62"), (8, "mmcblk0p62"), (12, "mmcblk0p62"), (24, "mmcblk0p70")):
        sysb, dev = tmp_path / f"sys{gib}", tmp_path / f"dev{gib}"
        dev.mkdir()
        _sysfs(sysb, part, gib << 30)
        if part != "mmcblk0p62":
            _sysfs(sysb, "mmcblk0p62", 1 << 30, partname="sysdumpdb")
        _ext4_dev(dev / part, blocks=(256 << 20) // 4096)
        calls: list[int] = []

        def _resize(new_blocks: int, _dev: Path = dev / part) -> None:
            calls.append(new_blocks)
            _ext4_dev(_dev, blocks=new_blocks)

        out = grow.grow(sys_block=sysb, dev_dir=dev, resize=_resize, stat=_fake_stat(7, 7))
        assert out == {"partition": part, "filesystem_bytes": gib << 30, "already_full": False} and calls == [(gib << 30) // 4096]

    # ambiguous / wrong PARTNAME / wrong root device / unaligned / readback mismatch are refused
    amb = tmp_path / "amb"
    _sysfs(amb, "mmcblk0p70", 8 << 30)
    _sysfs(amb, "mmcblk0p71", 8 << 30)
    with pytest.raises(SystemExit):
        grow.discover_partition(amb)
    _sysfs(amb, "mmcblk0p62", 8 << 30)
    with pytest.raises(SystemExit):
        grow.discover_partition(amb)
    near = tmp_path / "near"
    _sysfs(near, "mmcblk0p62", 8 << 30, partname="fulldumpdb2")
    with pytest.raises(SystemExit):
        grow.discover_partition(near)
    sysb, dev = tmp_path / "sysx", tmp_path / "devx"
    dev.mkdir()
    _sysfs(sysb, "mmcblk0p62", 8 << 30)
    _ext4_dev(dev / "mmcblk0p62", blocks=1000)
    with pytest.raises(SystemExit, match="another device"):
        grow.grow(sys_block=sysb, dev_dir=dev, resize=lambda n: None, stat=_fake_stat(7, 8))
    with pytest.raises(SystemExit, match="readback"):
        grow.grow(sys_block=sysb, dev_dir=dev, resize=lambda n: None, stat=_fake_stat(7, 7))
    # an ext4 already larger than the partition is never shrunk
    _ext4_dev(dev / "mmcblk0p62", blocks=(9 << 30) // 4096)
    with pytest.raises(SystemExit, match="exceeds partition"):
        grow.grow(sys_block=sysb, dev_dir=dev, resize=lambda n: None, stat=_fake_stat(7, 7))
    # already full -> no resize call
    _ext4_dev(dev / "mmcblk0p62", blocks=(8 << 30) // 4096)
    assert grow.grow(sys_block=sysb, dev_dir=dev, resize=lambda n: pytest.fail("resize"), stat=_fake_stat(7, 7))["already_full"] is True


def _fake_stat(root_dev: int, part_rdev: int):
    return lambda p: SimpleNamespace(st_dev=root_dev) if p == "/" else SimpleNamespace(st_rdev=part_rdev)
