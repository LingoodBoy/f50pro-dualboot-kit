"""Shared synthetic A/B firmware and toolchain fixtures for zero-hardware offline tests."""
from __future__ import annotations

import base64
import hashlib
import lzma
import struct
import os
import re
import shutil
import sys
import tempfile
import time
import traceback
import zipfile
from collections.abc import Iterator
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from common import (  # noqa: E402
    AVB0_MAGIC,
    AVB_FOOTER_MAGIC,
    BOOT_MAGIC,
    BSP_SYNC_PAIRS_F50PRO,
    TRUSTOS_AVB_SIG_ORIG,
    VENDOR_BOOT_MAGIC,
    align_up,
    build_slot_bcab_block,
    encode_lz4_legacy_stored,
    encode_newc_cpio,
    zlib,
)


@pytest.fixture(scope="session", autouse=True)
def _deny_frpc_staging():
    """Fail before Python can create a store staging tree or an FRP client on the host."""
    active = True

    def guard(event, args):
        if not active:
            return
        if event == "open":
            path, _, flags = args
            if not flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND):
                return
        elif event in ("os.rename", "os.link", "os.symlink"):
            path = args[1]
        elif event == "os.mkdir":
            path = args[0]
        else:
            return
        if not isinstance(path, (str, bytes)):
            return
        name = os.fsdecode(path).replace("\\", "/").lower().rstrip("/ .")
        if "frpc" in name and (name.rsplit("/", 1)[-1] in ("frpc", "frpc.exe")
                               or any(part.startswith("packstage_frpc_") for part in name.split("/"))):
            raise PermissionError("FRP host staging forbidden in offline tests")

    # Audit hooks are interpreter-local and cannot be removed. Leave this
    # one inactive if the test runner keeps using the same interpreter.
    sys.addaudithook(guard)
    try:
        yield
    finally:
        active = False


def _long_paths_off() -> bool:
    """Windows opens nothing beyond 259 characters by default; GitHub's runners and many developers switched that off."""
    if sys.platform != "win32":
        return False
    folder = tempfile.gettempdir()
    try:
        with tempfile.NamedTemporaryFile(dir=folder, suffix="p" * min(244, max(1, 262 - len(folder)))):
            return False
    except OSError:
        return True


if _long_paths_off():

    @pytest.fixture()
    def tmp_path(request: pytest.FixtureRequest, tmp_path_factory: pytest.TempPathFactory) -> Iterator[Path]:
        """A short name: the patch tests nest 170 characters below their folder."""
        path, failed = tmp_path_factory.mktemp("t"), request.session.testsfailed
        yield path
        if request.session.testsfailed == failed:  # same as tmp_path_retention_policy in pytest.ini
            shutil.rmtree(path, ignore_errors=True)


try:
    import tkinter  # noqa: F401
except ImportError:
    NO_TKINTER = True
else:
    NO_TKINTER = False


@pytest.hookimpl(wrapper=True)
def pytest_runtest_call(item: pytest.Item) -> object:
    """The window cannot be tested by a Python without Tcl/Tk. That is no fault of the kit, except on the build machines.

    Only the window and the tests themselves may ask for it: anywhere else in the kit the import is a bug.
    """
    try:
        return (yield)
    except ModuleNotFoundError as exc:
        codes = [f.f_code for f, _ in traceback.walk_tb(exc.__traceback__)]
        where = [c for c in codes if not {"importlib", "tkinter"} & set(re.split(r"[\\/. ]", c.co_filename))][-1]
        expected = where.co_name == "launch_gui" or Path(where.co_filename).parent.name == "tests"
        if not NO_TKINTER or not expected or os.environ.get("CI") or "tkinter" not in str(exc.name):
            raise
        pytest.skip("这个 Python 没有 tkinter，跳过图形版测试 / this Python has no tkinter (Tcl/Tk)")


def make_synthetic_dhtb(payload: bytes, total_size: int = 0x20000) -> bytes:
    """Create a synthetic DHTB + SIMGHDR container matching Unisoc sml/trustos layout."""
    hdr = bytearray(0x200)
    hdr[0:4] = b"DHTB"
    struct.pack_into("<I", hdr, 0x30, len(payload))
    simg = bytearray(0x40)
    simg[0:8] = b"SIMGHDR\x00"
    struct.pack_into("<I", simg, 0x10, len(payload))
    struct.pack_into("<I", simg, 0x18, 0x200)
    struct.pack_into("<I", simg, 0x28, 0x200 + len(payload) + 0x40)
    raw = bytes(hdr) + payload + bytes(simg)
    return raw.ljust(total_size, b"\x00")


def make_synthetic_boot_v4(ramdisk: bytes, *, kernel: bytes = b"", total_size: int = 0x200000) -> bytes:
    """Build a valid Android Boot v4 image with AVB0 + AVBf 64B footer."""
    page = 4096
    hdr = bytearray(page)
    hdr[0:8] = BOOT_MAGIC
    struct.pack_into("<II", hdr, 8, len(kernel), len(ramdisk))
    struct.pack_into("<I", hdr, 20, 1584)
    struct.pack_into("<I", hdr, 40, 4)
    hdr[44:55] = b"loglevel=5\x00"
    body = bytearray(hdr)
    if kernel:
        body.extend(kernel.ljust(align_up(len(kernel), page), b"\x00"))
    body.extend(ramdisk.ljust(align_up(len(ramdisk), page), b"\x00"))
    vbmeta_off = len(body)
    vbmeta = AVB0_MAGIC + b"\x00" * 508
    out = bytearray(total_size)
    out[:vbmeta_off] = body
    out[vbmeta_off : vbmeta_off + len(vbmeta)] = vbmeta
    footer = bytearray(64)
    footer[0:4] = AVB_FOOTER_MAGIC
    struct.pack_into(">IIQQQ", footer, 4, 1, 0, vbmeta_off, vbmeta_off, len(vbmeta))
    out[-64:] = footer
    return bytes(out)


def make_synthetic_vendor_boot_v4(dtb: bytes, *, total_size: int = 0x200000) -> bytes:
    """Build a valid Android vendor_boot v4 image with DTB, bootconfig, and AVB footer."""
    page = 4096
    ram = encode_lz4_legacy_stored(encode_newc_cpio([]))
    bc = b"androidboot.hardware=ums9632_1h10_mbb\n"
    tbl = bytearray(16)
    struct.pack_into("<4I", tbl, 0, len(ram), 0, 1, 1)

    hdr = bytearray(page)
    hdr[0:8] = VENDOR_BOOT_MAGIC
    struct.pack_into("<5I", hdr, 8, 4, page, 0, 0, len(ram))
    struct.pack_into("<IIQ", hdr, 2096, 2128, len(dtb), 0)
    struct.pack_into("<4I", hdr, 2112, len(tbl), 1, 16, len(bc))

    off_ram = align_up(2128, page)
    body = bytearray(hdr[:2128].ljust(off_ram, b"\x00"))
    body.extend(ram.ljust(align_up(len(ram), page), b"\x00"))
    body.extend(dtb.ljust(align_up(len(dtb), page), b"\x00"))
    body.extend(bytes(tbl).ljust(align_up(len(tbl), page), b"\x00"))
    body.extend(bc.ljust(align_up(len(bc), page), b"\x00"))

    vbmeta_off = len(body)
    vbmeta = AVB0_MAGIC + b"\x00" * 508
    out = bytearray(total_size)
    out[:vbmeta_off] = body
    out[vbmeta_off : vbmeta_off + len(vbmeta)] = vbmeta
    footer = bytearray(64)
    footer[0:4] = AVB_FOOTER_MAGIC
    struct.pack_into(">IIQQQ", footer, 4, 1, 0, vbmeta_off, vbmeta_off, len(vbmeta))
    out[-64:] = footer
    return bytes(out)


def _make_liblp_super(
    parts: dict[str, int | tuple[int, int]],
    *,
    total_size: int = 1 << 20,
    geometry_offsets: tuple[int, ...] = (4096, 8192),
    metadata_max_size: int = 65536,
) -> bytes:
    """Build a minimal Android liblp super image: LpMetadataGeometry + primary LpMetadataHeader @12288.

    parts maps logical partition name -> bytes (one LINEAR extent, none when 0) or (bytes, target_type).
    """
    buf = bytearray(total_size)
    geo = bytearray(52)
    struct.pack_into("<II", geo, 0, 0x616C4467, 52)
    struct.pack_into("<III", geo, 40, metadata_max_size, 2, 4096)
    for g_off in geometry_offsets:
        buf[g_off : g_off + 52] = geo
    part_tbl = b""
    ext_tbl = b""
    n_ext = 0
    sector = 1024
    for name, spec in parts.items():
        size, target_type = spec if isinstance(spec, tuple) else (spec, 0)
        cnt = 1 if size > 0 else 0
        part_tbl += name.encode("ascii").ljust(36, b"\x00") + struct.pack("<IIII", 0, n_ext, cnt, 0)
        if cnt:
            ext_tbl += struct.pack("<QIQI", size // 512, target_type, sector, 0)
            sector += size // 512
            n_ext += 1
    header_size = 128
    tables = part_tbl + ext_tbl
    hdr = bytearray(header_size)
    struct.pack_into("<IHHI", hdr, 0, 0x414C5030, 10, 0, header_size)
    struct.pack_into("<I", hdr, 44, len(tables))
    struct.pack_into("<III", hdr, 80, 0, len(parts), 52)
    struct.pack_into("<III", hdr, 92, len(part_tbl), n_ext, 24)
    buf[12288 : 12288 + header_size] = hdr
    buf[12288 + header_size : 12288 + header_size + len(tables)] = tables
    return bytes(buf)


def make_synthetic_misc(active_slot: str = "_a", total_size: int = 0x100000) -> bytes:
    """Create a 1 MiB misc image with valid CRC32 BCAB at offset 2048."""
    blk = bytearray(32)
    s_b = active_slot.encode("ascii")
    blk[: len(s_b)] = s_b
    blk[4:8] = b"BCAB"
    blk[8], blk[9] = 1, 2  # version 1, two slots
    # Bytes 12 and 14 hold slots a and b: the active one priority 15 and successful, the other one lower or empty.
    if active_slot == "_a":
        blk[12], blk[14] = 0xEF, 0x6E
    else:
        blk[12], blk[14] = 0x6E, 0xEF
    struct.pack_into("<I", blk, 28, zlib.crc32(blk[:28]) & 0xFFFFFFFF)
    out = bytearray(total_size)
    out[2048 : 2048 + 32] = blk
    return bytes(out)


@pytest.fixture(autouse=True)
def _no_live_model_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    """Never probe a real stock WebUI before a mocked spd_dump; test_unsupported_models.py covers the real guard."""
    import brom_backup

    monkeypatch.setattr(brom_backup, "_usb_port_snapshot", lambda: [("test-port", 0x1782, 0x4D00, "")])
    monkeypatch.setattr(brom_backup, "refuse_unsupported_model_before_spd_dump", lambda *_a, **_k: "MU3356")


@pytest.fixture(autouse=True)
def _retry_window_start(monkeypatch: pytest.MonkeyPatch) -> None:
    """GitHub's Windows runners now and then fail to read Python's own init.tcl; the next try works."""
    if sys.platform != "win32":
        return
    try:
        import tkinter
    except ImportError:
        return
    real = tkinter.Tk.__init__

    def init(self: tkinter.Tk, *args: object, **kwargs: object) -> None:
        for _ in range(3):
            try:
                return real(self, *args, **kwargs)
            except tkinter.TclError as exc:
                if "init.tcl" not in str(exc):
                    raise
                time.sleep(1)
        real(self, *args, **kwargs)

    monkeypatch.setattr(tkinter.Tk, "__init__", init)


@pytest.fixture()
def bootable_stock(synthetic_env: dict[str, Path]) -> None:
    """Model a stock ramdisk large enough for the rescue scan, with a matching AVB footer and manifest."""
    from brom_backup import verify_backup_dir
    from common import decompress_lz4_legacy, parse_newc_cpio

    backup = synthetic_env["backup_dir"]
    image = backup / "init_boot_a"
    data = image.read_bytes()
    size = struct.unpack_from("<I", data, 12)[0]
    entries = parse_newc_cpio(decompress_lz4_legacy(data[4096:4096 + size]))
    entries.append({"name": "sample", "mode": 0o100644, "data": bytes(65536)})
    image.write_bytes(make_synthetic_boot_v4(encode_lz4_legacy_stored(encode_newc_cpio(entries))))
    (backup / "SHA256SUMS.txt").unlink()
    verify_backup_dir(backup, require_complete_table=True)


@pytest.fixture()
def synthetic_env(tmp_path: Path) -> dict[str, Path]:
    """Create isolated backup_dir, tools_dir, adbkey.pub, and out_dir for offline profile builds."""
    backup_dir = tmp_path / "backup"
    tools_dir = tmp_path / "tools"
    out_dir = tmp_path / "build"
    backup_dir.mkdir(parents=True)
    tools_dir.mkdir(parents=True)

    # 1. Synthetic SML & TRUSTOS with unique AVB signature at custom offset 0x420
    sml_payload = b"\xaa" * 0x1800
    tos_payload = bytearray(b"\x1f\x20\x03\xd5" * (0x4000 // 4))
    sig_off = 0x420
    tos_payload[sig_off : sig_off + len(TRUSTOS_AVB_SIG_ORIG)] = TRUSTOS_AVB_SIG_ORIG
    (backup_dir / "sml_a").write_bytes(make_synthetic_dhtb(sml_payload, total_size=0x20000))
    (backup_dir / "trustos_a").write_bytes(make_synthetic_dhtb(bytes(tos_payload), total_size=0x20000))
    (backup_dir / "trustos_b").write_bytes(b"\x00" * 0x20000)

    # 2. Synthetic boot_a, vendor_boot_a, init_boot_a, misc, BSP pairs, fulldumpdb (MiB-sized XML entries >= 1 MiB)
    mib = 1 << 20
    stock_cpio = encode_newc_cpio([
        {"name": "init", "mode": 0o100755, "data": b"#!/bin/sh\necho stock init\n"},
        {
            "name": "system/etc/ramdisk/build.prop",
            "mode": 0o100644,
            "data": (
                b"ro.product.bootimage.model=MU3356\n"
                b"ro.bootimage.build.version.sdk=35\n"
                b"ro.bootimage.build.fingerprint=ZTE/MU3356/test:15\n"
                b"ro.bootimage.build.version.incremental=test1\n"
            ),
        },
    ])
    stock_ram = encode_lz4_legacy_stored(stock_cpio)
    (backup_dir / "boot_a").write_bytes(make_synthetic_boot_v4(stock_ram, kernel=b"KERN" * 256))
    (backup_dir / "boot_b").write_bytes(b"\x00" * 0x200000)
    (backup_dir / "vendor_boot_a").write_bytes(make_synthetic_vendor_boot_v4(b"DTB!" * 512))
    (backup_dir / "vendor_boot_b").write_bytes(b"\x00" * 0x200000)
    (backup_dir / "init_boot_a").write_bytes(make_synthetic_boot_v4(stock_ram, total_size=0x200000))
    (backup_dir / "init_boot_b").write_bytes(b"\x00" * 0x200000)
    (backup_dir / "misc").write_bytes(make_synthetic_misc("_a", total_size=mib))
    (backup_dir / "fulldumpdb").write_bytes(b"\x00" * mib)

    xml_rows = [
        ("sml_a", 1),
        ("trustos_a", 1),
        ("trustos_b", 1),
        ("boot_a", 2),
        ("boot_b", 2),
        ("vendor_boot_a", 2),
        ("vendor_boot_b", 2),
        ("init_boot_a", 2),
        ("init_boot_b", 2),
        ("misc", 1),
        ("fulldumpdb", 1),
    ]
    (backup_dir / "splloader").write_bytes(b"\x00" * 4096)
    (backup_dir / "ztecfg").write_bytes((b"SYNTH_UNIT_A_ZTECFG!" * ((mib // 20) + 1))[:mib])
    xml_rows.append(("ztecfg", 1))
    (backup_dir / "persist").write_bytes((b"SYNTH_UNIT_A_PERSIST!" * ((mib // 21) + 1))[:mib])
    xml_rows.append(("persist", 1))
    (backup_dir / "prodnv").write_bytes((b"SYNTH_UNIT_A_PRODNV!" * ((mib // 20) + 1))[:mib])
    xml_rows.append(("prodnv", 1))
    (backup_dir / "miscdata").write_bytes((b"SYNTH_UNIT_A_MISC!" * ((mib // 18) + 1))[:mib])
    xml_rows.append(("miscdata", 1))
    (backup_dir / "calinv").write_bytes(bytes(mib))
    (backup_dir / "super").write_bytes(_make_liblp_super({
        "system_a": 65536, "vendor_a": 32768, "system_b": 65536, "vendor_b": 32768,
    }))
    xml_rows.extend([("calinv", 1), ("super", 1)])

    for src, dst in BSP_SYNC_PAIRS_F50PRO:
        if src == "sml_a":
            (backup_dir / dst).write_bytes((backup_dir / src).read_bytes())
        else:
            (backup_dir / src).write_bytes(b"BSP_" * (mib // 4))
            (backup_dir / dst).write_bytes(b"\x00" * mib)
            xml_rows.append((src, 1))
        xml_rows.append((dst, 1))

    # Resize synthetic sml_a/trustos_a/trustos_b to 1 MiB to match MiB XML table cleanly
    for big_p in ("sml_a", "sml_b", "trustos_a", "trustos_b"):
        raw_p = (backup_dir / big_p).read_bytes()
        (backup_dir / big_p).write_bytes(raw_p.ljust(mib, b"\x00"))

    xml_lines = ['<?xml version="1.0" encoding="utf-8"?>', "<Partitions>"]
    for name, sz_mib in xml_rows:
        xml_lines.append(f'  <Partition id="{name}" size="{sz_mib}"/>')
    xml_lines.append("</Partitions>")
    (backup_dir / "partition_list.xml").write_text("\n".join(xml_lines), encoding="utf-8")

    # Anchor synthetic backup with authentic SHA256SUMS.txt + verification_report.json
    from brom_backup import verify_backup_dir

    verify_backup_dir(backup_dir, require_complete_table=True)

    # 3. Synthetic tools directory (Magisk APK + OpenWrt base payloads)
    apk_dir = tools_dir / "android-pkgs"
    apk_dir.mkdir(parents=True)
    (apk_dir / "UFI-TOOLS.apk").write_bytes(b"UFI")
    with zipfile.ZipFile(apk_dir / "Magisk-canary-28103.apk", "w") as zf:
        for arc in (
            "lib/arm64-v8a/libmagisk.so",
            "lib/armeabi-v7a/libmagisk.so",
            "lib/arm64-v8a/libbusybox.so",
            "lib/arm64-v8a/libmagiskboot.so",
            "lib/arm64-v8a/libmagiskinit.so",
            "lib/arm64-v8a/libmagiskpolicy.so",
            "lib/arm64-v8a/libinit-ld.so",
            "assets/stub.apk",
            "assets/util_functions.sh",
            "assets/boot_patch.sh",
        ):
            zf.writestr(arc, f"synthetic-{arc}".encode("utf-8"))

    ow_dir = tools_dir / "openwrt-base"
    ow_dir.mkdir(parents=True)
    (ow_dir / "Image-6.12.94-u30pro-p1.wrapped").write_bytes(
        b"Linux version 6.12.94-u30pro-p1 (openwrt@builder)\x00".ljust(3072, b"\x00")
    )
    synth_init = (
        b"#!/bin/sh\nrescue() {\n"
        b"    log \"stage=rescue reason=$*\"\n"
        b"    [ -z \"$misc\" ] || restore_android || log 'Android next-boot restoration failed'\n"
        b"    setup_usb_gadget || true\n"
        b"}\n"
    )
    (ow_dir / "initramfs-f50pro-generic.cpio.lz4").write_bytes(
        encode_lz4_legacy_stored(
            encode_newc_cpio(
                [
                    {"name": "init", "mode": 0o100755, "data": synth_init},
                    {"name": "etc", "mode": 0o040755, "data": b""},
                    {"name": "etc/mu300-android-slot", "mode": 0o100644, "data": b"a\n"},
                    {"name": "etc/misc-bc-slot-a.bin", "mode": 0o100644, "data": build_slot_bcab_block("a", trial=False)},
                ]
            )
        )
    )
    rootfs = bytearray(16 * 1024)
    rootfs[0x438:0x43A] = b"\x53\xef"
    struct.pack_into("<I", rootfs, 0x404, 16)
    rootfs[0x800:] = b"EXT4" * ((len(rootfs) - 0x800) // 4)
    (ow_dir / "openwrt-f50pro-25.12.6-base-rootfs.ext4").write_bytes(rootfs)
    (ow_dir / "mu300-keys").write_bytes(b"KEYS")

    # 4. Valid synthetic 524-byte ADB RSA-2048 public key
    key_bin = bytearray(524)
    struct.pack_into("<I", key_bin, 0, 64)
    key_pub = tmp_path / "adbkey.pub"
    key_pub.write_text(base64.b64encode(bytes(key_bin)).decode("ascii") + " test@synthetic\n", encoding="utf-8")

    return {
        "backup_dir": backup_dir,
        "tools_dir": tools_dir,
        "out_dir": out_dir,
        "adb_pubkey": key_pub,
        "expected_tos_offset": sig_off + 32,
    }
