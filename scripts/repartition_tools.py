"""MU3356-only GPT layout planning and the sole confirmed resize writer.

Derived from the private F50 layout and liblp builder. Never mirror boot firmware,
touch a pre-super partition or change the boot slot here. Ordinary flashing stays
under its own independently checked plan, lock, and read-back protocol.
"""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
import hashlib
import json
import os
import re
import secrets
import shutil
import struct
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Callable

from brom_backup import (
    SPD_ERR_MARKERS,
    _parse_sha256sums,
    erase_partition_fenced,
    readable_size,
    parse_partition_xml,
    verify_backup_dir,
)
from common import (
    align_up,
    pulse_heartbeat,
    read_json,
    has_link_or_reparse_in_ancestry,
    hash_identity_partition_bytes,
    heartbeat_scope,
    is_link_or_reparse,
    opposite_slot,
    parse_boot_control,
    scan_file_digest_and_zero,
    session_heartbeat,
    sha256_bytes,
    sha256_file,
    write_json,
)
from inspect_backup import (
    LP_GEOMETRY_MAGIC,
    LP_GEOMETRY_OFFSETS,
    LP_HEADER_MAGIC,
    LP_PRIMARY_METADATA_OFFSET,
    _probe_slot_os,
    inspect_backup_dir,
    inspect_super_slots,
)

# ----------------------------------------------------------------------------------------------------------------------
# Constants
# ----------------------------------------------------------------------------------------------------------------------
MIB = 1 << 20
DEFAULT_DUAL_SUPER_MIB = 4032  # 0xFC000000 bytes: strictly < 4 GiB so 32-bit FDL2 w/r lengths never overflow
FDL2_32BIT_LIMIT_MIB = 4096
SUPER_GROWTH_STEP_MIB = 64
SUPER_HEADROOM_MIB = 64
GROUP_RESERVE_MIB = 4  # factory convention: group_unisoc_{a,b}.maximum_size = super - 4 MiB
DEFAULT_OPENWRT_MIB_32G = 8192
DEFAULT_OPENWRT_MIB_64G = 12288
OPENWRT_MIN_MIB = 2048
OPENWRT_MAX_MIB = 24576
MIN_USERDATA_DEFAULT_MIB = 8192
TOTAL_USABLE_64G_THRESHOLD_MIB = 44000
TOTAL_USABLE_32G_THRESHOLD_MIB = 24000
# Sum of every non-userdata partition on a factory-sized F50 Pro *excluding* fulldumpdb but with a 4032 MiB super.
F50PRO_FIXED_NON_USERDATA_MIB = 6152

SACRED_PREFIX_PARTITIONS: tuple[str, ...] = ("prodnv", "calinv", "miscdata", "misc", "persist", "ztecfg", "nr_factorynv")
SHIFTED_VOLATILE_PARTITIONS: tuple[str, ...] = ("cache", "blackbox", "sd_klog", "metadata", "sysdumpdb", "userdata")
SHIFTED_VBMETA_BASES: tuple[str, ...] = (
    "vbmeta",
    "vbmeta_system",
    "vbmeta_vendor",
    "vbmeta_system_ext",
    "vbmeta_product",
    "vbmeta_odm",
)
IDENTITY_VERIFY_PARTITIONS: tuple[str, ...] = ("persist", "ztecfg")
LIVE_FIRMWARE_GUARD_BASES: tuple[str, ...] = ("boot", "vendor_boot", "init_boot", "trustos")
COPY_CHUNK_BYTES = 4 << 20
LP_SECTOR_BYTES = 512
LP_ALIGN_SECTORS = 2048
LP_GEOMETRY_STRUCT_SIZE = 52
LP_METADATA_REGION_BYTES = 1 << 20
LP_TARGET_TYPE_LINEAR = 0
LP_TARGET_TYPE_ZERO = 1
LP_PARTITION_STRUCT = struct.Struct("<36sIIII")
LP_EXTENT_STRUCT = struct.Struct("<QIQI")
LP_GROUP_STRUCT = struct.Struct("<36sIQ")
LP_BLOCK_DEVICE_STRUCT = struct.Struct("<QIIQ36sI")
PLAN_SCHEMA = "f50pro-repartition-plan/v2"
STATE_SCHEMA = "f50pro-repartition-state/v2"
REPORT_SCHEMA = "f50pro-repartition-report/v1"
RUN_DIR_NAME = "repartition-run"
STATE_FILE_NAME = "repartition_state.json"
_SPD_ERR_MARKERS: tuple[str, ...] = SPD_ERR_MARKERS
PREFIX_GUARD_TOKEN = "Repartition prefix guard"
STORAGE_GUARD_TOKEN = "Repartition storage too small"


# ----------------------------------------------------------------------------------------------------------------------
# Partition table planning
# ----------------------------------------------------------------------------------------------------------------------
def _read_partition_rows(xml_path: Path) -> list[tuple[str, int]]:
    """Return ordered (id, raw size) rows from spd_dump partition_list.xml (MiB values; 0xffffffff = fill)."""
    parse_partition_xml(xml_path)  # Same identifier, duplicate and bounds checks as the audited backup reader.
    root = ET.parse(xml_path).getroot()
    rows: list[tuple[str, int]] = []
    seen: set[str] = set()
    for elem in root.iter("Partition"):
        name = str(elem.attrib.get("id") or "").strip()
        raw_s = str(elem.attrib.get("size") or "").strip()
        if not name or name != elem.attrib.get("id") or not raw_s:
            raise ValueError(f"Malformed <Partition> entry in {xml_path.name}: {elem.attrib}")
        if name in seen:
            raise ValueError(f"Duplicate partition id {name!r} in {xml_path.name}")
        seen.add(name)
        raw = int(raw_s, 0)
        if raw != 0xFFFFFFFF and not (0 < raw < 1048576):
            raise ValueError(
                f"Partition {name!r} size {raw_s!r} is not a MiB value; repartition only accepts spd_dump MiB tables"
            )
        rows.append((name, raw))
    if not rows:
        raise ValueError(f"No <Partition> entries in {xml_path}")
    return rows


def _rows_to_xml_text(rows: list[tuple[str, int]]) -> str:
    lines = ["<Partitions>"]
    for name, raw in rows:
        if any(ch in name for ch in '<>&"\'') or not name:
            raise ValueError(f"Unsafe partition id for XML: {name!r}")
        size_s = "0xffffffff" if raw == 0xFFFFFFFF else str(int(raw))
        lines.append(f'    <Partition id="{name}" size="{size_s}"/>')
    lines.append("</Partitions>")
    return "\n".join(lines) + "\n"


def _prefix_digest(rows: list[tuple[str, int]]) -> str:
    return sha256_bytes("".join(f"{n}:{s}\n" for n, s in rows).encode("utf-8"))


def _validate_table_shape(rows: list[tuple[str, int]]) -> tuple[int, int, int]:
    names = [n for n, _ in rows]
    if len(set(names)) != len(names):
        raise ValueError("Duplicate partition ids in partition table")
    for req in ("super", "fulldumpdb", "userdata"):
        if req not in names:
            raise ValueError(f"{PREFIX_GUARD_TOKEN}: partition table missing required {req!r}")
    super_idx = names.index("super")
    full_idx = names.index("fulldumpdb")
    user_idx = names.index("userdata")
    if user_idx != len(rows) - 1 or rows[user_idx][1] != 0xFFFFFFFF:
        raise ValueError(f"{PREFIX_GUARD_TOKEN}: userdata must be the last partition with size 0xffffffff (fill-to-end)")
    if full_idx < super_idx:
        raise ValueError(f"{PREFIX_GUARD_TOKEN}: fulldumpdb precedes super; resizing it would move factory partitions")
    for sacred in SACRED_PREFIX_PARTITIONS:
        if sacred not in names:
            raise ValueError(f"{PREFIX_GUARD_TOKEN}: factory partition {sacred!r} missing from partition table")
        if names.index(sacred) >= super_idx:
            raise ValueError(
                f"{PREFIX_GUARD_TOKEN}: factory partition {sacred!r} is not located before super; refusing to move it"
            )
    for name, raw in rows[: user_idx]:
        if raw == 0xFFFFFFFF:
            raise ValueError(f"{PREFIX_GUARD_TOKEN}: only userdata may use fill-to-end size (found {name!r})")
    return super_idx, full_idx, user_idx


def build_repartition_xml(src_xml_path: Path, new_super_mib: int, new_fulldumpdb_mib: int) -> tuple[str, dict[str, Any]]:
    """Build a new partition_list.xml changing ONLY super and fulldumpdb sizes (prefix before super byte-identical)."""
    for label, val in (("super", new_super_mib), ("fulldumpdb", new_fulldumpdb_mib)):
        if isinstance(val, bool) or not isinstance(val, int) or not (0 < val < 1048576):
            raise ValueError(f"Invalid new {label} size {val!r} MiB")
    rows = _read_partition_rows(src_xml_path)
    super_idx, full_idx, _user_idx = _validate_table_shape(rows)
    new_rows = list(rows)
    new_rows[super_idx] = ("super", int(new_super_mib))
    new_rows[full_idx] = ("fulldumpdb", int(new_fulldumpdb_mib))
    text = _rows_to_xml_text(new_rows)

    # Round-trip guard: parse what we are about to hand to FDL2 and re-prove every invariant.
    reparsed: list[tuple[str, int]] = []
    for elem in ET.fromstring(text).iter("Partition"):
        reparsed.append((elem.attrib["id"], int(elem.attrib["size"], 0)))
    if [n for n, _ in reparsed] != [n for n, _ in rows]:
        raise ValueError(f"{PREFIX_GUARD_TOKEN}: partition names/order changed while rendering new table")
    if reparsed[:super_idx] != rows[:super_idx]:
        raise ValueError(f"{PREFIX_GUARD_TOKEN}: partitions before super changed while rendering new table")
    for idx, (name, raw) in enumerate(reparsed):
        if idx in (super_idx, full_idx):
            continue
        if raw != rows[idx][1]:
            raise ValueError(f"{PREFIX_GUARD_TOKEN}: unexpected size change on {name!r}")

    prefix = rows[:super_idx]
    meta: dict[str, Any] = {
        "partition_count": len(rows),
        "super_index": super_idx + 1,
        "fulldumpdb_index": full_idx + 1,
        "prefix_partition_count": len(prefix),
        "prefix_sha256": _prefix_digest(prefix),
        "prefix_end_mib": sum(s for _, s in prefix),
        "sacred_prefix_verified": list(SACRED_PREFIX_PARTITIONS),
        "shifted_partitions": [n for n, _ in rows[super_idx + 1 :]],
        "before": {"super": rows[super_idx][1], "fulldumpdb": rows[full_idx][1]},
        "after": {"super": int(new_super_mib), "fulldumpdb": int(new_fulldumpdb_mib)},
        "delta_mib": {
            "super": int(new_super_mib) - rows[super_idx][1],
            "fulldumpdb": int(new_fulldumpdb_mib) - rows[full_idx][1],
        },
        "new_xml_sha256": sha256_bytes(text.encode("utf-8")),
    }
    return text, meta


def compute_auto_openwrt_mib(total_usable_mib: int, *, fixed_non_userdata_mib: int = F50PRO_FIXED_NON_USERDATA_MIB) -> int:
    """Auto OpenWrt rootfs size: 64 GB flash -> 12 GiB, 32 GB -> 8 GiB, smaller flash scales keeping >= 8 GiB userdata."""
    total = int(total_usable_mib)
    if total >= TOTAL_USABLE_64G_THRESHOLD_MIB:
        return DEFAULT_OPENWRT_MIB_64G
    if total >= TOTAL_USABLE_32G_THRESHOLD_MIB:
        return DEFAULT_OPENWRT_MIB_32G
    spare = total - int(fixed_non_userdata_mib) - MIN_USERDATA_DEFAULT_MIB
    scaled = (spare // 1024) * 1024
    return int(max(OPENWRT_MIN_MIB, min(DEFAULT_OPENWRT_MIB_32G, scaled)))


def resolve_openwrt_mib(openwrt_mib: int | str, total_usable_mib: int) -> int:
    """Validate an explicit size (presets or custom 2048..24576 MiB) or resolve 'auto' from total capacity."""
    if isinstance(openwrt_mib, str):
        raw = openwrt_mib.strip().lower()
        if raw == "auto":
            return compute_auto_openwrt_mib(total_usable_mib)
        try:
            openwrt_mib = int(raw.split()[0], 0)
        except (ValueError, IndexError) as exc:
            raise ValueError(f"Invalid OpenWrt size {openwrt_mib!r}; expected auto, 4096, 8192, 12288, 16384 or 2048..24576") from exc
    if isinstance(openwrt_mib, bool) or not isinstance(openwrt_mib, int) or openwrt_mib % 1024:
        raise ValueError(f"Invalid OpenWrt size {openwrt_mib!r}")
    if not (OPENWRT_MIN_MIB <= openwrt_mib <= OPENWRT_MAX_MIB):
        raise ValueError(f"OpenWrt size {openwrt_mib} MiB outside allowed range [{OPENWRT_MIN_MIB}, {OPENWRT_MAX_MIB}]")
    return int(openwrt_mib)


def compute_userdata_mib(
    parts_ordered: list[tuple[str, int]],
    new_super_mib: int,
    new_fulldumpdb_mib: int,
    total_usable_mib: int,
    *,
    min_userdata_mib: int = MIN_USERDATA_DEFAULT_MIB,
) -> int:
    """Return the userdata MiB left after resizing super/fulldumpdb; raise when it would fall below the minimum."""
    fixed = 0
    for name, size in parts_ordered:
        if name == "userdata":
            continue
        if name == "super":
            fixed += int(new_super_mib)
        elif name == "fulldumpdb":
            fixed += int(new_fulldumpdb_mib)
        else:
            if size == 0xFFFFFFFF:
                raise ValueError(f"Fill-to-end size on non-userdata partition {name!r}")
            fixed += int(size)
    userdata = int(total_usable_mib) - fixed
    if userdata < max(MIN_USERDATA_DEFAULT_MIB, int(min_userdata_mib)):
        raise ValueError(
            f"{STORAGE_GUARD_TOKEN}: userdata would be {userdata} MiB (< {min_userdata_mib} MiB minimum) with "
            f"super={new_super_mib} MiB, fulldumpdb={new_fulldumpdb_mib} MiB, total usable={total_usable_mib} MiB. "
            f"存储空间不足：按当前设置重规划后安卓 userdata 只剩 {userdata} MiB（最低 {min_userdata_mib} MiB），"
            "请选择更小的 OpenWrt 容量或保持现有布局。"
        )
    return userdata


def plan_storage_layout(
    parts_ordered: list[tuple[str, int]],
    total_usable_mib: int,
    *,
    openwrt_mib: int | str = "auto",
    super_mib: int = DEFAULT_DUAL_SUPER_MIB,
    min_userdata_mib: int = MIN_USERDATA_DEFAULT_MIB,
) -> dict[str, int]:
    """Resolve the balanced {super, fulldumpdb, userdata} MiB layout for one flash capacity."""
    fulldumpdb = resolve_openwrt_mib(openwrt_mib, int(total_usable_mib))
    userdata = compute_userdata_mib(parts_ordered, super_mib, fulldumpdb, total_usable_mib, min_userdata_mib=min_userdata_mib)
    return {"super": int(super_mib), "fulldumpdb": fulldumpdb, "userdata": userdata, "total_usable": int(total_usable_mib)}


def estimate_total_usable_mib(sizes_mb: dict[str, int] | list[tuple[str, int]]) -> int:
    """Total flash capacity (MiB) = sum of every GPT partition reported by FDL2 (including live userdata MB)."""
    items = list(sizes_mb.items()) if isinstance(sizes_mb, dict) else list(sizes_mb)
    if not any(n == "userdata" for n, _ in items):
        raise ValueError("Cannot estimate total capacity without a live userdata size")
    total = 0
    for name, size in items:
        if size == 0xFFFFFFFF or int(size) <= 0:
            raise ValueError(f"Partition {name!r} has no concrete size ({size!r}) for capacity estimate")
        total += int(size)
    return total


_SPD_TABLE_LINE_RE = re.compile(r"^\s*(\d+)\s+([A-Za-z0-9_.\-]+)\s+(\d+)\s*(KB|MB|GB)\s*$")


def parse_spd_partition_print(lines: list[str] | str) -> dict[str, int]:
    """Parse FDL2 partition print lines (``  83   userdata   52389MB``) into {name: MiB}; KB entries are skipped."""
    if isinstance(lines, str):
        lines = lines.splitlines()
    out: dict[str, int] = {}
    for line in lines:
        m = _SPD_TABLE_LINE_RE.match(line.strip("\r\n"))
        if not m:
            continue
        name, val, unit = m.group(2), int(m.group(3)), m.group(4)
        if unit == "KB":
            continue
        out[name] = val * 1024 if unit == "GB" else val
    return out


# ----------------------------------------------------------------------------------------------------------------------
# liblp v10.2 metadata (pure stdlib)
# ----------------------------------------------------------------------------------------------------------------------
def _cstr(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("ascii", "replace")


def _geometry_checksum_ok(raw_geo: bytes) -> bool:
    if len(raw_geo) < LP_GEOMETRY_STRUCT_SIZE:
        return False
    buf = bytearray(raw_geo[:LP_GEOMETRY_STRUCT_SIZE])
    stored = bytes(buf[8:40])
    buf[8:40] = b"\x00" * 32
    return hashlib.sha256(bytes(buf)).digest() == stored


def _build_geometry(metadata_max_size: int, metadata_slot_count: int, logical_block_size: int) -> bytes:
    buf = bytearray(LP_GEOMETRY_STRUCT_SIZE)
    struct.pack_into("<II", buf, 0, LP_GEOMETRY_MAGIC, LP_GEOMETRY_STRUCT_SIZE)
    struct.pack_into("<III", buf, 40, metadata_max_size, metadata_slot_count, logical_block_size)
    buf[8:40] = hashlib.sha256(bytes(buf)).digest()
    return bytes(buf)


def _parse_metadata_blob(blob: bytes, offset: int, metadata_max_size: int) -> dict[str, Any]:
    """Parse + checksum-verify one LpMetadataHeader + tables at ``offset`` inside ``blob``."""
    if offset + 256 > len(blob):
        raise ValueError(f"LP metadata slot at {offset} exceeds readable region")
    if struct.unpack_from("<I", blob, offset)[0] != LP_HEADER_MAGIC:
        raise ValueError(f"LP metadata header magic mismatch at offset {offset}")
    major, minor, header_size = struct.unpack_from("<HHI", blob, offset + 4)
    if major != 10 or header_size < 128 or header_size > 4096:
        raise ValueError(f"Unsupported LP metadata header v{major}.{minor} size={header_size} at {offset}")
    header = blob[offset : offset + header_size]
    tables_size = struct.unpack_from("<I", header, 44)[0]
    if header_size + tables_size > metadata_max_size or offset + header_size + tables_size > len(blob):
        raise ValueError(f"LP metadata tables ({tables_size} B) exceed metadata_max_size at {offset}")
    hz = bytearray(header)
    hz[12:44] = b"\x00" * 32
    if hashlib.sha256(bytes(hz)).digest() != header[12:44]:
        raise ValueError(f"LP metadata header checksum mismatch at offset {offset}")
    tables = blob[offset + header_size : offset + header_size + tables_size]
    if hashlib.sha256(tables).digest() != header[48:80]:
        raise ValueError(f"LP metadata tables checksum mismatch at offset {offset}")

    def _desc(off: int) -> tuple[int, int, int]:
        t_off, t_num, t_esz = struct.unpack_from("<III", header, off)
        if t_off + t_num * t_esz > len(tables):
            raise ValueError("LP metadata table descriptor out of bounds")
        return t_off, t_num, t_esz

    p_off, p_num, p_esz = _desc(80)
    e_off, e_num, e_esz = _desc(92)
    g_off, g_num, g_esz = _desc(104)
    b_off, b_num, b_esz = _desc(116)
    if p_esz < LP_PARTITION_STRUCT.size or e_esz < LP_EXTENT_STRUCT.size or g_esz < LP_GROUP_STRUCT.size or b_esz < LP_BLOCK_DEVICE_STRUCT.size:
        raise ValueError("LP metadata entry sizes smaller than v10 structs")
    partitions = []
    for i in range(p_num):
        name_b, attrs, first, num, grp = LP_PARTITION_STRUCT.unpack_from(tables, p_off + i * p_esz)
        if first + num > e_num:
            raise ValueError(f"LP partition #{i} extent range out of bounds")
        partitions.append({"name": _cstr(name_b), "attributes": attrs, "first_extent_index": first, "num_extents": num, "group_index": grp})
    extents = []
    for i in range(e_num):
        num_sectors, ttype, tdata, tsrc = LP_EXTENT_STRUCT.unpack_from(tables, e_off + i * e_esz)
        extents.append({"num_sectors": num_sectors, "target_type": ttype, "target_data": tdata, "target_source": tsrc})
    groups = []
    for i in range(g_num):
        name_b, flags, max_size = LP_GROUP_STRUCT.unpack_from(tables, g_off + i * g_esz)
        groups.append({"name": _cstr(name_b), "flags": flags, "maximum_size": max_size})
    block_devices = []
    for i in range(b_num):
        fls, align, align_off, size, name_b, flags = LP_BLOCK_DEVICE_STRUCT.unpack_from(tables, b_off + i * b_esz)
        block_devices.append(
            {"first_logical_sector": fls, "alignment": align, "alignment_offset": align_off, "size": size, "partition_name": _cstr(name_b), "flags": flags}
        )
    for p in partitions:
        if p["group_index"] >= len(groups):
            raise ValueError(f"LP partition {p['name']!r} references missing group")
    return {
        "header": bytes(header),
        "header_size": header_size,
        "major": major,
        "minor": minor,
        "flags": struct.unpack_from("<I", header, 128)[0] if header_size >= 132 else 0,
        "tables": bytes(tables),
        "blob": bytes(blob[offset : offset + header_size + tables_size]),
        "entry_sizes": {"partition": p_esz, "extent": e_esz, "group": g_esz, "block_device": b_esz},
        "partitions": partitions,
        "extents": extents,
        "groups": groups,
        "block_devices": block_devices,
    }


def read_lp_metadata(super_path: Path, *, slot: str | int = 0) -> dict[str, Any]:
    """Read and fully verify LP geometry (primary) + requested metadata slot (with backup slot fallback)."""
    if not super_path.is_file():
        raise FileNotFoundError(f"Missing super image: {super_path}")
    if isinstance(slot, bool):
        raise ValueError(f"Invalid LP metadata slot {slot!r}; expected 'a', 'b', or integer slot index")
    if slot == "a":
        slot_idx = 0
    elif slot == "b":
        slot_idx = 1
    elif isinstance(slot, int):
        slot_idx = slot
    else:
        raise ValueError(f"Invalid LP metadata slot {slot!r}; expected 'a', 'b', or integer slot index")
    with super_path.open("rb") as fh:
        head = fh.read(LP_METADATA_REGION_BYTES)
    file_size = super_path.stat().st_size
    raw_geo = head[LP_GEOMETRY_OFFSETS[0] : LP_GEOMETRY_OFFSETS[0] + LP_GEOMETRY_STRUCT_SIZE]
    if len(raw_geo) != LP_GEOMETRY_STRUCT_SIZE or struct.unpack_from("<I", raw_geo, 0)[0] != LP_GEOMETRY_MAGIC:
        raise ValueError("LP geometry magic 0x616c4467 missing at offset 4096 (not a liblp super image)")
    if struct.unpack_from("<I", raw_geo, 4)[0] != LP_GEOMETRY_STRUCT_SIZE or not _geometry_checksum_ok(raw_geo):
        raise ValueError("LP geometry SHA-256 checksum mismatch at offset 4096")
    metadata_max_size, slot_count, lbs = struct.unpack_from("<III", raw_geo, 40)
    if not (512 <= metadata_max_size <= 1 << 20) or metadata_max_size % LP_SECTOR_BYTES or not (1 <= slot_count <= 8) or lbs == 0:
        raise ValueError(f"Unsupported LP geometry max={metadata_max_size} slots={slot_count} block={lbs}")
    if not (0 <= slot_idx < slot_count):
        raise ValueError(f"Requested LP metadata slot index {slot_idx} out of range [0, {slot_count})")
    region_end = LP_PRIMARY_METADATA_OFFSET + 2 * slot_count * metadata_max_size
    if region_end > LP_METADATA_REGION_BYTES:
        raise ValueError(f"LP metadata region ({region_end} B) exceeds the 1 MiB header reservation")
    primary_off = LP_PRIMARY_METADATA_OFFSET + slot_idx * metadata_max_size
    backup_off = LP_PRIMARY_METADATA_OFFSET + (slot_count + slot_idx) * metadata_max_size
    from_backup = False
    try:
        meta = _parse_metadata_blob(head, primary_off, metadata_max_size)
    except ValueError as primary_err:
        try:
            meta = _parse_metadata_blob(head, backup_off, metadata_max_size)
            from_backup = True
        except ValueError:
            raise primary_err from None
    meta.update(
        {
            "metadata_max_size": metadata_max_size,
            "metadata_slot_count": slot_count,
            "logical_block_size": lbs,
            "file_size": file_size,
            "geometry": bytes(raw_geo),
            "metadata_slot_index": slot_idx,
            "metadata_from_backup": from_backup,
        }
    )
    if len(meta["block_devices"]) != 1 or meta["block_devices"][0]["partition_name"] != "super":
        raise ValueError(f"Expected exactly one LP block device named 'super', got {meta['block_devices']}")
    return meta


def _metadata_slot_offsets(metadata_max_size: int, slot_count: int) -> list[int]:
    base = LP_PRIMARY_METADATA_OFFSET
    primary = [base + i * metadata_max_size for i in range(slot_count)]
    backup = [base + (slot_count + i) * metadata_max_size for i in range(slot_count)]
    return primary + backup


def _slot_base(name: str) -> tuple[str, str] | None:
    if len(name) > 2 and name[-2:] in ("_a", "_b"):
        return name[:-2], name[-1]
    return None


def _linear_sectors(meta: dict[str, Any], part: dict[str, Any]) -> int:
    exts = meta["extents"][part["first_extent_index"] : part["first_extent_index"] + part["num_extents"]]
    return sum(int(e["num_sectors"]) for e in exts if e["target_type"] == LP_TARGET_TYPE_LINEAR)


def slot_layout_from_metadata(meta: dict[str, Any], source_slot: str) -> dict[str, Any]:
    """Return per-base linear sector usage of ``source_slot`` plus its 1 MiB-aligned single-slot footprint."""
    if source_slot not in ("a", "b"):
        raise ValueError(f"Invalid source slot {source_slot!r}")
    bases: dict[str, int] = {}
    for part in meta["partitions"]:
        sb = _slot_base(part["name"])
        if sb is None or sb[1] != source_slot:
            continue
        secs = _linear_sectors(meta, part)
        if secs > 0:
            bases[sb[0]] = secs
    aligned = sum(align_up(s, LP_ALIGN_SECTORS) for s in bases.values())
    return {
        "bases": bases,
        "single_slot_aligned_sectors": aligned,
        "single_slot_aligned_mib": (aligned * LP_SECTOR_BYTES) // MIB,
        "dual_min_mib": 1 + 2 * ((aligned * LP_SECTOR_BYTES) // MIB),
    }


def required_dual_super_mib(single_slot_aligned_mib: int, super_mib: int | None = None) -> tuple[int, list[str]]:
    """Pick the dual-slot super size: explicit (validated) or 4032 MiB, growing in 64 MiB steps when firmware needs it."""
    warnings: list[str] = []
    minimum = 1 + 2 * int(single_slot_aligned_mib)
    if super_mib is not None:
        if isinstance(super_mib, bool) or not isinstance(super_mib, int) or super_mib <= 0:
            raise ValueError(f"Invalid --super-mib {super_mib!r}")
        if super_mib < minimum:
            raise ValueError(
                f"Requested super {super_mib} MiB cannot hold two {single_slot_aligned_mib} MiB Android slots (need >= {minimum} MiB)"
            )
        target = int(super_mib)
    else:
        target = DEFAULT_DUAL_SUPER_MIB
        if minimum + SUPER_HEADROOM_MIB > target:
            target = align_up(minimum + SUPER_HEADROOM_MIB, SUPER_GROWTH_STEP_MIB)
    if target >= FDL2_32BIT_LIMIT_MIB:
        warnings.append(
            f"super {target} MiB >= 4 GiB: 32-bit FDL2 transfer lengths may overflow on some host tools / 超过 4 GiB，部分 FDL2 32 位传输可能失败"
        )
    return target, warnings


def _build_metadata_blob(
    src_header: bytes,
    entry_sizes: dict[str, int],
    partitions: list[dict[str, Any]],
    extents: list[dict[str, Any]],
    groups: list[dict[str, Any]],
    block_devices: list[dict[str, Any]],
) -> bytes:
    def _pad(raw: bytes, size: int) -> bytes:
        return raw + b"\x00" * (size - len(raw))

    p_tbl = b"".join(
        _pad(
            LP_PARTITION_STRUCT.pack(
                p["name"].encode("ascii"), p["attributes"], p["first_extent_index"], p["num_extents"], p["group_index"]
            ),
            entry_sizes["partition"],
        )
        for p in partitions
    )
    e_tbl = b"".join(
        _pad(LP_EXTENT_STRUCT.pack(e["num_sectors"], e["target_type"], e["target_data"], e["target_source"]), entry_sizes["extent"])
        for e in extents
    )
    g_tbl = b"".join(
        _pad(LP_GROUP_STRUCT.pack(g["name"].encode("ascii"), g["flags"], g["maximum_size"]), entry_sizes["group"]) for g in groups
    )
    b_tbl = b"".join(
        _pad(
            LP_BLOCK_DEVICE_STRUCT.pack(
                b["first_logical_sector"], b["alignment"], b["alignment_offset"], b["size"], b["partition_name"].encode("ascii"), b["flags"]
            ),
            entry_sizes["block_device"],
        )
        for b in block_devices
    )
    for p in partitions:
        if len(p["name"].encode("ascii")) > 35:
            raise ValueError(f"LP partition name too long: {p['name']!r}")
    tables = p_tbl + e_tbl + g_tbl + b_tbl
    header = bytearray(src_header)
    struct.pack_into("<I", header, 44, len(tables))
    struct.pack_into("<III", header, 80, 0, len(partitions), entry_sizes["partition"])
    struct.pack_into("<III", header, 92, len(p_tbl), len(extents), entry_sizes["extent"])
    struct.pack_into("<III", header, 104, len(p_tbl) + len(e_tbl), len(groups), entry_sizes["group"])
    struct.pack_into("<III", header, 116, len(p_tbl) + len(e_tbl) + len(g_tbl), len(block_devices), entry_sizes["block_device"])
    header[12:44] = b"\x00" * 32
    header[48:80] = hashlib.sha256(tables).digest()
    header[12:44] = hashlib.sha256(bytes(header)).digest()
    return bytes(header) + tables


@contextmanager
def _super_writer(path: Path | None, digest: Any):
    """Stream identical bytes to disk or an independent digest of the expected image."""
    if path is None:
        yield digest.update
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".partial-{secrets.token_hex(8)}")
    try:
        with tmp.open("xb") as f:
            yield f.write
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def _write_zeros(write: Callable, count: int) -> None:
    zero = b"\x00" * min(COPY_CHUNK_BYTES, max(count, 0))
    while count > 0:
        take = min(count, len(zero))
        write(zero[:take])
        pulse_heartbeat()
        count -= take


def build_dual_slot_super_image(
    src_super_path: Path,
    dst_super_path: Path | None,
    *,
    source_slot: str,
    target_super_mib: int,
    factory: bool = False,
) -> dict[str, Any]:
    """Build the F50 dual-slot layout, or the source slot alone for factory capacity.

    A None destination calculates the padded partition digest without storing another copy.
    """
    if source_slot not in ("a", "b"):
        raise ValueError(f"Invalid source_slot {source_slot!r}; expected 'a' or 'b'")
    if isinstance(target_super_mib, bool) or not isinstance(target_super_mib, int) or target_super_mib <= 1:
        raise ValueError(f"Invalid target_super_mib {target_super_mib!r}")
    if dst_super_path is not None and (is_link_or_reparse(dst_super_path) or is_link_or_reparse(dst_super_path.parent)):
        raise ValueError(f"Refusing symlink/reparse super output path: {dst_super_path}")
    meta = read_lp_metadata(src_super_path, slot=source_slot)
    if meta["logical_block_size"] % LP_SECTOR_BYTES:
        raise ValueError("LP logical_block_size is not a multiple of 512")
    other = opposite_slot(source_slot)
    target_bytes = target_super_mib * MIB
    partitions = meta["partitions"]
    by_name = {p["name"]: p for p in partitions}
    for req in ("system", "vendor"):
        p = by_name.get(f"{req}_{source_slot}")
        if p is None or _linear_sectors(meta, p) <= 0:
            raise ValueError(f"Source super slot _{source_slot} has no data for {req}_{source_slot}; refusing to build")

    src_bases: dict[str, dict[str, Any]] = {}
    for p in partitions:
        sb = _slot_base(p["name"])
        if sb is None:
            if _linear_sectors(meta, p) > 0:
                raise ValueError(f"Unsupported non-slot logical partition with data: {p['name']!r}")
            continue
        if sb[1] == source_slot and p["num_extents"] > 0:
            src_bases[sb[0]] = p

    # Ensure every copied base has an opposite-slot entry; create missing ones mirroring the source entry.
    new_parts = [dict(p) for p in partitions]
    names = {p["name"] for p in new_parts}
    groups = [dict(g) for g in meta["groups"]]
    for base, sp in src_bases.items():
        twin = f"{base}_{other}"
        if twin in names:
            continue
        src_group = groups[sp["group_index"]]["name"]
        twin_group_name = src_group[:-2] + f"_{other}" if src_group.endswith(f"_{source_slot}") else src_group
        gidx = next((i for i, g in enumerate(groups) if g["name"] == twin_group_name), sp["group_index"])
        new_parts.append({"name": twin, "attributes": sp["attributes"], "first_extent_index": 0, "num_extents": 0, "group_index": gidx})
        names.add(twin)

    # Allocate: header region [0, 2048) sectors, then all *_a, then all *_b (table order, each start 1 MiB aligned).
    cursor = LP_ALIGN_SECTORS
    placement: dict[str, list[dict[str, Any]]] = {}
    copies: dict[str, list[tuple[str, int, int, int]]] = {"a": [], "b": []}
    for slot in ((source_slot,) if factory else ("a", "b")):
        for p in new_parts:
            sb = _slot_base(p["name"])
            if sb is None or sb[1] != slot or sb[0] not in src_bases:
                continue
            src_p = src_bases[sb[0]]
            cursor = align_up(cursor, LP_ALIGN_SECTORS)
            new_exts: list[dict[str, Any]] = []
            for e in meta["extents"][src_p["first_extent_index"] : src_p["first_extent_index"] + src_p["num_extents"]]:
                if e["target_type"] == LP_TARGET_TYPE_LINEAR:
                    if e["target_source"] != 0:
                        raise ValueError(f"Unsupported multi-block-device extent in {src_p['name']!r}")
                    new_exts.append({"num_sectors": e["num_sectors"], "target_type": LP_TARGET_TYPE_LINEAR, "target_data": cursor, "target_source": 0})
                    copies[slot].append((sb[0], e["target_data"] * LP_SECTOR_BYTES, e["num_sectors"] * LP_SECTOR_BYTES, cursor * LP_SECTOR_BYTES))
                    cursor += e["num_sectors"]
                elif e["target_type"] == LP_TARGET_TYPE_ZERO:
                    new_exts.append({"num_sectors": e["num_sectors"], "target_type": LP_TARGET_TYPE_ZERO, "target_data": 0, "target_source": 0})
                else:
                    raise ValueError(f"Unsupported LP extent target_type {e['target_type']} in {src_p['name']!r}")
            placement[p["name"]] = new_exts
    used_end_sector = cursor
    used_end_bytes = used_end_sector * LP_SECTOR_BYTES
    image_bytes = align_up(used_end_bytes, MIB)
    if image_bytes > target_bytes:
        raise ValueError(
            f"Dual-slot super needs {image_bytes // MIB} MiB but target_super_mib={target_super_mib}; raise --super-mib"
        )

    # Rebuild extent table in partition-table order; partitions without placement get 0 extents.
    out_extents: list[dict[str, Any]] = []
    for p in new_parts:
        exts = placement.get(p["name"], [])
        p["first_extent_index"] = len(out_extents)
        p["num_extents"] = len(exts)
        out_extents.extend(exts)
    group_max = (target_super_mib - GROUP_RESERVE_MIB) * MIB
    for g in groups:
        if g["name"][-2:] in ("_a", "_b") and g["maximum_size"]:
            g["maximum_size"] = group_max
    for slot in ("a", "b"):
        used = sum(
            sum(e["num_sectors"] for e in placement.get(p["name"], []) if e["target_type"] == LP_TARGET_TYPE_LINEAR) * LP_SECTOR_BYTES
            for p in new_parts
            if (_slot_base(p["name"]) or ("", ""))[1] == slot
        )
        if used > group_max:
            raise ValueError(f"Slot _{slot} data ({used} B) exceeds group maximum ({group_max} B)")
    bdev = dict(meta["block_devices"][0])
    bdev.update({"first_logical_sector": LP_ALIGN_SECTORS, "alignment": MIB, "alignment_offset": 0, "size": target_bytes})
    blob = _build_metadata_blob(meta["header"], meta["entry_sizes"], new_parts, out_extents, groups, [bdev])
    if len(blob) > meta["metadata_max_size"]:
        raise ValueError(f"New LP metadata ({len(blob)} B) exceeds metadata_max_size {meta['metadata_max_size']}")
    geometry = _build_geometry(meta["metadata_max_size"], meta["metadata_slot_count"], meta["logical_block_size"])
    slot_offsets = _metadata_slot_offsets(meta["metadata_max_size"], meta["metadata_slot_count"])

    digest = hashlib.sha256()
    base_hashes: dict[str, dict[str, Any]] = {}
    with src_super_path.open("rb") as src, _super_writer(dst_super_path, digest) as write:
        header = bytearray(LP_METADATA_REGION_BYTES)
        for g_off in LP_GEOMETRY_OFFSETS:
            header[g_off : g_off + len(geometry)] = geometry
        for off in slot_offsets:
            header[off : off + len(blob)] = blob
        write(bytes(header))
        pos = LP_METADATA_REGION_BYTES
        for slot in ("a", "b"):
            for base, src_off, length, dst_off in sorted(copies[slot], key=lambda c: c[3]):
                if dst_off < pos:
                    raise ValueError("Internal error: overlapping super placement")
                _write_zeros(write, dst_off - pos)
                pos = dst_off
                h = hashlib.sha256()
                src.seek(src_off)
                remaining = length
                while remaining > 0:
                    chunk = src.read(min(COPY_CHUNK_BYTES, remaining))
                    if not chunk:
                        raise ValueError(f"Source super truncated while copying {base}_{source_slot}")
                    pulse_heartbeat()
                    write(chunk)
                    h.update(chunk)
                    remaining -= len(chunk)
                pos += length
                rec = base_hashes.setdefault(base, {"bytes": 0, "sha256": {}, "start_sector": {}})
                rec["bytes_" + slot] = rec.get("bytes_" + slot, 0) + length
                rec["sha256"].setdefault(slot, []).append(h.hexdigest())
                rec["start_sector"].setdefault(slot, dst_off // LP_SECTOR_BYTES)
        _write_zeros(write, (image_bytes if dst_super_path is not None else target_bytes) - pos)

    partitions_report: dict[str, Any] = {}
    for base, rec in sorted(base_hashes.items()):
        if factory:
            partitions_report[base] = {"bytes": rec["bytes_" + source_slot], "extent_sha256": rec["sha256"][source_slot]}
            continue
        if rec["sha256"].get("a") != rec["sha256"].get("b") or rec.get("bytes_a") != rec.get("bytes_b"):
            raise ValueError(f"Internal error: {base}_a and {base}_b copies differ while streaming")
        partitions_report[base] = {
            "bytes": int(rec["bytes_a"]),
            "extent_sha256": rec["sha256"]["a"],
            "a_start_sector": rec["start_sector"]["a"],
            "b_start_sector": rec["start_sector"]["b"],
        }
    layout = slot_layout_from_metadata(meta, source_slot)
    return {
        "source_slot": source_slot,
        "target_super_mib": target_super_mib,
        "target_super_bytes": target_bytes,
        "image_bytes": image_bytes,
        "used_end_bytes": used_end_bytes,
        "single_slot_aligned_mib": layout["single_slot_aligned_mib"],
        "metadata_sha256": sha256_bytes(blob),
        "metadata_slots_written": len(slot_offsets),
        "copy_chunk_bytes": COPY_CHUNK_BYTES,
        "partitions": partitions_report,
        "output": str(dst_super_path) if dst_super_path is not None else None,
        "expected_sha256": digest.hexdigest() if dst_super_path is None else None,
    }


def _hash_extents(fh: Any, extents: list[dict[str, Any]]) -> tuple[str, int]:
    h = hashlib.sha256()
    total = 0
    for e in extents:
        if e["target_type"] != LP_TARGET_TYPE_LINEAR:
            continue
        fh.seek(e["target_data"] * LP_SECTOR_BYTES)
        remaining = e["num_sectors"] * LP_SECTOR_BYTES
        while remaining > 0:
            chunk = fh.read(min(COPY_CHUNK_BYTES, remaining))
            if not chunk:
                raise ValueError("super image truncated inside a logical partition extent")
            h.update(chunk)
            remaining -= len(chunk)
            total += len(chunk)
    return h.hexdigest(), total


def verify_dual_slot_super_image(super_path: Path, expected_target_mib: int) -> dict[str, Any]:
    """Verify geometry (x2), all metadata slots, zero overlap, both bootable slots and byte-identical _a/_b copies."""
    file_size = super_path.stat().st_size
    with super_path.open("rb") as fh:
        head = fh.read(LP_METADATA_REGION_BYTES)
    geos = [head[o : o + LP_GEOMETRY_STRUCT_SIZE] for o in LP_GEOMETRY_OFFSETS]
    for idx, g in enumerate(geos):
        if len(g) != LP_GEOMETRY_STRUCT_SIZE or struct.unpack_from("<I", g, 0)[0] != LP_GEOMETRY_MAGIC or not _geometry_checksum_ok(g):
            raise ValueError(f"LP geometry #{idx} at {LP_GEOMETRY_OFFSETS[idx]} invalid")
    if geos[0] != geos[1]:
        raise ValueError("Primary and backup LP geometry differ")
    max_size, slot_count, _lbs = struct.unpack_from("<III", geos[0], 40)
    offsets = _metadata_slot_offsets(max_size, slot_count)
    if offsets[-1] + max_size > LP_METADATA_REGION_BYTES:
        raise ValueError("LP metadata slots exceed the 1 MiB header region")
    metas = [_parse_metadata_blob(head, off, max_size) for off in offsets]
    if any(m["blob"] != metas[0]["blob"] for m in metas[1:]):
        raise ValueError("LP metadata slots are not identical")
    meta = metas[0]
    meta["extents_all"] = meta["extents"]
    bdev = meta["block_devices"][0]
    expected_bytes = int(expected_target_mib) * MIB
    if bdev["size"] != expected_bytes or bdev["first_logical_sector"] != LP_ALIGN_SECTORS or bdev["partition_name"] != "super":
        raise ValueError(f"LP block device mismatch: {bdev} (expected size {expected_bytes})")

    spans: list[tuple[int, int, str]] = []
    per_slot: dict[str, dict[str, list[dict[str, Any]]]] = {"a": {}, "b": {}}
    for p in meta["partitions"]:
        exts = meta["extents"][p["first_extent_index"] : p["first_extent_index"] + p["num_extents"]]
        for e in exts:
            if e["target_type"] == LP_TARGET_TYPE_LINEAR:
                spans.append((e["target_data"], e["target_data"] + e["num_sectors"], p["name"]))
        sb = _slot_base(p["name"])
        if sb is not None and exts:
            per_slot[sb[1]][sb[0]] = exts
    spans.sort()
    for (s0, e0, n0), (s1, _e1, n1) in zip(spans, spans[1:]):
        if s1 < e0:
            raise ValueError(f"Overlapping LP extents: {n0} and {n1}")
    if spans and spans[0][0] < LP_ALIGN_SECTORS:
        raise ValueError("LP extent overlaps the 1 MiB metadata region")
    max_end = max((e for _s, e, _n in spans), default=LP_ALIGN_SECTORS) * LP_SECTOR_BYTES
    if file_size < max_end:
        raise ValueError(f"super image ({file_size} B) does not cover last extent end ({max_end} B)")
    if file_size > expected_bytes:
        raise ValueError(f"super image ({file_size} B) larger than target partition ({expected_bytes} B)")

    slots_info = inspect_super_slots(super_path)
    if slots_info.get("bootable_slots") != ["a", "b"]:
        raise ValueError(f"inspect_super_slots reports bootable_slots={slots_info.get('bootable_slots')} (expected ['a', 'b'])")
    bases = sorted(set(per_slot["a"]) | set(per_slot["b"]))
    compared: dict[str, Any] = {}
    with super_path.open("rb") as fh:
        for base in bases:
            ea, eb = per_slot["a"].get(base), per_slot["b"].get(base)
            if not ea or not eb:
                raise ValueError(f"Logical partition {base} present in only one slot")
            sha_a, sz_a = _hash_extents(fh, ea)
            sha_b, sz_b = _hash_extents(fh, eb)
            if sz_a != sz_b or sz_a <= 0:
                raise ValueError(f"Size mismatch {base}_a={sz_a} vs {base}_b={sz_b}")
            if sha_a != sha_b:
                raise ValueError(f"Content mismatch between {base}_a and {base}_b")
            compared[base] = {"bytes": sz_a, "sha256": sha_a}
    return {
        "checks_passed": True,
        "file_bytes": file_size,
        "target_super_mib": int(expected_target_mib),
        "geometry_valid": 2,
        "metadata_slots_valid": len(metas),
        "extent_count": len(spans),
        "overlaps": 0,
        "bootable_slots": ["a", "b"],
        "bases": compared,
        "metadata_sha256": sha256_bytes(meta["blob"]),
    }


# ----------------------------------------------------------------------------------------------------------------------
# Source slot / idempotency detection
# ----------------------------------------------------------------------------------------------------------------------
def _trustos_ok(path: Path) -> bool:
    if not path.is_file() or path.stat().st_size < 0x200:
        return False
    with path.open("rb") as fh:
        return fh.read(4) == b"DHTB"


def detect_source_android_slot(backup_dir: Path, live_slots: dict[str, Any] | None = None) -> dict[str, Any]:
    """Find the slot holding a complete Android (super data + valid boot/vendor_boot/init_boot + trustos), misc-independent."""
    super_slots = inspect_super_slots(backup_dir / "super")
    misc_suffix: str | None = None
    try:
        misc_suffix = str(parse_boot_control((backup_dir / "misc").read_bytes()).get("suffix") or "") or None
    except Exception:
        misc_suffix = None
    per_slot: dict[str, Any] = {}
    candidates: list[str] = []
    for slot in ("a", "b"):
        probe = _probe_slot_os(backup_dir, slot)
        super_ok = bool(((super_slots.get("slots") or {}).get(slot) or {}).get("bootable"))
        tos_ok = _trustos_ok(backup_dir / f"trustos_{slot}")
        live_ok = True
        if isinstance(live_slots, dict) and isinstance(live_slots.get(slot), dict) and live_slots[slot].get("bootable") is False:
            live_ok = False
        stock = not bool((probe.get("ib_info") or {}).get("already_magisk"))
        per_slot[slot] = {
            "super_bootable": super_ok,
            "valid_android_boot": bool(probe.get("is_valid_android")),
            "openwrt_kernel": bool(probe.get("is_openwrt_kernel")),
            "trustos_valid": tos_ok,
            "stock_init_boot": stock,
            "live_ok": live_ok,
            "incremental": (probe.get("ib_info") or {}).get("incremental"),
        }
        if super_ok and probe.get("is_valid_android") and tos_ok and live_ok:
            candidates.append(slot)
    if not candidates:
        raise ValueError(
            "No slot holds a complete Android (super system/vendor data + MU3356 boot/vendor_boot/init_boot + trustos); "
            f"per-slot evidence={per_slot}. 未找到同时具备 super 数据与有效安卓启动镜像的槽位，拒绝重规划。"
        )
    if len(candidates) == 1:
        chosen, reason = candidates[0], "only_complete_android_slot"
    elif misc_suffix in ("_a", "_b") and misc_suffix[1] in candidates:
        chosen, reason = misc_suffix[1], "both_complete_prefer_active_misc_slot"
    else:
        stock = [s for s in candidates if per_slot[s]["stock_init_boot"]]
        if len(stock) == 1:
            chosen, reason = stock[0], "both_complete_prefer_stock_init_boot"
        else:
            chosen, reason = "a", "both_complete_default_a"
    return {
        "source_slot": chosen,
        "candidates": candidates,
        "reason": reason,
        "misc_suffix": misc_suffix,
        "misc_points_to_unbootable_slot": bool(misc_suffix in ("_a", "_b") and misc_suffix[1] not in candidates),
        "per_slot": per_slot,
        "super_bootable_slots": list(super_slots.get("bootable_slots") or []),
    }

def _canonical_sha256(obj: Any) -> str:
    return sha256_bytes(json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))


def _assert_safe_dir(path: Path, label: str) -> None:
    if has_link_or_reparse_in_ancestry(path, check_fn=is_link_or_reparse):
        raise ValueError(f"Refusing symlink/junction/reparse {label}: {path}")


# Only this profile both installs OpenWrt and already permits changes to Android.
PROFILE = "3-dual-full"
FACTORY_SUPER_MIB = 3088
GIB_MIB = 1024
CONFIRM_TEXT = "清空安卓数据"
WARNING = "安卓将恢复出厂，应用和数据全部清空。本工具的备份不包含这些数据，请先另行备份。"
NEXT_STEP = "未发送重启。保持下载模式和 USB 连接，保留原工作目录与备份，重新预览并确认同一计划后续跑。"
READ_WINDOW = 128 * MIB
USERDATA_HEAD = 4 * MIB
# Writing partitions changes parts of the protected area by itself (measured on MU3356, FDL2 unchanged throughout):
# the boot log grows, FDL2 keeps its record of the flash run in two miscdata sectors, and behind the stored values
# (0xf60600 B) a read of the factory NV returns whatever FDL2 last held in RAM.
BOOT_LOG_PARTITION = "uboot_log"
MISCDATA_FLASH_RECORDS = ((0x2800, 0x2A00), (0x82000, 0x82200))
FACTORY_NV_COMPARED = 8 * MIB
PARTIAL_DIGEST = "#compared"
ERASE_EDGE = 64 * MIB
ALLOWED_TAIL = frozenset((*SHIFTED_VOLATILE_PARTITIONS, "fulldumpdb",
                          *(f"{base}_{slot}" for base in SHIFTED_VBMETA_BASES for slot in ("a", "b")),
                          *(f"{base}_{slot}" for base in ("avbmeta_rs", "common_rs1", "common_rs2", "common_rs3")
                            for slot in ("a", "b")), "reserve1", "reserve2"))


def size_arg(value: Any) -> str:
    if type(value) in (str, int) and re.fullmatch(r"keep|stock|[2-9]|1[0-9]|2[0-4]", str(value)):
        return str(value)
    raise ValueError("请选择保持当前大小 (keep)、2～24 整数 GiB 或恢复原厂布局 (stock)")


def request(args: Any) -> str:
    size = size_arg(getattr(args, "openwrt_size", "keep"))
    if size != "keep" and args.profile != PROFILE:
        raise ValueError("仅方案 3 支持调整 OpenWrt 分区，方案 2 保持原厂安卓不变")
    return size


def preview_rows(rows: list[tuple[str, int]], total: int, size: str, target_super: int) -> list[dict]:
    """Use physical MiB from FDL2, not advertised GB. Offsets are relative to the first entry."""
    _validate_table_shape(rows)
    size = size_arg(size)
    old = dict(rows)
    target = old["fulldumpdb"] if size == "keep" else GIB_MIB * (2 if size == "stock" else int(size))
    before_user = total - sum(v for n, v in rows if n != "userdata")
    if before_user <= 0:
        raise ValueError("设备容量与分区表不符")
    if size == "keep" or (old["fulldumpdb"] == target and size != "stock"):
        target_super = old["super"]
    after_user = before_user
    if (target_super, target) != (old["super"], old["fulldumpdb"]):
        after_user = compute_userdata_mib(rows, target_super, target, total, min_userdata_mib=MIN_USERDATA_DEFAULT_MIB)
    after = {"super": target_super, "fulldumpdb": target, "userdata": after_user}
    result = []
    start = new_start = 0
    for i, (name, old_mib) in enumerate(rows, 1):
        before = before_user if name == "userdata" else old_mib
        new = after.get(name, before)
        result.append(dict(index=i, partition=name, before_mib=before, after_mib=new,
                           start_mib=start, new_start_mib=new_start, moves=start != new_start))
        start += before
        new_start += new
    return result


def _checked_capacity(rows: list[tuple[str, int]], printed: dict[str, int]) -> int:
    if list(printed) != [name for name, _ in rows] or not all(
        type(printed[name]) is int and printed[name] > 0 and (name == "userdata" or printed[name] == mib)
        for name, mib in rows
    ):
        raise ValueError("实测容量、顺序或分区大小与分区表不一致")
    return estimate_total_usable_mib(printed)


def _capacity_from_backup(backup: Path, rows: list[tuple[str, int]]) -> int:
    # Logs of other runs can contain other devices. Only use a complete print from this backup.
    for name in ("spd_dump_backup.log", "spd_dump_session.log"):
        log = backup / name
        if not log.is_file() or is_link_or_reparse(log):
            continue
        table = {}
        for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
            parsed = parse_spd_partition_print([line])
            if not parsed:
                continue
            if rows[0][0] in parsed:
                table = {}
            if any(p in table for p in parsed):
                raise ValueError("容量记录中存在重复分区")
            table.update(parsed)
            if "userdata" in parsed and all(k in table for k, _ in rows):
                return _checked_capacity(rows, table)
    raise ValueError("缺少本次备份的实测容量，不能按标称容量估算。请重新做完整备份。")


def _verify_backup(path: Path) -> dict:
    status = verify_backup_dir(path, require_complete_table=True, require_existing_manifest=True)
    if not status["checks_passed"]:
        raise ValueError("完整备份校验失败")
    return status


def plan_repartition(backup_dir: Path, out_dir: Path, *, size: str, profile: str = PROFILE) -> dict[str, Any]:
    """Read-only plan. Approval binds the original table, actual capacity, backup and unit."""
    size = size_arg(size)
    if profile != PROFILE:
        raise ValueError("仅方案 3 支持调整分区")
    _verify_backup(backup_dir)
    xml = backup_dir / "partition_list.xml"
    rows = _read_partition_rows(xml)
    pos, _, _ = _validate_table_shape(rows)
    current = dict(rows)
    full = current["fulldumpdb"] if size == "keep" else (2 if size == "stock" else int(size)) * GIB_MIB
    stock = size in ("stock", "2")
    noop = full == current["fulldumpdb"] and (size != "stock" or current["super"] == FACTORY_SUPER_MIB)
    if noop:
        # Keep is the default, including legacy backups without a capacity log.
        return dict(status="already_repartitioned", device_mutated=False, userdata_will_be_erased=False,
                    target_openwrt_mib=full, target_super_mib=current["super"], size=size,
                    summary_zh="保持当前分区大小，不改分区表，不清空安卓数据。")
    if ALLOWED_TAIL.intersection(name for name, _ in rows[:pos]):
        raise ValueError("待重建分区出现在 super 之前，停止调整")
    if set(current) - {k for k, _ in rows[:pos+1]} - ALLOWED_TAIL:
        raise ValueError("super 后存在未识别的分区，停止调整")
    total = _capacity_from_backup(backup_dir, rows)
    hw = inspect_backup_dir(backup_dir)
    identity = hw["device_identity"]
    if not hw["supported"] or "MU3356" not in hw["device_family"] or identity["identity_strength"] != "strong":
        raise ValueError("必须是已核实设备身份的 MU3356 完整备份")
    source = detect_source_android_slot(backup_dir)["source_slot"]
    if hw["android_slot"] != source:
        raise ValueError("当前安卓槽位证据不一致，拒绝调整分区")
    layout = slot_layout_from_metadata(read_lp_metadata(backup_dir / "super", slot=source), source)
    single = layout["single_slot_aligned_mib"]
    chosen = FACTORY_SUPER_MIB if stock else required_dual_super_mib(single)[0]
    if single + GROUP_RESERVE_MIB > chosen or chosen >= FDL2_32BIT_LIMIT_MIB:
        raise ValueError("super 无法容纳当前安卓内容或超出 FDL2 单次传输上限")
    table = preview_rows(rows, total, size, chosen)
    _, diff = build_repartition_xml(xml, chosen, full)
    plan = dict(schema=PLAN_SCHEMA, size=size, profile=profile, status="needs_repartition",
                source_android_slot=source, target_android_slot=source, factory=stock,
                backup_sha256sums_sha256=sha256_file(backup_dir / "SHA256SUMS.txt"),
                unit_identity_sha256=identity["unit_identity_sha256"], original_xml_sha256=sha256_file(xml),
                new_xml_sha256=diff["new_xml_sha256"], target_openwrt_mib=full, target_super_mib=chosen,
                partition_table=table, layout_diff=diff, total_usable_mib=total, userdata_estimated=False,
                new_userdata_mib=table[-1]["after_mib"], min_userdata_mib=MIN_USERDATA_DEFAULT_MIB,
                sacred_prefix_verified=True, userdata_will_be_erased=True, device_mutated=False)
    plan["plan_sha256"] = _canonical_sha256(plan)
    plan["summary_zh"] = (
        f"super {current['super']} → {chosen} MiB，OpenWrt {current['fulldumpdb']} → {full} MiB，"
        f"安卓剩余 {plan['new_userdata_mib']} MiB。{WARNING}"
    )
    return plan


def require_approval(args: Any, plan: dict) -> None:
    if (request(args) != plan["size"] or getattr(args, "accept_android_reset", None) is not True
            or getattr(args, "confirm_android_reset", "") != CONFIRM_TEXT
            or not plan.get("plan_sha256") or getattr(args, "expected_repartition_plan_sha256", None) != plan["plan_sha256"]):
        raise ValueError(WARNING + "请单独勾选、输入“清空安卓数据”并核对最新分区预览摘要。")


def _seq_cmd(sess: Any, args: list[object], *, timeout: int) -> None:
    """Send an FDL2 command without a known success marker, then fence it with ``path`` ('save dir is')."""
    sess.send_line(args)
    sess.cmd(["path", str(sess.work_dir)], "save dir is", errs=_SPD_ERR_MARKERS, timeout=timeout)


def _read_live(sess: Any, part: str, size: int, tag: str) -> bytes:
    fname = f"_rp_{part}_{tag}.bin"
    data = sess.read_part(part, size, fname)
    sess.safe_unlink(fname)
    if len(data) != size:
        raise RuntimeError(f"Readback of {part} returned {len(data)} B (expected {size} B)")
    return data


def _verify_identity(sess: Any, backup_dir: Path, tag: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in IDENTITY_VERIFY_PARTITIONS:
        bak = backup_dir / part
        if not bak.is_file():
            raise RuntimeError(f"Backup missing identity partition {part}")
        exp, vmask = hash_identity_partition_bytes(part, bak.read_bytes(), auto_detect=True)
        live, _ = hash_identity_partition_bytes(
            part, _read_live(sess, part, bak.stat().st_size, tag), volatile_mask=vmask, auto_detect=False
        )
        if live != exp:
            raise RuntimeError(
                f"Live {part} SHA-256 differs from backup ({tag}); connected unit is not the backup source or identity data changed"
            )
        out[part] = live
    return out


_active_session: ContextVar[Any] = ContextVar("confirmed_partition_session", default=None)
_permit: ContextVar[tuple | None] = ContextVar("confirmed_partition_command", default=None)


def authorized_command(sess: Any, args: list[object]) -> bool:
    return _active_session.get() is sess and _permit.get() == (id(sess), tuple(args))


def _copy_exact(source: Path, target: Path) -> None:
    # Do not hard-link generated backups to the only preimage.
    with source.open("rb") as src, target.open("xb") as dst:
        shutil.copyfileobj(src, dst, COPY_CHUNK_BYTES)


def _save_original(backup: Path, run: Path, plan: dict) -> None:
    original = run / "pre_partition_table.xml"
    if is_link_or_reparse(original):
        raise ValueError("原分区表备份不能是链接")
    if not original.exists():
        with original.open("xb") as f:
            f.write((backup / "partition_list.xml").read_bytes())
            f.flush()
            os.fsync(f.fileno())
    if sha256_file(original) != plan["original_xml_sha256"]:
        raise ValueError("独立保存的原始分区表不一致，请勿覆盖旧工作目录")


def _make_super(backup: Path, target: Path, plan: dict) -> None:
    cap = plan["target_super_mib"]
    source = plan["source_android_slot"]
    result = build_dual_slot_super_image(backup / "super", target, source_slot=source,
                                         target_super_mib=cap, factory=plan["factory"])
    # Pad to the physical partition, including its unused tail. This enables
    # full SHA-256 readback and leaves the audit branch's backup checks intact.
    with target.open("r+b") as f:
        f.truncate(cap * MIB)
    if not plan["factory"]:
        verify_dual_slot_super_image(target, cap)
    else:
        if inspect_super_slots(target)["bootable_slots"] != [source]:
            raise ValueError("原厂大小的 super 未能保留有效安卓槽")
        meta = read_lp_metadata(target, slot=source)
        if meta["block_devices"][0]["size"] != cap * MIB:
            raise ValueError("原厂 super 容量不符")
        with target.open("rb") as f:
            for p in meta["partitions"]:
                sb = _slot_base(p["name"])
                if not sb or sb[1] != source or sb[0] not in result["partitions"]:
                    continue
                exts = meta["extents"][p["first_extent_index"]:p["first_extent_index"] + p["num_extents"]]
                hashes = [_hash_extents(f, [e])[0] for e in exts if e["target_type"] == LP_TARGET_TYPE_LINEAR]
                if hashes != result["partitions"][sb[0]]["extent_sha256"]:
                    raise ValueError("原厂 super 逻辑分区校验失败")


def _after_source(backup: Path, name: str, plan: dict) -> Path:
    base = name[:-2]
    if not plan["factory"] and base in SHIFTED_VBMETA_BASES and name[-2:] in ("_a", "_b"):
        return backup / (base + "_" + plan["source_android_slot"])
    return backup / name


def prepared_path(out_dir: Path, plan: dict) -> Path:
    return out_dir / RUN_DIR_NAME / ("prepared-" + plan["plan_sha256"][:16])


def _verify_cached_payloads(backup: Path, dst: Path, plan: dict) -> None:
    """A self-consistent cached manifest is insufficient evidence of provenance."""
    original = _parse_sha256sums(backup / "SHA256SUMS.txt")
    prepared = _parse_sha256sums(dst / "SHA256SUMS.txt")
    for row in plan["partition_table"]:
        name = row["partition"]
        if name == "userdata":
            continue
        if name == "super":
            expected = build_dual_slot_super_image(
                backup / "super", None, source_slot=plan["source_android_slot"],
                target_super_mib=plan["target_super_mib"], factory=plan["factory"],
            )["expected_sha256"]
        elif name in SHIFTED_VOLATILE_PARTITIONS or name == "fulldumpdb":
            zero = hashlib.sha256()
            _write_zeros(zero.update, row["after_mib"] * MIB)
            expected = zero.hexdigest()
        else:
            expected = original[_after_source(backup, name, plan).name]
        if prepared.get(name) != expected:
            raise ValueError(f"目标镜像与原始备份及预览不匹配 {name}")


def prepare(backup: Path, out_dir: Path, plan: dict) -> Path:
    """Build the exact future backup *before* ordinary flash-plan approval.

    Every payload is full length. An interrupted preparation is never used for
    flashing. No manifest exemptions, weakened hash checks or post-write builds.
    """
    if not plan["userdata_will_be_erased"]:
        return backup
    run = out_dir / RUN_DIR_NAME
    _assert_safe_dir(run, "partition workspace")
    run.mkdir(parents=True, exist_ok=True)
    _save_original(backup, run, plan)
    dst = prepared_path(out_dir, plan)
    _assert_safe_dir(dst, "prepared images")
    cached = dst.exists()
    if not cached:
        import tempfile

        xml, _ = build_repartition_xml(backup / "partition_list.xml", plan["target_super_mib"], plan["target_openwrt_mib"])
        required = sum(x["after_mib"] for x in plan["partition_table"] if x["partition"] != "userdata")
        if shutil.disk_usage(run).free < required * MIB + READ_WINDOW:
            raise RuntimeError("没有足够的工作空间保存完整的目标镜像，请更换备份盘")
        # Only publish a complete prepared tree. Names are not supplied by the user.
        tmp = Path(tempfile.mkdtemp(prefix=".preparing-", dir=run))
        try:
            (tmp / "partition_list.xml").write_bytes(xml.encode("utf-8"))
            _copy_exact(backup / "splloader", tmp / "splloader")
            for row in plan["partition_table"]:
                name = row["partition"]
                if name in ("userdata", "splloader"):
                    continue
                if name == "super":
                    _make_super(backup, tmp / name, plan)
                elif name in SHIFTED_VOLATILE_PARTITIONS or name == "fulldumpdb":
                    with (tmp / name).open("xb") as f:
                        f.truncate(row["after_mib"] * MIB)
                else:
                    _copy_exact(_after_source(backup, name, plan), tmp / name)
            verify_backup_dir(tmp, require_complete_table=True)
            tmp.rename(dst)
        finally:
            if tmp.exists():
                _assert_safe_dir(tmp, "temporary images")
                if tmp.resolve().parent == run.resolve() and tmp.name.startswith(".preparing-"):
                    shutil.rmtree(tmp)
    _verify_backup(dst)
    if cached:
        _verify_cached_payloads(backup, dst, plan)
    if sha256_file(dst / "partition_list.xml") != plan["new_xml_sha256"]:
        raise ValueError("目标分区表与预览不一致")
    write_json(run / "repartition_plan.json", plan)
    return dst


def _digest_live(sess: Any, name: str, length: int, run: Path, *, edge_bytes: int = 0) -> str:
    """Hash the requested bytes in order. Overlapping edge windows cover the range once."""
    if length <= 0:
        raise ValueError("无效的分区长度")
    spans = ((0, length),)
    if 0 < 2 * edge_bytes < length:
        spans = ((0, edge_bytes), (length - edge_bytes, length))
    digest = hashlib.sha256()
    temp = run / (".range-" + secrets.token_hex(12))
    for start, end in spans:
        for offset in range(start, end, READ_WINDOW):
            size = min(READ_WINDOW, end - offset)
            try:
                sess.read_part_to_file(name, size, temp, offset=offset)
                if is_link_or_reparse(temp) or temp.stat().st_size != size:
                    raise RuntimeError(f"Incomplete readback of {name} at {offset}")
                with temp.open("rb") as f:
                    while data := f.read(COPY_CHUNK_BYTES):
                        digest.update(data)
                        pulse_heartbeat()
            finally:
                temp.unlink(missing_ok=True)
    return digest.hexdigest()


def _snapshot_prefix(sess: Any, plan: dict, run: Path) -> dict[str, str]:
    result = {}
    for row in plan["partition_table"]:
        name = row["partition"]
        if name == "super":
            break
        size = readable_size(name, row["before_mib"] * MIB)
        if not size or name == BOOT_LOG_PARTITION:  # a size of 0: its second copy is on this list as well
            continue
        if name == "miscdata":
            data = bytearray(_read_live(sess, name, size, "prefix"))
            for start, end in MISCDATA_FLASH_RECORDS:
                data[start:end] = bytes(len(data[start:end]))
            result[name + PARTIAL_DIGEST] = sha256_bytes(bytes(data))
        elif name == "nr_factorynv":
            result[name + PARTIAL_DIGEST] = _digest_live(sess, name, min(size, FACTORY_NV_COMPARED), run)
        else:
            result[name] = _digest_live(sess, name, size, run)
    return result


def _prefix_changes(before: dict[str, str], now: dict[str, str]) -> list[str]:
    """Protected partitions that differ. A journal written before the partial digests existed has whole ones in their
    place. Those cannot be compared, everything else still is."""
    return [name.removesuffix(PARTIAL_DIGEST) for name, digest in now.items()
            if before.get(name) != digest
            and not (name.endswith(PARTIAL_DIGEST) and name not in before and name.removesuffix(PARTIAL_DIGEST) in before)]


def _require_same_prefix(sess: Any, plan: dict, run: Path, state: dict, message: str) -> None:
    if changed := _prefix_changes(state["prefix"], _snapshot_prefix(sess, plan, run)):
        raise RuntimeError(f"{message}（{', '.join(changed)}）")


def _journal(out_dir: Path) -> Path:
    return out_dir / RUN_DIR_NAME / STATE_FILE_NAME


def pending(out_dir: Path) -> dict:
    path = _journal(out_dir)
    _assert_safe_dir(path, "resize checkpoint")
    if not path.exists():
        return {}
    data = read_json(path)
    if (not isinstance(data, dict) or data.get("schema") != STATE_SCHEMA or
            not re.fullmatch("[0-9a-f]{64}", str(data.get("digest", "")))):
        raise ValueError("分区续跑记录损坏，请勿重新刷机或重启")
    return data if data.get("phase") != "complete" else {}


def _measure_moved(sess: Any, rows: list[tuple[str, int]], total_mib: int) -> None:
    """Ask the device for the sizes a repartition changes. userdata reaches to the end, so its size also proves where it starts."""
    sizes = dict(rows)
    sizes["userdata"] = total_mib * MIB - sum(size for name, size in rows if name != "userdata")
    for name in ("super", "fulldumpdb", "userdata"):
        found = sess.measure_partition(name)
        if found != sizes[name]:
            raise RuntimeError(f"设备实测的 {name} 大小与分区表不一致（{found} != {sizes[name]}）")


def _table(sess: Any, suffix: str, plan: dict, *, rewritten: bool = False) -> list[tuple[str, int]]:
    rows = sess.table("rp_" + suffix + ".xml")
    if rewritten:
        # spd_dump now prints the table it was given, with a fill-to-end userdata. Only the device can tell.
        _measure_moved(sess, list(rows), plan["total_usable_mib"])
        return list(rows)
    printed = sess.read_partition_sizes_mb()
    mib = [(name, value // MIB if name != "userdata" else 0xffffffff) for name, value in rows]
    if _checked_capacity(mib, printed) != plan["total_usable_mib"]:
        raise RuntimeError("实机存储容量和分区预览不一致")
    return list(rows)


def _send(sess: Any, words: list[object], marker: str | None = None) -> None:
    # Scope the transport exemption to precisely one command on one held session.
    if _active_session.get() is not sess or sess is None:
        raise ValueError("未批准的分区会话")
    if not ((len(words) == 2 and words[0] == "repartition") or
            (len(words) == 3 and words[0] == "w" and words[1] in ALLOWED_TAIL | {"super"})):
        raise ValueError("未批准的分区指令")
    token = _permit.set((id(sess), tuple(words)))
    try:
        if marker:
            sess.cmd(words, marker, errs=_SPD_ERR_MARKERS, timeout=2400)
        else:
            _seq_cmd(sess, words, timeout=180)
    finally:
        _permit.reset(token)


def _write_tail(sess: Any, name: str, path: Path, expected: str, length: int) -> None:
    if _active_session.get() is not sess or name not in ALLOWED_TAIL | {"super"} or name == "userdata":
        raise ValueError("不允许写入该分区")
    digest, n, empty = scan_file_digest_and_zero(path)
    if n != length or expected != digest:
        raise ValueError(f"目标分区镜像已改变 {name}")
    if empty:
        if name == "super":
            raise ValueError("空 super")
        erase_partition_fenced(sess, name, timeout=1800)
    else:
        _send(sess, ["w", name, str(path)], f"Write Part Done: {name},")


def _reset_userdata(sess: Any, run: Path) -> None:
    # Never issue 'e userdata': this FDL rewrites misc and persist as a side effect.
    header = run / (".userdata-" + secrets.token_hex(12))
    try:
        with header.open("xb") as f:
            f.write(bytes(USERDATA_HEAD))
        _send(sess, ["w", "userdata", str(header)], "Write Part Done: userdata,")
    finally:
        header.unlink(missing_ok=True)


def execute_repartition(sess: Any, backup: Path, out_dir: Path, args: Any, flash_plan: dict, *,
                        board_id: str | None = None, topology: dict | None = None) -> dict:
    """Run only inside execute_flash's locked, preflighted download session."""
    from flash_images import _verify_live_target_identity

    size = request(args)
    run = out_dir / RUN_DIR_NAME
    _assert_safe_dir(run, "resize")
    hb = session_heartbeat(sess)
    with heartbeat_scope(hb):
        plan = plan_repartition(backup, out_dir, size=size, profile=args.profile)
        if not plan["userdata_will_be_erased"]:
            return plan
        require_approval(args, plan)
        if (flash_plan.get("profile") != PROFILE or not getattr(args, "reuse_backup", False)
                or getattr(args, "allow_dirty_target", False)):
            raise ValueError("调整分区必须使用原始完整备份和严格写入模式")
        post = prepared_path(out_dir, plan)
        _assert_safe_dir(post, "prepared")
        if Path(flash_plan["backup_dir"]).resolve() != post.resolve():
            raise ValueError("刷机计划与分区计划目录不符")
        _verify_backup(post)
        if (sha256_file(post / "SHA256SUMS.txt") != flash_plan["backup_sha256sums_sha256"]
                or sha256_file(post / "partition_list.xml") != plan["new_xml_sha256"]
                or flash_plan["device_identity"]["unit_identity_sha256"] != plan["unit_identity_sha256"]
                or flash_plan["android_slot"] != plan["source_android_slot"]):
            raise ValueError("分区预览与刷机计划不一致")
        _save_original(backup, run, plan)
        original = list(parse_partition_xml(run / "pre_partition_table.xml").items())
        target = list(parse_partition_xml(post / "partition_list.xml").items())
        live = _table(sess, "before", plan)
        if live not in (original, target):
            raise RuntimeError("Live GPT 与原始和目标分区表均不一致，请停止操作")
        _verify_live_target_identity(sess, flash_plan, live_board_id=board_id, live_usb_topology=topology)
        _verify_identity(sess, backup, "before")
        state = pending(out_dir)
        if state and (state["digest"] != plan["plan_sha256"] or
                      state["flash_sha256"] != args.expected_plan_sha256):
            raise ValueError("只能续跑同一台设备的原分区与刷机计划")
        if live == target and not state:
            raise ValueError("设备已是目标布局但没有匹配的续跑记录，不允许清空安卓，请重新备份")
        if state and live == original and state["phase"] != "about_to_repartition":
            raise RuntimeError("分区表与续跑阶段不符")

        token = _active_session.set(sess)
        try:
            return _apply_partition_plan(sess, backup, out_dir, plan, args, state, original, target, live)
        finally:
            _active_session.reset(token)


def _apply_partition_plan(sess: Any, backup: Path, out_dir: Path, plan: dict, args: Any, state: dict,
                          original: list, target: list, live: list) -> dict:
    run = out_dir / RUN_DIR_NAME
    post = prepared_path(out_dir, plan)

    def checkpoint(phase: str, **values: Any) -> None:
        state.update(phase=phase, **values)
        write_json(_journal(out_dir), state)

    if not state:
        state.update(schema=STATE_SCHEMA, digest=plan["plan_sha256"], flash_sha256=args.expected_plan_sha256,
                     unit=plan["unit_identity_sha256"], verified={}, next_step=NEXT_STEP)
    if state["unit"] != plan["unit_identity_sha256"]:
        raise RuntimeError("设备身份与续跑记录不符")
    old_sums = _parse_sha256sums(backup / "SHA256SUMS.txt")
    new_sums = _parse_sha256sums(post / "SHA256SUMS.txt")
    if live == original:
        # The boot selector and the source Android firmware must not have changed since the backup.
        for name in ("misc", *(f"{b}_{plan['source_android_slot']}" for b in LIVE_FIRMWARE_GUARD_BASES), "super"):
            if _digest_live(sess, name, (backup / name).stat().st_size, run) != old_sums[name]:
                raise RuntimeError(f"备份后 {name} 内容已变化，拒绝改分区")
        prefix = _snapshot_prefix(sess, plan, run)
        if changed := _prefix_changes(state.get("prefix", prefix), prefix):
            raise RuntimeError(f"受保护分区内容变化（{', '.join(changed)}）")
        _seq_cmd(sess, ["skip_confirm", "1"], timeout=30)
        if sha256_file(post / "partition_list.xml") != plan["new_xml_sha256"]:
            raise RuntimeError("分区表在写入前被替换")
        _measure_moved(sess, live, plan["total_usable_mib"])
        checkpoint("about_to_repartition", prefix=prefix)
        _send(sess, ["repartition", str(post / "partition_list.xml")])
    if _table(sess, "after", plan, rewritten=live == original) != target:
        raise RuntimeError("Live partition table after repartition 不匹配")
    # Once ordinary flashing has begun it may already have written boot or
    # fulldumpdb. Never repartition, reset userdata or undo that flash here.
    handed_off = state.get("phase") == "flashing"
    if not handed_off:
        _require_same_prefix(sess, plan, run, state, "分区表写入后受保护分区 SHA-256 不符")
        if live == target:
            # A new download process has no settings from the previous
            # connection. Restore its transport mode only after revalidation.
            _seq_cmd(sess, ["skip_confirm", "1"], timeout=30)
        checkpoint("table_verified")
    lengths = dict(target)
    lengths["userdata"] = USERDATA_HEAD
    order = list(lengths)[list(lengths).index("super"):]
    scope = {"userdata": "仅核对头部 4 MiB 全零"}
    if lengths["fulldumpdb"] > 2 * ERASE_EDGE:
        scope["fulldumpdb"] = "抹除后仅核对首尾各 64 MiB 全零，SHA-256 按首尾顺序拼接计算"
    for name in order:
        length = lengths[name]
        edge = ERASE_EDGE if name == "fulldumpdb" else 0
        verified = name in state["verified"]
        if name == "userdata":
            expected = sha256_bytes(bytes(USERDATA_HEAD))
            if verified and state.get("expected_userdata") != expected:
                raise RuntimeError("userdata 头部校验记录不符")
        elif name == "fulldumpdb":
            # Ordinary flashing verifies the entire rootfs image after writing it.
            zero = hashlib.sha256()
            _write_zeros(zero.update, min(length, 2 * edge))
            expected = zero.hexdigest()
        else:
            expected = new_sums[name]

        if verified:
            if not expected or state["verified"][name] != expected:
                raise RuntimeError(f"续跑前已核验分区记录不符 {name}")
            if handed_off and name == "fulldumpdb":
                continue
        else:
            if handed_off:
                raise RuntimeError("分区核验记录缺失，禁止切槽")
            if name == "userdata":
                checkpoint("write_userdata", expected_userdata=expected)
                checkpoint("userdata")
                _reset_userdata(sess, run)
            else:
                checkpoint("write_" + name)
                # Keep the full prepared-image hash for the pre-write check.
                _write_tail(sess, name, post / name, new_sums[name], length)
        if _digest_live(sess, name, length, run, edge_bytes=edge) != expected:
            if verified:
                raise RuntimeError(f"续跑前已核验分区发生变化 {name}")
            raise RuntimeError(f"{name} {scope.get(name, '完整读回')} SHA-256 不符")
        if not verified:
            state["verified"][name] = expected
            checkpoint("verified_" + name)

    if not handed_off:
        _require_same_prefix(sess, plan, run, state, "受保护分区读回不一致，禁止切槽")
    if _table(sess, "final", plan, rewritten=live == original) != target:
        raise RuntimeError("最终分区表不一致，禁止切槽")
    _verify_identity(sess, backup, "after")
    if set(state["verified"]) != set(order):
        raise RuntimeError("移动分区未全部通过读回校验")
    result = dict(schema=REPORT_SCHEMA, status="REPARTITION_VERIFIED", device_mutated=True,
                  plan_sha256=plan["plan_sha256"], readback_sha256=state["verified"], readback_scope=scope,
                  post_repartition_backup_dir=str(post), prefix_unchanged=True)
    write_json(run / "repartition_report.json", result)
    checkpoint("flashing")
    return result


def finish(out_dir: Path, flash_sha: str) -> None:
    state = pending(out_dir)
    if not state or state["phase"] != "flashing" or state["flash_sha256"] != flash_sha:
        raise RuntimeError("分区与刷机核验记录不一致，拒绝自动重启")
    write_json(_journal(out_dir), {**state, "phase": "complete", "next_step": ""})
