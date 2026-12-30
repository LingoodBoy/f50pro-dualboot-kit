"""Guarded SPRD4:AutoD (U-Boot autodloader) flasher executing ONLY a SHA-256 verified flash_plan.json.

SPRD4:AutoD operates through functional SPL + U-Boot. All partition writes—especially uboot_b
and BSP sync targets—must pass full SHA-256 readback before misc+2048 slot switching.
"""
from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import json
import lzma
import os
import re
import secrets
import shutil
import struct
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from brom_backup import (
    _IN_MEMORY_READBACK_MAX,
    CONFIRM_MU3356_HELP,
    FATAL_SPD_RE,
    SpdSession,
    _DownloadGate,
    _explain_libusb_error,
    apply_model_confirmation,
    erase_partition_fenced,
    open_sprd4_session,
    parse_partition_xml,
    read_partition_digest,
    trigger_zte_webui_reboot,
    unlink_retrying,
)
from common import (
    ANDROID_STAGE_STATE,
    ASSETS_DIR,
    DEFAULT_TOOLS_DIR,
    F50PRO_VENDOR_BOOT_EXTRA_ARGS,
    FORBIDDEN_PARTITIONS,
    MISC_BC_OFFSET,
    PROFILE_ALLOWED_BROM_OPS,
    PROFILES,
    REPO_ROOT,
    AuthContext,
    align_up,
    allowed_brom_ops_for_slots,
    android_return_hashes,
    android_trial_fallback_bcab_variants,
    bsp_sync_pairs,
    build_slot_bcab_block,
    build_trial_bcab,
    compute_unit_identity_digest,
    decompress_lz4_legacy,
    derive_expected_rollback_bcab,
    encode_lz4_legacy_stored,
    encode_newc_cpio,
    file_is_all_zero,
    has_link_or_reparse_in_ancestry,
    hash_identity_partition_bytes,
    usable_identity_data,
    is_interrupted_write,
    is_link_or_reparse,
    normalize_sha256,
    opposite_slot,
    parse_avb_footer,
    parse_boot_control,
    UnsupportedBootControl,
    preferred_slot,
    require_android_fallback,
    validate_openwrt_bcab,
    plan_identity_matches_backup,
    refuse_unfinished_slot,
    parse_newc_cpio,
    read_json,
    recorded_android_slot,
    repack_boot_v4_with_avb,
    repack_vendor_boot_v4,
    resolve_tool,
    scan_file_digest_and_zero,
    sha256_bytes,
    heartbeat_scope,
    pulse_heartbeat,
    session_heartbeat,
    settle_boot_flag_records,
    settle_unfinished_partitions,
    sha256_file,
    write_json,
    unfinished_in_slot,
    unfinished_partitions,
    unresolved_write,
)


def _has_ext4_magic(buf: bytes) -> bool:
    return len(buf) >= 0x43A and buf[0x438:0x43A] == b"\x53\xef"


def _is_interrupted_zero_wipe(live: bytes, backup_path: Path) -> bool:
    """True if ``live`` is a zero prefix followed by the untouched backup suffix (an in-order zero-wipe died midway).

    FDL2 streams a ``w`` front to back, so a ``w`` of an all-zero image that stalled (LIBUSB_ERROR_PIPE) leaves
    exactly this shape. Re-zeroing such a must-be-all-zero partition only completes the planned end state.
    """
    if not backup_path.is_file() or backup_path.stat().st_size != len(live) or not any(live):
        return False
    zero_prefix = len(live) - len(live.lstrip(b"\x00"))
    with backup_path.open("rb") as fh:
        fh.seek(zero_prefix)
        return fh.read() == live[zero_prefix:]


def _is_expected_openwrt_ext4_drift(live_buf: bytes, bak_hdr: bytes) -> bool:
    """Allow live OpenWrt fulldumpdb ext4 superblock drift ONLY for the same volume UUID/geometry and monotonic writes."""
    if len(bak_hdr) < 0x560 or len(live_buf) < 0x560:
        return False
    if not (_has_ext4_magic(bak_hdr) and _has_ext4_magic(live_buf)):
        return False
    if live_buf[0x468:0x478] != bak_hdr[0x468:0x478]:
        return False
    for lo, hi in (
        (0x400, 0x404),  # s_inodes_count
        (0x404, 0x408),  # s_blocks_count_lo
        (0x414, 0x418),  # s_first_data_block
        (0x418, 0x41C),  # s_log_block_size
        (0x420, 0x424),  # s_blocks_per_group
        (0x428, 0x42C),  # s_inodes_per_group
        (0x44C, 0x450),  # s_rev_level
        (0x454, 0x458),  # s_first_ino
        (0x458, 0x45A),  # s_inode_size
        (0x45C, 0x468),  # s_feature_compat / s_feature_incompat / s_feature_ro_compat
        (0x550, 0x554),  # s_blocks_count_hi
    ):
        if live_buf[lo:hi] != bak_hdr[lo:hi]:
            return False
    bak_wtime = struct.unpack_from("<I", bak_hdr, 0x430)[0]
    live_wtime = struct.unpack_from("<I", live_buf, 0x430)[0]
    if live_wtime < bak_wtime:
        return False
    bak_mnt = struct.unpack_from("<H", bak_hdr, 0x434)[0]
    live_mnt = struct.unpack_from("<H", live_buf, 0x434)[0]
    return 0 <= (live_mnt - bak_mnt) <= 32


def _is_mounted_since(live_hdr: bytes, target_hdr: bytes) -> bool:
    """A mount count increase is necessary, never sufficient evidence of a completed installation."""
    return (_is_expected_openwrt_ext4_drift(live_hdr, target_hdr)
            and struct.unpack_from("<H", live_hdr, 0x434)[0] > struct.unpack_from("<H", target_hdr, 0x434)[0]
            and live_hdr[:1024] == target_hdr[:1024] and live_hdr[2048:] == target_hdr[2048:])


def _verified_before_boot(run_dir: Path, plan_sha: str, unit: str | None, op: dict[str, Any]) -> bool:
    """A changed image can never serve as its own original readback receipt."""
    if not unit:
        return False
    try:
        for name in ("flash_result.json", "flash_state.json"):
            path = run_dir / name
            if _has_unsafe_link(path):
                return False
            record = read_json(path)
            identity = record["device_identity_verified"]
            if (record["status"] != "FLASH_AND_READBACK_VERIFIED" or record["plan_sha256"] != plan_sha
                    or identity["verified"] is not True or identity["unit_identity_sha256"] != unit):
                return False
            matches = [r for r in record["verified_partitions"] if r["partition"] == op["partition"]]
            if len(matches) != 1 or matches[0]["size_bytes"] != op["size_bytes"]:
                return False
            item = matches[0]
            key = {"already_verified": "sha256", "already_verified_post_boot_drift": "original_verified_sha256",
                   op["op"]: "readback_sha256"}.get(item["method"])
            if not key or item[key] != op["sha256"]:
                return False
    except (OSError, ValueError, TypeError, KeyError):
        return False
    return True


def _is_expected_openwrt_boot_log_drift(live_boot: bytes, bak_boot: bytes) -> bool:
    """Allow OpenWrt early-recorder boot log updates inside boot_<ow>+0x3000000 (max 8 MiB) with all other bytes identical."""
    log_off = 0x3000000
    log_max_bytes = 8 * 1024 * 1024
    if len(live_boot) != len(bak_boot) or len(live_boot) < log_off + 0x1000:
        return False
    log_end = min(len(live_boot) - 64, log_off + log_max_bytes)
    if live_boot[:log_off] != bak_boot[:log_off] or live_boot[log_end:] != bak_boot[log_end:]:
        return False
    try:
        footer = parse_avb_footer(bak_boot)
    except Exception:
        return False
    if footer["vbmeta_offset"] + footer["vbmeta_size"] > log_off:
        return False
    return live_boot[log_off : log_off + 19] == b"MU300-PERSIST-BEGIN"


def _is_expected_openwrt_bcab_drift(
    live_slice: bytes,
    stock_slice: bytes,
    *,
    android_slot: str,
    openwrt_slot: str,
) -> bool:
    """Allow U-Boot active-OpenWrt tries_remaining decrement ONLY when header, tail, Android fallback, priority & flags match."""
    if len(live_slice) != 32 or len(stock_slice) != 32:
        return False
    try:
        live_bcab = parse_boot_control(b"\x00" * MISC_BC_OFFSET + live_slice)
        stock_bcab = parse_boot_control(b"\x00" * MISC_BC_OFFSET + stock_slice)
    except Exception:
        return False
    ow_suffix = f"_{openwrt_slot}"
    expected_ow_prefix = ow_suffix.encode("ascii") + b"\x00\x00"
    if live_slice[:4] != expected_ow_prefix or stock_slice[:4] != expected_ow_prefix:
        return False
    if live_bcab.get("suffix") != ow_suffix or stock_bcab.get("suffix") != ow_suffix:
        return False
    if live_slice[4:12] != stock_slice[4:12] or live_slice[16:28] != stock_slice[16:28]:
        return False
    and_slot_idx = 12 if android_slot == "a" else 14
    and_ver_idx = and_slot_idx + 1
    ow_slot_idx = 14 if android_slot == "a" else 12
    ow_ver_idx = ow_slot_idx + 1
    if live_slice[and_slot_idx] != stock_slice[and_slot_idx] or live_slice[and_ver_idx] != stock_slice[and_ver_idx]:
        return False
    if live_slice[ow_ver_idx] != stock_slice[ow_ver_idx]:
        return False
    live_ow = live_bcab["slots"][openwrt_slot]
    stock_ow = stock_bcab["slots"][openwrt_slot]
    if live_ow["priority"] != stock_ow["priority"]:
        return False
    if live_ow["successful"] != stock_ow["successful"]:
        return False
    return 0 <= live_ow["tries_remaining"] <= stock_ow["tries_remaining"]


def _is_expected_android_bcab_drift(
    live_slice: bytes,
    stock_slice: bytes,
    *,
    android_slot: str,
    openwrt_slot: str,
) -> bool:
    """Allow benign active-Android misc+2048 BCAB drift between backup and flash on the SAME active slot.

    Only two shapes are accepted, with header/tail, priorities, verity bytes and the opposite slot unchanged:
    (a) Android ``bootctrl`` marked the active slot successful after the backup reboot, or
    (b) U-Boot decremented the active slot's ``tries_remaining`` (successful flag unchanged).
    """
    if len(live_slice) != 32 or len(stock_slice) != 32:
        return False
    try:
        live_bcab = parse_boot_control(b"\x00" * MISC_BC_OFFSET + live_slice)
        stock_bcab = parse_boot_control(b"\x00" * MISC_BC_OFFSET + stock_slice)
    except Exception:
        return False
    if android_slot not in ("a", "b") or openwrt_slot != opposite_slot(android_slot):
        return False
    and_suffix = f"_{android_slot}"
    expected_and_prefix = and_suffix.encode("ascii") + b"\x00\x00"
    if live_slice[:4] != expected_and_prefix or stock_slice[:4] != expected_and_prefix:
        return False
    if live_bcab.get("suffix") != and_suffix or stock_bcab.get("suffix") != and_suffix:
        return False
    if live_slice[4:12] != stock_slice[4:12] or live_slice[16:28] != stock_slice[16:28]:
        return False
    and_slot_idx = 12 if android_slot == "a" else 14
    and_ver_idx = and_slot_idx + 1
    ow_slot_idx = 14 if android_slot == "a" else 12
    ow_ver_idx = ow_slot_idx + 1
    if live_slice[ow_slot_idx] != stock_slice[ow_slot_idx] or live_slice[ow_ver_idx] != stock_slice[ow_ver_idx]:
        return False
    if live_slice[and_ver_idx] != stock_slice[and_ver_idx]:
        return False
    live_and = live_bcab["slots"][android_slot]
    stock_and = stock_bcab["slots"][android_slot]
    if live_and["priority"] != stock_and["priority"]:
        return False
    if not stock_and["successful"] and live_and["successful"]:
        return 0 <= live_and["tries_remaining"] <= 7
    return live_and["successful"] == stock_and["successful"] and (
        0 <= live_and["tries_remaining"] <= stock_and["tries_remaining"]
    )


def _bcab_brief(slice32: bytes) -> str:
    """Compact, non-PII BCAB summary (active suffix + per-slot prio/tries/succ) for refusal diagnostics."""
    if len(slice32) != 32:
        return f"<{len(slice32)} B, unparsable>"
    try:
        bc = parse_boot_control(b"\x00" * MISC_BC_OFFSET + slice32)
    except Exception as exc:
        return f"<unparsable: {type(exc).__name__}>"
    parts = [f"slot={bc.get('suffix') or '?'}"]
    for name in ("a", "b"):
        s = bc["slots"][name]
        parts.append(f"{name}:prio={s['priority']}/tries={s['tries_remaining']}/succ={int(bool(s['successful']))}")
    return " ".join(parts)


def _token(val: object) -> str:
    s = str(val)
    if any(ch in s for ch in ('\r', '\n', '"')):
        raise ValueError(f"Unsafe spd_dump token: {s!r}")
    return f'"{s}"'


_file_is_all_zero = file_is_all_zero


def _has_unsafe_link(path: Path) -> bool:
    return has_link_or_reparse_in_ancestry(path, check_fn=is_link_or_reparse)


def _hash_and_check_zero(path: Path) -> tuple[str, int, bool]:
    """Read artifact once, returning (sha256_hex, size_bytes, is_all_zero) while refusing links/reparse points."""
    if _has_unsafe_link(path):
        raise ValueError(f"Refusing symlink/junction/reparse artifact path: {path}")
    digest, total, all_zero = scan_file_digest_and_zero(path, compute_sha256=True, check_zero=True)
    return str(digest), total, all_zero


def _make_private_stage_dir(parent_dir: Path, prefix: str = ".stage-") -> Path:
    if _has_unsafe_link(parent_dir) or not parent_dir.is_dir():
        raise ValueError(f"Refusing unsafe or missing workspace staging parent: {parent_dir}")
    d = Path(tempfile.mkdtemp(prefix=prefix, dir=parent_dir))
    if os.name != "nt":
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass
    return d


def _open_exclusive_nofollow_wb(path: Path) -> int:
    if is_link_or_reparse(path):
        raise ValueError(f"Refusing symlink/reparse path before open: {path}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(os.fspath(path), flags, 0o600)
    if is_link_or_reparse(path):
        os.close(fd)
        raise ValueError(f"Refusing symlink/reparse path created during open: {path}")
    return fd


def _new_snapshot_file(run_dir: Path, part: str) -> Path:
    if _has_unsafe_link(run_dir):
        raise ValueError(f"Refusing symlink/reparse flash-run directory: {run_dir}")
    snap_dir = run_dir / "pre_overwrite_snapshots"
    if _has_unsafe_link(snap_dir):
        raise ValueError(f"Refusing symlink/reparse pre_overwrite_snapshots directory: {snap_dir}")
    snap_dir.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(snap_dir, 0o700)
        except OSError:
            pass
    if _has_unsafe_link(snap_dir):
        raise ValueError(f"Refusing symlink/reparse pre_overwrite_snapshots directory: {snap_dir}")

    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return snap_dir / f"{part}.{ts}.{secrets.token_hex(6)}.pre_overwrite.img"


def _capture_large_snapshot(sess: Any, run_dir: Path, part: str, size: int) -> dict[str, Any]:
    """For large OpenWrt partitions, stream straight to disk, with the FDL2 link kept alive while the copy is checked."""
    if size <= _IN_MEMORY_READBACK_MAX or not hasattr(sess, "read_part_to_file"):
        data = sess.read_part(part, size, f"{part}_pre_snapshot.bin")
        sess.safe_unlink(f"{part}_pre_snapshot.bin")
        return _capture_exclusive_pre_overwrite_snapshot(run_dir, part, data)
    snap_file = _new_snapshot_file(run_dir, part)
    sess.read_part_to_file(part, size, snap_file)
    with heartbeat_scope(session_heartbeat(sess)):
        digest, total, _ = scan_file_digest_and_zero(snap_file)
    if is_link_or_reparse(snap_file) or total != size:
        raise RuntimeError(f"Pre-overwrite {part} snapshot is incomplete: {total} B of {size} B")
    return _seal_snapshot(snap_file, part, size, str(digest))


def _capture_exclusive_pre_overwrite_snapshot(run_dir: Path, part: str, full_live: bytes) -> dict[str, Any]:
    """Persist an exclusive, fsynced, readback-verified pre-overwrite recovery snapshot without overwriting prior ones."""
    snap_file = _new_snapshot_file(run_dir, part)
    live_snap_sha = sha256_bytes(full_live)
    fd_img = _open_exclusive_nofollow_wb(snap_file)
    with os.fdopen(fd_img, "wb") as sfh:
        sfh.write(full_live)
        sfh.flush()
        os.fsync(sfh.fileno())
    if is_link_or_reparse(snap_file) or sha256_file(snap_file) != live_snap_sha:
        raise RuntimeError(f"Pre-overwrite {part} snapshot disk verification failed")
    return _seal_snapshot(snap_file, part, len(full_live), live_snap_sha)


def _seal_snapshot(snap_file: Path, part: str, size: int, digest: str) -> dict[str, Any]:
    sha_file = snap_file.with_suffix(".sha256")
    fd_sha = _open_exclusive_nofollow_wb(sha_file)
    with os.fdopen(fd_sha, "wb") as xfh:
        xfh.write(f"{digest} *{snap_file.name}\n".encode("utf-8"))
        xfh.flush()
        os.fsync(xfh.fileno())
    if is_link_or_reparse(sha_file):
        raise RuntimeError(f"Pre-overwrite {part} checksum file unsafe")

    return {
        "file": str(snap_file),
        "sha256_file": str(sha_file),
        "size_bytes": size,
        "sha256": digest,
    }


def _acquire_workspace_locks(workspace_dirs: list[Path]) -> list["_WorkspaceLock"]:
    """Acquire shared per-workspace lock(s) before unlinking checkpoints or mutating workspace state."""
    unique_dirs: dict[str, Path] = {}
    for raw_dir in workspace_dirs:
        if _has_unsafe_link(raw_dir):
            raise ValueError(f"Refusing symlink/reparse workspace directory: {raw_dir}")
        key = os.path.normcase(os.path.abspath(os.fspath(raw_dir)))
        unique_dirs.setdefault(key, raw_dir)
    locks: list[_WorkspaceLock] = []
    try:
        for key in sorted(unique_dirs):
            ws_dir = unique_dirs[key]
            ws_dir.mkdir(parents=True, exist_ok=True)
            if _has_unsafe_link(ws_dir):
                raise ValueError(f"Refusing symlink/reparse workspace directory: {ws_dir}")
            locks.append(_WorkspaceLock(ws_dir / ".workspace.lock").acquire())
    except Exception:
        for lk in reversed(locks):
            lk.release()
        raise
    return locks


@dataclass(frozen=True)
class LegacyTimerResume:
    """Profile 1 was written in BROM. Only Profile 3 may still need an Android image."""

    init_boot: bytes | None = None
    # Evidence only. An earlier supplement must never become a new write target.
    previous_init_boot: bytes | None = None

    @property
    def digest(self) -> str | None:
        return sha256_bytes(self.init_boot) if self.init_boot is not None else None


def _stage_matches(part: str, slot: str, actual: str, planned: str, legacy: LegacyTimerResume | None) -> bool:
    actual = actual.lower()
    if actual == planned.lower():
        return True
    if part != f"init_boot_{slot}" or legacy is None:
        return False
    return actual == legacy.digest or (
        legacy.previous_init_boot is not None and actual == sha256_bytes(legacy.previous_init_boot)
    )


def _known_old_timer(script: bytes, slot: str, token: str, known_good: bytes | None) -> bool:
    """Undo exactly the substitutions made by the old renderer, then identify the complete LF template."""
    if slot not in ("a", "b") or (token and not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", token)):
        return False
    for line, placeholder, value in (
        (b'[ "__ENABLE_RETURN_B_TIMER__" = "1" ] || exit 0', b"__ENABLE_RETURN_B_TIMER__", b"1" if token else b"0"),
        (b'[ "$(getprop ro.boot.slot_suffix)" = "__ANDROID_SLOT_SUFFIX__" ] || exit 1', b"__ANDROID_SLOT_SUFFIX__", f"_{slot}".encode()),
        (b'TOKEN="__ROLLBACK_TOKEN__"', b"__ROLLBACK_TOKEN__", token.encode()),
    ):
        rendered = line.replace(placeholder, value)
        if script.count(rendered) != 1:
            return False
        script = script.replace(rendered, line)
    if sha256_bytes(script) in {
        "f6d45b7db9cfee67cc2c8305db6e2f344432d9d22a335290bbdf3442efb84dd4",  # v1.4.1
        "c286cc363f574f3e4444c85e95b1aa91fabf8fce7e11c37acebae8c09b8ed079",  # 48cf4ea
        "80126a8d1b77cde503a8f2e083d8acd766cc7a1203b8f12e31d1bf52979caf2d",  # ee4695f
    }:
        return True
    # The next revision pinned the payload and all permitted trial states.
    # Match those values against this plan before checking the entire template.
    payload = known_good or b""
    for line, placeholder, value in (
        (b'[ "$saved" = "__RETURN_BASE64__" ] || exit 1', b"__RETURN_BASE64__", base64.b64encode(payload)),
        (b'    __TRIAL_HASHES__) ;;', b"__TRIAL_HASHES__", "|".join(android_return_hashes(slot)).encode()),
        (b'[ "$(block_hash)" = "__RETURN_SHA256__" ] || exit 1', b"__RETURN_SHA256__", sha256_bytes(payload).encode()),
    ):
        rendered = line.replace(placeholder, value)
        if script.count(rendered) != 1:
            return False
        script = script.replace(rendered, line)
    return sha256_bytes(script) == "c4b0a88ae3ef81bc03ac58ec27cf58bf4b0bd21c8cb27ff5a48cbfab335ded9f"  # 0aa48ab


class FlashRecordConflict(ValueError):
    """A new preview must not overwrite the plan when completion evidence conflicts."""


def check_flash_on_record(run_dir: Path, plan_sha: str) -> None:
    paths = [run_dir / name for name in ("flash_result.json", "flash_state.json")]
    for path in paths:
        if _has_unsafe_link(path):
            raise FlashRecordConflict(f"Refusing linked flash record: {path.name}")
    restore_flash_result(run_dir)
    records = []
    for path in paths:
        try:
            rec = read_json(path)
        except (OSError, ValueError):
            rec = None
        records.append(rec if isinstance(rec, dict) else {})
    complete = "FLASH_AND_READBACK_VERIFIED"
    for path, rec in zip(paths, records):
        if rec.get("status") != complete or rec.get("plan_sha256") != plan_sha:
            if any(r.get("status") == complete for r in records) and rec.get("plan_sha256") != plan_sha:
                raise FlashRecordConflict(f"{path.name} 与原计划或另一份刷写记录不符，请保留原工作目录并核对。")
            raise ValueError(f"{path.name} 里没有这份计划已经写完并核对通过的记录 / this plan is not on record as completely flashed")


def _verify_android_init_boot_provenance(
    cand_bytes: bytes,
    stock_bytes: bytes,
    *,
    expected_model: str | None,
    label: str,
    plan: dict[str, Any] | None = None,
    android_slot: str = "a",
    openwrt_slot: str | None = None,
    env_dir: Path | None = None,
    backup_misc: bytes | None = None,
    recorded_plan: tuple[Path, str] | None = None,
) -> LegacyTimerResume | None:
    """Prove Android Magisk init_boot was re-derived identically from backed-up stock + verified assets & runtime."""
    from build_images import _render_return_script, _render_template
    from inspect_backup import inspect_init_boot

    if plan is None or env_dir is None:
        raise ValueError(f"{label} requires plan and verified magisk runtime directory for provenance validation")
    prof_id = str(plan.get("profile") or "")
    prof_cfg = PROFILES.get(prof_id)
    if not prof_cfg or not prof_cfg["android_root"]:
        raise ValueError(f"{label} invalid profile for Android provenance validation: {prof_id!r}")
    ow_slot = openwrt_slot or opposite_slot(android_slot)

    if len(cand_bytes) != len(stock_bytes) or not cand_bytes.startswith(b"ANDROID!"):
        raise ValueError(f"{label} header/size mismatches backed-up stock init_boot")
    if struct.unpack_from("<I", cand_bytes, 40)[0] != 4:
        raise ValueError(f"{label} expected boot header v4")
    k_sz, r_sz = struct.unpack_from("<II", cand_bytes, 8)
    r_off = 4096 + align_up(k_sz, 4096)
    if r_sz <= 0 or r_off + r_sz > len(cand_bytes):
        raise ValueError(f"{label} invalid ramdisk bounds")
    cand_ram = cand_bytes[r_off : r_off + r_sz]
    re_img, _ = repack_boot_v4_with_avb(stock_bytes, ramdisk=cand_ram)
    if cand_bytes != re_img:
        raise ValueError(f"{label} AVB/header does not derive from backed-up stock init_boot")

    ib_meta = inspect_init_boot(cand_bytes)
    if not ib_meta.get("already_magisk") or (expected_model and ib_meta.get("model") != expected_model):
        raise ValueError(f"{label} payload fails Magisk/model provenance validation")

    entries = parse_newc_cpio(decompress_lz4_legacy(cand_ram))
    cand_dedup = {e["name"]: e for e in entries}
    if len(cand_dedup) != len(entries):
        raise ValueError(f"{label} duplicate ramdisk entries")
    st_k_sz, st_r_sz = struct.unpack_from("<II", stock_bytes, 8)
    st_r_off = 4096 + align_up(st_k_sz, 4096)
    stock_entries = parse_newc_cpio(decompress_lz4_legacy(stock_bytes[st_r_off : st_r_off + st_r_sz]))
    stock_dedup = {e["name"]: e for e in stock_entries}

    if ".backup/init.xz" in stock_dedup:
        stock_orig_init = lzma.decompress(stock_dedup[".backup/init.xz"]["data"])
    elif "init" in stock_dedup:
        stock_orig_init = stock_dedup["init"]["data"]
    else:
        raise ValueError(f"{label} stock init_boot missing init")

    if ".backup/init.xz" not in cand_dedup:
        raise ValueError(f"{label} missing .backup/init.xz")
    try:
        cand_orig_init = lzma.decompress(cand_dedup[".backup/init.xz"]["data"])
    except Exception as exc:
        raise ValueError(f"{label} corrupt .backup/init.xz") from exc
    if cand_orig_init != stock_orig_init:
        raise ValueError(f"{label} .backup/init.xz mismatches backed-up stock init")

    stock_sha1 = hashlib.sha1(stock_bytes).hexdigest()
    if ".backup/.magisk" in stock_dedup:
        st_mag_txt = stock_dedup[".backup/.magisk"]["data"].decode("utf-8", errors="replace")
        m_st = re.search(r"^SHA1=([0-9a-fA-F]{40})$", st_mag_txt, flags=re.M)
        if m_st:
            stock_sha1 = m_st.group(1).lower()
    if ".backup/.magisk" not in cand_dedup:
        raise ValueError(f"{label} missing .backup/.magisk")
    expected_cfg = (
        "KEEPVERITY=true\nKEEPFORCEENCRYPT=true\nRECOVERYMODE=false\n"
        f"PREINITDEVICE=metadata\nSHA1={stock_sha1}\n"
    ).encode("utf-8")
    if cand_dedup[".backup/.magisk"]["data"] != expected_cfg:
        raise ValueError(f"{label} .backup/.magisk mismatches backed-up stock init_boot")

    if "system/etc/ramdisk/build.prop" in stock_dedup:
        if (
            "system/etc/ramdisk/build.prop" not in cand_dedup
            or cand_dedup["system/etc/ramdisk/build.prop"]["data"] != stock_dedup["system/etc/ramdisk/build.prop"]["data"]
        ):
            raise ValueError(f"{label} system/etc/ramdisk/build.prop mismatches backed-up stock init_boot")

    strip_names: set[str] = set()
    if ".backup/.rmlist" in stock_dedup:
        for raw_nm in stock_dedup[".backup/.rmlist"]["data"].split(b"\x00"):
            nm = raw_nm.decode("utf-8", errors="replace").strip("/")
            if nm:
                strip_names.add(nm)
    expected_stock_base: set[str] = set()
    for k, ent in stock_dedup.items():
        if (
            k == "init"
            or k in strip_names
            or k == ".backup"
            or k.startswith(".backup/")
            or k == "overlay.d"
            or k.startswith("overlay.d/")
        ):
            continue
        expected_stock_base.add(k)
        if k not in cand_dedup or cand_dedup[k]["data"] != ent["data"] or cand_dedup[k]["mode"] != ent["mode"]:
            raise ValueError(f"{label} base ramdisk entry {k!r} mismatches backed-up stock init_boot")

    # Verify Magisk executable /init and all compressed overlay binaries against verified magisk-env runtime.
    init_ent = cand_dedup.get("init")
    magiskinit_p = env_dir / "magiskinit"
    if not magiskinit_p.is_file() or init_ent is None or init_ent["mode"] != 0o100750 or init_ent["data"] != magiskinit_p.read_bytes():
        raise ValueError(f"{label} /init executable mismatches verified magiskinit binary")
    for ov_name, bin_name in (
        ("overlay.d/sbin/magisk.xz", "magisk"),
        ("overlay.d/sbin/init-ld.xz", "init-ld"),
        ("overlay.d/sbin/stub.xz", "stub.apk"),
    ):
        ov_ent = cand_dedup.get(ov_name)
        bin_p = env_dir / bin_name
        if not bin_p.is_file() or ov_ent is None or ov_ent["mode"] != 0o100644:
            raise ValueError(f"{label} missing verified Magisk binary entry {ov_name!r}")
        try:
            if lzma.decompress(ov_ent["data"]) != bin_p.read_bytes():
                raise ValueError(f"{label} {ov_name!r} mismatches verified Magisk runtime {bin_name!r}")
        except ValueError:
            raise
        except Exception as exc:
            raise ValueError(f"{label} corrupt compressed entry {ov_name!r}") from exc

    mr = plan.get("magisk_runtime") if isinstance(plan.get("magisk_runtime"), dict) else {}
    stage = plan.get("android_a_stage") if isinstance(plan.get("android_a_stage"), dict) else {}
    usb_mode = str(stage.get("usb_mode") or mr.get("usb_mode") or prof_cfg["default_usb_mode"] or "charging,adb")
    enable_timer = bool(prof_cfg["openwrt"])
    rollback_tok = str(stage["rollback_token"] if "rollback_token" in stage else mr.get("rollback_token", ""))
    if enable_timer and not rollback_tok:
        raise ValueError(f"{label} missing dual-boot rollback_token in plan metadata")
    scripts_dir = ASSETS_DIR / "android-scripts"
    exp_known_bcab = None
    if prof_cfg["openwrt"]:
        if not backup_misc or len(backup_misc) < MISC_BC_OFFSET + 32:
            raise ValueError(f"{label} missing backup misc to derive expected known-good BCAB")
        stock_mc = parse_boot_control(backup_misc)
        and_boot = bool(stock_mc["slots"][android_slot]["successful"] or stock_mc["slots"][android_slot]["tries_remaining"])
        t_base = (
            backup_misc[MISC_BC_OFFSET : MISC_BC_OFFSET + 32]
            if (stock_mc["suffix"] in (f"_{android_slot}", f"_{ow_slot}") and and_boot)
            else build_slot_bcab_block(android_slot, trial=False)
        )
        exp_known_bcab = build_trial_bcab(t_base, ow_slot, tries=6)
        kg_ent = cand_dedup.get("overlay.d/sbin/f50pro-known-good-b-bcab.bin")
        if kg_ent is None or kg_ent["mode"] != 0o100644 or kg_ent["data"] != exp_known_bcab:
            raise ValueError(f"{label} overlay known-good-{ow_slot} BCAB mismatches backup-derived block")
    elif "overlay.d/sbin/f50pro-known-good-b-bcab.bin" in cand_dedup:
        raise ValueError(f"{label} Profile 1 must not include known-good return BCAB")

    expected_scripts = {
        "overlay.d/f50pro-root.rc": (0o100644, _render_template(scripts_dir / "overlay-root.rc", {})),
        "overlay.d/sbin/f50pro-root-onboot.sh": (
            0o100755,
            _render_template(
                scripts_dir / "overlay-onboot.sh.tpl",
                {"__USB_MODE__": usb_mode, "__ANDROID_SLOT_SUFFIX__": f"_{android_slot}"},
            ),
        ),
        "overlay.d/sbin/f50pro-test-return-b.sh": (
            0o100755,
            _render_return_script(android_slot, rollback_tok if enable_timer else "", exp_known_bcab),
        ),
    }
    legacy = False
    timer = "overlay.d/sbin/f50pro-test-return-b.sh"
    for s_name, (exp_mode, exp_data) in expected_scripts.items():
        s_ent = cand_dedup.get(s_name)
        if s_ent is not None and s_ent["mode"] == exp_mode:
            if s_ent["data"] == exp_data:
                continue
            if (s_name == timer and recorded_plan is not None
                    and _known_old_timer(s_ent["data"], android_slot, rollback_tok if enable_timer else "", exp_known_bcab)):
                path, approved = recorded_plan
                out = Path(plan["out_dir"])
                if _has_unsafe_link(path) or _has_unsafe_link(out) or path.resolve() != out.resolve() / "flash_plan.json":
                    raise ValueError("Legacy resume requires the original flash_plan.json")
                raw = path.read_bytes()
                if sha256_bytes(raw) != approved or json.loads(raw.decode("utf-8")) != plan:
                    raise ValueError("Legacy resume flash_plan.json mismatch")
                check_flash_on_record(out / "flash-run", approved)
                legacy = True
                continue
        raise ValueError(f"{label} overlay script {s_name!r} mismatches verified asset template")

    if cand_dedup.get("overlay.d", {}).get("mode") != 0o040750 or cand_dedup.get("overlay.d/sbin", {}).get("mode") != 0o040750:
        raise ValueError(f"{label} invalid overlay.d directory structure")

    adb_ent = cand_dedup.get("overlay.d/sbin/f50pro-adb-authorized-key.pub")
    if adb_ent is None or adb_ent["mode"] != 0o100644:
        raise ValueError(f"{label} missing ADB authorized key overlay entry")
    try:
        pub_line = adb_ent["data"].decode("utf-8", errors="strict").strip()
        if "\n" in pub_line or not pub_line:
            raise ValueError("multiline/empty ADB key")
        pub_decoded = base64.b64decode(pub_line.split()[0], validate=True)
        if len(pub_decoded) != 524 or struct.unpack_from("<I", pub_decoded, 0)[0] != 64:
            raise ValueError("invalid RSA-2048 ADB key structure")
    except Exception as exc:
        raise ValueError(f"{label} invalid overlay ADB key: {exc}") from exc
    exp_adb_sha = str(stage.get("adb_pubkey_sha256") or mr.get("adb_pubkey_sha256") or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", exp_adb_sha):
        raise ValueError(f"{label} missing mandatory approved adb_pubkey_sha256 fingerprint in flash plan")
    if sha256_bytes(pub_decoded) != exp_adb_sha:
        raise ValueError(f"{label} overlay ADB public key mismatches approved plan fingerprint")

    overlay_names = [
        "overlay.d",
        "overlay.d/f50pro-root.rc",
        "overlay.d/sbin",
        "overlay.d/sbin/f50pro-adb-authorized-key.pub",
        *(["overlay.d/sbin/f50pro-known-good-b-bcab.bin"] if prof_cfg["openwrt"] else []),
        "overlay.d/sbin/f50pro-root-onboot.sh",
        "overlay.d/sbin/f50pro-test-return-b.sh",
        "overlay.d/sbin/init-ld.xz",
        "overlay.d/sbin/magisk.xz",
        "overlay.d/sbin/stub.xz",
    ]
    exp_rmlist = b"\x00".join(nm.encode("utf-8") for nm in overlay_names) + b"\x00"
    if ".backup/.rmlist" not in cand_dedup or cand_dedup[".backup/.rmlist"]["data"] != exp_rmlist:
        raise ValueError(f"{label} .backup/.rmlist mismatches expected overlay entry list")
    expected_all = expected_stock_base | {"init", ".backup", ".backup/.magisk", ".backup/.rmlist", ".backup/init.xz"} | set(overlay_names)
    if set(cand_dedup.keys()) != expected_all:
        extra = sorted(set(cand_dedup.keys()) - expected_all)
        missing_k = sorted(expected_all - set(cand_dedup.keys()))
        raise ValueError(f"{label} unexpected ramdisk entry set (extra={extra}, missing={missing_k})")

    if not legacy:
        return None
    if not enable_timer:
        return LegacyTimerResume()
    # Keep the approved image and both receipts intact. Repack only in memory and
    # check the candidate against today's assets without the compatibility path.
    def repack_with_timer(script: bytes) -> bytes:
        cand_dedup[timer]["data"] = script
        new_ram = encode_lz4_legacy_stored(encode_newc_cpio(entries))
        return repack_boot_v4_with_avb(stock_bytes, ramdisk=new_ram)[0]

    current = expected_scripts[timer][1]
    # 0aa48ab also left the original plan intact when supplementing v1.4.1.
    # Reconstruct that exact image only if its pinned template and all fields match.
    previous = current.replace(b'[ "$(block_hash)" = "$before" ] || exit 1\n', b"")
    prior_image = None
    if (previous != current and previous != cand_dedup[timer]["data"]
            and _known_old_timer(previous, android_slot, rollback_tok, exp_known_bcab)):
        prior_image = repack_with_timer(previous)
    upgraded = repack_with_timer(current)
    _verify_android_init_boot_provenance(
        upgraded, stock_bytes, expected_model=expected_model, label=label, plan=plan,
        android_slot=android_slot, openwrt_slot=ow_slot, env_dir=env_dir, backup_misc=backup_misc,
    )
    return LegacyTimerResume(upgraded, previous_init_boot=prior_image)


def _redact_topology_val(key: str, val: object) -> str:
    if key == "serial":
        return f"sha256:{sha256_bytes(str(val).encode('utf-8'))[:12]}"
    return str(val)


class _WorkspaceLock:
    """Advisory non-blocking cross-process lock preventing concurrent workspace mutations."""

    def __init__(self, lock_path: Path) -> None:
        self.lock_path = lock_path
        self._fh: Any = None

    def acquire(self) -> "_WorkspaceLock":
        if _has_unsafe_link(self.lock_path.parent) or is_link_or_reparse(self.lock_path):
            raise ValueError(f"Refusing symlink/reparse point workspace lock: {self.lock_path}")
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        fh = os.fdopen(fd, "r+b")
        try:
            fh.seek(0, os.SEEK_END)
            if fh.tell() == 0:
                fh.write(b"\x00")
                fh.flush()
            fh.seek(0)
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            fh.close()
            raise RuntimeError(
                f"Workspace lock is already held by another flash/rollback process: {self.lock_path}"
            ) from exc
        self._fh = fh
        return self

    def release(self) -> None:
        fh = self._fh
        if fh is None:
            return
        self._fh = None
        try:
            if os.name == "nt":
                import msvcrt

                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        finally:
            fh.close()

    def __enter__(self) -> "_WorkspaceLock":
        return self.acquire()

    def __exit__(self, *_exc: object) -> None:
        self.release()


def validate_plan_safety(
    plan: dict[str, Any], *, heartbeat_fn: Callable[[], None] | None = None,
    recorded_plan: tuple[Path, str] | None = None,
) -> LegacyTimerResume | None:
    """Enforce profile allowlists, backup-bound symmetric A/B slot roles, provenance, and artifact digests.

    ``heartbeat_fn`` (optional) is pulsed per operation and per hashed chunk so a held FDL2 session stays alive.
    Only preview and post-flash provisioning pass ``recorded_plan``. Live BROM always requires current assets.
    """
    with heartbeat_scope(heartbeat_fn):
        return _validate_plan_safety_impl(plan, recorded_plan)


def _validate_plan_safety_impl(plan: dict[str, Any], recorded_plan: tuple[Path, str] | None) -> LegacyTimerResume | None:
    legacy = None
    prof_id = plan["profile"]
    prof = PROFILES[prof_id]
    android_slot = str(plan.get("android_slot") or "a")
    openwrt_slot = str(plan.get("openwrt_slot") or opposite_slot(android_slot))
    allowlist = allowed_brom_ops_for_slots(prof_id, android_slot=android_slot, openwrt_slot=openwrt_slot)

    part_caps: dict[str, int] | None = None
    bdir = plan.get("backup_dir")
    bdir_p: Path | None = None
    hw: dict[str, Any] | None = None
    bsp_src_by_dst: dict[str, str] = {}
    expected_tos_sha: str | None = None
    expected_tos_len: int | None = None
    if bdir:
        bdir_p = Path(bdir)
        if _has_unsafe_link(bdir_p) or not bdir_p.is_dir():
            raise ValueError(f"Invalid or symlink/reparse backup_dir: {bdir_p}")
        xml_p = bdir_p / "partition_list.xml"
        if xml_p.is_file():
            part_caps = parse_partition_xml(xml_p)
        from build_images import derive_own_trustos_noavb
        from inspect_backup import inspect_backup_dir, inspect_init_boot, inspect_vendor_boot, require_bootable_super

        hw = inspect_backup_dir(bdir_p)
        require_android_fallback(parse_boot_control((bdir_p / "misc").read_bytes()), android_slot)
        require_bootable_super(hw.get("super_slots") or {}, android_slot)
        hw_and_slot = str(hw["android_slot"])
        hw_ow_slot = str(hw["openwrt_slot"])
        if android_slot != hw_and_slot or openwrt_slot != hw_ow_slot:
            raise ValueError(
                f"Flash plan slot roles (android=_{android_slot}, openwrt=_{openwrt_slot}) mismatch verified backup "
                f"(android=_{hw_and_slot}, openwrt=_{hw_ow_slot})"
            )
        hw_misc_suffix = str(hw.get("active_slot_from_misc") or f"_{hw_and_slot}")
        if plan.get("expected_live_misc_suffix") is not None and str(plan["expected_live_misc_suffix"]) != hw_misc_suffix:
            raise ValueError(
                f"Flash plan expected_live_misc_suffix={plan['expected_live_misc_suffix']!r} mismatches backup misc ({hw_misc_suffix!r})"
            )
        hw_non_fresh = hw.get("non_fresh_state") or {}
        if hw_non_fresh.get("unexpected_opposite_slot_active"):
            raise ValueError(
                f"Backup misc selects opposite slot ({hw_misc_suffix}) without positive OpenWrt image evidence; refusing ambiguous slot state."
            )
        hw_ow_active = bool(hw_non_fresh.get("openwrt_active_in_misc"))
        if plan.get("non_fresh_detected") is not None and bool(
            (plan["non_fresh_detected"] or {}).get("openwrt_active_in_misc")
        ) != hw_ow_active:
            raise ValueError("Flash plan non_fresh_detected mismatches verified backup misc state")
        if not prof["openwrt"] and hw_ow_active:
            raise ValueError(
                f"Profile '{prof_id}' refuses OpenWrt-active backup state ({hw_misc_suffix})"
            )
        plan_id = plan.get("device_identity")
        if not plan_id or not isinstance(plan_id, dict):
            raise ValueError("Flash plan missing mandatory device_identity target binding")
        hw_id = hw.get("device_identity") or {}
        if (
            plan_id.get("unit_identity_sha256") != hw_id.get("unit_identity_sha256")
            and not (recorded_plan is not None and plan_identity_matches_backup(plan_id, bdir_p))
        ):
            raise ValueError("Flash plan device_identity.unit_identity_sha256 mismatches backup hardware facts")
        vb_key = f"vendor_boot_{hw_and_slot}_sha256"
        plan_vb = (plan_id.get("firmware_build") or {}).get(vb_key)
        hw_vb = (hw_id.get("firmware_build") or {}).get(vb_key)
        if not plan_vb or plan_vb != hw_vb:
            raise ValueError(f"Flash plan firmware_build.{vb_key} mismatches verified backup")

        if prof["openwrt"]:
            bsp_src_by_dst = {dst: src for src, dst in bsp_sync_pairs(android_slot, openwrt_slot)}
        tos_src_p = bdir_p / f"trustos_{android_slot}"
        tos_ow_p = bdir_p / f"trustos_{openwrt_slot}"
        sml_src_p = bdir_p / f"sml_{android_slot}"
        tos_ow_cap = (part_caps.get(f"trustos_{openwrt_slot}") if part_caps else 0) or (
            tos_ow_p.stat().st_size if tos_ow_p.is_file() else 0
        )
        tos_and_cap = (part_caps.get(f"trustos_{android_slot}") if part_caps else 0) or tos_src_p.stat().st_size
        if prof["openwrt"] and prof["android_root"]:
            tos_cap = min(tos_ow_cap, tos_and_cap)
        elif prof["android_root"]:
            tos_cap = tos_and_cap
        else:
            tos_cap = tos_ow_cap
        expected_tos_bytes = derive_own_trustos_noavb(
            sml_src_p.read_bytes(),
            tos_src_p.read_bytes(),
            int(hw["trustos_active"]["patch_code_offset"]),
            pad_to_size=tos_cap,
        )
        expected_tos_sha = sha256_bytes(expected_tos_bytes)
        expected_tos_len = len(expected_tos_bytes)

    ops = plan.get("operations")
    if not isinstance(ops, list) or not ops:
        raise ValueError("Flash plan contains no operations")

    seen_targets: set[tuple[str, str, int]] = set()
    ow_boot_ramdisk_bytes: bytes | None = None
    ow_vendor_boot_bytes: bytes | None = None
    for op in ops:
        pulse_heartbeat()
        part = op["partition"]
        if part in FORBIDDEN_PARTITIONS:
            raise ValueError(f"Forbidden partition in plan: {part}")
        if not prof["android_root"] and part.endswith(f"_{android_slot}"):
            raise ValueError(f"Profile {prof_id} forbids touching slot _{android_slot} (active stock Android: {part})")
        if not prof["openwrt"] and part.endswith(f"_{openwrt_slot}"):
            raise ValueError(f"Profile {prof_id} forbids touching slot _{openwrt_slot} ({part})")
        if part not in allowlist:
            raise ValueError(f"Partition '{part}' is not in profile '{prof_id}' explicit allowlist")
        spec = allowlist[part]
        if op.get("op") != spec["op"]:
            raise ValueError(f"Operation '{op.get('op')}' not permitted for '{part}' (expected '{spec['op']}')")
        offset = int(op.get("offset", 0))
        if offset != spec["offset"]:
            raise ValueError(f"Offset {offset} not permitted for '{part}' (expected {spec['offset']})")
        target_key = (str(op.get("op")), part, offset)
        if target_key in seen_targets:
            raise ValueError(f"Duplicate flash operation in plan: {target_key}")
        seen_targets.add(target_key)

        fpath = Path(op["file"])
        if not fpath.is_file():
            raise ValueError(f"Missing or corrupted artifact for {part}: {fpath}")
        actual_sha, actual_sz, actual_all_zero = _hash_and_check_zero(fpath)
        if actual_sha != op["sha256"]:
            raise ValueError(f"Missing or corrupted artifact for {part}: {fpath}")
        declared_sz = int(op.get("size_bytes", actual_sz))
        if declared_sz <= 0 or actual_sz != declared_sz:
            raise ValueError(f"Size mismatch for {part}: file={actual_sz} declared={declared_sz}")
        if spec.get("exact_size") is not None and declared_sz != spec["exact_size"]:
            raise ValueError(f"Partition '{part}' requires exact length {spec['exact_size']} B, got {declared_sz}")
        if spec.get("must_be_all_zero"):
            if not actual_all_zero:
                raise ValueError(f"Partition '{part}' payload must contain only zero bytes")
            if part_caps is not None and (part_caps.get(part, 0) <= 0 or declared_sz != part_caps[part]):
                raise ValueError(
                    f"Zero-wipe artifact for '{part}' must match full GPT capacity ({part_caps.get(part)} B), got {declared_sz} B"
                )
            if bdir_p is not None:
                if part_caps is None or part_caps.get(part, 0) <= 0 or declared_sz != part_caps[part]:
                    raise ValueError(
                        f"Zero-wipe artifact for '{part}' requires positive GPT capacity in partition_list.xml"
                    )
                bak_zero = bdir_p / part
                if not bak_zero.is_file() or bak_zero.stat().st_size != declared_sz:
                    raise ValueError(f"Full preimage backup missing or truncated for zero-wipe partition '{part}'")
                if int(op.get("expected_before_size_bytes") or 0) != declared_sz:
                    raise ValueError(
                        f"Zero-wipe operation for '{part}' requires full-partition expected_before_size_bytes={declared_sz}"
                    )
                if op.get("expected_before_sha256") != sha256_file(bak_zero):
                    raise ValueError(
                        f"Zero-wipe operation expected_before_sha256 mismatches backup preimage for '{part}'"
                    )
        if part == "misc":
            artifact = fpath.read_bytes()
            boot_control = parse_boot_control(bytes(MISC_BC_OFFSET) + artifact)
            if not bdir_p:
                raise ValueError("OpenWrt trial boot requires backed-up boot control data")
            baseline = (bdir_p / "misc").read_bytes()
            stock = parse_boot_control(baseline)
            trial_base = baseline[MISC_BC_OFFSET : MISC_BC_OFFSET + 32]
            trial = build_trial_bcab(trial_base, openwrt_slot)
            fallback = boot_control["slots"][android_slot]
            if (
                artifact != trial
                or stock["suffix"] not in (f"_{android_slot}", f"_{openwrt_slot}")
                or not (fallback["successful"] or fallback["tries_remaining"])
            ):
                raise ValueError("Boot control artifact differs from the expected bootable OpenWrt trial and Android fallback")
        if bdir_p is not None and hw is not None:
            if prof["openwrt"] and part in bsp_src_by_dst:
                src_f = bdir_p / bsp_src_by_dst[part]
                if not src_f.is_file() or actual_sz != src_f.stat().st_size or actual_sha != sha256_file(src_f):
                    raise ValueError(f"BSP sync payload for '{part}' does not match verified backup '{src_f.name}'")
            elif part in (f"trustos_{openwrt_slot}", f"trustos_{android_slot}"):
                if actual_sz != expected_tos_len or actual_sha != expected_tos_sha:
                    raise ValueError(f"TrustOS payload for '{part}' does not match stock backup-derived no-AVB image")
            elif part == f"vendor_boot_{openwrt_slot}":
                vb_raw = fpath.read_bytes()
                parse_avb_footer(vb_raw)
                vb_meta = inspect_vendor_boot(vb_raw)
                if (
                    vb_meta["header_version"] != 4
                    or vb_meta["dtb_sha256"] != hw["vendor_boot_active"]["dtb_sha256"]
                    or vb_meta["dtb_size"] != hw["vendor_boot_active"]["dtb_size"]
                    or not any("ums9632" in item for item in (vb_meta.get("bootconfig") or []))
                ):
                    raise ValueError(f"vendor_boot payload for '{part}' DTB/header mismatches verified backup")
                ow_vendor_boot_bytes = vb_raw
            elif part == f"boot_{openwrt_slot}":
                boot_raw = fpath.read_bytes()
                if len(boot_raw) < 4096 or boot_raw[:8] != b"ANDROID!":
                    raise ValueError(f"boot payload for '{part}' missing ANDROID! header")
                parse_avb_footer(boot_raw)
                k_sz, r_sz = struct.unpack_from("<II", boot_raw, 8)
                if k_sz <= 0 or r_sz <= 0:
                    raise ValueError(f"boot payload for '{part}' missing kernel or ramdisk")
                r_off = 4096 + align_up(k_sz, 4096)
                k_bytes = boot_raw[4096 : 4096 + k_sz]
                r_bytes = boot_raw[r_off : r_off + r_sz]
                re_boot, _ = repack_boot_v4_with_avb(
                    (bdir_p / f"boot_{android_slot}").read_bytes(),
                    kernel=k_bytes,
                    ramdisk=r_bytes,
                )
                re_boot_buf = bytearray(re_boot)
                re_boot_buf[44:1580] = b"loglevel=5\x00".ljust(1536, b"\x00")
                struct.pack_into("<I", re_boot_buf, 1580, 0)
                if boot_raw != bytes(re_boot_buf):
                    raise ValueError(f"boot payload for '{part}' AVB/header does not derive from backed-up stock boot_{android_slot}")
                ram_entries = {
                    e["name"]: e["data"] for e in parse_newc_cpio(decompress_lz4_legacy(r_bytes))
                }
                if not ram_entries.get("init"):
                    raise ValueError(f"OpenWrt ramdisk for '{part}' missing required init")
                if "etc/mu300-android-slot" not in ram_entries:
                    raise ValueError(f"OpenWrt ramdisk for '{part}' missing required etc/mu300-android-slot")
                if ram_entries["etc/mu300-android-slot"].decode("ascii", "replace").strip() != android_slot:
                    raise ValueError(f"OpenWrt ramdisk etc/mu300-android-slot does not match '{android_slot}'")
                rb_ent_name = f"etc/misc-bc-slot-{android_slot}.bin"
                if rb_ent_name not in ram_entries:
                    raise ValueError(f"OpenWrt ramdisk for '{part}' missing required {rb_ent_name}")
                rb_blk = parse_boot_control(b"\x00" * MISC_BC_OFFSET + ram_entries[rb_ent_name])
                rb_slot = rb_blk["slots"][android_slot]
                if rb_blk.get("suffix") != f"_{android_slot}" or not (rb_slot["successful"] or rb_slot["tries_remaining"]):
                    raise ValueError(f"OpenWrt ramdisk {rb_ent_name} has wrong or non-bootable slot suffix {rb_blk.get('suffix')!r}")
                if android_slot == "b":
                    if "etc/misc-bc-slot-a-trial.bin" not in ram_entries:
                        raise ValueError("OpenWrt ramdisk missing required etc/misc-bc-slot-a-trial.bin for slot _a")
                    tr_blk = parse_boot_control(b"\x00" * MISC_BC_OFFSET + ram_entries["etc/misc-bc-slot-a-trial.bin"])
                    if tr_blk.get("suffix") != "_a":
                        raise ValueError(f"OpenWrt ramdisk etc/misc-bc-slot-a-trial.bin has wrong suffix {tr_blk.get('suffix')!r}")
                ow_boot_ramdisk_bytes = r_bytes
            elif part == f"init_boot_{openwrt_slot}":
                ib_ow_raw = fpath.read_bytes()
                ib_meta = inspect_init_boot(ib_ow_raw)
                if ib_meta["entry_count"] != 0 or ib_meta["avb_size"] <= 0:
                    raise ValueError(f"OpenWrt '{part}' must carry an empty AVB-signed ramdisk")
                empty_ram = encode_lz4_legacy_stored(encode_newc_cpio([]))
                exp_ib_ow, _ = repack_boot_v4_with_avb((bdir_p / f"init_boot_{android_slot}").read_bytes(), ramdisk=empty_ram)
                exp_ib_buf = bytearray(exp_ib_ow)
                struct.pack_into("<I", exp_ib_buf, 1580, 0)
                if ib_ow_raw != bytes(exp_ib_buf):
                    raise ValueError(f"OpenWrt '{part}' AVB/header does not derive from backed-up stock init_boot_{android_slot}")
            elif part == f"init_boot_{android_slot}":
                from build_images import verify_magisk_runtime

                rt_manifest_p, _ = verify_magisk_runtime(plan)
                legacy = _verify_android_init_boot_provenance(
                    fpath.read_bytes(),
                    (bdir_p / f"init_boot_{android_slot}").read_bytes(),
                    recorded_plan=recorded_plan,
                    expected_model=hw["init_boot_active"].get("model"),
                    label=f"Android '{part}'",
                    plan=plan,
                    android_slot=android_slot,
                    openwrt_slot=openwrt_slot,
                    env_dir=rt_manifest_p.parent,
                    backup_misc=(bdir_p / "misc").read_bytes() if (bdir_p / "misc").is_file() else None,
                )
            elif part == "fulldumpdb":
                if file_is_all_zero(fpath, max_scan_bytes=65536):
                    raise ValueError("fulldumpdb payload header cannot be all-zero")
        if part_caps is not None and part in part_caps and part_caps[part] > 0:
            if offset + declared_sz > part_caps[part]:
                raise ValueError(
                    f"Write for '{part}' ({offset}+{declared_sz} B) exceeds GPT capacity ({part_caps[part]} B)"
                )

    required_parts = {k for k, spec in allowlist.items() if not spec.get("optional")}
    if prof["openwrt"]:
        agdsp_ow = f"l_agdsp_{openwrt_slot}"
        opp_map = plan.get("slot_opposite_coprocessor_populated") or {}
        agdsp_bak = (bdir_p / agdsp_ow) if bdir_p else None
        agdsp_populated = bool(opp_map.get(agdsp_ow)) or bool(
            agdsp_bak is not None and agdsp_bak.is_file() and not file_is_all_zero(agdsp_bak)
        )
        if agdsp_populated:
            required_parts.add(agdsp_ow)
    missing = required_parts - {part for _, part, _ in seen_targets}
    if missing:
        raise ValueError(f"Missing required flash operations: {', '.join(sorted(missing))}")
    if prof["openwrt"] and bdir_p is not None and hw is not None and ow_vendor_boot_bytes is not None:
        if ow_boot_ramdisk_bytes is None:
            raise ValueError(f"vendor_boot_{openwrt_slot} requires corresponding boot_{openwrt_slot} ramdisk")
        exp_vb, _ = repack_vendor_boot_v4(
            (bdir_p / f"vendor_boot_{android_slot}").read_bytes(),
            F50PRO_VENDOR_BOOT_EXTRA_ARGS,
            expected_dtb_sha256=hw["vendor_boot_active"]["dtb_sha256"],
            ramdisk=ow_boot_ramdisk_bytes,
        )
        if ow_vendor_boot_bytes != exp_vb:
            raise ValueError(f"vendor_boot payload for 'vendor_boot_{openwrt_slot}' DTB/header mismatches verified backup")

    if bdir_p and not plan.get("device_identity"):
        raise ValueError("Flash plan missing mandatory device_identity target binding")
    if bdir_p and hw is not None and prof["openwrt"] and prof["android_root"]:
        stage = plan.get("android_a_stage")
        if not isinstance(stage, dict):
            raise ValueError("Profile 3 plan missing android_a_stage metadata")
        if stage.get("android_slot") != android_slot or stage.get("openwrt_slot") != openwrt_slot:
            raise ValueError("Profile 3 android_a_stage slot roles mismatch plan")
        tos_st = stage.get(f"trustos_{android_slot}") or {}
        tos_st_f = Path(str(tos_st.get("file") or ""))
        if not tos_st_f.is_file():
            raise ValueError(f"Missing Profile 3 staged trustos_{android_slot}: {tos_st_f}")
        st_tos_sha, st_tos_sz, _ = _hash_and_check_zero(tos_st_f)
        if st_tos_sha != expected_tos_sha or st_tos_sz != expected_tos_len or tos_st.get("sha256") != expected_tos_sha:
            raise ValueError(f"Profile 3 staged trustos_{android_slot} fails backup-derived provenance check")
        ib_st = stage.get(f"init_boot_{android_slot}") or {}
        ib_st_f = Path(str(ib_st.get("file") or ""))
        if not ib_st_f.is_file():
            raise ValueError(f"Missing Profile 3 staged init_boot_{android_slot}: {ib_st_f}")
        st_ib_sha, st_ib_sz, _ = _hash_and_check_zero(ib_st_f)
        if st_ib_sha != ib_st.get("sha256") or st_ib_sz != int(ib_st.get("size_bytes", -1)):
            raise ValueError(f"Profile 3 staged init_boot_{android_slot} digest/size mismatch")
        from build_images import verify_magisk_runtime

        rt_manifest_p3, _ = verify_magisk_runtime(plan)
        legacy = _verify_android_init_boot_provenance(
            ib_st_f.read_bytes(),
            (bdir_p / f"init_boot_{android_slot}").read_bytes(),
            recorded_plan=recorded_plan,
            expected_model=hw["init_boot_active"].get("model"),
            label=f"Profile 3 staged init_boot_{android_slot}",
            plan=plan,
            android_slot=android_slot,
            openwrt_slot=openwrt_slot,
            env_dir=rt_manifest_p3.parent,
            backup_misc=(bdir_p / "misc").read_bytes() if (bdir_p / "misc").is_file() else None,
        )
    if prof["android_root"]:
        from build_images import verify_magisk_runtime

        verify_magisk_runtime(plan)
    return legacy


class _SpdSession(SpdSession):
    """Subclass preserving flash_images.subprocess.Popen patchability while sharing SpdSession."""

    def __init__(
        self,
        spd_dump: Path,
        work_dir: Path,
        wait_sec: int = 120,
        *,
        tools_dir: Path = DEFAULT_TOOLS_DIR,
        spd_mode: str = "auto",
        usb_dev: str | None = None,
        cwd: Path | None = None,
        log_name: str = "spd_dump_flash.log",
        log_path: Path | None = None,
        log_mode: str = "w",
        webui_host: str = "auto",
        model_checked_before: bool = False,
        download_gate: _DownloadGate | None = None,
        reboot_timeout: float = 90.0,
    ):
        super().__init__(
            spd_dump,
            work_dir,
            wait_sec=wait_sec,
            tools_dir=tools_dir,
            spd_mode=spd_mode,
            usb_dev=usb_dev,
            cwd=cwd,
            log_name=log_name,
            log_path=log_path,
            log_mode=log_mode,
            popen_factory=subprocess.Popen,
            webui_host=webui_host,
            model_checked_before=model_checked_before,
            download_gate=download_gate,
            reboot_timeout=reboot_timeout,
        )


def _probe_failure_diag(sess: Any, exc: Exception) -> dict[str, Any]:
    """Attempt read-only partition_list diagnostic on failure without sending reset or writes."""
    err_txt = str(exc)
    transport_lost = bool(
        FATAL_SPD_RE.search(err_txt)
        or isinstance(exc, TimeoutError)
        or "exited early" in err_txt.lower()
    )
    info: dict[str, Any] = {
        "probed": False,
        "responsive": False,
        "transport_lost": transport_lost,
        "note": (
            "Closed session without sending reset; whether target stays in autodloader depends on "
            "USB link and on-device timeout and cannot be guaranteed permanently."
        ),
    }
    if transport_lost:
        info["skip_reason"] = "USB/transport error or timeout detected; skipped extra diagnostic probe"
        return info
    try:
        tbl = sess.table("failure_diag.xml")
        info["probed"] = True
        info["responsive"] = bool(tbl)
        info["partition_count"] = len(tbl)
    except Exception as probe_exc:
        info["probed"] = True
        info["responsive"] = False
        info["probe_error"] = str(probe_exc)
    return info


def _verify_live_target_identity(
    sess: Any,
    plan: dict[str, Any],
    *,
    confirm_weak_identity: bool = False,
    live_board_id: str | None = None,
    live_usb_topology: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Verify connected device matches plan device_identity without writing raw PII/NV to logs."""
    identity = plan.get("device_identity")
    if not identity or not isinstance(identity, dict):
        raise RuntimeError("Flash plan missing target device_identity binding; re-run `kit.py build`")

    unit_specs = identity.get("unit_identity_partitions") or {}
    if identity.get("identity_strength") != "strong" or not unit_specs or not identity.get("unit_identity_sha256"):
        legacy = " The legacy confirmation option cannot authorize writing." if confirm_weak_identity else ""
        raise RuntimeError(
            "Target device identity is weak/insufficient (missing non-zero per-unit calibration/identity digest). "
            f"Capture a strongly identified backup and rebuild the plan.{legacy}"
        )
    if live_board_id and identity.get("board_id") and str(live_board_id) != str(identity["board_id"]):
        raise RuntimeError(f"Target board_id mismatch: plan={identity['board_id']} vs live={live_board_id}")
    if live_usb_topology and identity.get("usb_topology"):
        for k in ("bus", "port_path", "serial"):
            pv = identity["usb_topology"].get(k)
            lv = live_usb_topology.get(k)
            if pv and lv and str(pv) != str(lv):
                raise RuntimeError(
                    f"Target USB topology mismatch ({k}): "
                    f"plan={_redact_topology_val(k, pv)} vs live={_redact_topology_val(k, lv)}"
                )

    live_part_records: dict[str, dict[str, Any]] = {}
    for pname, spec in sorted(unit_specs.items()):
        sz = int(spec["size_bytes"])
        probe_name = f"_{pname}_id_probe.bin"
        try:
            raw = sess.read_part(pname, sz, probe_name)
        finally:
            sess.safe_unlink(probe_name)  # numbers of the SIM and the device: not even a failed read leaves them behind
        digest, _ = hash_identity_partition_bytes(
            pname, raw, volatile_mask=spec.get("volatile_mask"), auto_detect=False
        )
        if not usable_identity_data(raw):
            raise RuntimeError(f"Live identity partition '{pname}' unexpectedly all-zero or erased on target")
        if digest != spec["sha256"]:
            raise RuntimeError(
                f"Target device identity mismatch on read-only '{pname}': connected hardware is NOT the backup source device"
            )
        live_part_records[pname] = {"size_bytes": len(raw), "sha256": digest}

    if unit_specs:
        live_unit = compute_unit_identity_digest(live_part_records)
        if live_unit["unit_identity_sha256"] != identity["unit_identity_sha256"]:
            raise RuntimeError("Target unit_identity_sha256 mismatch against bound flash plan")

    # Cross-check immutable stock firmware partition (vendor_boot_{android_slot} derived strictly from validated slot literal)
    fw = identity.get("firmware_build") or {}
    android_slot = str(plan.get("android_slot") or identity.get("android_slot") or fw.get("android_slot") or "a")
    if android_slot not in ("a", "b"):
        raise ValueError(f"Invalid android_slot in plan/identity: {android_slot!r}")
    vb_part = "vendor_boot_a" if android_slot == "a" else "vendor_boot_b"
    expected_vb_sha = fw.get(f"{vb_part}_sha256")
    if not expected_vb_sha:
        raise RuntimeError(f"Flash plan missing mandatory firmware_build.{vb_part}_sha256 verification digest")
    vb_sz = (Path(plan["backup_dir"]) / vb_part).stat().st_size
    probe_fn = f"_{vb_part}_id_probe.bin"
    try:
        vb_raw = sess.read_part(vb_part, vb_sz, probe_fn)
    finally:
        sess.safe_unlink(probe_fn)
    if sha256_bytes(vb_raw) != expected_vb_sha:
        raise RuntimeError(f"Target {vb_part} firmware build digest mismatch against backup/plan")

    return {
        "verified": True,
        "identity_strength": identity.get("identity_strength"),
        "verified_sources": sorted(live_part_records.keys()),
        "unit_identity_sha256": identity.get("unit_identity_sha256"),
    }


def execute_flash(
    plan_path: Path,
    *,
    tools_dir: Path = DEFAULT_TOOLS_DIR,
    webui_password: str | None = None,
    webui_host: str = "auto",
    openwrt_host: str = "192.168.77.1",
    auth_context: AuthContext | None = None,
    adb_serial: str | None = None,
    execute: bool = False,
    spd_mode: str = "auto",
    usb_dev: str | None = None,
    confirm_weak_identity: bool = False,
    allow_dirty_target: bool = False,
    board_id: str | None = None,
    usb_topology: dict[str, Any] | None = None,
    active_session: SpdSession | None = None,
    expected_plan_sha256: str | None = None,
    wait_sec: int = 90,
    on_wait_brom: Callable[[], None] | None = None,
    resize_request: tuple[Any, Path] | None = None,
) -> dict[str, Any]:
    """Execute or dry-run a verified flash_plan.json with full readback verification and safe failure handling.

    All offline preflight (backup re-hash, plan safety, staging/disk checks) runs BEFORE any BROM listener starts.
    Without ``active_session``, ``on_wait_brom`` (optional, caller-side notification; nothing is printed here so
    kit.py stdout stays pure JSON) fires right before ``open_sprd4_session(wait_sec=wait_sec)`` arms spd_dump, so the
    handshake is followed immediately by ``before.xml``. With ``active_session``, the offline preflight pulses its
    throttled ``keepalive_ping`` so the held FDL2 session never idles into its ~15-20 s timeout.
    """
    if is_link_or_reparse(plan_path):
        raise ValueError(f"Refusing symlink/reparse flash_plan.json: {plan_path}")
    plan_raw = plan_path.read_bytes()
    plan_sha256 = sha256_bytes(plan_raw)
    expected_plan_sha256 = normalize_sha256(expected_plan_sha256)
    plan: Any = None
    parse_exc: Exception | None = None
    try:
        plan = json.loads(plan_raw.decode("utf-8"))
    except Exception as exc:
        parse_exc = exc

    if not execute:
        if expected_plan_sha256 and plan_sha256 != expected_plan_sha256:
            raise ValueError(
                f"Approved flash_plan.json SHA-256 mismatch inside execute_flash: {plan_sha256} != {expected_plan_sha256}"
            )
        if parse_exc is not None:
            raise parse_exc
        legacy = validate_plan_safety(plan, recorded_plan=(plan_path, plan_sha256))
        return {
            "dry_run": True,
            **({"resume_only": True, "resume_init_boot_sha256": legacy.digest} if legacy else {}),
            "device_mutated": False,
            "device_rebooted": False,
            "plan_sha256": plan_sha256,
            "profile": plan["profile"],
            "spd_mode": spd_mode,
            "operations": [
                {"op": o["op"], "partition": o["partition"], "size_bytes": o["size_bytes"]}
                for o in plan["operations"]
            ],
        }

    out_dir_raw = plan.get("out_dir") if isinstance(plan, dict) else None
    out_dir_p = Path(out_dir_raw) if out_dir_raw else None
    if _has_unsafe_link(plan_path):
        raise ValueError(f"Refusing symlink/reparse flash_plan.json: {plan_path}")
    if out_dir_p is not None and _has_unsafe_link(out_dir_p):
        raise ValueError(f"Refusing symlink/reparse out_dir: {out_dir_p}")
    lock_roots = [plan_path.parent] + ([out_dir_p] if out_dir_p is not None else [])
    ws_locks = _acquire_workspace_locks(lock_roots)
    stage_dir: Path | None = None
    sess: Any = None
    session_closed = False
    try:
        if expected_plan_sha256 and plan_sha256 != expected_plan_sha256:
            raise ValueError(
                f"Approved flash_plan.json SHA-256 mismatch inside execute_flash: {plan_sha256} != {expected_plan_sha256}"
            )
        if parse_exc is not None:
            raise parse_exc

        # Verify backup integrity BEFORE validate_plan_safety() parses partition_list.xml so malformed XML
        # always overwrites any stale checks_passed=true verification_report.json on disk (even on legacy plans
        # missing backup_sha256sums_sha256).
        backup_dir_raw = plan.get("backup_dir")
        if not backup_dir_raw:
            raise ValueError("Flash plan missing backup_dir")
        backup_dir = Path(backup_dir_raw)
        import repartition_tools as rp

        partition_state = rp.pending(plan_path.parent)
        if resize_request is None and (partition_state or backup_dir.parent.name == rp.RUN_DIR_NAME):
            raise ValueError("分区计划需要独立确认。" + rp.NEXT_STEP)
        if resize_request is not None:
            resize_args, original_backup = resize_request
            if (not expected_plan_sha256 or allow_dirty_target or plan["profile"] != rp.PROFILE
                    or expected_plan_sha256 != resize_args.expected_plan_sha256):
                raise ValueError("分区与刷机批准信息不一致")
            rp.require_approval(resize_args, rp.plan_repartition(original_backup, plan_path.parent,
                                size=rp.request(resize_args), profile=resize_args.profile))
        if _has_unsafe_link(backup_dir):
            raise ValueError(f"Refusing symlink/reparse backup_dir: {backup_dir}")
        sums_path = backup_dir / "SHA256SUMS.txt"
        expected_sums_sha = plan.get("backup_sha256sums_sha256")
        from brom_backup import verify_backup_dir

        # Held FDL2 session (single-session backup -> flash): keep it alive through the offline hashing.
        held_hb = session_heartbeat(active_session)
        bak_rep = verify_backup_dir(
            backup_dir,
            require_complete_table=True,
            require_existing_manifest=True,
            heartbeat_fn=held_hb,
        )
        cov = bak_rep.get("backup_coverage") or {}
        if not cov.get("flashed_targets_and_boot_slots_covered", False):
            raise ValueError(f"Backup missing required boot/target partition coverage: {cov}")
        verified_parts = set(bak_rep.get("verified_partitions") or [])
        for op in plan.get("operations") or []:
            part_name = op.get("partition")
            if part_name and part_name not in verified_parts:
                raise ValueError(f"Backup missing verified pre-flash dump for target partition {part_name!r}")
        if not expected_sums_sha:
            raise ValueError(
                "Flash plan missing backup_sha256sums_sha256; rebuild flash_plan.json from the verified backup before live flashing."
            )
        if sha256_file(sums_path) != expected_sums_sha:
            raise ValueError("Backup SHA256SUMS.txt digest changed after flash_plan.json was built")

        validate_plan_safety(plan, heartbeat_fn=held_hb)

        run_dir = Path(plan["out_dir"]) / "flash-run"
        if _has_unsafe_link(run_dir):
            raise ValueError(f"Refusing symlink/reparse flash-run directory: {run_dir}")
        run_dir.mkdir(parents=True, exist_ok=True)
        earlier, half_written = unresolved_write(run_dir / "flash_state.json"), unfinished_partitions(run_dir)
        _refuse_plan_that_hides_an_interrupted_write(plan, earlier, half_written, allow_dirty_target=allow_dirty_target)
        attempt_id = {"plan_sha256": plan_sha256, "unit_identity_sha256": _plan_unit(plan)}
        # The record of a finished flash stays true, and --resume needs it, until this attempt really writes something.
        finished_before = _finished_flash_on_record(run_dir)
        stage_dir = _make_private_stage_dir(run_dir, prefix=".stage-")
        fr_run_res = run_dir / "flash_result.json"
        if is_link_or_reparse(fr_run_res):
            raise ValueError(f"Refusing symlink/reparse flash_result.json: {fr_run_res}")
        prefer_var = "termux-usb" if spd_mode == "termux-usb" else ("su" if spd_mode == "su" else None)
        expected_xml = parse_partition_xml(backup_dir / "partition_list.xml")

        # Preflight native staging paths & workspace disk capacity BEFORE opening BROM or mutating anything.
        for o in plan["operations"]:
            cand_p = stage_dir / f"{'0' * 16}_{o['partition']}.verified.img"
            cand_s = _token(str(cand_p)).strip('"')
            if any(ord(c) < 32 for c in cand_s):
                raise ValueError(f"Unsafe control characters in staging path: {cand_p}")
            if sys.platform == "win32":
                tail_s = cand_s[2:] if (len(cand_s) >= 2 and cand_s[1] == ":") else cand_s
                if any(ch in tail_s for ch in ('*', '?', '"', '<', '>', '|')):
                    raise ValueError(f"Illegal Windows characters in staging path: {cand_p}")
                try:
                    cand_s.encode("mbcs", errors="strict")
                except UnicodeEncodeError as exc:
                    raise ValueError(f"Staging path incompatible with Windows mbcs narrow C tools: {cand_p}") from exc
                if len(cand_s) > 240:
                    raise ValueError(f"Staging path exceeds safe native Windows tool length (240 chars): {cand_p}")
        max_stage_bytes = max((int(o["size_bytes"]) for o in plan["operations"]), default=0)
        snap_reserve = (
            int(expected_xml.get("fulldumpdb") or (backup_dir / "fulldumpdb").stat().st_size)
            if any(o.get("partition") == "fulldumpdb" for o in plan["operations"]) and (backup_dir / "fulldumpdb").is_file()
            else 0
        )
        required_free = 2 * max_stage_bytes + snap_reserve + (32 << 20)  # the staged image and its readback
        avail_free = shutil.disk_usage(stage_dir).free
        if avail_free < required_free:
            raise RuntimeError(
                f"Insufficient free disk space in workspace staging directory {stage_dir}: "
                f"need >= {required_free} B, available={avail_free} B"
            )

        sess = active_session
        reused_session = active_session is not None
        if sess is not None:
            if getattr(sess, "work_dir", None) != run_dir and hasattr(sess, "switch_dir"):
                sess.switch_dir(run_dir)
        else:
            spd_dump = resolve_tool("spd_dump", tools_dir, prefer_variant=prefer_var)
            try:
                # Every offline precheck is done: arm spd_dump only now, so the FDL2 handshake is followed
                # immediately by before.xml / precheck_identity (zero idle gap after the user plugs in).
                if on_wait_brom is not None:
                    on_wait_brom()
                sess, _ = open_sprd4_session(
                    spd_dump,
                    run_dir,
                    wait_sec=wait_sec,
                    tools_dir=tools_dir,
                    spd_mode=spd_mode,
                    usb_dev=usb_dev,
                    webui_password=webui_password,
                    webui_host=webui_host,
                    openwrt_host=openwrt_host,
                    auth_context=auth_context,
                    adb_serial=adb_serial,
                    webui_timeout_sec=90.0,
                    session_cls=_SpdSession,
                    webui_trigger_fn=trigger_zte_webui_reboot,
                )
            except Exception as exc:
                fail_state = {
                    "status": "FLASH_FAILED",
                    "profile": plan["profile"],
                    **attempt_id,
                    "failed_stage": "connect_sprd4",
                    "error": str(exc) or "Failed to connect to F50 Pro SPRD4/BROM port",
                    "device_mutated": earlier is not None,
                    "earlier_interruption": earlier,
                    "reset_sent": False,
                    "slot_switched": False,
                    "auto_rollback_attempted": False,
                    "verified_partitions": [],
                    "pending_operations": [
                        {"op": o["op"], "partition": o["partition"], "offset": o.get("offset", 0), "size_bytes": o["size_bytes"]}
                        for o in plan["operations"]
                    ],
                    "log_path": str(run_dir / "spd_dump_flash.log"),
                }
                if not finished_before:
                    write_json(run_dir / "flash_state.json", fail_state)
                    unlink_retrying(fr_run_res)
                raise RuntimeError(fail_state["error"]) from exc

        prof_cfg = PROFILES[plan["profile"]]
        android_slot = str(plan.get("android_slot") or "a")
        openwrt_slot = str(plan.get("openwrt_slot") or opposite_slot(android_slot))
        allowlist = allowed_brom_ops_for_slots(plan["profile"], android_slot=android_slot, openwrt_slot=openwrt_slot)
        ow_init_boot_part = f"init_boot_{openwrt_slot}"

        w_ops = [o for o in plan["operations"] if o["op"] in ("w", "w_force")]
        w_ops.sort(key=lambda o: (o["partition"] == ow_init_boot_part, o["partition"] == "fulldumpdb"))
        wof_ops = [o for o in plan["operations"] if o["op"] == "wof"]
        ordered_ops = [*w_ops, *wof_ops]

        results: dict[str, Any] = {}
        verified_partitions: list[dict[str, Any]] = []
        completed_keys: set[tuple[str, str, int]] = set()
        pre_overwrite_snapshots: dict[str, dict[str, Any]] = {}
        pre_read_cache: dict[tuple[str, str, int], bytes] = {}
        accepted_live_bcab: bytes | None = None
        reconciling_committed_bcab = False
        any_write_attempted = False
        active_slot = str(plan.get("expected_live_misc_suffix") or f"_{android_slot}")[1:]
        # A responsive diagnostic channel does not establish a safe boot target.
        unsafe_boot_control = True
        failed_stage = "precheck_gpt"

        def _op_key(o: dict[str, Any]) -> tuple[str, str, int]:
            return (o["op"], o["partition"], int(o.get("offset", 0)))

        def _write_starts() -> None:
            """On disk before the first write: from here on "no record of a write" really means that none was sent."""
            nonlocal any_write_attempted
            if not any_write_attempted:
                # First, so that a file held by a virus scanner stops this while the records still say "not written".
                old_result = fr_run_res.read_bytes() if fr_run_res.is_file() else None
                if not unlink_retrying(fr_run_res):
                    raise RuntimeError(f"文件被其他程序占用，还没有写入设备，请稍后重试 / file in use, nothing written: {fr_run_res}")
                writing = {
                    "status": "FLASH_WRITING",
                    "profile": plan["profile"],
                    **attempt_id,
                    "failed_stage": failed_stage,
                    "device_mutated": True,
                    "pending_operations": [
                        {"op": o["op"], "partition": o["partition"], "offset": o.get("offset", 0), "size_bytes": o["size_bytes"]}
                        for o in ordered_ops
                    ],
                }
                try:
                    write_json(run_dir / "flash_state.json", writing)
                except OSError:
                    if old_result is not None:  # nothing was sent: the finished flash can still be continued
                        fr_run_res.write_bytes(old_result)
                    raise
            any_write_attempted = True

        def _check_offset_write(op: dict[str, Any], before_full: bytes) -> tuple[bytes, bool, bool]:
            """Refuse an unsafe offset write. Returns its bytes, whether they are there already, and whether an unknown
            preimage was accepted. Runs before the first write of any partition, and again right before this one."""
            part, offset, sz = op["partition"], int(op["offset"]), op["size_bytes"]
            wof_file = Path(op["file"])
            if is_link_or_reparse(wof_file):
                raise ValueError(f"Refusing symlink/reparse offset artifact: {wof_file}")
            data = wof_file.read_bytes()
            data_sha = sha256_bytes(data)
            if len(data) != sz or data_sha != op["sha256"]:
                raise RuntimeError(
                    f"Offset write artifact changed after plan validation on {part}+{offset}: "
                    f"len={len(data)}/{sz}, sha={data_sha} != {op['sha256']}"
                )
            is_bcab = part == "misc" and offset == MISC_BC_OFFSET
            live = before_full[offset : offset + sz]
            if live == data:
                return data, True, False
            if (
                reconciling_committed_bcab
                and is_bcab
                and _is_expected_openwrt_bcab_drift(live, data, android_slot=android_slot, openwrt_slot=openwrt_slot)
            ):
                openwrt = parse_boot_control(before_full)["slots"][openwrt_slot]
                # Without any tries left U-Boot does not start OpenWrt any more: write the block again.
                return data, bool(openwrt["successful"] or openwrt["tries_remaining"]), False
            live_sha, exp_before = sha256_bytes(live), op.get("expected_before_sha256")
            if not allow_dirty_target:
                if not exp_before:
                    raise RuntimeError(
                        f"Flash plan missing expected_before_sha256 baseline for {part}+{offset}; "
                        "rebuild from a complete backup or pass allow_dirty_target=True."
                    )
                if live_sha != exp_before:
                    expected_bcab_drift = (
                        is_bcab
                        and is_ow_active_plan
                        and len(stock_misc_bytes) >= offset + sz
                        and _is_expected_openwrt_bcab_drift(
                            live, stock_misc_bytes[offset : offset + sz], android_slot=android_slot, openwrt_slot=openwrt_slot
                        )
                    )
                    if not expected_bcab_drift and live != accepted_live_bcab:
                        raise RuntimeError(
                            f"Live {part}+{offset} state differs from verified backup baseline before wof "
                            f"(live={live_sha} != backup={exp_before}); pass --resume if BROM flash already succeeded or --allow-dirty-target."
                        )
                return data, False, False
            if not is_bcab:
                return data, False, False
            bcab = parse_boot_control(before_full)
            fallback = (bcab.get("slots") or {}).get(android_slot) or {}
            if fallback.get("verity_corrupted") or bcab.get("suffix") not in (f"_{android_slot}", f"_{openwrt_slot}") or not (
                fallback.get("successful") or fallback.get("tries_remaining")
            ):
                raise RuntimeError(
                    f"Unsafe live misc+2048 BCAB under allow_dirty_target=True "
                    f"(suffix={bcab.get('suffix')!r}, missing bootable Android fallback _{android_slot})"
                )
            return data, False, not exp_before or live_sha != exp_before

        resize_result = None
        try:
            if resize_request is not None:
                failed_stage = "repartition"
                resize_result = rp.execute_repartition(sess, original_backup, plan_path.parent, resize_args, plan,
                                                       board_id=board_id, topology=usb_topology)
                failed_stage = "precheck_gpt"
            before_tbl = sess.table("before.xml")
            if dict(before_tbl) != expected_xml:
                raise RuntimeError("Live GPT partition table differs from verified backup")

            failed_stage = "precheck_identity"
            identity_check = _verify_live_target_identity(
                sess,
                plan,
                confirm_weak_identity=confirm_weak_identity,
                live_board_id=board_id,
                live_usb_topology=usb_topology,
            )

            # Pre-write live misc BCAB slot check BEFORE the first full-partition write (protects against post-backup OTA slot switches).
            failed_stage = "precheck_misc_slot"
            stock_misc_p = backup_dir / "misc"
            if not stock_misc_p.is_file():
                raise FileNotFoundError(f"Backup missing required misc partition image for pre-write slot check: {stock_misc_p}")
            stock_misc_bytes = stock_misc_p.read_bytes()
            live_misc_pre = sess.read_part("misc", len(stock_misc_bytes), "misc_id_probe_slot.bin")
            sess.safe_unlink("misc_id_probe_slot.bin")
            live_bcab_pre = parse_boot_control(live_misc_pre)
            active_slot = str(live_bcab_pre.get("suffix") or "")[1:]
            next_slot = preferred_slot(live_bcab_pre)
            if live_bcab_pre["slots"][android_slot]["verity_corrupted"]:
                raise RuntimeError(f"Android _{android_slot} is marked verity_corrupted. Refusing to rely on this slot.")
            if next_slot and next_slot != active_slot:
                active_slot = next_slot  # the failure path must protect the slot that would actually boot
                # Expired OpenWrt trials fall back to Android and can be rearmed after full readback below.
                # The opposite direction would overwrite the system selected for the next boot.
                if next_slot == openwrt_slot:
                    raise RuntimeError("启动标记与下次启动槽不一致，已停止写入。 / Live misc boot priority conflicts with suffix")
            try:
                require_android_fallback(live_bcab_pre, android_slot)
            except ValueError as exc:
                raise RuntimeError(str(exc)) from exc
            unsafe_boot_control = False
            expected_misc_suffix = str(plan.get("expected_live_misc_suffix") or f"_{android_slot}")
            is_ow_active_plan = bool((plan.get("non_fresh_detected") or {}).get("openwrt_active_in_misc")) and (
                expected_misc_suffix == f"_{openwrt_slot}"
            )
            if not prof_cfg["openwrt"] and live_bcab_pre.get("suffix") != f"_{android_slot}":
                raise RuntimeError(
                    f"Live misc+2048 active slot ({live_bcab_pre.get('suffix')!r}) indicates OpenWrt is active; "
                    f"Profile {plan['profile']} requires active Android slot '_{android_slot}'."
                )
            misc_wof = next(
                (o for o in wof_ops if o["partition"] == "misc" and int(o.get("offset", 0)) == MISC_BC_OFFSET),
                None,
            )
            live_slice = live_misc_pre[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] if len(live_misc_pre) >= MISC_BC_OFFSET + 32 else b""
            if live_bcab_pre.get("suffix") != expected_misc_suffix:
                if misc_wof is not None and len(live_slice) == 32:
                    planned_trial = Path(misc_wof["file"]).read_bytes()
                    if live_slice == planned_trial or _is_expected_openwrt_bcab_drift(
                        live_slice, planned_trial, android_slot=android_slot, openwrt_slot=openwrt_slot
                    ):
                        reconciling_committed_bcab = True
                if not reconciling_committed_bcab:
                    raise RuntimeError(
                        f"Live misc+2048 active slot ({live_bcab_pre.get('suffix')!r}) differs from plan's "
                        f"expected slot ({expected_misc_suffix!r}); re-backup and rebuild plan before flashing."
                    )
            elif len(stock_misc_bytes) >= MISC_BC_OFFSET + 32:
                stock_slice = stock_misc_bytes[MISC_BC_OFFSET : MISC_BC_OFFSET + 32]
                planned_trial = Path(misc_wof["file"]).read_bytes() if misc_wof is not None else b""
                live_matches_planned = (
                    misc_wof is not None
                    and len(live_slice) == 32
                    and (
                        live_slice == planned_trial
                        or _is_expected_openwrt_bcab_drift(
                            live_slice, planned_trial, android_slot=android_slot, openwrt_slot=openwrt_slot
                        )
                    )
                )
                if is_ow_active_plan:
                    live_matches_stock_drift = _is_expected_openwrt_bcab_drift(
                        live_slice, stock_slice, android_slot=android_slot, openwrt_slot=openwrt_slot
                    )
                else:
                    # Active Android: bootctrl may finalize the slot / U-Boot may decrement tries after the backup reboot.
                    live_matches_stock_drift = _is_expected_android_bcab_drift(
                        live_slice, stock_slice, android_slot=android_slot, openwrt_slot=openwrt_slot
                    )
                if live_slice != stock_slice:
                    if live_matches_stock_drift:
                        accepted_live_bcab = live_slice  # the last write must not refuse what was accepted before the first
                    else:
                        if is_ow_active_plan and live_matches_planned:
                            reconciling_committed_bcab = True
                        if not reconciling_committed_bcab and not allow_dirty_target:
                            raise RuntimeError(
                                "Live misc+2048 BCAB changed since backup was captured; refusing stale plan before any partition write. "
                                f"backup[{_bcab_brief(stock_slice)}] vs live[{_bcab_brief(live_slice)}]. "
                                "No partition was written; re-run the read-only backup into a NEW directory and rebuild the plan."
                            )
                # Disambiguate same-slot trial resets where booted BCAB overlaps stock or stock-drift tries (e.g., 2 -> 3 -> 2 or 2 -> 3 -> 1).
                if not reconciling_committed_bcab and is_ow_active_plan and live_matches_planned:
                    probe_ok = True
                    any_target_proven = False
                    all_exact_target = True
                    for op_probe in w_ops:
                        p_probe = op_probe["partition"]
                        sz_probe = int(op_probe["size_bytes"])
                        f_probe = Path(op_probe["file"])
                        failed_stage = f"precheck_reconcile_probe:{p_probe}"
                        raw_probe = sess.read_part(p_probe, sz_probe, f"{p_probe}_reconcile_probe.bin")
                        sess.safe_unlink(f"{p_probe}_reconcile_probe.bin")
                        pre_read_cache[_op_key(op_probe)] = raw_probe
                        probe_sha = sha256_bytes(raw_probe)
                        if probe_sha == op_probe["sha256"]:
                            # Only as much as the backup holds: spd_dump saves signed images without their padding.
                            before_len = int(op_probe.get("expected_before_size_bytes") or sz_probe)
                            before_sha = sha256_bytes(raw_probe[:before_len])
                            if op_probe.get("expected_before_sha256") and before_sha != op_probe["expected_before_sha256"]:
                                any_target_proven = True
                            continue
                        if p_probe == f"boot_{openwrt_slot}":
                            all_exact_target = False
                            target_boot_p = f_probe.read_bytes()
                            if _is_expected_openwrt_boot_log_drift(raw_probe, target_boot_p):
                                bak_boot_path = backup_dir / p_probe
                                if bak_boot_path.is_file():
                                    bak_boot_p = bak_boot_path.read_bytes()[: len(raw_probe)]
                                    if (
                                        raw_probe != bak_boot_p
                                        and bak_boot_p != target_boot_p
                                        and not _is_expected_openwrt_boot_log_drift(raw_probe, bak_boot_p)
                                        and not _is_expected_openwrt_boot_log_drift(bak_boot_p, target_boot_p)
                                    ):
                                        any_target_proven = True
                                continue
                        if p_probe == "fulldumpdb":
                            all_exact_target = False
                            with f_probe.open("rb") as tfh:
                                target_hdr_p = tfh.read(4096)
                            if _is_mounted_since(raw_probe[:4096], target_hdr_p):
                                if (backup_dir / "fulldumpdb").is_file():
                                    with (backup_dir / "fulldumpdb").open("rb") as bfh:
                                        bak_hdr_p = bfh.read(4096)
                                    same_ext4_vol = (
                                        _has_ext4_magic(bak_hdr_p)
                                        and _has_ext4_magic(target_hdr_p)
                                        and bak_hdr_p[0x468:0x478] == target_hdr_p[0x468:0x478]
                                    )
                                    if (
                                        raw_probe[:4096] != bak_hdr_p
                                        and bak_hdr_p != target_hdr_p
                                        and not same_ext4_vol
                                        and not _is_expected_openwrt_ext4_drift(raw_probe[:4096], bak_hdr_p)
                                        and not _is_expected_openwrt_ext4_drift(bak_hdr_p, target_hdr_p)
                                    ):
                                        any_target_proven = True
                                continue
                        probe_ok = False
                        break
                    if probe_ok and (
                        any_target_proven
                        or (bool(w_ops) and all_exact_target and live_slice == planned_trial)
                    ):
                        reconciling_committed_bcab = True
                    else:
                        pre_read_cache.clear()

            # Live omitted-DSP precondition: if l_agdsp_<openwrt_slot> is omitted from w_ops, require known positive capacity & all-zero live bytes.
            if prof_cfg["openwrt"]:
                agdsp_ow = f"l_agdsp_{openwrt_slot}"
                if not any(o["partition"] == agdsp_ow for o in w_ops):
                    agdsp_cap = int(expected_xml.get(agdsp_ow) or 0)
                    if (agdsp_ow in expected_xml) or (agdsp_ow in before_tbl) or (backup_dir / agdsp_ow).is_file():
                        if agdsp_cap <= 0:
                            raise RuntimeError(
                                f"Cannot verify omitted DSP partition {agdsp_ow}: GPT capacity is missing or zero ({agdsp_cap}); "
                                "refusing to skip live zero check."
                            )
                        failed_stage = f"precheck_omitted_dsp:{agdsp_ow}"
                        live_agdsp = sess.read_part(agdsp_ow, agdsp_cap, f"{agdsp_ow}_precheck.bin")
                        sess.safe_unlink(f"{agdsp_ow}_precheck.bin")
                        if len(live_agdsp) != agdsp_cap or any(live_agdsp):
                            raise RuntimeError(
                                f"Live {agdsp_ow} is unexpectedly non-zero on device despite being omitted from flash plan; "
                                f"capture a fresh backup and rebuild plan so {agdsp_ow} is zero-wiped before switching slots."
                            )

            # Pre-check ALL planned must-be-all-zero DSP partitions BEFORE any partition write begins.
            for op in w_ops:
                part = op["partition"]
                if not allowlist[part].get("must_be_all_zero"):
                    continue
                sz = op["size_bytes"]
                failed_stage = f"precheck_dsp:{part}"
                live_dsp = sess.read_part(part, sz, f"{part}_dsp_pre.bin")
                sess.safe_unlink(f"{part}_dsp_pre.bin")
                live_dsp_sha = sha256_bytes(live_dsp)
                if live_dsp_sha == op["sha256"]:
                    continue
                if reconciling_committed_bcab:
                    raise RuntimeError(
                        f"Live misc+2048 already holds committed OpenWrt trial BCAB, but partition '{part}' "
                        f"({live_dsp_sha}) does not match target digest ({op['sha256']}); refusing partial flash while slot _{openwrt_slot} is active."
                    )
                bak_zero_p = backup_dir / part
                exp_before = op.get("expected_before_sha256")
                before_len = int(op.get("expected_before_size_bytes") or sz)
                if (
                    not exp_before
                    or before_len != sz
                    or len(live_dsp) != sz
                    or not bak_zero_p.is_file()
                    or bak_zero_p.stat().st_size != sz
                    or exp_before != sha256_file(bak_zero_p)
                ):
                    raise RuntimeError(
                        f"Zero-wipe baseline mismatch or incomplete preimage for {part}; rebuild plan from full verified backup."
                    )
                if live_dsp_sha != exp_before and not _is_interrupted_zero_wipe(live_dsp, bak_zero_p):
                    raise RuntimeError(
                        f"Live partition {part} differs from verified backup baseline before write "
                        f"(live={live_dsp_sha} != backup={exp_before}); take a fresh backup into a new directory and rebuild the plan."
                    )

            # Every partition is read, checked and, where needed, saved before the first write: a refusal then leaves
            # the device as it was, not with half of the partitions replaced.
            todo: list[tuple[dict[str, Any], str | None]] = []
            for op in w_ops:
                part = op["partition"]
                fpath = Path(op["file"])
                sz = op["size_bytes"]
                exp_sha = op["sha256"]
                is_must_zero = bool(allowlist[part].get("must_be_all_zero"))

                failed_stage = f"pre_read:{part}"
                opk = _op_key(op)
                if opk in pre_read_cache:
                    existing = pre_read_cache.pop(opk)
                else:
                    existing = sess.read_part(part, sz, f"{part}_pre.bin")
                    sess.safe_unlink(f"{part}_pre.bin")
                existing_sha = sha256_bytes(existing)
                if existing_sha == exp_sha:
                    rec = {"partition": part, "method": "already_verified", "size_bytes": sz, "sha256": exp_sha}
                    results[part] = {"method": "already_verified", "sha256": exp_sha}
                    verified_partitions.append(rec)
                    completed_keys.add(opk)
                    continue
                if reconciling_committed_bcab:
                    unsafe_boot_control = True
                    post_boot_drift_ok = False
                    drift_scope = ""
                    if part in half_written or not _verified_before_boot(run_dir, plan_sha256, _plan_unit(plan), op):
                        raise RuntimeError(f"Live misc+2048 already holds committed OpenWrt trial BCAB, but partition "
                                           f"'{part}' does not match target digest and has no uninterrupted full readback "
                                           "for this device and plan. "
                                           "Keep power connected. Refusing to overwrite or skip it.")
                    if part == f"boot_{openwrt_slot}":
                        post_boot_drift_ok = _is_expected_openwrt_boot_log_drift(existing, fpath.read_bytes())
                        drift_scope = "boot_log_bounded_window"
                    elif part == "fulldumpdb":
                        with fpath.open("rb") as tfh:
                            target_hdr = tfh.read(4096)
                            post_boot_drift_ok = _is_mounted_since(existing[:4096], target_hdr)
                            for pos in range(4096, len(existing), 1 << 20):
                                if not post_boot_drift_ok or tfh.read(1 << 20) != existing[pos:pos + (1 << 20)]:
                                    post_boot_drift_ok = False
                                    break
                            post_boot_drift_ok = post_boot_drift_ok and not tfh.read(1)
                        drift_scope = "ext4_superblock_header"
                    if post_boot_drift_ok:
                        rec = {
                            "partition": part,
                            "method": "already_verified_post_boot_drift",
                            "original_verified_sha256": exp_sha,
                            "size_bytes": sz,
                            "observed_sha256": existing_sha,
                            "expected_sha256": exp_sha,
                            "verified_scope": drift_scope,
                        }
                        results[part] = {
                            "method": "already_verified_post_boot_drift",
                            "observed_sha256": existing_sha,
                            "expected_sha256": exp_sha,
                            "verified_scope": drift_scope,
                        }
                        verified_partitions.append(rec)
                        completed_keys.add(opk)
                        continue
                    raise RuntimeError(
                        f"Live misc+2048 already holds committed OpenWrt trial BCAB, but partition '{part}' "
                        f"({existing_sha}) does not match target digest ({exp_sha}); refusing partial flash while slot _{openwrt_slot} is active."
                    )
                exp_before = op.get("expected_before_sha256")
                before_len = int(op.get("expected_before_size_bytes") or sz)
                live_before_sha = sha256_bytes(existing[:before_len]) if before_len < len(existing) else existing_sha
                need_fulldump_snapshot = False
                resumed_zero_wipe = False
                resumed_write = False
                if not allow_dirty_target or is_must_zero:
                    if not exp_before:
                        raise RuntimeError(
                            f"Flash plan missing expected_before_sha256 baseline for {part}; "
                            "rebuild from a complete backup."
                        )
                    if is_must_zero:
                        bak_zero_p = backup_dir / part
                        if (
                            before_len != sz
                            or len(existing) != sz
                            or not bak_zero_p.is_file()
                            or bak_zero_p.stat().st_size != sz
                            or exp_before != sha256_file(bak_zero_p)
                        ):
                            raise RuntimeError(
                                f"Zero-wipe baseline mismatch or incomplete preimage for {part}; rebuild plan from full verified backup."
                            )
                    if is_must_zero and live_before_sha != exp_before:
                        # A prior attempt died mid-zeroing (FDL2 'w' stall): zero prefix + untouched backup suffix.
                        resumed_zero_wipe = _is_interrupted_zero_wipe(existing, backup_dir / part)
                    if live_before_sha != exp_before and not resumed_zero_wipe:
                        # Active OpenWrt mounts fulldumpdb RW as '/' between backup and flash, updating ext4 superblock/journal,
                        # and early-recorder writes bounded boot diagnostics into boot_<openwrt_slot>+0x3000000 tail.
                        rw_ext4_expected = False
                        if part == "fulldumpdb" and is_ow_active_plan and (backup_dir / "fulldumpdb").is_file():
                            with (backup_dir / "fulldumpdb").open("rb") as bfh:
                                bak_hdr = bfh.read(4096)
                            rw_ext4_expected = _is_expected_openwrt_ext4_drift(existing[:4096], bak_hdr)
                            need_fulldump_snapshot = rw_ext4_expected
                        boot_log_expected = False
                        if part == f"boot_{openwrt_slot}" and is_ow_active_plan and (backup_dir / part).is_file():
                            with (backup_dir / part).open("rb") as bfh:
                                bak_boot = bfh.read(len(existing))
                            boot_log_expected = _is_expected_openwrt_boot_log_drift(existing, bak_boot)
                        if not rw_ext4_expected and not boot_log_expected and not is_must_zero and (backup_dir / part).is_file():
                            # Power or cable lost in the middle of this very write: finish it.
                            with (backup_dir / part).open("rb") as bfh:
                                resumed_write = is_interrupted_write(existing, fpath.read_bytes(), bfh.read(len(existing)))
                            if not resumed_write and is_ow_active_plan and part in half_written:
                                # Our own record says that it was never finished, and the half-written OpenWrt may have
                                # started since and changed it. Nobody can use what is there; it is saved all the same.
                                resumed_write = True
                                failed_stage = f"snapshot_pre_overwrite:{part}"
                                if part == "fulldumpdb":
                                    need_fulldump_snapshot = True
                                else:
                                    pre_overwrite_snapshots[part] = _capture_exclusive_pre_overwrite_snapshot(run_dir, part, existing)
                        if not rw_ext4_expected and not boot_log_expected and not resumed_write:
                            raise RuntimeError(
                                f"Live partition {part} differs from verified backup baseline before write "
                                f"(live={live_before_sha} != backup={exp_before}); take a fresh backup or pass allow_dirty_target=True."
                            )
                elif part == "fulldumpdb" and (not exp_before or live_before_sha != exp_before):
                    need_fulldump_snapshot = bool(
                        (backup_dir / "fulldumpdb").is_file()
                        and (is_ow_active_plan or _has_ext4_magic(existing[:4096]) or any(existing))
                    )
                elif (not exp_before or live_before_sha != exp_before) and any(existing):
                    failed_stage = f"snapshot_pre_overwrite:{part}"
                    pre_overwrite_snapshots[part] = _capture_exclusive_pre_overwrite_snapshot(
                        run_dir, part, existing
                    )

                if need_fulldump_snapshot:
                    failed_stage = "snapshot_pre_overwrite:fulldumpdb"
                    full_cap = int(expected_xml.get("fulldumpdb") or (backup_dir / "fulldumpdb").stat().st_size)
                    pre_overwrite_snapshots["fulldumpdb"] = (
                        _capture_exclusive_pre_overwrite_snapshot(run_dir, "fulldumpdb", existing)
                        if len(existing) == full_cap
                        else _capture_large_snapshot(sess, run_dir, "fulldumpdb", full_cap)
                    )

                if before_len < len(existing) and part not in pre_overwrite_snapshots and any(existing[before_len:]):
                    # The backup ends with the signed image; keep what lies behind it before it is overwritten.
                    failed_stage = f"snapshot_pre_overwrite:{part}"
                    pre_overwrite_snapshots[part] = _capture_exclusive_pre_overwrite_snapshot(run_dir, part, existing)
                todo.append((op, "interrupted_zero_wipe" if resumed_zero_wipe else "interrupted_write" if resumed_write else None))

            for op in wof_ops:
                failed_stage = f"precheck_offset:{op['partition']}+{op['offset']}"
                _check_offset_write(op, live_misc_pre)  # misc is the only partition with an offset write

            # fulldumpdb comes before init_boot_<openwrt_slot>, which uses w_force + guard.
            for op, preimage in todo:
                part = op["partition"]
                fpath = Path(op["file"])
                sz = op["size_bytes"]
                exp_sha = op["sha256"]
                is_must_zero = bool(allowlist[part].get("must_be_all_zero"))

                failed_stage = f"stage_verified:{part}"
                if is_link_or_reparse(fpath):
                    raise ValueError(f"Refusing symlink/reparse artifact during staging: {fpath}")
                raw_img = fpath.read_bytes()
                if len(raw_img) != sz or sha256_bytes(raw_img) != exp_sha:
                    raise RuntimeError(f"Artifact changed before staging on {part}: expected {exp_sha}")
                if is_must_zero and any(raw_img):
                    raise RuntimeError(f"Zero-wipe artifact for {part} contains non-zero byte at staging")

                if not any(raw_img):
                    if op["op"] != "w":
                        raise RuntimeError(f"Refusing {op['op']} of an all-zero image to {part}")
                    # FDL2 stalls (LIBUSB_ERROR_PIPE -> NO_DEVICE) on the last packet of an all-zero 'w' to signed /
                    # coprocessor partitions: every all-zero target is zeroed with fenced 'e' + full zero readback.
                    failed_stage = f"write:{part}"
                    _write_starts()
                    erase_partition_fenced(sess, part)
                    failed_stage = f"readback:{part}"
                    rb_sha, rb_zero = read_partition_digest(sess, part, sz, "erase_rb", tmp_dir=run_dir)
                    if not rb_zero or rb_sha != exp_sha:
                        raise RuntimeError(f"Readback SHA mismatch on {part} after erase: {rb_sha} != {exp_sha}")
                    exec_method = "e"
                else:
                    staged_img = stage_dir / f"{secrets.token_hex(8)}_{part}.verified.img"
                    try:
                        staged_img.write_bytes(raw_img)
                        if os.name != "nt":
                            try:
                                os.chmod(staged_img, 0o600)
                            except OSError:
                                pass

                        failed_stage = f"write:{part}"
                        _write_starts()
                        if part == "fulldumpdb":
                            _retire_openwrt_host_key(Path(plan["out_dir"]))
                        if op["op"] == "w_force":
                            sess.cmd(["w_force", part, str(staged_img)], f"Force Write {part} Done", timeout=300)
                            failed_stage = f"gpt_recheck_after_force:{part}"
                            if sess.table("after_force.xml") != before_tbl:
                                raise RuntimeError("Partition table altered after w_force")
                        else:
                            sess.cmd(
                                ["w", part, str(staged_img)],
                                f"Write Part Done: {part},",
                                errs=("BSL_REP_", "incompatible", "failed", "Failed"),
                                timeout=300,
                            )

                        failed_stage = f"readback:{part}"
                        rb = sess.read_part(part, sz, f"{part}_rb.bin")
                        sess.safe_unlink(f"{part}_rb.bin")
                        rb_sha = sha256_bytes(rb)
                        if rb_sha != exp_sha:
                            raise RuntimeError(f"Readback SHA mismatch on {part}: {rb_sha} != {exp_sha}")
                    finally:
                        # An aborted spd_dump can still hold the staged image ([WinError 32]); never let cleanup
                        # replace the real failure. Leftovers are removed with stage_dir at the end.
                        unlink_retrying(staged_img)
                    exec_method = str(op["op"])

                rec = {"partition": part, "method": exec_method, "size_bytes": sz, "readback_sha256": rb_sha}
                results[part] = {"method": exec_method, "size_bytes": sz, "readback_sha256": rb_sha}
                if preimage:
                    rec["observed_preimage"] = results[part]["observed_preimage"] = preimage
                verified_partitions.append(rec)
                completed_keys.add(_op_key(op))

            # Offset writes (e.g. misc+2048 BCAB trial block) written LAST after all partitions verify
            final_misc = None
            for op in wof_ops:
                part = op["partition"]
                offset = int(op["offset"])
                sz = op["size_bytes"]
                exp_wof_sha = op["sha256"]
                unsafe_boot_control = True
                failed_stage = f"offset_pre_read:{part}+{offset}"
                before_full = sess.read_part(part, (backup_dir / part).stat().st_size, f"{part}_before.bin")
                sess.safe_unlink(f"{part}_before.bin")
                live_slice_sha = sha256_bytes(before_full[offset : offset + sz])
                data, already_there, wof_preimage_override = _check_offset_write(op, before_full)
                if already_there:
                    final_misc = before_full
                    rec = {"partition": f"{part}+{offset}", "method": "already_verified", "size_bytes": sz, "sha256": live_slice_sha}
                    results[f"{part}+{offset}"] = {"method": "already_verified", "sha256": live_slice_sha}
                    verified_partitions.append(rec)
                    completed_keys.add(_op_key(op))
                    continue
                if wof_preimage_override:
                    pre_overwrite_snapshots["misc"] = _capture_exclusive_pre_overwrite_snapshot(run_dir, "misc", before_full)
                staged_wof = stage_dir / f"{secrets.token_hex(8)}_{part}_{offset}_verified.bin"
                try:
                    staged_wof.write_bytes(data)
                    if os.name != "nt":
                        try:
                            os.chmod(staged_wof, 0o600)
                        except OSError:
                            pass
                    failed_stage = f"offset_write:{part}+{offset}"
                    _write_starts()
                    sess.cmd(["wof", part, offset, str(staged_wof)], "w_mem_to_part_offset: wrote to", timeout=60)
                    failed_stage = f"offset_readback:{part}+{offset}"
                    after_full = sess.read_part(part, len(before_full), f"{part}_after.bin")
                    final_misc = after_full
                    sess.safe_unlink(f"{part}_after.bin")
                    after_slice_sha = sha256_bytes(after_full[offset : offset + sz])
                    if after_slice_sha != exp_wof_sha or after_full != before_full[:offset] + data + before_full[offset + sz :]:
                        raise RuntimeError(f"Offset write safety check failed on {part}+{offset}")
                finally:
                    unlink_retrying(staged_wof)
                rec = {
                    "partition": f"{part}+{offset}",
                    "method": "wof",
                    "size_bytes": sz,
                    "sha256": exp_wof_sha,
                    "observed_preimage_sha256": live_slice_sha,
                }
                res_wof: dict[str, Any] = {"method": "wof", "sha256": exp_wof_sha, "observed_preimage_sha256": live_slice_sha}
                if wof_preimage_override:
                    rec["preimage_override"] = True
                    res_wof["preimage_override"] = True
                results[f"{part}+{offset}"] = res_wof
                verified_partitions.append(rec)
                completed_keys.add(_op_key(op))

            # Use the last full misc readback. Profile 1 never writes misc.
            failed_stage = "verify_next_boot"
            unsafe_boot_control = True
            if final_misc is None:
                final_misc = sess.read_part("misc", len(stock_misc_bytes), "misc_final.bin")
                sess.safe_unlink("misc_final.bin")
            final_control = parse_boot_control(final_misc)
            try:
                require_android_fallback(final_control, android_slot)
                if prof_cfg["openwrt"]:
                    validate_openwrt_bcab(final_misc[MISC_BC_OFFSET:MISC_BC_OFFSET + 32], openwrt_slot)
                elif preferred_slot(final_control) != android_slot or final_control["suffix"] != f"_{android_slot}":
                    raise ValueError("No bootable Android target after flash")
            except ValueError as exc:
                raise RuntimeError(str(exc)) from exc
            failed_stage = "completed"
            if any(o["partition"] == "misc" and int(o.get("offset", 0)) == MISC_BC_OFFSET for o in wof_ops):
                settle_boot_flag_records(run_dir)
            # l_agdsp of the OpenWrt slot is left out of a plan when it is empty already, which was checked above.
            dsp_done = [f"l_agdsp_{openwrt_slot}"] if prof_cfg["openwrt"] else []
            settle_unfinished_partitions(run_dir, [*(o["partition"] for o in w_ops), *dsp_done])
            if not prof_cfg["openwrt"]:  # profile 1 has just rewritten the whole Android slot
                _settle_android_stage(run_dir, sorted(o["partition"] for o in w_ops))
        except Exception as exc:
            diag = _probe_failure_diag(sess, exc)
            session_closed = True
            at_risk = set(half_written)
            # The saved interruption predates this run. A command may have written even when it raised.
            phase, _, target = failed_stage.partition(":")
            if any_write_attempted and phase in ("write", "readback", "gpt_recheck_after_force"):
                at_risk.add(target)
            boots_half_written = bool(
                unfinished_in_slot(at_risk, active_slot, "android" if active_slot == android_slot else "openwrt")
            )
            safe_abort_reboot = bool(
                resize_request is None and not any_write_attempted
                and not unsafe_boot_control
                and not boots_half_written
                and diag.get("responsive") is True
                and diag.get("transport_lost") is False
            )
            close_err: str | None = None
            try:
                sess.close(reboot=safe_abort_reboot)
            except Exception as close_exc:
                close_err = str(close_exc)
                diag["close_error"] = close_err
            if safe_abort_reboot:
                raw_rst = getattr(sess, "_reset_written", None)
                abort_reset_sent = raw_rst if isinstance(raw_rst, bool) else (close_err is None)
                diag["note"] = _abort_note(abort_reset_sent, earlier)
            else:
                abort_reset_sent = False
                if resize_request is not None:
                    diag["note"] = rp.NEXT_STEP
                    print("[WARN] " + rp.NEXT_STEP, file=sys.stderr, flush=True)
                elif unsafe_boot_control and not any_write_attempted:
                    diag["note"] = "未能确认安全的下次启动目标，未写入，也未发送重启命令。"
                    print(f"[WARN] {diag['note']}", file=sys.stderr, flush=True)
                elif boots_half_written and not any_write_attempted:
                    diag["note"] = (
                        f"这次没有写入，也没有让设备重启：它要启动的 _{active_slot} 槽上次没有写完整。"
                        "请先解决上面的错误，再用同一个方案重新刷完 / nothing written and not restarted: "
                        f"slot _{active_slot}, which it would boot, is still half written."
                    )
                    print(f"[WARN] {diag['note']}", file=sys.stderr, flush=True)
            pending = [
                {
                    "op": o["op"],
                    "partition": o["partition"],
                    "offset": o.get("offset", 0),
                    "size_bytes": o["size_bytes"],
                }
                for o in ordered_ops
                if _op_key(o) not in completed_keys
            ]
            fail_state = {
                "status": "FLASH_FAILED",
                "profile": plan["profile"],
                **attempt_id,
                "boots_half_written": boots_half_written,
                "failed_stage": failed_stage,
                "error": str(exc),
                "device_mutated": bool(any_write_attempted or earlier or (resize_request is not None and rp.pending(plan_path.parent))),
                "earlier_interruption": None if any_write_attempted else earlier,
                "safe_abort_reboot": bool(safe_abort_reboot),
                "reset_sent": bool(abort_reset_sent),
                "slot_switched": None if failed_stage.startswith(("offset_write:", "offset_readback:")) else False,
                "auto_rollback_attempted": False,
                "verified_partitions": verified_partitions,
                "pending_operations": pending,
                "diagnostic_channel": diag,
                "log_path": str(run_dir / ("spd_dump_session.log" if reused_session else "spd_dump_flash.log")),
            }
            if resize_request is not None:
                fail_state["resize_in_progress"] = True
                fail_state["next_step"] = rp.NEXT_STEP
            if any_write_attempted or not finished_before:
                write_json(run_dir / "flash_state.json", fail_state)
                unlink_retrying(fr_run_res)
            write_json(run_dir / "flash_failure_report.json", fail_state)
            raise

        # Persist BOTH flash_state.json and flash_result.json BEFORE attempting session close/reboot,
        # then update both with final reset_sent & close_warning so interrupted post-reset shutdown never loses --resume state.
        summary: dict[str, Any] = {
            "status": "FLASH_AND_READBACK_VERIFIED",
            "profile": plan["profile"],
            "plan_sha256": plan_sha256,
            "backup_sha256sums_sha256": expected_sums_sha,
            "reused_brom_session": reused_session,
            "reconciled_committed_bcab": reconciling_committed_bcab,
            "device_identity_verified": identity_check,
            "reset_sent": False,
            "reset_stage": "pending_reset",
            "slot_switched": bool(wof_ops),
            "auto_rollback_attempted": False,
            "verified_partitions": verified_partitions,
            "pre_overwrite_snapshots": pre_overwrite_snapshots,
            "pending_operations": [],
            "results": results,
            "log_path": str(run_dir / ("spd_dump_session.log" if reused_session else "spd_dump_flash.log")),
        }
        if resize_result is not None:
            summary["repartition"] = resize_result
        write_json(run_dir / "flash_state.json", summary)
        write_json(run_dir / "flash_result.json", summary)
        if resize_result is not None:
            rp.finish(plan_path.parent, plan_sha256)

        def _persist_reset_sent() -> None:
            summary["reset_sent"] = True
            summary["reset_stage"] = "sent"
            write_json(run_dir / "flash_state.json", summary)
            write_json(run_dir / "flash_result.json", summary)

        try:
            sess.on_reset_written = _persist_reset_sent
        except Exception:
            pass

        close_warning: str | None = None
        session_closed = True
        try:
            sess.close(reboot=True)
        except Exception as close_exc:
            close_warning = str(close_exc)
        raw_reset_flag = getattr(sess, "_reset_written", None)
        summary["reset_sent"] = raw_reset_flag if isinstance(raw_reset_flag, bool) else (close_warning is None)
        summary["reset_stage"] = "sent" if summary["reset_sent"] else "failed"
        if close_warning is not None:
            summary["close_warning"] = close_warning
        write_json(run_dir / "flash_state.json", summary)
        write_json(run_dir / "flash_result.json", summary)
        return summary
    finally:
        if sess is not None and not session_closed:
            try:
                sess.close(reboot=False)
            except Exception:
                pass
        if stage_dir is not None:
            shutil.rmtree(stage_dir, ignore_errors=True)
        for lk in reversed(ws_locks):
            lk.release()


def restore_flash_result(run_dir: Path) -> None:
    """flash_state.json is written first: when the power goes between the two files, only the second one is missing."""
    state, result = run_dir / "flash_state.json", run_dir / "flash_result.json"
    try:
        rec, written = read_json(state), state.stat()
        if rec["status"] == "FLASH_AND_READBACK_VERIFIED" and not result.exists():
            write_json(result, rec)
            os.utime(result, ns=(written.st_atime_ns, written.st_mtime_ns))
    except (OSError, ValueError, KeyError, TypeError):
        pass


def _finished_flash_on_record(run_dir: Path) -> bool:
    restore_flash_result(run_dir)
    try:
        records = [read_json(run_dir / name) for name in ("flash_state.json", "flash_result.json")]
        return all(rec["status"] == "FLASH_AND_READBACK_VERIFIED" for rec in records)
    except (OSError, ValueError, KeyError, TypeError):
        return False


def _settle_android_stage(run_dir: Path, done: list[str]) -> None:
    """The Android slot was just written and read back: that answers a record of an earlier write that was cut off.

    Also one about the boot flag: profile 1 only starts writing when a valid misc+2048 points to the Android slot.
    """
    settle_unfinished_partitions(run_dir, [*done, "android"])
    record = run_dir / ANDROID_STAGE_STATE
    if record.is_file() and not is_link_or_reparse(record):
        settled = {"status": "ANDROID_STAGE_VERIFIED", "device_mutated": True, "failed_stage": None}
        write_json(record, {**settled, "completed_partitions": done, "pending_partitions": []})


def _plan_unit(plan: dict[str, Any]) -> str | None:
    return (plan.get("device_identity") or {}).get("unit_identity_sha256")


def refuse_profile_over_interrupted_write(out_dir: Path, profile: str, *, allow_dirty_target: bool = False) -> None:
    """The same refusal as in execute_flash, before a run without a plan reboots the device to make a new backup."""
    run_dir = out_dir / "flash-run"
    earlier = unresolved_write(run_dir / "flash_state.json")
    if earlier:
        earlier.pop("unit_identity_sha256", None)  # which device it is shows only once there is a backup
    _refuse_plan_that_hides_an_interrupted_write(
        {"profile": profile, "android_slot": recorded_android_slot(out_dir)},
        earlier,
        unfinished_partitions(run_dir),
        allow_dirty_target=allow_dirty_target,
    )


def _refuse_plan_that_hides_an_interrupted_write(
    plan: dict[str, Any], earlier: dict[str, Any] | None, half_written: set[str], *, allow_dirty_target: bool = False
) -> None:
    """Success replaces the record of an earlier write, so this plan has to rewrite everything that one left half done.

    An OpenWrt that does not start falls back to Android: with a half-written Android slot that is no way back.
    """
    android_only = plan["profile"] == "1-android-ufi"
    if earlier and earlier.get("status") == "UNREADABLE_RECORD":
        raise ValueError(
            "拒绝开始：上次的刷机记录文件已损坏，看不出写到了哪一步。请到「④ 故障修复与急救中心 → 4. 刷到一半断电或断线」"
            "核查并解锁后再刷 / Refusing: flash_state.json is damaged; run `kit.py reconcile-state` first."
        )
    unit = (earlier or {}).get("unit_identity_sha256")
    if unit and unit != _plan_unit(plan):
        raise ValueError(
            "拒绝开始：这个工作目录里有另一台设备没有写完的记录，继续刷会把它盖掉。请给这台设备换一个新的空目录，重新备份后再刷；"
            "确认就是同一台设备的话，先到「④ 故障修复与急救中心 → 4. 刷到一半断电或断线」核查并解锁 / Refusing: this directory "
            "records an unfinished write on another device; use a new directory for this one."
        )
    if earlier and (earlier.get("profile") == "1-android-ufi") != android_only:
        if android_only:
            way_out = (
                "OpenWrt 可能只写了一部分，而方案 1 不会修复它。请用原来的方案重新刷完；不要 OpenWrt 了，就先到"
                "「④ 故障修复与急救中心 → 4. 刷到一半断电或断线」核查并解锁，再刷方案 1"
            )
        else:  # unlocking would not help: the Android slot stays incomplete
            way_out = "安卓可能只写了一部分，而现在选的方案不会修复它。请先用方案 1 重新刷完，再换方案"
        raise ValueError(
            f"拒绝开始：上次刷机写到一半中断了，{way_out} / Refusing: an earlier write was cut off and this profile does not "
            f"repair it; finish the earlier profile{', or run `kit.py reconcile-state`' if android_only else ''} first."
        )
    android = str(plan.get("android_slot") or "a")
    if android_only or not unfinished_in_slot(half_written, android, "android"):
        return
    if plan["profile"] == "2-dual-stock-openwrt":
        raise ValueError(
            "拒绝开始：上次写安卓系统时中断了，安卓可能只写了一部分，而它是 OpenWrt 起不来时的退路，方案 2 不会修复它。"
            "请用方案 3 重新刷完（上次用的是方案 1，就用方案 1），安卓写完整后再换方案 / Refusing: the Android slot is half "
            "written and this profile does not repair it; finish the earlier profile first."
        )
    if not unfinished_in_slot(half_written, opposite_slot(android), "openwrt") and not allow_dirty_target:
        raise ValueError(
            "拒绝开始：安卓系统上次没有写完整，而它是 OpenWrt 起不来时的退路，现在重写 OpenWrt 不安全，这次没有写入设备。请先把安卓写完："
            "上次用的是方案 3，就接着做（图形版选「是」，命令行版加 --resume）；上次用的是方案 1，就用方案 1 重新刷完。"
            "OpenWrt 开不了机时，先用「故障 1」只读检测，选 OpenWrt 槽修复启动。两个系统都确定开不了机，才在命令行版加 "
            "--allow-dirty-target 重写 / Refusing: the Android slot, which OpenWrt falls back to, is half written; finish it "
            "first (--resume, or profile 1), or pass --allow-dirty-target if neither system starts any more."
        )


def _abort_note(reset_sent: bool, earlier: dict[str, Any] | None) -> str:
    if earlier:
        what = "Nothing was written in this attempt; an earlier write is still unfinished"
    else:
        what = "Zero flash writes attempted"
    if not reset_sent:
        return f"{what}, but FDL2 reset was not confirmed; power-cycle USB before retrying."
    return f"{what}; sent FDL2 reset to return device cleanly to its {'previous' if earlier else 'untouched'} OS."


def _retire_openwrt_host_key(out_dir: Path) -> None:
    """The root filesystem written next makes a new SSH host key; the recorded one would lock the user out."""
    pin = out_dir / "openwrt-host-key.json"
    try:
        for name in ("openwrt-credentials.json", "openwrt-credentials.pending.json"):
            cred = out_dir / name
            rec = read_json(cred) if cred.is_file() else None
            if isinstance(rec, dict) and rec.pop("ssh_host_key_sha256", None):
                write_json(cred, rec)
        if pin.is_file() and not is_link_or_reparse(pin):
            stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            pin.replace(out_dir / f"openwrt-host-key.replaced-{stamp}.json")
    except (OSError, ValueError) as exc:  # not worth stopping a write that is under way
        print(f"[WARN] 旧的 SSH 主机指纹没有清除，稍后连接新系统可能报指纹不符：{exc}", file=sys.stderr, flush=True)


def _verify_rollback_target(
    sess: Any,
    plan: dict[str, Any],
    sums: dict[str, str],
    run_dir: Path,
    *,
    expected_xml: dict[str, int] | None = None,
    legacy: LegacyTimerResume | None = None,
    stage_validation_error: Exception | None = None,
) -> None:
    """Require the verified stock images or the plan's verified Android stage, never a mixture."""
    slot = plan["android_slot"]
    backup = Path(plan["backup_dir"])
    stage = plan.get("android_a_stage") or {}
    staged = {f"trustos_{slot}", f"init_boot_{slot}"}
    part_caps = expected_xml if expected_xml is not None else parse_partition_xml(backup / "partition_list.xml")
    possible = {"stock", "staged"}
    # vendor_boot was checked as part of target identity. Hash super through
    # the streaming path so an intact LP header cannot hide missing data.
    for part in (f"boot_{slot}", f"trustos_{slot}", f"init_boot_{slot}", "super"):
        backup_size = (backup / part).stat().st_size
        spec = stage.get(part) if part in staged else None
        digest, empty = read_partition_digest(sess, part, backup_size, "rollback", tmp_dir=run_dir)
        if empty or digest != sums.get(part):
            if not spec:
                raise RuntimeError(f"Cannot verify rollback target {part} against backup. Keep power connected.")
            possible.discard("stock")
        if spec:
            stage_size = int(spec["size_bytes"])
            cap = int(part_caps.get(part) or 0)
            if not 0 < stage_size <= cap:
                if "stock" not in possible:
                    raise RuntimeError(f"Invalid rollback stage size for {part}")
                possible.discard("staged")
            else:
                if stage_size == backup_size:
                    stage_digest, stage_empty = digest, empty
                else:
                    stage_digest, stage_empty = read_partition_digest(
                        sess, part, stage_size, "rollback_stage", tmp_dir=run_dir,
                    )
                if stage_empty or not _stage_matches(part, slot, stage_digest, str(spec["sha256"]), legacy):
                    possible.discard("staged")
        elif part in staged:
            possible.discard("staged")
    if not possible:
        raise RuntimeError("Android rollback target does not match stock or completed stage. Keep power connected.")
    if "stock" not in possible:
        if plan["profile"] != "3-dual-full":
            raise RuntimeError("Unexpected Android stage during rollback")
        if stage_validation_error is not None:
            raise stage_validation_error


def execute_rollback_a(
    plan_path: Path,
    *,
    tools_dir: Path = DEFAULT_TOOLS_DIR,
    webui_password: str | None = None,
    webui_host: str = "auto",
    openwrt_host: str = "192.168.77.1",
    auth_context: AuthContext | None = None,
    adb_serial: str | None = None,
    execute: bool = False,
    spd_mode: str = "auto",
    usb_dev: str | None = None,
    confirm_weak_identity: bool = False,
    allow_unexpected_misc: bool = False,
    expected_plan_sha256: str | None = None,
    expected_rollback_sha256: str | None = None,
    active_session: SpdSession | None = None,
) -> dict[str, Any]:
    """Controlled, identity- and readback-verified switch of misc+2048 back to the stock Android slot of the plan."""
    if _has_unsafe_link(plan_path):
        raise ValueError(f"Refusing symlink/reparse flash_plan.json: {plan_path}")
    plan_raw = plan_path.read_bytes()
    plan_sha256 = sha256_bytes(plan_raw)
    expected_plan_sha256 = normalize_sha256(expected_plan_sha256)
    expected_rollback_sha256 = normalize_sha256(expected_rollback_sha256)
    if expected_plan_sha256 and plan_sha256 != expected_plan_sha256:
        raise ValueError(
            f"Approved rollback flash_plan.json SHA-256 mismatch: {plan_sha256} != {expected_plan_sha256}"
        )
    plan = json.loads(plan_raw.decode("utf-8"))

    backup_dir_raw = plan.get("backup_dir")
    out_dir_raw = plan.get("out_dir")
    if not backup_dir_raw or not out_dir_raw:
        raise ValueError("Flash plan missing backup_dir or out_dir")
    backup_dir = Path(backup_dir_raw)
    out_dir = Path(out_dir_raw)
    if _has_unsafe_link(backup_dir) or _has_unsafe_link(out_dir):
        raise ValueError("Refusing symlink/reparse backup_dir or out_dir during rollback")
    if _has_unsafe_link(plan_path.parent):
        raise ValueError(f"Refusing symlink/reparse plan directory: {plan_path.parent}")
    refuse_unfinished_slot(out_dir, str(plan.get("android_slot") or "a"), "android")
    ws_locks = _acquire_workspace_locks([plan_path.parent, out_dir]) if execute else []
    rb_stage_dir: Path | None = None
    sess: Any = None
    rb_session_closed = False
    try:
        sums_path = backup_dir / "SHA256SUMS.txt"
        expected_sums_sha = plan.get("backup_sha256sums_sha256")
        if not expected_sums_sha:
            raise ValueError("Flash plan missing backup_sha256sums_sha256; cannot authorize controlled rollback.")

        from brom_backup import _parse_sha256sums, verify_backup_dir
        from inspect_backup import inspect_backup_dir, require_bootable_super

        rb_held_hb = session_heartbeat(active_session)
        bak_rep = verify_backup_dir(
            backup_dir, require_complete_table=True, require_existing_manifest=True, heartbeat_fn=rb_held_hb
        )
        cov = bak_rep.get("backup_coverage") or {}
        if not cov.get("flashed_targets_and_boot_slots_covered", False):
            raise ValueError(f"Backup missing required boot/target partition coverage before rollback: {cov}")
        with heartbeat_scope(rb_held_hb):
            hw_rb = inspect_backup_dir(backup_dir)
        android_slot = str(plan.get("android_slot") or "a")
        openwrt_slot = str(plan.get("openwrt_slot") or opposite_slot(android_slot))
        require_bootable_super(hw_rb.get("super_slots") or {}, android_slot)
        if android_slot != hw_rb["android_slot"] or openwrt_slot != hw_rb["openwrt_slot"]:
            raise ValueError(
                f"Rollback plan slot roles (android=_{android_slot}, openwrt=_{openwrt_slot}) mismatch verified backup "
                f"(android=_{hw_rb['android_slot']}, openwrt=_{hw_rb['openwrt_slot']})"
            )
        if out_dir.resolve() != plan_path.parent.resolve():
            raise ValueError("计划目录与记录的输出目录不一致，请使用原工作目录。 / Rollback plan directory differs from out_dir")
        plan_identity = plan.get("device_identity") or plan.get("target_identity") or {}
        plan_uid = plan_identity.get("unit_identity_sha256")
        hw_uid = (hw_rb.get("device_identity") or {}).get("unit_identity_sha256")
        live_plan = plan
        if plan_uid and hw_uid:
            if plan_uid != hw_uid and not plan_identity_matches_backup(plan_identity, backup_dir):
                raise ValueError("Rollback plan device identity mismatches verified backup")
            # A plan made before v1.2.10 hashed ztecfg whole; its own device no longer matches that digest once
            # Android has updated a runtime slot, so compare the device with the backup's identity as computed today.
            # Also when both digests agree: slots still empty in the backup hash the same with and without the mask.
            live_plan = {**plan, "device_identity": hw_rb["device_identity"]}
        if execute and (not plan_uid or not hw_uid):
            raise ValueError("Refusing rollback execute without verified plan and backup device identities")
        target_suffix = f"_{android_slot}"
        openwrt_suffix = f"_{openwrt_slot}"

        verified_parts = set(bak_rep.get("verified_partitions") or [])
        for req_p in (
            "misc",
            "splloader",
            f"trustos_{android_slot}",
            f"boot_{android_slot}",
            f"vendor_boot_{android_slot}",
            f"init_boot_{android_slot}",
        ):
            if req_p not in verified_parts:
                raise ValueError(f"Backup missing verified {req_p!r}; refusing controlled rollback.")
        if sha256_file(sums_path) != expected_sums_sha:
            raise ValueError("Backup SHA256SUMS.txt digest changed after flash_plan.json was built")
        verified_sums = _parse_sha256sums(sums_path)

        rollback_bin = (
            Path(plan["rollback_file"])
            if plan.get("rollback_file")
            else (out_dir / "stage3" / f"misc_rollback_{android_slot}.bin")
        )
        if not rollback_bin.is_file() or is_link_or_reparse(rollback_bin):
            raise FileNotFoundError(f"Missing or unsafe verified rollback block: {rollback_bin}")
        rb_data = rollback_bin.read_bytes()
        if len(rb_data) != 32:
            raise ValueError(f"Invalid rollback block length: {len(rb_data)} != 32")

        stock_misc = (backup_dir / "misc").read_bytes()
        exp_misc_sha = verified_sums.get("misc")
        if not exp_misc_sha or sha256_bytes(stock_misc) != exp_misc_sha:
            raise ValueError("Backup misc SHA-256 changed after SHA256SUMS.txt verification (TOCTOU guard)")
        if len(stock_misc) < 2080:
            raise ValueError(f"Backup misc partition too small: {len(stock_misc)} B")
        stock_misc_info = parse_boot_control(stock_misc)
        require_android_fallback(stock_misc_info, android_slot)
        stock_bcab = stock_misc[2048:2080]
        expected_rb = derive_expected_rollback_bcab(stock_bcab, android_slot)
        if rb_data != expected_rb:
            raise ValueError(f"{rollback_bin.name} does not match expected Android slot rollback BCAB")
        bcab_info = parse_boot_control(b"\x00" * 2048 + rb_data)
        require_android_fallback(bcab_info, android_slot)
        if preferred_slot(bcab_info) != android_slot:
            raise ValueError("No bootable Android target in approved rollback block")
        if bcab_info.get("suffix") != target_suffix:
            raise ValueError(
                f"Refusing rollback block whose BCAB target suffix is {bcab_info.get('suffix')!r}, not {target_suffix!r}"
            )
        rb_sha = sha256_bytes(rb_data)
        if expected_rollback_sha256 and rb_sha != expected_rollback_sha256:
            raise ValueError(
                f"Approved rollback BCAB SHA-256 mismatch: {rb_sha} != {expected_rollback_sha256}"
            )

        if not execute:
            return {
                "dry_run": True,
                "device_mutated": False,
                "device_rebooted": False,
                "plan_sha256": plan_sha256,
                "unit_identity_sha256": plan_uid,
                "backup_unit_identity_sha256": hw_uid,
                "target_partition": "misc",
                "offset": 2048,
                "size_bytes": 32,
                "rollback_sha256": rb_sha,
                "target_slot": target_suffix,
            }

        run_dir = out_dir / "rollback-run"
        if _has_unsafe_link(run_dir):
            raise ValueError(f"Refusing symlink/reparse rollback-run directory: {run_dir}")
        run_dir.mkdir(parents=True, exist_ok=True)
        earlier = unresolved_write(run_dir / "rollback_state.json")
        write_json(
            run_dir / "rollback_state.json",
            {
                "status": "ROLLBACK_STARTED",
                "device_mutated": earlier is not None,
                "earlier_interruption": earlier,
                "write_recorded_first": True,
                "target_slot": target_suffix,
            },
        )
        rb_stage_dir = _make_private_stage_dir(run_dir, prefix=".rbstage-")
        expected_xml = parse_partition_xml(backup_dir / "partition_list.xml")
        stage_legacy: LegacyTimerResume | None = None
        stage_validation_error: Exception | None = None
        if plan.get("profile") == "3-dual-full" and plan.get("android_a_stage"):
            # Resolve legacy timer resume images offline once against the original on-disk plan
            # before opening a live BROM session; failures only block non-stock device states.
            try:
                stage_legacy = validate_plan_safety(
                    plan, recorded_plan=(plan_path, plan_sha256), heartbeat_fn=rb_held_hb
                )
            except Exception as exc:
                stage_validation_error = exc

        sess = active_session
        rb_snapshots: dict[str, dict[str, Any]] = {}
        if sess is not None:
            if getattr(sess, "work_dir", None) != run_dir and hasattr(sess, "switch_dir"):
                sess.switch_dir(run_dir)
        else:
            prefer_var = "termux-usb" if spd_mode == "termux-usb" else ("su" if spd_mode == "su" else None)
            spd_dump = resolve_tool("spd_dump", tools_dir, prefer_variant=prefer_var)
            sess, _ = open_sprd4_session(
                spd_dump,
                run_dir,
                wait_sec=90,
                tools_dir=tools_dir,
                spd_mode=spd_mode,
                usb_dev=usb_dev,
                webui_password=webui_password,
                webui_host=webui_host,
                openwrt_host=openwrt_host,
                auth_context=auth_context,
                adb_serial=adb_serial,
                webui_timeout_sec=90.0,
                session_cls=_SpdSession,
                webui_trigger_fn=trigger_zte_webui_reboot,
            )

        any_write_attempted = False
        rollback_boot_unsafe = bool(unfinished_partitions(out_dir / "flash-run"))
        rollback_boot_confirmed = False
        failed_stage = "precheck_gpt"
        try:
            before_tbl = sess.table("before.xml")
            if dict(before_tbl) != expected_xml:
                raise RuntimeError("Live GPT partition table differs from verified backup; aborting rollback.")

            failed_stage = "precheck_identity"
            identity_check = _verify_live_target_identity(
                sess,
                live_plan,
                confirm_weak_identity=confirm_weak_identity,
            )

            failed_stage = "verify_rollback_target"
            _verify_rollback_target(
                sess,
                plan,
                verified_sums,
                run_dir,
                expected_xml=expected_xml,
                legacy=stage_legacy,
                stage_validation_error=stage_validation_error,
            )
            failed_stage = "pre_read:misc"
            before_full = sess.read_part("misc", len(stock_misc), "misc_before.bin")
            sess.safe_unlink("misc_before.bin")
            try:
                live_bcab = parse_boot_control(before_full)
            except UnsupportedBootControl:
                raise
            except ValueError as exc:  # damaged: like every other unexpected state, --allow-unexpected-misc replaces it
                live_bcab = {"suffix": f"damaged: {exc}"}
            else:
                if live_bcab["slots"][android_slot]["verity_corrupted"]:
                    raise RuntimeError(f"Cannot roll back to Android _{android_slot} marked verity_corrupted.")
                current = before_full[2048:2080]
                if any(current[i] != rb_data[i] for i in (9, 10, 11, 13, 15, *range(16, 28))):
                    raise RuntimeError("Live damage flags or reserved bytes conflict with approved rollback. "
                                       "Keep power connected and preview again.")
                rollback_boot_confirmed = preferred_slot(live_bcab) == android_slot
            live_slice = before_full[2048:2080]
            live_misc_state = "unexpected"
            if live_slice == rb_data:
                method = f"already_slot_{android_slot}"
                live_misc_state = "android_rollback_block"
            else:
                slots = live_bcab.get("slots") or {}
                expected_ow_bytes = openwrt_suffix.encode("ascii") + b"\x00\x00"
                # Parsing and the conflict check above already covered format, damage flags and reserved bytes.
                compatible_openwrt_slot = (
                    live_slice[:4] == expected_ow_bytes
                    and live_bcab.get("suffix") == openwrt_suffix
                    and int((slots.get(openwrt_slot) or {}).get("priority", 0))
                    >= int((slots.get(android_slot) or {}).get("priority", 0))
                )
                # Device left in the Android hardware-trial block (Android successful=0, tries 0..3; OpenWrt 0xFE),
                # e.g. after U-Boot fell back to OpenWrt or when BROM is entered via test-point jumper mid-trial.
                compatible_android_trial = live_slice in android_trial_fallback_bcab_variants(android_slot, openwrt_slot)
                if compatible_openwrt_slot:
                    live_misc_state = "openwrt_active"
                elif compatible_android_trial:
                    live_misc_state = "android_trial_with_openwrt_fallback"
                if not allow_unexpected_misc and not (compatible_openwrt_slot or compatible_android_trial):
                    raise RuntimeError(
                        f"Unexpected live misc+2048 BCAB state before rollback (suffix={live_bcab.get('suffix')!r}, "
                        f"expected={openwrt_suffix!r} or Android {target_suffix!r} trial with OpenWrt fallback, "
                        f"sha256={sha256_bytes(live_slice)[:16]}...); refusing to overwrite "
                        "unexpected boot control without explicit --allow-unexpected-misc."
                    )
                if not (compatible_openwrt_slot or compatible_android_trial):
                    rb_snapshots["misc"] = _capture_exclusive_pre_overwrite_snapshot(run_dir, "misc", before_full)
                staged = rb_stage_dir / f"{secrets.token_hex(8)}_misc_2048_rollback.bin"
                try:
                    staged.write_bytes(rb_data)
                    if os.name != "nt":
                        try:
                            os.chmod(staged, 0o600)
                        except OSError:
                            pass
                    failed_stage = "offset_write:misc+2048"
                    any_write_attempted = True
                    # On disk before the write: a power cut here must not read as "nothing was written".
                    write_json(
                        run_dir / "rollback_state.json",
                        {
                            "status": "ROLLBACK_WRITING",
                            "failed_stage": failed_stage,
                            "device_mutated": True,
                            "pending_partitions": ["misc+2048"],
                            "target_slot": target_suffix,
                        },
                    )
                    sess.cmd(["wof", "misc", 2048, str(staged)], "w_mem_to_part_offset: wrote to", timeout=60)
                    failed_stage = "offset_readback:misc+2048"
                    after_full = sess.read_part("misc", len(before_full), "misc_after.bin")
                    sess.safe_unlink("misc_after.bin")
                    if after_full != before_full[:2048] + rb_data + before_full[2080:]:
                        raise RuntimeError("Rollback readback safety check failed on misc+2048; aborting without reboot.")
                finally:
                    unlink_retrying(staged)
                method = "wof_verified"
            failed_stage = "completed"
        except Exception as exc:
            diag = _probe_failure_diag(sess, exc)
            rb_session_closed = True
            # Before a successful rollback the next boot may still target the interrupted system.
            safe_abort_reboot = bool(
                not any_write_attempted
                and rollback_boot_confirmed
                and not rollback_boot_unsafe
                and diag.get("responsive") is True
                and diag.get("transport_lost") is False
            )
            close_err: str | None = None
            try:
                sess.close(reboot=safe_abort_reboot)
            except Exception as close_exc:
                close_err = str(close_exc)
                diag["close_error"] = close_err
            if safe_abort_reboot:
                raw_rst = getattr(sess, "_reset_written", None)
                abort_reset_sent = raw_rst if isinstance(raw_rst, bool) else (close_err is None)
                diag["note"] = _abort_note(abort_reset_sent, earlier)
            else:
                abort_reset_sent = False
            fail_state = {
                "status": "ROLLBACK_FAILED",
                "boots_half_written": rollback_boot_unsafe,
                "failed_stage": failed_stage,
                "error": str(exc),
                "device_mutated": bool(any_write_attempted or earlier),
                "earlier_interruption": None if any_write_attempted else earlier,
                "safe_abort_reboot": bool(safe_abort_reboot),
                "reset_sent": bool(abort_reset_sent),
                "diagnostic_channel": diag,
            }
            write_json(run_dir / "rollback_state.json", fail_state)
            write_json(run_dir / "rollback_failure_report.json", fail_state)
            raise

        summary: dict[str, Any] = {
            "status": "ROLLBACK_A_VERIFIED",
            "plan_sha256": plan_sha256,
            "rollback_sha256": rb_sha,
            "method": method,
            "live_misc_state": live_misc_state,
            "device_identity_verified": identity_check,
            "pre_overwrite_snapshots": rb_snapshots,
            "reset_sent": False,
            "reset_stage": "pending_reset",
        }
        write_json(run_dir / "rollback_state.json", summary)
        settle_boot_flag_records(run_dir.with_name("flash-run"))

        def _persist_rb_reset_sent() -> None:
            summary["reset_sent"] = True
            summary["reset_stage"] = "sent"
            write_json(run_dir / "rollback_state.json", summary)

        try:
            sess.on_reset_written = _persist_rb_reset_sent
        except Exception:
            pass

        close_warning: str | None = None
        rb_session_closed = True
        try:
            sess.close(reboot=True)
        except Exception as close_exc:
            close_warning = str(close_exc)
        raw_reset = getattr(sess, "_reset_written", None)
        summary["reset_sent"] = raw_reset if isinstance(raw_reset, bool) else (close_warning is None)
        summary["reset_stage"] = "sent" if summary["reset_sent"] else "failed"
        if close_warning is not None:
            summary["close_warning"] = close_warning
        if not summary["reset_sent"]:
            summary["status"] = "ROLLBACK_WRITTEN_RESET_UNCONFIRMED"
            write_json(run_dir / "rollback_failure_report.json", summary)
        write_json(run_dir / "rollback_state.json", summary)
        return summary
    finally:
        if sess is not None and not rb_session_closed:
            try:
                sess.close(reboot=False)
            except Exception:
                pass
        if rb_stage_dir is not None:
            shutil.rmtree(rb_stage_dir, ignore_errors=True)
        for lk in reversed(ws_locks):
            lk.release()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--tools-dir", type=Path, default=DEFAULT_TOOLS_DIR)
    parser.add_argument("--webui-password")
    parser.add_argument("--webui-host", default="auto")
    parser.add_argument("--openwrt-host", default="192.168.77.1")
    parser.add_argument("--adb-serial")
    parser.add_argument("--spd-mode", default="auto", choices=["auto", "direct", "sudo", "su", "termux-usb"])
    parser.add_argument("--usb-dev", help="Explicit Termux OTG /dev/bus/usb/XXX/YYY path for --spd-mode termux-usb")
    parser.add_argument("--confirm-weak-identity", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--allow-dirty-target", action="store_true", help="Allow overwriting live partitions that differ from verified backup baseline")
    parser.add_argument("--board-id", help="Expected target board_id (0..6)")
    parser.add_argument("--expected-plan-sha256", help="Require flash_plan.json SHA-256 to match an approved dry-run digest")
    parser.add_argument("--execute", action="store_true", help="Actually flash device (default is dry-run)")
    parser.add_argument("--confirm-mu3356", action="store_true", help=CONFIRM_MU3356_HELP)
    args = parser.parse_args()
    apply_model_confirmation(args.confirm_mu3356)
    p = args.plan if args.plan.is_absolute() else (REPO_ROOT / args.plan)
    exp_fl_sha = normalize_sha256(args.expected_plan_sha256)
    if args.execute and not exp_fl_sha:
        raise ValueError("Live `flash_images.py --execute` requires `--expected-plan-sha256` from an approved dry-run preview.")
    res = execute_flash(
        p,
        tools_dir=args.tools_dir,
        webui_password=args.webui_password,
        webui_host=args.webui_host,
        openwrt_host=args.openwrt_host,
        adb_serial=args.adb_serial,
        execute=args.execute,
        spd_mode=args.spd_mode,
        usb_dev=args.usb_dev,
        confirm_weak_identity=args.confirm_weak_identity,
        allow_dirty_target=args.allow_dirty_target,
        board_id=args.board_id,
        expected_plan_sha256=exp_fl_sha,
    )
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 1 if args.execute and res.get("reset_sent") is not True else 0


if __name__ == "__main__":
    raise SystemExit(main())
