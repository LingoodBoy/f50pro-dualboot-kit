#!/usr/bin/python3
"""Grow only the verified F50 Pro fulldumpdb root filesystem (2..24 GiB) through ext4's online resize API."""
import json
import os
import pathlib
import struct

MIN_TARGET_BYTES = 2147483648  # factory 2 GiB fulldumpdb
MAX_TARGET_BYTES = 25769803776  # 24 GiB (largest repartition preset/custom size)
ALIGN_BYTES = 1048576
SYS_BLOCK = pathlib.Path('/sys/class/block')
DEV_DIR = pathlib.Path('/dev')
# EXT4_IOC_RESIZE_FS = _IOW('f', 16, __u64), the normal online resize API.
EXT4_IOC_RESIZE_FS = (1 << 30) | (8 << 16) | (ord('f') << 8) | 16


def validate_target_bytes(target):
    if target < MIN_TARGET_BYTES:
        raise SystemExit('Rootfs growth rejected: partition smaller than 2 GiB')
    if target > MAX_TARGET_BYTES:
        raise SystemExit('Rootfs growth rejected: partition larger than 24 GiB')
    if target % ALIGN_BYTES:
        raise SystemExit('Rootfs growth rejected: partition capacity not 1 MiB aligned')
    return target


def _is_fulldumpdb(uevent_path):
    try:
        return 'PARTNAME=fulldumpdb' in uevent_path.read_text().splitlines()
    except OSError:
        return False


def discover_partition(sys_block=SYS_BLOCK):
    """Return the unique mmcblk*p* partition whose uevent carries exactly PARTNAME=fulldumpdb."""
    matches = sorted(p.parent.name for p in sys_block.glob('mmcblk*p*/uevent') if _is_fulldumpdb(p))
    if len(matches) != 1:
        raise SystemExit('Rootfs growth rejected: unexpected partition')
    return matches[0]


def read_ext4_geometry(dev_path):
    with open(dev_path, 'rb') as stream:
        stream.seek(1024)
        superblock = stream.read(1024)
    if len(superblock) < 1024 or struct.unpack_from('<H', superblock, 56)[0] != 0xef53:
        raise SystemExit('Rootfs growth rejected: expected ext4')
    log_block_size = struct.unpack_from('<I', superblock, 24)[0]
    if log_block_size > 6:
        raise SystemExit('Rootfs growth rejected: invalid ext4 block size')
    block_size = 1024 << log_block_size
    blocks = struct.unpack_from('<I', superblock, 4)[0]
    if struct.unpack_from('<I', superblock, 96)[0] & 0x80:
        blocks += struct.unpack_from('<I', superblock, 336)[0] << 32
    return blocks, block_size


def _default_resize(new_blocks):
    import fcntl

    descriptor = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.ioctl(descriptor, EXT4_IOC_RESIZE_FS, struct.pack('=Q', new_blocks))
    finally:
        os.close(descriptor)


def grow(sys_block=SYS_BLOCK, dev_dir=DEV_DIR, resize=_default_resize, stat=os.stat):
    part = discover_partition(sys_block)
    target = validate_target_bytes(int((sys_block / part / 'size').read_text()) * 512)
    dev_path = dev_dir / part
    if stat('/').st_dev != stat(str(dev_path)).st_rdev:
        raise SystemExit('Rootfs growth rejected: mounted root belongs to another device')
    blocks, block_size = read_ext4_geometry(dev_path)
    if blocks * block_size > target:
        raise SystemExit('Rootfs growth rejected: filesystem exceeds partition')
    if target % block_size:
        raise SystemExit('Rootfs growth rejected: partition not a multiple of the ext4 block size')
    if blocks * block_size < target:
        resize(target // block_size)
        observed_blocks, observed_size = read_ext4_geometry(dev_path)
        if observed_size != block_size or observed_blocks * block_size != target:
            raise SystemExit('Rootfs growth failed its filesystem-size readback')
    return {
        'partition': part,
        'filesystem_bytes': target,
        'already_full': blocks * block_size == target,
    }


def main():
    model_path = pathlib.Path('/etc/mu300/model')
    if not model_path.is_file() or model_path.read_text().strip() != 'f50pro':
        raise SystemExit(0)
    result = grow()
    pathlib.Path('/run/f50pro-rootfs-capacity.json').write_text(json.dumps(result))
    print(json.dumps(result))


if __name__ == '__main__':
    main()
