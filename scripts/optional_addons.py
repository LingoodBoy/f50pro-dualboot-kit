"""Optional F50 Pro store packages. Local publisher-signed inputs only.

The release catalog is part of the verified tool code. The legacy store index,
the local directory and adjacent checksum files cannot add trust anchors.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import sys
import tarfile
import threading
import time
from typing import Any, NamedTuple

import provision_openwrt as po
from common import PROFILES, has_link_or_reparse_in_ancestry, sha256_file, write_json

MIB = 1 << 20
KERNEL = "6.12.94-u30pro-p1"
STAGE3 = ("dae-proxy", "vpn-mesh", "bt-extras", "usb-peripherals", "storage-pro", "hw-lab")
OWNERSHIP_CHECKS = {"storage-pro": "nfs_exports_owned", "vpn-mesh": "plugin_link_owned"}
BT = ("bt-extras", "bt-pan")
OLD_BASE_IMAGE = "e16a720662e551192317d35edcf85889c086a20a64436b92e42d1f171b1bf846"
KERNEL_ARCHIVE = "f50pro-kernel-6.12.94-u30pro-p1-btf-bt-independent.tar.gz"
KERNEL_SHA = "5aa9d36ee4a498c0a78bb82352c9e5d2aca3433154fb4d9bcd462920f4e2759a"
REQUIREMENTS = {
    "dae-proxy": "需匹配 BTF，实际 bpffs 挂载和 tc 分流未验收",
    "vpn-mesh": "仅离线候选，IPsec 插件链接需核对归属。勿覆盖、停用或回退旧包。Mesh、SCTP 和外部 bat0 未验收",
    "bt-extras": "需 BlueZ、适配器和供电。仅 GATT 客户端，未提供配网服务或实际输入处理",
    "usb-peripherals": "需 Host 模式与外部供电。无输入处理，串口、打印和备用网络未验收",
    "storage-pro": "仅离线候选，NFS 导出文件需核对归属。暂停实机启用、停用、升级及回退，挂载和加密未验收",
    "hw-lab": "需 USB 控制器。未提供完整 ADB/MTP、A2DP 或硬件加速证明",
    "bluetooth": "需 BlueZ、D-Bus 和适配器。256 模块缺少板载射频驱动",
    "bt-pan": "需要蓝牙适配器与已配对的 PAN 对端",
    "task-scheduler": "依赖 cron",
    "terminal-qos": "依赖 nftables 和 tc",
    "nfc-writer": "依赖 I2C 总线和兼容标签",
    "nas-share": "需专用共享路径",
    "net-toolkit": "需可用 LAN 接口",
    "adguardhome": "需可用监听端口",
    "frpc": "需另配 FRP 服务端",
    "cloudflared": "需另配隧道凭据",
}


class Pin(NamedTuple):
    version: str
    size: int
    sha256: str


# Pinned subset of modular docs/optional-addons.json at 7eb515f (handoff beee3cf).
CATALOG_SHA256 = "2da94ee6af5a5f0dfad35c9e84a704a1c2bdfb0a46184839d5bd8b2443b040dd"
# Do not select a historical package if a current candidate is missing.
CATALOG = {
    "task-scheduler": Pin("1.0.2-hardened", 23636, "1f776636f4891cff150c2936d6a295eb5fe602072cc9ad31e8f429a36e5461ce"),
    "terminal-qos": Pin("1.0.2-hardened", 20569, "af27e4da30a8dc1d75df77060c40ec71f65b7c5fa94d4ce703a914c373786bf5"),
    "bt-pan": Pin("1.0.0-hardened", 12361, "a274f0bb880059ca808f9416d4f0f0fc08fca351a7795fb0f0a1060e901a6fe2"),
    "nfc-writer": Pin("1.0.0-hardened", 12712, "a9b9d6cd9b6861def0f110d3b2c342ac41b5901ebff2641ed7661f63b5d8e4eb"),
    "nas-share": Pin("1.0.0-hardened", 194365, "b23d0ba51385d9b3f368da0a2dbc1ec2d253b87cfe06355d036232e1d79162e8"),
    "net-toolkit": Pin("1.0.0-hardened", 578798, "ed43b395fa4b6a249acaec5cadcdd6f682960190e42d2b94d01baa4b5dbf192c"),
    "adguardhome": Pin("1.0.0-hardened", 11712171, "c71c0dcabb316a3868e4aff095dda795a221a61ca24c1d27688d459232c2b9c1"),
    "frpc": Pin("1.0.0-hardened", 5701393, "1db2a7f2b976db74c9602a4d25117fa86ae44526899a278947e07d70211fd839"),
    "cloudflared": Pin("1.0.0-hardened", 9207820, "a3b3a2abd2ca5a6e5757653b8e9f58d261b7cea14a570f41676c085a7ffa04ae"),
    "dae-proxy": Pin("1.0.3-hardened", 12381131, "35fd931633d33ba25348e188984e6476bcd1e0225d3976c75e0fd934778386a3"),
    "vpn-mesh": Pin("1.0.10-hardened", 1097942, "fd8fd89dc0d1ae695796187120c2004326a9bce441e1211dd5dae619cde3d15d"),
    "bt-extras": Pin("1.0.7-hardened", 20381, "91fa95131e77aeddaa913dbd1f33e4d9f3c0f5b3f98660f3c44f8c32ac951f3d"),
    "usb-peripherals": Pin("1.0.7-hardened", 677629, "acf1e4ef4a24815aaee0fbf5f98938eef72d5077f2737e59c41cb20a24a09c62"),
    "storage-pro": Pin("1.0.9-hardened", 4104558, "b81850591eb7bef86f2923b6a0eb259d9d15d1edd8c252dc8d60f9ba6b0c237f"),
    "hw-lab": Pin("1.0.6-hardened", 546810, "4926fa9cf573e8b10bc59184b654c2335807e5334d3297ac391eebde8bddf064"),
    "bluetooth": Pin("1.0.2-hardened", 2665303, "9cb65a42ca3b97fbf4e3dd430a752d49078d300431cecdfa8ed8359225004bcc"),
}

# Wrapped image, full BTF digest, and digest of every module basename and SHA-256.
KERNEL_BUILDS = {
    248: (
        "218914f494bde25349a73ef8e4590bfdcb87eea8072cc2e3f617c78e0330c252",
        "c6c35c910cbf612e1328957e64eca37367cbba000a09df6755140f5f5fc809e2",
        "35272151d9f1353f8a4c24cca02e110b1bddce85433940bf23f9baa431fed4c3",
    ),
    256: (
        "6caeab0f570bc874411151fca248da95dc0db0a0a65cbde69cacd78ca4e06b93",
        "c6c35c910cbf612e1328957e64eca37367cbba000a09df6755140f5f5fc809e2",
        "847c909aebc53feea1bed16e2f76e537f2ce7e1e5a825a2bea58090e40103ae0",
    ),
    268: (
        "38d91dd2d5377f308fe3267ae4be0d6741c8bf0cbb8e41651f378957cf3a1378",
        "649edbd7cb8e1786f2791169448be9faa15c44a265440ffe9e603fb4526df9f9",
        "de2756dee8a3f3282bdfd07422b92be1b6ce417d787c79096417dfa484f6c0ec",
    ),
}
LEGACY_MODULES = "3c6a719365f7cd059f02ba64fb2f18ccb160c44ab22fdfad17bfe1b9d675b9c1"


class Package(NamedTuple):
    name: str
    pin: Pin
    archive: bytes
    manifest: dict[str, Any]
    unpacked: int


def resolve(names: list[str]) -> list[str]:
    ordered = []
    for name in names:
        if name not in CATALOG:
            raise ValueError(f"未知扩展 {name!r}，仅接受内置受信清单中的 ID。")
        for dep in (["bluetooth", name] if name in BT else [name]):
            if dep not in ordered:
                ordered.append(dep)
    return ordered


def _read(path: Path, limit: int) -> bytes:
    if has_link_or_reparse_in_ancestry(path) or not path.is_file() or path.stat().st_size > limit:
        raise ValueError(f"缺少普通文件、链接不安全或大小超限 {path.name}")
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if not raw or len(raw) > limit:
        raise ValueError(f"无效的文件大小 {path.name}")
    return raw


def _verify(data: bytes, signature: bytes, label: str) -> None:
    pm = sys.modules.get("_f50_shell_pm")
    if pm is None:
        if not any(getattr(f, "_f50_verified_mem_finder", False) for f in sys.meta_path):
            if str(po.REPO_ROOT) not in sys.path:
                sys.path.insert(0, str(po.REPO_ROOT))
        from gui import patch_manager as pm
    key = bytes.fromhex(po.OPENWRT_RELEASE_PUBKEY_HEX)
    if (len(signature.splitlines()) != 2 or not pm.verify_usign_ed25519_bytes(key, data, signature)):
        raise ValueError(f"{label} usign 签名不匹配")


def _unpack(name: str, pin: Pin, raw: bytes) -> tuple[dict[str, Any], int]:
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gz:
        body = gz.read(64 * MIB + 1)
    if len(body) > 64 * MIB:
        raise ValueError("扩展解包大小超过 64 MiB")
    with tarfile.open(fileobj=io.BytesIO(body), mode="r:") as tf:
        entries = {}
        for item in tf:
            p = PurePosixPath(item.name)
            if (not item.isfile() or item.name in entries or item.name != str(p) or p.is_absolute()
                    or ".." in p.parts or "\\" in item.name or len(entries) >= 2048):
                raise ValueError("扩展归档成员不安全或重复")
            entries[item.name] = item

        def take(key: str, limit: int) -> bytes:
            item = entries.pop(key, None)
            if item is None or not 0 <= item.size <= limit:
                raise ValueError(f"缺少或超限的扩展文件 {key}")
            with tf.extractfile(item) as fh:
                return fh.read()

        manifest = take("pack-manifest.json", 256 * 1024)
        _verify(manifest, take("pack-manifest.json.sig", 4096), name + " manifest")
        doc = json.loads(manifest)
        if (doc.get("schema_version") != 1 or doc.get("addon") != name or doc.get("version") != pin.version
                or doc.get("requires_model") != "f50pro" or doc.get("default_in_base") is not False
                or doc.get("requires_addons") != (["bluetooth"] if name in BT else [])
                or doc.get("overrides_base_files") or doc.get("restart_services") or doc.get("reload_services")
                or not doc.get("files") or len(doc["files"]) != doc.get("file_count")):
            raise ValueError(f"{name} 清单、版本、机型或依赖不匹配")
        count = 0
        for f in doc["files"]:
            key = "files" + f["path"]
            if (not key.startswith("files/") or key not in entries
                    or entries[key].mode & 0o7777 != int(f["mode"], 8)):
                raise ValueError(f"{name} 载荷路径或权限不匹配")
            data = take(key, f["size"])
            if len(data) != f["size"] or hashlib.sha256(data).hexdigest() != f["sha256"]:
                raise ValueError(f"{name} 载荷摘要或长度不匹配")
            count += len(data)
        if entries or count != doc.get("total_bytes"):
            raise ValueError(f"{name} 载荷清单不完整")
    return doc, len(body)


def _archive(root: Path, folder: str, file: str, name: str, expected: str, size: int | None = None) -> bytes:
    paths = [root / folder / file, root / file]
    found = []
    for p in paths:
        try:
            p.lstat()
        except FileNotFoundError:
            continue
        except OSError:
            raise ValueError(f"{name} 无法核对本地包来源，请检查目录及读取权限") from None
        found.append(p)
    if len(found) != 1:
        raise ValueError(f"{name} 缺包或来源重复。请仅提供 {folder}/{file} 或根目录同名文件和对应 .sig、.sha256")
    path = found[0]
    raw = _read(path, min(size or 20 * MIB, 20 * MIB))
    digest = hashlib.sha256(raw).hexdigest()
    checksum = _read(Path(str(path) + ".sha256"), 1024).decode("utf-8-sig").split()
    if ((size is not None and len(raw) != size) or digest != expected
            or checksum not in ([digest], [digest, file], [digest, "*" + file])):
        raise ValueError(f"{name} 版本或 SHA-256 与受信归档不一致")
    _verify(raw, _read(Path(str(path) + ".sig"), 4096), name)
    return raw


def _signed_archive(root: Path, name: str, pin: Pin) -> bytes:
    base = f"{name}-{pin.version}"
    file = f"f50pro-addon-{base}.tar.gz"
    folder = "rel-25.12.6-independent-kernel-p0" if name == "bluetooth" else base
    return _archive(root, folder, file, name, pin.sha256, pin.size)


def check_archives(root: Path, names: list[str]) -> dict:
    """Authenticate only the original compressed bytes. Never issue an install approval."""
    if not names:
        raise ValueError("请指定待核对的扩展 ID")
    root = Path(os.path.abspath(root))
    packages = []
    for name in resolve(names):
        pin = CATALOG[name]
        _signed_archive(root, name, pin)
        packages.append(dict(id=name, **pin._asdict()))
    return dict(status="ARCHIVES_VERIFIED_ONLY", catalog_sha256=CATALOG_SHA256, packages=packages, payload_checked=False,
                inner_signature_checked=False, device_checked=False, install_approved=False,
                notice="仅核对固定版本、长度、归档摘要和外签。未解包、未验证内签或载荷、未连接设备。")


def load_package(root: Path, name: str) -> Package:
    pin = CATALOG[name]
    raw = _signed_archive(root, name, pin)
    manifest, unpacked = _unpack(name, pin, raw)
    return Package(name, pin, raw, manifest, unpacked)


def _modules_digest(modules: dict[str, str]) -> str:
    return hashlib.sha256("".join(f"{n} {modules[n]}\n" for n in sorted(modules)).encode()).hexdigest()


def verify_kernel_reference(root: Path) -> None:
    """Read-only evidence. Never stage this file for transfer or flashing."""
    raw = _archive(root, "kernel-6.12.94-btf-bt-independent", KERNEL_ARCHIVE, "Stage 3 内核参考包", KERNEL_SHA)
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
        image = hashlib.sha256(tf.extractfile("./Image").read()).hexdigest()
        btf = tf.extractfile("./btf.sha256").read().decode().strip()
        release = tf.extractfile("./kernel.release").read().decode().strip()
        modules = {}
        for member in tf:
            if member.name.endswith(".ko"):
                name = PurePosixPath(member.name).name
                data = tf.extractfile(member).read()
                if (name in modules or data[:6] != b"\x7fELF\x02\x01" or data[18:20] != b"\xb7\x00"
                        or f"vermagic={KERNEL} SMP mod_unload aarch64\x00".encode() not in data):
                    raise ValueError("内核模块架构或 ABI 不一致")
                modules[name] = hashlib.sha256(data).hexdigest()
        if release != KERNEL or len(modules) != 268 or (image, btf, _modules_digest(modules)) != KERNEL_BUILDS[268]:
            raise ValueError("Stage 3 内核参考包的镜像、BTF 或模块不一致")


def add_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--addon", action="append", metavar="ID", help="导入签名扩展，不启用。可重复，默认不选")
    parser.add_argument("--addon-dir", type=Path, help="包含归档、.sig 和 .sha256 的离线目录")
    parser.add_argument("--expected-addons-sha256", help="预览确认的扩展及计划组合摘要")


def from_args(args) -> list[Package]:
    selected = resolve(getattr(args, "addon", None) or [])
    if not selected:
        if getattr(args, "expected_addons_sha256", None):
            raise ValueError("缺少已批准的扩展选择")
        return []
    if not PROFILES[args.profile]["openwrt"] or getattr(args, "stay_android", False):
        raise ValueError("可选扩展要求方案 2 或 3 最终进入 OpenWrt")
    if getattr(args, "skip_openwrt_updater", False):
        raise ValueError("可选扩展需要可信商店公钥，不能同时跳过更新器")
    if not getattr(args, "addon_dir", None):
        raise ValueError("请用 --addon-dir 指定离线签名包目录。v1.4.1 未随附这些独立扩展。")
    root = Path(os.path.abspath(args.addon_dir))
    packages = [load_package(root, name) for name in selected]
    if any(name in STAGE3 for name in selected):
        verify_kernel_reference(root)
    targets = set()
    for p in packages:
        paths = {row["path"] for row in p.manifest["files"]}
        if targets.intersection(paths):
            raise ValueError(f"{p.name} 与其他扩展的文件路径冲突")
        targets.update(paths)
    return packages


def preview(packages: list[Package], profile: str, plan_sha: str = "") -> dict:
    entries = [dict(id=p.name, **p.pin._asdict(), requires=p.manifest["requires_addons"],
                    requirements=REQUIREMENTS.get(p.name, ""),
                    stage=3 if p.name in STAGE3 else 0 if p.name == "bluetooth" else 2,
                    kernel_reference_sha256=KERNEL_SHA if p.name in STAGE3 else None,
                    unpacked_bytes=p.unpacked,
                    requires_paths=p.manifest["requires_paths"],
                    requires_modules=[268] if p.name in STAGE3 else
                    [256, 268] if p.name in (*BT, "bluetooth") else [248, 256, 268],
                    legacy_store_supported=p.unpacked <= 20 * MIB) for p in packages]
    for entry in entries:
        if entry["id"] in OWNERSHIP_CHECKS:
            # A feature prerequisite, never evidence of current ownership.
            entry["ownership_check"] = OWNERSHIP_CHECKS[entry["id"]]
    binding = json.dumps([profile, plan_sha, entries], sort_keys=True, separators=(",", ":")).encode()
    return dict(packages=entries, catalog_sha256=CATALOG_SHA256, addons_sha256=hashlib.sha256(binding).hexdigest(),
                install_only=True, activation_requested=False, runtime_verified=False, network_downloads=[],
                notice="仅导入商店，不注册界面或启动服务。硬件和驱动未验收，旧商店解包上限 20 MiB。"
                       "已存包缺版本下限会停止整批。仅当报告列出 new_batch_candidates 时才可另选其中的新包。")


def check_approval(args, packages: list[Package], plan_sha: str) -> None:
    expected = getattr(args, "expected_addons_sha256", None)
    if packages and (expected or getattr(args, "expected_plan_sha256", None)):
        if expected != preview(packages, args.profile, plan_sha)["addons_sha256"]:
            raise ValueError("扩展选择或计划与批准摘要不符，请重新预览并传入 --expected-addons-sha256")


STORE = "/usr/libexec/f50pro-addon-store.py"
MANAGERS = {
    "6b5fa398f30e7a21882157b2ae14a95e557f2a8f1b2bffc2ebdb9b8c390d52be",
    "dbab51112f829c1ef68b7bc07be171768700c148348b4daa54ceff816bcbd909",
}
STORE_LIMITS = {
    "ea3725fa75ecec2cef3d5da7d2ab9687b89b07c8dae2aa4a3be27327c3e27ea2": 20 * MIB,  # 1.2.11
    "88b0f9340ee38283aa64b30acc04166824287c8d0068a7574d6ef06c5aff5416": 64 * MIB,  # 1.2.19
}


def _component_review(info: dict, initial: dict | None = None) -> dict:
    """Compare complete hashes locally. Remote labels and recognition flags are not evidence."""
    def identify(name, accepted):
        digest = info.get(name)
        if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
            return dict(status="UNAVAILABLE", sha256_prefix=None)
        if initial is not None and digest != initial[name]:
            status = "CHANGED"
        else:
            status = "MATCHED" if digest in accepted else "UNRECOGNIZED"
        return dict(status=status, sha256_prefix=digest[:12])

    manager = identify("manager", MANAGERS)
    store = identify("store", STORE_LIMITS)
    codes = {
        (True, True): "ADDON_COMPONENTS_MATCHED",
        (False, True): "ADDON_MANAGER_BLOCKED",
        (True, False): "ADDON_STORE_BLOCKED",
        (False, False): "ADDON_COMPONENTS_BLOCKED",
    }
    code = codes[manager["status"] == "MATCHED", store["status"] == "MATCHED"]
    labels = dict(MATCHED="摘要匹配", CHANGED="摘要已变化", UNAVAILABLE="缺少有效摘要",
                  UNRECOGNIZED="摘要与受信版本不符")
    notice = f"{code} 管理器{labels[manager['status']]}，商店{labels[store['status']]}。"
    if code == "ADDON_COMPONENTS_MATCHED":
        notice += "仅核对两项摘要，尚未确认完整运行环境或选装包。"
    else:
        notice += ("停止导入。只读核对 /mnt/mu300-disk/addons/bin/f50pro-addon 和 /usr/libexec/f50pro-addon-store.py "
                   "与对应签名交付物。保留现场，不替换程序、不重刷。")
    return dict(code=code, manager=manager, store=store, notice=notice)


def _unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate fields")
    return result


def check_component_file(path: Path) -> dict:
    """Host only. Never use an evidence file as install input or approval."""
    try:
        data = json.loads(_read(path, 64 * 1024), object_pairs_hook=_unique_object)
        if not isinstance(data, dict):
            raise ValueError("not an object")
    except (ValueError, OSError, RecursionError):
        raise ValueError("请提供不超过 64 KiB 的普通 JSON 文件，包含 manager 和 store 完整摘要，不可重复键") from None
    return dict(_component_review(data), runtime_verified=False, install_approved=False)


class _ComponentRefusal(RuntimeError):
    def __init__(self, review: dict):
        self.review = review
        super().__init__(review["notice"])


def _check_components(info: dict, initial: dict | None = None) -> int:
    review = _component_review(info, initial)
    if review["code"] != "ADDON_COMPONENTS_MATCHED":
        raise _ComponentRefusal(review)
    return STORE_LIMITS[info["store"]]


def _publisher() -> bytes:
    key = bytes.fromhex(po.OPENWRT_RELEASE_PUBKEY_HEX)
    return b"Ed" + hashlib.sha256(key).digest()[:8] + key


def check_updater(key_file: bytes) -> None:
    if len(key_file.splitlines()) != 2 or base64.b64decode(key_file.splitlines()[1], validate=True) != _publisher():
        raise ValueError("更新器公钥与扩展发布者不一致")


def check_support(packages: list[Package], build: int, limit: int) -> None:
    problems = []
    for p in packages:
        if p.name in STAGE3 and build != 268:
            problems.append(f"{p.name} 需要 Stage 3 已匹配的 268 模块内核")
        elif p.name in (*BT, "bluetooth") and build not in (256, 268):
            problems.append(f"{p.name} 需要已核验的 256 或 268 模块蓝牙内核")
        if p.unpacked > limit:
            problems.append(f"{p.name} 解包超过商店 {limit // MIB} MiB 上限，需要已核验的新版商店")
    if problems:
        raise ValueError("，".join(problems) + "。工具不会替换内核或更新商店。")


def check_base(packages: list[Package], tools: Path) -> None:
    """Before any reboot or flash, check the base selected for a fresh install."""
    digest = sha256_file(tools / "openwrt-base" / "Image-6.12.94-u30pro-p1.wrapped")
    if digest == OLD_BASE_IMAGE:
        check_support(packages, 248, 20 * MIB)
        return
    for count, (image, _, _) in KERNEL_BUILDS.items():
        if digest == image:
            # The image alone says nothing about the userspace store.
            check_support(packages, count, 20 * MIB)
            return
    raise ValueError("未识别的内核镜像，无法确认可选扩展兼容性")


def _payload_digest(files: list[dict]) -> str:
    fields = sorted((f["path"], f["size"], int(f["mode"], 8), f["sha256"]) for f in files)
    return hashlib.sha256(json.dumps(fields, separators=(",", ":")).encode()).hexdigest()


# Shared by the read-only field check, both probes and the last guard before
# store apply. / is the /openwrt subtree of the backing ext4 filesystem.
_MOUNT_PROBE = r"""
import hashlib, json, os, sys
from pathlib import Path

class InvalidMount(Exception):
    pass

def visible_mount(path):
    # A mountinfo entry can be hidden by an overmount of its parent.
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        rows = Path(f'/proc/self/fdinfo/{fd}').read_text(encoding='ascii').splitlines()
        ids = [row.split(':', 1)[1].strip() for row in rows if row.startswith('mnt_id:')]
        if len(ids) != 1:
            raise InvalidMount('missing_mount_id')
        return ids[0]
    finally:
        os.close(fd)

def addon_mount():
    disk = Path('/mnt/mu300-disk')
    tree = disk / 'openwrt'
    addons = disk / 'addons'
    root = Path('/')
    expected = {str(root): '/openwrt', str(disk): '/'}
    mounts = {}
    for line in Path('/proc/self/mountinfo').read_text(encoding='utf-8', errors='surrogateescape').splitlines():
        head, sep, tail = line.partition(' - ')
        fields, fs = head.split(), tail.split()
        if not sep or len(fields) < 6 or len(fs) != 3:
            raise InvalidMount('invalid_mountinfo')
        target = fields[4]
        if target in (str(tree), str(addons)) or target.startswith(str(addons) + '/'):
            raise InvalidMount('nested_mount')
        if target not in expected:
            continue
        if target in mounts or not fields[0].isdecimal() or not fields[1].isdecimal():
            raise InvalidMount('ambiguous_mount')
        if fields[3] != expected[target] or fs[0] != 'ext4':
            raise InvalidMount('wrong_layout')
        for options in (fields[5], fs[2]):
            flags = options.split(',')
            if 'rw' not in flags or 'ro' in flags:
                raise InvalidMount('not_read_write')
        mounts[target] = (fields[0], fields[2])
    if mounts.keys() != expected.keys():
        raise InvalidMount('missing_mount')
    if mounts['/'][0] == mounts[str(disk)][0]:
        raise InvalidMount('ambiguous_mount')
    for path in (disk.parent, disk, tree, addons, addons / 'bin', addons / 'packs', addons / 'state'):
        if path.is_symlink() or not path.is_dir():
            raise InvalidMount('unsafe_path')
    dev = disk.stat().st_dev
    number = f'{os.major(dev)}:{os.minor(dev)}'
    if any(device != number for _, device in mounts.values()) or root.stat().st_dev != dev:
        raise InvalidMount('wrong_device')
    if any(visible_mount(path) != mount_id for path, (mount_id, _) in mounts.items()):
        raise InvalidMount('hidden_mount')
    if not os.path.samefile(root, tree):
        raise InvalidMount('wrong_running_root')
    for path in (root, disk, addons, addons / 'packs', addons / 'state'):
        if path.stat().st_dev != dev or os.statvfs(path).f_flag & os.ST_RDONLY or not os.access(path, os.W_OK | os.X_OK):
            raise InvalidMount('not_writable')
    identity = (mounts['/'], mounts[str(disk)], root.stat().st_ino, disk.stat().st_ino, addons.stat().st_ino)
    return hashlib.sha256(json.dumps(identity).encode()).hexdigest()

try:
    mount_token = addon_mount()
except (InvalidMount, OSError, ValueError, AttributeError) as error:
    reason = str(error) if isinstance(error, InvalidMount) else 'unavailable_evidence'
    print(json.dumps(dict(status='MOUNT_REFUSED', reason=reason)))
    raise SystemExit(42)
"""


def mount_check_script() -> str:
    """Only render the diagnostic. The host does not connect to a device."""
    return ("/usr/bin/python3 -I -B - <<'PY'\n" + _MOUNT_PROBE
            + "print(json.dumps(dict(status='MOUNT_VERIFIED', writable=True, same_root=True)))\nPY")


# Only ENOENT proves absence. Predicates such as lexists and glob can hide
# lookup or enumeration errors. Use the same rule just before store apply.
_STORE_PATHS = r"""
import re, stat
def check(test):
    if not test:
        raise ValueError('unverified store')
def present(p, kind):
    try:
        mode = os.lstat(p).st_mode
    except FileNotFoundError:
        return False
    if not kind(mode):
        raise ValueError('unexpected store path type')
    return True
def entries(directory):
    with os.scandir(directory) as scan:
        return [directory / entry.name for entry in scan]
def current_root(state):
    marker = Path('/etc/f50pro-rootfs-id')
    check(present(marker, stat.S_ISREG))
    rid = marker.read_bytes().decode().strip()
    check(re.fullmatch('[0-9a-f]{16,64}', rid))
    root = state / 'rootfs' / rid
    check(present(root.parent, stat.S_ISDIR) and present(root, stat.S_ISDIR))
    return root
def check_transactions(state, root):
    check(not present(state / 'pack-switch.json', stat.S_ISREG))
    intents = root / 'intents'
    if present(intents, stat.S_ISDIR):
        check(not any(p.name.endswith('.json') for p in entries(intents)))
"""


# Query files directly. Even 'list' on the manager can replay a journal.
# Return only non-sensitive compatibility evidence, never raw config or credentials.
_PROBE = _MOUNT_PROBE + _STORE_PATHS + r"""
import base64
params = json.loads(sys.argv[1])
base = Path('/mnt/mu300-disk/addons')
state = base / 'state'
cfg = Path('/etc/f50pro-updater')
def sha(data):
    return hashlib.sha256(data).hexdigest()
def regular(p):
    if not stat.S_ISREG(p.lstat().st_mode):
        raise ValueError('expected regular file')
    return p.read_bytes()
def component(p, executable=False):
    try:
        if executable and not os.access(p, os.X_OK):
            return None
        return sha(regular(p))
    except (ValueError, OSError):
        return None
def load(p):
    return json.loads(regular(p))
def payload_paths(directory):
    for child in entries(directory):
        mode = child.lstat().st_mode
        if stat.S_ISDIR(mode):
            yield from payload_paths(child)
        else:
            check(stat.S_ISREG(mode))
            yield child
def files_for(p):
    doc = load(p / 'manifest.json')
    check(doc['addon'] == p.name)
    check(doc.get('requires_model') == 'f50pro' and doc.get('default_in_base') is False)
    check(not doc.get('overrides_base_files') and not doc.get('restart_services') and not doc.get('reload_services'))
    files = p / 'files'
    check(stat.S_ISDIR(files.lstat().st_mode))
    remaining = set(payload_paths(files))
    rows = []
    for spec in doc['files']:
        name = spec['path']
        item = files / name.lstrip('/')
        check(item in remaining and item == item.resolve(strict=True))
        remaining.remove(item)
        data = regular(item)
        row = (name, len(data), item.stat().st_mode & 0o7777, sha(data))
        check(row[1:] == (spec['size'], int(spec['mode'], 8), spec['sha256']))
        rows.append(row)
    check(not remaining)
    return dict(version=doc['version'], payload=sha(json.dumps(sorted(rows), separators=(',', ':')).encode()),
                requires=doc.get('requires_addons', []), paths=doc.get('requires_paths', []))
root = current_root(state)
check(all(stat.S_ISDIR(p.lstat().st_mode) and p.resolve(strict=True) == p for p in (base, state, base/'packs', root)))
check_transactions(state, root)
check(os.access('/usr/bin/usign', os.X_OK))
key = base64.b64decode(regular(cfg/'pubkey.usign').splitlines()[1], validate=True)
enabled = regular(state/'enabled.list')
active = {line.strip() for line in enabled.decode().splitlines()}
floors = load(cfg/'version.json').get('addon_floors', {}) if present(cfg/'version.json', stat.S_ISREG) else {}
check(isinstance(floors, dict))
installed = root / 'installed'
has_receipts = present(installed, stat.S_ISDIR)
items = {}
for name in params['names']:
    p = base / 'packs' / name
    found = present(p, stat.S_ISDIR)
    receipt = has_receipts and present(installed / (name + '.json'), stat.S_ISREG)
    check((name in active) == receipt and (found or not receipt))
    items[name] = dict(active=name in active, floor=floors.get(name, ''), pack=files_for(p) if found else None)
out = dict(root=sha(root.name.encode()), enabled=sha(enabled), items=items, key=sha(key), mount=mount_token,
           manager=component(base/'bin/f50pro-addon', executable=True),
           store=component(Path('/usr/libexec/f50pro-addon-store.py')),
           boot=regular(Path('/proc/sys/kernel/random/boot_id')).decode().strip())
if params['full']:
    release = os.uname().release
    if params['stage3']:
        slot = params['slot']
        check(slot in ('a', 'b'))
        path = Path('/dev/block/by-name/boot_' + slot)
        check(stat.S_ISBLK(path.stat().st_mode))
        with path.open('rb') as boot:
            header = boot.read(4096)
            check(len(header)==4096 and header.startswith(b'ANDROID!') and int.from_bytes(header[40:44],'little')==4)
            size = int.from_bytes(header[8:12],'little')
            check(0 < size <= 64 * 1024 * 1024)
            image = boot.read(size)
            check(len(image)==size)
            out['image'] = sha(image)
            del image
    modules = {}
    for p in entries(Path('/lib/modules') / release):
        if p.name.endswith('.ko'):
            modules[p.name] = sha(p.read_bytes())
    btf = Path('/sys/kernel/btf/vmlinux')
    udc = Path('/sys/class/udc')
    out.update(kernel=release, arch=os.uname().machine, count=len(modules),
        udc=present(udc, stat.S_ISDIR) and bool(entries(udc)),
        modules=sha(''.join(f'{n} {modules[n]}\n' for n in sorted(modules)).encode()),
        btf=sha(btf.read_bytes()) if present(btf, stat.S_ISREG) else '',
        release=any(s.strip().strip('"').strip("'")=='25.12.6' for s in
            [line.split('=',1)[1] for line in Path('/etc/openwrt_release').read_text().splitlines()
             if line.startswith('DISTRIB_RELEASE=')]),
        missing=[p for p in params['paths'] if not os.access(p, os.X_OK)],
        free=[os.statvfs(p).f_bavail * os.statvfs(p).f_frsize for p in ('/tmp', str(base))])
print(json.dumps(out))
"""


_BEFORE_APPLY_OK = 45
_MAX_REMOTE_STDOUT_BYTES = 256 * 1024
_MAX_REMOTE_STDERR_BYTES = 64 * 1024
_REMOTE_POLL_INTERVAL = 0.02
_REMOTE_CHUNK_BYTES = 16 * 1024
_PROBE_TIMEOUT = 120.0
_PREPARE_TIMEOUT = 60.0
_APPLY_TIMEOUT = 240.0
_CLEANUP_TIMEOUT = 15.0

_BEFORE_APPLY = (_MOUNT_PROBE + _STORE_PATHS + f"""
class _DigestMismatch(Exception):
    pass
if len(sys.argv) != 9 or mount_token != sys.argv[1]:
    raise SystemExit(42 if len(sys.argv) >= 2 and mount_token != sys.argv[1] else 43)
base = Path('/mnt/mu300-disk/addons')
state = base / 'state'
def _check_regular_digest(path, expected):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        check(stat.S_ISREG(os.fstat(fd).st_mode))
        digest = hashlib.sha256()
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            digest.update(chunk)
    finally:
        os.close(fd)
    if digest.hexdigest() != expected:
        raise _DigestMismatch()
try:
    root = current_root(state)
    check(hashlib.sha256(root.name.encode()).hexdigest() == sys.argv[2])
    check_transactions(state, root)
    check(not present(base / 'packs' / sys.argv[3], stat.S_ISDIR))
    for path, expected in (
        (Path(sys.argv[4]), sys.argv[5]),
        (Path('/usr/libexec/f50pro-addon-store.py'), sys.argv[6]),
        (base / 'bin/f50pro-addon', sys.argv[7]),
        (state / 'enabled.list', sys.argv[8]),
    ):
        _check_regular_digest(path, expected)
except _DigestMismatch:
    raise SystemExit(41)
except (OSError, ValueError):
    raise SystemExit(43)
raise SystemExit({_BEFORE_APPLY_OK})""").rstrip()


class _ProbeRefused(RuntimeError):
    """Local diagnostics only. Never persist remote stdout or stderr."""

    def __init__(self, phase: str, reason: str):
        self.phase = phase
        status = {
            "preflight": "预检未完成，本批尚未开始导入。",
            "before_apply": "本包尚未调用商店，先前的包仍需按报告核对。",
            "apply_unknown": "商店调用结果不明，本包可能已写入。",
            "readback": "商店调用后读回失败，本包可能已写入。",
        }[phase]
        super().__init__(f"ADDON_PROBE_FAILED [{phase}] {status}{reason}。请保留现场，只读核查，勿重传。")


def _is_paramiko_ssh(ssh) -> bool:
    return type(ssh).__module__.startswith("paramiko") and hasattr(ssh, "get_transport")


def _run_paramiko(
    ssh,
    cmd: str,
    stdin_bytes: bytes | None,
    phase: str,
    timeout: float,
    *,
    post_stdin_phase: str | None = None,
) -> tuple[int, str]:
    active_phase = phase
    deadline = time.monotonic() + timeout
    timed_out = threading.Event()
    state_lock = threading.Lock()
    state: dict[str, Any] = {"ch": None, "aborted": False}
    transport = None

    def _remaining() -> float:
        return deadline - time.monotonic()

    def _abort_timeout() -> None:
        timed_out.set()
        with state_lock:
            if state["aborted"]:
                return
            state["aborted"] = True
            active_ch = state["ch"]
        # Close channel first, then the transport so outer finally cleanup fails fast.
        if active_ch is not None:
            with contextlib.suppress(Exception):
                active_ch.close()
        if transport is not None:
            with contextlib.suppress(Exception):
                transport.close()

    def _drain_ready(ch, out_buf: bytearray, err_state: list[int]) -> bool:
        progressed = False
        while True:
            got_any = False
            if ch.recv_ready():
                chunk = ch.recv(_REMOTE_CHUNK_BYTES)
                if chunk:
                    if not isinstance(chunk, (bytes, bytearray)):
                        raise TypeError("invalid stdout chunk")
                    out_buf.extend(chunk)
                    if len(out_buf) > _MAX_REMOTE_STDOUT_BYTES:
                        raise ValueError("remote stdout limit exceeded")
                    got_any = True
                    progressed = True
            if ch.recv_stderr_ready():
                chunk = ch.recv_stderr(_REMOTE_CHUNK_BYTES)
                if chunk:
                    if not isinstance(chunk, (bytes, bytearray)):
                        raise TypeError("invalid stderr chunk")
                    err_state[0] += len(chunk)
                    if err_state[0] > _MAX_REMOTE_STDERR_BYTES:
                        raise ValueError("remote stderr limit exceeded")
                    got_any = True
                    progressed = True
            if not got_any or timed_out.is_set() or _remaining() <= 0:
                break
        return progressed

    timer = threading.Timer(max(timeout, 0.0), _abort_timeout)
    timer.daemon = True
    try:
        transport = ssh.get_transport()
        if transport is None:
            raise RuntimeError("missing transport")
        is_active = getattr(transport, "is_active", None)
        if callable(is_active) and not is_active():
            raise RuntimeError("inactive transport")
        timer.start()
        if timed_out.is_set() or _remaining() <= 0:
            raise TimeoutError("deadline expired before open_session")
        ch = transport.open_session(timeout=timeout)
        with state_lock:
            state["ch"] = ch
        if ch is None:
            raise RuntimeError("open_session returned None")
        if timed_out.is_set() or _remaining() <= 0:
            raise TimeoutError("deadline expired during open_session")
        ch.settimeout(timeout)
        ch.exec_command(cmd)
        if timed_out.is_set() or _remaining() <= 0:
            raise TimeoutError("deadline expired during exec_command")

        out_buf = bytearray()
        err_state = [0]

        if stdin_bytes is not None:
            total = len(stdin_bytes)
            offset = 0
            while offset < total:
                if timed_out.is_set() or _remaining() <= 0:
                    raise TimeoutError("deadline expired during stdin send")
                _drain_ready(ch, out_buf, err_state)
                if timed_out.is_set() or _remaining() <= 0:
                    raise TimeoutError("deadline expired during stdin send drain")
                if hasattr(ch, "send"):
                    send_ready = getattr(ch, "send_ready", None)
                    if callable(send_ready) and not send_ready():
                        rem = _remaining()
                        if rem <= 0 or timed_out.is_set():
                            raise TimeoutError("deadline expired waiting for send window")
                        time.sleep(min(_REMOTE_POLL_INTERVAL, rem))
                        continue
                    sent = ch.send(stdin_bytes[offset : offset + _REMOTE_CHUNK_BYTES])
                    if type(sent) is not int or sent <= 0:
                        raise EOFError("channel closed during stdin send")
                    offset += sent
                else:
                    ch.sendall(stdin_bytes)
                    offset = total
            if post_stdin_phase is not None:
                active_phase = post_stdin_phase
            if timed_out.is_set() or _remaining() <= 0:
                raise TimeoutError("deadline expired before shutdown_write")
            ch.shutdown_write()

        while True:
            if timed_out.is_set() or _remaining() <= 0:
                raise TimeoutError("deadline expired during remote read/wait")
            progressed = _drain_ready(ch, out_buf, err_state)
            if timed_out.is_set() or _remaining() <= 0:
                raise TimeoutError("deadline expired during remote drain")
            eof_or_closed = bool(getattr(ch, "eof_received", False) or getattr(ch, "closed", False))
            status_ready = bool(ch.exit_status_ready())
            if status_ready and eof_or_closed and not ch.recv_ready() and not ch.recv_stderr_ready():
                break
            if not progressed:
                rem = _remaining()
                if rem <= 0 or timed_out.is_set():
                    raise TimeoutError("deadline expired waiting for remote completion")
                wait_slice = min(_REMOTE_POLL_INTERVAL, rem)
                status_event = getattr(ch, "status_event", None)
                if eof_or_closed and not status_ready and isinstance(status_event, threading.Event):
                    status_event.wait(wait_slice)
                else:
                    time.sleep(wait_slice)

        _drain_ready(ch, out_buf, err_state)
        if timed_out.is_set() or _remaining() <= 0:
            raise TimeoutError("deadline expired before recv_exit_status")
        if not ch.exit_status_ready():
            raise TimeoutError("exit status not ready")
        rc = ch.recv_exit_status()
        if not timed_out.is_set() and type(rc) is int and rc >= 0:
            return rc, out_buf.decode("utf-8", "replace")
    except TimeoutError:
        _abort_timeout()
    except Exception:
        if timed_out.is_set() or _remaining() <= 0:
            _abort_timeout()
    finally:
        timer.cancel()
        with state_lock:
            active_ch = state["ch"]
        if active_ch is not None:
            with contextlib.suppress(Exception):
                active_ch.close()
    # Raised outside the handler to guarantee exception context isolation.
    raise _ProbeRefused(active_phase, "未取得有效的远端执行状态") from None


def _remote_command(ssh, cmd: str, phase: str, timeout: float) -> tuple[int, str]:
    if _is_paramiko_ssh(ssh):
        return _run_paramiko(ssh, cmd, None, phase, timeout)
    # ssh_run may include the whole command and both streams in an exception,
    # even with check=False. Translate outside the handler to drop its context.
    try:
        rc, output, err = po.ssh_run(ssh, cmd, timeout=timeout, check=False)
        if (type(rc) is int and rc >= 0 and isinstance(output, str)
                and isinstance(err, str)
                and len(output.encode("utf-8")) <= _MAX_REMOTE_STDOUT_BYTES
                and len(err.encode("utf-8")) <= _MAX_REMOTE_STDERR_BYTES):
            return rc, output
    except Exception:
        pass
    raise _ProbeRefused(phase, "未取得有效的远端执行状态") from None


def _reply(text: str, phase: str):
    try:
        return json.loads(text, object_pairs_hook=_unique_object)
    except (ValueError, RecursionError):
        pass
    raise _ProbeRefused(phase, "商店响应不完整")


def _valid_digest(token: object) -> bool:
    return isinstance(token, str) and re.fullmatch("[0-9a-f]{64}", token) is not None


def _required_paths(packages: list[Package]) -> list[str]:
    return sorted({v for p in packages for v in p.manifest["requires_paths"]})


def _valid_item_state(state: object) -> bool:
    return isinstance(state, dict) and isinstance(state.get("active"), bool) and "pack" in state


def _check_snapshot(info: dict, params: dict, phase: str) -> None:
    # Validate the envelope before comparing snapshots or trusting absence.
    # An explicit null component is a probe result. Leave its diagnosis, and
    # pack contents and floor conflicts, to the existing domain checks.
    boot = info.get("boot")
    if (not isinstance(boot, str) or not boot.strip()
            or not all(_valid_digest(info.get(k)) for k in ("root", "enabled", "key"))):
        raise _ProbeRefused(phase, "启动标识、当前根、启用清单或公钥证据不完整")
    for key in ("manager", "store"):
        if key not in info or (info[key] is not None and not _valid_digest(info[key])):
            raise _ProbeRefused(phase, "商店或管理器摘要记录不完整")
    items = info.get("items")
    if not isinstance(items, dict) or any(not _valid_item_state(items.get(n)) for n in params["names"]):
        raise _ProbeRefused(phase, "选装包状态记录不完整")
    if not params["full"]:
        return
    if (not all(isinstance(info.get(k), str) and info[k].strip() for k in ("arch", "kernel"))
            or type(info.get("count")) is not int or info["count"] < 0
            or not all(isinstance(info.get(k), bool) for k in ("release", "udc"))
            or not _valid_digest(info.get("modules"))
            or (info.get("btf") != "" and not _valid_digest(info.get("btf")))
            or (params["stage3"] and not _valid_digest(info.get("image")))):
        raise _ProbeRefused(phase, "系统或内核证据不完整")
    free, missing = info.get("free"), info.get("missing")
    if not isinstance(free, list) or len(free) != 2 or any(type(n) is not int or n < 0 for n in free):
        raise _ProbeRefused(phase, "可用空间记录不完整")
    if not isinstance(missing, list) or any(p not in params["paths"] for p in missing):
        raise _ProbeRefused(phase, "前置程序记录与本次选装清单不符")


def _probe_command(ssh, params: dict, phase: str, timeout: float) -> tuple[int, str]:
    cmd = f"/usr/bin/python3 -I -B - {shlex.quote(json.dumps(params))}"
    # Use the same client test as ssh_run. Other clients keep the quoted heredoc.
    if not _is_paramiko_ssh(ssh):
        return _remote_command(ssh, f"{cmd} <<'PY'\n{_PROBE}\nPY", phase, timeout=timeout)
    # The device drops the whole connection when the exec request carries the
    # probe source, so send only the short command and stream the source.
    return _run_paramiko(ssh, cmd, _PROBE.encode("utf-8"), phase, timeout=timeout)


def _probe(ssh, packages: list[Package], full: bool, slot: str = "") -> dict:
    params = dict(names=[p.name for p in packages], full=full, stage3=any(p.name in STAGE3 for p in packages),
                  slot=slot, paths=_required_paths(packages))
    phase = "preflight" if full else "readback"
    rc, text = _probe_command(ssh, params, phase, timeout=_PROBE_TIMEOUT)
    if rc == 42:
        raise _ProbeRefused(phase, "无法确认 /mnt/mu300-disk 与当前 OpenWrt 的读写挂载，请用 print-addon-mount-check 只读核对")
    if rc:
        raise _ProbeRefused(phase, "未能核验当前槽内核、商店、公钥、启用记录或中断日志")
    result = _reply(text, phase)
    token = result.get("mount") if isinstance(result, dict) else None
    if not _valid_digest(token):
        raise _ProbeRefused(phase, "缺少有效的商店挂载证据")
    _check_snapshot(result, params, phase)
    return result


def _check_runtime(info: dict, packages: list[Package]) -> None:
    if info["arch"] != "aarch64" or info["kernel"] != KERNEL or info["release"] is not True:
        raise RuntimeError("可选扩展要求 F50 Pro aarch64、OpenWrt 25.12.6 与匹配内核")
    count = info["count"]
    if count == 248 and info["modules"] == LEGACY_MODULES:
        if info["btf"] not in ("", KERNEL_BUILDS[248][1]):
            raise RuntimeError("旧底包 BTF 不匹配")
    elif count not in KERNEL_BUILDS or (info["btf"], info["modules"]) != KERNEL_BUILDS[count][1:]:
        raise RuntimeError("内核 BTF、模块数量或完整模块摘要不匹配")
    limit = _check_components(info)
    check_support(packages, count, limit)
    if any(p.name in STAGE3 for p in packages) and info.get("image") != KERNEL_BUILDS[268][0]:
        raise RuntimeError("当前槽内核镜像与 Stage 3 参考镜像不一致")
    if any(p.name == "hw-lab" for p in packages) and info.get("udc") is not True:
        raise RuntimeError("hw-lab 缺少 USB 设备控制器接口")
    if info["missing"]:
        expected = [p for p in _required_paths(packages) if p in info["missing"]]
        raise RuntimeError("缺少扩展前置程序 " + ", ".join(expected))


def _older_floor(floor: str, version: str) -> bool:
    """Keep the existing major/minor/patch rule and reject malformed tags."""
    if floor != floor.strip():
        return False
    updater = sys.modules.get("_f50_shell_upd")
    if updater is None:
        if not any(getattr(f, "_f50_verified_mem_finder", False) for f in sys.meta_path):
            if str(po.REPO_ROOT) not in sys.path:
                sys.path.insert(0, str(po.REPO_ROOT))
        from gui import github_updater as updater
    try:
        old = updater.parse_semver(floor if floor.startswith("v") else "v" + floor)
        target = updater.parse_semver("v" + version)
    except ValueError:
        return False
    return old is not None and target is not None and old[:3] < target[:3]


class _PackageReviewRequired(RuntimeError):
    """Report independent findings from a single snapshot before stopping the batch."""

    def __init__(self, missing: list[str], conflicts: list[str], errors: dict[str, str],
                 absent: list[Package], info: dict, readback: bool):
        self.conflicts = conflicts
        self.errors = errors
        # An absent item alone cannot invalidate a previous confirmation.
        # A trusted disappearance is recorded as a package error below.
        self.unconfirmed = set(missing + conflicts) | set(errors)
        candidates, blocked = [], []
        for p in absent:
            if missing and any(dep in missing for dep in p.manifest["requires_addons"]):
                blocked.append(p.name)
            elif not readback and not conflicts and not errors:
                candidates.append(p.name)
        self.review = dict(phase="readback" if readback else "preflight", missing_floor=missing,
                           active_without_floor=[name for name in missing if info["items"][name]["active"]],
                           new_batch_candidates=candidates, blocked_by_dependency=blocked)
        if conflicts or errors:
            if conflicts:
                message = ("ADDON_VERSION_CONFLICT 已存包与候选版本不同，整批停止，不会覆盖 " + "、".join(conflicts)
                           + "。保留现状，只读核对路径归属，勿启用、停用或回退旧包。")
            else:
                message = "ADDON_PACKAGE_ERROR 扩展包核对未通过，整批停止。"
            message += "".join(f"{name} {reason}。" for name, reason in errors.items())
            if missing:
                message += "缺少版本下限的已存包有 " + "、".join(missing) + "。"
        else:
            reason = ("本轮读回时缺少版本下限，已停止后续导入。" if readback else
                      "预检发现已存包缺少版本下限，可能是历史包或中断导入，整批未开始。")
            message = ("ADDON_FLOOR_MISSING " + reason + "受影响的包有 " + "、".join(missing)
                       + "。请只读对照包清单、启用回执与 /etc/f50pro-updater/version.json 的 addon_floors。"
                         "保留原包和配置，不补写、不重装、不清事务。")
        if blocked:
            message += "依赖缺记录的包也需暂停，包括 " + "、".join(blocked) + "。"
        if candidates:
            message += "可单独选择未安装的新包 " + "、".join(candidates) + "，重新预览并确认新摘要。"
        super().__init__(message)


def _valid_pack_record(record: object) -> bool:
    """Check the shape returned by files_for, independently of the selected version."""
    if not isinstance(record, dict):
        return False
    version, payload = record.get("version"), record.get("payload")
    return (isinstance(version, str) and bool(version.strip())
            and isinstance(payload, str) and re.fullmatch(r"[0-9a-f]{64}", payload) is not None
            and all(isinstance(values, list) and all(isinstance(v, str) and v.strip() for v in values)
                    for values in (record.get("requires"), record.get("paths"))))


def _check_items(info: dict, packages: list[Package], *, readback: bool = False,
                 confirmed: set[str] | None = None) -> list[Package]:
    if info.get("key") != hashlib.sha256(_publisher()).hexdigest():
        raise RuntimeError("商店公钥与受信发布者不符")
    if not isinstance(info.get("items"), dict):
        raise RuntimeError("商店读回记录不完整，请只读核对")
    absent = []
    missing = []
    conflicts = []
    errors = {}
    # Keep trusted findings from other items even when one record is invalid.
    # Only local descriptions, never device-supplied values, enter the report.
    for p in packages:
        state = info["items"].get(p.name)
        if not _valid_item_state(state):
            errors[p.name] = "商店读回记录不完整，请只读核对"
            continue
        current = state["pack"]
        # A readable version conflict still blocks the batch even when another
        # field is malformed. Missing-floor evidence requires a complete record.
        version = current.get("version") if isinstance(current, dict) else None
        conflict = (p.name in OWNERSHIP_CHECKS and isinstance(version, str)
                    and bool(version.strip()) and version != p.pin.version)
        if conflict:
            conflicts.append(p.name)
        # Absence is evidence for dependency reporting even if this package's
        # own floor prevents import. Never infer presence from a broken record.
        if current is None:
            if state["active"]:
                errors[p.name] = "启用记录与商店包不一致，请只读核对"
                continue
            absent.append(p)
        elif not _valid_pack_record(current):
            errors[p.name] = "商店包内容记录不完整，请只读核对"
            continue
        floor = state.get("floor", "")
        if not isinstance(floor, str):
            errors[p.name] = "版本下限读回类型异常，请只读核对商店记录"
        elif current is None and floor and floor != p.pin.version and not _older_floor(floor, p.pin.version):
            errors[p.name] = "版本下限无效或不允许本次导入，拒绝降级"
        if current is None and readback and confirmed and p.name in confirmed:
            reason = "本次读回未找到此前已确认的包，整批停止，请只读核对商店记录"
            if p.name in errors:
                reason += "。" + errors[p.name]
            errors[p.name] = reason
        if current is None or p.name in errors:
            continue
        # The store switches the pack before persisting addon_floors. A
        # different installed version or payload can also lack that record.
        if not floor:
            missing.append(p.name)
        if conflict:
            continue
        if (current["version"] != p.pin.version or current["payload"] != _payload_digest(p.manifest["files"])
                or current["requires"] != p.manifest["requires_addons"]
                or current["paths"] != p.manifest["requires_paths"]):
            errors[p.name] = "已有版本或内容不一致，不会覆盖，先在商店核对"
        elif floor and floor != p.pin.version:
            errors[p.name] = "版本下限与已存包不符，导入未确认。请只读核对商店记录"
    if missing or conflicts or errors:
        raise _PackageReviewRequired(missing, conflicts, errors, absent, info, readback)
    return absent


def _record_package_review(report: dict, packages: list[Package], error: _PackageReviewRequired) -> None:
    if error.conflicts:
        report["version_conflicts"] = error.conflicts
    if error.errors:
        report["package_errors"] = error.errors
    if error.review["missing_floor"]:
        report["floor_review"] = dict(error.review)
        if "component_review" in report:
            report["floor_review"]["new_batch_candidates"] = []
    # Revoke prior confirmation if any later readback contradicts it.
    for key in ("imported", "already_present"):
        report[key] = [name for name in report[key] if name not in error.unconfirmed]
    report["pending"] = [p.name for p in packages if p.name in report["pending"] or p.name in error.unconfirmed]


def _component_refusal(error: _ComponentRefusal, snapshot: dict, packages: list[Package],
                       report: dict, readback: bool) -> _ComponentRefusal:
    # Explain independent evidence already in memory. Never probe again or
    # turn it into a verified installation or a proposed batch on this runtime.
    review = dict(error.review, phase="readback" if readback else "preflight")
    report.update(component_review=review, runtime_verified=False)
    try:
        absent = _check_items(snapshot, packages, readback=readback)
    except _PackageReviewRequired as problem:
        _record_package_review(report, packages, problem)
        if problem.conflicts or problem.errors:
            review["package_evidence"] = "VERSION_CONFLICT" if problem.conflicts else "UNVERIFIED"
            review["notice"] += str(problem)
        else:
            review["package_evidence"] = "MISSING_FLOOR"
            review["notice"] += "另有已存包缺版本下限，涉及 " + "、".join(problem.review["missing_floor"]) + "。"
    except (RuntimeError, ValueError, KeyError, TypeError):
        review["package_evidence"] = "UNVERIFIED"
        review["notice"] += "包级证据也未通过，请另核对公钥、包清单、启用回执和版本下限。"
    else:
        review["package_evidence"] = "ABSENT" if absent else "MATCHED"
        review["notice"] += "包级检查发现未安装项。" if absent else "包级证据匹配，仍不能确认整批完成。"
    report["notice"] = review["notice"]
    return _ComponentRefusal(review)


def _upload_archive(ssh, archive: bytes, remote: str) -> None:
    try:
        with contextlib.closing(po.open_remote_fs(ssh)) as fs:
            po.sftp_put_bytes(fs, archive, remote, mode=0o600)
        return
    except Exception:
        pass
    raise _ProbeRefused("before_apply", "扩展暂存失败")


def _apply_command(p: Package, initial: dict, remote: str, *, inline_heredoc: bool = False) -> str:
    for digest in (p.pin.sha256, initial.get("store"), initial.get("manager"),
                   initial.get("enabled"), initial.get("mount"), initial.get("root")):
        if not _valid_digest(digest):
            raise _ProbeRefused("before_apply", "无效的远程摘要")
    # Keep checks and apply in one short invocation. The guard must exit with
    # _BEFORE_APPLY_OK (never 0) before the store runs; any nonzero store exit
    # is mapped to 44 so a store failure cannot masquerade as a guard failure.
    args = shlex.join([
        initial["mount"], initial["root"], p.name, remote,
        p.pin.sha256, initial["store"], initial["manager"], initial["enabled"],
    ])
    guard = f"/usr/bin/python3 -I -B - {args}"
    tail = (
        f'rc=$?; if [ "$rc" -ne {_BEFORE_APPLY_OK} ]; then '
        'case "$rc" in 1|41|42|43) exit "$rc";; *) exit 43;; esac; fi; '
        f"/usr/bin/python3 -B {STORE} apply --pack {shlex.quote(p.name)} "
        f"--file {shlex.quote(remote)} </dev/null || exit 44"
    )
    if inline_heredoc:
        return f"{guard} <<'PY'\n{_BEFORE_APPLY}\nPY\n{tail}"
    return f"{guard}; {tail}"


def _transfer(ssh, p: Package, initial: dict) -> None:
    rc, raw = _remote_command(ssh, "umask 077; mktemp -d /tmp/f50pro-addon.XXXXXXXXXX",
                              "before_apply", _PREPARE_TIMEOUT)
    folder = raw.strip()
    if rc or not re.fullmatch(r"/tmp/f50pro-addon\.[A-Za-z0-9]{6,10}", folder):
        raise _ProbeRefused("before_apply", "无法建立扩展临时目录")
    remote = folder + "/pack.tar.gz"
    try:
        use_paramiko = _is_paramiko_ssh(ssh)
        cmd = _apply_command(p, initial, remote, inline_heredoc=not use_paramiko)
        _upload_archive(ssh, p.archive, remote)
        if use_paramiko:
            rc, output = _run_paramiko(
                ssh, cmd, _BEFORE_APPLY.encode("utf-8"),
                "before_apply", timeout=_APPLY_TIMEOUT, post_stdin_phase="apply_unknown",
            )
        else:
            rc, output = _remote_command(ssh, cmd, "apply_unknown", timeout=_APPLY_TIMEOUT)
        if rc in (1, 41):
            raise _ProbeRefused("before_apply", "上传后摘要或写入前检查未通过")
        if rc == 42:
            raise _ProbeRefused("before_apply", "商店挂载已变化或无法核实")
        if rc == 43:
            raise _ProbeRefused("before_apply", "当前根目录、事务、同名包或文件类型检查未通过")
        if rc:
            raise _ProbeRefused("apply_unknown", "未取得商店成功回执")
        result = _reply(output, "apply_unknown")
        # Both supported stores forward the manager's integer status. A new,
        # inactive import has no prior version, backup, transaction or error.
        if (not isinstance(result, dict) or type(result.get("ok")) is not int or result["ok"] != 1
                or result.get("id") != p.name
                or result.get("version") != p.pin.version
                or result.get("action") != "upgraded_pack" or result.get("active_resynced") is not False
                or any(result.get(k, "") != "" for k in ("previous_version", "backup_id", "pending_finalize_intent",
                                                        "pending_finalize_tx", "error"))
                or any(result.get(k, False) is not False for k in ("touched_luci", "touched_rpcd", "rollback_incomplete"))):
            raise _ProbeRefused("apply_unknown", f"{p.name} 商店未确认仅导入新包")
    finally:
        with contextlib.suppress(Exception):
            cleanup_cmd = f"rm -f {remote} {folder}/.pack.tar.gz.tmp; rmdir {folder}"
            if _is_paramiko_ssh(ssh):
                _run_paramiko(ssh, cleanup_cmd, None, "before_apply", timeout=_CLEANUP_TIMEOUT)
            else:
                po.ssh_run(ssh, cleanup_cmd, check=False)


def install(ssh, packages: list[Package], report_path: Path, profile: str, plan_sha: str, slot: str) -> dict:
    """Only the live store is authoritative on retry, never the local report."""
    report = dict(preview(packages, profile, plan_sha), plan_sha256=plan_sha, status="INCOMPLETE",
                  imported=[], already_present=[], previously_active=[], pending=[p.name for p in packages])

    @contextlib.contextmanager
    def record_probe_failure():
        try:
            yield
        except _ProbeRefused as error:
            # An unreadable store cannot contradict the last complete snapshot.
            report.update(runtime_verified=False, failure_phase=error.phase, notice=str(error))
            write_json(report_path, report)
            raise

    def checked_items(snapshot: dict, *, readback: bool = False, env_changed: bool = False) -> list[Package]:
        try:
            if readback:
                _check_components(snapshot, initial)
            else:
                _check_runtime(snapshot, packages)
        except _ComponentRefusal as error:
            refusal = _component_refusal(error, snapshot, packages, report, readback)
            write_json(report_path, report)
            raise refusal from None
        # Only allow absence to imply loss when root, boot, enabled digest,
        # mount identity and individual active flags are all unchanged.
        # Component refusals never receive this set of prior confirmations.
        confirmed = set()
        same_active = True
        if readback:
            items = snapshot.get("items")
            same_active = isinstance(items, dict) and all(
                isinstance(items.get(p.name), dict)
                and items[p.name].get("active") is (p.name in report["previously_active"])
                for p in packages
            )
            if not env_changed and same_active and _valid_digest(snapshot.get("mount")):
                confirmed = set(report["already_present"]) | set(report["imported"])
        try:
            absent = _check_items(snapshot, packages, readback=readback, confirmed=confirmed)
        except _PackageReviewRequired as error:
            _record_package_review(report, packages, error)
            report.update(runtime_verified=False, notice=str(error))
            write_json(report_path, report)
            raise
        except RuntimeError as error:
            if readback:
                raise _ProbeRefused("readback", str(error)) from None
            raise
        if readback and not same_active:
            raise _ProbeRefused("readback", "扩展启用状态在读回时有变，停止后续导入")
        return absent

    write_json(report_path, report)
    with record_probe_failure():
        initial = _probe(ssh, packages, True, slot)
    pending = checked_items(initial)
    if pending:
        tmp, disk = initial["free"]
        largest = max(p.unpacked for p in pending)
        if tmp < largest * 2 + 8 * MIB or disk < sum(p.unpacked for p in pending) + largest + 8 * MIB:
            raise RuntimeError("扩展暂存或持久存储空间不足，未开始导入")
    report.update(runtime_verified=True, modules=initial["count"],
                  already_present=[p.name for p in packages if p not in pending],
                  previously_active=[p.name for p in packages if initial["items"][p.name]["active"]],
                  pending=[p.name for p in pending])
    write_json(report_path, report)
    for i, p in enumerate(pending):
        with record_probe_failure():
            _transfer(ssh, p, initial)
            current = _probe(ssh, packages, False)
            env_changed = (
                any(not initial.get(k) or current.get(k) != initial[k] for k in ("root", "boot", "enabled"))
                or current.get("mount") != initial.get("mount")
            )
            absent = checked_items(current, readback=True, env_changed=env_changed)
            if env_changed or absent != pending[i + 1:]:
                raise _ProbeRefused("readback", f"{p.name} 读回、启用状态或设备环境有变，停止后续导入")
        report["imported"].append(p.name)
        report["pending"].pop(0)
        write_json(report_path, report)
    report["status"] = "ADDONS_IMPORTED"
    write_json(report_path, report)
    return report
