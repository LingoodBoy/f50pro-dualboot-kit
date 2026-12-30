# 技术架构说明 (`MU3356` / `UMS9632` A/B 双槽与纯 Python 离线构建原理)

## 1. 存储与分区双槽架构

ZTE F50 Pro (`MU3356`) 采用 Unisoc `UMS9632` 芯片与标准 Android 15 动态分区（A/B 双槽布局）：
- **普通刷机禁止写入的分区**包括 `splloader`、`prodnv`、`calinv`、`ztecfg`、`ztepersist`、`persist`、`miscdata`、`super`、`userdata` 以及调制解调器射频 NV / 校准分区（详见 `common.py` `FORBIDDEN_PARTITIONS`）。
- **槽位 `_a`**：存放 Android 15 内核与启动镜像（`trustos_a`, `sml_a`, `boot_a`, `vendor_boot_a`, `init_boot_a`）。
- **槽位 `_b` + `fulldumpdb`**：
  - 将原厂 12 组 BSP 分区（`uboot`, `sml`, `teecfg`, `dtbo`, `vbmeta*`, `logo*`, `fbootlogo*`）同步到 `_b`，保证与目标设备硬件指纹 100% 一致；
  - `trustos_b` 使用本机衍生无 AVB 拦截镜像；
  - `boot_b` 封装 OpenWrt 通用 Linux 6.12.94 内核镜像与统一 initramfs（Boot v4 + 保留 AVB 页脚）；
  - `vendor_boot_b` 严密校验并复用本机 `vendor_boot_a` 的 DTB SHA-256，附加 `mu3356` SIM mux 与无电池外部供电参数到内核 `cmdline`（保留原 `bootconfig` 与 `vendor_ramdisk_table` 元信息）；
  - `init_boot_b` 使用合规最小空 ramdisk 重新打包并保留原尺寸及 AVB 结构（以 `w_force` 配合写入后 GPT 完整性核验写入）；
  - `fulldumpdb`（原厂 2 GiB，按分区实际容量扩容）：承载 OpenWrt ext4 根文件系统。

> **关于 `fulldumpdb` 与系统内存的常见误解**：原厂的 `2 GiB`是 `fulldumpdb` eMMC 用户区给 OpenWrt 系统占用的存储空间；设备 RAM 本身物理容量由硬件决定（DTB `/memory*/reg` 报告），`f50pro-capacity.uc` 会在 LuCI 首页清晰区分**物理内存 vs 内核可管理内存**以及**系统根存储 vs 整机闪存总容量**。

### 方案 3 的可选分区调整

`kit.py plan` 先验证本机完整备份和已有 SHA-256 清单。分区大小以备份期间 FDL2 输出的实际 MiB 数为准。XML 最后一项的 `0xffffffff` 表示占用余量，不能据此推算设备容量。缺少完整输出时拒绝改表。普通保持模式兼容旧备份。

- 默认 `keep` 和大小相同的请求沿用现有布局。自定义只收 2～24 的整数 GiB。实际变更时按原有 MU3356 算法保留全部分区名称和顺序，`super` 前每项的偏移、大小、内容不变。目标 `userdata` 至少 8192 MiB。
- 常规扩容按源 Android 槽解析 LP 元数据，用本机有效的逻辑分区生成双槽 `super`，标准布局为 4032 MiB。`stock` 恢复 3088 MiB 的 `super` 和 2048 MiB 的 `fulldumpdb`，保留有效安卓源槽。原厂容量无法容纳时拒绝执行。不会为改表复制另一槽的启动链、基带或校准信息。
- `scripts/repartition_tools.py` 在独立目录生成目标镜像，普通计划基于目标镜像生成。`auto` 持有工作目录锁，分别检查两份预览摘要、独立清空确认、MU3356 身份、实测容量和完整 GPT。只有该模块在获批会话内能发送改表、写 `super` 或重置 `userdata` 头部的命令。普通写入白名单不变。
- 调整阶段核对前缀 SHA-256，逐项回读分区表，完整读取并比对所有移动分区。全部通过后，原有刷机流程才可按另一份批准的计划写入目标槽并最后更新 `misc`。OpenWrt 按唯一的 `PARTNAME=fulldumpdb` 和实际容量扩展 ext4，范围为 2～24 GiB。

## 2. 本机 `trustos` 无 AVB 镜像衍生原理（Zero Foreign Binary）

F50 Pro 出厂 `sml_a` 与 `trustos_a` 均包裹 Unisoc `DHTB` 头（`0x200` 字节）与 `SIMGHDR\x00` 签名尾：
- 工具包**绝不分发也不刷入任何来自他机的 `trustos` 文件**；
- `inspect_backup.py` 主用 Pure-Python 移植的 ARM64 `dis_avb` AST 扫描器（定位 `### enter avb_slot_verify. ###` 字符串 `ADRP+ADD` 交叉引用与 5 条 `ldp` 收尾序列，兼容不同编译版本的 `e0031a2a` 寄存器变体），辅以 `TRUSTOS_AVB_SIG_ORIG` 64 字节上下文精确匹配作为次级回退：
  - `board_id=1`（内置双 eSIM 版 `B15`）已实测动态定位至 `0x981ec`；
  - `board_id=6`（插卡版 `B28`）已实测动态定位至 `0x9856c`。
- `build_images.py` 将修改后的本机载荷套入先按 `dhtb_data_size()` 精确剥离尾零的原机 `sml_a` `DHTB` + `SIMGHDR` 外壳结构，按增量同步更新 `0x30` payload size 及 `SIMGHDR` 内 64 位 `0x18`/`0x28` 偏移值，再严格补齐至 `trustos_b` 目标分区字节数（与实机 `B15` 派生产物 `6,291,456` B 位级完全一致）。

## 3. 纯 Python 无 WSL `init_boot_a` 打包流水线

传统做法常依赖 Windows 上的 WSL + `magiskboot` 二进制。本工具链使用标准库完全在原生 Windows Python 3.11+ 下重建 Android Boot v4 `init_boot_a`：
1. 解析出厂 `init_boot_a` 的 `ANDROID!` v4 头部与尾部 `AVBf`/`AVB0` 结构；
2. 解码原厂 `LZ4` legacy ramdisk 并解析 `070701` (`newc`) CPIO 归档列表；
3. 从正版 `Magisk-canary-28103.apk` 内部精确提取 `libmagiskinit.so` 替换 `init`，并打包 `overlay.d/`、`magisk.xz`、`init-ld.xz`、`stub.xz`（全部以 `lzma.FORMAT_XZ + lzma.CHECK_CRC32` 压缩）；
4. 写入规范的 `.backup/.magisk`、`SHA1` 原包摘要、`.backup/.rmlist`（以 NUL 分隔的覆盖物列表）及 `.backup/init.xz`；
5. 重建 deterministic `newc` CPIO 与合法对齐 `LZ4` legacy 区块，保持原始 `ANDROID!` v4 页结构并在分区末尾原位回填完整 `AVB0` vbmeta 与精确更新 `AVBf` 64 字节页脚。

## 4. `misc+2048` (`BCAB`) 原子双槽控制

Android A/B `bootloader_control` 位于 `misc` 分区偏移 `2048` 字节（共 `32` 字节，含小端序尾 `CRC32` 校验）：
- 刷入 `_b` 后，最后一步仅通过 `spd_dump wof misc 2048 ...` 写入 32 字节试跑块（`priority=15`, `tries_remaining=3`, `active=1`），并在写入后立即执行整分区读回字节级比对。若 `_b` 前 3 次均未能成功进入系统并完成确认，`uboot` 自动回落到 `_a`。
- 配置 3 在 Android `_a` 初始化前额外挂载 480 秒超时退回守护：如果在首次初始化尚未生成 `/data/adb/f50pro-android-test-complete` 且未持有测试锁定文件期间卡死，计时到期自动恢复此前验证过可启动的 `known-good-b-bcab.bin` 并重启回 OpenWrt `_b`。
