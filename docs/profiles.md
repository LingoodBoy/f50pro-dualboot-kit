# 刷机配置方案详述 (`1-android-ufi` / `2-dual-stock-openwrt` / `3-dual-full`)

本工具包在完全相同的本地纯 Python 离线构建链下提供三种可自由选择的部署配置。所有配置均共用第一步的只读全量 BROM 备份与本机 `trustos` 衍生机制。

---

## 配置对比矩阵

| 维度 | `1-android-ufi` (配置 1) | `2-dual-stock-openwrt` (配置 2) | `3-dual-full` (配置 3 · 推荐) |
| :--- | :--- | :--- | :--- |
| **槽位 `_a` (Android 15)** | Rooted (`Magisk 28103`) + **UFI-TOOLS** + `ttyd :1146` + RSA ADB 授权 | **100% 原厂只读不改**（官方 OTA / 官方系统状态完整保留） | Rooted (`Magisk 28103`) + **UFI-TOOLS** + `ttyd :1146` + 可选 RNDIS 网卡 |
| **槽位 `_b` (OpenWrt 25.12.6)** | 未写入 / 保持出厂状态 | 完整写入 (`Linux 6.12.94`, 按当前分区扩容, 6 核心内置模块, 容量界面, LED 修复, `rndis+acm`, 可选 OpenClash) | 完整写入 (`Linux 6.12.94`, 按当前分区扩容, 6 核心内置模块, 容量界面, LED 修复, `rndis+acm`, 可选 OpenClash) |
| **系统切换方式** | 仅 Android | `OpenWrt -> Android`: 长按机身按键 5 秒或 LuCI/命令行 `mu300-next-boot android`；进入原厂 Android 后可通过 BROM `wof` 或重刷激活 `_b` | **免拆机纯物理双向切换**: 任意系统下长按按键 **5 秒** 无缝往返 `OpenWrt <-> Android` |
| **Android USB 模式默认** | `rndis,serial_smd,diag,adb`（可经 `--usb-mode` 调整） | 原厂默认 | 图形版和命令行默认 `charging,adb`。手动勾选网卡或指定 `--usb-mode rndis,adb` 后，电脑可能使用 SIM 流量。已刷设备见[网卡设置](beginner-guide.md) |
| **安全性与容错** | 纯 BROM 读取校验 | 槽位 `_a` 物理零触碰，`_b` 首次 3 次试跑失败自动回退原厂 Android | 先用 BROM 写入并跑通 OpenWrt `_b`，再在 OpenWrt 中校验写入 `_a`；`_a` 首次内置 480 秒未完成配对自动回滚至 `_b` 兜底机制 |

---

## OpenWrt 分区大小

方案 1 不安装 OpenWrt。方案 2 沿用现有布局，保留原厂安卓，界面隐藏改分区选项，命令行拒绝调整。只有方案 3 支持改表。此功能仅完成离线验证。

| 方案 3 选项 | `plan` 和 `auto` 的 `--openwrt-size` | 结果 |
| --- | --- | --- |
| 保持当前大小（默认） | `keep` 或省略 | 8 GiB 等已有布局也原样重刷 |
| 快捷档 | `4`、`8`、`12`、`16` | 单位为 GiB |
| 自定义 | `2`～`24` 的整数 | 按实测总量检查，给安卓数据至少留 8 GiB |
| 恢复为 2 GiB 原厂布局 | `stock` | 恢复原厂分区大小，安卓不会因此恢复为原厂固件 |

目标大小已满足时跳过调整。`stock` 同时核对 `super` 和 `fulldumpdb`。**只要需要改表，安卓就会恢复出厂，应用和个人数据全部清空。本工具备份不包含这些数据。**

先用本机完整备份生成离线预览，例如 `python scripts/kit.py plan --work-dir SESSION --profile 3-dual-full --openwrt-size 8`。逐项查看 `repartition.partition_table` 和 `new_userdata_mib`。确认后，`auto` 须沿用相同工作目录、方案、容量和原有刷机参数，使用 `--reuse-backup`、`--expected-plan-sha256`（`build.plan_sha256`）及普通执行授权。改表另需 `--accept-android-reset`、`--confirm-android-reset` 后输入 `清空安卓数据`，并通过 `--expected-repartition-plan-sha256` 指定本次 `repartition.plan_sha256`。不能用 `--allow-dirty-target` 跳过核验。实际操作须先确认机身型号，原有 MU3356 限制不变。

## 各配置快速启动命令

### 配置 1：`1-android-ufi`（纯安卓高级后台）

```powershell
.\.venv\Scripts\python.exe -c "import getpass,json; print(json.dumps(dict(webui_password=getpass.getpass())))" | .\.venv\Scripts\python.exe scripts\kit.py auto `
  --profile 1-android-ufi `
  --work-dir build\device-p1 `
  --secrets-stdin `
  --execute
```

交付结果：原机 Android 获 Magisk 28103（10+1 运行库入驻 `/data/adb/magisk`）、RSA 公钥免弹窗 ADB、随开机自动拉起的 UFI-TOOLS 后台（`http://192.168.0.1:2333`）与 Web 终端（`:1146`）。

---

当前源码版为方案 2 和 3 内置了官方更新公钥。旧版 v1.4.1 源码用户请按 README 设置 `F50PRO_PATCH_PUBKEY_HEX`。不需要设备端在线更新时，可在下方命令的 `--execute` 前添加 `--skip-openwrt-updater`。

### 配置 2：`2-dual-stock-openwrt`（原厂安卓 + OpenWrt）

```powershell
.\.venv\Scripts\python.exe -c "import getpass,json; print(json.dumps(dict(webui_password=getpass.getpass())))" | .\.venv\Scripts\python.exe scripts\kit.py auto `
  --profile 2-dual-stock-openwrt `
  --work-dir build\device-p2 `
  --secrets-stdin `
  --generate-password `
  --openclash `
  --execute
```

交付结果：
- 原厂槽位 `_a` 未改写任何字节（连 `trustos_a` / `init_boot_a` 都完全原样保留）；
- 槽位 `_b` 写入 `25.12.6`，根目录沿用当前容量（原厂 2 GiB）、6 大核心内置模块（蜂窝核心/UI、在线扩展商店、系统升级、按键灯控、Wi-Fi 中继）、5s 长按回退原厂 Android，以及非全新/随机 A/B 槽位识别。

---

### 配置 3：`3-dual-full`（安卓高级后台 + OpenWrt 完全体双系统）

```powershell
.\.venv\Scripts\python.exe -c "import getpass,json; print(json.dumps(dict(webui_password=getpass.getpass())))" | .\.venv\Scripts\python.exe scripts\kit.py auto `
  --profile 3-dual-full `
  --work-dir build\device-p3 `
  --wifi-ssid F50Pro-OpenWrt `
  --secrets-stdin `
  --generate-password `
  --openclash `
  --execute
```

交付结果：
1. 两个槽位分别承担不同角色：OpenWrt 负责专业旁路/规则分流/实体键调度/插件生态，Android Root 保留 UFI-TOOLS 生态与原生蜂窝工具箱；
2. 480 秒首启自检完成后固化，日常通过物理长按 5 秒在两大完整系统间热切；
3. 宿主 Windows `host_network.py` 自动解除设备自带 RNDIS 默认路由劫持，保持台式机/笔记本本机互联网出口稳定。
