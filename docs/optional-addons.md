# 可选扩展的离线核对与导入

适用于方案 2 和 3 的模块化 OpenWrt。**默认不选任何扩展**。导入只把签名包安装到持久商店。工具不会注册 LuCI 菜单、启用功能、改 UCI、启动服务、替换内核或升级商店。已有且内容一致的包保留原启用状态。实际启用需另行核对系统和外设。普通刷写及配网仍按原流程执行。

## 来源与选包

v1.4.1 正式底包预置 14 个扩展，原模块化更新索引有 16 项。两者均不提供以下独立归档。工具保留原索引和参数，另在 `scripts/optional_addons.py` 中固定独立归档的 ID、版本、长度与 SHA-256。核对依据为③的 `docs/optional-addons.json`，本轮文件 SHA-256 为 `4988d15b495f7daa9dd728ef8f91fe5926bd7c8f6f41763d48b834b18d8778e7`。目录中的外部清单不能替换信任来源。

| 分组 | ID | 受信版本 |
| --- | --- | --- |
| Stage 3 本地候选 | dae-proxy、vpn-mesh、storage-pro、hw-lab | 1.0.1-hardened |
| Stage 3 本地候选 | bt-extras、usb-peripherals | 1.0.2-hardened |
| Stage 2 | task-scheduler、terminal-qos、bt-pan、nfc-writer、nas-share、net-toolkit、adguardhome、frpc、cloudflared | 1.0.0-hardened |
| 前置 | bluetooth | 1.0.2-hardened |

使用③提供的本地 `exports` 目录。也可以把需要的文件平铺到一个目录。每份归档均需同名追加 `.sig` 和 `.sha256` 的两个文件。不要同时提供两种布局。普通包路径为 `<ID>-<版本>/f50pro-addon-<ID>-<版本>.tar.gz`。bt-extras 和 bt-pan 会自动补齐一次 bluetooth，只接受 `rel-25.12.6-independent-kernel-p0` 中的指定归档，拒绝另一份同版本异摘要包。frpc 使用已签名归档，无需在源码目录查找 manifest.json。

所有 Stage 3 选择还须提供 `kernel-6.12.94-btf-bt-independent/f50pro-kernel-6.12.94-u30pro-p1-btf-bt-independent.tar.gz` 及其两个伴随文件。只读验签、核对内核和模块 ABI，工具不会传输这份参考包。缺少新候选包时不会改用旧包。未提供下载服务。

## 只读预览

以下示例在工具目录运行。第二条命令中的目录需要替换为本地签名目录。两条命令均不联网或连接设备。

```powershell
python scripts/kit.py addons
python scripts/kit.py addons --profile 2-dual-stock-openwrt --addon-dir .\exports --addon bt-extras --addon vpn-mesh
```

GUI 在刷机方案下展开离线扩展，选择目录并勾选，重新生成干跑预览。收起不会清空勾选。换目录或改选后原批准失效。查看依赖、体积限制和未验证项，核对后再决定是否批准。CLI 的 `plan` 和 `auto` 同样支持 `--addon-dir` 和重复的 `--addon`，`auto --offline-only` 仍要求本地基础资源齐全。离线模式限制资源下载，执行刷机仍需设备授权。

## 兼容条件

- 仅对已核验的 F50 Pro、aarch64、OpenWrt 25.12.6 和 6.12.94-u30pro-p1 开放。核对整套模块名称和内容摘要、BTF、商店与管理器脚本、发布公钥和扩展前置程序。248 模块旧底包单独识别，旧版无 BTF 证据时仅允许基础的非蓝牙 Stage 2 包。
- v1.4.1 的 248 模块底包不接受 Stage 3 或蓝牙。Stage 2 的 bt-pan 至少需要已核验的 256 模块内核和可用适配器。1.2.11 商店解包上限 20 MiB，阻止 adguardhome、cloudflared 和 dae-proxy。已核验的 1.2.19 商店上限为 64 MiB。新刷按旧商店上限预检。已有兼容系统可使用单独导入入口。
- Stage 3 要求 268 模块、对应完整 BTF 和当前 OpenWrt 槽 v4 启动镜像中的内核摘要一致。hw-lab 还要有 UDC 控制器。任何条件不确定即停止。预览只确认本地输入，不能保证设备端兼容。

| 核对项 | 仍需独立验证的能力 |
| --- | --- |
| H1 网络 | DAE 的 bpffs、tc 和实际分流，IPsec/IKEv2、Mesh、SCTP 与既有接口归属 |
| H2 蓝牙 | 射频、串口、HID、BLE 采集和外接适配器。GATT 客户端不提供配网服务，发现输入设备不代表可处理输入 |
| H3 USB Host | 外部供电、打印、串口、调制解调器和 iPhone 信任及备用网络。键鼠或扫码枪的输入处理未提供 |
| H4 存储 | NFS、CIFS、WebDAV、FTP、LUKS、Btrfs、exFAT、NTFS 的真实挂载与安全停用 |
| K1 和 K2 | 专用镜像、键盘、鼠标、FunctionFS 挂载和端点。无完整鉴权 ADB 或受限 MTP 服务 |
| K3 和 K4 | SIPA 设备树与驱动绑定、实际硬件流卸载、虚拟和 USB 声卡、A2DP 播放。开关状态不能证明效果 |
| U1 来源 | 工具核对二进制交付物。上游不可达及无历史源码时的独立构建由③另验 |

## 已授权执行与失败恢复

1. 有备份时使用同组选项预览。保留 `build.plan_sha256` 与 `optional_addons.addons_sha256`。可选选择单独绑定到方案和原计划，旧 `flash_plan.json` 不改写。批准计划的 `auto --execute --reuse-backup` 需同时传 `--expected-plan-sha256` 和 `--expected-addons-sha256`。已完成刷写要追加 `--resume`，并按旧计划要求核对二阶段镜像。基础系统验收未通过时不导入。
2. **仅重试扩展**时用 `addons` 加原 `--plan`、`--profile` 和相同选包参数做离线预览。单独授权执行才追加 `--execute` 和上述两份摘要。此入口不刷分区、不重新配网、不要求重启。它需要原刷写记录、完整备份、固定的 SSH 主机密钥和当前登录凭据。可用原会话凭据文件或匿名管道。已有 `provision-openwrt` 若附带选包也需同样的批准，且仍会执行原配网流程。
3. 核对原设备与当前槽后，先检查全部包、版本下限和空间，再逐包导入。遇到现有异版、内容不同、启用记录冲突或未完成事务即停。不要同时操作商店。每次导入都核对店端回执、持久载荷、权限、版本下限、启动和启用状态。商店保存的是规范化清单，已有包按可验证内容识别，不能从它反推出原始归档。
4. 查看原计划旁的 `optional-addons.json`。只有 `ADDONS_IMPORTED` 表示所选内容已全部核对。中断时 `INCOMPLETE` 保留已确认项和待核对项。已导入的包不会自动删除。重试重新读取设备状态，不依赖旧报告跳过验证。回执丢失时先核对，若有冲突则保留现场，勿强制降级或清理事务。

离线回归入口为 `python -m pytest -q tests/test_optional_addons.py tests/test_sanitization.py`。跨仓旧索引兼容用例为 `tests/test_patch_updater.py::test_unified_modular_openwrt_builder_and_provisioner`。真实设备、发行 EXE、功能启用和外设效果均未验收。
