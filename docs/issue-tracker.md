# F50 Pro 双系统刷机工具问题与修复记录

本表跟踪刷机工具代码、验收逻辑和用户反馈。开发窗口统一维护 `fix/full-audit`。独立审查按编号记录复现条件和结论。涉及 OpenWrt 系统本身的事项单独标明，避免在两个仓库重复修复。

## 2026-12-27 商店挂载与导入续跑

| 编号 | 原因与整改 | 复核边界 |
| --- | --- | --- |
| KIT-P2-10（待实机确认，暂不合并） | `assets/android-scripts/ufi-ttyd-login.sh` 校验密码摘要时调用应用自带 `$SHA256_BIN`；改用系统 `sha256sum` 读 stdin 以消除参数暴露前，需先在实机确认应用 `$SHA256_BIN` 与系统 `sha256sum` 输入格式及摘要完全等价（且当前未知 `$SHA256_BIN` 是否支持 stdin）。本轮禁止修改与合并该脚本。 | 禁止合并（P2-10）；待获授权实机确认 `$SHA256_BIN` 与系统 `sha256sum` 等价性后再实施并回归。 |
| KIT-ADDON-13（SSH stdin 探测与写前守卫） | 远端扩展探测与写入前校验源码改为通过 SSH stdin 流式投递（`exec` 命令长度严控在 2048 字节以内），避免 Dropbear 因内联长命令直接断开连接；统一单次总时限、字节上限、专用成功退出码与单句柄 `O_NOFOLLOW\|O_NONBLOCK` 校验。 | `tests/test_addon_probe_stdin.py`、`tests/test_addon_mount.py`、`tests/test_optional_addons.py`。离线模拟覆盖 Dropbear 断链、超时阻塞、任意位置截断与非普通文件拦截；Dropbear 实机扩展导入与中途断链仍待实机确认。待②复核。 |
| KIT-ADDON-12 | 按③ `7eb515f` 和交接 `beee3cf` 更新固定目录，替换 8 个包的版本、长度和摘要，其余 8 项不变，取代 KIT-ADDON-09 的目录。设备上仍存旧版的包继续整批拦截，不覆盖、不回退。 | `tests/test_optional_addons.py -k "ownership or floor"`。覆盖当前目录逐包核对、旧签名包替代和选择摘要失效。见[来源与选包](optional-addons.md#来源与选包)。2026-12-27 本地候选已完成定向离线测试、Windows EXE 界面自检和两种方案的签名包预览；仅通过实机预检（确认 8 项旧版本被拦截，无更新包实机导入、迁移、发布或刷机验收）。待②复核。 |
| KIT-ADDON-11 响应与写前复核 | ②在 `f22e1ae` 复现缺字段仍进入导入、回执类型或状态矛盾仍报成功、同内容链接未拦截及多段日志选错阶段。现先核对快照与本地前置清单，逐包核对回执和文件类型。GUI 按最后一次探测失败提示，保留组件及版本冲突优先级。 | `tests/test_optional_addons.py -k "floor_response or transport_failures"` 和 `tests/test_addon_mount.py`。覆盖预检、两次读回、两次传输、完整与精简成功回执、文件类型和日志顺序。均为离线模拟，实机可达性未验证。待②复核。 |
| KIT-ADDON-11 追加 | ②在 `1fbaa1b` 和 `81644a8` 复现 SSH 异常泄露模拟输出、上传后检查与回执错误归因不明、未决事务检查过晚及只读示例漏报。现仅输出本地诊断，按 `failure_phase` 区分预检、调用前、调用结果不明与读回。上传后核对摘要、挂载、当前根和事务。 | `tests/test_optional_addons.py -k "transport_failures or probe_read_only_guide"` 及 `tests/test_addon_mount.py`。覆盖两次传输、无退出码、摘要读取失败、商店回执损坏、上传期间新增事务与目录错误。见[停止位置](optional-addons.md#商店版本下限与续跑)。②已独立复核 `f22e1ae` 原四项通过。 |
| KIT-ADDON-11 | ②复现商店查询和目录枚举吞掉读取错误。在 `cac30e4` 的 12 次故障注入中，11 次错误返回快照。现仅明确缺失时按可选路径不存在处理。预检、写入前检查和读回失败即停，不推断缺包、依赖或消失。无版本冲突的包级错误和缺下限并存时，GUI 引导只读核对。 | `tests/test_optional_addons.py -k floor_probe_io` 和 `tests/test_addon_mount.py`。覆盖两轮读回、合法缺失、事务、回执、枚举中断和上传后的最后检查。见[探测失败处理](optional-addons.md#商店版本下限与续跑)。②独立复核原 1,862 项通过，追加问题单列。 |
| KIT-ADDON-10 追加 | ②的五包交叉复现显示，另一包异常时，可信读回中 20 组漏报消失原因，组件变化时 60 组误撤销历史确认。现仅在同环境、组件一致、挂载证据有效且逐包启用状态相符时，才把已确认包的缺席记为消失。独立包级错误、缺下限和冲突仍分别处理。 | `tests/test_optional_addons.py -k ownership_vanished_mixed`。覆盖另一包也已确认、受信商店切换、不同来源和错误叠加。缺少挂载证据及启用位矛盾另作人工对照。待②复核。 |
| KIT-ADDON-10 | ②在 `1b69a56` 和 `11ee37a` 复现，`2f0f69c` 仍有 8 组失效确认。现对相同环境下的可信读回撤销消失包的确认，按原选择顺序列回待核，保留有效确认，不自动重传。 | `tests/test_optional_addons.py -k ownership_vanished`。覆盖已存和本轮导入、多个包消失、下限保留或缺失、环境和信任条件变化。见[读回与续跑](optional-addons.md#商店版本下限与续跑)。②已核对原 8 组及五包 256 组，追加项单列。 |
| KIT-ADDON-09 | 按③ `b58da90` 和交接 `eeb3e67` 仅更新 `storage-pro` 至 `1.0.4-hardened`，涉及 NFS 未决操作和文件替换归属。`vpn-mesh` 保持 `1.0.3-hardened`，其余 14 项不变。 | `tests/test_optional_addons.py -k ownership`。逐包核对版本、历史替代、选择摘要、双向续跑及 KIT-ADDON-06 至 08 的混合错误。见[当前候选边界](optional-addons.md#storage-pro-与-vpn-mesh-的本地候选)。②已通过 `11ee37a` 选包更新的离线复核，未实机。 |
| KIT-ADDON-08 | ②追加复现前置包自身版本或内容不符时漏报缺下限，待装包自身下限过高时漏报依赖。现先核实安装状态，分别记录 `bluetooth` 缺下限、`bt-pan` 和 `bt-extras` 受阻及各包错误。保留版本冲突和组件拦截，不建议另选批次。 | `tests/test_optional_addons.py -k "floor_dependency_facts or ownership_intersection_dependency"`。覆盖预检、读回、续跑、启用状态、受信及未受信管理器、依赖顺序和无效记录。见[核对指引](optional-addons.md#已存包缺版本下限时怎么处理)。②已通过 `2f0f69c` 追加项的离线复核。GUI 引导另见 KIT-ADDON-11。 |
| KIT-ADDON-07 | ②复现同次读回中，另一包的下限或内容错误提前中止检查，丢失已存包的版本冲突和待核状态。现汇总同次证据，撤销失效确认，分列 `version_conflicts` 和 `package_errors`。 | `tests/test_optional_addons.py -k ownership_intersection`。覆盖选择顺序、已存及刚导入、组件拦截、续跑，保留 KIT-ADDON-06 的同包诊断。公钥或商店记录整体不可信时不作包级推断。 |
| KIT-ADDON-06 | ②在 `7a80034` 复现，`639f7f5` 仍漏报。异版分支提前跳过同包的缺下限检查。现在预检和逐包读回同时记录 `storage-pro` 或 `vpn-mesh` 的两项问题，冲突优先，整批停止。 | `tests/test_optional_addons.py -k same_package`。覆盖下限空串和缺字段、启用与未启用、撤销确认和续跑。无分批建议，不改候选包、签名或受信条件。见[只读核对](optional-addons.md#storage-pro-与-vpn-mesh-的本地候选)。 |
| KIT-ADDON-05 | 工具 `7a80034` 接入的两份 1.0.2 已撤出候选。②复现 NFS 记账、再次启用和 VPN 同目标链接替换缺陷。`639f7f5` 曾按③ `6972ee2` 将两包固定到 `1.0.3-hardened`。存储候选已由 KIT-ADDON-09 更新。 | `tests/test_optional_addons.py -k ownership`。同一发布者的旧签名不能替代新包。续跑仍拒绝旧版覆盖，保留管理器、挂载和下限保护。见[候选边界](optional-addons.md#storage-pro-与-vpn-mesh-的本地候选)。未实机升级。 |
| KIT-ADDON-04 | ③复测挂载通过，商店已识别。管理器与 5 份备份清单一致，但同模块仓 `2ed5f74` 有 5 处实质差异，来源待证。拆分管理器、商店和包级诊断，与 KIT-ADDON-03 一起报告。组件未通过时停止整批，禁止建议另批。 | `tests/test_optional_addons.py -k component`。见[只读诊断](optional-addons.md#管理器和商店的只读诊断)。未增加受信摘要，未替换设备文件。 |
| KIT-ADDON-03 | 合并③的 `kit-legacy.json` 和②复核。8 个已启用 Stage 2 旧包的 79 个文件与受信清单相符，但没有下限。沿用 `e9e66c2` 的失败保护，预检和逐包读回分别记录缺失项，混选整批停止，单列无冲突的新包候选。 | `tests/test_optional_addons.py -k floor`。匹配的 bluetooth 前置包另计，FRP 未核验。不推断安装成功，不代填、不重装、不清事务。见[只读核对与分批指引](optional-addons.md#已存包缺版本下限时怎么处理)。 |
| KIT-ADDON-02 | 合并③实测与②复核。同盘的 `/openwrt` 与数据盘根目录会让 `ismount` 误拒。改为核对精确挂载、可见目录挂载 ID、设备号、运行根目录及读写状态。上传后和逐包读回均复查。 | `tests/test_addon_mount.py` 及读回用例。③已按 `32fab30` 复测通过挂载检查，完整运行时仍受 KIT-ADDON-04 拦截。 |
| KIT-ADDON-01 | 商店切换包后才保存版本下限。写入中断时，首次读回拒绝，原续跑却把下限为空或偏旧的同版包计为完成。现在首次读回、同批后续读回及续跑均要求所有已存包的版本下限与指定版本完全一致。 | `tests/test_optional_addons.py -k floor`。覆盖历史首次安装、异常类型、启用状态、跨包变化和重试。不重写已有包或配置，不补版本记录，不清事务。 |

## 2026-12-27 主机验收整改

| 编号 | 原因与整改 | 复核边界 |
| --- | --- | --- |
| KIT-FRP-01 | ①的临时商店验收在模拟管理器之前将真实 Linux frpc 写入宿主临时目录，触发火绒告警。已停止该脚本。pytest 默认只收集 tests，Python 测试进程拒绝创建 FRP 暂存目录及客户端文件。解包用不可执行的纯文本夹具。 | 实包仅用 `check-addon-archives` 核对外签、摘要、长度和受信版本。未做本轮真实 FRP 解包、内签重验、暂存、安装或运行。原安装校验不变。见[只读复核步骤](optional-addons.md#主机回归与火绒告警整改)。 |

## 2026-12-27 可选扩展

以下独立变更基于修复提交 `5c55ac0`。方案 2 和 3 可按需导入本地签名包，默认全部不选。详见[版本、使用和失败恢复](optional-addons.md)。离线入口为 `tests/test_optional_addons.py`。硬件和系统功能由③验收，工具侧不继承旧实机结论。

| 编号 | 工具侧处理 | 独立复核重点 |
| --- | --- | --- |
| I1 | CLI 与 GUI 预览、依赖补齐、计划和选择绑定，独立导入及续跑，保留旧计划和启用状态 | 空选择、方案 1、换包、新刷、重刷和中断后按原计划继续 |
| I2 | 固定新增 16 包的版本和摘要，双层验签，核对内核、商店及回执。原 16 包索引不变 | 旧底包、同版本不同内容、内核不符、缺前置包、部分成功重试 |
| H1–H4 | 仅接入当前签名候选包。旧版 R1–R4 涉及外部网络、卸载和挂载状态，均不回退选用 | ③复核各项运行时行为。导入不触发启动或卸载 |
| K1–K4 | 绑定 268 模块参考内核，校验当前槽镜像、BTF、模块和 USB 控制器前置条件 | USB 角色、协议服务、硬件卸载和音频效果均待单独验证 |
| U1 | 仅依赖本地已签名输入，不下载上游源码，不重建系统 | ③另行记录内核、底包及用户态软件的可复现性 |

## 2026-12-27 独立复核修复

复核基线为 `1e9f316`，沿用工具版本和底座 ABI。以下为本地修复，均待②独立复核。S1 至 S8 的集中反例在 `tests/test_handoff_safety.py`，F1 至 F5 和 W1 在 `tests/test_handoff_acceptance.py`。行内补充其他复核入口。所有写入、复位、网络和登录场景均用模拟数据，未做实机恢复或发布验证。

| 编号 | 级别及关联 | 原问题与处理 | 复核重点及遗留项 |
| --- | --- | --- | --- |
| S1 | P0 · KIT-001 | 急救发现首选槽不可用仍复位。只读检测和写前退出均核对可启动槽、损坏标记和中断记录。 | 正反槽空系统与写前拒绝，另见 `test_rescue_tools.py` |
| S2 | P0 · KIT-001 | 普通刷写可把耗尽的安卓槽当回退槽。生成、预检、首写和末次读回都核对回退能力，不再凭空生成成功状态。 | 方案 1、2 耗尽，试启动重试与批准的急救另测 |
| S3 | P0 · KIT-002 | 旧回退块清除实时损坏标记。两槽损坏及保留位冲突即停止，意外状态授权也不能跳过。 | 正反槽，另见 `test_plan_safety.py` 的两阶段摘要和快照 |
| S4 | P0 · KIT-001 | 身份通过却切回内容缺失的安卓槽。只读验证引导镜像、原厂或经计划验证的完整第二阶段及整个 `super` 的摘要。 | 空分区、阶段内容不符和旧计划，另见 `test_rollback_old_plan.py`。大分区耗时待实测 |
| S5 | P0 · KIT-001 | 错把中断的镜像视作挂载变化。有限变化须有同机、同计划、同镜像的完整读回记录，未完成记录优先。 | 两次正常续跑、伪造头部、正文损坏和回执不符。真实文件系统变化超出范围会停下核查 |
| S6 | P0 · KIT-001 | 单独备份预排复位，连续备份验收失败也重启。改用交互读取，校验异常不复位，重启前复核目标和中断记录。 | 坏 CRC、正常备份、连接重试、机型拦截，另见 `test_p0_remediation.py`、`test_unsupported_models.py` |
| S7 | P1 · KIT-002 | CRC 正确的未知格式也能写入。统一只接受版本 1、两槽，保留正常保留位，未知格式不能当作坏 CRC 强制修复。 | 构建、写前、回退覆盖及读回共用解析 |
| S8 | P1 · KIT-001 | 启动状态未知仍提示断电。风险报告优先，急救读回失败、0x8b、缺失或旧报告均引导保持供电和只读核查。 | 另见 `test_full_audit.py` 和 GUI 诊断用例 |
| S9 | P2 · 恢复文档 | 新手还原清单遗漏第二阶段。合并两阶段分区，列出实际安卓槽名称并区分切槽与还原。 | 对照 `beginner-guide.md` 与 `recovery-and-safety.md` 场景 B，未执行还原 |
| F1 | P1 · KIT-005/006 | 安卓返回后不检查显式 USB 模式。正常返回、续跑和最终验收均要求当前模式匹配，永久配置另查策略。 | `test_resume_compat.py`、`test_usb_mode_confirmation.py`。不自动改成永久模式，枚举待实测 |
| F2 | P1 · KIT-007 | 查询失败的残留输出也能通过。仅采用成功返回的监听和进程快照，失败重试，未通过则不解除回退计时。 | 两条命令各自失败和正常组合，另见 `test_postboot_checks.py` |
| F3 | P2 · KIT-008 | 登录表单掩盖外部跳转。遍历完整受限页面，外部刷新、表单和按钮目标均否决，超长或歧义页面保守拒绝。 | 两种顺序、200、403、跳转与模拟登录，另见 `test_luci_identity.py` |
| F4 | P1 · KIT-009 | 嵌套无线配置和带日志前缀的 ADB 行未脱敏。限深处理字段并识别时间及级别前缀。 | 本地、公开文本、反馈链接生成与重复清洗，未上传 |
| F5 | P2 · KIT-009 | 公开反馈按整行清洗破坏 JSON。优先按字段处理对象和数组，保留相邻布尔值。 | 反复清洗、外层和内层重新解析，另见 `test_issue_report.py` |
| W1 | Windows 兼容风险 | 旧底座未发现 `html.parser`。LuCI 检测改用已有依赖识别有限页面特征，不依赖该模块。 | 有无该模块均离线模拟。新整包、旧底座实际加载补丁和真实页面仍需发布前验证 |

## 2026-12-27 接管批次

基线为 `8c9df43`。本批次沿用现有版本号，仅做本地整合。表中“待复核”表示有离线回归用例，独立审查尚未完成。所有设备相关场景均未做本轮实机验证。

| 编号 | 现象与影响 | 修复或保留的行为 | 回归入口（位于 `tests/`） | 归属与状态 |
| --- | --- | --- | --- | --- |
| KIT-001 | 写前拒绝时可能重启到不可启动的槽 | 检查优先级、可用回退槽与未完成写入，再决定能否复位 | `test_full_audit_core.py`、`test_full_audit_writes.py` | `8c9df43`，本批补测优先级冲突和双槽耗尽 |
| KIT-002 | 有成功标志的损坏槽可能被选为回退目标 | 排除 `verity_corrupted`，保留无关的保留位 | `test_rescue_tools.py`、`test_gui_flasher.py`、`test_recovery_shell.py` | `8c9df43`，本批补测损坏位和保留位 |
| KIT-003 | 选定安卓试启动前槽位证据互相矛盾，或二次启动时回退计时已停 | 核对运行槽、重启标识和未暂停的回退计时器 | `test_second_audit.py`、`test_recovery_shell.py` | `8c9df43`，保留原保护 |
| KIT-004 | 切回 OpenWrt 中断后重复执行已完成的写入 | 核对旧计划和回执，保留 `ANDROID_RETURN_PENDING` 的续跑路径 | `test_resume_compat.py`，重点看 `test_resume_after_switch_selected_openwrt_but_sync_failed` | `8c9df43`，保留兼容路径 |
| KIT-005 | USB 配置值、失败的查询或旧报告被当成当前模式 | 仅成功查询的 `net_current` 可证明当前模式。显式设置须与实测相符，永久模式另核对 `net_next`、作用域和错误位 | `test_usb_mode_confirmation.py`、`test_full_audit_writes.py` | 本批，待复核 |
| KIT-006 | 一次性 USB 模式在工具最后一次重启时失效，或同一次启动被当成新启动 | 显式指定且必要时续设一次，`auto` 和 `preserve` 不改模式。核对重启前后的 `boot_id` 和计划槽位 | `test_review_v130.py`、`test_usb_mode_confirmation.py`、`test_postboot_checks.py` | 本批，待复核 |
| KIT-007 | 端口被其他程序占用也能通过安卓服务验收 | 配置和验收共用监听检查。核对本地列、两个端口的进程归属、ttyd 接口和登录脚本，进程命令行不进报告 | `test_postboot_checks.py`、`test_audit_remediation.py` | 本批，待复核 |
| KIT-008 | 普通网页、外部表单或单独的型号文件被当成 LuCI 或 OpenWrt | 同时核对系统标识和型号，检查本机页面特征和跳转目标。实时探测失败时清除旧结论 | `test_luci_identity.py`、`test_second_audit.py` | 本批，待复核 |
| KIT-009 | 粘贴日志或嵌套 JSON 时暴露 Wi-Fi 配置、口令和 ADB 序列号 | 本地日志和反馈共用脱敏逻辑，保留相邻诊断文字和 JSON 结构，重复脱敏结果一致 | `test_issue_report.py`、`test_sanitization.py` | 本批，待复核 |

## GitHub 开放反馈

2026-12-27 只读核对，共 9 条。下表标注本地进度，线上是否关闭以链接中的状态为准。反馈只摘录复现条件，不收录用户原始日志。

| 反馈 | 归类与本地进度 | 核验入口或后续所需证据 |
| --- | --- | --- |
| [#27](https://github.com/tanjiu90/f50pro-dualboot-kit/issues/27) | 源码版缺少更新验签公钥。`4509cf1`、`ee4695f` 已处理 | `test_cli_reports_v141.py` 中 `test_source_` 系列，含默认公钥和显式配置 |
| [#26](https://github.com/tanjiu90/f50pro-dualboot-kit/issues/26) | OpenWrt 验收时 SSH 通道超时。`4509cf1`、`802c2c9`、`ee4695f`、`a8ae683` 已处理 | `test_cli_reports_v141.py` 中重连、商店、Wi-Fi 和最终读回用例。核对断线后不重复写入 |
| [#25](https://github.com/tanjiu90/f50pro-dualboot-kit/issues/25) | macOS 备份未发出重启命令，随后找不到端口。`4509cf1`、`ee4695f`、`a8ae683` 已处理 | `test_cli_reports_v141.py` 中 `test_mac_` 和 `test_original_issue_25_` 系列 |
| [#24](https://github.com/tanjiu90/f50pro-dualboot-kit/issues/24)、[#7](https://github.com/tanjiu90/f50pro-dualboot-kit/issues/7) | 原厂恢复与 OTA 咨询，待区分目标和设备状态 | [恢复文档](recovery-and-safety.md)。分别记录切换启动槽、恢复原厂和 OTA 诉求，本批无恢复演练 |
| [#23](https://github.com/tanjiu90/f50pro-dualboot-kit/issues/23) | 未能通过 USB 验证型号，按设计拦截。保留型号保护 | `test_unsupported_models.py`，核对 USB 设备归属及不可识别机型的提示 |
| [#22](https://github.com/tanjiu90/f50pro-dualboot-kit/issues/22) | WebUI 认证失败，原因待确认 | 需要脱敏后的认证错误类型、工具版本和操作步骤，勿收集密码 |
| [#12](https://github.com/tanjiu90/f50pro-dualboot-kit/issues/12) | 旧版备份后失败，可能与预览有关，待确认 | 需要新版本的失败阶段与脱敏错误摘要。预览入口见 `test_plan_safety.py` |
| [#4](https://github.com/tanjiu90/f50pro-dualboot-kit/issues/4) | 扩展商店脚本类型校验，归 OpenWrt 系统跟踪 | 已有维护者回复。由系统侧核对扩展版本和安装结果 |

## 复核与更新

首次加入本表的提交即本批次的固定版本。即使分支继续前进，仍可用以下只读命令定位。

```powershell
$revision = git log -1 --diff-filter=A --format=%H -- docs/issue-tracker.md
git show -s --format="%H %P %T" $revision
git diff --check 8c9df43 $revision
git diff --stat 8c9df43 $revision
```

对应本地报告放在 `tmp/integration-8c9df43/final/report.md`，对照提交、父提交和 Git 树。接管时的增量保存在 `tmp/integration-8c9df43/intake/review.patch`。临时证据不进入版本库。

在同一版本的隔离副本中运行 `python -B -m pytest tests`。签名用例需要把临时目录放在该副本之外。单独运行 `python -B -m pytest tests/test_sanitization.py` 可复查暂存区和工作区。分别记录通过、失败、跳过、时间和平台。变更代码后用新的树重新跑全量，保留旧批次的结果。

新增问题沿用 `KIT-编号` 或 GitHub 链接。补记版本和复现条件、影响、处理提交、回归入口、剩余风险及独立复核结论。复现仍失败时沿用原编号重新打开。实机验收、对外回复和发布进度分别记录。
