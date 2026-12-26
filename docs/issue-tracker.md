# F50 Pro 双系统刷机工具问题与修复记录

本表跟踪刷机工具代码、验收逻辑和用户反馈。开发窗口统一维护 `fix/full-audit`。独立审查按编号记录复现条件和结论。涉及 OpenWrt 系统本身的事项单独标明，避免在两个仓库重复修复。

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
