# KNOWN-ISSUES

2026-12-06，来自只读 Git 核验。这里的“未解决”是当前事实，不是待办口号。

1. 没有统一维护镜像。`puritas-maintenance` 等于 SOVEREIGNTY `0780fc4`。CONCORDIA `dc8ab3f` 从 GENESIS `5365c000` 分叉，有 3 个主权历史里没有的提交。
2. `~/Veltrix-Mercatus/Veltrix-Native` 在 `5365c000` 上有 29 项未提交改动，含 `crates/abi`。不能覆盖，也不能把它的 17..19 再编号进主权。
3. `~/Veltrix-Congressus/Veltrix-Native` 有 76 项未提交改动，`~/Veltrix-Horizon/Veltrix-Native` 有 89 项。两者 HEAD 都是已进入主权历史的 `a004ec6`，脏文件本身不在 `0780fc4`。
4. GENESIS 工作区有 6 个未提交报告。标签 `v0.2.0-genesis-day-preview` 仍在 `5365c000`。
5. Windows `10.211.55.3` 的 SSH 未监听。`macos-vm` `192.168.64.2` 的 SSH 未监听。
6. iOS 与 Android 只跑过目录规则，没有完整联邦 SDK。
7. EL0 组 MLS 仍是 `E_NOSYS`。`live_market=0`。`production_clearance=false`。
8. 宿主 DomainRegistry 加 Ubuntu SSH 不是 VOS 内部 SSH。
9. 三进程会议不是完整的自主智能体协作验收。
10. 含 Mercatus 客户机的 7171 秒记录没有读取客户机内存、进程、Capability 或磁盘计数。
11. AURUM Apple 仓库 HEAD 是 `f4d77a0`，比参考提交 `26c1177` 新 1 个提交。它不在 Native 工作区里。
12. Workspace `runtime/` 有 8 个未提交文件。Hub 代码备份不是记忆和日志的完整备份。
