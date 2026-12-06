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
13. CONGRESSUS 与 `~/Veltrix-Horizon` 的未提交 `u_vlens_gui.rs` 彼此不同，也都不同于 `12237cc`。未交接，未并入。
14. CONCORDIA `vodozemac-nostd` 不在基线里。整体 cherry-pick 会碰到已验收的 ABI、壳和联邦服务。提交中还含有 `target/` 构建缓存。
15. MERCATUS 工作区的 17..19 与基线的计量、预算、资源日志冲突。20..31 同名，但 `archive.rs`、`market.rs`、`security.rs`、`store.rs` 的未提交改动不在镜像里。
16. AURUM Apple `f4d77a0` 的 Swift 媒体引擎留在 Apple 仓库。本轮没有做新的跨平台互操作运行。
17. 壳程序仍把 V-Mail 打印成 `native-live`。维护结论仍是 `native-component`。
18. 操作码 20..31 已由基线 `svc_vtx` 分发。参数是 `MercatusIpcReq`，不是 MERCATUS 工作区里未提交的布局。17..19 没有改号。
19. 扇区耗尽后的重启超时已经修复。原因是壳在包恢复完成前打印了提示符。512 KiB 盘没有加大。
20. Capability、IPC、共享内存和进程数量从 `SYSINFO_RESOURCES` 读取。套接字数量和剩余 inode、扇区由 `res` 汇总。`SYSINFO_MEM` 的结构没有加字段。
21. `reports/puritas-soak.txt` 只覆盖上一版镜像。这一版的 14400 秒探测写在 `reports/puritas-soak-final.txt`，结束前不能写成维护验收完成。
22. Bridge 这次没有连上。`192.168.64.3:22` 关闭，`Ubuntu-24.04-amd64.utm` 不在 `utmctl` 列表里。没有用另一台 Ubuntu 桌面代替。
23. `production_clearance` 仍是 false。未交接工作区仍未并入。
