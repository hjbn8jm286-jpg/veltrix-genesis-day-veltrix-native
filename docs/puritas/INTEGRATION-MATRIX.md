# INTEGRATION-MATRIX

2026-12-06。维护分支 `puritas-maintenance` 仍从 SOVEREIGNTY `0780fc4` 出发。本轮没有建立新的开发主线，没有临时集成分支，没有 cherry-pick，没有改动四个未提交工作区。

2026-12-06 从这条分支构建了候选镜像。EFI SHA-256 `943d121c3ad3a9ad90fba35f6a74ded1c41362a973f9d4592d2a22032d68e507`，bootfs SHA-256 `d64a4871b4f2f4689dd7c601522c8cd9e1dc890205b4a65c5e32004a482bcd66`。一键启动是 `scripts/puritas-start.sh`，它执行现有的 `start-vos.sh`。这不是全生态合流完成的镜像。尚未并入的功能记为 pending-integration。

## 组件状态

| 组件 | 在 0780fc4 镜像中 | 标注 |
|---|---|---|
| V-Kernel | 有 | native-component。QEMU，不是裸机 |
| HORIZON 原生桌面 | 有。720p、1080p 和非法分辨率回退已有证据 | native-component |
| 应用安装与断电恢复 | 有。断电切断后冷启动恢复过上一版本 | native-component |
| V-Federation | 有。域 48..56，双节点与重启证据在主权报告 | native-component |
| Veltrix Bridge | 宿主 DomainRegistry 加 Ubuntu SSH | host-bridge |
| VTX / Mercatus | 有客户机探针。`live_market=0` | native-component |
| V-Lens | 镜像里有 `/bin/u_vlens_gui`。三进程会议不是完整执行链验收 | native-component。完整自主执行仍 blocked |
| V-Mail Public | 镜像里有 `/bin/u_vmail_gui` | native-component |
| V-Mail Private | AURUM 书信路径有主权双机证据。EL0 组 MLS 仍是 `E_NOSYS` | native-component。MLS blocked |
| AURUM IV 原生应用 | 镜像里有 `userspace/apps_tls` 的 `/bin/u_aurum_gui` 与 `svc_aurum` | native-component |
| Native SDK | `aarch64-unknown-none` | native-component。iOS、Android、Windows 联邦 SDK blocked |

壳里 V-Mail 的打印仍写着 `native-live`。那是原有字符串，本轮没有改客户机程序，也不把这行字当成发布结论。

## 未提交工作区

比较对象是 HORIZON 已验收提交 `12237cc`。blob 相同表示脏工作区里的字节已经进入该提交，随后又被主权继承。

| 工作区 | 项数 | 已与 12237cc 相同 | 本轮不并入的原因 |
|---|---|---|---|
| GENESIS | 6 | 不适用，全部是未跟踪报告 | 验收证据，留给原工作区 |
| CONGRESSUS | 76 | 50 个文件，外加 `vos_olm` 2 个源文件 | 其余文件相对 `12237cc` 仍有增删，未交接 |
| `~/Veltrix-Horizon` | 89 | 61 个文件，外加同一份 Olm 源文件 | 与 CONGRESSUS 大部分相同，`u_vlens_gui` 和 `test_net_two_vm.sh` 彼此不同 |
| MERCATUS | 29 | 不与 `12237cc` 比 | 未提交 ABI。17..19 与基线冲突 |

`crates/vos_olm_interop` 的 3 个源文件与 `12237cc` 相同，旁边有 1368 个 `target/` 构建缓存。SDK 示例源文件相同，旁边有 34 个 `target/` 文件。这些缓存没有删除。

相对 `12237cc` 插入数为 0 的文件，是更短的旧副本，包括 `ui.rs`、`svc_aurum.rs`、`svc_pkg.rs`、`sdk.rs`、安装器和媒体服务。把它们拷回基线会丢掉已经验收的内容。

仍有插入行、因此不能当作旧副本的文件包括 `v_shell.rs`、`v_desktop.rs`、`u_vmail_gui.rs`、`u_vtx_gui.rs`、`svc_vfs.rs`、`kernel/src/main.rs`。CONGRESSUS 与 `~/Veltrix-Horizon` 的 `u_vlens_gui.rs` 彼此还不相同。这些留给对应负责人交接。

## CONCORDIA `5365c000..dc8ab3f`

三个已提交变更：

1. `c4f9657` 把 AURUM 服务和 `/bin/u_aurum_gui` 放进用户态，并改了桌面、壳和启动镜像清单。
2. `a0a3853` 引入 `crates/vodozemac-nostd`，以及双节点和对抗测试。提交里还包含该 crate 的 `target/` 构建缓存。
3. `dc8ab3f` 继续改 ABI、调度器、nexus、联邦服务和 AURUM 服务。

基线里已经有 `userspace/apps_tls/src/u_aurum_gui.rs`、`svc_aurum.rs` 和 `crates/vos_olm`。CONCORDIA 的图形应用在另一条路径 `userspace/apps/src/u_aurum_gui.rs`。`vodozemac-nostd` 不在基线里。

这三个提交同时修改 `crates/abi`、`v_shell.rs`、`svc_federation.rs` 和 `libveltrix`。这些文件在 `5365c000` 之后又经历了 HORIZON 和 SOVEREIGNTY 的验收。整体 cherry-pick 会碰到已验收实现。本轮没有找到可以单独拿走、又不覆盖这些文件的一批改动，所以没有开临时集成分支。`vodozemac-nostd` 的源码保留在 CONCORDIA 工作区，构建缓存不进入维护分支。

## MERCATUS

基线里的权威账本是已经复制进主权镜像的引擎。操作码 1..16 与 MERCATUS 工作区一致。20..31 的名字一致，基线现在用自己的 `MercatusIpcReq` 分发它们。17..19 不一致：基线是计量、预算和资源日志，MERCATUS 工作区是检查点、归档和市场能力。`VTX_OP_CALLER_CPU` 在基线仍是 40。原工作区没有覆盖。

MERCATUS 工作区还有未进入基线的 `archive.rs`、`market.rs`、`security.rs` 和 `store.rs` 改动。镜像里只有一个账本，`live_market=0`。原工作区没有修改。

## V-Lens 界面

基线 `u_vlens_gui.rs` 有 594 行，是镜像里的实现。它已经能做实体调用、音频权限、提示音、麦克风、屏幕捕获和会议工作进程。

`~/Veltrix-Horizon` 的未提交副本有 554 行，相对基线没有多出来的函数，不采用。

CONGRESSUS 的未提交副本有 674 行，多出 `do_run_congressus_loop` 和 `do_revoke_auditor_passport`。循环会走实体注册、ELF 启动和 `vtx_consume`。护照撤销只翻转界面里的布尔值，并不是 VTX 护照操作码。两个未提交副本的哈希也不相同。推荐继续使用基线实现。CONGRESSUS 循环保持 pending-integration，等负责人交接后再在维护分支里验证，不覆盖原工作区。

## AURUM Apple

`~/Veltrix-AURUM-Master` 的 `f4d77a0` 比 `26c1177` 新一个提交。它改的是 `native/aurum-core`、macOS Swift 媒体引擎、RFC 9605 文档和两份宿主测试。Swift 文件没有复制进 Native 内核。跨平台兼容仍走各自仓库里的协议实现，本轮没有做新的互操作运行。
