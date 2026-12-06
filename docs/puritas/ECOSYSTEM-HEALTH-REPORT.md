# ECOSYSTEM-HEALTH-REPORT

检查时间：2026-12-06。只读核验 Git 状态后写下。没有合并仓库，没有改动其他工作区，没有删除构建缓存或虚拟机磁盘。

维护分支 `puritas-maintenance` 从 SOVEREIGNTY `0780fc4` 新建。它与该提交内容相同，还没有把 CONCORDIA、MERCATUS 未提交改动或 CONGRESSUS 未提交改动合进来。

## 基线结论

Native 的 GENESIS、CONCORDIA、HORIZON、HORIZON-Continue、SOVEREIGNTY、CONGRESSUS 是同一个 Git 仓库的五个工作区，不是五份独立历史。

| 工作区 | 分支 | HEAD | 相对 0780fc4 | 未提交 |
|---|---|---|---|---|
| `~/Veltrix-Sovereignty/Veltrix-Native` | `sovereignty-0.4.0` | `0780fc4` | 自身 | 干净 |
| `~/Veltrix-Horizon-Continue/Veltrix-Native` | `horizon-0.3.0` | `12237cc` | 祖先，主权侧其后 9 个提交 | 干净 |
| `~/Veltrix-Genesis-Day/Veltrix-Native` | `genesis-day-preview` | `5365c000` | 祖先，主权侧其后 18 个提交 | 6 个报告文件 |
| `~/Veltrix-Concordia/Veltrix-Native` | `civitas-sovereignty-fusion` | `dc8ab3f` | 从 `5365c000` 分叉，对方另有 3 个提交 | 7 项，含演示视频和 `dist/` |
| `~/Veltrix-Congressus/Veltrix-Native` | `congressus-0.0.6` | `a004ec6` | 已包含在 HORIZON 与主权历史中 | 76 项，主要在 kernel 与 userspace |
| `~/Veltrix-Horizon/Veltrix-Native` | `congressus-0.0.6` | `a004ec6` | 同上 | 89 项，与 Congressus 工作区不是同一份脏文件 |

已核对的参考提交都还在对象库里：

- GENESIS DAY `5365c000` 仍是 `genesis-day-preview` 的 HEAD，标签 `v0.2.0-genesis-day-preview`。
- HORIZON 打包 `9c81ddb` 是证据提交 `12237cc` 的父提交。Continue 工作区干净，停在 `12237cc`。没有 `0.3.0` 正式标签。
- SOVEREIGNTY `0780fc4` 就是当前干净的主权 HEAD。
- CONCORDIA `a0a3853` 是 Concordia HEAD `dc8ab3f` 的祖先，不是主权历史的祖先。标签 `civitas-0.9.0` 打在 `dc8ab3f`。
- AURUM IV Apple `26c1177` 在独立仓库 `~/Veltrix-AURUM-Master`。当前 HEAD 是 `f4d77a0`，比它新 1 个提交，工作区干净，标签 `civitas-0.9.0`。
- CONGRESSUS 已提交的 `a004ec6` 带标签 `v0.0.6-congressus`。未提交的内核和用户态改动不在 `0780fc4` 里。

MERCATUS 是另一份检出，不是上述工作区之一。`~/Veltrix-Mercatus/Veltrix-Native` 分支 `vtx-mercatus`，HEAD 仍是 `5365c000`，未提交 29 项，集中在 `crates/vtx` 和 `crates/abi`。本轮没有编辑它。主权镜像里的 Mercatus 引擎是先前复制进去的 20..31，不是这份脏树本身。

## 其他仓库

| 路径 | 分支 | HEAD | 未提交 |
|---|---|---|---|
| `~/Veltrix-Concordia/veltrix-federation` | `civitas-sovereignty-fusion` | `90d0031` | 干净 |
| `~/Veltrix-Mercatus/veltrix-federation` | `vtx-mercatus` | `da8faed` | 3 |
| `~/Veltrix-Congressus/Veltrix-Romantica-confluence` | `congressus-0.0.6` | `2368140` | 干净 |
| `~/Veltrix-Congressus/ScreenLens` | `congressus-0.0.6` | `ecbfae2` | 1 |
| `~/Veltrix-Mercatus/ScreenLens` | `vtx-mercatus` | `4e33ba4` | 10 |
| `~/Veltrix-Symbiosis/Veltrix-Native` | `symbiosis-vos-native` | `0ff17b8` | 干净，标签 `v0.8.0-symbiosis-vos-native` |
| `~/Veltrix-Phase7/Veltrix-Native` | `phase7-global-mail` | `14d626b` | 干净 |
| `~/Veltrix-Phase61/Veltrix-Native-phase61` | `phase6.1-vos-fusion` | `0377938` | 干净 |
| `~/Documents/ChatGPT/Veltrix-Romantica` | `phase-r3-prometheus` | `4ffa070` | 干净 |
| `~/Documents/ChatGPT/Veltrix-Native` | `foundation-0.0.5` | `835b6bd` | 干净，标签 `v0.0.5-foundation` |
| `~/Veltrix-Workspace` | `main` | `0fd85d1` | 8 个 `runtime/` 文件 |

`~/Documents/ChatGPT/AURUM-IV` 和 `veltrix-federation` 这次不能当作 Git 仓库读取。没有用它们覆盖任何东西。

## 同一个镜像里有什么

`0780fc4` 是目前唯一干净、可从 HORIZON `12237cc` 继续启动、并且已经带有主权验收的 Native 提交。它包含已提交的 HORIZON 与 CONGRESSUS 历史，以及主权侧其后的域、闸门、会议、Mercatus 客户机探针和两小时记录。

它不包含：

- CONCORDIA 在 `5365c000` 之后的 3 个提交。
- MERCATUS 工作区里未提交的 ABI。
- CONGRESSUS / `~/Veltrix-Horizon` 工作区里未提交的内核和用户态改动。
- 独立的 AURUM Apple 仓库 `f4d77a0`。
- Phase7 全局邮件、Symbiosis、Phase6.1 这几条另外的历史。

所以现在没有一份已经同时装进上述全部成果的统一镜像。本轮没有把这些历史合并进 `puritas-maintenance`。

## ABI

在主权 `crates/abi` 里读到的服务内操作码：

- VTX：17 计量同步，18 预算，19 资源日志；20..31 机器人市场；40 起是调用方 CPU。`live_market` 仍是 0。
- 域：48..56。
- AURUM 服务自己的操作码从 1 到 26，其中绑定、解绑、域别名使用 17、18、19。这是 AURUM 服务内部编号，和 VTX 的 17..19 不是同一张分发表。本轮没有把两套编号合并成一个全局操作码。

MERCATUS 脏树里的 17..19 与主权的计量操作冲突。这个冲突已经在主权侧用 20..31 避开。脏树本身保持原样。

## 磁盘

只测量了三份 Native 构建目录，没有删除：

- 主权 `target`：1.9G
- HORIZON-Continue `target`：434M
- MERCATUS `target`：285M

这些是可重新生成的构建产物。其他 Agent 的工作区仍在使用各自的树，所以没有清理。虚拟机磁盘、模型、历史 `reports/` 和 `dist/` 不在清理范围内。

## Hub

`~/Veltrix-Workspace/memory/` 里已有 `SHARED.md`、`TASKS.md`、`ECONOMY.md`、`project.json` 和若干 `SHARED.md` 备份。没有另建一套同名的 `AGENTS.md`、`STATE.md`、`NEXT.md`。Workspace 的 `runtime/` 有 8 个未提交文件，本轮没有改。

收件箱里有一条 2026-12-05 的 HORIZON 交接，指向 Continue 工作区 `12237cc`。这次 Git 核验和它一致。

## Romantica 伪实现

`Veltrix-Romantica-confluence` 在 `2368140` 的源码写明已经去掉固定 greet/add 模板，并把 `deterministic_worker` 留作兼容名称，转到隔离子进程。本轮没有重跑它的测试，所以只记录源码声明，不把它记成新的验收。

## 本轮没有做的事

内核 unsafe 清单、图形回归、四小时稳定性、依赖漏洞扫描、性能前后对照和 Prisma 研发都没有开始。统一镜像还不存在，不能用主权侧已有的 7171 秒记录代替维护镜像的长时间验收。那次记录的宿主机 QEMU RSS 下降也不能写成客户机内存优化。

`production_clearance` 仍是 false。没有打版本标签，没有宣布 0.4.1。

## 第二轮合流审计

2026-12-06 只做了差异核对，没有合流。

CONGRESSUS 76 项里有 50 个文件的字节与 HORIZON `12237cc` 相同。`~/Veltrix-Horizon` 89 项里有 61 个文件相同。`crates/vos_olm` 的源文件也相同。其余未提交文件要么是更短的旧副本，要么仍有未交接的插入行。`u_vlens_gui.rs` 在两个脏工作区之间也不相同。

CONCORDIA 的 `c4f9657`、`a0a3853`、`dc8ab3f` 会改动后来已经验收的 ABI、壳和联邦服务。基线已有另一路径上的 AURUM 图形应用和 `crates/vos_olm`。`vodozemac-nostd` 没有并入。

MERCATUS 未提交 ABI 的 17..19 与基线冲突，20..31 同名。原工作区未改。

细节在 `INTEGRATION-MATRIX.md` 和 `ABI-COMPATIBILITY-MATRIX.md`。

## 第三轮候选镜像

同一天从这条分支构建了候选镜像，并完成 233 次、跨度 14377 秒的稳定性探测。每次客户机都应答，空闲页保持 127759/130816。证据 `reports/puritas-soak.txt`，SHA-256 `a1faf3f33fdfcaf808df8e25c08bc07f1359535150f055993f3f2c8f4ab43439`。这仍不是全生态合流镜像。`production_clearance` 仍是 false。

## 最终修复候选

同一天重新构建了镜像。EFI SHA-256 `299c7b38ce7038e492c1a07438f988de5cd09333ac27d4ee775150a0803d9e1f`。包恢复完成之后壳才出现提示符，操作码 20..31 由服务分发，`res` 能读到资源计数。上一版 233 次探测不覆盖这版镜像。细节在 `FINAL-FIXES.md`。
