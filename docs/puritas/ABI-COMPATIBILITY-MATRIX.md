# ABI-COMPATIBILITY-MATRIX

2026-12-06。读的是维护基线 `0780fc4` 的 `crates/abi/src/lib.rs`，以及 MERCATUS 工作区里未提交的同一文件。没有改任何一边。

## VTX 操作码

| 编号 | 基线 `puritas-maintenance` | MERCATUS 未提交工作区 |
|---|---|---|
| 1..16 | 状态、认证、账户、资产、铸造、余额、转账、冻结、解冻、消费、销毁、校验、审计、资产信息 | 相同 |
| 17 | `VTX_OP_METER_SYNC` | `VTX_OP_CHECKPOINT_GET` |
| 18 | `VTX_OP_BUDGET_SET` | `VTX_OP_ARCHIVE_INFO` |
| 19 | `VTX_OP_RESOURCE_LOG` | `VTX_OP_MARKET_CAPABILITY` |
| 20 | `VTX_OP_BOT_REGISTER` | 同名 |
| 21 | `VTX_OP_BOT_QUERY` | 同名 |
| 22 | `VTX_OP_BOT_HIRE` | 同名 |
| 23 | `VTX_OP_CONTRACT_TRANSITION` | 同名 |
| 24 | `VTX_OP_BUDGET_ALLOC` | 同名 |
| 25 | `VTX_OP_BUDGET_METER` | 同名 |
| 26 | `VTX_OP_PASSPORT_ISSUE` | 同名 |
| 27 | `VTX_OP_PASSPORT_VERIFY` | 同名 |
| 28 | `VTX_OP_PASSPORT_REVOKE` | 同名 |
| 29 | `VTX_OP_MARKET_SUMMARY` | 同名 |
| 30 | `VTX_OP_CONTRACT_SETTLE` | 同名 |
| 31 | `VTX_OP_PLUGIN_BIND` | 同名 |
| 40 | `VTX_OP_CALLER_CPU` | 本轮没有在 MERCATUS 脏文件里把 40 改作他用 |

权威接口是基线这一列。MERCATUS 工作区保留自己的未提交编号，直到负责人确认迁移。17..19 只表示计量、预算和资源日志。

同名没有当成兼容。基线 `svc_vtx` 分发了 1..16，以及 17 计量、18 预算、19 资源日志。它没有分发 20..31。客户机 `/bin/u_vtx_mercatus` 直接调用引擎，不经过这些操作码。MERCATUS 工作区的 `svc_vtx` 则分发了机器人注册、雇佣、护照和结算。因此 20..31 在两边只是同名常量，服务语义还没有对齐。本轮没有把 MERCATUS 的分发拷进基线，也没有改原工作区。

`live_market` 保持 0。基线客户机探针拒绝 prompt-only 机器人并完成一次注册。那不是两个账本，也不是真实资金。

## 域与 AURUM

域操作码 48..56 属于联邦服务。AURUM 服务内部另有 1..26，其中 17、18、19 是绑定、解绑和域别名。那是另一个服务的编号，不与 VTX 的 17..19 共用一张分发表。

CONCORDIA `dc8ab3f` 也修改了 `crates/abi/src/lib.rs`。该提交不在基线祖先上。本轮没有把它的 ABI 差异合并进来，所以这里不把它记成基线操作码。
