# MAINTENANCE-CHANGELOG

## 2026-12-06 第二轮

- 保持 `puritas-maintenance` 为唯一维护线，没有新建平行主线。
- 只读分类了 GENESIS、CONGRESSUS、`~/Veltrix-Horizon` 和 MERCATUS 的未提交文件。
- 确认 CONGRESSUS 中 50 个文件、Horizon 工作区中 61 个文件的字节已经存在于 `12237cc`。
- 确认 `crates/vos_olm` 的源文件与 `12237cc` 相同。互操作 crate 和 SDK 示例旁边的 `target/` 是构建缓存，未删除。
- 审计 CONCORDIA 的 `c4f9657`、`a0a3853`、`dc8ab3f`。没有 cherry-pick。
- 核对 MERCATUS 未提交操作码。基线保留 17..19 为计量操作，20..31 为机器人市场。
- 核对 AURUM Apple `f4d77a0`。Swift 代码留在 Apple 仓库。
- 没有新的系统镜像，没有正式标签。`production_clearance=false`，`live_market=0`。
