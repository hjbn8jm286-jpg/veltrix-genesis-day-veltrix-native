# MAINTENANCE-CHANGELOG

## 2026-12-06 第三轮

- 从 `puritas-maintenance` 构建了候选镜像。EFI 与 bootfs 的 SHA-256 写在 `SHA256SUMS`。
- 启动一次，读到客户机内存、16 个活动进程、`live_market=0` 和 Mercatus 探针。
- 没有发现可复现的新泄漏，所以没有为了产生补丁去改内核。
- HORIZON 端到端 32/32，主权联邦、AURUM、故障和 720p/1080p 在这版镜像上重跑通过。
- 扇区耗尽后的重启等待超时，保留失败记录，没有放宽测试时限。
- `vodozemac-nostd` 仍不并入。基线继续使用 `crates/vos_olm`。
- V-Lens 推荐保持基线界面。CONGRESSUS 的循环未交接。
- 四小时探测完成：233 次采样，跨度 14377 秒，每次应答。客户机空闲页没有变化。宿主机 QEMU RSS 下降不记成客户机内存优化。
- 扇区耗尽后的提示符被包服务注册顺序修好。磁盘容量没有增加。
- `svc_vtx` 开始分发操作码 20..31。17..19 保持原定义。`live_market` 仍是 0。
- 新增只读资源计数。ConsoleAuthority 缺失时返回 `E_PERM`。

## 2026-12-06 第二轮

- 保持 `puritas-maintenance` 为唯一维护线，没有新建平行主线。
- 只读分类了 GENESIS、CONGRESSUS、`~/Veltrix-Horizon` 和 MERCATUS 的未提交文件。
- 确认 CONGRESSUS 中 50 个文件、Horizon 工作区中 61 个文件的字节已经存在于 `12237cc`。
- 确认 `crates/vos_olm` 的源文件与 `12237cc` 相同。互操作 crate 和 SDK 示例旁边的 `target/` 是构建缓存，未删除。
- 审计 CONCORDIA 的 `c4f9657`、`a0a3853`、`dc8ab3f`。没有 cherry-pick。
- 核对 MERCATUS 未提交操作码。基线保留 17..19 为计量操作，20..31 为机器人市场。
- 核对 AURUM Apple `f4d77a0`。Swift 代码留在 Apple 仓库。
- 没有新的系统镜像，没有正式标签。`production_clearance=false`，`live_market=0`。
