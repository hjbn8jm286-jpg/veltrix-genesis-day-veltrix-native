# FULL-REGRESSION-REPORT

2026-12-06。本轮没有合流，因此没有新的构建，也没有新的 QEMU 回归。

`0780fc4` 上已经存在的证据继续有效，但不能写成合流后的结果：

- HORIZON 端到端 32/32，报告 `reports/horizon-e2e-20261205-210200.txt`。
- 主权域、双节点、AURUM、闸门、会议、故障、断电和含 Mercatus 客户机的 7171 秒记录，见 `docs/sovereignty/DELIVERY.md`。
- 720p 与 1080p 的帧缓冲核对在 `reports/sovereignty-display/`。

以下项目本轮没有重跑：GENESIS DAY 全套、CONCORDIA `dc8ab3f` 的原生应用验收、AURUM Apple `f4d77a0`、V-Lens 完整执行链、四小时维护稳定性。统一镜像还没有生成，所以没有开始四小时测试。
