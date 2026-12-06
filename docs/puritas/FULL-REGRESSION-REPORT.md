# FULL-REGRESSION-REPORT

2026-12-06。对象是维护候选镜像，EFI SHA-256 `943d121c3ad3a9ad90fba35f6a74ded1c41362a973f9d4592d2a22032d68e507`。这不是全生态合流完成的镜像。

| 检查 | 结果 |
|---|---|
| 候选启动、`mem`、`ps`、`vtx status`、Mercatus 探针 | 通过。冷启动 9335 ms。`live_market=0`。探针退出码 0 |
| HORIZON 端到端 | 32 通过，0 失败。`reports/horizon-e2e-20261206-102148.txt` |
| 主权单机域 | 通过。公开根 `6b00f17a6d07cbbb0fc6424d40a4b49b`，私密子域 `26311cd976206a38c29c675e604881e8` |
| 主权双节点 | 通过 |
| Native AURUM 双机 | 通过 |
| 解绑、额度、深度 | 通过 |
| 联邦窗口 | 通过 |
| 崩溃、预算争用、pid 复用 | 通过 |
| Mercatus 客户机探针 | 通过 |
| 1280×720、1920×1080、9999×9999 | 通过。非法模式回退到 1024×768。`reports/puritas-display/verified.json` |
| 签名包断电切断 | 通过。磁盘写入第 374 次后切断，冷启动恢复上一版本 |
| 扇区耗尽后的重启等待 | 失败。`reboot()` 只等 25 秒，两次都在服务仍在启动时超时，日志里还没有 `veltrix>` |
| Ubuntu Bridge | 没有跑。`192.168.64.3` 的 22 端口没有接受连接 |
| GENESIS `test_awakening.sh` | 没有跑。它会用 `horizon_test` 重编内核并替换这份候选 EFI |
| 四小时稳定性 | 通过。233 次采样，跨度 14377 秒，每次都应答。客户机空闲页始终是 127759/130816，活动进程始终是 16。证据 `reports/puritas-soak.txt`，SHA-256 `a1faf3f33fdfcaf808df8e25c08bc07f1359535150f055993f3f2c8f4ab43439` |

V-Lens 端到端里的媒体检查通过。那不是 CONGRESSUS 未交接界面的验收。

