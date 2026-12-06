# PERFORMANCE-BEFORE-AFTER

2026-12-06。维护候选镜像没有修改内核或用户态源码，所以没有第二组对照，也不记录性能提升。

测量对象是这次构建的镜像：

- `esp/EFI/BOOT/BOOTAA64.EFI` SHA-256 `943d121c3ad3a9ad90fba35f6a74ded1c41362a973f9d4592d2a22032d68e507`
- `target/disks/bootfs.img` SHA-256 `d64a4871b4f2f4689dd7c601522c8cd9e1dc890205b4a65c5e32004a482bcd66`

同一次启动里读到的数：

| 项 | 值 | 来源 |
|---|---|---|
| 冷启动到 `veltrix>` | 9335 ms | `reports/puritas-boot.txt` |
| HORIZON 端到端冷启动 | 9115 ms | `reports/horizon-e2e-20261206-102148.txt` |
| 联邦发现 | 1056 ms | 同上 |
| 双机 Olm 收发 | 3050 ms | 同上 |
| VFS 写同步 | 1624 ms | 同上 |
| 三次热重启平均 | 8730 ms | 同上 |
| 壳命令十次往返 | 2337 ms | 同上 |
| 客户机物理页 | 空闲 127759 / 总共 130816，页 4 KiB | 客户机 `mem` |
| 客户机已用 / 空闲 | 12228 KiB / 511036 KiB | 客户机 `mem` |
| 客户机活动进程 | 16 | 客户机 `mem` 与 `ps` 的 ALIVE 行 |
| 共享内存对象 | 0 | 客户机 `mem` |
| 宿主机 QEMU RSS | 首个采样 562944 KiB，末次采样 10400 KiB | `reports/puritas-soak.txt` |
| 四小时内客户机已用内存 | 每次都是 12228 KiB | 客户机 `mem`，233 次 |

Capability 数量和网络连接数量没有出现在 `mem` 或壳命令里。没有把它们填成 0。窗口操作响应没有单独计时。
