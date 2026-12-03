# Network Foundation 0.1.0

工作树 `Veltrix-Native-net01`，分支 `net-foundation-0.1`。验收机器是 QEMU `virt,gic-version=3` + HVF + EDK2。这是虚拟硬件，不是物理 ARM64。

## 已在真实 QEMU 上看到的结果

- Awakening 一轮通过：`reports/awakening-boot-round-1.log`。其中有 foundation、V-Mail、`AWAKENING_ALL_PASS`，以及下面的网络标记。
- 双虚拟机一轮通过，19/19：`reports/net-two-vm-udp-20261203-202446.txt`。VM-A `10.9.0.1` 与 VM-B `10.9.0.2` 经 QEMU socket 网卡交换 UDP、ICMP，并完成一次 TCP：`hello_tcp_ab`（12 字节）。
- 30 分钟浸泡：`reports/net-soak-20261203-202618.txt`。`elapsed_s=1810`，`udp_ok=505`，`udp_fail=0`，`tcp_ok=97`，`tcp_fail=0`，`panic_markers=0`。t=131s 到 t=1104s 之间完成次数明显变少，原因待验证，详见性能报告。

## 服务形态

`svc_net` 是一个 EL0 线程。主循环是 `nf_pump` 加 `SYS_IPC_TRY_RECV`。新的套接字、SHM 收发和 TCP 接受会把 reply cap 挂起，循环继续抽网卡。

旧的 `NET_OP_PING`、`NET_OP_UDP_ECHO`、`NET_OP_TCP_HTTP` 仍在一次 IPC 里阻塞这个线程。双机测试里的 ping 就是这条旧路径。

## 容量（实现值，不是口号）

| 项 | 值 |
| --- | --- |
| IPC 内联 | 48 字节 |
| 以太网 MTU | 1500 |
| UDP 单数据报 | 1472 字节；1473 返回 `E_OVERFLOW` |
| TCP 每段载荷 | 1440 字节 |
| SHM 单次拷贝上限 | 65536 字节；超过 UDP 上限的缓冲区不会被当成一个 UDP 数据报 |
| 套接字表 | 12 |
| 每进程配额 | 4 |
| 端点队列 | 8（保持不变，否则 `u_sec_hardening` 失败） |

## 没有做的事

没有把丢包注入进双机链路，所以重传只在代码里，没有在丢失的链路上数过。半关闭有 `TCP_SHUTDOWN`，但 `close` 发出 FIN 后立刻释放套接字。没有乱序重组。NIC reset 只确认设备重新初始化后链路标志为 1，没有在死链路上证明恢复。
