# Network performance

虚拟硬件：QEMU 11.1.3 `virt` + HVF。数字只来自这次跑出来的日志。

## 短测试

双机脚本 `reports/net-two-vm-udp-20261203-202446.txt`：19 项全部通过，包含一次 15 字节 UDP（`hello_from_vm_A`）双向、一次 ICMP、一次 12 字节 TCP（`hello_tcp_ab`）。没有在这次短测试里计算吞吐。

## 浸泡

脚本 `scripts/test_net_soak.sh`。报告 `reports/net-soak-20261203-202618.txt`：

```
elapsed_s=1810 requested_s=1800
udp_ok=505 udp_fail=0 tcp_ok=97 tcp_fail=0 panic_markers=0
```

载荷是 `soak_ab`（7 字节）和 `soak_tcp`（8 字节）。TCP 每 5 次 UDP 来回做一次。退出码 0。虚拟硬件。

心跳在 t=131s（udp 65，tcp 13）之后停到 t=1104s（udp 94，tcp 18）。这 973 秒里只完成了 29 次 UDP 和 5 次 TCP，失败计数没有增加。之后恢复到大约每分钟 35 次 UDP。原因没有单独定位，记为待验证。没有把它算成失败，也没有把它说成均匀吞吐。

没有测延迟直方图，没有测 1440 字节批量吞吐，没有在丢包下测重传。NIC reset 的通过标记只表示重置调用返回且链路标志为 1。
