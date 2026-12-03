# TCP implementation

这是一份运行在 `svc_net` 内的原生 `no_std` TCP 协议引擎（非 UDP 封装），适配 VOS 固定 BSS 与 16 KiB EL0 栈约束，同时完整支持流控、重传、优雅关闭与多连接并发。

## 状态机与协议能力

- **完整状态机**：`LISTEN`、`SYN_SENT`、`SYN_RCVD`、`ESTAB`、`FIN_WAIT_1`、`FIN_WAIT_2`、`CLOSING`、`CLOSE_WAIT`、`LAST_ACK`、`TIME_WAIT`。
- **初始序号（ISN）**：来自内核 `SYS_GETRANDOM`（VirtIO-RNG 熵源驱动的 ChaCha20 CSPRNG）；取不到 4 字节可信熵时，TCP `SOCK_CREATE` 返回 `E_NOTFOUND`，监听端拒绝建连。
- **优雅关闭与半关闭**：
  - `NET_OP_SOCK_CLOSE` 不再在发送 `FIN|ACK` 后提前 `free_sock`（根治了旧版回发 `RST` 的缺陷）：改为将关闭态套接字转交 `INTERNAL_OWNER`、递增 `gen` 立即使旧句柄失效并释放调用方 PID 配额，由 `svc_net` 事件循环走完 `FIN_WAIT_1 -> FIN_WAIT_2 -> TIME_WAIT` 或 `CLOSE_WAIT -> LAST_ACK -> CLOSED` 四次挥手；`TIME_WAIT` 200 ms 后自动回收，`FIN_WAIT_2` 孤儿超时 1500 ms 回收。
  - `NET_OP_TCP_SHUTDOWN(NET_SHUT_WR)` 正确转入 `FIN_WAIT_1` / `LAST_ACK` 并发送 `FIN|ACK`，允许半关闭期间继续接收对端数据直至 EOF。
  - `bind_sock` 与 `tcp_input` 允许 `TIME_WAIT` 状态下安全复用端口/四元组重连，支持断线后同端口立即恢复监听与重连。
- **流量控制（Window Flow Control）**：
  - `rcv_wnd()` 按剩余接收槽位动态通告窗口（`0..5760` 字节）；接收队列满时保持 `rcv_nxt` 不前进并通告 `wnd = 0`。
  - `tcp_queue_tx` 严格遵守对端通告的 `peer_wnd`，窗口耗尽返回 `E_AGAIN`（零窗口时发送 window probe ACK）；`complete_tcp_rx` 从满队列腾出空间后立即发送 Window Update ACK 恢复传输。
- **可靠重传**：
  - `retransmit()` 覆盖 `SYN`、`SYN|ACK`、未确认数据段及未确认 `FIN|ACK`（RTO = 250 ms，最多 6 次重试），收到前进 ACK 即重置 `retries` 并刷新重传计时器。
- **多连接并发与容量**：`NF_SOCKS = 16`，监听队列 `NF_BACKLOG = 4`，`NetCaps.tcp_mss = 1440`，回环注入队列为 FIFO 环形缓冲（`NF_INJ = 16`）。

## 本轮 QEMU（ARM64 HVF）已确认

1. **回环全状态机验证（`u_net_nf` `[net:nf] PASS tcp_full_fsm`）**：
   - 零窗口流控背压（连续发送 5760B 填满对端接收队列 -> 第 5 段触发 `E_AGAIN` -> 对端读取 2880B 触发 Window Update ACK -> 发送端继续发送 2880B -> 8640B 逐字节无损校验）。
   - 半关闭（`NET_SHUT_WR` -> 写端返回 `E_PIPE` -> 对端读取数据与 EOF 后仍回发响应 -> 客户端在 `FIN_WAIT_2` 收齐响应并观察 EOF）。
   - 关闭后同端口（7399）立即重新监听与重连收发。
   - 等待 `TIME_WAIT` 过期后 `net_daemon_stats` 确认 `active_sockets == 0 && active_waiters == 0`。
2. **双独立 QEMU VM 真实跨机验证（`./scripts/test_net_two_vm.sh` — `45/45 PASS`）**：
   - 经真实 L2 线缆中继（`frames=52`）完成：
     - 双向 TCP、双并发连接排队（`conn1` + `conn2` 同时建连并交错双向收发）。
     - 优雅四次挥手关闭：对端收到真实 EOF，全程 **`rst_seen = 0`**。
     - **真实线缆丢包重传**：中继在端口 7402 真实丢弃第 1 个 TCP 数据帧与第 1 个 FIN 帧（`dropped_data=1`, `dropped_fin=1`）；VM-B 实测 `tcp_retrans >= 2`，VM-A 经重传完整收到数据并收到 FIN EOF。
     - 断线后同端口（7401）立即重建监听与重连收发；`TIME_WAIT` 后双机均确认 `socks=0 waiters=0`，全程零 `RST`、零 PANIC。
   - Shell 命令：`net nlisten`、`naccept`、`nconnect`、`nsend`、`nrecv`、`nshut`、`nclose`、`nstats`。

## 已知边界

- 仍未实现乱序段重组缓冲区（SACK / out-of-order reassembly queue）与拥塞控制（AIMD/CUBIC）；在当前双 VM 链路及丢包重传场景下通过重复 ACK + RTO 恢复，适合局域网/虚拟链路与小内存微内核服务。
