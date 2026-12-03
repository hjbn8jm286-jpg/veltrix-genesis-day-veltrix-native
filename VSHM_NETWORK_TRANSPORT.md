# V-SHM network transport

三档不要混：

- IPC 内联载荷最多 48 字节（旧内联 UDP 实际单包载荷 <= 41 字节）。
- 一个 UDP 数据报最多 1472 字节（IPv4 + 以太网 MTU 1500）。
- 应用层如果要搬更长的字节流，走 TCP，每段 1440 字节。SHM 可以一次描述最多 65536 字节（`NET_SHM_MAX_TRANSFER`），`NET_OP_TCP_SEND_SHM` 单次映射 SHM 后按 1440 字节分段入队，`complete_tcp_rx` 单次映射 SHM 后合并多个已到达分段一次写入目标缓冲。大于 1472 的 SHM 不会被塞进一个 UDP 数据报。

## 权限、边界与生命周期校验

- `svc_net_nf.rs` 统一使用 `shm_validate(cap, off, len, max_len, want_write)`：
  - 拒绝 `len == 0` 或 `len > max_len`（`E_INVAL` / UDP 超 MTU `E_OVERFLOW`）。
  - 调用 `shm_info(cap, &mut info)` 校验 cap 类型与对象有效性（非 SHM 或失效 cap 返回 `E_BADCAP`；无 `RIGHT_GRANT` 能力无法跨进程转移，内核返回 `E_PERM`）。
  - 读操作要求 `RIGHT_SHM_READ`，写操作要求 `RIGHT_SHM_READ | RIGHT_SHM_WRITE`（只读 SHM cap 用于 recv 返回 `E_PERM`）。
  - 使用 `saturating_add` 检查 `off + len <= info.size_bytes`（拦截越界及 `u32::MAX` 整数回绕）。
- 所有 waiter 挂起前即完成 `shm_validate`，避免非法请求占用 waiter 槽或泄漏 SHM cap。
- `W_UDP_SHM` 先写 SHM 再出队（若写入失败保留数据报不丢包）；所有完成/错误/超时/dead-PID reap 路径均严格 `cap_close` 接收到的 SHM 句柄。
- 环回注入队列 `Nf.inj` 使用 FIFO 环形缓冲（容量 16），保证多分段回环 TCP 保序送达；`tcp_on_conn` 在 `snd_una` 前进时重置 `retries` 并刷新重传计时器。

## 本轮 QEMU（ARM64 HVF）已确认

1. `u_net_nf` `[net:nf] PASS udp_mtu`：回环 UDP over V-SHM 覆盖 128、512、1024、1472 字节并拒绝 1473（`E_OVERFLOW`）。
2. `u_net_nf` `[net:nf] PASS vshm_perm_bounds`：
   - 只读 SHM cap（`RIGHT_SHM_READ | RIGHT_GRANT`）允许 UDP send，拒绝 UDP recv（`E_PERM`）。
   - 无 `RIGHT_GRANT` 的 cap 转移返回 `E_PERM`；带 `RIGHT_GRANT` 的非 SHM（Endpoint）cap 返回 `E_BADCAP`。
   - 越界偏移、`u32::MAX - 8` 回绕、0 长度全部返回 `E_INVAL`。
   - 非零偏移（offset=256）、截断接收（512 -> 128，`orig_len == 512`）与前后 `0xa5` canary 完整保留。
   - UDP 接收队列深度 4 严格 FIFO，第 5 个包在队列满时被拒绝（`E_TIMEOUT`）且已有 4 个包不乱序、不损坏。
3. `u_net_nf` `[net:nf] PASS vshm_tcp_12k`：12 KiB（12288 字节，9 个 MSS 分段）TCP over V-SHM 大传输：
   - 只读 SHM cap 用于 TCP recv 返回 `E_PERM`；越界 / 超过 65536 字节返回 `E_INVAL`。
   - 非零发送/接收偏移 + 前后 canary 保护，逐字节校验 12288 字节无损一致。
4. `u_net_conc` + `u_net_peer` `[net:conc] PASS concurrent_nonblocking elapsed_ms=130`：
   - 在 `u_net_blk` 阻塞等待不可达地址 `10.9.0.250` 期间，并发进程完成真实网关 ICMP + UDP + 2048 字节（跨 2 个 MSS 分段）TCP over V-SHM 双向回显（`^ 0x55` 变换），总耗时 `130 ms`（`< 1000 ms`）。
5. 生命周期与零泄漏：`[awakening] PASS awakening_alpha_teardown_zero_leak pmm_free=129120 leaked=0`，所有 SHM 映射与句柄在退出和 dead-PID reap 后归零。
6. 双 QEMU 独立 VM 跨机通信：`./scripts/test_net_two_vm.sh` `19/19 PASS`（UDP + ARP + ICMP + TCP over V-SHM）。

## 未覆盖边界

- 跨进程同时并发写同一 SHM 页面的数据竞争属于应用层协议契约（内核与 `svc_net` 仅保证不发生内核/服务越界崩溃及句柄泄漏）。
- 完整 TCP 状态机（优雅关闭四次挥手、窗口流控、显式丢包重传验证）见 Task 3。
