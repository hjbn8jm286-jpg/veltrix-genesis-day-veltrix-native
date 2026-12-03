# Socket lifecycle

句柄是 `(generation << 8) | slot`。`next_gen` 从 1 开始。旧的 `ubind` 仍返回 1 字节槽号，awakening 期望 `sock=0`。

## 本轮 QEMU 已确认

- `u_net_hold` 绑住 UDP 7100 后，`u_net_evil` 再绑同一端口得到 `E_BUSY`。
- `u_net_evil` 用 generation 1..8 伪造槽 0 的句柄，关闭被拒绝（`E_PERM` 或 `E_BADCAP`）。标记：`[net:evil] PASS cross_pid`。
- 关闭后的句柄再使用返回 `E_BADCAP`。标记：`[net:nf] PASS stale_handle`。
- 同一进程第 5 个套接字返回 `E_NOSPC`。标记：`[net:nf] PASS quota`。
- 持有者被杀死后，`dead_pid_reclaims >= 1`。标记：`[net:nf] PASS reclaim`。
- 等待者在套接字释放时收到 `E_PIPE`。取消路径回复 `E_AGAIN`。

## 所有权

查找同时核对槽位、generation 和 owner。子 TCP 套接字计入监听者进程的配额。`has_parent` 为真的子套接字不参加端口冲突检查，所以它可以和监听者共用本地端口。

## 还没单独压测的部分

没有把配额打满后再并发取消等待者。表上限是 12，每进程 4，等待者 16。这些上限写在 `svc_net_nf.rs`，不是靠一次长时间并发恶意进程证明的。
