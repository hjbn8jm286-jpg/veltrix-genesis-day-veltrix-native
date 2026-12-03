# V-Mail network integration

实验传输是适配器，不是安全邮件。明文 UDP 和明文 TCP 只允许以 `VMSYNTH1` 开头的合成帧。没有真实用户邮件、口令或私钥放上这些路径。

## 操作

| 操作 | 行为 |
| --- | --- |
| `VMAIL_OP_NET_INFO` | 24 字节：本地、实验 UDP、实验 TCP 为 1；TLS、Federation 为 0；模式仍是 `LOCAL_SEALED` |
| `VMAIL_OP_NET_SYNTH_SEND` | 传输 1 = 实验 UDP，2 = 实验 TCP。魔数不对返回 `E_PERM` |
| `VMAIL_OP_NET_SYNTH_RECV` | 只实现实验 UDP。接收端再核对魔数 |
| TLS、Federation | `E_NOSYS`。SMTP、HPKE、MLS 没有实现 |

`svc_vmail` 仍是单线程阻塞 `ipc_recv`。测试因此拆开：`u_vmail_tl` 先在 `svc_net` 上监听，`u_vmail_net` 再请 vmail 去连接；`u_vmail_rx` 堵在 vmail 的接收里时，由 `u_vmail_poke` 直接通过 `svc_net` 送入 `VMSYNTH1poke`。不要在同一次 vmail 调用里再让 vmail 给自己发。

## 本轮 QEMU 标记

- `[vmail:net] PASS info`
- `[vmail:net] PASS udp_synth`
- `[vmail:net] PASS reject_nonsynth`
- `[vmail:net] PASS nosys`
- `[vmail:tl] PASS tcp_recv`
- `[vmail:net] PASS tcp_synth`
- `[vmail:rx] PASS synth_recv`

删除路径先用工作缓冲区把已记录的信封范围写零，再 unlink，再 sync。普通 unlink 不等于物理擦除。
