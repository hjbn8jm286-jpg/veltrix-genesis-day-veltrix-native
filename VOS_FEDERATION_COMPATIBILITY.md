# VOS × Federation × V-Mail

没有修改 `veltrix-federation`。跨仓库 SDK 要等 Phase 6.1 的单独授权。

| 能力 | 现在 |
| --- | --- |
| 套接字 API | 创建、绑定、关闭、轮询、取消、统计；UDP/TCP 的 SHM 收发；TCP listen/accept/connect/shutdown；NIC reset；caps |
| SHM 传输 | 有。UDP 上限 1472，TCP 段 1440，单次描述最多 65536 |
| 协议 | 以太网上的 IPv4、ARP、ICMP echo、UDP、一份小型 TCP |
| RNG | virtio-rng 喂 ChaCha20。HVF 上没有 RNDR。无熵则 TCP ISN 和 `SYS_GETRANDOM` 失败关闭 |
| TLS | 接口号 3，返回 `E_NOSYS`。前置条件：稳定的 CSPRNG、证书或钉扎、以及不会在一次 IPC 里堵死的传输 |
| Rust SDK | 用户态 `libveltrix` 已有上述调用。Federation SDK 还没有接这些调用 |
| HPKE / MLS | 未实现。前置条件：CSPRNG、将来的 TLS 或等价的认证信道、以及不在明文上运输真实邮件 |
| 服务边界 | `svc_net` 持有网卡。`svc_vmail` 只有服务查找权，不持有解密密钥。实验发送由 vmail 临时向 `svc_net` 要套接字，用完即关 |
| 后续跨仓库 | 等 6.1。在那之前 Federation 侧应把 VOS 传输当成不存在 |

实验 UDP/TCP 不能对外说成加密邮件或联邦投递。
