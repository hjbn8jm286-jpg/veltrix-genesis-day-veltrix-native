# Network security

## 已确认

- 跨进程句柄：`[net:evil] PASS cross_pid`。
- 过期句柄：`[net:nf] PASS stale_handle`。
- 配额：`[net:nf] PASS quota`。
- 进程死亡回收：`[net:nf] PASS reclaim`。
- 坏 UDP 校验和在 `svc_net` 内被丢弃：`[svc:net] PASS drop_bad_checksum`。这是进程内自测，不是第二台虚拟机发出的坏包。
- TCP 初始序号来自内核 `SYS_GETRANDOM`（绝不使用时间）。无可用熵源时创建 TCP 套接字返回 `E_NOTFOUND`，监听端丢弃 SYN。
- `svc_log` 把 `< 0x20` 和 `0x7F` 换成 `?`。`u_log_inject` 写入 `ok\nINJECT\x1b[2J`，转储里出现 `ok?INJECT?`，且没有 `0x1B`。标记：`[log:inject] PASS sanitize`。同一秒超过 20 条返回 `E_AGAIN`。
- V-Mail 日志仅含元数据（pid、id）；`v_shell` `vmail send` 的 16B 信封 nonce 现严格由 `SYS_GETRANDOM` 获取（无熵源时拒绝密封并报错 `vmail: ERR no trusted entropy (CSPRNG offline)`，绝不回退到计时器/PID）。
- 删除邮件先把信封长度范围写零，再 `vfs_unlink`。口令不由 `svc_vmail` 保存，密封密钥在客户端。

## CSPRNG（Task 4 已完成并实机 QEMU Fail-Closed 验证）

- `veltrix-rng`：使用 ChaCha20 fast-key-erasure CSPRNG（RFC 8439 测试向量通过 `cargo test -p veltrix-rng` 4/4），健康检查拒绝全 0、全 `0xFF`、重复 8 字节字及极端单比特偏斜；每次生成后即时擦除密钥并零化内核栈 bounce buffer。
- 实机 QEMU 双向验证（`./scripts/test_rng_failclosed.sh` — `14/14 PASS`）：
  - **Case A（挂载 `-device virtio-rng-device`）**：内核打印 `[rng] CSPRNG online hw_sources=0x...2 (arm64_rndr=0 virtio_rng=1)`；`SYS_RNG_INFO` 返回 `seeded=1 hw_sources=2`；`SYS_GETRANDOM` 返回两组互异非零 16B 样本；TCP 监听建连及 V-Mail CSPRNG nonce 密封均成功。
  - **Case B（移除 `-device virtio-rng-device`，无任何可信硬件熵源）**：内核打印 `[rng] CSPRNG FAIL-CLOSED: no trusted hardware entropy source`；`SYS_RNG_INFO` 返回 `seeded=0 hw_sources=0`；`SYS_GETRANDOM` 严格拒绝返回 `E_NOTFOUND (-6)`；TCP `SOCK_CREATE`（`nlisten` / `nconnect`）与 V-Mail `send` 均明确拒绝操作，全程零计时器/伪随机回退、零 PANIC。

## 未扫描

- Aikido：`aikido_scan_paths` 需要交互式登录或 `AIKIDO_API_KEY`，当前环境未配置，未宣称已扫描；已通过 `cargo test` 及 QEMU 边界/故障/对抗测试验证。

## 仍待验证

- `test_foundation.sh` 曾经在热更新后留下空的 `esp/EFI/BOOT` 目录并掉进 PXE（已在启动脚本前检查 `BOOTAA64.EFI` 非空），将在最终全量回归复跑确认。
