# Network security

## 已确认

- 跨进程句柄：`[net:evil] PASS cross_pid`。
- 过期句柄：`[net:nf] PASS stale_handle`。
- 配额：`[net:nf] PASS quota`。
- 进程死亡回收：`[net:nf] PASS reclaim`。
- 坏 UDP 校验和在 `svc_net` 内被丢弃：`[svc:net] PASS drop_bad_checksum`。这是进程内自测，不是第二台虚拟机发出的坏包。
- TCP 初始序号不使用时间。没有熵时创建 TCP 套接字失败关闭。
- `svc_log` 把 `< 0x20` 和 `0x7F` 换成 `?`。`u_log_inject` 写入 `ok\nINJECT\x1b[2J`，转储里出现 `ok?INJECT?`，且没有 `0x1B`。标记：`[log:inject] PASS sanitize`。同一秒超过 20 条返回 `E_AGAIN`。转储记录之间仍有换行，那是格式，不是用户输入的换行。
- V-Mail 日志仍然只有元数据（pid、id）。实验传输拒绝不是 `VMSYNTH1` 开头的缓冲区（`E_PERM`），TLS 和 Federation 返回 `E_NOSYS`。
- 删除邮件先把信封长度范围写零，再 `vfs_unlink`。这不是物理安全擦除。空闲扇区和更早的副本里仍可能留下密文。口令不由 `svc_vmail` 保存，密封密钥在客户端。

## CSPRNG

`veltrix-rng` 使用自带的 ChaCha20（RFC 8439 风格的 fast-key-erasure），不使用 `rand` crate。健康检查拒绝全 0、全 0xFF、重复的 8 字节词和极端单比特。这轮 QEMU 的日志是 virtio-rng 在线、ARM64 RNDR 不在（HVF 没有 RNDR）。没有把 virtio-rng 从命令行拿掉再跑一遍 fail-closed。

## 未扫描

Aikido：`aikido_scan_paths` 要求登录或 `AIKIDO_API_KEY`。本轮没有扫描结果。本机有 clippy，没有 cargo-audit。没有把“未扫描”写成“已通过”。

## 仍待验证

`test_foundation.sh` 曾经在热更新后留下空的 `esp/EFI/BOOT` 和兄弟目录 `esp 2`，QEMU 掉进 PXE。启动前现在会检查 `BOOTAA64.EFI` 非空并删掉 `esp *`。根因没有复现实验，仍然待验证。一次重跑通过不算修好。
