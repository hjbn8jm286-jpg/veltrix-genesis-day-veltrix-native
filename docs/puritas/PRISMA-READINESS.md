# PRISMA-READINESS

2026-12-06。这是基线能力核对，不是 Prisma 研发。没有替换 Git、Python、MCP 或现有文档格式。

| 接口 | 基线里的现状 |
|---|---|
| V-Federation | 域注册、公开目录、私密拒绝、横向条约已在 QEMU 跑过。深度上限 8 层。 |
| Veltrix Bridge | 宿主闸门加一台 Ubuntu SSH。不是客户机内的原生 SSH。Windows 与 macOS 虚拟机 SSH 未通。 |
| Hub 共享记忆 | `~/Veltrix-Workspace/memory/SHARED.md` 在使用。Workspace `runtime/` 另有未提交文件，本轮未改。 |
| VOS 文件系统与安装事务 | 签名包断电恢复已在主权镜像跑过。 |
| Native SDK | 能构建 `aarch64-unknown-none` 应用。没有 iOS、Android、Windows 联邦 SDK。 |
| 资源预算 | VTX 测试额度可以耗尽。`live_market=0`。不是供应商余额。 |
| 权限撤销 | 域 restrict、AURUM 单方解绑、闸门旧凭证重放拒绝已有证据。 |
| V-Lens 主体 | 镜像有原生窗口。CONGRESSUS 未提交的 `u_vlens_gui` 与基线不同，未交接。 |
| V-Vault / 私人存储 | AURUM 服务在镜像中。第三方读取和私人书信隔离有主权双机证据。EL0 MLS 未实现。 |
| V-ID | 没有独立的 V-ID 服务进入这轮核对。不能把它写成已完成接口。 |

缺失的是统一身份、客户机内 Bridge、完整 V-Lens 执行链，以及一份已经包含 CONCORDIA `vodozemac-nostd` 的镜像。2026-12-06 的最终候选已经重新构建，护照撤销走 VTX 操作码 28。这些缺口仍在。Prisma 研发没有开始。
