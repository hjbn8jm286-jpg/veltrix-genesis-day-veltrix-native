# HORIZON 联邦历史回归

2026-12-05 仓库基线、工作树增量、启动镜像、宿主程序和编译器指纹见 [inputs.txt](inputs.txt)。本次使用离线编译、独立副本、回环网络及临时虚拟数据盘。没有沿用运行中的联邦服务。

| 验证范围 | 本轮结果 | 证据 |
|---|---|---|
| Federation CIVITAS 全量 Python 测试，继承 Phase 7 | 112/112，通过全部 14 个模块，63.692 秒，零跳过 | [逐项日志](federation-tests.log) |
| HORIZON Rust SDK 宿主测试 | 原有协议与密码边界 9/9，当前工作树邮件附件测试 5/5 | [测试日志](sdk-tests.log) |
| ARM64 系统 SDK | 默认及禁用默认特性均编译通过，EL0 的 libveltrix-fed 通过目标架构检查；VCP Python 交叉校验通过 | [编译](baremetal.log) · [协议校验](wire-compat.log) |
| 独立 ARM64 诊断程序 | 123,320 字节，3 个程序头，装载段无可写且可执行的组合；有熵源运行真实 HPKE，无熵源拒绝操作 | [ELF](elf-check.log) · [两次 QEMU 运行](sdk-qemu.log) |
| Phase 6.1 端到端 | 53/53。HORIZON EL0 ↔ 本地 TLS 网关 ↔ 两个 Federation 服务，跨 Treaty 收发 HPKE 密文、限额、断线补发、冷启动、身份撤销和 Treaty 终止 | [QEMU 回执](phase61-qemu.log) |
| Phase 7 全球邮件端到端 | 36/36。HORIZON EL0、同一对回环 Federation 服务、实际 SMTP/IMAP 客户端；标准邮件与 HPKE 邮件进入统一收件箱 | [QEMU 回执](phase7-qemu.log) |
| MERCATUS 的附加历史用例 | 2/2。独立复制该工作树的三个未跟踪文件，测试代理护照、跨节点协作权限和 AURUM 边界 | [测试日志](mercatus-tests.log) |

**计数口径。** 112 项涵盖 Treaty 21、Vault 18、Sovereign 17、Pulse 12、身份 11、Genesis 8、核心 6、邮件 5、CIVITAS 3、Treaty 密码互通 3、VOS HPKE 互通 3、Phase 6.1 TLS 2、Pulse WebSocket 2、邮件联邦融合 1。宿主代码取自 Federation 提交 90d0031893b92e1d5b102a0b7a16680aa6b2e938，其祖先 da8faed 为 Phase 7。Vault sidecar 使用记录了 SHA-256 的已有可执行文件。Rust HPKE 互操作程序与 TLS 网关均由本轮 HORIZON 源码重新编译。MERCATUS 两项是另外的宿主测试，有单独的源码指纹。

**不同拓扑的证据。** Phase 6.1 与 Phase 7 各自启动真实 ARM64 QEMU 客户端、两个宿主 Federation 节点和回环 JetStream；Phase 6.1 还将同一数据盘移交给冷启动的第二次 VOS 实例。两台 VOS 同时上线、Ed25519 节点发现、撤销/重新信任、服务调用与私域拒绝由[独立的 HORIZON 双虚拟机验收](../horizon-e2e-20261205-124145.txt)覆盖。该场景通过已知 IPv4 主动发现节点。其中一次双向发现在该样本上耗时 344 ms。

**修复及复试。** Phase 7 历史脚本原先等候 Alpha 版本专用的启动文字，已启动的 HORIZON 虚拟机因此超时。将历史脚本第 443 行修正为实际系统就绪标志，保留后续 shell、联邦服务、密码学和收发断言。[旧启动探测](phase7-old-banner.log)保留首次失败。宿主套件首次在随机端口启动隔离 broker；两个既有集成测试将 4222 写死，首次运行超时。独占 127.0.0.1:4222 的重试通过全部 112 项。正式产品收发代码没有随此测试修复修改。

**历史证据。** [Phase 6.1 历史宿主日志](../../docs/phase6.1/evidence/task5_federation_full_suite.log)原记录 103 项。[历史 Phase 6.1 整机日志](../../docs/phase6.1/evidence/task5_task6_vos_federation_e2e.log)记录 53 个断言。[12 月 4 日 SDK 测试](../federation-sdk-20261204-232954.txt)已包含无熵源失败关闭。这里单独列出本轮实测。

**复现步骤。**

1. 取 inputs.txt 中的 Native 快照、工作树测试文件与 Federation 提交。用 git archive 将 Federation 提交导出到独立临时目录；使用 Python 3.13 与项目依赖，为副本准备 vault-sidecar/target/release/vault-sidecar。将 HORIZON 的 esp 和 target/disks/bootfs.img 复制到另一个独立目录，核对指纹。
2. 设置 CARGO_NET_OFFLINE=true 和私有 CARGO_TARGET_DIR。对 veltrix-federation-sdk 执行 cargo test --locked -p veltrix-federation-sdk --target aarch64-apple-darwin。对该包执行 aarch64-unknown-none 的 cargo check，并添加 --no-default-features 再执行一次。对 userspace/Cargo.toml 下的 libveltrix-fed 作相同目标的 cargo check。
3. 编译同一 Native 源码的 hpke_interop、tls13_gateway 主机示例程序。将 VOS_HPKE_INTEROP_BIN 指向前者。启动仅监听 127.0.0.1:4222 的 NATS JetStream，选择临时存储目录，设置 VF_PULSE_NATS_TEST=1、VF_NATS_URL=nats://127.0.0.1:4222，在 Federation 副本运行 python3 -B -m unittest discover -s tests -v。占用的 4222 需要另建隔离环境，避免连接到已有服务。
4. 在 Native 镜像副本中放入两个同名历史脚本，设置 VF_FED_ROOT 指向步骤 1 的 Federation 副本。在该副本运行 scripts/test_phase61_federation_e2e.py 与已修正的 scripts/test_phase7_global_mail_e2e.py。它们使用独立的 JetStream、TLS 网关、HTTPS 节点与虚拟数据盘。实际运行时将模块的 TLS_GW_BIN 指向步骤 3 编译产物，NATS_BIN 指向给 NATS 附加 -a 127.0.0.1 的包装命令；网关本身仅绑定回环。
5. 可选诊断程序按 scripts/test_federation_sdk.sh 的外部 ELF、Python 线级与 QEMU 双熵源场景复测。全发行镜像未预装该诊断样例，本轮在单独的诊断 bootfs 增加该 ELF，检查原有 61 个文件的路径、文件标志和内容逐一相同后再启动。Phase 6.1、Phase 7 使用原始复制镜像。

**尚待覆盖。** 自动浏览未知节点、多跳全 VOS 节点的大规模拓扑、长时间网络分区及公网/实体硬件互操作没有在本轮实测。宿主 Vault 涉及的群组能力不能作为 VOS 原生 MLS 验收，VOS 仍返回 E_NOSYS。当前完整端到端涵盖一个 VOS 客户端与两个 Federation 宿主服务；统一节点发现与服务调用的双 VOS 测试单列。上述结果用于开发回归，独立安全审计和生产部署仍需另行验收。
