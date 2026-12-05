# VELTRIX OS 0.3.0 HORIZON 工程验收记录

2026-12-05，开发预览。运行环境为 Apple Silicon 主控上的 ARM64 QEMU。下表按启动令覆盖范围记录接手结果。每组实验使用的镜像见各自回执，专项测试之间有中间构建。

| 工程范围 | 已取得的证据 | 待验收 |
| --- | --- | --- |
| 1–2 基线与接手 | GENESIS DAY 标签仍指向 `5365c000`。两份原工作目录共用 Git 索引但内容有差异，分别保存并核对 369 和 359 个文件。在独立工作树的 `horizon-0.3.0` 分支用 `edab21d` 保存接手源码。 | CONGRESSUS 的四页会议工作台与 HORIZON 的三页实现有分歧，原分支及两份恢复副本均保留。深度整合需要逐条比对治理操作。 |
| 3 内核与服务 | 两次独立冷启动同时通过 HORIZON 和 Awakening 全套标记。包括超过旧 96 页表限制后的回收、耗尽、服务重启、IPC、权限、映射回收。修复网络测试将合法联邦监听器计为泄漏、Shell 假定 UDP 槽永远为零的问题。 | 已在中间镜像连续运行 1800.12 秒，328 轮样本的空闲页保持 127761、共享页为零，16 个进程与线程数均保持稳定。[稳定性回执](horizon-soak-20261205/summary.json) 最终发行镜像另复测 90.47 秒、18 轮，空闲页维持 127756。[最终镜像短测](horizon-soak-final-smoke/summary.json) 单核运行已验证。数小时至数日的稳定性与多核竞争仍待验证。[SMP 审计](../docs/SMP_AUDIT_HORIZON_0.3.0.md) |
| 4–5 图形与桌面 | 原生 GOP、V-SHM、VirtIO 输入、共享字体、Dock 和窗口管理器实际运行。合成器校验共享缓冲区长度和权限；SDK 提供类型化窗口事件。启动卷可用 `EFI/BOOT/display.cfg` 选择固件提供的分辨率。已验证 800×600、1024×768 和请求不可用模式时回退。新增 QEMU ramfb 路径支持 1280×720、1920×1080，显存由来宾分配。窗口拖动、最大化、还原的位置和尺寸已经在来宾截图中测量。[窗口测量](horizon-window-controls/README.md)[画面尺寸回执](horizon-native-display/verified.json) | 默认 ramfb 固件提供 640×480、800×600、1024×768；修复前的五次启动定位了高清限制。新路径适用于 ARM64 QEMU virt 的 ramfb，其他显卡仍需相应的来宾驱动。[五次图形启动](horizon-display-backends-20261205/README.md)需要继续逐项验证输入法、文件选择器、文本选择和各 DPI 下的布局。 |
| 6 AURUM IV | 双 VOS 独立身份、一次绑定、Olm 会话、Chat 与 Letters 双向收发、离线补投、冷启动恢复、Memory 与个人导出。纪念书按公历自然年判定，更新时钟高水位；旧数据缺少起始日期时保留普通导出。 | 完整产品迁移、独立密码学审计和实体纪念书履约仍待验收。`production_clearance=false`。 |
| 7 V-Mail | 改为作者持有草稿密钥并支持重开、修改、正式寄送。两个账户用真实原生界面验证收件与解密。附件完整读入、检查信封容量并防止导出覆盖。公共邮箱与 AURUM 私人域分别验证。[图形实测](horizon-vmail-verified-20261205/README.md) | 旧版错误密封的草稿受原密钥约束。大附件分块、完整富文本编辑、设备授权流程及原生群组 MLS 仍待完成。 |
| 8 Federation | 直接连接两台 VOS，验证节点签名、撤销、重新信任、跨节点调用和密文投递。另一个拓扑由 VOS、网关及两个宿主服务组成，Phase 6.1 通过 53/53，Phase 7 通过 36/36。宿主历史套件 112/112，零跳过。[联邦回归](horizon-federation-1yxq488u/README.md) | 未知节点自动发现、全 VOS 多跳和持续断网重组仍待验证。 |
| 9 V-Lens | 原生会议界面从 Dock 和 Shell 打开。审批后按委托回执、子进程 PID、退出码和审计结果计数。支持 VirtIO-Sound、合成器截帧和媒体读取权限。进入和退出私人会话时清除缓存帧。 | 两个 EL0 工作进程运行调度和隔离检查。三个独立模型的开发讨论与交叉验收尚未通过。当前摄像头硬件为零，既有 UDP 预览每次最多传 1200 字节像素，完整远端视频和端到端私密通话仍待完成。 |
| 10 VTX | CPU 时间取自调用进程实际调度计数。真实负载可观察到增长，查询他人计数被拒绝。隔离整数账本可跨重启恢复。 | RAM、存储、网络、推理等尚未全量自动归属到用户和应用。`live_market=0`。 |
| 11 Native SDK | 可独立编译 ARM64 ELF；有签名包示例。窗口事件和系统服务身份查询已由原生应用调用。[SDK 接口及示例](../docs/VOS_NATIVE_SDK_0.3.0.md) | 通用 V-Vault 门面、长期 ABI 兼容性及全部模块的第三方应用回归仍待完善。 |
| 12 应用安装更新 | 运行中通过本地 HTTP 拉取 Ed25519 签名包，拒绝被修改的包；执行 v1、升级 v2、回滚 v1 并热重启，计数依次为 1、2、3、4，整个过程沿用同一个 bootfs。修复签名工具的并发和密钥权限。 | 已实测更新中断电，重启后恢复旧版及用户数据。已覆盖文件节点和数据区耗尽、依赖、权限、哈希及资源回滚。旧盘缺少历史清单时保留当前安装。[原生事务证据](horizon-package-transaction/VPK-TRANSACTION.md) 仍需验证底层扇区的不同损坏边界和安装目录的直接写入隔离。 |
| 13 虚拟磁盘 | 新增整卷备份、哈希校验及恢复到新虚拟盘。验证已同步的数据可在强制关机后恢复，又在 QEMU 报告替换写入已经挂起、尚未确认时切断电源并读回旧值。 | 切断首次替换写入覆盖一个可证实的故障点。图形和命令行的配置快照复用同一实现。超出容量时保留上一份可用快照，校验失败会中止恢复。[快照错误路径](horizon-package-final/snapshot.log) 元数据提交各阶段、系统分区升级与引导恢复模式仍需专项验证。 |
| 14 安全 | 已修复已识别的网络服务状态初始化和共享缓冲区边界问题。运行了 ELF 解析、协议及能力隔离回归。三个 Cargo 锁文件中 182 个公共依赖版本完成 OSV 查询，有一条停止维护通报。[依赖回执](horizon-security-20261205/dependencies.json) | Aikido 对近期改动做了多次局部扫描。最近成功的 7 文件扫描列出 11 个提示，后续对剪贴板、文件预览和邮件附件改用显式映射边界校验。共享缓冲区复扫连接超时。随后对高清显示、应用事务和快照四个文件的独立扫描成功，报告三处 ramfb 内核指针边界提示。已核对分辨率白名单、页数上限与暂存页分配。DMA 超时及分配失败还需故障注入验证。全库云端扫描和独立安全审计待完成。[扫描回执](horizon-security-20261205/aikido.json) |
| 15–16 交付与工程纪律 | 提供可启动的预览目录、QEMU 启动脚本、客体桌面录像、回归及恢复证据。Mac 独立核验。六节点协作中心记录的分发在 Ubuntu 离线处暂停。 | 正式版本标签待余项验收。六个离线节点的任务没有计入测试结果。 |

## 本轮可重放的原生操作

桌面录像从客体帧缓冲区取得。先尝试直接运行，界面要求审批；批准后两个原生工作进程分别返回 42 和 77。随后在媒体页授予权限，取得 160×90 的合成器实际画面，再打开邮件、账本和私人聊天窗口。[桌面录像](horizon-desktop-merged/horizon-guest.mp4) · [镜像、帧数与 PID 回执](horizon-desktop-merged/recording.json)

双 VOS 最后一轮 32/32。在当次主机负载下，两个节点首次启动到 Shell 为 6519 毫秒，签名发现 377 毫秒，Olm 发出到读回 889 毫秒，三次热重启均值为 6134 毫秒。单次测量不代表延迟分位数。[双 VOS 运行记录](horizon-e2e-20261205-132034.txt) · [写入中断电和恢复](horizon-powerloss-ca0p2_62/result.json) · [V-Mail 最终原生重验](horizon-vmail-merged/result.json)

## 复验与恢复

普通图形版使用 `./build-vos.sh` 构建，再用 `./start-vos.sh` 启动。任选新的测试输出目录。内核专项 `bash scripts/test_awakening.sh --horizon 2` 会生成专用测试镜像，完成后再次运行 `./build-vos.sh` 可恢复交互镜像。[内核门禁回执](horizon-verification/kernel.txt)

- 两台 VOS 联调使用 `python3 -B scripts/test_horizon_e2e.py`。
- 停机备份和写入过程中断电使用 `python3 -B scripts/test_horizon_powerloss.py`。
- 长稳使用 `python3 -B scripts/test_horizon_soak.py --seconds 1800 --output reports/soak-new`。
- 运行中升级和回滚使用 `python3 -B scripts/test_pkg_installer.py`。打包说明与安全恢复命令随独立发行目录提供。
- 用独立工作树检出 `edab21d` 可核对接手起点；`v0.2.0-genesis-day-preview` 可重建此前开发预览。恢复演练只操作新建的虚拟数据盘。原工作区另有按文件哈希核对的两份副本。

## 本次预览包

发行目录为同级的 `../deliveries/HORIZON-0.3.0-native-preview`（相对于代码仓库根目录）。打包时的 Git 提交为 `9c81ddb50f64677063ee53a115bc067db55ad5a7`。包内的 SHA256SUMS 校验全部 11 个文件。包内 `Start HORIZON.command` 提供 Finder 启动入口，默认 1024×768。需要 1080p 时，在发行目录运行 `./start-vos.sh --resolution 1920x1080`。该设置仅用于本次启动。[1080p 下打开 V-Mail](horizon-hd-package/1920x1080/vmail.png) · [720p 回执](horizon-hd-package/1280x720/result.json) · [默认分辨率](horizon-hd-package/default/result.json) · [异常配置回退](horizon-hd-package/9999x9999/result.json)

应用事务复测时，测试先观察到一次取包超时，确认旧安装完整后重新请求。QEMU 在第 374 次真实块写时确认撤销日志存在、新资源已发布，随即断电。冷启动后找回原来版本、资源和用户数据。配置快照仅涵盖系统配置与包登记，整盘恢复另有专门命令。[逐项事务及数据区耗尽回执](horizon-package-final/transactions.log)

最终包的虚拟双机网络在主动丢弃数据帧和关闭连接帧后完成重传、重新连接与套接字回收，45/45 通过。可信随机数与无熵源拒绝服务回归 15/15，加密邮件专项 21/21。三组均从已校验的发行包独立启动。[双机网络](horizon-delivery-regression/net_two_vm.log) · [随机数](horizon-delivery-regression/rng_failclosed.log) · [加密邮件](horizon-delivery-regression/vmail_hpke.log) · [交付包回执](horizon-delivery/checked.json)

## 接手后的开发顺序

1. 优先扩大稳定性覆盖，在最终发行镜像上运行多小时负载，验证 VFSW 多个元数据写入点和服务恢复；单独推进多核调度。
2. 继续对原生工具箱的中文输入、选取文字和文件选择器做端到端验收，补齐高清路径的分配失败和 DMA 超时测试。
3. 对照两个现存分支整合 V-Lens 会议审批，再验证真实模型的独立会话与执行回执。同步推进 AURUM、邮件与联邦缺项，保留生产许可审计门槛。
4. 完成系统版本升级与恢复模式、应用权限隔离及剩余资源计量，再决定正式标签。
