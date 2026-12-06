# 最终缺陷修复

2026-12-06。镜像是这次构建，不是 `a8270bd` 那一版。

- `esp/EFI/BOOT/BOOTAA64.EFI` SHA-256 `299c7b38ce7038e492c1a07438f988de5cd09333ac27d4ee775150a0803d9e1f`
- `target/disks/bootfs.img` SHA-256 `d5ed42d21ab495511fd7e0e86d677ab6be2b6d6ef0afc77764e145f76d7d4fec`

`production_clearance=false`。`live_market=0`。没有正式标签。MERCATUS 原工作区没有改。

## 扇区耗尽后的重启

复现：512 KiB 数据盘被写到只剩 153600 字节后，升级被拒绝（`err=-13`），再执行重启。旧测试先等 `[svc:pkg] online`，再等 `veltrix>`。满盘时包服务的注册发生在日志打印之前，壳已经先打出唯一一次提示符。光标越过那次提示符之后，25 秒内不会再出现第二次。客户机本身已经进入可恢复状态，旧程序和用户数据都在。

根因是启动顺序，不是把磁盘加大就能盖住的分配器死循环。`svc_pkg` 现在先重放安装日志，再注册 `veltrix.pkg`。壳在看到这个服务之后才打印提示符，等待上限 15 秒，超时会留下警告而不是无限等。

修复后同一 512 KiB 盘再次跑通。断电升级、回滚和卸载也再次通过。证据 `reports/puritas-txn-final.log`（该文件被 gitignore，结论是 `EXIT:0`）。

## 操作码 20 到 31

基线服务原先只保存常量，客户机程序直接调用进程内引擎。现在 `svc_vtx` 用独立的 `MercatusIpcReq` 分发 20 到 31。17 到 19 仍是计量、预算和资源日志，分发函数会拒绝把 18 当成新接口。

权限：没有会话返回未认证；暂停账户拒绝；审计账户只能查询、校验护照和读摘要；注册、雇佣、结算和插件绑定需要发行者或普通账户。请求若带 live 标志，返回市场关闭。`live_market` 仍是 0。

主机测试 `opcodes_20_through_31_round_trip_and_17_stays_out` 覆盖注册、查询、雇佣、错误迁移、护照签发、校验、撤销、再次校验失败、计量、预算追加、插件绑定和结算退款。客户机 `/bin/u_vtx_mercatus` 再走同一条服务路径，输出 `dispatch=ok live_market=0`。证据 `reports/puritas-mercatus.txt`。

这不是把 MERCATUS 工作区的分发拷进来。两边同名操作码的参数布局仍然不必相同。

## 资源计数

`SYSINFO_RESOURCES`（编号 7）只返回 Capability、IPC 端点、IPC 回复、共享内存对象、进程和线程数量。调用者必须持有 ConsoleAuthority，否则返回 `E_PERM`（-4）。客户机程序先读到计数，再关掉自己的能力，第二次调用得到 -4。

壳命令 `res` 另外打印套接字数量和文件系统剩余 inode、剩余扇区。不打印对端地址、密钥或文件名。一次实机读数：`caps=61 ipc_ep=14 sockets=1 free_inodes=116/128 free_sectors=32726/32736`。

## Bridge

`192.168.64.3:22` 没有接受连接。磁盘上的 `Ubuntu-24.04-amd64.utm` 没有注册到当前 `utmctl` 列表。没有用 Ubuntu Desktop 26.04 代替，也没有用旧的 `reports/sovereignty-bridge.txt` 充当这次回归。

## 尚未完成

这版镜像的连续稳定性探测要单独写入 `reports/puritas-soak-final.txt`。`reports/puritas-soak.txt` 仍是上一版镜像的 233 次记录，不能代替这一版。
