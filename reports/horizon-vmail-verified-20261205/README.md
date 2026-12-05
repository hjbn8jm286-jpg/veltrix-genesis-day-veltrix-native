# V-Mail 原生草稿验收

在 HORIZON ARM64 来宾中，测试以虚拟键盘和指针操作 V-Mail。每次从空的数据盘开始。运行过程中关闭并重新启动应用三次，在两个不同账户之间切换。屏幕截图仅取自来宾的图形缓冲区。

| 检查 | 对应截图 |
| --- | --- |
| 作者给尚未注册的收件人保存草稿 | saved.png |
| 从草稿箱重新打开，恢复收件人、主题和正文 | reopened.png |
| 修改正文、再次保存 | resaved.png |
| 收件人注册后收件箱及草稿箱均为空 | recipient-inbox.png、recipient-drafts.png |
| 作者重新打开应用并登录，取回此前保存的修改 | author-after-login.png |
| 作者明确点击 HPKE 发送，原草稿移出草稿箱 | sent.png、author-draft-after-send.png |
| 收件人重新登录，只见一封来自作者的邮件，能解密修改后的正文 | delivered-list.png、delivered-open.png |

## 复现

在本仓库根目录运行以下命令。来宾验收需原项目配置的 QEMU、固件、Pillow、Tesseract 英文语言包及桌面版 Horizon 镜像。第二次复现时请选择一个新的报告目录。

```sh
./build-vos.sh
python3 -B scripts/test_vmail_gui_draft.py reports/vmail-draft-recheck
cargo test --offline --locked --manifest-path crates/federation-sdk/Cargo.toml --test vmail_draft --test vmail_gui_attachment
```

测试通过脚本内的 writer 和 reader 两个临时邮箱产生输入。所有写盘只发生在独立的临时数据盘和固件副本。UI 客户端及邮箱服务从传给脚本的只读 VFS0 镜像装载。result.json 记录该次实际启动使用的内核、磁盘哈希及截图清单。host-tests.log 列出三个草稿和五个附件用例的结果。

本次专项使用独立打包的两个用户态程序。svc_vmail 的 SHA-256 为 `eab0a244ac980e234a86368912704247c78fb492c3273e8afba690dc355e1a17`，u_vmail_gui 的 SHA-256 为 `481c923423852d8397df133c31c8951cdff9799183a1c3d3531f5524128d4f9e`。

旧版误用收件人 HPKE 公钥生成的草稿继续保存原密文，读取与修改权限归作者。该作者缺少原密钥时会看到具体原因。此次验收涵盖本机账户间投递和应用重新登录，整机断电恢复及跨节点投递由相应专项验证。
