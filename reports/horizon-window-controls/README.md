# 原生窗口拖动、最大化与还原

在已验证的 1024×768 ARM64 桌面上，从 Dock 打开 V-Mail，以 VirtIO 指针实际拖动标题栏，再点击最大化和还原按钮。脚本从 QEMU 来宾截图测量活动窗口上下左右的边界。此次测试未启动宿主窗口录屏。

| 来宾中的操作 | 左上角 (x, y) | 窗口尺寸 |
| --- | --- | --- |
| [打开 V-Mail](verified/opened.png) | (198, 124) | 722×530 |
| [拖动标题栏](verified/dragged.png) | (118, 159) | 722×530 |
| [点击最大化](verified/maximized.png) | (4, 36) | 1016×666 |
| [再次点击还原](verified/restored.png) | (118, 159) | 722×530 |

最大化后上方系统栏和下方 Dock 仍可见。还原后的窗口精确回到拖动结束的位置与尺寸。[实际结果及镜像 SHA-256](verified/result.json)

从项目根目录执行下方命令即可复现。第一个参数是包含 esp/ 与 bootfs.img 的已构建桌面镜像目录，第二个参数是新的证据目录。

```sh
python3 -B reports/horizon-window-controls/replay.py /path/to/horizon-preview /tmp/horizon-window-recheck
```
