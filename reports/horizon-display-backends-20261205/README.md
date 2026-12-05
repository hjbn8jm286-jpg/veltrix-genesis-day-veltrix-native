# 原生桌面分辨率复测

同一份 ARM64 HORIZON 普通内核和只读引导镜像启动了五次。可见桌面最高为 1024×768，画面中实际显示 V-Shell 和系统监视器。VirtIO GPU 提供了 1920×1080 的 QEMU 输出面，但画面显示 “Display output is not active”，来宾切换到了串口恢复模式。

| 固件 / 图形设备 | 系统请求 | QEMU 截图尺寸 | 来宾桌面与证据 |
| --- | --- | --- | --- |
| QEMU EDK2 / ramfb | 1280×720 | 1024×768 | 固件仅列出 640×480、800×600、1024×768。桌面已绘制。[截图](ramfb/screen.png) |
| QEMU EDK2 / VirtIO GPU PCI | 1920×1080 | 1920×1080 | 内核拒绝仅支持块传输的 GOP 模式，进入串口恢复。[串口日志](virtio-gpu-pci/guest.serial) |
| QEMU EDK2 / Bochs PCI | 1920×1080 | 640×480 | 当前固件未提供可用的 GOP 协议。[结果](bochs-display/result.json) |
| UTM EDK2 / VirtIO GPU PCI | 1280×720 | 800×600 | 内核拒绝 GOP 像素格式，进入串口恢复。[结果](utm-virtio/result.json) |
| UTM EDK2 / ramfb | 1920×1080 | 640×480 | 当前固件未提供可用的 GOP 协议。[结果](utm-ramfb/result.json) |

上述结果适用于测试的固件与设备。每个目录中的 result.json 同时给出来宾桌面和 QEMU 显示面尺寸。QEMU 自带固件 SHA-256 为 `47765fe344818cbc464b1c14ae658fb4b854f5c2ceffa982411731eb4865594d`，本机 UTM 固件 SHA-256 为 `ee769c4bf42a5350d33345fc1b16d00156fe0c25fb3c68debd003bd844e4e3fa`。

EDK2 上游的 QemuRamfbDxe 列出了这三种模式，VirtioGpuDxe 对外报告 PixelBltOnly。要让桌面在 720p/1080p 真正绘制，需要高分辨率线性帧缓冲，或在来宾实现可在退出固件服务后使用的 VirtIO GPU 显示驱动。[QemuRamfbDxe 源码](https://github.com/tianocore/edk2/blob/master/OvmfPkg/QemuRamfbDxe/QemuRamfb.c) · [VirtioGpuDxe 源码](https://github.com/tianocore/edk2/blob/master/OvmfPkg/VirtioGpuDxe/Gop.c)

## 复现

在普通 HORIZON 桌面构建完成后运行，输出目录须为新目录。脚本使用启动器副本和专用虚拟磁盘。使用已保存的相同镜像时，可追加 `--snapshot DIR`，该目录须含 `esp/` 和 `bootfs.img`。

```sh
python3 -B scripts/probe_horizon_display_backend.py ramfb 1280x720 reports/display-recheck-ramfb
python3 -B scripts/probe_horizon_display_backend.py virtio-gpu-pci 1920x1080 reports/display-recheck-virtio
python3 -B scripts/probe_horizon_display_backend.py bochs-display 1920x1080 reports/display-recheck-bochs
```

UTM 固件的测试显式设置 VELTRIX_EFI 并使用 --pci-esp 提供额外的只读 PCI 启动卷。VELTRIX_EFI_VARS 指向从 UTM 自带 edk2-arm-vars.fd 通过 qemu-img convert -f qcow2 -O raw 转换得到的私有临时副本。
