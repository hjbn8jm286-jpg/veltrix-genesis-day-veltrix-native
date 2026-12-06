# ROLLBACK

当前可启动候选由两个文件标识：

- `esp/EFI/BOOT/BOOTAA64.EFI` SHA-256 `943d121c3ad3a9ad90fba35f6a74ded1c41362a973f9d4592d2a22032d68e507`
- `target/disks/bootfs.img` SHA-256 `d64a4871b4f2f4689dd7c601522c8cd9e1dc890205b4a65c5e32004a482bcd66`

内核和用户态源码与 `bb3a107` 相同。之后的提交只增加脚本和报告，不改变这两个哈希。

回到这版源码：在 `~/Veltrix-Puritas/Veltrix-Native` 检出 `bb3a107`，再执行 `scripts/build.sh --features horizon`。不要对 GENESIS、CONGRESSUS、`~/Veltrix-Horizon` 或 MERCATUS 工作区执行 reset、clean 或强制切换。

`production_clearance` 保持 false。没有正式标签。
