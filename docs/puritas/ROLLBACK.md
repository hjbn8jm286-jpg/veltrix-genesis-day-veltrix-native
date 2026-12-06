# ROLLBACK

当前可启动候选由两个文件标识：

- `esp/EFI/BOOT/BOOTAA64.EFI` SHA-256 `299c7b38ce7038e492c1a07438f988de5cd09333ac27d4ee775150a0803d9e1f`
- `target/disks/bootfs.img` SHA-256 `d5ed42d21ab495511fd7e0e86d677ab6be2b6d6ef0afc77764e145f76d7d4fec`

上一版候选仍可用这两个哈希找回，它没有这次的分发和启动顺序修复：

- EFI `943d121c3ad3a9ad90fba35f6a74ded1c41362a973f9d4592d2a22032d68e507`
- bootfs `d64a4871b4f2f4689dd7c601522c8cd9e1dc890205b4a65c5e32004a482bcd66`

回到上一版源码：在 `~/Veltrix-Puritas/Veltrix-Native` 检出 `a8270bd`。不要对 GENESIS、CONGRESSUS、`~/Veltrix-Horizon` 或 MERCATUS 工作区执行 reset、clean 或强制切换。

`production_clearance` 保持 false。没有正式标签。一键启动仍是 `scripts/puritas-start.sh`。
