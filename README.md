# Veltrix Kernel — Genesis 0.0.1

Independent **ARM64 UEFI** microkernel boot payload. Not Linux, not BSD, not a
guest userspace app on another OS — this binary is the Veltrix-owned early
kernel image loaded by UEFI firmware under QEMU.

## Milestone

- Target: `aarch64-unknown-uefi`
- Machine: QEMU `virt` + EDK2
- UART: PL011 @ `0x09000000`
- Serial proof string: `Hello, World. I am Veltrix.`

## Quick start

```bash
./scripts/build.sh
./scripts/run.sh                 # interactive serial
./scripts/test_boot.sh 10        # 10× automated boot
./scripts/test_panic.sh          # controlled panic evidence
```

QEMU is resolved via `scripts/env.sh` (user-local bottle extract under
`~/Veltrix-Native-tools`, or UTM firmware paths). No system Homebrew required.

## Layout

| Path | Role |
|------|------|
| `kernel/` | UEFI entry, Hello World, boot breadcrumbs |
| `crates/uart` | PL011 MMIO driver |
| `crates/hal` | Platform trait + exception frame stub |
| `asm/` | Future EL1 / vector notes |
| `esp/` | FAT ESP with `EFI/BOOT/BOOTAA64.EFI` |
| `scripts/` | build / run / test |
| `reports/` | Real serial evidence (not forged) |
| `docs/` | Architecture + toolchain |

## Safety

This project does **not** flash or alter the host Mac boot chain, MedCore, or
Veltrix-Bridge. All boots are QEMU-only.
