# Veltrix Kernel Genesis 0.0.1 — Acceptance

**RESULT: PASS** (real QEMU serial evidence; not forged)

## Criteria

| Check | Status | Evidence |
|-------|--------|----------|
| Independent ARM64 UEFI EFI builds | PASS | `esp/EFI/BOOT/BOOTAA64.EFI` (PE32+ Aarch64) |
| QEMU virt + EDK2 boot | PASS | `scripts/test_boot.sh` |
| Serial Hello World | PASS | `reports/evidence-serial-hello.txt` |
| UART + HAL breadcrumbs | PASS | `[boot] UART online` / `HAL early_init` |
| Exception frame selftest linked | PASS | `[exc-selftest]` lines |
| Controlled panic path | PASS | `reports/evidence-serial-panic.txt` |
| 10× automated boot | PASS | `reports/evidence-boot-10x-summary.txt` |
| No host Mac / Bridge flash | PASS | QEMU-only tooling |

## 10× summary (verbatim)

```
Veltrix Kernel Genesis boot test
date=2026-11-29T08:38:26Z
qemu=/Users/dangzihao/Veltrix-Native-tools/cellar/qemu/11.1.3/bin/qemu-system-aarch64
efi=/Users/dangzihao/Documents/ChatGPT/Veltrix-Native/third_party/edk2-aarch64-code.fd
needle=Hello, World. I am Veltrix.
timeout_sec=45
rounds=10
---
PASS round=1
PASS round=2
PASS round=3
PASS round=4
PASS round=5
PASS round=6
PASS round=7
PASS round=8
PASS round=9
PASS round=10
---
pass=10 fail=0 total=10
RESULT=PASS
```

## Hello excerpt (verbatim)

```
[2J[01;01H[=3h[2J[01;01H[0m[35m[40m[0m[37m[40mBdsDxe: failed to load Boot0001 "UEFI Misc Device" from VenHw(93E34C7E-B50E-11DF-9223-2443DFD72085,00): Not Found
BdsDxe: loading Boot0002 "UEFI Misc Device 2" from PciRoot(0x0)/Pci(0x2,0x0)
BdsDxe: starting Boot0002 "UEFI Misc Device 2" from PciRoot(0x0)/Pci(0x2,0x0)
========================================
 Veltrix Kernel 0.0.1 (Genesis)
 Arch: aarch64 | Boot: UEFI | Design: microkernel
========================================
Hello, World. I am Veltrix.
========================================

 Veltrix Kernel 0.0.1 (Genesis)

 Arch: aarch64 | Boot: UEFI | Design: microkernel

========================================

Hello, World. I am Veltrix.

[boot] UART online

[boot] panic handler armed

[boot] HAL early_init complete

[boot] Genesis milestone: independent start OK
```

## Panic excerpt (verbatim)

```
 Veltrix Kernel 0.0.1 (Genesis)
Hello, World. I am Veltrix.
 Veltrix Kernel 0.0.1 (Genesis)
Hello, World. I am Veltrix.
[boot] panic handler armed
[boot] Genesis milestone: independent start OK
[panic-test] triggering controlled panic
[PANIC]: panicked at kernel/src/main.rs:54:9:
veltrix genesis controlled panic
```

## Toolchain

- qemu-system-aarch64 11.1.3 (Homebrew bottle, relocated + ad-hoc signed)
- edk2-aarch64-code.fd (third_party / UTM)
- rustc stable, target aarch64-unknown-uefi
