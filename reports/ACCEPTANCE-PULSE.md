# Veltrix Kernel Pulse 0.0.2 — Acceptance

**RESULT: PASS** (real QEMU serial evidence; not forged)

Genesis 0.0.1 remains tagged `v0.0.1-genesis` and buildable via
`cargo build --release -p veltrix-kernel --target aarch64-unknown-uefi --no-default-features --features genesis`.

## Criteria

| Check | Status | Evidence |
|-------|--------|----------|
| ARM64 exception vectors (SYNC/IRQ/FIQ/SError) | PASS | `[exc] VBAR_EL1`, BRK `ec=60` |
| GICv3 + timer PPI 27 | PASS | `[gic]`, `TIMER_ALIVE fires=` growth |
| ARM Generic Timer + uptime | PASS | `[diag] uptime_ms=` / `ticks=` |
| Physical page alloc/free + double-free + exhaustion | PASS | drained=129519 |
| VMM/MMU identity map + data abort | PASS | `[vmm] MMU on`, `ec=37` |
| Kernel heap alloc/free | PASS | `[test] PASS heap` |
| Live diagnostics from real counters | PASS | `[diag] live ... timer_irq=` |
| ≥10 independent boots | PASS | `reports/pulse-boot-summary-20261129-175607.txt` |
| ≥1h timer stability | PASS | `reports/pulse-stability-summary-20261129-190313.txt` (`last_fires=320500`) |
| Bridge / MedCore / host flash untouched | PASS | QEMU-only; Veltrix-Native only |

## 10× Pulse boots

```
pass=10 fail=0 total=10
RESULT=PASS
```

## 1h stability

```
duration_sec=3600
READY at t=7s
first_fires=1 last_fires=320500
RESULT=PASS
```

Timer IRQs continued for the full hour under QEMU `virt,gic-version=3` + HVF.

## Serial excerpt

```
[vmm] MMU on
[test] PASS exception BRK
[test] PASS pmm exhaustion drained=129519
[test] PASS vmm data abort
[test] PASS heap alloc/free
[pulse] PULSE_READY
[pulse] TIMER_ALIVE fires=1
[pulse] TIMER_ALIVE fires=100
```

## Toolchain / image

- qemu-system-aarch64 11.1.3 (`-machine virt,gic-version=3 -accel hvf`)
- edk2-aarch64-code.fd
- rustc target `aarch64-unknown-uefi`
- Boot image: `esp/EFI/BOOT/BOOTAA64.EFI` (PE32+ AArch64)
