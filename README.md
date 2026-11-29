# Veltrix Kernel — Pulse 0.0.2

Independent **ARM64 UEFI → EL1** microkernel. Not Linux, not BSD — Veltrix-owned
kernel image under QEMU with real exceptions, GICv3, Generic Timer, PMM, MMU, and heap.

Genesis **0.0.1** remains available: `cargo build ... --no-default-features --features genesis`
and git tag `v0.0.1-genesis`.

## Milestone (Pulse)

- Target: `aarch64-unknown-uefi`
- Machine: QEMU `virt,gic-version=3` + EDK2
- ExitBootServices → EL1 vectors / GICv3 / CNTV / identity MMU
- Serial markers: `PULSE_READY`, `TIMER_ALIVE`

## Quick start

```bash
./scripts/build.sh
./scripts/run.sh                      # interactive serial
./scripts/test_pulse.sh 10            # 10× Pulse boots
./scripts/test_pulse_stability.sh     # ≥1h timer stability (default 3600s)
./scripts/test_boot.sh 10             # Hello needle (Genesis-compatible)
```

QEMU via `scripts/env.sh` (`~/Veltrix-Native-tools` bottle). QEMU-only — no host flash.

## Layout

| Path | Role |
|------|------|
| `kernel/` | UEFI entry → Pulse takeover |
| `crates/exception` | VBAR_EL1 vectors + trap frame |
| `crates/gic` | GICv3 distributor/redistributor/ICC |
| `crates/timer` | ARM Generic Timer (CNTV) |
| `crates/pmm` | Physical page bitmap allocator |
| `crates/vmm` | TTBR0 identity map + fault probe |
| `crates/heap` | Kernel bump/freelist heap |
| `crates/diag` | Live counters |
| `esp/` | FAT ESP `BOOTAA64.EFI` |
| `reports/` | Real serial evidence |

## Safety

Does **not** flash the host Mac, MedCore, or Veltrix-Bridge.
