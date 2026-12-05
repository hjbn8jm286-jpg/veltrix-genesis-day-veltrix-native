# VELTRIX OS 0.3.0 — HORIZON SMP Independent Audit

- **Date**: 2026-12-04
- **Branch**: `horizon-0.3.0` (baseline `v0.2.0-genesis-day-preview`, commit `5365c0004b669696c9b72ffbcb8c16b4c996bff5`)
- **Audit Verdict**: **UP (`active_cores = 1`, `smp_enabled = 0`)** — Honest single-core symmetric status; secondary cores remain parked until Horizon drivers and locks are audited for full SMP concurrency.

## 1. Current Hardware & Kernel Execution State
- QEMU launches with `-machine virt,gic-version=3`, `-cpu host`, and optionally `-smp 2`, but UEFI exits boot services on **CPU0 only** and `horizon-0.3.0` does **not** issue PSCI `CPU_ON` to bring up CPU1..N.
- `SYS_SYSINFO(SYSINFO_KERNEL_STATS)` (`crates/abi/src/lib.rs`, `crates/nexus/src/lib.rs`) explicitly reports:
  - `active_cores = 1`
  - `smp_enabled = 0`
- System Monitor, V-Shell (`mem` / `uname`), and Horizon tests display `UP (1 core active)` and never claim mature multi-core SMP.

## 2. Historical `remotes/origin/smp-experimental` Reference Audit
- Branch `remotes/origin/smp-experimental` (`a531257`, `abd660e`, `82196b9`, `c0a53cb`) experimented with bringing up CPU1 via PSCI `CPU_ON` on an earlier `pulse`/minimal kernel snapshot (`17463` cycles reported on that prototype).
- However, Horizon 0.3.0 introduces and runs substantial kernel subsystems that are **not yet proven race-free under multi-core EL1 preemption/parallelism**:
  1. `crates/virtio` (`virtio-blk`, `virtio-net`, `virtio-input`, `virtio-rng`, `virtio-sound`): queue descriptors, `idx` rings, and IRQ bottom-halves currently rely on uniprocessor `DAIF.I` masking (`irq_save`/`irq_restore`) rather than ticket/spinlocks safe across multiple physical CPUs.
  2. `crates/nexus` (`NEXUS` global state, `CSpace`, `Endpoint`, `PendingReply`, `ShmObj`): guarded by `irq_save`/`irq_restore` only; under SMP, two CPUs disabling local IRQs can enter `NEXUS` simultaneously and corrupt queues/generation counters unless protected by a cross-CPU `SpinLock` + IRQ guard.
  3. `crates/sched` (`PROCS`, `THREADS`, ready queues, `activate_ttbr0`): global scheduler state is IRQ-guarded only, and ASID allocation / TLB shootdown across per-CPU runqueues requires IPI rescheduling (`SGI`) and per-CPU `current_tid` storage (`TPIDR_EL1`).
  4. `crates/heap`: `KernelHeap` currently uses `irq_save`/`irq_restore`; upgrading to SMP requires an `IrqSpinLock` around slab freelists.

## 3. Requirements to Graduate from UP to Mature SMP (Future Milestone)
1. Replace `irq_save`-only critical sections in `KernelHeap`, `PhysAllocator`, `sched`, `nexus`, and every `virtio` driver with cross-CPU `IrqSpinLock` (`LDXR`/`STXR` or `LDADDAL` LSE atomics with memory barriers).
2. Store per-CPU kernel context in `TPIDR_EL1` (`cpu_id`, `current_tid`, `preempt_count`, per-CPU idle thread) and implement GICv3 SGI IPIs for cross-core wakeups and TLB shootdowns.
3. Verify lock ordering (`sched` <-> `nexus` <-> `vmm` <-> `heap` <-> `pmm`) via multi-core lockdep/stress testing for >= 1 hour under `-smp 2` and `-smp 4`.
