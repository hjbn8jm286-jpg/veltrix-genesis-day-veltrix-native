# Veltrix Native — Foundation 0.0.5 Security Merge & Deep Audit Report

- **Target Branch**: `foundation-0.0.5`
- **Mandatory Security Baseline Merged**: `8e728ae` (`v0.0.4.1-nexus-hardened`, `nexus-0.0.4-hardening`)
- **Verification Environment**: QEMU 11.1.3 ARM64 (`virt`, GICv3, HVF, 512 MiB RAM, EDK2 UEFI) — **virtual hardware test environment, NOT physical bare-metal acceptance**.

---

## 1. Security Baseline Merge (`8e728ae` -> `foundation-0.0.5`)

`git merge-base --is-ancestor 8e728ae HEAD` verified (`exit 0`). Every security fix and original regression test from `v0.0.4.1-nexus-hardened` was preserved during conflict resolution across `crates/nexus`, `crates/vmm`, `crates/elf`, `crates/sched`, and `userspace/`:

| ID | Original Defect (`8e728ae`) | Preservation Status | Verified Regression Test |
|---|---|---|---|
| `NEXUS-BUG-001` | Dead/reaped server endpoint reuse & caller unblock race | Preserved + extended to `u64` non-wrapping gen | `u_nexus_recovery`, `u_sec_hardening` (`E_PIPE`) |
| `NEXUS-BUG-002` | Unprivileged service registration / capability escalation | Preserved (`RIGHT_SVC_REGISTER`, `RIGHT_SVC_LOOKUP`) | `u_nexus_unpriv` (`ALL_PASS`) |
| `NEXUS-BUG-003` | Malicious service kernel-memory write mid-IPC fault recovery | Preserved (`u_nexus_recovery` + `svc_faulty_2` `ec=36`) | `service_recovery_and_kernel_write_isolation` |
| `LIFE-BUG-001` | EL0 syscall bad-pointer validation (kernel/MMIO/null/cross-page) | Preserved + unified into VMM `is_user_range_*` | `u_fault_badptr`, `u_sec_hardening` |
| `LIFE-BUG-002` | User address space W^X, segment overlap, PMM/page-table zero-leak teardown | Preserved + 50,000-input host ELF fuzz suite | `elf_validation`, `post_fault_health_zero_leak`, `cargo test -p veltrix-elf` |

---

## 2. Deep Audit Checklist (Foundation 0.0.5 + V-SHM)

### 2.1 Generation Counter Overflow Policy (`crates/nexus/src/lib.rs`)
- **Finding**: Earlier `u32` wrapping generation counters (`wrapping_add(1)`) could theoretically wrap back to a still-referenced generation in long-lived systems.
- **Fix**: Upgraded `Endpoint.gen`, `PendingReply.gen`, `ShmObj.gen`, `ServiceEntry.gen`, and `KernelObject` generation tags to **64-bit monotonic non-wrapping `u64`** allocated via `alloc_gen() -> Option<u64>`, which explicitly refuses allocation (`None` / `E_NOMEM`) rather than wrapping at `u64::MAX`.

### 2.2 Capability Handle Reuse & Transfer Validation (`crates/nexus/src/lib.rs`)
- **Audit**: Every capability slot carries `(object_id, gen, rights)`. Closing a slot clears the entry; reallocating an endpoint/SHM object assigns a strictly larger 64-bit `gen`, making stale handles permanently unresolvable (`E_BADCAP`).
- **Fix**: Hardened `extract_transfer_cap` so IPC capability transfer:
  1. Explicitly **rejects transferring `ReplyCap`** (prevents reply-capability smuggling across processes).
  2. Explicitly **rejects transferring dead or generation-mismatched `Endpoint` or `Shm` capabilities** before queueing a message.
- **Verified**: `u_sec_hardening` (`handle_reuse`, `queue_exhaust`, `reply_once`, `cross_page`, `epipe` -> `ALL_PASS`, `leaked=0`).

### 2.3 `ReplyCap` Lifecycle & Dead-Caller / Dead-Server Cleanup (`crates/nexus/src/lib.rs`)
- **Audit**: Each `ReplyCap` is strictly single-use: `sys_ipc_reply` atomically consumes and invalidates the `PendingReply` slot and removes the `ReplyCap` from the server's capability table. A second reply returns `E_BADCAP` (`[sec:peer] PASS reply_cap_double_use_rejected`).
- **Fix**: In `on_process_terminate(dead_pid)`, when reclaiming an in-flight `PendingReply` whose `caller_pid == dead_pid`, any `transferred` V-SHM handle reference attached to that pending message is now also decremented and reclaimed if unreferenced, closing a subtle crash-induced SHM reference leak.

### 2.4 PID / TID Reuse & Collision Avoidance (`crates/sched/src/lib.rs`)
- **Audit**: `alloc_pid()` and `alloc_tid()` wrap safely back to `1` (never `0`, reserved for kernel) and scan all live `Process` / `Thread` slots to guarantee zero collisions with any active process or thread.

### 2.5 User Buffer Permission & Cross-Page Verification (`crates/vmm/src/lib.rs`, `crates/nexus/src/lib.rs`)
- **Audit**: Unified user-pointer validation into `AddressSpace::is_user_range_readable(va, len)` and `AddressSpace::is_user_range_writable(va, len)`, checking overflow, user VA bounds, and every spanned 4 KiB L3 page-table entry (`PTE_VALID`, `PTE_AP_EL0`, and writable `AP` bit for writes).
- **Enforced across**: `sys_ipc_recv`, `sys_ipc_call`, `sys_blk_io`, `sys_console_read`, `sys_net_info`, `sys_net_tx`, `sys_net_rx`.

### 2.6 V-SHM Permission Isolation, Reference Counting & Address Space Teardown (`crates/nexus/src/lib.rs`, `crates/vmm/src/lib.rs`)
- **Permission Isolation**: Mapping a RO-only V-SHM capability (`RIGHT_SHM_MAP_RO` without `RIGHT_SHM_MAP_RW`) maps pages with `PageFlags::USER_RO` (`AP=EL0_RO`, `UXN=1`, `PXN=1`). Verified live in `u_shm_server` (`[exc] EL0_FAULT ec=36 far=0x20000000` -> `FAULT_ISOLATED`).
- **Reference Counting**: Each `ShmObj` tracks both `handle_refs` (capability table entries + in-flight IPC transfers) and `map_refs` (active EL0 page-table mappings). Physical backing pages are freed back to `PhysAllocator` **only** when `handle_refs == 0 && map_refs == 0`.
- **Address Space Destruction**: When a process exits or faults, `AddressSpace::destroy()` unmaps and frees only `owned` user pages (never prematurely freeing shared SHM pages) while `on_process_terminate` unmaps all process SHM regions (`map_refs -= 1`) and closes all capability slots (`handle_refs -= 1`), triggering deterministic physical page reclamation once the last peer releases its reference (`[foundation] PASS f05_vshm created=7 reclaimed=7 leaked=0`).

---

## 3. Real Kernel Bugs Discovered & Fixed During Integration & Soak Testing

1. **`AddressSpace::destroy()` Unconditional `TTBR0_EL1` Clobber (`crates/vmm/src/lib.rs`)**:
   - *Symptom*: When EL0 `v_init` invoked `SYS_PROC_WAIT` -> `reap_dead()` -> destroyed a dead child's `AddressSpace`, `destroy()` unconditionally executed `activate_ttbr0(kernel_ttbr0())`, causing `v_init` to fault with `EL0_FAULT ec=32` upon `eret`.
   - *Fix*: Read current `ttbr0_el1` and switch to `kernel_ttbr0()` **only** when `cur_ttbr0 == self.ttbr0()`.
2. **UEFI Stack Overflow in `nexus::init()` (`crates/nexus/src/lib.rs`)**:
   - *Symptom*: Widening generation counters to `u64` grew `NexusState` to ~72 KiB; `*addr_of_mut!(NEXUS) = NexusState::new()` placed a 72 KiB stack temporary on `kernel_takeover()`'s UEFI boot stack (128 KiB limit).
   - *Fix*: Rewrote `nexus::init()` as `#[inline(never)]` mutating `NEXUS` strictly in-place.
3. **Scheduler Idle-Wake `TTBR0_EL1` Restore Miss (`crates/sched/src/lib.rs`)**:
   - *Symptom*: When an EL0 process slept while all other threads were blocked/sleeping, `schedule_locked()` switched to `kernel_ttbr0()` before `wfi`. If the same thread woke alone (`next_slot == old_slot`), the fast-return path skipped restoring its `TTBR0_EL1`, triggering `EL0_FAULT ec=32`.
   - *Fix*: Restore `activate_ttbr0(s.procs[pslot].ttbr0())` in the `next_slot == old_slot` path.
4. **ARM Generic Timer `monotonic_ns()` 768-Second `u64` Saturation (`crates/timer/src/lib.rs`)**:
   - *Symptom*: Discovered during the live 1-hour Foundation stability soak: `cnt.saturating_mul(1_000_000_000) / f` saturated at `u64::MAX / 24e9 = 768.6s` on QEMU's 24 MHz virtual timer, freezing `uptime_s` at `768`.
   - *Fix*: Replaced with overflow-free `(cnt / f) * 1e9 + ((cnt % f) * 1e9) / f` split arithmetic (accurate and non-overflowing for >584 years).
