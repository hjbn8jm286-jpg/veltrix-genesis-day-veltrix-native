# Veltrix Native — Audit & Hardening Report (v0.0.4.1)

**Date:** 2026-12-03  
**Repository:** `/Users/dangzihao/Documents/ChatGPT/Veltrix-Native`  
**Branch:** `nexus-0.0.4-hardening` (branched from `v0.0.4-nexus` / `e5127bd` via isolated worktree; existing stable tags `v0.0.1-genesis`, `v0.0.2-pulse`, `v0.0.3-life`, `v0.0.4-nexus` and in-progress `foundation-0.0.5` working tree remain untouched)

## 1. Existing Milestone Audit Results

| Version | Tag | Commit | Verified Status |
|---|---|---|---|
| Genesis 0.0.1 | `v0.0.1-genesis` | `c3e612e` | PASS — `genesis` feature compiles cleanly; 10× boot & controlled panic evidence verified in `docs/ACCEPTANCE.md` |
| Pulse 0.0.2 | `v0.0.2-pulse` | `bf94927` | PASS — `pulse` feature compiles cleanly; 10× boot & 3600s stability (`last_fires=320500`) verified in `docs/ACCEPTANCE-PULSE.md` |
| Life 0.0.3 | `v0.0.3-life` | `5b40c48` | PASS — all 12 Life requirements verified on real QEMU aarch64 virt + HVF (11/11 on-target checks, 0 PMM leaks, real EL0/EL1 hardware page-table isolation, real ELF64 binaries) |
| Nexus 0.0.4 | `v0.0.4-nexus` | `e5127bd` | PASS (clean archive 3/3 independent QEMU+HVF boots passed), **with 5 real security/robustness defects identified during code audit and fixed below** |

## 2. Real Defects Found & Fixed in Hardening Pass

1. **NEXUS-BUG-001 (P0 — Capability ABA / Stale Endpoint Handle Reuse)**
   - **Root cause:** `KernelObject::Endpoint(usize)` carried only a slot index with no generation counter. After an endpoint owner exited/crashed (`on_process_terminate` freed the slot), a subsequent `SYS_EP_CREATE` reused the same slot index, allowing a surviving process holding a stale handle to silently send to the brand-new endpoint.
   - **Fix (`crates/nexus/src/lib.rs`):** Added monotonic `gen: u32` to `Endpoint`, `KernelObject::Endpoint { id: usize, gen: u32 }`, and `ServiceEntry { ep_id, ep_gen, .. }`. Every endpoint syscall (`sys_ipc_send`, `sys_ipc_recv`, `sys_ipc_call`, `sys_svc_register`, `sys_svc_lookup`) validates `ep.is_live_gen(ep_gen)` and returns `E_PIPE` on stale generation.
   - **Regression test (`userspace/apps/src/u_nexus_recovery.rs`):** After crashing `svc_faulty_2`, `u_nexus_recovery` allocates a fresh endpoint (reusing the freed slot with a new generation) and attempts `ipc_send(stale_faulty, ...)` — verified to return `E_PIPE`.

2. **NEXUS-BUG-002 (P1 — Invalid `out_ptr` / `reply_ptr` Message Loss & Caller Hang)**
   - **Root cause:** `sys_ipc_recv` popped a queued message and minted transferred/reply capabilities before validating `out_ptr`. A bad user pointer caused `E_FAULT` after queue mutation, dropping the message, leaking CSpace handles, and hanging synchronous callers permanently. Also `extract_transfer_cap` lacked an explicit guard against transferring `KernelObject::Reply`.
   - **Fix (`crates/vmm/src/lib.rs`, `crates/nexus/src/lib.rs`):** Added `AddressSpace::is_user_range_writable`; pre-validated `out_ptr` in `sys_ipc_recv` and `reply_ptr` in `sys_ipc_call` before mutating queues/CSpaces; explicitly denied transferring `KernelObject::Reply`.
   - **Regression test (`userspace/apps/src/u_nexus_unpriv.rs`):** Queues a probe message, invokes `SYS_IPC_RECV` with `0x0` and `0x4000_0000` and `SYS_IPC_CALL` with `reply_ptr=0x0` (all must return `E_FAULT`), then verifies the queued message is still intact on subsequent valid `ipc_recv`.

3. **NEXUS-BUG-003 (P2 — `PendingReply` & `wait_recv_tid` Leak on Dead Caller/Receiver)**
   - **Root cause:** `on_process_terminate` only cleaned up `PendingReply` slots where `server_pid == dead_pid`, leaking slots if a calling client died before consuming its reply, and did not clear `wait_recv_tid` if a waiting receiver belonging to `dead_pid` died on another process's endpoint.
   - **Fix (`crates/nexus/src/lib.rs`):** Tracked `caller_pid` on `PendingReply` and `wait_recv_pid` on `Endpoint`, reclaiming both in `on_process_terminate`.

4. **LIFE-BUG-001 (P1 — ELF64 Overlapping `PT_LOAD` Segments & Checked Page Rounding)**
   - **Root cause:** `parse_elf64` did not reject overlapping `PT_LOAD` page ranges and used unchecked `va_end_raw + 0xfff`.
   - **Fix (`crates/elf/src/lib.rs`):** Added `ElfError::OverlappingSegments`, checked page-rounding arithmetic, and rejected any overlapping `PT_LOAD` page ranges.
   - **Regression tests:** Added 3 new host unit tests (`rejects_overlapping_segments`, `rejects_entry_outside_exec_segment`, `rejects_filesz_gt_memsz`; 8/8 PASS) plus on-target `elf_validation` check in `kernel/src/life_tests.rs`.

5. **LIFE-BUG-002 (P1 — VMM `map_user_page` Silent Double-Map & Error-Path Double-Free)**
   - **Root cause:** `AddressSpace::map_user_page` tracked `pa` in `user_pages` before checking/writing the L3 PTE (causing a double-free if `alloc_and_map_user_page` freed `pa` on error and `destroy()` later ran) and silently overwrote already-valid L3 entries.
   - **Fix (`crates/vmm/src/lib.rs`):** Up-front capacity check, refuse already-valid L3 PTEs, and record `pa` in `user_pages` only after PTE write succeeds.

## 3. Verification Results (Real QEMU aarch64 virt + HVF, Zero Mocks)

- Host ELF unit tests (`cargo test -p veltrix-elf --target aarch64-apple-darwin`): **8/8 PASS**
- Full Nexus+Life+Pulse regression (`./scripts/test_nexus.sh 10`): **10/10 PASS** (all 28 markers verified per boot, 0 PMM leaks)
- Life regression (`./scripts/test_life.sh 3`): **3/3 PASS** (all 23 markers verified per boot)
- Note: Automated SAST (Aikido MCP) was unavailable in this session; manual security review of all modified crates was performed.

## 4. Known Scope / Remaining Work

- Single-core CPU0 only (SMP not yet implemented).
- Fixed kernel object tables (`MAX_PROCS=32`, `MAX_THREADS=64`, `MAX_ENDPOINTS=32`, `MAX_CAPS_PER_PROC=32`, `MAX_SERVICES=16`, inline 48-byte `IpcMsg`).
- In-memory embedded userspace ELF archive; VirtIO block / V-SHM / interactive shell are being developed on separate branch `foundation-0.0.5` (left completely untouched).
- Tested on QEMU `virt,gic-version=3` + macOS HVF; physical bare-metal ARM64 hardware not yet tested.
- Note: The 5 fixes in this branch should be cherry-picked / merged into `foundation-0.0.5` when the parallel `foundation-0.0.5` work completes.

## 5. Reproducible Build & Run Commands

```bash
cd /Users/dangzihao/Documents/ChatGPT/Veltrix-Native
# (checkout nexus-0.0.4-hardening or v0.0.4.1-nexus-hardened in a clean worktree)
cargo test -p veltrix-elf --target aarch64-apple-darwin
./scripts/build.sh
./scripts/test_nexus.sh 10
./scripts/test_life.sh 3
./scripts/run.sh
```
