# Veltrix Native — Foundation 0.0.5 Acceptance Report

- **Branch**: `foundation-0.0.5`
- **Mandatory Security Baseline Merged**: `8e728ae` (`v0.0.4.1-nexus-hardened`)
- **Verification Environment**: QEMU 11.1.3 ARM64 (`virt,gic-version=3`, `-accel hvf`, `-cpu host`, 512 MiB RAM, EDK2 UEFI, dual VirtIO-MMIO block devices) — **virtual hardware acceptance, NOT physical bare-metal acceptance**.

---

## 1. Functional Modules Delivered (F01 – F07)

| Module | Implementation | Verified Evidence |
|---|---|---|
| **F01 VirtIO Block** | `crates/virtio/src/lib.rs` (legacy v1 & modern v2 MMIO, DMA rings, GIC SPI IRQ, RO enforcement, OOB/overflow rejection, concurrent worker lock) | `[foundation] PASS f01_virtio_block rd=33 wr=34` |
| **F02 V-FS** | `userspace/apps/src/svc_vfs.rs` (`veltrix.vfs`, isolated EL0): read-only `VFS0` boot disk + writable `VFSW` data volume with CRC32 & dual superblocks | `[user:vfs] PASS bootfs_ro_read_seek_listdir bin_entries=14`, `nospc_at=62` |
| **F03 V-Loader** | `crates/elf/src/lib.rs` + `SYS_PROC_SPAWN_SHM`: dynamic ELF64 loading from disk without kernel rebuild, W^X & segment overlap/malicious ELF rejection | `PASS f03_no_kernel_rebuild` (`BOOTAA64.EFI` SHA-256 identical); 50,000-input host ELF fuzzing 11/11 PASS |
| **F04 V-Init** | `userspace/apps/src/v_init.rs` (`veltrix.init`): external service bring-up from `/bin/*` + bounded crash restart supervision (limit=3) | `[v_init] RESTART_CAPPED svc_crash_demo (limit=3 reached)`, `spawned=8 restarts=3 capped=1` |
| **F05 V-SHM** | `crates/nexus/src/lib.rs` (`SYS_SHM_CREATE/MAP/UNMAP`): capability-gated zero-copy shared memory, RW vs RO EL0 isolation, refcounted reclamation on exit/fault | `[user:shm] ALL_PASS 64KiB zero-copy + RO isolation + crash reclamation`, `created=7 reclaimed=7 leaked=0` |
| **F06 V-Shell** | `userspace/apps/src/v_shell.rs`: real EL0 interactive UART shell reading live kernel/V-FS/V-Init state | `[foundation] PASS f06_vshell_live_commands` |
| **F07 Persistent Storage** | `VFSW` writable volume with primary + backup superblocks & CRC32 validation | `PASS persist_boot1`, `PASS persist_boot2`, `PASS persist_superblock_recovery` |

---

## 2. Hardened Acceptance Test Matrix

| Criterion | Command / Artifact | Result |
|---|---|---|
| Historical build compatibility | `genesis`, `pulse`, `life`, `nexus`, `foundation`, `interactive`, `stability_1h` | **7 / 7 PASS** |
| Security baseline merge (`8e728ae`) | `git merge-base --is-ancestor 8e728ae HEAD` + 5 original defect regressions (`NEXUS-BUG-001..003`, `LIFE-BUG-001..002`) | **PASS** (see `docs/AUDIT-0.0.5-SECURITY.md`) |
| Deep security hardening suite | `u_sec_hardening` + `u_sec_peer` + `test_asid_wrap_tlb_consistency` + `test_uefi_stack_and_ownership_audit` | **PASS** (`leaked=0`, `asid wraps=1`) |
| Host ELF64 unit + fuzzing (50k inputs) | `cargo test -p veltrix-elf --target aarch64-apple-darwin` | **11 / 11 PASS** |
| 10x independent QEMU ARM64 full boot regression | `./scripts/test_foundation.sh 10` (`reports/foundation-boot-summary-20261203-110428.txt`) | **10 / 10 PASS** (31 markers/round, 0 leaked pages) |
| Cross-reboot persistence & corrupted superblock recovery | `persist_boot1` -> `persist_boot2` -> `persist_superblock_recovery` | **PASS** |
| External ELF hot-update without kernel rebuild | `f03_no_kernel_rebuild` (`BOOTAA64.EFI` SHA-256 unchanged `dbbdd873...`) | **PASS** |
| **1-Hour Continuous Stability Soak** | `reports/foundation-stability-1h.log` (`2026-12-03 10:34:24` – `11:34:47 CST`, **3,623.2 s** wall-clock) | **PASS** — `1,935` stress cycles, `295,191` timer IRQs, `57,344` blk reads, `1,511` blk writes, `7,239` IPC calls, `pmm_free=129259` constant, **`leaked=0`**, **`shm=0/0`**, **0 panics** |

---

## 3. Defects Uncovered & Resolved During Soak / Integration

1. **`crates/timer/src/lib.rs` (`monotonic_ns()` 768s saturation)**: Caught directly by the live 1-hour soak (`uptime_s` saturated at `768` due to `cnt.saturating_mul(1_000_000_000) / 24_000_000`). Fixed via overflow-free `sec + rem` split arithmetic (>584 years) and re-verified with 10/10 full regression (`reports/foundation-boot-summary-20261203-110428.txt`).
2. **`crates/sched/src/lib.rs` (idle-wake `next_slot == old_slot` TTBR0 restore)**: Fixed so waking the same EL0 thread after WFI idle always restores its user `TTBR0_EL1`.
3. **`crates/vmm/src/lib.rs` (`AddressSpace::destroy()` TTBR0 clobber)** & **`crates/nexus/src/lib.rs` (in-place `init()` avoiding UEFI 72 KiB stack frame)**: Documented in `docs/AUDIT-0.0.5-SECURITY.md`.

---

## 4. Resource Leak Audit Conclusion

- Every automated boot round (10/10) and the full 1-hour soak (`1,935` cycles) returned to exact baseline free page count (`leaked=0`) with `shm=0/0` live shared memory objects/pages.
- Zero unexplained memory, capability, endpoint, or process-slot leaks remain.
