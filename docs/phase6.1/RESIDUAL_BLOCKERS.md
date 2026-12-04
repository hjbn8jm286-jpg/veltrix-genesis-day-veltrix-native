# VELTRIX Phase 6.1 — Residual Blockers & Phase 7 Prerequisites

- **Date**: 2026-12-04
- **Rule**: No unverified capability is marked complete; all blockers remain explicitly tracked.

---

## 1. Cryptographic & Protocol Blockers

1. **`MLS E2EE` on VOS EL0 (`UNAVAILABLE / E_NOSYS`)**
   - **Root Cause**: `openmls 0.10.0-rc.1` depends unconditionally on `std`, `rayon ^1.12.0`, `std::io` (49 refs), `std::time::SystemTime` (82 refs), and compiles to `4.0 MiB` (`>6x` VOS 640 KiB ELF cap).
   - **Required for Phase 7**: Trusted UTC wall-clock syscall (or authenticated NTS/RTC sync) for RFC 9420 `Lifetime` verification + atomic transactional VFS commits (`svc_vfs`) for crash-safe ratchet trees + `mls-rs` (`#![no_std]`) `/bin/svc_mls` integration + raised/paged ELF cap.
   - **Invariant Preserved**: No static shared keys, no stripped lifetime checks.

2. **`PULSE-SOAK-001` Historical Federation Defect (`OPEN`)**
   - **Status**: `OPEN (mitigated; NOT auto-closed)`.
   - **Next Step**: Dedicated >=60-minute standalone `veltrix-federation` Pulse soak proving zero single-message exception regressions under sustained broker churn before any closure review.

3. **Production Security / Audit Gaps**
   - `hardware_hsm = false` on both VOS (`svc_federation` `/data/fed/*` software key sealing) and Federation `Sovereign`/`Treaty`.
   - `independent_audit = "not_performed"`, `production_clearance = false`.
   - **macOS LibreSSL 2.8.3 Edge Proxy**: Host Python `ssl` lacks TLS 1.3 and Ed25519 X.509; VOS `svc_federation` uses `tls13_gateway` (`rustls` TLS 1.3) -> loopback `edge_http_port` (`127.0.0.1` only). Production Linux/OpenSSL 3.x deployments should terminate TLS 1.3 directly in the gateway or verified reverse proxy without HTTP fallback.

---

## 2. Environment & Infrastructure Blockers Observed at Handoff

4. **macOS iCloud `SF_DATALESS` Dehydration in Shared `.git` Directories (`~/Documents/ChatGPT/`)**
   - **Observed Symptom**: Host disk `/System/Volumes/Data` reached ~98% (`18 GiB` free). Around 15:56–15:58, macOS `Optimize Mac Storage` evicted files inside `/Users/dangzihao/Documents/ChatGPT/Veltrix-Native/.git/` (1,010 objects + `Veltrix-Native-phase61/index`) and `/Users/dangzihao/Documents/ChatGPT/veltrix-federation/.git/` (62 objects + `.git/config` + `.git/HEAD`) to `SF_DATALESS`.
   - **Kernel/FileProvider Error**: `fileproviderd`/`bird` returns `BRInternalErrorDomain Code=15 ("unreachable: asset has a missing url ((null))")` -> `ETIMEDOUT` (`errno 60`) / `fatal: mmap failed: Operation timed out` when Git accesses those shared `.git` dirs.
   - **Impact**:
     - Working trees in `/Users/dangzihao/Veltrix-Phase61/{Veltrix-Native-phase61,veltrix-federation-phase61}` are **100% local and intact (`0` dataless files)**.
     - Tasks 2–6 commits are already recorded (`Veltrix-Native` `dda92d7`..`0377938`; `veltrix-federation` `d8411a9`..`4c084e3`).
     - **Task 7 & Task 8 changes** (including `scripts/test_phase61_soak.py`, `treaty/veltrix_treaty/transport.py` SSRF fix, `core/veltrix_federation_core/server.py` `assert` fix, evidence logs, and Phase 6.1 final reports) remain **saved cleanly on local disk but uncommitted** because we refused to destructively alter shared `.git` metadata used by other agent worktrees.
   - **Remediation Required**: Free host SSD space outside project repos, exclude/move Git `.git` repositories out of iCloud `~/Documents` (or resolve iCloud quota/re-hydration), then commit the clean Task 7/8 deltas on `phase6.1-vos-fusion`.

5. **Aikido MCP Scanner Cache Purge (`ENOENT`)**
   - **Observed Symptom**: First scan (`veltrix-federation` 9 files) ran `Opengrep` + `Gitleaks` cleanly and surfaced `AIK_python_B310` & `AIK_python_B101` (both subsequently fixed and verified with `103/103 OK`). At ~15:58, macOS `cachedelete` purged `~/Library/Caches/aikido-mcp/` and `~/.npm/_npx/be8b6532c15b14ba/`, causing the `Veltrix-Native` 23-file scan and `veltrix-federation` 4-file post-fix re-scan to fail with `ENOENT`.
   - **Remediation Required**: Run `/aikido:setup` and re-run `aikido_scan_paths` on both repos' Phase 6.1 files after freeing disk space.

6. **Virtual Hardware vs Physical ARM64**
   - All VOS execution in Phase 6.1 ran on **QEMU `aarch64` HVF** (`virt` machine), not bare-metal ARM64 hardware. Physical NIC/flash/TRNG validation remains Phase 7+ work.
