# VELTRIX Phase 6.1 — Performance & 30-Minute Stability Soak Report

- **Date**: 2026-12-04
- **Test Harness**: `scripts/test_phase61_soak.py` (with QEMU `aarch64-unknown-uefi --features interactive`, HVF)
- **Evidence Artifacts**:
  - `docs/phase6.1/evidence/phase61_30m_soak_report.json`
  - `docs/phase6.1/evidence/phase61_30m_soak_summary.txt`
  - `docs/phase6.1/evidence/phase61_30m_soak_checkpoints.log`
  - `docs/phase6.1/evidence/phase61_30m_soak_vm1_serial.log` & `phase61_30m_soak_vm2_serial.log`

---

## 1. Execution Summary

- **Requested Duration**: `1,830 s` (30.5 min)
- **Measured Soak Duration**: **`1,830.23 s`** (`1,851.02 s` total wall-clock including cold reboot & post-soak revocation probes)
- **Continuous Cycles Completed**: **`594` cycles**, **`0` unexpected failures**, `ok = true`
- **Fault Injections Exercised During Soak**:
  - Periodic `tls13_gateway` termination -> `QUEUED_OFFLINE` -> gateway restart -> `vmail fed flush` (**29 offline messages flushed, 0 lost**)
  - Periodic `u_fed_agent` non-V-Mail scoped capability tests (**14 scoped sends + 154 auth denies**)
  - Periodic duplicate-delivery checks (**59 dedup checks OK**)
  - Mid-soak `nats-server -js` kill & restart at `t=916 s` (**`nats_restart_ok = true`**)
  - Cold VM reboot (`VM1` shutdown -> `VM2` boot on same persistent `data.img`) + `vmail fed reauth` (**`cold_reboot_reauth_ok = true`**, `restarts = 1`)
  - Post-soak Treaty termination (`403 -> E_PERM`) and Identity revocation (`403 -> E_PERM`)

---

## 2. End-to-End Message Reconciliation (`reconciliation_ok = true`)

| Metric | Count | Status |
|---|---|---|
| VOS Online Sends (`vmail fed send`) | `594` | Reconciled |
| VOS Offline Flushed (`vmail fed flush`) | `29` | Reconciled |
| VOS Agent Scoped Sends (`u_fed_agent`) | `14` | Reconciled |
| **Total VOS -> Bob Sent** (`vos_total_sent`) | **`637`** | `svc_fed_outbox_sent = 637`, `outbox_pending = 0` |
| **Bob Received / HPKE Decrypted / Pulse ACKed** | **`637 / 637 / 637`** | **100% Exact Match** |
| **Bob -> VOS Replies Sent** (`bob_replies_sent`) | **`594`** | `vos_hpke_open_ok = 594`, `vos_hpke_open_fail = 0` |
| Deduplication Checks (`dedup_checks_ok`) | `59` | 0 duplicates accepted |
| Unauthorized Access Rejections | `61` (harness) / `154` (`svc_fed_auth_denies`) | Fail-closed |

---

## 3. End-to-End Latency (`TLS 1.3 + HPKE + Treaty HTTPS + NATS + Vault Sidecar`)

| Direction | Sample Count | P50 (ms) | P95 (ms) | P99 (ms) | Max (ms) |
|---|---|---|---|---|---|
| **VOS -> Federation -> Bob (`vos_to_bob`)** | `594` | **`423.47`** | **`487.23`** | **`701.68`** | `986.03` |
| **Bob -> Federation -> VOS (`bob_to_vos`)** | `594` | **`322.80`** | **`374.92`** | **`452.38`** | `693.29` |
| **Combined Bidirectional** | `1,188` | **`388.14`** | **`473.97`** | **`542.31`** | `986.03` |

*Note*: Latencies include QEMU SLIRP user-mode NAT, `svc_net` polling, Rust `tls13_gateway` TLS 1.3 handshake/framing, dual-node Python `ThreadingHTTPServer`, SQLite WAL commits, NATS JetStream persistence, and `vault-sidecar` IPC.

---

## 4. Resource Leak & Stability Telemetry

| Resource | Start / Pre-Soak | End / Post-Soak | Delta / Leak |
|---|---|---|---|
| **VOS PMM Free Pages** | `128,296` / `130,816` | `128,296` / `130,816` | **`0` pages** (`pmm_leak = false`) |
| **VOS Kernel SHM Objects / Pages** | `0` objects / `0` pages | `0` objects / `0` pages | **`0`** (`shm_leak = false`) |
| **`svc_federation` SHM Maps / Unmaps** | — | `1411` maps / `1410` unmaps (the +1 is the active `STATS` IPC SHM being read) | **`0` unmap deficit** |
| **VOS Kernel Sockets / Waiters** | `0` / `0` | `0` / `0` | **`0`** (`sock_leak = false`) |
| **Host Open FDs (`fed_python`)** | `86` | `86` | **`0`** (`host_fd_delta_py = 0`) |
| **Host Open FDs (`tls13_gateway`)** | `7` | `7` | **`0`** (`host_fd_delta_gw = 0`) |
| **Host Open FDs (`vault_sidecar` / `nats`)** | `7` / `13` | `7` / `13` | **`0` / `0`** |
| **Host RSS (`tls13_gateway` / `vault_sidecar` / `nats`)** | `2,048 / 2,448 / 18,896 KiB` | `2,784 / 2,800 / 18,784 KiB` | Flat across 30.5 min |

*(Host RSS of `fed_python` stayed bounded `44,464 -> 52,752 KiB` across 29 checkpoints / 1,200+ HTTP requests; `qemu` RSS dropped `749,840 -> 310,640 KiB` after cold reboot.)*

---

## 5. Historical Defect Tracking: `PULSE-SOAK-001`

- **Status**: **`OPEN (mitigated; NOT auto-closed)`**
- **Policy**: Per Phase 6.1 non-auto-close rule, a clean 30.5-minute VOS integration soak does **not** close Federation's historical `PULSE-SOAK-001` (`fail=7523` under prior Federation 30m soak, unproven single-message exception class, no dedicated 60m pure-Pulse soak re-verification).
