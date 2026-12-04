# VTX Genesis 0.0.1 — Architecture, Audit & Acceptance Report

> **Version**: `0.0.1` (`VTX Genesis 0.0.1`)
> **Environment**: `VTX-TEST-ISOLATED` (`VTX_LIVE_MARKET_ENABLED = false`)
> **Base VOS Snapshot**: `Veltrix-Native` (`f91449f`, tag `vtx-genesis-0.0.1-base`)
> **Branch / Tag**: `vtx-genesis-0.0.1`
> **Compliance Boundary**: Strictly isolated test quota ledger only. Real funds, fiat/crypto symbols, and unauthorized third-party AI subscription quotas are blocked at both compile-time constants and runtime registration gates. **Live real-funds markets are strictly disabled (`live_market_enabled = false`) and forbidden without explicit authorization.**

---

## 1. Pre-Development System Audit (Step 1)

Before writing VTX code, the three existing Veltrix repositories were audited against their source code, interfaces, and live runtime state:

| Subsystem / Repo | Audited State | Key Findings |
| --- | --- | --- |
| **Veltrix Native (VOS)** (`/Users/dangzihao/Documents/ChatGPT/Veltrix-Native` @ `f91449f`) | Frozen base (`net-foundation-0.1-freeze`, Foundation 0.0.5 + Awakening 0.1.0 + V-Mail + Network Foundation 0.1.0 + CSPRNG) | ARM64 bare-metal microkernel with EL0/EL1 hardware isolation, capability IPC (`IpcMsg` 48B + V-SHM up to 64 KiB), `svc_vfs` (VFSW persistent `/data` volume with primary + backup superblock + owner-PID namespace ACL), `v_init` service supervisor (`MAX_MANAGED = 6`), `svc_log`, `v_shell`. 16 KiB EL0 user stack requires large service structures in `static mut` `.bss`. |
| **Veltrix Federation** (`/Users/dangzihao/Documents/ChatGPT/veltrix-federation` @ `1662d66`, branch `phase6-treaty`) | Offline (no NATS/daemons running); `test_sovereign.py` + `test_genesis.py` executed **25/25 PASS** | Provides node identity, treaty, and sovereign orchestration in Python; `test_identity.py` HTTP path expects local NATS on `127.0.0.1:4222` (offline). |
| **Veltrix Sovereign Treasury** (`sovereign/veltrix_sovereign/treasury.py`) | Python budget-cap prototype | Uses floating-point (`hard_limit: float`, `amount: float`); tracks simple `reserved`/`used` ceilings without integer double-entry postings, transfers, freeze/unfreeze, burn, idempotency cache, or SHA-256 hash-chained audit logs; marks `ai_token_budget` as `interface_reserved_phase9`. Not suitable as a core settlement ledger and left untouched. |

**Architectural Decision**: Build VTX as an independent `#![no_std]` + optional `std` Rust crate (`crates/vtx`, package `veltrix-vtx`) integrated natively into VOS as an isolated EL0 service (`/bin/svc_vtx`, service name `"veltrix.vtx"`), with full interactive CLI support on both VOS (`v_shell` `vtx ...`) and host (`vtx-cli`).

---

## 2. System Architecture

```text
+-----------------------------------------------------------------------------+
|  Interactive & Programmatic Clients                                         |
|  - VOS `v_shell` (`vtx status|login|account|asset|mint|balance|transfer|    |
|    freeze|unfreeze|consume|burn|verify|audit`)                              |
|  - VOS EL0 Acceptance & Concurrency Clients (`u_vtx_test`, `u_vtx_worker`)  |
|  - Host Runnable CLI & Interactive REPL (`vtx-cli --dir <path> ...`)        |
+-------------------------------------+---------------------------------------+
                                      | V-SHM RPC (`VtxIpcReq` / `VtxIpcResp`)
                                      v
+-----------------------------------------------------------------------------+
|  VOS Native Service: `/bin/svc_vtx` (EL0, registered as `"veltrix.vtx"`)    |
|  - Supervised by `v_init` (slot 4, bounded auto-restart on crash)           |
|  - Per-PID authenticated sessions with dead-PID reaping                     |
|  - Dual-slot A/B atomic snapshot persistence (`/data/vtx/snap_a.bin` &      |
|    `/data/vtx/snap_b.bin`) + `vfs_sync()`                                   |
|  - Exclusive `/data/vtx/*` namespace ACL enforced in `svc_vfs` via kernel   |
|    `SYS_SYSINFO` owner-PID verification                                     |
|  - Sanitized metadata-only audit events to `svc_log` (zero secrets logged)  |
+-------------------------------------+---------------------------------------+
                                      |
                                      v
+-----------------------------------------------------------------------------+
|  Core Rust Engine: `crates/vtx` (`veltrix-vtx` v0.0.1, `#![no_std]` core)   |
|  - `lib.rs`    : Integer types (`u64`/`u128`), roles, asset isolation gate, |
|                  SHA-256 identity fingerprints, HMAC-SHA256 auth verifiers  |
|  - `ledger.rs` : `VtxLedger` (.bss-friendly fixed tables), atomic double-   |
|                  entry postings, idempotency cache, conservation & audit    |
|                  chain verifiers                                            |
|  - `codec.rs`  : Compact `VTXS` binary snapshot (CRC32 + SHA-256) & `VTXW`  |
|                  WAL frame encoder/decoder with torn-tail recovery          |
|  - `store.rs`  : (`std`) Thread-safe `VtxEngine` (`Arc<Mutex<...>>`) with   |
|                  dual-slot A/B snapshots + append-only WAL crash recovery   |
+-----------------------------------------------------------------------------+
```

---

## 3. Core Accounting, Conservation & Integrity Guarantees

### 3.1 Strictly Integer Core Settlement (Zero Floats)
- Every balance (`available`, `frozen`), supply counter (`minted_supply`, `circulating_supply`, `consumed_supply`, `burned_supply`, `max_supply`), transaction posting, and reconciliation accumulator uses checked unsigned integers (`u64` / `u128`).
- `f32` / `f64` are completely banned in `crates/vtx/src/{lib,ledger,codec,store}.rs` and enforced continuously by the automated test `static_audit_zero_floating_point_in_core_settlement_sources`.

### 3.2 Double-Entry Journal & System Contra Accounts
Every state-mutating settlement operation produces a balanced `JournalTx` with `PostingSide::Debit` and `PostingSide::Credit` postings of equal integer amount (`u64`) using explicit system contra accounts:
- `SYS_ISSUANCE_ACCOUNT_ID` (`0xFFFF_FFFF_FFFF_0001`): Credited on `mint` against recipient wallet `available`.
- `SYS_CONSUMED_ACCOUNT_ID` (`0xFFFF_FFFF_FFFF_0002`): Debited on `consume` against holder wallet `available`.
- `SYS_BURNED_ACCOUNT_ID` (`0xFFFF_FFFF_FFFF_0003`): Debited on `burn` against holder wallet `available`.
- `transfer`: Debits sender `available`, credits recipient `available`.
- `freeze` / `unfreeze`: Moves exact integer quota between `available` and `frozen` buckets of the same wallet (`available + frozen` invariant preserved). Frozen balances cannot be transferred, consumed, or burned.

### 3.3 Supply Conservation Invariants (`verify_conservation`)
For every registered asset \(a\):
1. \(\sum_{w \in \text{wallets}(a)} (w.\text{available} + w.\text{frozen}) = a.\text{circulating\_supply}\) (computed in `u128` to prevent sum overflow)
2. \(a.\text{circulating\_supply} + a.\text{consumed\_supply} + a.\text{burned\_supply} = a.\text{minted\_supply}\)
3. \(a.\text{minted\_supply} \le a.\text{max\_supply}\)
4. Every `JournalTx` has balanced postings (\(\sum \text{Debit} = \sum \text{Credit}\)) and algebraic replay of all journal postings reproduces the exact live wallet balances (`journal_reconciled == true`).

### 3.4 Tamper-Evident SHA-256 Audit Hash Chain (`verify_audit_chain`)
- Every committed state change **and** every denied privileged attempt (such as unauthorized `mint`) appends a sequential `AuditRecord` whose `record_hash = SHA-256("VTX-AUDIT-V1" || prev_hash || seq || op || outcome || actor || from || to || asset || amount || tx_id || ts || err)`.
- `verify_audit_chain()` recomputes every hash from `seq = 1` through the tail. Any single-bit tampering causes immediate `VtxError::AuditChainBroken`.

---

## 4. Security, Isolation & Fault Recovery

| Control | Implementation |
| --- | --- |
| **Isolated Test Asset Policy** | `validate_isolated_test_asset()` enforces `VTX_ASSET_FLAG_ISOLATED_TEST`, rejects `REAL_FUNDS` / `THIRD_PARTY_SUB` flags, requires `VTX_TEST_` or `TEST_` prefix, and blocks fiat/crypto/third-party tokens (`USD`, `CNY`, `EUR`, `BTC`, `ETH`, `USDT`, `OPENAI`, `ANTHROPIC`, `CLAUDE`, `CURSOR`, `DEEPSEEK`, `GROK`, `GEMINI`, `STRIPE`, `API_KEY`, etc.). |
| **Role-Based Authorization** | `AccountRole::IssuerAdmin` (account creation, asset registration, mint, admin freeze/unfreeze), `AccountRole::Standard` (self-owned transfer, freeze, unfreeze, consume, burn), `AccountRole::Auditor` (read/verify/audit). Unauthorized mint returns `VTX_ERR_UNAUTH` and records an `AuditOutcome::Denied` audit entry. |
| **Credential Hygiene** | Raw auth tokens are never stored in memory, snapshots, WAL frames, or logs. Only 32-byte keyed `HMAC-SHA256` verifiers compared with constant-time `ct_eq_32` are stored and persisted. |
| **VOS VFS Namespace Isolation** | `svc_vfs` enforces `vfs_path_is_vtx_private("/data/vtx...")`: only the kernel-verified owner PID of `"veltrix.vtx"` can open/read/write/create/delete/list `/data/vtx/*`, and `vtx/` is hidden from non-owner `/data` listings. |
| **Atomicity & Idempotency** | All mutations validate prerequisites and compute checked arithmetic before committing. Idempotency keys (`IdempotencyEntry`) cache `(actor_id, op, params_hash) -> (tx_id, audit_seq)`: exact retries return `replayed = true` without double-spending; reused keys with mismatched parameters return `VTX_ERR_IDEM_CONFLICT`. |
| **Crash & Storage Recovery** | Host `VtxEngine`: alternating dual-slot A/B snapshots (`snap_a.bin` / `snap_b.bin`) + CRC32-framed `journal.wal` with torn-tail truncation and corrupted-slot fallback. VOS `svc_vtx`: alternating dual-slot `/data/vtx/snap_a.bin` & `snap_b.bin` verified by CRC32 + SHA-256 + `verify_conservation()` + `verify_audit_chain()` atop V-FS backup-superblock storage, plus `v_init` automatic process restart on service crash. |

---

## 5. Verification & QEMU ARM64 Acceptance Evidence

All tests were executed directly on real binaries and real QEMU ARM64 (`qemu-system-aarch64` 11.1.3 + HVF + EDK2) without mocks or static demos. Full logs are archived in `reports/vtx-genesis-0.0.1-acceptance.log`, `reports/vtx_boot1_genesis.log`, `reports/vtx_boot2_cold_reboot.log`, and `reports/vtx_boot3_superblock_recovery.log`.

| Acceptance Requirement | Test Suite / Evidence | Result |
| --- | --- | --- |
| >= 3 independent accounts & full lifecycle (mint, balance, transfer, freeze, unfreeze, consume, burn) | Host `unit_full_lifecycle_three_accounts_double_entry_and_conservation`, Host `vtx-cli` (root + alice/bob/carol), QEMU Boot 1 `u_vtx_test` (5 accounts: treasury + alice/bob/carol/mallory) + `v_shell` `vtx` commands | **PASS** |
| Concurrent transfers produce 0 negative balance & 0 double-spend | Host 8-thread × 20-transfer contention + 8-thread idempotency race; QEMU 3 simultaneous EL0 `u_vtx_worker` processes (`pid=29/30/31` executing `6+4+2=12` valid transfers, `6+8+10=24` `VTX_ERR_INSUFFICIENT`, shared key `vos-shared-race-1` committed once) | **PASS** |
| Total supply conservation & zero floating-point | `verify_conservation()` (`reconciled=true`) verified across all host tests, CLI, and all 3 QEMU boots; `static_audit_zero_floating_point_in_core_settlement_sources` | **PASS** |
| Unauthorized accounts cannot mint; forbidden assets blocked; VFS ACL isolated | Host `security_unauthorized_mint_forbidden_assets_cross_spend_and_overflow`, Host `vtx-cli` (`ERROR: mint failed: unauthorized`), QEMU `u_vtx_test` (`PASS unauthorized_mint_denied_and_audited`, `PASS asset_registry_and_isolation_policy`, `PASS vfs_namespace_acl_isolated`) | **PASS** |
| Restart & fault recovery | Host `fault_recovery_restart_corrupt_snapshot_wal_replay_torn_tail_and_audit_tamper`; QEMU Boot 1 live kill of `svc_vtx` -> `v_init` auto-restart (`mode=RECOVERED`); QEMU Boot 2 cold reboot persistence (`mode=RECOVERED`, cross-reboot idempotency verified); QEMU Boot 3 zeroed primary VFSW superblock (sector 0) -> backup superblock recovery (`mode=RECOVERED`, 0 data loss) | **PASS** |
| Zero regression to existing VOS | `./scripts/test_foundation.sh 1` (`RESULT=PASS`, 34 markers + F07 persistence + F03 hot-update) and `./scripts/test_awakening.sh 1` (`awakening_pass=1`, 16 Alpha markers incl. VirtIO-Net + V-Mail + SDK + `mkdist`) | **PASS** |

---

## 6. Next-Phase Implementation Plan (Post VTX Genesis 0.0.1)

> **Hard Policy Gate**: Real funds, fiat/crypto settlement, or live external commercial markets remain **strictly prohibited** until explicit governance approval, legal/compliance sign-off, and external security audit completion.

### Phase 1 — VTX 0.0.2 (Hardened Storage, WAL & Fuzzing on VOS)
1. **On-target VOS WAL + Snapshot Compaction**: Add append-only `/data/vtx/journal.wal` to `svc_vtx` (matching host `VtxEngine`) so high-frequency VOS transactions do not rewrite the full snapshot on every single RPC, compacting to alternating A/B snapshots on threshold.
2. **Dynamic Scale & Paged Journal Archive**: Partition historical `JournalTx` / `AuditRecord` segments into rolling sealed blocks (`/data/vtx/seg_NNNN.bin`) with Merkle root checkpoints so the ledger scales beyond the Genesis fixed-memory table cap (`256` txs / `512` audit records) while keeping constant `.bss` footprint on VOS.
3. **Adversarial EL0 Fuzz Suite (`u_vtx_fuzz`)**: Mirror `u_vmail_fuzz` with randomized V-SHM IPC mutation, auth brute-force throttling, boundary-value integer fuzzing (`0`, `u64::MAX`), and multi-process crash-injection during `vfs_sync()`.

### Phase 2 — VTX 0.0.3 (VOS Native Economy Integration & Local AI Quota Metering)
1. **Capability-Scoped Service Quotas**: Introduce scoped VOS capability grants for internal system services and local AI runtime workers (aligned with `ECONOMY.md` L0/L1 local-first metering) using isolated internal compute-unit assets (`VTX_TEST_CU` / `VTX_INTERNAL_CU`).
2. **Pre-Authorization Holds (`freeze` -> `settle_frozen` / `release_frozen`)**: Add atomic two-phase hold-and-capture settlement so compute/RPC jobs can reserve integer quota via `freeze`, settle exact consumed units, and automatically release unused remainder without race windows.
3. **Signed Read-Only Audit Export**: Allow `AccountRole::Auditor` to export signed, hash-chained audit bundles via V-SHM for offline verification by external auditors or Sovereign governance tools.

### Phase 3 — VTX 0.1.0 (Federation & Sovereign Bridge — Testnet Only)
1. **Replace Sovereign Float Treasury**: Integrate `veltrix-vtx` (via Rust FFI / PyO3 or local IPC bridge) to replace the floating-point `sovereign/veltrix_sovereign/treasury.py` prototype with deterministic integer double-entry accounting.
2. **Cross-Node Authenticated Clearing (Isolated Testnet)**: Design signed bilateral clearing receipts over authenticated transport (building on VOS Network Foundation + TLS/Noise when ready), strictly limited to `VTX-TEST-ISOLATED` test assets with explicit operator authorization gates before any production deployment is ever considered.
