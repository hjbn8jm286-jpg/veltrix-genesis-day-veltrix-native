# Phase 6.1 Task 3 — MLS (RFC 9420) Portability & Feasibility Evaluation on VOS EL0

- **Date**: 2026-12-04
- **Target**: `Veltrix-Native` (`aarch64-unknown-none`, EL0 `#![no_std]` + `alloc`) ⇄ `veltrix-federation` (`vault-sidecar` / `openmls 0.10.0-rc.1`)
- **Decision**: **HONEST BLOCKER PRESERVED (`MLS E2EE` remains `E_NOSYS` / UNAVAILABLE on VOS EL0)**. Proceed with native 1:1 `HPKE E2EE` and full real Federation integration without faking MLS or stripping cryptographic checks.

---

## 1. Empirical Analysis of `openmls 0.10.0-rc.1` (used in `veltrix-federation/vault-sidecar`)

Measured directly from `~/.cargo/registry/src/.../openmls-0.10.0-rc.1` and `veltrix-federation/vault-sidecar`:

| Dimension | Empirical Measurement | Impact on `aarch64-unknown-none` EL0 |
|---|---|---|
| `#![no_std]` support | `0` `#![no_std]` attributes in `openmls/src` | Unconditional `std` crate |
| Threading (`rayon`) | Non-optional `[dependencies.rayon] version = "^1.12.0"` (2 src call sites + `rayon-core` threadpool) | VOS EL0 is single-threaded per process; no POSIX `pthread`/futex syscall layer |
| I/O (`std::io`) | **49** `std::io` references; `tls_codec 0.5` `serde` feature unconditionally enables `std` | VOS EL0 uses VFS Nexus IPC + V-SHM, not `std::io::{Read, Write}` |
| Wall-clock time (`std::time::SystemTime`) | **82** `std::time` / `SystemTime` references (KeyPackage lifetime & epoch expiry validation) | VOS only exposes monotonic `SYS_UPTIME`; stubbing wall-clock time to `0` would silently bypass RFC 9420 `Lifetime` cryptographic checks (FORBIDDEN) |
| Synchronization (`std::sync`) | **9** `std::sync` references + `log` (`features = ["std"]`) + `thiserror` (`std`) | Requires OS-level `std` PAL |
| Compiled binary size | `vault-sidecar` release binary = **4.0 MiB** (4,194 KiB) | Exceeds VOS kernel ELF loader hard limit (**640 KiB** per EL0 binary, `kernel/src/foundation_tests.rs:303`) by >6x |

---

## 2. Evaluation of Alternative Paths

### Path A: VOS Userspace `std` Compatibility Layer (`aarch64-veltrix-vos` Rust target)
- **Requirements**: Custom Rust `std` PAL (`library/std/src/sys/pal/vos`) implementing threads/futex, `std::io`/`std::fs` over `svc_vfs`, wall-clock UTC time over verified host/RTC time sync, `getrandom` over `SYS_GETRANDOM`, plus raising or paginating the 640 KiB ELF loader cap and heap/SHM budgets.
- **Verdict**: Multi-sprint OS runtime engineering (Phase 7/8 scope). Cannot be safely faked with no-op stubs without compromising `SystemTime` lifetime verification and multi-threaded storage integrity.

### Path B: Mature `no_std`-capable MLS Crate (`mls-rs` by AWS Labs)
- **Strengths**: `mls-rs` supports `#![no_std]` + `alloc` via pluggable `CryptoProvider` (can reuse VOS's existing `VeltrixHpkeCrypto` + `ed25519-dalek` + `SYS_GETRANDOM`) and pluggable `MlsTime` / `GroupStateStorage`.
- **Remaining Hard Blockers on VOS Today**:
  1. **Trusted UTC Wall-Clock Source**: RFC 9420 KeyPackage `Lifetime` (`not_before` / `not_after`) validation requires real UTC time; VOS currently lacks an authenticated RTC/NTS wall-clock syscall.
  2. **Transactional Ratchet-Tree Storage**: MLS forward secrecy & post-compromise security require atomic crash-safe commit of epoch secrets and ratchet trees (a crash mid-commit causes epoch desynchronization or nonce/secret reuse). `svc_vfs` currently provides non-transactional file writes without atomic rename/fsync journaling.
  3. **EL0 Footprint & Separate Service Budget**: Requires a dedicated `/bin/svc_mls` EL0 daemon (or raised ELF cap) plus full RFC 9420 wire interoperability verification against `openmls 0.10.0-rc.1` in `vault-sidecar`.
- **Verdict**: Best architectural path for **Phase 7**, once VOS adds authenticated UTC time sync + atomic VFS commit transactions.

### Path C: Authenticated Host/Peer `vault-sidecar` (Current Federation Production Path)
- Already proven and passing (`veltrix-federation/tests/test_treaty_crypto.py` 3/3 PASS) for Linux/macOS Federation nodes using `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`.
- VOS does **not** pretend to run this locally and does **not** offload VOS private keys to an untrusted remote server.

---

## 3. Enforced Security Policy & UI/IPC Behavior in Phase 6.1

1. **No Fake MLS**: Never substitute a static shared key, symmetric group key, or pairwise HPKE fan-out while claiming `MLS E2EE`.
2. **No Stripped Checks**: Never patch out `SystemTime` lifetime checks, signature verification, or ratchet-tree validation to force compilation.
3. **Explicit Security-Level Honesty**:
   - `LOCAL`: Local encrypted mailbox (`LOCAL_SEALED`) — **AVAILABLE & VERIFIED**
   - `TLS`: Transport TLS 1.3 peer relay / Federation gateway — **AVAILABLE & VERIFIED**
   - `HPKE E2EE`: Native `#![no_std]` RFC 9180 HPKE 1:1 (verified 3-way against `vault-sidecar` & RFC 9180 ref) — **AVAILABLE & VERIFIED**
   - `MLS E2EE`: **EXPLICITLY MARKED `UNAVAILABLE (E_NOSYS)` on VOS EL0** in `svc_federation`, `svc_vmail`, and `v_shell` status/send paths.
