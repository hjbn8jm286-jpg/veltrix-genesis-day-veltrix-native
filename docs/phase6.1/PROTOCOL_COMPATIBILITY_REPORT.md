# VELTRIX Phase 6.1 — Protocol Compatibility Report

- **Date**: 2026-12-04
- **Scope**: `Veltrix-Native` (`crates/federation-sdk`, `crates/tls`, `svc_federation`, `svc_vmail`) ⇄ `veltrix-federation` (`core`, `identity`, `vault`, `vault-sidecar`, `pulse`, `sovereign`, `treaty`)

---

## 1. Cryptographic & Wire Compatibility Matrix

| Protocol / Layer | VOS Implementation (`aarch64-unknown-none`) | Federation Implementation | Interop Result | Evidence |
|---|---|---|---|---|
| **RFC 9180 HPKE** | `VeltrixHpkeCrypto` (`hpke` crate `no_std`, `DHKEM(X25519)/HKDF-SHA256/ChaCha20Poly1305`, Base mode `0x00`, `info="vf-vault/0.1"`) | `vault-sidecar` (`HpkeRustCrypto`) + independent Python RFC 9180 reference (`cryptography`) | **3-Way PASS** (KAT `skRm`/`pkRm`/`enc`/ct match bit-for-bit; bidirectional VOS ⇄ `vault-sidecar` verified in unit, E2E, and 594-cycle soak) | `task2_vos_hpke_kat.log`, `task2_cross_impl_hpke_interop.log`, `phase61_30m_soak_report.json` |
| **Endpoint Identity Auth** | Ed25519 keypair generated in VOS via `SYS_GETRANDOM`, challenge signed locally, `public_key` registered (`private_key_stored=False`) | `IdentityEngine` Ed25519 challenge-verify (`vf-identity/0.1`), fail-closed on revoked identity/key | **PASS** (cold-reboot `reauth` + post-revoke `403` verified) | `task5_task6_vos_federation_e2e.log`, `phase61_30m_soak_report.json` |
| **VCP Canonical JSON & Envelopes** | `crates/federation-sdk/src/{json,vcp}.rs` (`sort_keys=True`, compact separators `(`,`,`:`)`, SHA-256 `payload_digest`) | `treaty/crypto_util.py` + `pulse/envelope.py` (`vf-*/0.1`) | **PASS** (canonical SHA-256 digest & AAD binding `vf-vault/0.1\|{treaty_id}\|{sender}\|{recip}` validated across both implementations) | `sdk_security_and_compat.rs` (9/9 PASS), `task5_task6_vos_federation_e2e.log` |
| **Transport Security (TLS 1.3)** | `veltrix-tls` (`rustls` `no_std` Ed25519 + ChaCha20Poly1305/AES-GCM, TLS 1.3 mandatory) | `tls13_gateway` (`rustls` TLS 1.3) -> loopback `edge_http_port` on Node A; inter-node Treaty over CA-verified HTTPS (`TLSv1_3` min when OpenSSL supports, fallback `TLSv1_2` on LibreSSL 2.8.3) | **PASS** (host macOS `/usr/bin/python3` LibreSSL 2.8.3 limitation bypassed honestly at VOS edge via Rust TLS 1.3 gateway without weakening VOS TLS 1.3 verification) | `task5_federation_full_suite.log` (103/103 OK), `task5_task6_vos_federation_e2e.log` |
| **Sovereign + Treaty + Pulse** | `svc_federation` sends signed/token-authenticated requests through `Treaty` & `Pulse` | `Sovereign` `pulse.publish` cap gate (`403` without cap, `200` with cap) -> `Treaty` HTTPS peer delivery -> `Pulse` NATS JetStream + ACK (`level=acknowledged`) | **PASS** (`637/637` sent/decrypted/acked, `594/594` reverse replies) | `phase61_30m_soak_report.json` |
| **RFC 9420 MLS Group E2EE** | **UNAVAILABLE (`E_NOSYS`)** | `vault-sidecar` (`openmls 0.10.0-rc.1`, host `std` only) | **HONESTLY SEPARATED** (`MLS E2EE` blocked on VOS EL0; `vmail send-mls` & `vmail fed send-mls` fail with `E_NOSYS`) | `docs/phase6.1/MLS_PORTABILITY_EVALUATION.md` |

---

## 2. V-Mail Security-Level Semantics & UI Contract

Every message path and UI view explicitly exposes and enforces actual security mode:

| Security Mode | Meaning on VOS | Availability in Phase 6.1 | Verified Behavior |
|---|---|---|---|
| `LOCAL` | Local V-Mail symmetric/sealed VFS mailbox (`LOCAL_SEALED`) | **AVAILABLE** | Displayed as `[LOCAL]` in `vmail list` and `Security: LOCAL` in `vmail read` |
| `TLS` | Legacy peer TCP/TLS 1.3 transport (`svc_vmail_net`) | **AVAILABLE** | Preserved intact (`test_vmail_net.sh` PASS) |
| `HPKE E2EE` | End-to-end RFC 9180 HPKE (`DHKEM(X25519)/HKDF-SHA256/ChaCha20Poly1305`) over TLS 1.3 + Sovereign/Treaty/Pulse | **AVAILABLE** | Displayed as `[HPKE E2EE]` on send, inbox list, search, and read; `E_NOSYS` cleared ONLY for verified 1:1 HPKE Federation ops |
| `MLS E2EE` | RFC 9420 group ratcheting | **UNAVAILABLE (`E_NOSYS`)** | Displayed as `MLS E2EE: UNAVAILABLE (E_NOSYS)`; `vmail send-mls` & `vmail fed send-mls` return `E_NOSYS` |

---

## 3. RFC 9420 MLS Portability Summary (`docs/phase6.1/MLS_PORTABILITY_EVALUATION.md`)

- `openmls 0.10.0-rc.1` cannot compile for VOS EL0 (`aarch64-unknown-none`) without a full OS `std` PAL and ~6x ELF size cap expansion (`0` `#![no_std]` crates, non-optional `rayon ^1.12.0`, 49 `std::io` sites, 82 `std::time`/`SystemTime` sites, 4.0 MiB binary vs 640 KiB ELF cap).
- Stubbing `SystemTime` to `0` or using a static shared key is explicitly forbidden.
- Recommended Phase 7 path: `mls-rs` (`#![no_std]` + `alloc`) once VOS adds authenticated UTC wall-clock time (`KeyPackage` `Lifetime` verification) and crash-safe atomic VFS transactions (epoch secret / ratchet tree commit safety).
