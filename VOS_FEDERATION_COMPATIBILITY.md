# VOS × Federation × V-Mail Compatibility & SDK Preparation Specification (Task 7)

> **Authorization Scope Notice**: Per Phase 6.0 authorization, the `veltrix-federation` repository was **NOT modified** in this round (inspected read-only for wire parity and cross-checked in `scripts/test_federation_sdk.sh`). Cross-repository live integration remains gated on formal Phase 6.1 authorization.

---

## 1. Native Rust Federation SDK Crates (`#![no_std]`)

| Component | Path | Target / Role | Verified Status |
| --- | --- | --- | --- |
| `veltrix-federation-sdk` | `crates/federation-sdk/` | Pure `#![no_std]` (`alloc`-backed) VCP JSON canonicalizer, protocol envelopes, Identity/Vault/Pulse/Sovereign/Treaty contracts, security boundary enforcer, `VmailVcpBridge`, and native RFC 9180 HPKE | `cargo test` `8/8 PASS`; `aarch64-unknown-none` `default` & `--no-default-features` OK |
| `libveltrix-fed` | `userspace/libveltrix_fed/` | EL0 userspace adapter binding `SYS_GETRANDOM` (`VeltrixEntropy`, `vos_fed_rng`) and `libveltrix-tls` (`rustls` TLS 1.3 + optional mTLS `VeltrixFedTlsTransport`) to `veltrix-federation-sdk` | `aarch64-unknown-none` build OK |
| `sdk_federation_check` | `sdk/templates/sdk_federation_check/` | External SDK ELF64 verification binary (`123,320` bytes, W^X compliant, `<= 640 KiB`) | Real QEMU AArch64 EL0 `5/5 PASS`, `heap_live=0` (with RNG & fail-closed without RNG) |

---

## 2. Subsystem Adapter Contracts & Wire Parity

All wire formats were cross-verified read-only against `/Users/dangzihao/Documents/ChatGPT/veltrix-federation`:

1. **Identity (`vf-identity/1`) — `IdentityAdapter`**:
   - Types: `HUMAN`, `AGENT`, `DEVICE`, `ORGANIZATION`, `SERVICE`; lifecycle `Pending..Archived`.
   - Challenge signing payload (`IdentityChallenge::canonical_signing_bytes`): exact 9-key compact sorted JSON (`sort_keys=True, separators=(",", ":"), ensure_ascii=False`) matching `identity/veltrix_identity/crypto.py::challenge_payload`.
   - Keys/Signatures: URL-safe unpadded Base64 Ed25519 (`Base64UrlUnpadded`). Private keys never leave `ExecutionLocality::LocalEndpointOnly`.
2. **Vault (`vf-vault/0.1`) — `VaultAdapter`**:
   - Governance modes: `personal`, `managed`, `enterprise`, `sovereign`. `Personal` and `Sovereign` forbid `server-hsm:` custody references and server-held group state.
   - `POST /v1/vault/envelopes/{id}/decrypt` and `server_decrypt` paths are blocked locally (`SecurityBoundaryViolation`) before any transport call.
   - `VaultEnvelopeAad::to_canonical_bytes`: exact 13-key sorted JSON matching `vault/veltrix_vault/e2e.py::envelope_aad`.
3. **Pulse (`vf-pulse/0.1`) — `PulseAdapter`**:
   - Channels: `fast` (`65,536` B max, `volatile`), `reliable`, `group`, `command`, `stream`, `event` (`1,048,576` B max, `at_least_once`).
   - Exact subject routing (`vf.v1.<domain>.(direct|group|event|stream|command).*`) and 18-field `signature_digest = sha256(canonical_signed_bytes)` matching `pulse/veltrix_pulse/envelope.py`.
   - Rejects empty ciphertext or any plaintext/secret/private-key metadata field.
4. **Sovereign (`/v1/sovereign/*`) — `SovereignAdapter`**:
   - Fail-closed default deny; explicit protocol invariants block `vault.decrypt_e2e`, `vault.server_decrypt`, `pulse.server_decrypt`, `capability.amplify`, `agent.self_approve`, `agent.self_elevate`, and `agent.self_authorize`.
5. **Treaty (`vf-federation/0.1`, wire `"0.1"`) — `TreatyAdapter`**:
   - `FederationEnvelope`: exact `payload_digest = sha256({"ciphertext": encrypted_payload})`, `hop_count <= hop_limit`, routing loop rejection, Ed25519 signature verification (`verify_origin_signature`).
   - `SignedPeerDescriptor` + `TrustAnchorRegistry`: enforces non-transitive trust (`discovery != trust != treaty`), verifies canonical 11-field Ed25519 descriptor signatures locally, and rejects silent key rotation with `SdkError::AnomalousKeyChange`.
   - `TreatyHandshakeChallenge::signing_string`: `<nonce>:<from_domain_id>:<to_domain_id>`.

---

## 3. Native HPKE & MLS `#![no_std]` Evaluation

| Protocol | Ciphersuite | Crate(s) Evaluated | VOS `#![no_std]` Status | Findings & Engineering Decisions |
| --- | --- | --- | --- | --- |
| **HPKE (1:1 E2EE)** | `HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305` (`Mode::Base`, `info = b"vf-vault/0.1"`) | `hpke-rs 0.8.1` + `hpke-rs-crypto 0.8.0` (`default-features = false`) + custom `VeltrixHpkeCrypto` (`x25519-dalek 3.0`, `hkdf 0.13`, `sha2 0.11`, `chacha20poly1305 0.11`, `aes-gcm 0.11`) | **Supported & Verified in EL0 QEMU** | `hpke-rs-rust-crypto 0.8.0` fails `#![no_std]` bare-metal builds because it pulls `rand/sys_rng` (`getrandom` unsupported on `aarch64-unknown-none`). Implementing `hpke_rs_crypto::HpkeCrypto` directly in `crates/federation-sdk/src/hpke.rs` (`VeltrixHpkeCrypto`) over `VeltrixHpkeRng` (`SYS_GETRANDOM`, fail-closed) yields full native RFC 9180 HPKE in a **123 KiB** stripped ELF64 with `heap_live=0`. |
| **MLS (Group E2EE)** | `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519` | `openmls 0.10.0-rc.1` + `openmls_rust_crypto 0.7.0-rc.1` + `tls_codec 0.5` | **Blocked on `std` / OS threads** | `openmls/Cargo.toml` unconditionally depends on `rayon ^1.12.0` (OS threads), `log` (`std`), `thiserror ^2.0`, and `tls_codec` (`std::io::{Read, Write}`), plus persistent ratchet-tree state exceeding VOS's 640 KiB ELF / 160-page SHM caps. Group MLS MUST either proxy via an authenticated endpoint `vault-sidecar` over TLS 1.3/V-SHM or use a dedicated `alloc`-only `#![no_std]` TreeKEM implementation post-Phase 6.1. |

---

## 4. Security Boundaries: Local Custody vs Remote Proxy

| Capability / Asset | Locality (`ExecutionLocality`) | Enforcement Mechanism |
| --- | --- | --- |
| Hardware Entropy & Session Nonces | `LocalEndpointOnly` | Kernel `SYS_GETRANDOM` (VirtIO-RNG -> ChaCha20); unseeded -> `SdkError::EntropyUnavailable`, zero PRNG fallback |
| Ed25519 Identity Keys, HPKE Private Keys, V-Mail Passphrases | `LocalEndpointOnly` | Never placed in IPC messages, JSON payloads, syslogs, or remote RPCs (`forbid_sensitive_keys` & `raw:`/`plaintext:` rejection) |
| Peer Descriptor & Treaty Trust Verification | `LocalVerifyAfterRemoteFetch` | Fetch JSON over TLS 1.3 (`VeltrixFedTlsTransport`), verify Ed25519 signature + `certificate_fingerprint` + explicit operator `TrustAnchorRegistry` locally; non-transitive |
| Federation Control-Plane RPCs (Identity session, Pulse publish, Vault ciphertext storage, Sovereign policy check, Treaty relay) | `RemoteControlPlaneOverTls` | Strictly `https://` / `wss://` backed by `rustls` TLS 1.3 (`libveltrix-tls`), pinned trust anchors, SSRF metadata IP blocking (`169.254.169.254`, `metadata.google.internal`, `100.100.100.200`), optional mTLS |
| Server-side Decryption, Plaintext Relay, HTTP Downgrade, Agent Self-Elevation | `ForbiddenAlways` | Blocked locally by `BoundaryCheckedClient` and `SecurityBoundaryPolicy::strict()` before hitting the network |

---

## 5. VOS × Federation × V-Mail Compatibility Matrix

| Layer / Feature | VOS Kernel & Services (Current `net-foundation-0.1`) | V-Mail (`svc_vmail` + `svc_vmail_net`) | Federation (`veltrix-federation` Phase 6.1 Target) | Readiness & Gap |
| --- | --- | --- | --- | --- |
| **L2/L3/L4 Transport** | VirtIO-Net, ARP, IPv4, ICMP, UDP, full TCP (`bind`/`listen`/`accept`/retransmit/window/shutdown), V-SHM TCP (`64 KiB` frames, non-blocking poll/recv) | Uses `VeltrixTcpStream` over `veltrix.net` (`svc_net`) | Expects reliable TCP + WebSocket/HTTPS | **Ready** (tested across two independent QEMU VMs + soak) |
| **CSPRNG Entropy** | VirtIO-RNG -> ChaCha20 CSPRNG (`SYS_GETRANDOM`), fail-closed when unseeded | Uses `SYS_GETRANDOM` for nonces, salts, and TLS 1.3 | Requires CSPRNG for Ed25519, HPKE, TLS | **Ready** (fail-closed verified without VirtIO-RNG) |
| **Transport Encryption** | `crates/tls` (`rustls 0.23` `#![no_std]` TLS 1.3, Ed25519/ECDSA/RSA verification, optional mTLS, zero plaintext downgrade) | **TLS 1.3 Peer Channel (`7525`)** authenticated with pinned CA + SNI; MITM & downgrade rejected | HTTPS/TLS 1.3 / WSS endpoints | **Ready** (`24/24` TLS + `63/63` V-Mail Net PASS) |
| **Message Sealing / E2EE** | `crates/federation-sdk` `NativeHpkeEndpoint` (`HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305`) verified in EL0 QEMU | **Mode 1**: LOCAL_SEALED passphrase EtM + TLS peer. **Mode 2 Treaty**: client HPKE 1:1 (`seal_vmail_envelope` / `open_vmail_envelope`); daemon blind; `e2e_negotiated=true` for HPKE only. **Group MLS**: sidecar-only (`docs/MLS-SIDECAR-BOUNDARY.md`). | `vf-vault/0.1` HPKE (`1:1`) & OpenMLS (`group`) | **V-Mail HPKE 1:1 wired + QEMU dual-VM PASS**; identity directory sync still Phase 6.1; **MLS remains sidecar** |
| **Wire Envelope & JSON** | `crates/federation-sdk::json` (exact `sort_keys=True, separators=(",", ":"), ensure_ascii=False`) + `FederationEnvelope` / `PulseEnvelope` / `VaultEnvelopeAad` / `IdentityChallenge` | `VmailVcpBridge` wraps `VmailEnvelopeHeader` + ciphertext into canonical `vf-federation/0.1` JSON | `vf-identity/1`, `vf-vault/0.1`, `vf-pulse/0.1`, `vf-federation/0.1` | **Ready** (read-only Python cross-check passed) |
| **Governance & Isolation** | `svc_net` owns NIC; `svc_vmail` owns `/data/vmail`; Nexus capability isolation (`CAP_IPC_SEND` / `CAP_SHM` / `RIGHT_SVC_*`) | Per-mailbox auth, sanitized syslog, zero plaintext keys on wire/disk | `vf-sovereign` fail-closed default deny; `Personal`/`Sovereign` prohibit `server-hsm:` | **Ready** (`BoundaryCheckedClient` enforces locally) |
| **Cross-Repo Live Integration** | `crates/federation-sdk` + `libveltrix-fed` ready | Local/TLS-peer dual-VM verified (`63/63 PASS`) | Live Python gateway (`veltrix-federation` unchanged per scope) | **Pending Phase 6.1 Authorization** |
