# MLS Sidecar Security Boundary (VOS Native)

Status: **confirmed blocker + contract** (2026-12-04). Not an implementation of MLS inside VOS EL0.

## Why native MLS is blocked

`openmls 0.10.0-rc.1` (and current `openmls_rust_crypto` / `tls_codec`) cannot build for `aarch64-unknown-none`:

| Blocker | Detail |
|---|---|
| `rayon` | Unconditional OS threads |
| `std::error::Error` / `thiserror` | Requires `std` |
| `tls_codec` | `std::io::{Read,Write}` |
| EL0 limits | 640 KiB ELF, 160 SHM pages; no multi-threaded ratchet-tree store in `svc_vmail` |

Empirical evaluation lives in `veltrix-federation-sdk::hpke::evaluate_native_crypto_readiness()` (`NativeCryptoStatus::BlockedRequiresStdOrSidecar`).

## What V-Mail claims today

| Mode | Native? | Honest claim |
|---|---|---|
| `VMAIL_MODE_LOCAL_SEALED` | Yes | Passphrase EtM; blind daemon |
| `VMAIL_MODE_TREATY_HPKE_MLS` (1:1 HPKE) | Yes | `HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305` via `NativeHpkeEndpoint`; **not** MLS |
| Group MLS (RFC 9420) | **No** | Sidecar only until a no_std TreeKEM exists |
| SMTP | No | `E_NOSYS` |

Do **not** advertise “MLS E2EE on VOS” for Treaty mode. The mode name retains `_MLS` for ABI stability; group MLS is explicitly out of band.

## Sidecar contract (must hold)

Proxy group MLS only through an **authenticated endpoint vault-sidecar** (Personal/Sovereign), matching `veltrix-federation` practice:

1. **Transport**: UDS or TLS 1.3 to the sidecar. No plaintext HTTP/WS. Fail closed if CSPRNG / TLS unavailable.
2. **Auth**: Shared HMAC (or mTLS) with nonce + timestamp skew rejection (e.g. >120s).
3. **Key custody**: Sidecar holds MLS leaf secrets; VOS `svc_vmail` stores only opaque ciphertext + public metadata. Daemon never opens MLS or HPKE.
4. **Wire**: Control plane may carry `mls.welcome` / `mls.application` ciphertext only. No plaintext application payloads on the bus.
5. **Directory**: Identity/Vault register **public** HPKE/MLS credentials only; recovery bundles must not embed private keys.
6. **Locality**: `ExecutionLocality::LocalEndpointOnly` for decrypt; remote control plane must not be given unwrap rights (`ForbiddenAlways` for `vault.decrypt_e2e` on untrusted paths).
7. **V-Mail join**: Until Phase 6.1 identity directory sync, V-Mail Treaty HPKE peers use local `pubkey` / `peer-key` exchange. MLS groups are never created inside `v_shell`.

## Acceptance gates before claiming native MLS

- [ ] Alloc-only TreeKEM / MLS crate builds for `aarch64-unknown-none` without rayon/std, **or**
- [ ] In-tree EL0 MLS proxy with the contract above + QEMU dual-VM group join/send/remove tests, and
- [ ] Explicit docs rename so Treaty mode does not imply MLS when only HPKE is live.

## Related

- `VOS_FEDERATION_COMPATIBILITY.md` — HPKE ready / MLS sidecar
- `crates/federation-sdk/src/hpke.rs` — readiness eval + V-Mail HPKE seal/open
- `veltrix-federation` vault-sidecar — reference HMAC + OpenMLS deployment (host `std`)
