# Phase 6.1 — Cross-repo Federation Alignment (read-only prep)

Status: **prep only** in `Veltrix-Native-net01`. `veltrix-federation` repo was **not** modified this round.

## Already aligned (no federation write)

| Surface | VOS | Federation |
|---|---|---|
| VCP envelopes | `FederationEnvelope` / `PulseEnvelope` / `VaultEnvelopeAad` in `veltrix-federation-sdk` | Python Identity/Vault/Pulse/Treaty wire (`vf-*/0.1`) |
| HPKE suite | `HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305`, `info=b"vf-vault/0.1"` | vault-sidecar same suite |
| V-Mail bridge | `VmailVcpBridge` sets `e2e_negotiated=true` only for Treaty HPKE mode | Control plane metadata consumers |
| Boundaries | `BoundaryCheckedClient` + locality enums | Sidecar / control-plane policy |

## Still required for Phase 6.1 “live”

1. **Identity directory sync**: map V-Mail mailbox ↔ Federation identity id + published HPKE pk (today: `VMAIL_OP_SET/GET_HPKE_PK` local + `vmail peer-key` OOB).
2. **Authenticated transport profile**: pin CA/SNI for Federation HTTPS control plane from EL0 (`VeltrixFedTlsTransport` exists; no production endpoints configured in-tree).
3. **Treaty handshake**: wire `TreatyAdapter` challenges to a live peer without relaxing `ForbiddenAlways` decrypt rules.
4. **Optional federation repo changes**: only with explicit authorization; prefer adapters in VOS SDK first.

## Non-goals this round

- Editing `veltrix-federation` sources
- Claiming MLS group E2EE on VOS
- Physical ARM64 or Aikido conclusions without user login
