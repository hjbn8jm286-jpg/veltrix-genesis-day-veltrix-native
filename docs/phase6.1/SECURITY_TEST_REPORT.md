# VELTRIX Phase 6.1 — Security Test Report

- **Date**: 2026-12-04
- **Scope**: HPKE E2EE adversarial tests, Identity revocation & key ownership, SSRF/redirect hardening, Sovereign authorization, VFS/Nexus isolation, Leak checks, and Aikido SAST audit.

---

## 1. Cryptographic & Adversarial Security Verification

| Test Area | Cases Verified | Outcome | Evidence |
|---|---|---|---|
| **RFC 9180 HPKE KAT & Negatives (VOS SDK)** | Official RFC 9180 Base X25519/ChaCha20Poly1305 KAT; wrong recipient SK; ciphertext 1-bit flip; encapsulated key (`enc`) tamper; AAD tamper (`treaty_id`/`sender`/`recipient` mismatch); all-zero low-order X25519 PK rejection; fail-closed RNG error | **9/9 PASS** | `task2_vos_hpke_kat.log` |
| **Cross-Impl Adversarial Matrix (`vault-sidecar` ⇄ VOS)** | 11 negative cases: wrong recipient, malicious pubkey substitution (`AnomalousKeyChange` + AAD binding), ciphertext tamper, `enc` tamper, AAD tamper, replay detection, server-side `POST /v1/vault/envelopes/*/decrypt` `403`, identity revocation & key revocation | **11/11 + 3/3 PASS** | `task2_cross_impl_hpke_interop.log`, `tests/test_vos_hpke_interop.py` |
| **Malicious Pubkey Substitution (Live VOS)** | Shell/client attempts to overwrite pinned/verified contact key or bypass Vault fingerprint -> rejected `E_PERM` | **PASS** | `task5_task6_vos_federation_e2e.log` |
| **Zero Server Private Keys** | `identity/register` with VOS Ed25519 `public_key` only (`endpoint_owned_key=True`, `key_path="endpoint:local"`, 0 files in `identity-keys/`); `vault/keys/register` X25519 `public_key` only (`secure_storage_reference="vos://el0/svc_federation"`) | **PASS** | `task5_task6_vos_federation_e2e.log` |
| **Zero Plaintext Persistence / Logging** | Automated scan of Node A & Node B SQLite DBs (`genesis/identity/vault/pulse/sovereign/treaty.sqlite3`) and VOS `dmesg` across both 53-check E2E and 30.5-min soak (`637` messages) | **0 leaks** (`db_a_leaks=0, db_b_leaks=0, dmesg_leaks=0`) | `phase61_30m_soak_report.json` |

---

## 2. Authorization, Isolation & Revocation Controls

1. **Identity & Key Revocation (`identity/veltrix_identity/engine.py`)**:
   - Previously `challenge()` and `verify()` did not reject `revoked` or `suspended` identities or inactive keys. Fixed to fail closed (`403`).
   - Verified post-soak in real QEMU+Federation (`post_soak_identity_revoke_403_ok=True`) and in E2E (`403 -> E_PERM` on both `reauth` and `send`).
2. **Treaty Termination & Sovereign Policy Gate**:
   - Sovereign enforces `pulse.publish` before VOS can send (`403 -> E_PERM` prior to grant, `200` after grant).
   - Terminating Treaty immediately blocks further VOS sends (`403 -> E_PERM`) in both E2E and post-soak (`post_soak_treaty_terminate_403_ok=True`).
3. **System-Level Isolation on VOS (`svc_federation`, `svc_vfs`, `u_fed_agent`)**:
   - **VFS Owner-PID ACL (`userspace/apps/src/svc_vfs.rs`)**: `/data/fed/*` state, keys, and outbox files are kernel-PID-isolated to `svc_federation`; unauthorized `u_fed_agent` reads return `E_PERM`.
   - **Nexus IPC Capability Grants (`svc_federation.rs`)**: Unprivileged apps default-denied (`svc_fed_auth_denies=154` during 30m soak, `11` during E2E); scoped capability grants enforce per-app send quota (`quota=1`, 2nd send denied `E_PERM`); non-admin apps cannot call `FED_OP_CLAIM_ADMIN`.
4. **Transport SSRF & Redirect Hardening (`treaty/veltrix_treaty/transport.py`)**:
   - Replaced `urllib.request.urlopen` with `http.client.HTTPConnection` / `HTTPSConnection` (disables auto-redirects and `file://` schemes).
   - Enforces URL scheme (`http`/`https`), forbids credentials in URLs, blocks cloud metadata (`169.254.169.254`, `metadata.google.internal`, `metadata.azure.com`, `100.100.100.200`), validates DNS-resolved IPs against link-local/multicast/unspecified (and private/loopback when `allow_private_endpoints=False`). Verified by `test_transport_ssrf_and_redirect_guards` inside **103/103 OK** suite.

---

## 3. Aikido SAST & Secrets Scan Status (Honest Reporting)

| Scan Target | Tool Execution | Findings & Actions | Current Verification Status |
|---|---|---|---|
| `veltrix-federation-phase61` (9 initial Phase 6.1 files) | **Ran** Opengrep (SAST) + Gitleaks (Secrets); Checkov (IaC) failed `ENOENT` | **0 secrets**. **2x `AIK_python_B310`** (SSRF in `treaty/veltrix_treaty/transport.py`) **FIXED** via `http.client` + SSRF validator + unit test. **13x `AIK_python_B101`** (pre-existing `assert` in `core/server.py`) **FIXED** via explicit `RuntimeError`. | Remediation implemented & `103/103 OK` verified; **post-fix Aikido re-scan blocked** (see below) |
| `Veltrix-Native-phase61` (23 Phase 6.1 files) + `veltrix-federation` 4 remediated files | **Blocked** (`ENOENT` on `opengrep-cli`, `gitleaks_mac_arm64`, `checkov`) | macOS `cachedelete` purged `~/Library/Caches/aikido-mcp/` and `~/.npm/_npx/be8b6532c15b14ba/` at 15:58 when host disk hit 98% (`18 GiB` free). Manual grep & bounds review performed across all `unsafe` blocks and key-handling paths (0 hardcoded secrets, all SHM/buffer copies bounded & cleaned up). | **Pending `/aikido:setup` + MCP re-scan** (not claimed Aikido-clean until tool re-runs) |
