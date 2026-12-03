# V-Mail Native Network Integration (Task 6)

## 1. Architecture Overview

V-Mail now combines offline local sealed storage (`svc_vmail`, `/data/vmail/*`) with a dedicated, sandboxed EL0 TLS 1.3 peer daemon (`svc_vmail_net`, `veltrix.vmail.net`) running over `svc_net` non-blocking V-SHM TCP (`port 7525`).

```
+--------------+    V-SHM IPC (4..19)    +---------------+     V-SHM Outbox (14..17,19)     +-----------------+
|   v_shell    | ----------------------> |   svc_vmail   | <-----------------------------> |  svc_vmail_net  |
|  (client)    |   register/login/send   | (storage+ACL) |   only pid=="veltrix.vmail.net"|  (TLS 1.3 7525) |
+--------------+                         +---------------+                                 +-----------------+
                                                 |                                                  |
                                      owner-PID /data/vmail/                             VeltrixTcpStream +
                                     boxes.bin, msg_*, q_*.vmq                         rustls TLS 1.3 + RNG
                                                 |                                                  |
                                                 v                                                  v
                                            svc_vfs / VirtIO-Blk                         svc_net / VirtIO-Net
```

### Security & Isolation Boundaries

1. **Offline Local Sealed Mode Preserved**: `vmail register`, `vmail login`, `vmail send`, `vmail list`, `vmail read`, `vmail rm`, `vmail search`, `vmail status` continue to work offline with zero network dependency (`mode=LOCAL_SEALED + TLS_PEER`).
2. **Process & Key Isolation**:
   - `svc_vmail` owns `/data/vmail/*` (enforced by `svc_vfs` owner-PID ACL) and manages mailboxes, sealed inbox messages, and persistent outbox jobs (`/data/vmail/q_XXXX.vmq`). `svc_vmail` never holds plaintext passphrases or TLS private keys in persistent state.
   - `svc_vmail_net` is an unprivileged EL0 TLS daemon (`416 KiB` static/heap footprint, `0` leaked heap bytes after each transfer) allowed only to pull/ack/nack queued peer jobs (`VMAIL_OP_PEER_QUEUE_*`) and deliver verified inbound envelopes (`VMAIL_OP_PEER_DELIVER_INBOUND`) via `is_vmail_net_pid` (`"veltrix.vmail.net"`) ACL checks.
   - `svc_vmail_net` keeps **zero TCP sockets open** until at least one local mailbox or pending outbox job exists (lazy listener bind on `0.0.0.0:7525`), preserving clean baseline network idle metrics.
3. **Mandatory TLS 1.3 + CSPRNG Fail-Closed**:
   - All peer transfers use `crates/tls` (`rustls 0.23.48` TLS 1.3 only + `rustls-webpki` + RustCrypto AEAD/X25519/Ed25519/P-256 + `SYS_GETRANDOM`).
   - If the hardware CSPRNG (`rng_info().seeded == 0`) is unseeded, `svc_vmail_net` refuses to start or accept/send peer mail (`fail-closed`).
   - Invalid SNI, untrusted/wrong CA certificates, plaintext downgrade responses (e.g., HTTP traps), and midstream/wire L2 bit-flips fail TLS verification and drop the job permanently (`failed_perm`, `tls_rejects` counter) with **zero plaintext fallback**.
4. **Honest Cryptographic Claim (NOT HPKE/MLS E2EE Yet)**:
   - Transport security: **real TLS 1.3** between VOS peers (CA + SAN verification).
   - Stored payload sealing: PBKDF2-HMAC-SHA256 + SHA-256 CTR + HMAC-SHA-256 keyed with the sender/recipient pre-shared passphrase (`VMAIL_FLAG_SEALED | VMAIL_FLAG_TLS_PEER`), authenticated before delivery without mutating signed flags.
   - `VMAIL_MODE_TREATY_HPKE_MLS` / `VMAIL_TRANSPORT_FEDERATION` remain unimplemented (`E_NOSYS`) until Task 7 / Phase 6.1 cross-repo federation integration.
5. **Offline Queueing & Cold-Reboot Recovery**:
   - Outbound `vmail send-tls <to> <ip>[:port] <sni> <subject>` jobs persist atomically as `/data/vmail/q_XXXX.vmq` (`VMQ1` magic + CRC32 + `vfs_sync`).
   - Transient network failures (unreachable link, TCP connect timeout, `UnexpectedEof`) retain the job in `/data/vmail/` with exponential backoff retries (`attempts < 12`), survive cold VM reboot, and auto-deliver over TLS 1.3 once the link returns.
   - Inbound peer delivery deduplicates via `(sender, recipient, nonce, tag_prefix)` in `MsgIndex`.
6. **Log Sanitization & Secret Protection**:
   - `svc_log` strips all control bytes (`< 0x20`, `>= 0x7F` including DEL and C1 `0x9B`) to `?` and redacts sensitive key=value fields (`password=`, `passphrase=`, `secret=`, `token=`, `privkey=`, `begin private`) to `[REDACTED]`.
   - `svc_vmail` and `svc_vmail_net` emit metadata-only syslog events (`tx_tls`, `rx_tls`, `tls_reject`, `register`, `login`, `delete`) with no addresses, subjects, message bodies, passphrases, or keys.
   - Passphrase prompts use masked input; delete overwrites recorded envelope bytes with zeros before unlink + sync (not physical media erasure).

## 2. ABI & Daemon Operations

| Constant | ID | Caller Scope | Purpose |
| --- | --- | --- | --- |
| `VMAIL_OP_PEER_SEND_SHM` | 12 | `v_shell` / local clients | Validate pre-sealed `VMAIL_FLAG_TLS_PEER` envelope and persist `q_XXXX.vmq` |
| `VMAIL_OP_PEER_OUTBOX_STAT` | 13 | Any client / `svc_vmail_net` | Return `VmailPeerStats` (`pending`, `delivered`, `failed_perm`, `tls_rejects`, `rx_tls`, `tx_tls`, `box_count`) |
| `VMAIL_OP_PEER_QUEUE_PULL` | 14 | `veltrix.vmail.net` only | Claim due retryable `VmailPeerJobHeader` + envelope bytes via V-SHM |
| `VMAIL_OP_PEER_QUEUE_ACK` | 15 | `veltrix.vmail.net` only | Zero-wipe and unlink `q_XXXX.vmq`, increment `delivered` / `tx_tls` |
| `VMAIL_OP_PEER_QUEUE_NACK` | 16 | `veltrix.vmail.net` only | Exponential backoff retry on transient error, or permanent drop on `is_tls_reject != 0` |
| `VMAIL_OP_PEER_DELIVER_INBOUND` | 17 | `veltrix.vmail.net` only | Verify sealed envelope header + sender/recipient match, idempotent persist to `/data/vmail/msg_*` |
| `VMAIL_OP_PEER_OUTBOX_LIST` | 18 | Authenticated / local | Inspect outbox job metadata (`VmailPeerJobHeader` array) |
| `VMAIL_OP_PEER_TLS_REJECT` | 19 | `veltrix.vmail.net` only | Record inbound TLS handshake/framing rejection counter |

## 3. Wire Protocol (Inside TLS 1.3 Stream)

`svc_vmail_net` exchanges frames solely after a verified TLS 1.3 handshake completes:

- **Request**: `VMTP` magic (4B) + `len: u32 LE` (<= `VMAIL_MAX_ENVELOPE_LEN`) + sealed `VmailEnvelopeHeader` + ciphertext/tag bytes.
- **Response**: `VMOK` (`code: u32 LE` = `0`) on valid inbound persistence, or `VMER` (`code: i32 LE` error) on rejection.

## 4. Verified Evidence (QEMU ARM64 HVF)

- `cargo test -p veltrix-abi --target aarch64-apple-darwin`: **10/10 PASS** (includes `peer_sni_and_queue_filename_validation` and `tls_peer_flag_roundtrip_sealed_envelope`).
- `./scripts/test_vmail_net.sh`: **63/63 PASS** (`vmail_net_pass=63 vmail_net_fail=0 mitm_flipped=1 wire_7525_bytes=5408`, report `reports/vmail-net-20261204-040759.txt`):
  - Two independent QEMU VMs (`VM-A` 10.0.2.15 <-> `VM-B` 10.0.2.16) bidirectional TLS 1.3 mail delivery and decryption.
  - Spoofed SNI rejection (`tls_rejects >= 1`), plaintext HTTP downgrade trap rejection (`tls_rejects >= 2`), and live L2 WireRelay MITM bit-flip rejection (`mitm_flipped=1`, `tls_rejects >= 3`) with inbox unpolluted.
  - Offline queueing (`link_up=False`) -> cold reboot both VMs -> `q_XXXX.vmq` survival -> link reconnect -> automatic TLS 1.3 delivery and decryption.
  - Wire capture on port 7525 (`5408` bytes): zero plaintext leakage (`subject`/`body`/`sender`/`recipient` absent).
  - Both VMs: `svc_vmail_net heap_live=0`, `1` listener socket only (`0` leaked connections), sanitized `dmesg`, zero PANIC/FAULT.
- Regressions: `./scripts/test_vmail.sh 1` (**PASS**, 56 markers + persistence + tamper + backup superblock), `./scripts/test_dist_vmail.sh` (**28/28 PASS**), `./scripts/test_awakening.sh 1` (**PASS**), `./scripts/test_tls.sh` (**24/24 PASS**), `./scripts/test_net_two_vm.sh` (**45/45 PASS**).
