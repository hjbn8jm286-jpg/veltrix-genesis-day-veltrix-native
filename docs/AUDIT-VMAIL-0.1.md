# V-Mail security audit & fuzz report (Phase B)

Scope: `crates/abi/src/vmail_crypto.rs`, `userspace/apps/src/svc_vmail.rs`, the `/data/vmail/*` ACL in
`userspace/apps/src/svc_vfs.rs`, the `v_shell` mail commands, and on-disk persistence.
Environment: host unit tests (aarch64-apple-darwin) and QEMU 11.1.3 `virt` + HVF + EDK2 (virtual hardware,
**not** physical hardware). Mode under test: `VMAIL_MODE_LOCAL_SEALED` only (offline, same machine).
This is a self-audit by the implementer, not an independent third-party review.

## Findings

| ID | Sev | Finding | Status | Evidence |
|----|-----|---------|--------|----------|
| VMAIL-SEC-001 | P1 | **V-FS ACL bypass**: `is_vmail_private_path` rejected `/data/vmail` and `/data/vmail/<x>` but not the bare `/data/vmail/` form, so *any* unprivileged process could list the private namespace (file names + sizes: mailbox table, per-message files). File contents stayed protected. | **Fixed** (`vfs_path_is_vmail_private`) | Found by the on-target fuzz client; re-running it against the pre-fix `svc_vfs.rs` fails with `acl listdir leak on /data/vmail/` / `FAIL acl_listdir_bypass`; passes after the fix. Host regression test `hardening_primitives`. |
| VMAIL-SEC-002 | P1 | **No login throttling**: any local process could guess mailbox passwords at IPC speed; unknown-mailbox probing was free. | **Fixed**: per-mailbox and per-caller-PID exponential backoff (1 s, 2 s, 4 s ... cap 5 min) after 5 consecutive failures; locked callers get `E_BUSY` *before* any secret comparison (no oracle). | `login_bruteforce_throttled` (on target): correct secret and unknown mailbox both return `E_BUSY` while locked, success after backoff. |
| VMAIL-SEC-003 | P2 | **Message-id aliasing**: file name used `msg_id % 10000`, ids were never wrapped/checked, so the 10,001st id would silently overwrite message 1's file. Scan trusted ids without matching them to file names or checking duplicates. | **Fixed**: ids allocated in `1..=9999` skipping live ids (`next_free_msg_id`), file name must equal embedded id, duplicates and invalid sender/recipient ids rejected at load. | Host unit tests for allocator/parser. **Not reproduced on target** (needs ~10k messages); found by code review. |
| VMAIL-SEC-004 | P3 | Table exhaustion: one sender could fill the shared 32-slot message table; one process could fill the 8-slot mailbox table. | **Fixed**: per-sender cap of 12 outstanding messages; per-process registration cap of 4. | Sender cap verified on target (`per_sender_quota_enforced`). **Registration cap is NOT tested on target** (testing it would permanently fill the persistent mailbox table). |
| VMAIL-SEC-005 | P3 | `/data` listing showed the private `vmail` directory entry to non-owners. | **Fixed** | `vfs_acl_path_variants` |
| (test bug) | - | First host fuzz run reported 287 "accepted forgeries"; this was a flaw in the test's accounting (self-cancelling bit flips, CRC-field flips with CRC repair), **not** a crypto flaw. Corrected; MAC-covered mutations are now rejected 50,000/50,000. | n/a | `fuzz_open_never_panics_and_rejects_forged_envelopes` |

## Verification performed

* Host (`cargo test -p veltrix-abi`): 8/8 PASS, including NIST SHA-256, RFC 4231 HMAC, RFC 7914 PBKDF2 vector, a
  Python-`hashlib` cross-checked PBKDF2 vector, and a 50,000-iteration fuzz of `open_local_envelope`
  (random garbage, 1-3 byte flips with and without CRC repair, truncations): never panics, no MAC-covered
  mutation accepted.
* On target (`u_vmail_fuzz`, deterministic seed `0x5EED0FF022000005`, ~1,600 IPC requests per run):
  random IPC with random tags/lengths/payloads/capability types (incl. wrong-type caps) with and without a login;
  malformed register/auth payloads; envelope byte-flip fuzz; 13 targeted malformed-header cases; quota;
  cross-mailbox read/delete sweep over ids 0..79; undersized/lying output buffers; 9 ACL path variants x 6 operations.
  Invariants checked: same service PID before/after (no crash/restart), message and mailbox counters unchanged,
  zero leaked SHM objects/pages after the process exits.
* On-disk tamper (`scripts/test_vmail.sh`): every on-disk copy of a sealed message bit-flipped -> service boots,
  rejects them (`msgs=0`); `boxes.bin` CRC corrupted -> service boots, rejects the account table (`boxes=0`),
  no fault in either case.

## Verified properties (by design, confirmed by tests)

* The service is a blind store: it never receives passwords' plaintext, passphrases, or seal keys; it stores a
  verifier hash and sealed envelopes. Sender identity is bound to the kernel-reported caller PID session.
* Sealed envelope: Encrypt-then-MAC (SHA-256 counter-mode keystream + HMAC-SHA-256 over header fields, nonce and
  ciphertext, compared in constant time); wrong key and 1-bit tampering fail.
* Shell: passwords/passphrases are read without echo and wiped after use; QEMU transcripts contain none of the
  test secrets (asserted by forbidden-marker checks); decrypted text is printed with control characters neutralised.

## Residual risks / known limitations (not fixed)

1. **Unauthenticated registration**: anyone on the machine can create mailboxes (bounded by the table size and the
   per-process cap). There is no administrator or invitation model.
2. **Lockout is also a DoS lever**: an attacker who can reach the service can keep a victim mailbox in backoff
   (max 5 minutes per failure series). Lock state is in memory and resets when the service restarts.
3. **Deleted sealed messages are not erased**: V-FS frees sectors without zeroing them; on-disk stale copies of
   sealed (encrypted) envelopes survive deletion (13 copies were present after one test session).
   Confidentiality then rests entirely on the passphrase strength.
4. **Plaintext metadata**: sender, recipient, size, time and message id are not encrypted; `msg_id` and timestamp
   are service-assigned and not covered by the MAC. `VMAIL_OP_STATUS` reveals global counts to any process.
5. **Key management is manual**: the seal key comes from a *pre-shared passphrase* via PBKDF2-HMAC-SHA-256
   (4,096 rounds, not memory-hard). This is not an asymmetric key exchange and gives no forward secrecy.
6. **Nonces are not CSPRNG output** (no entropy source yet); they are synthetic-IV derived from key, time, pid,
   counter and plaintext, so a repeat only occurs for identical plaintext.
7. **A corrupt `boxes.bin` silently yields an empty account table**, and a later registration would overwrite the
   file (messages remain but become unreachable). V-FS backup superblock recovery covers volume-level corruption only.
8. The UART RX ring silently drops input beyond its capacity (raised from 512 to 4,096 bytes for the shell tests).
9. Per-process registration cap (SEC-004) and message-id wrap (SEC-003) were not exercised on target.
10. No independent review, no physical-hardware testing, no network: `VMAIL_MODE_TREATY_HPKE_MLS` and
    `VMAIL_MODE_SMTP_TRANSPORT` remain reserved and return `E_NOSYS`.
