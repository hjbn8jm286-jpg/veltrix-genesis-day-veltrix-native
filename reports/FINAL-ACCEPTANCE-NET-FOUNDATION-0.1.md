# VOS Network Foundation 0.1 — Final Acceptance Report

Date: 2026-12-04 (UTC+8)
Worktree: `/Users/dangzihao/Documents/ChatGPT/Veltrix-Native-net01`
Branch: `net-foundation-0.1`
HEAD: `a76846f`
Base tag: `net-foundation-0.1-base` → `00b34c8`
Freeze tag (untouched): `net-foundation-0.1-freeze` → `f91449f`
Hardware scope: QEMU 11.1.3 aarch64 HVF virt only — **not** physical ARM64

## Authorization Scope Compliance

| Constraint | Status |
| --- | --- |
| Tasks 1–7 continuous execution | Done |
| `veltrix-federation` unmodified | Confirmed (`git status` clean @ `3320691`) |
| MedCore / Veltrix Bridge / host boot partition untouched | Confirmed (out of worktree) |
| No invented crypto / no plaintext TLS downgrade | Confirmed by RNG/TLS/V-Mail net suites |
| No E2EE claim without real crypto verification | Honest: transport = TLS 1.3; payload = PBKDF2+CTR+HMAC; HPKE ready in SDK; MLS blocked; V-Mail Treaty HPKE/MLS = `E_NOSYS` |

## Task Completion Map

| Task | Commit | Verdict |
| --- | --- | --- |
| 1 Network hardening | `e68aa42` | PASS |
| 2 V-SHM transport | `82fb6a0` | PASS |
| 3 Full TCP + 2-VM | `d68a087` | PASS |
| 4 CSPRNG fail-closed | `a5ba970` | PASS |
| 5 TLS 1.3 rustls | `483c0d9` | PASS |
| 6 V-Mail native net | `66f128a` | PASS |
| 7 Federation SDK prep | `1da6c77` | PASS |
| Soak harness upgrade | `4bc1b5a` | PASS |
| SHM cap leak fix (found in final soak) | `a76846f` | PASS |

## Final Regression Evidence (`a76846f`)

Host unit tests:

- `veltrix-abi` 10/10
- `veltrix-elf` 11/11 (incl. 50k fuzz)
- `veltrix-rng` 4/4
- `veltrix-tls` 11/11
- `veltrix-federation-sdk` 8/8

QEMU / script suites:

| Suite | Result | Evidence |
| --- | --- | --- |
| Life | `pass=1 fail=0` | `reports/life-boot-summary-20261204-052625.txt` |
| Nexus | `pass=1 fail=0` | `reports/nexus-boot-summary-20261204-052634.txt` |
| Foundation | `boot_pass=1 persist_ok=1 ext_hotupdate_ok=1` | `reports/foundation-boot-summary-20261204-052643.txt` |
| Awakening | `awakening_pass=1 dist_ok=1` | terminal batch + mkdist `git_commit=a76846f` |
| V-Mail offline | `boot_pass=1 persist_ok=1` (56 markers + tamper + SB recover) | `reports/vmail-acceptance-summary-20261204-052923.txt` |
| Dist V-Mail cold reboot | `dist_vmail_pass=28 fail=0` | `reports/dist-vmail-cold-reboot-20261204-053121.txt` |
| Two-VM TCP | `net2vm_pass=45 fail=0 rst_seen=0` | `reports/net-two-vm-tcp-20261204-053153.txt` |
| RNG fail-closed | `rng_pass=15 fail=0` | `reports/rng-failclosed-20261204-053231.txt` |
| TLS E2E | `tls_e2e_pass=24 fail=0 mitm_flipped=1` | `reports/tls-e2e-20261204-053256.txt` |
| V-Mail TLS net | `vmail_net_pass=63 fail=0 mitm_flipped=1` | `reports/vmail-net-20261204-053324.txt` |
| Federation SDK | `FEDERATION_SDK_ALL_PASS` | `reports/federation-sdk-20261204-053421.txt` |

## ≥30-Minute Dual-VM Stability Soak

Command: `./scripts/test_net_soak.sh` (default `SOAK_SECONDS=1830`)

Raw report: `reports/net-soak-20261204-074038.txt`

```
soak_loop_s=2728 total_wall_s=2747 requested_s=1830
udp_ok=637 udp_fail=0 tcp_ok=127 tcp_fail=0
conc_ok=4 conc_fail=0 vmail_tls_ok=4 vmail_tls_fail=0 sdk_ok=5 sdk_fail=0
sock_leak_events=0 pmm_leak=0 shm_leaks=0 secret_leak=0 panic_markers=0
pmm_free_pages_A/B start=end=128616
SHM objects timeline: always 0/0
```

Notes:

- Wall clock exceeded 30 minutes (`2747s`) because mid-soak V-Mail TLS / SDK checkpoints temporarily slowed the UDP cadence (visible gap between `t≈1435` and final sample). Fail counters remained zero throughout.
- Pre-fix soak on `4bc1b5a` exposed a real SHM object growth (`shmObj` climbing 0→4, ~1 page/mail). Root cause: caller RO SHM caps in `vmail_peer_send_envelope` / `vmail_peer_deliver_inbound` were not closed after successful IPC. Fixed in `a76846f`; post-fix soak holds `shm_leaks=0` and constant PMM free pages.

## Security Audit Checklist

| Check | Result |
| --- | --- |
| Memory / PMM leak | PASS (`pmm_leak=0`, free pages constant) |
| Socket / waiter leak | PASS (`sock_leak_events=0`; end state 1 listener only) |
| SHM object leak | PASS (`shm_leaks=0` after `a76846f`) |
| IPC overreach | PASS (net/vmail ACL + cap attenuation tests) |
| Network service blocking | PASS (non-blocking + concurrent suites) |
| Data loss / persistence | PASS (V-Mail cold reboot + outbox recovery) |
| TLS security | PASS (rogue CA / wrong SAN / expired / plaintext trap / MITM bit-flip) |
| Multi-client concurrent TCP | PASS (`conc_ok>=1`, soak `conc_ok=4`) |
| Dual-VM communication | PASS (TCP 45/45, TLS 24/24, V-Mail net 63/63, soak) |
| Log secret hygiene | PASS (hidden prompts + dmesg audits) |
| Aikido remote scan | **Not performed** — MCP requires interactive user sign-in |

## Remaining Blockers (Honest)

1. **OpenMLS `#![no_std]`**: blocked by `rayon` / `thiserror` / `tls_codec` std I/O. Group MLS needs authenticated endpoint sidecar or future alloc-only TreeKEM.
2. **V-Mail E2EE**: still PBKDF2 passphrase envelope + TLS 1.3 transport. Native HPKE is ready in `veltrix-federation-sdk` EL0, but V-Mail Treaty HPKE/MLS wiring + key directory sync wait on **Phase 6.1** authorization. Do **not** claim end-to-end encryption beyond local sealed + TLS peer.
3. **Physical ARM64**: not hardware-tested; all proofs are QEMU virt/HVF.
4. **Aikido**: remote security scan not run (login required).
5. **Cross-repo live Federation gateway**: `veltrix-federation` intentionally untouched; live integration gated on Phase 6.1.

## Next Agent Takeover Conditions

- Work only in `Veltrix-Native-net01` on `net-foundation-0.1` unless Phase 6.1 expands scope.
- Do not redo Tasks 1–7; start from remaining blockers above.
- Keep `net-foundation-0.1-freeze` (`f91449f`) and `net-foundation-0.1-base` (`00b34c8`) intact.
- Prefer renewing hub lease `Veltrix-Native-net01` before long QEMU soaks; clean `target/qemu-*` after every run.
