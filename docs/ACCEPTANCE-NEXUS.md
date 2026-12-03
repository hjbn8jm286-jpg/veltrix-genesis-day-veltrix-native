# Veltrix Kernel Nexus 0.0.4 — Acceptance

**RESULT: PASS** (real QEMU aarch64 virt + HVF hardware execution; zero mocks)

Previous stable milestones remain untouched:
- Genesis 0.0.1: tag `v0.0.1-genesis` (`c3e612e`)
- Pulse 0.0.2: tag `v0.0.2-pulse` (`bf94927`)
- Life 0.0.3: tag `v0.0.3-life` (`5b40c48`)

## Criteria

| # | Requirement | Status | Real Evidence |
|---|---|---|---|
| 1 | Native IPC mechanism | PASS | `crates/nexus`: kernel endpoints with `SYS_EP_CREATE`, `SYS_IPC_SEND`, `SYS_IPC_RECV`, synchronous `SYS_IPC_CALL`, one-shot `SYS_IPC_REPLY`, atomic blocking (`block_current_locked`), and IPC capability transfer (`calls=11`, `replies=9`, `cap-xfer` verified) |
| 2 | Capability-based access control | PASS | Per-process `CSpace` (handles `1..31`), least-privilege `ServiceAuthority`, strict monotonic attenuation (`SYS_CAP_DERIVE`), unprivileged `u_nexus_unpriv` & client attenuation tests (`cap_denies=8`, all `E_PERM` enforced) |
| 3 | Userspace system services | PASS | Real EL0 Rust ELF64 binaries: `svc_kv` (`veltrix.kv`), `svc_echo` (`veltrix.echo`), `svc_faulty` (`veltrix.faulty`) serving concurrent IPC requests in isolated EL0 address spaces |
| 4 | Service registration & discovery | PASS | Capability-gated `SYS_SVC_REGISTER` (`RIGHT_SVC_REGISTER` + `RIGHT_RECV\|RIGHT_GRANT`) & `SYS_SVC_LOOKUP` (mints strictly attenuated `RIGHT_SEND`-only endpoint caps); `svc_reg=4`, `svc_lkp=5` |
| 5 | Process fault isolation mechanism | PASS | `on_process_terminate` hook tears down dead endpoints, unregisters dead services, destroys CSpaces, and immediately wakes pending `SYS_IPC_CALL` callers with `E_PIPE` (`fault_cleanups=7`) |
| 6 | Service crash does not crash kernel | PASS | `svc_faulty` triggers NULL deref (`ec=36, far=0x0`) AND restarted `svc_faulty_2` triggers illegal kernel write (`ec=36, far=0x40000000`) mid-request → callers unblock cleanly with `E_PIPE`, `svc_kv` retains `"os"="veltrix-0.0.4"`, `svc_echo` keeps serving, service restart succeeds, zero PMM leaks (`leaked=0`) |
| 7 | Full automated regression | PASS | `scripts/test_nexus.sh 10` → **10/10 PASS** (all 28 Pulse + Life + Nexus markers verified per boot) + 5/5 host ELF unit tests |

## 10× Independent Boot Regression Summary (verbatim)

```
Veltrix Kernel Nexus 0.0.4 regression test
date=2026-12-03T01:08:35Z
qemu=/Users/dangzihao/Veltrix-Native-tools/cellar/qemu/11.1.3/bin/qemu-system-aarch64
efi=/Users/dangzihao/Documents/ChatGPT/Veltrix-Native/third_party/edk2-aarch64-code.fd
rounds=10
---
PASS round=1 (all 28 markers verified)
PASS round=2 (all 28 markers verified)
PASS round=3 (all 28 markers verified)
PASS round=4 (all 28 markers verified)
PASS round=5 (all 28 markers verified)
PASS round=6 (all 28 markers verified)
PASS round=7 (all 28 markers verified)
PASS round=8 (all 28 markers verified)
PASS round=9 (all 28 markers verified)
PASS round=10 (all 28 markers verified)
---
pass=10 fail=0 total=10
RESULT=PASS
```

## Known Scope / Honest Limits

- Single-core CPU0 scheduling only (SMP multi-core bring-up is future work).
- Fixed-size kernel tables (`MAX_PROCS=32`, `MAX_THREADS=64`, `MAX_ENDPOINTS=32`, `MAX_CAPS_PER_PROC=32`, `MAX_SERVICES=16`, inline 48-byte `IpcMsg` payload); no dynamic page-out or large shared-memory IPC buffers yet.
- Userspace ELF64 binaries are embedded into the kernel image as an in-memory boot archive (no persistent block/filesystem driver yet).
- Tested on QEMU `virt,gic-version=3` with macOS HVF; not yet tested on bare physical ARM64 hardware.

## Reproducible Build & Test Commands

```bash
cd /Users/dangzihao/Documents/ChatGPT/Veltrix-Native
# Host unit tests
cargo test -p veltrix-elf --target aarch64-apple-darwin
# Build all 14 userspace ELF64 binaries + UEFI kernel image
./scripts/build.sh
# Run 10-round full regression (Pulse 0.0.2 + Life 0.0.3 + Nexus 0.0.4)
./scripts/test_nexus.sh 10
# Interactive boot
./scripts/run.sh
```
