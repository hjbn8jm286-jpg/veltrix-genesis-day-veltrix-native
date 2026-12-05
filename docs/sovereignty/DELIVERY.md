# SOVEREIGNTY delivery status (2026-12-05)

Branch `sovereignty-0.4.0` in `~/Veltrix-Sovereignty/Veltrix-Native`. This is not a full OS release, not `native-live`, and not a physical-machine acceptance. `production_clearance=false`. EL0 group MLS remains `E_NOSYS`. VTX `live_market=0`.

## What ran

| Check | Result |
|---|---|
| Domain policy host tests | 8/8 |
| Single-VM QEMU domain boundary and reboot | pass, `reports/sovereignty-domain-qemu.txt`, SHA-256 `9c4f0cefe5b3d2b7ce77e5a3768438a79a7be8b9fb70cb2c06ea2ef24485e06e` |
| Two-node QEMU domain, treaty, restrict, wire cut, reboot | pass, `reports/sovereignty-nodes-qemu.txt`, SHA-256 `1dd73549719ee2075d1ad4d2f16178b092f50134a1e7189c95004443760ba2e7` |
| Two-node QEMU AURUM 1:1 bind, chat, letter, remote denial | pass, `reports/sovereignty-aurum-qemu.txt`, SHA-256 `dd11f1365437ce19432338ce7f3ca3f87e7cc32b17b6523af391dc8630ef9d77` |
| Existing CIVITAS treaty, treaty crypto, sovereign, RSFA/SBA tests | 44/44 when the vault sidecar is allowed to start. The federation repository was not modified |

Two nodes in the domain proof: `vos-082c5eb8` and `vos-98d7ff02`. Public root `6b00f17a6d07cbbb0fc6424d40a4b49b`, private child `4ffca2fa53c21fcb899e3d88673472ef`. The public catalog crossed the wire. The private id and every domain secret did not. After the public child was restricted, it and its grandchild left the remote catalog. The lateral treaty was accepted with `parent=-`. Cutting the relay withheld the catalog; restoring it brought the catalog back. After reboot the public root remained and the private read stayed denied.

AURUM nodes in that proof: `vos-8c5a0187` and `vos-1360696c`. A third bind returned `err=-14`. The shell `stat` of `/data/aurum/vault.bin` was not found. Remote `aurum dump` and `domain_secret` were permission denied. The chat and letter plaintext were absent from the relay bytes.

## Phase grades

| Phase | Grade | What is true |
|---|---|---|
| S0 baseline | done for this slice | Heads were audited. Isolated branch. Other dirty trees were not merged |
| S1 recursive domains | `native-component` | Create, member, visibility, lifecycle, budget, dissolve, children, restrict, persistence, two-node public catalog |
| S2 treaty | `native-component` plus existing host treaty | Native op 56 is a signed lateral treaty between two roots. It does not rewrite the Python Treaty engine |
| S3 Bridge | host-tested policy | CIVITAS SBA test covers deny-decrypt, dual consent, quota, expiry, and revocation. No Mac, Windows, or Linux VM tunnel was opened |
| S4 VTX | existing `native-component` | Cross-node `vtx_status` reports `live_market=0`. No hiring contract was added |
| S5 V-Lens meeting | blocked | Three independent agents were not convened |
| S6 flagship apps | partial | V-Mail, AURUM, VTX, and V-Lens binaries remain in the image. AURUM's two-node path above passed. The full HORIZON end-to-end suite was not re-run |
| S7 native management UI | `native-cli` | `domain` and existing `vmail fed` commands. No federation or Bridge settings GUI |
| S8 cross-platform SDK | partial | `sdk/` builds `aarch64-unknown-none` apps. iOS, Android, Windows, and Linux federation SDKs were not created |

## Chapter 65–70

Chapter 65 is covered by the two-node QEMU report: public root, public child, grandchild, private child, temporary task domain, separate agent root, hidden private discovery, parent read denied, over-budget create rejected, reboot restore.

Chapter 66 restrict is covered: the public child becomes private, the secret is replaced, remote discovery stops, and the host test records `public_to_private`. Bridge policy was not updated because there is no live tunnel. The lateral treaty does not turn either root into a child.

Chapter 67 is not accepted. The SBA unit test is not a VM file tunnel.

Chapter 68 is not accepted. There is no hired bot, no external Linux execution, and no local-model session.

Chapter 69 is accepted for the native pair checks listed above and for the existing CIVITAS host test `test_strict_two_human_private_federation_and_isolation`. Unbind, data export, and a Bridge bypass attempt were not re-run on this image. `production_clearance` stays false.

Chapter 70 is partial. The wire cut, reboot, remote secret denial, and host cycle rejection ran. Service crash, old-credential replay, concurrent budget races, Bridge abort, and resource exhaustion did not.

## Explicitly not done

- No fake Bridge open/close.
- No fake agents or hired bots.
- No web shell.
- No change to MedCore, GENESIS DAY `5365c000`, or the dirty MERCATUS ABI.
- No claim that QEMU is bare metal.
- No central decrypt. Parent governance still does not return the child secret.
- AURUM opcodes 40..47 are untouched. Domain opcodes are 48..56. `FED_CAP_ALL` does not include `FED_CAP_DOMAIN_CREATE`.

## Phase 2 local proofs (2026-12-05, still not a release)

`reports/sovereignty-phase2-local.txt`, SHA-256 `23e3f963f6dfa4914cd44fd613fe6d62b1d7903869fe86b8baab7e7329dc7af7`.

Passed on the existing image, without rebuilding the domain or AURUM services:

- One side unbound. The retired binding no longer sends. `aurum export` still contained the personal memory. `production_clearance=false`.
- The other node’s `aurum dump` stayed permission denied.
- `vtx status` reported `live_market=0`. A test budget of 1 accepted the first meter charge and rejected the next one as insufficient. That balance is a local test credit, not a supplier balance.
- A ninth domain level returned `err=-15`. A second child that did not fit the parent budget returned no space.

Not run, and not counted as passed:

- Real Bridge tunnel. Ubuntu Desktop 26.04 is running under UTM, and SSH host `ubuntu` is configured at `10.211.55.5`, but the live SSH session was not approved. No file was read, no gate was closed, and no old credential was replayed.
- Windows and the other fleet nodes.
- Merge of the uncommitted MERCATUS ABI. That tree now changes 19 files, including `crates/abi/src/lib.rs`, and defines bot, hire, budget, and passport operations at 20..31. This branch still uses meter and budget at 17..19. The dirty tree was not overwritten and was not copied in.
- Three separate bots, a V-Lens meeting, and a meeting Bridge.
- Native Federation or Bridge settings UI.
- Service-crash recovery, Bridge abort, credential replay, concurrent budget races, and PID reuse.
- Full HORIZON end-to-end regression, 720p/1080p rerun, and the two-hour final-image run. There is no new unified image yet, so an intermediate run would not satisfy that gate.
- macOS, Linux, Windows, iOS, and Android federation SDKs.

The release gate in the phase-2 order is not met. No version tag was created.

## Reproduce

`scripts/accept-sovereignty.sh` rebuilds the horizon image and runs the QEMU proofs, including the local phase-2 script.
