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

Ran after that local proof:

- Live Bridge gate to UTM Ubuntu Desktop at `ubuntu@192.168.64.3` (`ubuntu-desktop`). The SSH config host `ubuntu` (`10.211.55.5`) timed out and was not used. Windows `10.211.55.3` and `macos-vm` `192.168.64.2` did not accept SSH. The gate read `/tmp/vos-bridge-accept/readable.txt`, and the guest rejected a write to the mode-444 file, `ls /root`, and `sudo -n true`. Closing the master and deleting the short-lived credential made the old credential replay return `CREDENTIAL_REJECTED`. Evidence `reports/sovereignty-bridge.txt`, SHA-256 `de7847c1af7155daf2d289c419673357ac11347711693cf8bf4883a3e2540497`. The inner endpoint is the host `DomainRegistry`; VOS has no SSH client, so this is not an in-guest socket.
- Three separate processes, meeting `3aae9fdb7bcc`: Linux pid 39501 read the authorized file, plugin pid 39502 hashed those bytes, and Ollama `gpt-oss-20b:latest` pid 39503 returned `MODEL_ACK` from its own HTTP request. The credential was then removed. Evidence `reports/sovereignty-meeting.txt`, SHA-256 `0d4cbcf85778ced32a9f05527f40af6e2176cc509a093ca014faae1b79108925`. Budgets are test credits. `live_market=0`.
- MERCATUS `vtx_suite` passed 6/6 in `~/Veltrix-Mercatus/Veltrix-Native`. That dirty tree was not edited or committed. Opcodes 17..19 stay this branch's meter, budget, and resource operations. The bot-market engine was copied onto opcodes 20..31. Host `mercatus_suite` passed 3/3. The guest `/bin/u_vtx_mercatus` printed `live_market=0 prompt_only=denied bot=registered` and exited 0. Evidence `reports/sovereignty-mercatus.txt`, SHA-256 `642cd94c192843b00f6d11146eb931e9eabf824fdad62db81c69cd73d4618f42`. `live_market` stays 0.
- Native Federation window `/bin/u_fed_gui` calls `FED_OP_DOMAIN_DISCOVER` and showed public domain `4d89d14edca7e812e69f55f6f34b5533|bridgegate`. Diagnostics start folded. `production_clearance=false`. Screenshot `reports/sovereignty-fed-gui.png`, SHA-256 `9806f9714ae3be9eefae84d861b92040802f1c8392a7390b96d8112a7bdeca18`.
- The same public-catalog fixture passed on macOS and on the Ubuntu guest. The private id was absent. Evidence `reports/sovereignty-catalog-interop.txt`, SHA-256 `c21522fd579c9bdaef24628e34b609af4297efd156217de6f77b829c5f4a717e`.
- The same fixture passed on the iPhone 17e simulator (`B24CF111-B3CE-47ED-88C9-7F6E17F6D43C`) through `scripts/catalog_check.c`: `CATALOG_OK rows=1`. Evidence `reports/sovereignty-catalog-ios.txt`, SHA-256 `f7e94b5c314f2364858c912d921a56c065b564f712f3e624c0fa6580fc2983be`.
- The same fixture passed on Android 15 emulator `vos-catalog` (`arm64-v8a`) through `scripts/catalog_check.sh`: `CATALOG_OK rows=1`. A row containing `secret` was rejected. Evidence `reports/sovereignty-catalog-android.txt`, SHA-256 `c96ab15a14baf6649fb9142995efb7d517f7b42c9b589f1e83f59a2dae500ac1`. These two runs are the catalog rule on those systems, not full federation SDKs.
- HORIZON end-to-end regression on this image: 32 passed, 0 failed. Report `reports/horizon-e2e-20261205-210200.txt`, SHA-256 `d6ab423d0e5d930abca48836945f7ba60c6f59472e576a3df60eb93289999ca9`.
- Framebuffer check: 1280x720 and 1920x1080 matched the request. `9999x9999` fell back to 1024x768. `reports/sovereignty-display/verified.json`, SHA-256 `7f0d15d6cd1ca891e09d69c3f89b1e3d2020c2b9786c4a5f172615fa3db5ec8a`.

Ran on the next image:

- Managed `svc_crash_demo` faulted, was restarted as pids 6, 7, 8 and 9, then hit `RESTART_CAPPED`. The shell still cannot kill a managed service. After the cap, `domain create` succeeded, so federation was still up. Evidence `reports/sovereignty-faults.txt`, SHA-256 `d8bda8bf0f117f351c2e04d6e482385e60d4effa89bc7f47f62a08fb9d419e17`.
- Two `u_domain_racer` processes spent the same parent budget of 1. One returned `RACE_OK`, the other `RACE_NOSPC`, and the parent kept one child (`7cc98635defd98242830837e521d1a3d`).
- Pid 22 was given to the next process after its holder exited. That process's domain create was denied, so the holder's grant did not survive. Federation now drops grants for dead pids at the start of every call.
- Signed package upgrade was cut after disk write 374, while the journal and the new resource were on the virtual disk. The next cold boot restored the previous release and the user file. Inode exhaustion and a 153600-byte-free sector exhaustion also kept the old package. Evidence `reports/sovereignty-power-loss.txt`, SHA-256 `4353848451947ef7969f8000a160f3b5c044ce6b491160dec8c4d8905711dd6d`.
- The image that contains `/bin/u_vtx_mercatus` answered `echo soak-alive` and `domain list` for 118 samples across 7171 seconds. Every sample was alive. QEMU host RSS started at 719824 KiB and later stayed near 11 MiB. Guest memory counters were not sampled. Evidence `reports/sovereignty-soak-unified.txt`, SHA-256 `1a63a6304ac32740ce3aa9b5b6ffe7b7ef43382e19ba35da089ced8707cde669`. The earlier 7178-second log remains the previous image. `production_clearance=false` and `live_market=0`.

Still not passed, and not counted as passed:

- Windows 11 in Parallels is running and reports `10.211.55.3`, with guest tools installed. TCP/22 is closed. `prlctl exec` is refused on this edition (`available only in Parallels Desktop for Mac Pro or Business Edition`), so the catalog check did not run inside Windows.
- `macos-vm` `192.168.64.2` still does not accept SSH. The VirtualBuddy guests were not started.
- iOS, Android, and Windows federation SDKs. The iOS simulator and Android emulator ran the catalog rule only.
- `production_clearance` stays false. Status stays `native-component`. No version tag was created.

## Reproduce

`scripts/accept-sovereignty.sh` rebuilds the horizon image and runs the QEMU proofs, including the local phase-2 script.
