# Veltrix OS 0.1.0 (Awakening Alpha) — Acceptance Report

- **Branch**: `awakening-0.1.0`
- **Target Architecture**: AArch64 (`aarch64-unknown-uefi` kernel + `aarch64-unknown-none` EL0 ELF64 userspace)
- **Test Environment**: QEMU 11.1.3 ARM64 (`virt`, GICv3, HVF, 512 MiB RAM, EDK2 UEFI, VirtIO-Blk x2, VirtIO-Net user-mode NAT) — **virtual hardware environment, NOT physical bare-metal acceptance**.

---

## 1. Awakening 0.1.0 Deliverables Summary (10 / 10 Complete)

| # | Deliverable | Implementation | Verification Evidence |
|---|---|---|---|
| 1 | Full Native Shell (`v_shell`) | `userspace/apps/src/v_shell.rs` | Live UART RX + automated suite: `help`, `version`, `uname`, `ls`, `cat`, `write`, `cp`, `mv`, `rm`, `mkdir`, `stat`, `sync`, `pkg`, `config`, `net`, `dmesg`, `log`, `ps`, `mem`, `uptime`, `services`, `run`, `clear`, `exit` |
| 2 | Independent Userspace Program Execution | `v_loader` + `v_init` + `SYS_PROC_SPAWN_SHM` | Dynamically loads & executes ELF64 apps from both RO `/bin/*` and writable `/data/apps/*` without kernel rebuild |
| 3 | File & Directory Management | `svc_vfs` + `v_shell` (`cp`, `mv`, `mkdir`, `rm`, `stat`, `sync`) | Zero-copy V-SHM copy (`cp /boot/motd.txt /data/motd_cp.txt`), move (`mv`), read-back, delete (`rm`) |
| 4 | Native App Install & Uninstall | `v_shell` `pkg list\|install\|run\|uninstall` + `/data/etc/packages.db` | Validates ELF64 AArch64 header, installs `/bin/u_ext_hello` & SDK `/bin/sdk_hello` to `/data/apps/`, executes both, uninstalls `hello_app` cleanly |
| 5 | Persistent System Configuration | `v_shell` `config show\|get\|set` on `/data/etc/system.conf` | `config set hostname veltrix-alpha-node1` persisted & verified across cold reboot |
| 6 | VirtIO Network Device Driver | `crates/virtio/src/net.rs` + `crates/nexus/src/lib.rs` (`SYS_NET_INFO/TX/RX`) | Self-developed VirtIO-MMIO net driver supporting **both legacy v1 & modern v2** (`dev=0 mmio=0x0a003a00 irq=77 mac=52:54:00:12:34:56`), capability-gated (`RIGHT_NET_RX\|RIGHT_NET_TX`) |
| 7 | Userspace TCP/IP Network Service | `userspace/apps/src/svc_net.rs` (`veltrix.net`) | Isolated EL0 stack: Ethernet II, ARP + cache, IPv4, ICMP Echo (`PING 10.0.2.2 reply rtt=0 ms`), UDP echo (`UDP_ECHO:veltrix_udp_ping`), TCP 3-way handshake + HTTP/1.0 GET + FIN (`VELTRIX_HTTP_OK_010 path=/health`) |
| 8 | System Log & Diagnostics Center | `userspace/apps/src/svc_log.rs` (`veltrix.log`) | Isolated EL0 syslog ring buffer (32 entries), `dmesg`, `log stats`, `log write`, V-SHM dump, `log persist` -> `/data/var/syslog.log` |
| 9 | Standalone Distribution Image | `scripts/mkdist.sh` -> `target/dist/veltrix-0.1.0-alpha-aarch64/` | Produces slim interactive `BOOTAA64.EFI` (298,496 bytes), `bootfs.img` (2 MiB VFS0), `sdk_hello.elf` (8,856 bytes), `MANIFEST.json` (SHA-256), and `run-alpha.sh` |
| 10 | Native Application SDK v0.1 | `sdk/` (`README.md`, `bin/veltrix-build-app`, `templates/sdk_hello/`) | Builds independent Rust `no_std` AArch64 ELF64 binary (`sdk_hello.elf`, 8,856 bytes) against `libveltrix` + `veltrix-abi`; installed & executed live on Veltrix OS Alpha |

---

## 2. Verification Results

1. **Awakening 0.1.0 Full E2E Regression (`./scripts/test_awakening.sh 5`)**:
   - **5 / 5 consecutive cold boots PASS** (`awakening_pass=5 awakening_fail=0 total=5 dist_ok=1`).
   - Every round verified all 16 Alpha markers (Foundation regression + VirtIO-Net + `svc_log` + `svc_net` + `config` + `cp/mv/rm` + `pkg install/run/uninstall` + SDK `sdk_hello` + live ICMP ping + live host UDP echo + live host HTTP/1.0 GET + syslog persist + zero-leak teardown `leaked=0`).
2. **Standalone Distribution Image + Cold-Reboot Persistence Verification**:
   - Booted `target/dist/veltrix-0.1.0-alpha-aarch64` directly via QEMU HVF with real stdin -> UART RX and reused persistent `data-1.img` from a prior run:
   - **7 / 7 PASS**: `interactive_boot`, `config_persisted` (`veltrix-alpha-node1`), `pkg_persisted` (`sdk_hello`), `sdk_ran_after_reboot` (`[sdk:hello] Veltrix Native SDK 0.1.0 app running`), `syslog_persisted` (`awakening_alpha_verified`), `net_online_in_dist` (`ip=10.0.2.15`), `net_ping_in_dist` (`PING 10.0.2.2 reply rtt=0 ms`).
3. **Historical Build Compatibility & Host ELF Fuzzing**:
   - `cargo test -p veltrix-elf --target aarch64-apple-darwin`: **11 / 11 PASS** (including 50,000-input fuzz test).
   - All 8 kernel feature profiles compile cleanly: `genesis`, `pulse`, `life`, `nexus`, `foundation`, `awakening`, `interactive`, `stability_1h`.

---

## 3. Known Limitations (Alpha Scope)

- **Virtual Hardware Only**: Tested on QEMU ARM64 HVF (`virt` + VirtIO-MMIO). Bare-metal hardware drivers (PCIe/NVMe/xHCI/NIC) are future milestones.
- **Networking**: Static SLIRP IPv4 config (`10.0.2.15/24`, gw `10.0.2.2`); single-connection blocking TCP client; no DHCP/DNS/TLS yet.
- **Single-Core Stable Kernel**: Multi-core SMP remains strictly isolated on experimental branch `smp-experimental` until dedicated concurrency stress verification completes.
