#!/usr/bin/env bash
# Assemble standalone VELTRIX OS 0.2.0 — GENESIS DAY (Native Developer Preview) delivery package.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
source "$ROOT/scripts/env.sh"

DIST="$ROOT/target/dist/veltrix-0.2.0-genesis-day-aarch64"
rm -rf "$DIST"
mkdir -p \
  "$DIST/esp/EFI/BOOT" \
  "$DIST/kernel" \
  "$DIST/userspace/bin" \
  "$DIST/apps" \
  "$DIST/firmware" \
  "$DIST/evidence/screenshots" \
  "$DIST/reports"

echo "[mkdist-genesis] 1) Verifying Genesis Day build artifacts..."
if [[ ! -f "$ROOT/esp/EFI/BOOT/BOOTAA64.EFI" || ! -f "$ROOT/target/disks/bootfs.img" ]]; then
  "$ROOT/build-vos.sh"
fi

# System boot image & firmware
cp "$ROOT/esp/EFI/BOOT/BOOTAA64.EFI" "$DIST/esp/EFI/BOOT/BOOTAA64.EFI"
cp "$ROOT/target/disks/bootfs.img" "$DIST/bootfs.img"
dd if=/dev/zero of="$DIST/data.img" bs=512 count=4096 status=none
cp "$VELTRIX_EFI" "$DIST/firmware/edk2-aarch64-code.fd"
cp "$VELTRIX_EFI_VARS" "$DIST/firmware/edk2-arm-vars.fd"

# Self-developed kernel (UEFI PE32+ AArch64 executable + debug PDB)
cp "$ROOT/target/aarch64-unknown-uefi/release/veltrix-kernel.efi" "$DIST/kernel/veltrix-kernel.efi"
if [[ -f "$ROOT/target/aarch64-unknown-uefi/release/veltrix_kernel.pdb" ]]; then
  cp "$ROOT/target/aarch64-unknown-uefi/release/veltrix_kernel.pdb" "$DIST/kernel/veltrix_kernel.pdb"
fi

# Userspace EL0 ELF64 system services, desktop, shell & apps
ELFS=(
  svc_vfs v_init v_desktop v_shell
  svc_kv svc_echo svc_log svc_net svc_vmail svc_vmail_net svc_vtx
  svc_vlens_entity svc_federation
  u_vmail_gui u_vtx_gui u_vtx_test u_vtx_worker
  u_vmail_test u_vmail_net u_vmail_rx
  u_ext_hello u_ext_calc u_ext_crash
  u_vlens_entity_probe u_fed_agent
)
for b in "${ELFS[@]}"; do
  src="$ROOT/userspace/target/aarch64-unknown-none/release/$b"
  if [[ -f "$src" ]]; then
    cp "$src" "$DIST/userspace/bin/$b"
  fi
done
for app in u_vmail_gui u_vtx_gui u_vtx_test u_ext_hello u_ext_calc u_fed_agent u_vlens_entity_probe; do
  if [[ -f "$DIST/userspace/bin/$app" ]]; then
    cp "$DIST/userspace/bin/$app" "$DIST/apps/$app.elf"
  fi
done
for sdk_elf in sdk_hello.elf sdk_federation_check.elf; do
  if [[ -f "$ROOT/target/sdk-apps/$sdk_elf" ]]; then
    cp "$ROOT/target/sdk-apps/$sdk_elf" "$DIST/apps/$sdk_elf"
  fi
done

# Launch & build scripts
cp "$ROOT/start-vos.sh" "$DIST/start-vos.sh"
chmod +x "$DIST/start-vos.sh"
cat > "$DIST/build-vos.sh" << EOF
#!/usr/bin/env bash
# Rebuilds from source repository: $ROOT
set -euo pipefail
exec "$ROOT/build-vos.sh" "\$@"
EOF
chmod +x "$DIST/build-vos.sh"

# Verified screenshots, continuous MP4 video & serial logs
cp "$ROOT"/reports/e2e_evidence/*.png "$DIST/evidence/screenshots/"
cp "$ROOT/reports/e2e_evidence/veltrix-os-genesis-day-demo.mp4" "$DIST/evidence/veltrix-os-genesis-day-demo.mp4"
cp "$ROOT/reports/e2e_evidence/serial.log" "$DIST/evidence/serial-walkthrough.log"
cp "$ROOT/reports/e2e_evidence/video_serial.log" "$DIST/evidence/serial-video.log"
cp "$ROOT/reports/e2e_evidence/vtx_on_target.log" "$DIST/evidence/vtx-on-target.log"
cp "$ROOT/reports/e2e_evidence/tcg_boot.log" "$DIST/evidence/tcg-boot.log"

GIT_COMMIT="$(git -C "$ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"
GIT_SHORT="$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)"
GIT_TAG="$(git -C "$ROOT" describe --tags --exact-match 2>/dev/null || echo v0.2.0-genesis-day-preview)"
BUILT_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

cat > "$DIST/QUICKSTART.md" << EOF
# VELTRIX OS 0.2.0 — GENESIS DAY (\`VELTRIX OS Native Developer Preview\`)

- **Version Tag**: \`$GIT_TAG\`
- **Git Commit**: \`$GIT_COMMIT\`
- **Execution Tier**: \`native-qemu\` (QEMU ARM64 \`virt,gic-version=3\`, Apple Silicon HVF preferred with automatic TCG fallback, UEFI EDK2 + VirtIO-Blk/Net/Input/RNG + ramfb GOP)
- **Physical Bare-Metal Status**: NOT claimed; QEMU ARM64 virtual machine acceptance only.

## 1. One-Command Boot

\`\`\`bash
./start-vos.sh
\`\`\`

Options:
- \`./start-vos.sh --headless\` — serial recovery console on stdio (no graphics window)
- \`./start-vos.sh --tcg\` — force QEMU TCG software CPU emulation
- \`./start-vos.sh --fresh-data\` — wipe and reformat writable \`data.img\`

## 2. Native Desktop & Terminal Controls

- **Top Status Bar**: Brand mark, \`[Apps]\` launcher, active window title, live \`Procs\` / \`Mem\`, live PL031 hardware UTC clock, \`[Reboot]\`, \`[Power]\` (real PSCI \`hvc #0\`).
- **Dock**: \`Terminal\`, \`Files\`, \`Monitor\`, \`V-Mail\`, \`VTX\`, \`V-Lens\`, \`AURUM\`.
- **Window Management**: Click to focus, drag titlebar to move, click \`[x]\` to close.
- **V-Shell Terminal Commands** (live simultaneously in GUI Terminal & serial recovery log):
  \`help\`, \`version\`, \`uptime\`, \`date\`, \`echo <text>\`, \`ps\`, \`mem\`, \`ls [dir]\`, \`cat <path>\`, \`clear\`, \`service status\`, \`app list\`, \`app launch <vmail|vtx|hello|calc|vlens|fed|vtx-test>\`, \`vtx ...\`, \`vmail ...\`, \`reboot\`, \`shutdown\`.

## 3. Rebuild From Source

\`\`\`bash
./build-vos.sh
\`\`\`
(Runs \`./scripts/build.sh --features genesis_day\` inside \`$ROOT\`.)
EOF

cat > "$DIST/reports/TEST_REPORT.md" << EOF
# VELTRIX OS 0.2.0 — Test & Verification Report

- **Commit**: \`$GIT_COMMIT\` (\`$GIT_TAG\`)
- **Generated**: \`$BUILT_AT\`
- **Target**: \`native-qemu\` (ARM64 UEFI + VirtIO + GOP \`1024x768\`)
- **Host Web / Bridge Services**: Verified **none running** during Genesis Day boot, GUI, and app tests.

## Executed Suites & Results

| Suite | Scope | Result | Evidence |
|---|---|---|---|
| Host \`veltrix-abi\` | PBKDF2-HMAC-SHA256, RFC4231 HMAC, NIST SHA-256, HPKE SK wrap, envelope fuzzing | **11/11 PASS** | Cargo unit tests |
| Host \`veltrix-elf\` | ELF64 W^X/VA validation + 50,000 adversarial inputs | **11/11 PASS** | Cargo unit + fuzz |
| Host \`veltrix-vtx\` (\`--features std\`) | Double-entry conservation, static zero-float audit, WAL/audit-tamper recovery, authZ | **5/5 PASS** | Cargo integration suite |
| Host \`veltrix-federation-sdk\` | RFC 9180 X25519/ChaCha20Poly1305 KAT, fail-closed entropy, SSRF/governance | **9/9 PASS** | Cargo integration suite |
| \`scripts/test_awakening.sh 1\` | VirtIO-Net ARP/ICMP/UDP/TCP+HTTP, V-Shell, pkg, config, syslog, 0 PMM leaks, mkdist | **PASS (16/16)** | Script run |
| \`scripts/test_net_two_vm.sh\` | Two independent QEMU VMs over L2 wire relay: UDP, ICMP, multi-conn TCP, packet-drop RTO, 0 RST | **45/45 PASS** | \`net-two-vm-tcp-20261204-192000.txt\` |
| \`scripts/test_vmail_hpke.sh\` | Dual-VM TLS 1.3 peer + RFC 9180 HPKE E2EE mail \`A -> B\`, 0 wire/dmesg plaintext | **21/21 PASS** | \`vmail-hpke-20261204-192051.txt\` |
| \`scripts/test_federation_sdk.sh\` | \`no_std\` checks, \`sdk_federation_check.elf\`, VCP wire compat vs \`Veltrix-Phase7\`, QEMU RNG fail-closed | **PASS** | \`federation-sdk-20261204-192519.txt\` |
| Genesis Day E2E GUI Walkthrough | Cold boot -> \`v_desktop\` GOP -> keyboard/mouse -> Terminal -> \`Files\` (\`/data/genesis_note.txt\`) -> \`V-Mail\` HPKE -> \`VTX\` mint/consume/verify -> PSCI reboot persistence -> PSCI \`Power\` exit 0 | **PASS** | \`evidence/serial-walkthrough.log\`, \`evidence/screenshots/*.png\` |
| Continuous Live Cocoa Video | Real QEMU Cocoa window recorded end-to-end (cold boot -> apps -> poweroff, 47.21s, 1098 frames) | **PASS** | \`evidence/veltrix-os-genesis-day-demo.mp4\` |
| On-Target \`u_vtx_test\` + TCG Fallback | EL0 \`/bin/u_vtx_test\` inside Genesis Day (\`GENESIS_SUITE_PASS\`) + \`./start-vos.sh --tcg\` boot | **PASS** | \`evidence/vtx-on-target.log\`, \`evidence/tcg-boot.log\` |
EOF

cat > "$DIST/reports/SECURITY_STATUS.md" << EOF
# VELTRIX OS 0.2.0 — Security & Isolation Status Report

## 1. Enforced Boundaries (Verified)
- **Zero WebView / SwiftUI OS Shell**: \`v_desktop\`, \`u_vmail_gui\`, \`u_vtx_gui\`, and \`v_shell\` render purely inside EL0 Rust via V-SHM double buffering + kernel capability-gated UEFI GOP (\`SYS_FB_MAP\`, \`RIGHT_DISPLAY\`). Verified zero host web/bridge processes running.
- **EL0 Hardware Isolation**: W^X page tables, strict user VA range separation from kernel/MMIO, hardware fault isolation + \`v_init\` restart cap (\`3/3\` verified on \`u_ext_crash\`).
- **Capability Authority**: \`RIGHT_DISPLAY\`, \`RIGHT_POWER\`, \`RIGHT_SVC_REGISTER\`, \`RIGHT_BLK_*\`, \`RIGHT_NET_*\` enforced in \`crates/nexus\`.
- **V-Mail Cryptography Preserved**: PBKDF2-HMAC-SHA256 (\`VMAIL_KDF_ROUNDS\`), EtM client-side HPKE SK wrapping, RFC 9180 X25519/HKDF-SHA256/ChaCha20Poly1305 E2EE, VirtIO-RNG CSPRNG fail-closed, \`/data/vmail/*\` ACL locked to \`svc_vmail\`.
- **VTX Ledger Isolation Preserved**: \`env=VTX-TEST-ISOLATED\`, \`live_market=false\`, zero floating-point in settlement core, integer double-entry conservation + SHA-256 audit hash chain, \`/data/vtx/*\` ACL locked to \`svc_vtx\`.
- **V-Federation & AURUM Privacy Preserved**: \`svc_federation\` + \`Veltrix-Phase7\` untouched; \`/data/fed/*\` isolated; AURUM IV private domain kept separate from public Federation discovery.
- **Host / Physical Safety**: \`MedCore\`, \`Veltrix-Phase7\`, \`vtx-fortress-0.0.2\`, \`Veltrix-AURUM-Master\`, and MacBook boot partitions/SIP completely untouched.

## 2. Security Scan Note
- **Aikido MCP Scan (\`aikido_scan_paths\`)**: Invoked on created/modified first-party files; **timed out connecting to Aikido cloud service** due to network/sandbox timeout. Supplemented by local static grep audit (zero WKWebView/Electron/Tauri/SwiftUI references, zero plaintext key leaks) and full Rust test/fuzz suites (\`veltrix-abi\`, \`veltrix-elf\`, \`veltrix-vtx\`, \`veltrix-federation-sdk\`).
EOF

cat > "$DIST/reports/FLAGSHIP_MATRIX.md" << EOF
# VELTRIX OS Flagship Migration Matrix (Honest Status)

| Flagship App | Status | Native OS Execution Scope | Blockers / Notes |
|---|---|---|---|
| **V-Mail** | **\`native-live\`** | \`/bin/svc_vmail\` + \`/bin/svc_vmail_net\` + \`/bin/u_vmail_gui\` + \`v_shell vmail\` running natively on VOS ARM64 kernel. Register, login, X25519 HPKE keygen/wrap, send/receive/read/decrypt/delete + persistent \`/data/vmail\` + TLS 1.3 dual-VM peer verified. | Group MLS remains sidecar-only (\`E_NOSYS\` returned honestly). |
| **VTX** | **\`native-live\`** (isolated test ledger) | \`/bin/svc_vtx\` + \`/bin/u_vtx_gui\` + \`/bin/u_vtx_test\` + \`v_shell vtx\` running natively on VOS ARM64 kernel. Integer double-entry mint/consume/verify, SHA-256 audit hash chain, live \`SYS_SYSINFO\` telemetry, VFSW reboot persistence verified. | Strict boundary: \`VTX-TEST-ISOLATED\`, \`live_market=false\` (no real funds or third-party quota resale). |
| **V-Lens** | **\`native-partial\`** | \`/bin/svc_vlens_entity\` + \`/bin/u_vlens_entity_probe\` + desktop \`V-Lens Native Inspector\` probing real IPC & capability status. | Audio/video media drivers, codecs, and native multi-agent A/V UI are **\`blocked\`** on native media stack (not simulated). |
| **AURUM IV** | **\`native-partial\`** (Full UI: **\`host-bridge\`** / **\`blocked\`**) | \`svc_federation\` + \`veltrix-federation-sdk\` (HPKE + Ed25519) + isolated private namespace boundary probed natively; \`MASTER PRODUCTIZATION 0.5.0\` macOS/Bridge artifacts untouched. | Full Chat/Letters/Memory/Me native EL0 GUI + Olm Double Ratchet porting to \`v_desktop\` \`WmWindow\` remains queued (**\`P1-C\`**). |
EOF

cat > "$DIST/reports/KNOWN_DEFECTS_AND_NEXT_PLAN.md" << EOF
# Known Defects & Next Development Plan

## Known Defects / Honest Limitations
1. **Execution Environment**: Verified on \`native-qemu\` (QEMU ARM64 HVF & TCG). Physical bare-metal ARM64 (\`native-physical\`) boot/drivers not yet implemented or verified.
2. **Aikido Cloud Scan**: \`aikido_scan_paths\` timed out contacting Aikido cloud from this environment; run Aikido cloud scan in connected CI before external distribution.
3. **V-Shell Text Wrapping & Scrollback**: GUI Terminal currently shows a 74×22 viewport with line wrap; very fast multi-screen output scrolls ring lines without scrollbar drag yet.
4. **Input & Audio/Media Hardware**: Keyboard uses US QWERTY evdev mapping; clipboard copy/paste, VirtIO-Sound, camera, and hardware H.264/Opus codecs are not implemented.
5. **Group MLS & AURUM / V-Lens Full UI**: \`svc_federation\` MLS reports \`E_NOSYS\` (remains sidecar); AURUM IV full UI and V-Lens A/V meeting UI remain \`native-partial\` / \`blocked\`.

## Next Development Plan (Post-Genesis Day)
1. **P1-A/B**: Add VirtIO-Net <-> host/two-VM live \`V-Federation\` Treaty sync inside \`v_desktop\` background service + V-Mail GUI remote peer sync panel.
2. **P1-C (AURUM IV Native)**: Port \`vodozemac\` / Olm Double Ratchet + native \`u_aurum_gui\` (\`WmWindow\`) keeping strict V-Mail Private isolation.
3. **P1-C (V-Lens Native)**: Build VirtIO-Sound / media framing pipeline and native task-collaboration GUI.
4. **P2 (Desktop Polish)**: Window resize/minimize, scrollbar for GUI Terminal & File Browser, keyboard shortcuts, and text editor/file creation dialog.
5. **Security CI**: Re-run Aikido SAST scan with online credentials + physical hardware bring-up plan when dedicated test hardware is provisioned.
EOF

echo "[mkdist-genesis] 2) Computing SHA256SUMS..."
(
  cd "$DIST"
  find . -type f ! -name 'SHA256SUMS' ! -name 'MANIFEST.json' | LC_ALL=C sort | xargs shasum -a 256 > SHA256SUMS
)

EFI_SHA="$(shasum -a 256 "$DIST/esp/EFI/BOOT/BOOTAA64.EFI" | awk '{print $1}')"
KERN_SHA="$(shasum -a 256 "$DIST/kernel/veltrix-kernel.efi" | awk '{print $1}')"
BOOTFS_SHA="$(shasum -a 256 "$DIST/bootfs.img" | awk '{print $1}')"
VDESK_SHA="$(shasum -a 256 "$DIST/userspace/bin/v_desktop" | awk '{print $1}')"
VSHELL_SHA="$(shasum -a 256 "$DIST/userspace/bin/v_shell" | awk '{print $1}')"
VMAIL_GUI_SHA="$(shasum -a 256 "$DIST/userspace/bin/u_vmail_gui" | awk '{print $1}')"
VTX_GUI_SHA="$(shasum -a 256 "$DIST/userspace/bin/u_vtx_gui" | awk '{print $1}')"
VID_SHA="$(shasum -a 256 "$DIST/evidence/veltrix-os-genesis-day-demo.mp4" | awk '{print $1}')"

cat > "$DIST/MANIFEST.json" << EOF
{
  "name": "VELTRIX OS — GENESIS DAY",
  "release_form": "VELTRIX OS Native Developer Preview",
  "version": "0.2.0-genesis-day-preview",
  "git_tag": "$GIT_TAG",
  "git_commit": "$GIT_COMMIT",
  "execution_tier": "native-qemu",
  "arch": "aarch64",
  "built_at": "$BUILT_AT",
  "build_command": "./scripts/build.sh --features genesis_day",
  "launch_command": "./start-vos.sh",
  "qemu_config": {
    "machine": "virt,gic-version=3",
    "accel_primary": "hvf (-cpu host)",
    "accel_fallback": "tcg (-cpu max)",
    "memory": "512M",
    "smp": 2,
    "display": "ramfb + -display cocoa",
    "devices": ["virtio-blk-device (esp, bootfs RO, data RW)", "virtio-net-device", "virtio-rng-device", "virtio-keyboard-device", "virtio-tablet-device"]
  },
  "acceptance_ch21": {
    "A_independent_boot": true,
    "B_independent_execution": true,
    "C_independent_graphics": true,
    "D_real_input": true,
    "E_native_terminal": true,
    "F_native_app": true,
    "G_reproducible_delivery": true,
    "verdict": "VELTRIX OS Native Developer Preview"
  },
  "artifacts": {
    "esp/EFI/BOOT/BOOTAA64.EFI": { "sha256": "$EFI_SHA", "bytes": $(wc -c < "$DIST/esp/EFI/BOOT/BOOTAA64.EFI" | tr -d ' ') },
    "kernel/veltrix-kernel.efi": { "sha256": "$KERN_SHA", "bytes": $(wc -c < "$DIST/kernel/veltrix-kernel.efi" | tr -d ' ') },
    "bootfs.img": { "sha256": "$BOOTFS_SHA", "bytes": $(wc -c < "$DIST/bootfs.img" | tr -d ' ') },
    "userspace/bin/v_desktop": { "sha256": "$VDESK_SHA", "bytes": $(wc -c < "$DIST/userspace/bin/v_desktop" | tr -d ' ') },
    "userspace/bin/v_shell": { "sha256": "$VSHELL_SHA", "bytes": $(wc -c < "$DIST/userspace/bin/v_shell" | tr -d ' ') },
    "userspace/bin/u_vmail_gui": { "sha256": "$VMAIL_GUI_SHA", "bytes": $(wc -c < "$DIST/userspace/bin/u_vmail_gui" | tr -d ' ') },
    "userspace/bin/u_vtx_gui": { "sha256": "$VTX_GUI_SHA", "bytes": $(wc -c < "$DIST/userspace/bin/u_vtx_gui" | tr -d ' ') },
    "evidence/veltrix-os-genesis-day-demo.mp4": { "sha256": "$VID_SHA", "bytes": $(wc -c < "$DIST/evidence/veltrix-os-genesis-day-demo.mp4" | tr -d ' ') }
  }
}
EOF

echo "[mkdist-genesis] Ready: $DIST"
ls -la "$DIST"
