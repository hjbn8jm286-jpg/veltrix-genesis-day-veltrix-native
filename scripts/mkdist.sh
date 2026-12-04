#!/usr/bin/env bash
# Build standalone distributable Veltrix OS 0.1.0 (Awakening Alpha) image package.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIST="$ROOT/target/dist/veltrix-0.1.0-alpha-aarch64"

echo "[mkdist] 1) Building native SDK sample app (sdk_hello)"
"$ROOT/sdk/bin/veltrix-build-app" "$ROOT/sdk/templates/sdk_hello"

echo "[mkdist] 2) Building Veltrix OS 0.1.0 Alpha interactive boot image"
"$ROOT/scripts/build.sh" --features interactive

rm -rf "$DIST"
mkdir -p "$DIST/esp/EFI/BOOT"
cp "$ROOT/esp/EFI/BOOT/BOOTAA64.EFI" "$DIST/esp/EFI/BOOT/BOOTAA64.EFI"
cp "$ROOT/target/disks/bootfs.img" "$DIST/bootfs.img"
dd if=/dev/zero of="$DIST/data.img" bs=512 count=4096 2>/dev/null

cat > "$DIST/run-alpha.sh" << 'EOF'
#!/usr/bin/env bash
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
QEMU="${VELTRIX_QEMU:-$HOME/Veltrix-Native-tools/cellar/qemu/11.1.3/bin/qemu-system-aarch64}"
EFI="${VELTRIX_EFI:-$DIR/../../../third_party/edk2-aarch64-code.fd}"
VARS="${VELTRIX_EFI_VARS:-$DIR/../../../third_party/edk2-arm-vars.fd}"
cp "$VARS" "$DIR/vars.fd"
exec "$QEMU" \
  -machine virt,gic-version=3 -accel hvf -cpu host -m 512M \
  -nographic -serial mon:stdio \
  -drive "if=pflash,format=raw,readonly=on,file=$EFI" \
  -drive "if=pflash,format=raw,file=$DIR/vars.fd" \
  -drive "format=raw,file=fat:rw:$DIR/esp" \
  -drive "if=none,id=bootblk,format=raw,readonly=on,file=$DIR/bootfs.img" \
  -device virtio-blk-device,drive=bootblk \
  -drive "if=none,id=datablk,format=raw,file=$DIR/data.img" \
  -device virtio-blk-device,drive=datablk \
  -netdev user,id=net0 \
  -device virtio-net-device,netdev=net0 \
  -device virtio-rng-device
EOF
chmod +x "$DIST/run-alpha.sh"

GIT_REV="$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)"
EFI_SHA="$(shasum -a 256 "$DIST/esp/EFI/BOOT/BOOTAA64.EFI" | awk '{print $1}')"
BOOTFS_SHA="$(shasum -a 256 "$DIST/bootfs.img" | awk '{print $1}')"
SDK_SHA="$(shasum -a 256 "$ROOT/target/sdk-apps/sdk_hello.elf" | awk '{print $1}')"

cat > "$DIST/MANIFEST.json" << EOF
{
  "name": "Veltrix OS",
  "version": "0.1.0-alpha",
  "codename": "Awakening",
  "arch": "aarch64",
  "git_commit": "$GIT_REV",
  "built_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "components": {
    "v-mail": {
      "service": "/bin/svc_vmail (veltrix.vmail) + /bin/svc_vmail_net (veltrix.vmail.net, TLS 1.3 port 7525)",
      "client": "v_shell: vmail register|login|logout|whoami|keygen|pubkey|peer-key|send|send-hpke|send-hpke-tls|send-tls|outbox|list|read|rm|search|status|help",
      "mode": "LOCAL_SEALED + TREATY_HPKE_1to1 + TLS_PEER",
      "network": "TLS 1.3 authenticated peer transport on port 7525 (rustls + X.509 CA/SAN + VirtIO-RNG CSPRNG, persistent /data/vmail/q_XXXX.vmq outbox); local sealed mode preserved offline; NOT SMTP",
      "crypto": "transport: TLS 1.3; payload: LOCAL_SEALED (PBKDF2+CTR+HMAC) or TREATY_HPKE 1:1 (HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305 via NativeHpkeEndpoint); HPKE sk client-wrapped (EtM) in /data/vmail/skwrap.bin for login restore; group MLS remains sidecar-only; SMTP E_NOSYS",
      "syslog": "metadata-only audit lines via svc_log with C0/C1/secret redaction (no names, subjects, bodies, passwords or keys)"
    }
  },
  "artifacts": {
    "esp/EFI/BOOT/BOOTAA64.EFI": {
      "sha256": "$EFI_SHA",
      "bytes": $(wc -c < "$DIST/esp/EFI/BOOT/BOOTAA64.EFI" | tr -d ' ')
    },
    "bootfs.img": {
      "sha256": "$BOOTFS_SHA",
      "bytes": $(wc -c < "$DIST/bootfs.img" | tr -d ' ')
    },
    "sdk_hello.elf": {
      "sha256": "$SDK_SHA",
      "bytes": $(wc -c < "$ROOT/target/sdk-apps/sdk_hello.elf" | tr -d ' ')
    }
  }
}
EOF

echo "[mkdist] Standalone distribution package ready at: $DIST"
cat "$DIST/MANIFEST.json"
