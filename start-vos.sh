#!/usr/bin/env bash
# Veltrix OS 0.3.0 (Horizon) — Unified One-Command Launcher (native-qemu).
# Boots the self-developed ARM64 Rust microkernel + UEFI GOP + VirtIO Input/Blk/Net/RNG/Sound.
# Zero host webviews, zero Electron/Tauri, zero SwiftUI OS impersonation.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
MODE="gui"
FORCE_TCG=0
FRESH_DATA=0
QMP_SOCK=""
SERIAL_OVERRIDE=""
EXTRA_ARGS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --headless)
      MODE="headless"
      shift
      ;;
    --no-gui)
      MODE="nogui"
      shift
      ;;
    --serial-file)
      SERIAL_OVERRIDE="$2"
      shift 2
      ;;
    --tcg)
      FORCE_TCG=1
      shift
      ;;
    --fresh-data)
      FRESH_DATA=1
      shift
      ;;
    --qmp)
      QMP_SOCK="$2"
      shift 2
      ;;
    -h|--help)
      cat << 'USAGE'
Usage: ./start-vos.sh [OPTIONS] [-- EXTRA_QEMU_ARGS...]
  --headless     Run without GUI window (serial recovery console on stdio)
  --no-gui       Run without GUI window, logging serial to file
  --serial-file  Override serial log file path
  --tcg          Force QEMU software TCG emulation (-accel tcg -cpu max)
  --fresh-data   Reset writable data.img before booting
  --qmp SOCK     Expose QEMU QMP control socket at SOCK
USAGE
      exit 0
      ;;
    --)
      shift
      EXTRA_ARGS+=("$@")
      break
      ;;
    *)
      EXTRA_ARGS+=("$1")
      shift
      ;;
  esac
done

resolve_first() {
  local p m
  for p in "$@"; do
    # shellcheck disable=SC2086
    for m in $p; do
      if [[ -n "$m" && ( -x "$m" || -f "$m" ) ]]; then
        echo "$m"
        return 0
      fi
    done
  done
  return 1
}

QEMU_BIN="${VELTRIX_QEMU:-}"
if [[ -z "$QEMU_BIN" || ! -x "$QEMU_BIN" ]]; then
  QEMU_BIN="$(resolve_first \
    "$HOME/Veltrix-Native-tools/cellar/qemu/11.1.3/bin/qemu-system-aarch64" \
    "$HOME/Veltrix-Native-tools/opt/qemu/bin/qemu-system-aarch64" \
    "$HOME/Veltrix-Native-tools/extract/qemu/"*/bin/qemu-system-aarch64 \
    "/opt/homebrew/bin/qemu-system-aarch64" \
    "/usr/local/bin/qemu-system-aarch64" \
    "$(command -v qemu-system-aarch64 || true)")" || {
    echo "ERROR: qemu-system-aarch64 not found." >&2
    exit 1
  }
fi

EFI_CODE="${VELTRIX_EFI:-}"
if [[ -z "$EFI_CODE" || ! -f "$EFI_CODE" ]]; then
  EFI_CODE="$(resolve_first \
    "$ROOT/firmware/edk2-aarch64-code.fd" \
    "$ROOT/third_party/edk2-aarch64-code.fd" \
    "$HOME/Veltrix-Native-tools/cellar/qemu/11.1.3/share/qemu/edk2-aarch64-code.fd" \
    "$HOME/Veltrix-Native-tools/extract/qemu/"*/share/qemu/edk2-aarch64-code.fd \
    "/opt/homebrew/share/qemu/edk2-aarch64-code.fd" \
    "/Applications/UTM.app/Contents/Resources/qemu/edk2-aarch64-code.fd")" || {
    echo "ERROR: edk2-aarch64-code.fd not found." >&2
    exit 1
  }
fi

EFI_VARS="${VELTRIX_EFI_VARS:-}"
if [[ -z "$EFI_VARS" || ! -f "$EFI_VARS" ]]; then
  EFI_VARS="$(resolve_first \
    "$ROOT/firmware/edk2-arm-vars.fd" \
    "$ROOT/third_party/edk2-arm-vars.fd" \
    "$HOME/Veltrix-Native-tools/cellar/qemu/11.1.3/share/qemu/edk2-arm-vars.fd" \
    "$HOME/Veltrix-Native-tools/extract/qemu/"*/share/qemu/edk2-arm-vars.fd \
    "/opt/homebrew/share/qemu/edk2-arm-vars.fd" \
    "/Applications/UTM.app/Contents/Resources/qemu/edk2-arm-vars.fd")" || {
    echo "ERROR: edk2-arm-vars.fd not found." >&2
    exit 1
  }
fi

ESP_DIR="${VELTRIX_ESP:-$ROOT/esp}"
if [[ ! -f "$ESP_DIR/EFI/BOOT/BOOTAA64.EFI" ]]; then
  echo "ERROR: missing $ESP_DIR/EFI/BOOT/BOOTAA64.EFI — run ./build-vos.sh (or ./scripts/build.sh --features horizon)" >&2
  exit 1
fi

if [[ -f "$ROOT/bootfs.img" ]]; then
  BOOTFS="${VELTRIX_BOOTFS:-$ROOT/bootfs.img}"
else
  BOOTFS="${VELTRIX_BOOTFS:-$ROOT/target/disks/bootfs.img}"
fi
if [[ ! -f "$BOOTFS" ]]; then
  echo "ERROR: missing bootfs.img at $BOOTFS" >&2
  exit 1
fi

if [[ -f "$ROOT/data.img" || ! -d "$ROOT/target" ]]; then
  DATAFS="${VELTRIX_DATAFS:-$ROOT/data.img}"
else
  DATAFS="${VELTRIX_DATAFS:-$ROOT/target/disks/data.img}"
fi
mkdir -p "$(dirname "$DATAFS")"
if [[ "$FRESH_DATA" -eq 1 || ! -f "$DATAFS" ]]; then
  dd if=/dev/zero of="$DATAFS" bs=512 count=32768 status=none
fi

WORKDIR="${VELTRIX_QEMU_WORKDIR:-$ROOT/target/qemu-run}"
mkdir -p "$WORKDIR" "$ROOT/reports"
VARS_RW="$WORKDIR/vars.fd"
if [[ ! -f "$VARS_RW" ]]; then
  cp "$EFI_VARS" "$VARS_RW"
fi

# Accelerator selection: Apple Silicon HVF preferred, clean TCG fallback
ACCEL_ARGS=(-accel tcg -cpu max)
ACCEL_DESC="TCG (software emulation)"
if [[ "$FORCE_TCG" -eq 0 && "$(uname -s)" == "Darwin" ]]; then
  if "$QEMU_BIN" -accel help 2>/dev/null | grep -qw hvf; then
    # Quick probe that HVF entitlements actually succeed
    if "$QEMU_BIN" -machine virt -accel hvf -cpu host -display none -S -daemonize -pidfile "$WORKDIR/hvf_probe.pid" >/dev/null 2>&1; then
      kill "$(cat "$WORKDIR/hvf_probe.pid")" 2>/dev/null || true
      rm -f "$WORKDIR/hvf_probe.pid"
      ACCEL_ARGS=(-accel hvf -cpu host)
      ACCEL_DESC="HVF (Apple Silicon hardware virtualization)"
    fi
  fi
fi

SERIAL_LOG="${SERIAL_OVERRIDE:-${VELTRIX_SERIAL_LOG:-$ROOT/reports/vos-serial-latest.log}}"
DISPLAY_ARGS=()
SERIAL_ARGS=()
if [[ "$MODE" == "headless" ]]; then
  DISPLAY_ARGS=(-display none)
  SERIAL_ARGS=(-serial mon:stdio)
elif [[ "$MODE" == "nogui" ]]; then
  DISPLAY_ARGS=(-display none)
  SERIAL_ARGS=(-serial "file:$SERIAL_LOG")
else
  if [[ "$(uname -s)" == "Darwin" ]]; then
    DISPLAY_ARGS=(-display cocoa)
  else
    DISPLAY_ARGS=(-display default)
  fi
  SERIAL_ARGS=(-serial "file:$SERIAL_LOG")
fi

QMP_ARGS=()
if [[ -n "$QMP_SOCK" ]]; then
  rm -f "$QMP_SOCK"
  QMP_ARGS=(-qmp "unix:$QMP_SOCK,server,nowait")
fi

echo "[Veltrix OS 0.3.0 — HORIZON] Booting native-qemu..."
echo "  QEMU:   $QEMU_BIN ($ACCEL_DESC)"
echo "  Kernel: $ESP_DIR/EFI/BOOT/BOOTAA64.EFI"
echo "  BootFS: $BOOTFS (RO)"
echo "  DataFS: $DATAFS (RW persistent)"
if [[ "$MODE" == "gui" ]]; then
  echo "  Serial: $SERIAL_LOG"
fi

SOUND_ARGS=()
if [[ "${VELTRIX_NO_SOUND:-0}" != "1" ]] && "$QEMU_BIN" -device help 2>/dev/null | grep -q "virtio-sound-device"; then
  AUD_BACKEND="${VELTRIX_AUDIO_BACKEND:-none}"
  SOUND_ARGS=(-audiodev "${AUD_BACKEND},id=snd0" -device "virtio-sound-device,audiodev=snd0")
fi

exec "$QEMU_BIN" \
  -name "Veltrix OS 0.3.0 — HORIZON" \
  -machine virt,gic-version=3 \
  ${ACCEL_ARGS[@]+"${ACCEL_ARGS[@]}"} \
  -m 512M \
  -smp 2 \
  -global virtio-mmio.force-legacy=false \
  -drive "if=pflash,format=raw,readonly=on,file=$EFI_CODE" \
  -drive "if=pflash,format=raw,file=$VARS_RW" \
  -drive "file=fat:rw:$ESP_DIR,format=raw,if=none,id=esp" \
  -device virtio-blk-device,drive=esp \
  -drive "if=none,id=bootdisk,format=raw,readonly=on,file=$BOOTFS" \
  -device virtio-blk-device,drive=bootdisk \
  -drive "if=none,id=datadisk,format=raw,file=$DATAFS" \
  -device virtio-blk-device,drive=datadisk \
  -netdev user,id=net0 \
  -device "virtio-net-device,netdev=net0,mac=52:54:00:12:34:56" \
  -object rng-random,filename=/dev/urandom,id=rng0 \
  -device virtio-rng-device,rng=rng0 \
  -device ramfb \
  -device virtio-keyboard-device \
  -device virtio-tablet-device \
  ${SOUND_ARGS[@]+"${SOUND_ARGS[@]}"} \
  ${DISPLAY_ARGS[@]+"${DISPLAY_ARGS[@]}"} \
  ${SERIAL_ARGS[@]+"${SERIAL_ARGS[@]}"} \
  ${QMP_ARGS[@]+"${QMP_ARGS[@]}"} \
  ${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"}
