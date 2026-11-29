#!/usr/bin/env bash
# Boot Veltrix Kernel under QEMU aarch64 virt + UEFI (interactive).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=env.sh
source "$ROOT/scripts/env.sh"

ESP="$ROOT/esp"
if [[ ! -f "$ESP/EFI/BOOT/BOOTAA64.EFI" ]]; then
  echo "ERROR: ESP missing BOOTAA64.EFI — run scripts/build.sh first" >&2
  exit 1
fi

WORKDIR="${VELTRIX_QEMU_WORKDIR:-$ROOT/target/qemu-run}"
mkdir -p "$WORKDIR"
VARS_RW="$WORKDIR/vars.fd"
if [[ ! -f "$VARS_RW" ]]; then
  cp "$VELTRIX_EFI_VARS" "$VARS_RW"
fi

ACCEL=()
if [[ "$(uname -s)" == "Darwin" ]]; then
  if "$VELTRIX_QEMU" -accel help 2>/dev/null | grep -q hvf; then
    ACCEL=(-accel hvf)
  fi
fi

exec "$VELTRIX_QEMU" \
  -machine virt,gic-version=3 \
  -cpu max \
  -m 512M \
  "${ACCEL[@]}" \
  -nographic \
  -serial mon:stdio \
  -drive if=pflash,format=raw,readonly=on,file="$VELTRIX_EFI" \
  -drive if=pflash,format=raw,file="$VARS_RW" \
  -drive file="fat:rw:$ESP",format=raw,if=virtio \
  "$@"
