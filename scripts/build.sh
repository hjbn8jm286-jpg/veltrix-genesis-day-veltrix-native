#!/usr/bin/env bash
# Build Veltrix Kernel Genesis EFI and stage ESP.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1

TARGET="${CARGO_BUILD_TARGET:-aarch64-unknown-uefi}"
echo "[build] cargo build --release -p veltrix-kernel --target $TARGET"
cargo build --release -p veltrix-kernel --target "$TARGET"

EFI_SRC="$ROOT/target/$TARGET/release/veltrix-kernel.efi"
if [[ ! -f "$EFI_SRC" ]]; then
  echo "ERROR: missing $EFI_SRC" >&2
  exit 1
fi

mkdir -p "$ROOT/esp/EFI/BOOT"
cp -f "$EFI_SRC" "$ROOT/esp/EFI/BOOT/BOOTAA64.EFI"
ls -la "$ROOT/esp/EFI/BOOT/BOOTAA64.EFI"
file "$ROOT/esp/EFI/BOOT/BOOTAA64.EFI"
echo "[build] OK"
