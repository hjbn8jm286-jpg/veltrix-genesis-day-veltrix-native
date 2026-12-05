#!/usr/bin/env bash
# Build Veltrix Native userspace ELF64 binaries + VFS0 boot disk + kernel UEFI EFI and stage ESP.
set -euo pipefail
export CARGO_NET_OFFLINE="${CARGO_NET_OFFLINE:-true}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1

echo "[build] 1) building userspace ELF64 programs (aarch64-unknown-none)"
(
  cd "$ROOT/userspace"
  cargo build --release --target aarch64-unknown-none
)

echo "[build] 2) packing VFS0 read-only boot disk (target/disks/bootfs.img)"
python3 "$ROOT/scripts/mkbootfs.py" "$ROOT/target/disks/bootfs.img"

DATA_IMG="$ROOT/target/disks/data.img"
if [[ ! -f "$DATA_IMG" ]]; then
  echo "[build] creating fresh 16 MiB writable data volume ($DATA_IMG)"
  dd if=/dev/zero of="$DATA_IMG" bs=512 count=32768 status=none
fi

TARGET="${CARGO_BUILD_TARGET:-aarch64-unknown-uefi}"
echo "[build] 3) cargo build --release -p veltrix-kernel --target $TARGET $*"
cargo build --release -p veltrix-kernel --target "$TARGET" "$@"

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
