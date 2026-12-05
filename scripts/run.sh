#!/usr/bin/env bash
# Boot Veltrix Kernel under QEMU aarch64 virt + UEFI + VirtIO-MMIO disks (interactive).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=env.sh
source "$ROOT/scripts/env.sh"

ESP="$ROOT/esp"
if [[ ! -f "$ESP/EFI/BOOT/BOOTAA64.EFI" ]]; then
  echo "ERROR: ESP missing BOOTAA64.EFI — run scripts/build.sh first" >&2
  exit 1
fi

BOOTFS="${VELTRIX_BOOTFS:-$ROOT/target/disks/bootfs.img}"
DATAFS="${VELTRIX_DATAFS:-$ROOT/target/disks/data.img}"
if [[ ! -f "$BOOTFS" ]]; then
  python3 "$ROOT/scripts/mkbootfs.py" "$BOOTFS"
fi
if [[ ! -f "$DATAFS" ]]; then
  mkdir -p "$(dirname "$DATAFS")"
  dd if=/dev/zero of="$DATAFS" bs=512 count=32768 status=none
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

SOUND_ARGS=()
if [[ "${VELTRIX_NO_SOUND:-0}" != "1" ]] && "$VELTRIX_QEMU" -device help 2>/dev/null | grep -q "virtio-sound-device"; then
  AUD_BACKEND="${VELTRIX_AUDIO_BACKEND:-none}"
  SOUND_ARGS=(-audiodev "${AUD_BACKEND},id=snd0" -device "virtio-sound-device,audiodev=snd0")
fi

RNG_ARGS=()
if [[ "${VELTRIX_NO_RNG:-0}" != "1" ]] && [[ " $* " != *"virtio-rng"* ]]; then
  RNG_ARGS=(-object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-device,rng=rng0)
fi

exec "$VELTRIX_QEMU" \
  -machine virt,gic-version=3 \
  -cpu max \
  -m 512M \
  "${ACCEL[@]}" \
  -nographic \
  -serial mon:stdio \
  -global virtio-mmio.force-legacy=false \
  -drive if=pflash,format=raw,readonly=on,file="$VELTRIX_EFI" \
  -drive if=pflash,format=raw,file="$VARS_RW" \
  -drive file="fat:rw:$ESP",format=raw,if=virtio \
  -drive if=none,id=bootdisk,format=raw,readonly=on,file="$BOOTFS" \
  -device virtio-blk-device,drive=bootdisk \
  -drive if=none,id=datadisk,format=raw,file="$DATAFS" \
  -device virtio-blk-device,drive=datadisk \
  "${SOUND_ARGS[@]}" \
  "${RNG_ARGS[@]}" \
  "$@"
