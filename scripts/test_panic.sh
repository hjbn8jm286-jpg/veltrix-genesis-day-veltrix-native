#!/usr/bin/env bash
# Controlled panic path: build with --features force_panic, expect [panic] on serial.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=env.sh
source "$ROOT/scripts/env.sh"

TARGET="${CARGO_BUILD_TARGET:-aarch64-unknown-uefi}"
TIMEOUT_SEC="${VELTRIX_BOOT_TIMEOUT:-45}"
NEEDLE="${VELTRIX_PANIC_NEEDLE:-controlled panic}"
REPORT="$ROOT/reports/panic-evidence.txt"

echo "[panic-test] building force_panic EFI"
cd "$ROOT"
cargo build --release -p veltrix-kernel --target "$TARGET" --features force_panic
EFI_SRC="$ROOT/target/$TARGET/release/veltrix-kernel.efi"
ESP_PANIC="$ROOT/target/esp-panic"
rm -rf "$ESP_PANIC"
mkdir -p "$ESP_PANIC/EFI/BOOT"
cp -f "$EFI_SRC" "$ESP_PANIC/EFI/BOOT/BOOTAA64.EFI"

work="$ROOT/target/qemu-panic"
rm -rf "$work"
mkdir -p "$work"
cp "$VELTRIX_EFI_VARS" "$work/vars.fd"
: >"$REPORT"

ACCEL=()
if [[ "$(uname -s)" == "Darwin" ]]; then
  if "$VELTRIX_QEMU" -accel help 2>/dev/null | grep -q hvf; then
    ACCEL=(-accel hvf)
  fi
fi

set +e
(
  "$VELTRIX_QEMU" \
    -machine virt \
    -cpu max \
    -m 512M \
    "${ACCEL[@]}" \
    -nographic \
    -serial mon:stdio \
    -drive if=pflash,format=raw,readonly=on,file="$VELTRIX_EFI" \
    -drive if=pflash,format=raw,file="$work/vars.fd" \
    -drive file="fat:rw:$ESP_PANIC",format=raw,if=virtio \
    >"$REPORT" 2>&1 &
  qpid=$!
  deadline=$((SECONDS + TIMEOUT_SEC))
  found=0
  while (( SECONDS < deadline )); do
    if grep -qF "$NEEDLE" "$REPORT" 2>/dev/null; then
      found=1
      break
    fi
    if ! kill -0 "$qpid" 2>/dev/null; then
      break
    fi
    sleep 0.25
  done
  kill "$qpid" 2>/dev/null || true
  wait "$qpid" 2>/dev/null || true
  exit $((1 - found))
)
rc=$?
set -e

# Restore normal (non-panic) EFI on ESP for subsequent boots
"$ROOT/scripts/build.sh" >/dev/null

if [[ $rc -eq 0 ]]; then
  echo "PASS panic path (needle=$NEEDLE)"
  echo "evidence=$REPORT"
  exit 0
fi
echo "FAIL panic path — see $REPORT" >&2
tail -n 60 "$REPORT" >&2 || true
exit 1
