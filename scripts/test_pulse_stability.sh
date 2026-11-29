#!/usr/bin/env bash
# Pulse ≥1h stability: require TIMER_ALIVE growth across the window.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=env.sh
source "$ROOT/scripts/env.sh"

ESP="$ROOT/esp"
DURATION_SEC="${VELTRIX_STABILITY_SEC:-3600}"
REPORT_DIR="$ROOT/reports"
mkdir -p "$REPORT_DIR"

if [[ ! -f "$ESP/EFI/BOOT/BOOTAA64.EFI" ]]; then
  "$ROOT/scripts/build.sh"
fi

ACCEL=()
if [[ "$(uname -s)" == "Darwin" ]]; then
  if "$VELTRIX_QEMU" -accel help 2>/dev/null | grep -q hvf; then
    ACCEL=(-accel hvf)
  fi
fi

work="$ROOT/target/qemu-pulse-stability"
rm -rf "$work"
mkdir -p "$work/esp/EFI/BOOT"
cp "$VELTRIX_EFI_VARS" "$work/vars.fd"
# Private ESP copy so concurrent tests cannot corrupt the shared fat:rw image.
cp -f "$ESP/EFI/BOOT/BOOTAA64.EFI" "$work/esp/EFI/BOOT/BOOTAA64.EFI"
ESP_PRIV="$work/esp"
log="$REPORT_DIR/pulse-stability-${DURATION_SEC}s.log"
: >"$log"
stamp="$REPORT_DIR/pulse-stability-summary-$(date +%Y%m%d-%H%M%S).txt"

{
  echo "Veltrix Kernel Pulse 0.0.2 stability"
  echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "duration_sec=$DURATION_SEC"
  echo "qemu=$VELTRIX_QEMU"
  echo "log=$log"
} >"$stamp"

"$VELTRIX_QEMU" \
  -machine virt,gic-version=3 \
  -cpu max \
  -m 512M \
  "${ACCEL[@]}" \
  -nographic \
  -serial mon:stdio \
  -drive if=pflash,format=raw,readonly=on,file="$VELTRIX_EFI" \
  -drive if=pflash,format=raw,file="$work/vars.fd" \
  -drive file="fat:rw:$ESP_PRIV",format=raw,if=virtio \
  >"$log" 2>&1 &
qpid=$!
echo "$qpid" >"$work/qemu.pid"

deadline=$((SECONDS + DURATION_SEC))
ready=0
first_fires=0
last_fires=0
last_sample=$SECONDS

while (( SECONDS < deadline )); do
  if ! kill -0 "$qpid" 2>/dev/null; then
    echo "FAIL qemu exited early" | tee -a "$stamp"
    exit 1
  fi
  if [[ $ready -eq 0 ]] && grep -qF "PULSE_READY" "$log" 2>/dev/null; then
    ready=1
    echo "READY at t=${SECONDS}s" | tee -a "$stamp"
  fi
  if grep -q "TIMER_ALIVE fires=" "$log" 2>/dev/null; then
    f=$(grep -oE "TIMER_ALIVE fires=[0-9]+" "$log" | tail -1 | cut -d= -f2 || true)
    if [[ -n "${f:-}" ]]; then
      if [[ $first_fires -eq 0 ]]; then
        first_fires=$f
      fi
      last_fires=$f
    fi
  fi
  if (( SECONDS - last_sample >= 60 )); then
    echo "sample t=${SECONDS}s fires=$last_fires" | tee -a "$stamp"
    last_sample=$SECONDS
  fi
  sleep 2
done

kill "$qpid" 2>/dev/null || true
wait "$qpid" 2>/dev/null || true

{
  echo "---"
  echo "ready=$ready first_fires=$first_fires last_fires=$last_fires"
  if [[ $ready -eq 1 && $last_fires -gt $first_fires && $last_fires -ge 100 ]]; then
    echo "RESULT=PASS"
  else
    echo "RESULT=FAIL"
  fi
} | tee -a "$stamp"

echo "summary=$stamp"
grep -q "RESULT=PASS" "$stamp"
