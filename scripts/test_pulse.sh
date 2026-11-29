#!/usr/bin/env bash
# Pulse 0.0.2 acceptance: N independent boots expecting PULSE_READY + TIMER_ALIVE.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=env.sh
source "$ROOT/scripts/env.sh"

ESP="$ROOT/esp"
TIMEOUT_SEC="${VELTRIX_PULSE_TIMEOUT:-60}"
ROUNDS="${1:-10}"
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

pass=0
fail=0
summary="$REPORT_DIR/pulse-boot-summary-$(date +%Y%m%d-%H%M%S).txt"
{
  echo "Veltrix Kernel Pulse 0.0.2 boot test"
  echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "qemu=$VELTRIX_QEMU"
  echo "efi=$VELTRIX_EFI"
  echo "timeout_sec=$TIMEOUT_SEC"
  echo "rounds=$ROUNDS"
  echo "---"
} >"$summary"

for i in $(seq 1 "$ROUNDS"); do
  work="$ROOT/target/qemu-pulse/round-$i"
  rm -rf "$work"
  mkdir -p "$work/esp/EFI/BOOT"
  cp "$VELTRIX_EFI_VARS" "$work/vars.fd"
  cp -f "$ESP/EFI/BOOT/BOOTAA64.EFI" "$work/esp/EFI/BOOT/BOOTAA64.EFI"
  log="$REPORT_DIR/pulse-boot-round-$i.log"
  : >"$log"

  set +e
  (
    "$VELTRIX_QEMU" \
      -machine virt,gic-version=3 \
      -cpu max \
      -m 512M \
      "${ACCEL[@]}" \
      -nographic \
      -serial mon:stdio \
      -drive if=pflash,format=raw,readonly=on,file="$VELTRIX_EFI" \
      -drive if=pflash,format=raw,file="$work/vars.fd" \
      -drive file="fat:rw:$work/esp",format=raw,if=virtio \
      >"$log" 2>&1 &
    qpid=$!
    echo "$qpid" >"$work/qemu.pid"
    deadline=$((SECONDS + TIMEOUT_SEC))
    found=0
    while (( SECONDS < deadline )); do
      if grep -qF "TIMER_ALIVE" "$log" 2>/dev/null && grep -qF "PULSE_READY" "$log" 2>/dev/null; then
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

  if [[ $rc -eq 0 ]]; then
    echo "PASS round=$i" | tee -a "$summary"
    pass=$((pass + 1))
  else
    echo "FAIL round=$i (see $log)" | tee -a "$summary"
    {
      echo "---- round $i tail ----"
      tail -n 100 "$log" || true
    } >>"$summary"
    fail=$((fail + 1))
  fi
done

{
  echo "---"
  echo "pass=$pass fail=$fail total=$ROUNDS"
  if [[ $fail -eq 0 && $pass -eq $ROUNDS ]]; then
    echo "RESULT=PASS"
  else
    echo "RESULT=FAIL"
  fi
} | tee -a "$summary"

echo "summary=$summary"
[[ $fail -eq 0 && $pass -eq $ROUNDS ]]
