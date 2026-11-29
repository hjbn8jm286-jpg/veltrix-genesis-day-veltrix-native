#!/usr/bin/env bash
# Automated boot: expect HELLO on serial within timeout. Real QEMU only.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=env.sh
source "$ROOT/scripts/env.sh"

ESP="$ROOT/esp"
HELLO_NEEDLE="${VELTRIX_HELLO_NEEDLE:-Hello, World. I am Veltrix.}"
TIMEOUT_SEC="${VELTRIX_BOOT_TIMEOUT:-45}"
ROUNDS="${1:-1}"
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
summary="$REPORT_DIR/boot-summary-$(date +%Y%m%d-%H%M%S).txt"
{
  echo "Veltrix Kernel Genesis boot test"
  echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "qemu=$VELTRIX_QEMU"
  echo "efi=$VELTRIX_EFI"
  echo "needle=$HELLO_NEEDLE"
  echo "timeout_sec=$TIMEOUT_SEC"
  echo "rounds=$ROUNDS"
  echo "---"
} >"$summary"

for i in $(seq 1 "$ROUNDS"); do
  work="$ROOT/target/qemu-test/round-$i"
  rm -rf "$work"
  mkdir -p "$work"
  cp "$VELTRIX_EFI_VARS" "$work/vars.fd"
  log="$REPORT_DIR/boot-round-$i.log"
  : >"$log"

  set +e
  # Capture serial; kill QEMU once HELLO appears or timeout.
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
      -drive file="fat:rw:$ESP",format=raw,if=virtio \
      >"$log" 2>&1 &
    qpid=$!
    echo "$qpid" >"$work/qemu.pid"
    deadline=$((SECONDS + TIMEOUT_SEC))
    found=0
    while (( SECONDS < deadline )); do
      if grep -qF "$HELLO_NEEDLE" "$log" 2>/dev/null; then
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
    # Keep last 80 lines of evidence in summary
    {
      echo "---- round $i tail ----"
      tail -n 80 "$log" || true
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
