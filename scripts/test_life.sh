#!/usr/bin/env bash
# Life 0.0.3 automated regression test:
# Runs host unit tests + N independent QEMU boots verifying ALL Life 0.0.3 checks + Pulse baseline.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=env.sh
source "$ROOT/scripts/env.sh"

ROUNDS="${1:-5}"
TIMEOUT_SEC="${VELTRIX_LIFE_TIMEOUT:-45}"
REPORT_DIR="$ROOT/reports"
mkdir -p "$REPORT_DIR"

echo "[test_life] 1) Host unit tests (veltrix-elf)"
(cd "$ROOT" && cargo test -p veltrix-elf --target aarch64-apple-darwin)

echo "[test_life] 2) Building userspace + kernel"
"$ROOT/scripts/build.sh"

ESP="$ROOT/esp"
ACCEL=()
if [[ "$(uname -s)" == "Darwin" ]]; then
  if "$VELTRIX_QEMU" -accel help 2>/dev/null | grep -q hvf; then
    ACCEL=(-accel hvf)
  fi
fi

REQUIRED_MARKERS=(
  "[test] PASS exception BRK"
  "[test] PASS pmm double-free detected"
  "[test] PASS pmm exhaustion drained="
  "[test] PASS vmm data abort"
  "[test] PASS heap alloc/free"
  "[pulse] PULSE_READY"
  "[life] PASS kthread_preempt"
  "[life] PASS kthread_sleep_wake"
  "[life] PASS elf_validation"
  "[user:worker_a] PASS"
  "[user:worker_b] PASS"
  "[life] PASS el0_multitask_isolation"
  "[life] PASS el0_fault_kread"
  "[life] PASS el0_fault_kwrite"
  "[life] PASS el0_fault_priv"
  "[life] PASS el0_fault_null"
  "[life] PASS el0_fault_wx"
  "[user:fault_badptr] PASS"
  "[life] PASS el0_syscall_badptr"
  "[life] PASS post_fault_health_zero_leak"
  "[life] LIFE_ALL_PASS"
  "[life] LIFE_READY"
  "[pulse] TIMER_ALIVE fires="
)

FORBIDDEN_MARKERS=(
  "[life] FAIL "
  "[life] LIFE_FAIL"
  "BREACH"
  "FAIL_ISOLATION"
  "[PANIC]"
)

pass=0
fail=0
summary="$REPORT_DIR/life-boot-summary-$(date +%Y%m%d-%H%M%S).txt"
{
  echo "Veltrix Kernel Life 0.0.3 regression test"
  echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "qemu=$VELTRIX_QEMU"
  echo "efi=$VELTRIX_EFI"
  echo "rounds=$ROUNDS"
  echo "---"
} >"$summary"

for i in $(seq 1 "$ROUNDS"); do
  work="$ROOT/target/qemu-life/round-$i"
  rm -rf "$work"
  mkdir -p "$work/esp/EFI/BOOT"
  cp "$VELTRIX_EFI_VARS" "$work/vars.fd"
  cp -f "$ESP/EFI/BOOT/BOOTAA64.EFI" "$work/esp/EFI/BOOT/BOOTAA64.EFI"
  log="$REPORT_DIR/life-boot-round-$i.log"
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
    deadline=$((SECONDS + TIMEOUT_SEC))
    found=0
    while (( SECONDS < deadline )); do
      if grep -qF "LIFE_READY" "$log" 2>/dev/null && grep -qF "TIMER_ALIVE" "$log" 2>/dev/null; then
        found=1
        break
      fi
      if grep -qF "LIFE_FAIL" "$log" 2>/dev/null || grep -qF "[PANIC]" "$log" 2>/dev/null; then
        break
      fi
      if ! kill -0 "$qpid" 2>/dev/null; then
        break
      fi
      sleep 0.2
    done
    kill "$qpid" 2>/dev/null || true
    wait "$qpid" 2>/dev/null || true
    exit $((1 - found))
  )
  rc=$?
  set -e

  round_ok=1
  if [[ $rc -ne 0 ]]; then
    round_ok=0
    echo "FAIL round=$i (timeout or crash)" | tee -a "$summary"
  else
    for m in "${REQUIRED_MARKERS[@]}"; do
      if ! grep -qF "$m" "$log"; then
        echo "FAIL round=$i missing marker: $m" | tee -a "$summary"
        round_ok=0
      fi
    done
    for f in "${FORBIDDEN_MARKERS[@]}"; do
      if grep -qF "$f" "$log"; then
        echo "FAIL round=$i forbidden marker present: $f" | tee -a "$summary"
        round_ok=0
      fi
    done
  fi

  if [[ $round_ok -eq 1 ]]; then
    echo "PASS round=$i (all ${#REQUIRED_MARKERS[@]} markers verified)" | tee -a "$summary"
    pass=$((pass + 1))
  else
    {
      echo "---- round $i log ----"
      tail -n 120 "$log" || true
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
