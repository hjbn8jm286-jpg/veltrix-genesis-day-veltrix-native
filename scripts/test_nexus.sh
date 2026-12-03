#!/usr/bin/env bash
# Nexus 0.0.4 full automated regression test (Pulse 0.0.2 + Life 0.0.3 + Nexus 0.0.4).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=env.sh
source "$ROOT/scripts/env.sh"

ROUNDS="${1:-5}"
TIMEOUT_SEC="${VELTRIX_NEXUS_TIMEOUT:-45}"
REPORT_DIR="$ROOT/reports"
mkdir -p "$REPORT_DIR"

echo "[test_nexus] 1) Host unit tests (veltrix-elf)"
(cd "$ROOT" && cargo test -p veltrix-elf --target aarch64-apple-darwin)

echo "[test_nexus] 2) Building userspace + kernel"
"$ROOT/scripts/build.sh"

ESP="$ROOT/esp"
ACCEL=()
if [[ "$(uname -s)" == "Darwin" ]]; then
  if "$VELTRIX_QEMU" -accel help 2>/dev/null | grep -q hvf; then
    ACCEL=(-accel hvf)
  fi
fi

REQUIRED_MARKERS=(
  "[pulse] PULSE_READY"
  "[life] PASS kthread_preempt"
  "[life] PASS kthread_sleep_wake"
  "[life] PASS elf_validation"
  "[life] PASS el0_multitask_isolation"
  "[life] PASS el0_fault_kread"
  "[life] PASS el0_fault_kwrite"
  "[life] PASS el0_fault_priv"
  "[life] PASS el0_fault_null"
  "[life] PASS el0_fault_wx"
  "[life] PASS el0_syscall_badptr"
  "[life] PASS post_fault_health_zero_leak"
  "[life] LIFE_ALL_PASS"
  "[life] LIFE_READY"
  "[svc:kv] online"
  "[svc:echo] online"
  "[svc:faulty] online"
  "[nexus] PASS userspace_services_registered"
  "[user:nexus_unpriv] ALL_PASS"
  "[nexus] PASS capability_access_control"
  "[user:nexus_client] ALL_PASS"
  "[nexus] PASS ipc_discovery_and_fault_isolation"
  "[user:nexus_recovery] ALL_PASS"
  "[nexus] PASS service_recovery_and_kernel_write_isolation"
  "[nexus] PASS nexus_teardown_zero_leak"
  "[nexus] NEXUS_ALL_PASS"
  "[nexus] NEXUS_READY"
  "[pulse] TIMER_ALIVE fires="
)

FORBIDDEN_MARKERS=(
  "[life] FAIL "
  "[life] LIFE_FAIL"
  "[nexus] FAIL "
  "[nexus] NEXUS_FAIL"
  "BREACH"
  "FAIL_ISOLATION"
  "[PANIC]"
)

pass=0
fail=0
summary="$REPORT_DIR/nexus-boot-summary-$(date +%Y%m%d-%H%M%S).txt"
{
  echo "Veltrix Kernel Nexus 0.0.4 regression test"
  echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "qemu=$VELTRIX_QEMU"
  echo "efi=$VELTRIX_EFI"
  echo "rounds=$ROUNDS"
  echo "---"
} >"$summary"

for i in $(seq 1 "$ROUNDS"); do
  work="$ROOT/target/qemu-nexus/round-$i"
  rm -rf "$work"
  mkdir -p "$work/esp/EFI/BOOT"
  cp "$VELTRIX_EFI_VARS" "$work/vars.fd"
  cp -f "$ESP/EFI/BOOT/BOOTAA64.EFI" "$work/esp/EFI/BOOT/BOOTAA64.EFI"
  log="$REPORT_DIR/nexus-boot-round-$i.log"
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
      if grep -qF "NEXUS_READY" "$log" 2>/dev/null && grep -qF "TIMER_ALIVE" "$log" 2>/dev/null; then
        found=1
        break
      fi
      if grep -qF "NEXUS_FAIL" "$log" 2>/dev/null || grep -qF "LIFE_FAIL" "$log" 2>/dev/null || grep -qF "[PANIC]" "$log" 2>/dev/null; then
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
      tail -n 140 "$log" || true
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
