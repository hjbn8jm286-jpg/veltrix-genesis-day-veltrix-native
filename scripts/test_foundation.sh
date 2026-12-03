#!/usr/bin/env bash
# Foundation 0.0.5 full automated acceptance test:
#  1) Host ELF64 unit tests + 50,000-input fuzzing test
#  2) N independent boots verifying Pulse 0.0.2 + Life 0.0.3 + Nexus 0.0.4 + Foundation 0.0.5 + Security
#  3) F07 cross-reboot persistence test (boot 1 writes -> boot 2 verifies survival)
#  4) F07 superblock corruption recovery test (primary corrupt -> backup recovers cleanly)
#  5) F03 external ELF64 hot-update test WITHOUT rebuilding kernel (verified by SHA-256)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=env.sh
source "$ROOT/scripts/env.sh"

ROUNDS="${1:-10}"
TIMEOUT_SEC="${VELTRIX_FOUNDATION_TIMEOUT:-60}"
REPORT_DIR="$ROOT/reports"
mkdir -p "$REPORT_DIR"

echo "[test_foundation] 1) Host ELF64 unit + 50k fuzzing tests"
(cd "$ROOT" && cargo test -p veltrix-elf --target aarch64-apple-darwin)

echo "[test_foundation] 2) Building userspace + bootfs.img + kernel"
"$ROOT/scripts/build.sh"

ESP="$ROOT/esp"
BOOTFS="$ROOT/target/disks/bootfs.img"
ACCEL=()
if [[ "$(uname -s)" == "Darwin" ]]; then
  if "$VELTRIX_QEMU" -accel help 2>/dev/null | grep -q hvf; then
    ACCEL=(-accel hvf)
  fi
fi

REQUIRED_MARKERS=(
  "[pulse] PULSE_READY"
  "[life] LIFE_ALL_PASS"
  "[life] LIFE_READY"
  "[nexus] NEXUS_ALL_PASS"
  "[nexus] NEXUS_READY"
  "[sec] PASS uefi_stack_and_kernel_ownership_audit"
  "[sec] PASS asid_wrap_tlb_consistency"
  "[foundation] PASS f01_virtio_block"
  "[svc:vfs] online"
  "[svc:vmail] online"
  "[v_init] RESTART_CAPPED svc_crash_demo"
  "[v_init] online"
  "[user:shm] ALL_PASS"
  "[foundation] PASS f05_vshm"
  "[sec:peer] PASS reply_cap_double_use_rejected"
  "[user:sec] ALL_PASS"
  "[sec] PASS security_hardening_suite"
  "[user:vfs] PASS bootfs_ro_read_seek_listdir"
  "[ext:hello] loaded_from_disk tag=EXT_V1_ORIGINAL"
  "[ext:calc] ALL_PASS"
  "[user:vfs] PASS external_elf_run_and_bad_elf_rejected"
  "[user:vfs] PASS v_init_supervision"
  "[user:vfs] ALL_PASS"
  "[foundation] PASS f02_f03_f04_f07_vfs_loader_init_persist"
  "[user:vmail] ALL_PASS"
  "[foundation] PASS vmail_native_service_and_isolation leaked=0"
  "[v_shell] Veltrix Shell ready"
  "Veltrix OS 0.1.0 (Awakening)"
  "veltrix_shell_live"
  "[foundation] PASS f06_vshell_live_commands"
  "[foundation] PASS foundation_teardown_zero_leak"
  "[foundation] FOUNDATION_ALL_PASS"
  "[foundation] FOUNDATION_READY"
  "[pulse] TIMER_ALIVE fires="
)

FORBIDDEN_MARKERS=(
  "[life] FAIL "
  "[life] LIFE_FAIL"
  "[nexus] FAIL "
  "[nexus] NEXUS_FAIL"
  "[foundation] FAIL "
  "[foundation] FOUNDATION_FAIL"
  "[sec] FAIL "
  "BREACH"
  "FAIL_ISOLATION"
  "[PANIC]"
)

run_qemu_once() {
  local work="$1"
  local boot_img="$2"
  local data_img="$3"
  local log="$4"
  rm -rf "$work/esp"
  mkdir -p "$work/esp/EFI/BOOT"
  cp "$VELTRIX_EFI_VARS" "$work/vars.fd"
  cp -f "$ESP/EFI/BOOT/BOOTAA64.EFI" "$work/esp/EFI/BOOT/BOOTAA64.EFI"
  if [[ ! -s "$work/esp/EFI/BOOT/BOOTAA64.EFI" ]]; then
    echo "ERROR: BOOTAA64.EFI missing or empty before QEMU launch" >&2
    return 1
  fi
  # macOS + QEMU fat:rw has been seen to leave a sibling "esp 2" and an empty EFI dir.
  find "$(dirname "$work")" -maxdepth 2 -type d -name 'esp *' -exec rm -rf {} + 2>/dev/null || true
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
      -global virtio-mmio.force-legacy=false \
      -drive if=pflash,format=raw,readonly=on,file="$VELTRIX_EFI" \
      -drive if=pflash,format=raw,file="$work/vars.fd" \
      -drive file="fat:rw:$work/esp",format=raw,if=virtio \
      -drive if=none,id=bootdisk,format=raw,readonly=on,file="$boot_img" \
      -device virtio-blk-device,drive=bootdisk \
      -drive if=none,id=datadisk,format=raw,file="$data_img" \
      -device virtio-blk-device,drive=datadisk \
      -device virtio-rng-device \
      >"$log" 2>&1 &
    qpid=$!
    deadline=$((SECONDS + TIMEOUT_SEC))
    found=0
    while (( SECONDS < deadline )); do
      if grep -qF "FOUNDATION_READY" "$log" 2>/dev/null && grep -qF "TIMER_ALIVE" "$log" 2>/dev/null; then
        found=1
        break
      fi
      if grep -qF "FOUNDATION_FAIL" "$log" 2>/dev/null || grep -qF "NEXUS_FAIL" "$log" 2>/dev/null || grep -qF "LIFE_FAIL" "$log" 2>/dev/null || grep -qF "[PANIC]" "$log" 2>/dev/null; then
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
  local rc=$?
  set -e
  return "$rc"
}

pass=0
fail=0
summary="$REPORT_DIR/foundation-boot-summary-$(date +%Y%m%d-%H%M%S).txt"
{
  echo "Veltrix Kernel Foundation 0.0.5 acceptance test"
  echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "qemu=$VELTRIX_QEMU"
  echo "rounds=$ROUNDS"
  echo "---"
} >"$summary"

# ---- Part A: N independent boots ----
for i in $(seq 1 "$ROUNDS"); do
  work="$ROOT/target/qemu-foundation/round-$i"
  rm -rf "$work" && mkdir -p "$work"
  dd if=/dev/zero of="$work/data.img" bs=512 count=4096 status=none
  log="$REPORT_DIR/foundation-boot-round-$i.log"

  round_ok=1
  if ! run_qemu_once "$work" "$BOOTFS" "$work/data.img" "$log"; then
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
      echo "---- round $i log tail ----"
      tail -n 120 "$log" || true
    } >>"$summary"
    fail=$((fail + 1))
  fi
done

# ---- Part B: F07 Cross-reboot persistence & backup superblock recovery ----
echo "[test_foundation] 3) F07 cross-reboot persistence + backup superblock recovery"
pwork="$ROOT/target/qemu-foundation/persist-test"
rm -rf "$pwork" && mkdir -p "$pwork"
dd if=/dev/zero of="$pwork/data.img" bs=512 count=4096 status=none
plog1="$REPORT_DIR/foundation-persist-boot1.log"
plog2="$REPORT_DIR/foundation-persist-boot2.log"
plog3="$REPORT_DIR/foundation-persist-recover.log"

persist_ok=1
if run_qemu_once "$pwork" "$BOOTFS" "$pwork/data.img" "$plog1" && grep -qF "PERSIST_WRITTEN_FIRST_BOOT ok" "$plog1"; then
  echo "PASS persist_boot1 (wrote /data/persist_boot.txt)" | tee -a "$summary"
else
  echo "FAIL persist_boot1" | tee -a "$summary"
  persist_ok=0
fi

# Reboot 2 on SAME data.img
if [[ $persist_ok -eq 1 ]] && run_qemu_once "$pwork" "$BOOTFS" "$pwork/data.img" "$plog2" && grep -qF "PERSIST_SURVIVED_REBOOT ok" "$plog2"; then
  echo "PASS persist_boot2 (survived reboot intact)" | tee -a "$summary"
else
  echo "FAIL persist_boot2" | tee -a "$summary"
  persist_ok=0
fi

# Corrupt sector 0 (primary superblock) and boot 3 -> must auto-recover from backup superblock sector 1!
if [[ $persist_ok -eq 1 ]]; then
  python3 -c "
p='$pwork/data.img'
d=bytearray(open(p,'rb').read())
d[0:16]=b'CORRUPT_PRIMARY!'
open(p,'wb').write(d)
"
  if run_qemu_once "$pwork" "$BOOTFS" "$pwork/data.img" "$plog3" \
     && grep -qF "primary VFSW superblock corrupt, recovered from backup" "$plog3" \
     && grep -qF "PERSIST_SURVIVED_REBOOT ok" "$plog3"; then
    echo "PASS persist_superblock_recovery (backup superblock restored data)" | tee -a "$summary"
  else
    echo "FAIL persist_superblock_recovery" | tee -a "$summary"
    persist_ok=0
  fi
fi

# ---- Part C: F03 External ELF modification WITHOUT rebuilding kernel ----
echo "[test_foundation] 4) F03 external ELF hot-update WITHOUT kernel rebuild"
sha_before="$(shasum -a 256 "$ESP/EFI/BOOT/BOOTAA64.EFI" | awk '{print $1}')"
ext_ok=1
(
  cd "$ROOT/userspace"
  VELTRIX_EXT_HELLO_TAG="EXT_V2_NO_KERNEL_REBUILD" cargo build --release --target aarch64-unknown-none --bin u_ext_hello
)
ext_bootfs="$ROOT/target/qemu-foundation/bootfs-v2.img"
python3 "$ROOT/scripts/mkbootfs.py" "$ext_bootfs"
sha_after="$(shasum -a 256 "$ESP/EFI/BOOT/BOOTAA64.EFI" | awk '{print $1}')"

ework="$ROOT/target/qemu-foundation/ext-hotupdate"
rm -rf "$ework" && mkdir -p "$ework"
dd if=/dev/zero of="$ework/data.img" bs=512 count=4096 status=none
elog="$REPORT_DIR/foundation-ext-hotupdate.log"

if [[ "$sha_before" == "$sha_after" ]] \
   && run_qemu_once "$ework" "$ext_bootfs" "$ework/data.img" "$elog" \
   && grep -qF "[ext:hello] loaded_from_disk tag=EXT_V2_NO_KERNEL_REBUILD" "$elog" \
   && grep -qF "FOUNDATION_ALL_PASS" "$elog"; then
  echo "PASS f03_no_kernel_rebuild (BOOTAA64.EFI sha256 unchanged=$sha_before)" | tee -a "$summary"
else
  echo "FAIL f03_no_kernel_rebuild" | tee -a "$summary"
  ext_ok=0
fi

# Restore original u_ext_hello & bootfs.img cleanly
(
  cd "$ROOT/userspace"
  cargo build --release --target aarch64-unknown-none --bin u_ext_hello
)
python3 "$ROOT/scripts/mkbootfs.py" "$BOOTFS"

{
  echo "---"
  echo "boot_pass=$pass boot_fail=$fail total=$ROUNDS persist_ok=$persist_ok ext_hotupdate_ok=$ext_ok"
  if [[ $fail -eq 0 && $pass -eq $ROUNDS && $persist_ok -eq 1 && $ext_ok -eq 1 ]]; then
    echo "RESULT=PASS"
  else
    echo "RESULT=FAIL"
  fi
} | tee -a "$summary"

echo "summary=$summary"
[[ $fail -eq 0 && $pass -eq $ROUNDS && $persist_ok -eq 1 && $ext_ok -eq 1 ]]
