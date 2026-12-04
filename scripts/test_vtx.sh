#!/usr/bin/env bash
# VTX Genesis 0.0.1 — Full Automated Acceptance Suite:
#   1) Host Rust unit, concurrency, security, fault-recovery & zero-float static audit tests (`veltrix-vtx`)
#   2) Host `vtx-cli` end-to-end interactive/command-line verification (create, mint, transfer, freeze,
#      unfreeze, consume, burn, unauthorized mint denial, verify, audit, cold-restart recovery)
#   3) Host `veltrix-abi` & `veltrix-elf` integrity tests
#   4) Build VOS ARM64 userspace ELFs + `bootfs.img` + kernel (`--features vtx_accept`)
#   5) QEMU ARM64 + HVF + EDK2 Multi-Boot Acceptance:
#        - Boot 1 (Fresh Genesis): 4+ accounts, forbidden assets blocked, VFS ACL isolated,
#          double-entry mint/transfer/freeze/unfreeze/consume/burn, idempotency replay & conflict,
#          unauthorized mint denied + audited, 3 concurrent EL0 workers, live interactive V-Shell
#          `vtx` commands, live `svc_vtx` crash + `v_init` auto-restart recovery, zero PMM/SHM leaks.
#        - Boot 2 (Cold Reboot Persistence): Same `data.img`, `svc_vtx` boots `mode=RECOVERED`,
#          verifies balances, conservation, unbroken SHA-256 audit chain, cross-reboot idempotency,
#          unauthorized mint still denied, post-reboot live transfer.
#        - Boot 3 (Storage Corruption Recovery): Corrupt primary VFSW superblock (sector 0),
#          V-FS recovers from backup superblock, `svc_vtx` boots `mode=RECOVERED` with 0 data loss.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=env.sh
source "$ROOT/scripts/env.sh"

TIMEOUT_SEC="${VELTRIX_VTX_TIMEOUT:-120}"
REPORT_DIR="$ROOT/reports"
mkdir -p "$REPORT_DIR"
MASTER_LOG="$REPORT_DIR/vtx-genesis-0.0.1-acceptance.log"
: > "$MASTER_LOG"

log() {
  echo "$*" | tee -a "$MASTER_LOG"
}

log "=================================================================="
log " VTX Genesis 0.0.1 — Full Real Verification & QEMU ARM64 Acceptance"
log " Date: $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
log "=================================================================="

log "[step 1] Host Rust core test suite (unit, security, concurrency, fault-recovery, zero-float audit)"
(cd "$ROOT" && cargo test -p veltrix-vtx --features std --target aarch64-apple-darwin -- --nocapture) 2>&1 | tee -a "$MASTER_LOG"

log "[step 2] Host vtx-cli real runnable CLI + restart recovery verification"
CLI_DIR="$(mktemp -d "${TMPDIR:-/tmp}/vtx_cli_accept.XXXXXX")"
trap 'rm -rf "$CLI_DIR"' EXIT
(
  cd "$ROOT"
  cargo build --release -p veltrix-vtx --features std --bin vtx-cli --target aarch64-apple-darwin
  CLI="$ROOT/target/aarch64-apple-darwin/release/vtx-cli"
  "$CLI" --dir "$CLI_DIR" init root "Cli-Root-Key-001"
  "$CLI" --dir "$CLI_DIR" status
  "$CLI" --dir "$CLI_DIR" account create root "Cli-Root-Key-001" alice standard "Cli-Alice-001"
  "$CLI" --dir "$CLI_DIR" account create root "Cli-Root-Key-001" bob standard "Cli-Bob-002"
  "$CLI" --dir "$CLI_DIR" account create root "Cli-Root-Key-001" carol standard "Cli-Carol-003"
  "$CLI" --dir "$CLI_DIR" asset register root "Cli-Root-Key-001" VTX_TEST_CLI unit 100000
  "$CLI" --dir "$CLI_DIR" mint root "Cli-Root-Key-001" alice VTX_TEST_CLI 5000 cli-mint-1
  # Verify unauthorized mint is rejected with non-zero exit
  if "$CLI" --dir "$CLI_DIR" mint bob "Cli-Bob-002" bob VTX_TEST_CLI 100 cli-evil-1 2>&1; then
    echo "ERROR: unauthorized CLI mint unexpectedly succeeded!" >&2
    exit 1
  else
    echo "[vtx-cli] PASS unauthorized mint rejected"
  fi
  "$CLI" --dir "$CLI_DIR" transfer alice "Cli-Alice-001" bob VTX_TEST_CLI 1200 cli-xfer-1
  "$CLI" --dir "$CLI_DIR" transfer alice "Cli-Alice-001" carol VTX_TEST_CLI 800 cli-xfer-2
  "$CLI" --dir "$CLI_DIR" freeze bob "Cli-Bob-002" bob VTX_TEST_CLI 500 cli-frz-1
  "$CLI" --dir "$CLI_DIR" unfreeze bob "Cli-Bob-002" bob VTX_TEST_CLI 200 cli-unfrz-1
  "$CLI" --dir "$CLI_DIR" consume carol "Cli-Carol-003" VTX_TEST_CLI 300 cli-cons-1
  "$CLI" --dir "$CLI_DIR" burn alice "Cli-Alice-001" VTX_TEST_CLI 500 cli-burn-1
  "$CLI" --dir "$CLI_DIR" balance alice VTX_TEST_CLI
  "$CLI" --dir "$CLI_DIR" balance bob VTX_TEST_CLI
  "$CLI" --dir "$CLI_DIR" balance carol VTX_TEST_CLI
  "$CLI" --dir "$CLI_DIR" verify
  "$CLI" --dir "$CLI_DIR" audit 6
  # Test interactive REPL piping
  printf "status\nverify\nquit\n" | "$CLI" --dir "$CLI_DIR" repl
) 2>&1 | tee -a "$MASTER_LOG"

log "[step 3] Host veltrix-abi & veltrix-elf tests"
(cd "$ROOT" && cargo test -p veltrix-abi --target aarch64-apple-darwin) 2>&1 | tee -a "$MASTER_LOG"
(cd "$ROOT" && cargo test -p veltrix-elf --target aarch64-apple-darwin) 2>&1 | tee -a "$MASTER_LOG"

log "[step 4] Building VOS ARM64 userspace + bootfs.img + kernel (--features vtx_accept)"
"$ROOT/scripts/build.sh" --no-default-features --features vtx_accept 2>&1 | tee -a "$MASTER_LOG"

ESP="$ROOT/esp"
BOOTFS="$ROOT/target/disks/bootfs.img"
mkdir -p "$ROOT/target/disks"
DATA_IMG="$ROOT/target/disks/vtx_accept_data.img"
rm -f "$DATA_IMG"
dd if=/dev/zero of="$DATA_IMG" bs=512 count=4096 status=none

ACCEL=()
if [[ "$(uname -s)" == "Darwin" ]]; then
  if "$VELTRIX_QEMU" -accel help 2>/dev/null | grep -q hvf; then
    ACCEL=(-accel hvf)
  fi
fi

run_qemu_boot() {
  local label="$1"
  local log_file="$2"
  local work="$REPORT_DIR/work_${label}"
  rm -rf "$work"
  mkdir -p "$work/esp/EFI/BOOT"
  cp "$VELTRIX_EFI_VARS" "$work/vars.fd"
  cp -f "$ESP/EFI/BOOT/BOOTAA64.EFI" "$work/esp/EFI/BOOT/BOOTAA64.EFI"
  : > "$log_file"
  log "[qemu:$label] launching QEMU ARM64 (${ACCEL[*]:-tcg}) timeout=${TIMEOUT_SEC}s..."

  "$VELTRIX_QEMU" \
    -machine virt,gic-version=3 \
    -cpu max \
    -m 512M \
    "${ACCEL[@]}" \
    -nographic \
    -serial mon:stdio \
    -global virtio-mmio.force-legacy=false \
    -drive "if=pflash,format=raw,readonly=on,file=${VELTRIX_EFI}" \
    -drive "if=pflash,format=raw,file=${work}/vars.fd" \
    -drive "file=fat:rw:${work}/esp,format=raw,if=virtio" \
    -drive "if=none,id=bootdisk,format=raw,readonly=on,file=${BOOTFS}" \
    -device "virtio-blk-device,drive=bootdisk" \
    -drive "if=none,id=datadisk,format=raw,file=${DATA_IMG}" \
    -device "virtio-blk-device,drive=datadisk" \
    -device virtio-rng-device \
    >"$log_file" 2>&1 &
  local qpid=$!

  local elapsed=0
  local done_flag=0
  while (( elapsed < TIMEOUT_SEC )); do
    if grep -qF "[vtx] VTX_READY" "$log_file" 2>/dev/null; then
      done_flag=1
      break
    fi
    if grep -qF "[vtx] VTX_FAIL" "$log_file" 2>/dev/null || grep -qF "[PANIC]" "$log_file" 2>/dev/null; then
      break
    fi
    if ! kill -0 "$qpid" 2>/dev/null; then
      break
    fi
    sleep 1
    elapsed=$((elapsed + 1))
  done

  kill "$qpid" 2>/dev/null || true
  wait "$qpid" 2>/dev/null || true
  rm -rf "$work"

  if (( done_flag == 0 )); then
    log "[qemu:$label] FAILED (elapsed=${elapsed}s) — tail of serial log:"
    tail -n 60 "$log_file" | tee -a "$MASTER_LOG"
    return 1
  fi
  log "[qemu:$label] completed in ${elapsed}s"
  return 0
}

check_markers() {
  local label="$1"
  local log_file="$2"
  shift 2
  local missing=0
  for m in "$@"; do
    if ! grep -Fq "$m" "$log_file"; then
      log "[qemu:$label] MISSING REQUIRED MARKER: $m"
      missing=1
    fi
  done
  for f in "[vtx] FAIL " "[vtx] VTX_FAIL" "[user:vtx] FAIL " "[user:vtx_worker] FAIL " "[PANIC]" "BREACH" "VTX-Root-Genesis-2026" "Bob-Vos-Key-002"; do
    if grep -Fq "$f" "$log_file"; then
      log "[qemu:$label] FORBIDDEN MARKER DETECTED: $f"
      missing=1
    fi
  done
  if (( missing != 0 )); then
    tail -n 80 "$log_file" | tee -a "$MASTER_LOG"
    return 1
  fi
  log "[qemu:$label] ALL MARKERS VERIFIED (0 forbidden tokens / 0 secret leaks)"
}

# ---- Boot 1: Fresh Genesis + Concurrency + Interactive V-Shell + Live Service Crash-Restart ----
BOOT1_LOG="$REPORT_DIR/vtx_boot1_genesis.log"
run_qemu_boot "boot1_genesis" "$BOOT1_LOG"
check_markers "boot1_genesis" "$BOOT1_LOG" \
  "[pulse] PULSE_READY" \
  "[life] LIFE_ALL_PASS" \
  "[nexus] NEXUS_ALL_PASS" \
  "[svc:vtx] online env=VTX-TEST-ISOLATED live_market=false mode=FRESH_GENESIS" \
  "[user:vtx] PASS status_and_isolated_boundary" \
  "[user:vtx] PASS vfs_namespace_acl_isolated" \
  "[user:vtx] PASS asset_registry_and_isolation_policy" \
  "[user:vtx] PASS accounts_created count=5" \
  "[user:vtx] PASS mint_and_idempotency" \
  "[user:vtx] PASS unauthorized_mint_denied_and_audited" \
  "[user:vtx] PASS lifecycle_conservation_and_audit_chain" \
  "[user:vtx] GENESIS_SUITE_PASS" \
  "[vtx] PASS u_vtx_test" \
  "[vtx] PASS concurrent_multiprocess_workers count=3" \
  "vtx: VERIFY OK" \
  "[vtx] PASS vshell_interactive_cli" \
  "[v_init] restarting svc_vtx" \
  "[svc:vtx] online env=VTX-TEST-ISOLATED live_market=false mode=RECOVERED" \
  "[user:vtx] RECOVERY_SUITE_PASS" \
  "[vtx] PASS live_service_crash_restart_recovery" \
  "[vtx] PASS teardown_zero_leak leaked=0" \
  "[vtx] VTX_ALL_PASS" \
  "[vtx] VTX_READY"

# ---- Boot 2: Cold Reboot Persistence Recovery ----
BOOT2_LOG="$REPORT_DIR/vtx_boot2_cold_reboot.log"
run_qemu_boot "boot2_cold_reboot" "$BOOT2_LOG"
check_markers "boot2_cold_reboot" "$BOOT2_LOG" \
  "[svc:vtx] online env=VTX-TEST-ISOLATED live_market=false mode=RECOVERED" \
  "[user:vtx] PASS vfs_namespace_acl_isolated" \
  "[user:vtx] PASS reboot_recovery_and_conservation" \
  "[user:vtx] RECOVERY_SUITE_PASS" \
  "[vtx] PASS concurrent_multiprocess_workers count=3" \
  "[vtx] PASS vshell_interactive_cli" \
  "[vtx] PASS live_service_crash_restart_recovery" \
  "[vtx] PASS teardown_zero_leak leaked=0" \
  "[vtx] VTX_ALL_PASS" \
  "[vtx] VTX_READY"

# ---- Boot 3: Primary Superblock Corruption Recovery (Backup Superblock Fallback) ----
log "[qemu:boot3_corrupt_sb] zeroing primary VFSW superblock (sector 0 of data.img) to simulate power-loss corruption"
dd if=/dev/zero of="$DATA_IMG" bs=512 count=1 conv=notrunc status=none
BOOT3_LOG="$REPORT_DIR/vtx_boot3_superblock_recovery.log"
run_qemu_boot "boot3_superblock_recovery" "$BOOT3_LOG"
check_markers "boot3_superblock_recovery" "$BOOT3_LOG" \
  "[svc:vtx] online env=VTX-TEST-ISOLATED live_market=false mode=RECOVERED" \
  "[user:vtx] PASS reboot_recovery_and_conservation" \
  "[user:vtx] RECOVERY_SUITE_PASS" \
  "[vtx] PASS teardown_zero_leak leaked=0" \
  "[vtx] VTX_ALL_PASS" \
  "[vtx] VTX_READY"

log "=================================================================="
log " VTX Genesis 0.0.1 FULL ACCEPTANCE PASSED (HOST + CLI + 3 QEMU BOOTS)"
log " Logs saved under: $REPORT_DIR"
log "=================================================================="
