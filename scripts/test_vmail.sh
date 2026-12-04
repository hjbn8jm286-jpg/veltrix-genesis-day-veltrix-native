#!/usr/bin/env bash
# V-Mail + Foundation 0.0.5 automated on-target QEMU + HVF + EDK2 acceptance test:
#  1) Host veltrix-abi SHA-256 / HMAC-SHA256 / local sealed-envelope unit tests
#  2) Host veltrix-elf unit + 50k fuzzing tests
#  3) Build userspace ELFs (including /bin/svc_vmail, /bin/u_vmail_test) + bootfs.img + kernel
#  4) N independent QEMU+HVF+EDK2 boots verifying Pulse + Life + Nexus + Foundation + V-Mail
#  5) Cross-reboot V-Mail mailbox & sealed envelope persistence + backup superblock recovery
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=env.sh
source "$ROOT/scripts/env.sh"

ROUNDS="${1:-5}"
TIMEOUT_SEC="${VELTRIX_VMAIL_TIMEOUT:-150}"
REPORT_DIR="$ROOT/reports"
mkdir -p "$REPORT_DIR"

echo "[test_vmail] 1) Host veltrix-abi V-Mail crypto & envelope tests"
(cd "$ROOT" && cargo test -p veltrix-abi --target aarch64-apple-darwin)

echo "[test_vmail] 2) Host veltrix-elf unit + 50k fuzzing tests"
(cd "$ROOT" && cargo test -p veltrix-elf --target aarch64-apple-darwin)

echo "[test_vmail] 3) Building userspace + bootfs.img + kernel"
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
  "[nexus] NEXUS_ALL_PASS"
  "[foundation] PASS f01_virtio_block"
  "[svc:vfs] online"
  "[svc:vmail] online"
  "mode=LOCAL_SEALED+TREATY_HPKE net=tls_peer"
  "[v_init] online"
  "[foundation] PASS f05_vshm"
  "[sec] PASS security_hardening_suite"
  "[foundation] PASS f02_f03_f04_f07_vfs_loader_init_persist"
  "[user:vmail] PASS status_and_honest_boundary"
  "[user:vmail] PASS vfs_namespace_acl_isolated"
  "[user:vmail] PASS register_auth_and_session_acl"
  "[user:vmail] PASS seal_send_and_reserved_modes"
  "[user:vmail] PASS cross_box_isolation_read_tamper_delete"
  "[user:vmail] ALL_PASS"
  "[foundation] PASS vmail_native_service_and_isolation leaked=0"
  "[user:vmailfuzz] PASS unauth_random_ipc_fuzz"
  "[user:vmailfuzz] PASS malformed_register_auth_rejected"
  "[user:vmailfuzz] PASS login_bruteforce_throttled"
  "[user:vmailfuzz] PASS authenticated_random_ipc_fuzz"
  "[user:vmailfuzz] PASS envelope_mutation_fuzz"
  "[user:vmailfuzz] PASS targeted_malformed_headers"
  "[user:vmailfuzz] PASS per_sender_quota_enforced"
  "[user:vmailfuzz] PASS cross_mailbox_isolation_and_small_buffers"
  "[user:vmailfuzz] PASS vfs_acl_path_variants"
  "[user:vmailfuzz] ALL_PASS"
  "[foundation] PASS vmail_fuzz_and_audit leaked=0"
  "vmail: mode=LOCAL_SEALED"
  "net_online=0"
  "[foundation] PASS f06_vshell_live_commands"
  "[foundation] PASS vmail_shell_interactive leaked=0"
  "V-Mail (LOCAL_SEALED passphrase + TREATY_HPKE 1:1; MLS/SMTP not native):"
  "vmail: list failed: permission denied / not logged in"
  "vmail: login first ('vmail login <mailbox>')"
  "usage: vmail register <mailbox>"
  "vmail: login failed (bad mailbox or password)"
  "vmail: logged in as sh_alice"
  "vmail: logged in as sh_bob"
  "vmail: send failed: not found"
  "vmail: secrets do not match"
  "vmail: sent id="
  "(LOCAL_SEALED, same-machine delivery only; not sent over any network)"
  "Subject: Quarterly plan"
  "Meet at noon."
  "Bring the sealed key."
  "vmail: cannot open: wrong passphrase or message was tampered with"
  "1 match(es);"
  "0 match(es);"
  "vmail: deleted id="
  "vmail: logged out"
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
  "[user:vmail] FAIL "
  "[user:vmailfuzz] FAIL "
  "[foundation] FAIL vmail_fuzz_and_audit"
  "[svc:vmail] FATAL"
  "[sec] FAIL "
  "BREACH"
  "FAIL_ISOLATION"
  "[PANIC]"
  "alice-Pass-9001"
  "bob-Pass-4242"
  "shared-pass-7788"
  "wrongpass-123"
  "badpassword-0"
  "aaaaaaaa1"
  "bbbbbbbb2"
  "[foundation] FAIL vmail_shell_interactive"
)

run_qemu_once() {
  local work="$1"
  local boot_img="$2"
  local data_img="$3"
  local log="$4"
  local wait_marker="${5:-FOUNDATION_READY}"
  local wait_secs="${6:-$TIMEOUT_SEC}"
  rm -rf "$work/esp"
  mkdir -p "$work/esp/EFI/BOOT"
  cp "$VELTRIX_EFI_VARS" "$work/vars.fd"
  cp -f "$ESP/EFI/BOOT/BOOTAA64.EFI" "$work/esp/EFI/BOOT/BOOTAA64.EFI"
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
    deadline=$((SECONDS + wait_secs))
    found=0
    while (( SECONDS < deadline )); do
      if [[ "$wait_marker" == "FOUNDATION_READY" ]]; then
        if grep -qF "FOUNDATION_READY" "$log" 2>/dev/null && grep -qF "TIMER_ALIVE" "$log" 2>/dev/null; then
          found=1
          break
        fi
      elif grep -qF "$wait_marker" "$log" 2>/dev/null; then
        sleep 3   # let the service settle so a late fault would still show up in the log
        found=1
        break
      fi
      if [[ "$wait_marker" == "FOUNDATION_READY" ]] && grep -qF "FOUNDATION_FAIL" "$log" 2>/dev/null || grep -qF "NEXUS_FAIL" "$log" 2>/dev/null || grep -qF "LIFE_FAIL" "$log" 2>/dev/null || grep -qF "[PANIC]" "$log" 2>/dev/null; then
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
ts="$(date +%Y%m%d-%H%M%S)"
summary="$REPORT_DIR/vmail-acceptance-summary-$ts.txt"
{
  echo "Veltrix Native Foundation 0.0.5 + V-Mail acceptance test"
  echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "qemu=$VELTRIX_QEMU"
  echo "rounds=$ROUNDS"
  echo "scope=LOCAL_SEALED_OFFLINE_ONLY (SMTP/TLS and Treaty HPKE/MLS reserved -> E_NOSYS)"
  echo "---"
} >"$summary"

# ---- Part A: N independent boots ----
for i in $(seq 1 "$ROUNDS"); do
  work="$ROOT/target/qemu-vmail/round-$i"
  rm -rf "$work" && mkdir -p "$work"
  dd if=/dev/zero of="$work/data.img" bs=512 count=4096 status=none
  log="$REPORT_DIR/vmail-boot-round-$i.log"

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

# ---- Part B: Cross-reboot V-Mail persistence & backup superblock recovery ----
echo "[test_vmail] 4) V-Mail cross-reboot persistence + backup superblock recovery"
pwork="$ROOT/target/qemu-vmail/persist-test"
rm -rf "$pwork" && mkdir -p "$pwork"
dd if=/dev/zero of="$pwork/data.img" bs=512 count=4096 status=none
plog1="$REPORT_DIR/vmail-persist-boot1.log"
plog2="$REPORT_DIR/vmail-persist-boot2.log"
plog3="$REPORT_DIR/vmail-persist-recover.log"

persist_ok=1
if run_qemu_once "$pwork" "$BOOTFS" "$pwork/data.img" "$plog1" \
   && grep -qF "[user:vmail] PERSIST_WRITTEN_FIRST_BOOT ok" "$plog1" \
   && grep -qF "[user:vmail] ALL_PASS" "$plog1"; then
  echo "PASS vmail_persist_boot1 (registered boxes + sealed persistent envelope persisted)" | tee -a "$summary"
else
  echo "FAIL vmail_persist_boot1" | tee -a "$summary"
  persist_ok=0
fi

# Expected mailbox count after boot 1: the foundation suite leaves 6 boxes; when the Awakening suite
# also ran in the same boot (merged tree, default features) its V-Mail/svc_log session adds 2 more.
EXPECT_BOXES=6
if grep -qF "[awakening] AWAKENING_ALL_PASS" "$plog1" 2>/dev/null; then EXPECT_BOXES=8; fi

# Reboot 2 on SAME data.img
if [[ $persist_ok -eq 1 ]] \
   && run_qemu_once "$pwork" "$BOOTFS" "$pwork/data.img" "$plog2" \
   && grep -qF "boxes=$EXPECT_BOXES msgs=1" "$plog2" \
   && grep -qF "[user:vmail] PERSIST_SURVIVED_REBOOT ok" "$plog2" \
   && grep -qF "[user:vmail] ALL_PASS" "$plog2"; then
  echo "PASS vmail_persist_boot2 (boxes=$EXPECT_BOXES, msgs=1 restored & decrypted after reboot)" | tee -a "$summary"
else
  echo "FAIL vmail_persist_boot2" | tee -a "$summary"
  persist_ok=0
fi

# ---- Part B2: on-disk tampering robustness (service must boot, never crash, never accept bad data) ----
echo "[test_vmail] 4b) On-disk tamper tests (sealed message bit-flip, boxes.bin CRC corruption)"
tamper_ok=1
if [[ $persist_ok -eq 1 ]]; then
  for kind in message boxes; do
    twork="$ROOT/target/qemu-vmail/tamper-$kind"
    rm -rf "$twork" && mkdir -p "$twork"
    cp "$pwork/data.img" "$twork/data.img"
    tlog="$REPORT_DIR/vmail-tamper-$kind.log"
    python3 - "$twork/data.img" "$kind" <<'PYEOF'
import sys
p, kind = sys.argv[1], sys.argv[2]
d = bytearray(open(p, 'rb').read())
magic = b'VML1' if kind == 'message' else b'VMBX'
hits = [o for o in range(0, len(d) - 600, 512) if d[o:o+4] == magic]
if not hits:
    sys.exit("no %s record found at sector boundary" % kind)
# Tamper EVERY copy (deleted messages leave stale sealed copies in free sectors; live one must be hit too).
for off in hits:
    if kind == 'message':
        d[off + 140] ^= 0x01      # flip one ciphertext byte (CRC32 + HMAC must both notice)
    else:
        d[off + 9] ^= 0xFF        # corrupt the stored CRC32 of boxes.bin
open(p, 'wb').write(d)
print("tampered %d %s record(s) at byte offsets %s" % (len(hits), kind, hits))
PYEOF
    if run_qemu_once "$twork" "$BOOTFS" "$twork/data.img" "$tlog" "[svc:vmail] online" 40 \
       && ! grep -qF "[svc:vmail] FATAL" "$tlog" \
       && ! grep -qF "[PANIC]" "$tlog" \
       && ! grep -E "FAULT_ISOLATED.*proc=svc_vmail" "$tlog" >/dev/null; then
      line="$(grep -F "[svc:vmail] online" "$tlog" | tr -d '\r' | head -n 1)"
      if [[ "$kind" == "message" ]]; then
        if grep -qF "msgs=0" <<<"$line" && grep -qF "boxes=$EXPECT_BOXES" <<<"$line"; then
          echo "PASS vmail_tamper_message (corrupted sealed envelope rejected at load; service up: $line)" | tee -a "$summary"
        else
          echo "FAIL vmail_tamper_message ($line)" | tee -a "$summary"; tamper_ok=0
        fi
      else
        if grep -qF "boxes=0" <<<"$line"; then
          echo "PASS vmail_tamper_boxes (corrupted account table rejected, no crash: $line)" | tee -a "$summary"
        else
          echo "FAIL vmail_tamper_boxes ($line)" | tee -a "$summary"; tamper_ok=0
        fi
      fi
    else
      echo "FAIL vmail_tamper_$kind (service did not come up cleanly)" | tee -a "$summary"; tamper_ok=0
    fi
  done
fi
[[ $tamper_ok -eq 1 ]] || persist_ok=0

# Corrupt sector 0 (primary superblock) and boot 3 -> backup superblock must restore V-Mail intact!
if [[ $persist_ok -eq 1 ]]; then
  python3 -c "
p='$pwork/data.img'
d=bytearray(open(p,'rb').read())
d[0:16]=b'CORRUPT_PRIMARY!'
open(p,'wb').write(d)
"
  if run_qemu_once "$pwork" "$BOOTFS" "$pwork/data.img" "$plog3" \
     && grep -qF "primary VFSW superblock corrupt, recovered from backup" "$plog3" \
     && grep -qF "[user:vmail] PERSIST_SURVIVED_REBOOT ok" "$plog3" \
     && grep -qF "[user:vmail] ALL_PASS" "$plog3"; then
    echo "PASS vmail_persist_superblock_recovery (backup superblock restored V-Mail intact)" | tee -a "$summary"
  else
    echo "FAIL vmail_persist_superblock_recovery" | tee -a "$summary"
    persist_ok=0
  fi
fi

{
  echo "---"
  echo "boot_pass=$pass boot_fail=$fail total=$ROUNDS persist_ok=$persist_ok"
  if [[ $fail -eq 0 && $pass -eq $ROUNDS && $persist_ok -eq 1 ]]; then
    echo "RESULT=PASS"
  else
    echo "RESULT=FAIL"
  fi
} | tee -a "$summary"

echo "summary=$summary"
[[ $fail -eq 0 && $pass -eq $ROUNDS && $persist_ok -eq 1 ]]
