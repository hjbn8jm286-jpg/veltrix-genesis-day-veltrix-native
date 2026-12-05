#!/usr/bin/env bash
# Awakening 0.1.0 (Veltrix OS Alpha) Full End-to-End Automated Acceptance Suite.
# Verifies ALL 10 Awakening deliverables on real QEMU ARM64 HVF with VirtIO-Block + VirtIO-Net:
#  - SDK app build (`sdk/bin/veltrix-build-app`)
#  - Real host HTTP/1.0 (18080) + UDP echo (18081) servers reachable via QEMU SLIRP 10.0.2.2
#  - N independent boots verifying VirtIO-Net ARP/ICMP/UDP/TCP+HTTP, V-Shell, pkg install/run/uninstall,
#    persistent /data/etc/system.conf, svc_log syslog/persist, and zero PMM leaks
#  - Standalone distribution package generation (`scripts/mkdist.sh`)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
source "$ROOT/scripts/env.sh"

SUITE=awakening
if [[ "${1:-}" == "--horizon" ]]; then
  SUITE=horizon
  shift
fi
ROUNDS="${1:-5}"
[[ "$ROUNDS" =~ ^[1-9][0-9]*$ ]] || { echo "expected positive boot count" >&2; exit 2; }
mkdir -p "$ROOT/reports" "$ROOT/target/qemu-awakening"

echo "[test_awakening] 1) Building native SDK sample app (sdk_hello)"
"$ROOT/sdk/bin/veltrix-build-app" "$ROOT/sdk/templates/sdk_hello"

if [[ "$SUITE" == horizon ]]; then
  "$ROOT/scripts/build.sh" --no-default-features --features horizon_test
else
  "$ROOT/scripts/build.sh" --features awakening
fi

echo "[test_awakening] 3) Starting live host HTTP (18080) & UDP echo (18081) test servers"
python3 -u -c "
import http.server, socketserver, socket, threading, os, signal, sys

class HealthHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'VELTRIX_HTTP_OK_010 path=' + self.path.encode('ascii', 'ignore') + b'\n'
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args): pass

def udp_loop():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('127.0.0.1', 18081))
    while True:
        data, addr = s.recvfrom(1024)
        s.sendto(b'UDP_ECHO:' + data, addr)

threading.Thread(target=udp_loop, daemon=True).start()
socketserver.TCPServer.allow_reuse_address = True
httpd = socketserver.TCPServer(('127.0.0.1', 18080), HealthHandler)
httpd.serve_forever()
" &
SRV_PID=$!
trap 'kill $SRV_PID 2>/dev/null || true' EXIT
sleep 0.3

BOOTFS="$ROOT/target/disks/bootfs.img"
PASS=0
FAIL=0

for i in $(seq 1 "$ROUNDS"); do
  LOG="$ROOT/reports/$SUITE-boot-round-$i.log"
  VARS_COPY="$ROOT/target/qemu-awakening/vars-$i.fd"
  DATA_IMG="$ROOT/target/qemu-awakening/data-$i.img"
  cp "$VELTRIX_EFI_VARS" "$VARS_COPY"
  dd if=/dev/zero of="$DATA_IMG" bs=512 count=4096 2>/dev/null

  python3 -u -c "
import subprocess, time, sys, select, os
cmd = [
  '$VELTRIX_QEMU', '-machine', 'virt,gic-version=3', '-accel', 'hvf', '-cpu', 'host', '-m', '512M',
  '-nographic', '-serial', 'stdio', '-monitor', 'none',
  '-drive', 'if=pflash,format=raw,readonly=on,file=$VELTRIX_EFI',
  '-drive', 'if=pflash,format=raw,file=$VARS_COPY',
  '-drive', 'format=raw,file=fat:rw:$ROOT/esp',
  '-drive', 'if=none,id=bootblk,format=raw,readonly=on,file=$BOOTFS',
  '-device', 'virtio-blk-device,drive=bootblk',
  '-drive', 'if=none,id=datablk,format=raw,file=$DATA_IMG',
  '-device', 'virtio-blk-device,drive=datablk',
  '-netdev', 'user,id=net0',
  '-device', 'virtio-net-device,netdev=net0',
  '-device', 'virtio-rng-device',
]
p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
buf = bytearray()
t0 = time.time()
done = False
while time.time() - t0 < 150:
  if not select.select([p.stdout], [], [], 0.5)[0]:
    continue
  chunk = os.read(p.stdout.fileno(), 65536)
  if not chunk:
    if p.poll() is not None: break
    time.sleep(0.05)
    continue
  buf.extend(chunk)
  if b'[awakening] AWAKENING_READY' in buf or b'[awakening] AWAKENING_FAIL' in buf or b'KERNEL PANIC' in buf:
    done = True
    time.sleep(0.2)
    break
p.terminate()
try: p.wait(timeout=3)
except: p.kill()
open('$LOG', 'wb').write(buf)
sys.exit(0 if done else 1)
" || true

  OK=1
  for pat in \
    '\[foundation\] FOUNDATION_ALL_PASS' \
    '\[virtio-net\] dev=0' \
    '\[svc:log\] online' \
    '\[svc:net\] online' \
    '\[svc:net\] PASS drop_bad_checksum' \
    '\[rng\] CSPRNG online' \
    '\[net:hold\] PASS bound' \
    '\[net:evil\] PASS cross_pid' \
    '\[net:nf\] PASS rng' \
    '\[net:nf\] PASS udp_mtu' \
    '\[net:nf\] PASS tcp_loopback' \
    '\[net:nf\] PASS quota' \
    '\[net:nf\] PASS reclaim' \
    '\[net:nf\] PASS nic_reset' \
    '\[net:nf\] PASS nic_reset_recovery' \
    '\[net:nf\] PASS vshm_perm_bounds' \
    '\[net:nf\] PASS vshm_tcp_12k' \
    '\[net:nf\] PASS tcp_full_fsm' \
    '\[net:nf\] PASS' \
    '\[net:peer\] PASS' \
    '\[net:conc\] PASS concurrent_nonblocking' \
    '\[net:blk\] PASS timeout_nonblocking' \
    '\[log:inject\] PASS sanitize' \
    '\[vmail:net\] PASS udp_synth' \
    '\[vmail:tl\] PASS tcp_recv' \
    '\[vmail:net\] PASS tcp_synth' \
    '\[vmail:net\] PASS reject_nonsynth' \
    '\[vmail:net\] PASS nosys' \
    '\[vmail:rx\] PASS synth_recv' \
    '\[tls:srv\] listening 0.0.0.0:7443' \
    '\[tls:test\] PASS loopback_tls13_8k' \
    '\[tls:test\] PASS reject_spoofed_sni' \
    '\[tls:test\] PASS reject_wrong_ca' \
    '\[tls:test\] PASS reject_plaintext_downgrade' \
    '\[tls:test\] PASS zero_heap_leak' \
    '\[tls:test\] TLS_LOOPBACK_ALL_PASS' \
    '\[tls:srv\] PASS server_clean_exit' \
    'Veltrix OS 0.1.0 (Awakening)' \
    '\[config\] saved hostname=veltrix-alpha-node1' \
    '\[pkg\] installed hello_app -> /data/apps/hello_app' \
    '\[pkg\] installed sdk_hello -> /data/apps/sdk_hello' \
    '\[sdk:hello\] Veltrix Native SDK 0.1.0 app running' \
    '\[pkg\] uninstalled hello_app' \
    '\[net\] PING 10.0.2.2 reply rtt=' \
    '\[net\] UDP reply: UDP_ECHO:veltrix_udp_ping' \
    'VELTRIX_HTTP_OK_010 path=/health' \
    '\[net\] udp bound port=7001 sock=[0-9][0-9]*' \
    '\[net\] udp recv from 127.0.0.1:7001 data=loopback_dgram_ok' \
    '\[net\] udp send failed' \
    '\[net\] udp closed' \
    '\[log\] persisted .* -> /data/var/syslog.log' \
    'vmail: logged in as aw_alice' \
    'vmail: sent id=' \
    'AWK_BODY_MARKER_Zq81' \
    'vmail: deleted id=' \
    '\[awakening\] PASS awakening_alpha_teardown_zero_leak' \
    '\[awakening\] AWAKENING_ALL_PASS'; do
    if ! grep -q "$pat" "$LOG"; then
      echo "  MISSING marker in round=$i: $pat"
      OK=0
    fi
  done

  # ---- V-Mail <-> svc_log integration (Phase 3): audit lines present, nothing sensitive leaked ----
  # Only the syslog views are inspected: everything printed after the `dmesg` command
  # (the dmesg ring dump and /data/var/syslog.log), never the shell's own legitimate output.
  SYSLOG_VIEW="$ROOT/reports/$SUITE-syslog-view-$i.txt"
  python3 - "$LOG" "$SYSLOG_VIEW" <<'PYEOF'
import sys
raw = open(sys.argv[1], 'rb').read().decode('utf-8', 'replace')
i = raw.rfind('veltrix> dmesg')
j = raw.find('veltrix> exit', i)
open(sys.argv[2], 'w').write(raw[i:j] if i >= 0 and j > i else '')
PYEOF
  for pat in \
    'vmail: online boxes=' \
    'vmail: register ok by=' \
    'vmail: login fail by=' \
    'vmail: login ok by=' \
    'vmail: send ok id=' \
    'vmail: delete ok id='; do
    if ! grep -q "$pat" "$SYSLOG_VIEW"; then
      echo "  MISSING syslog audit line in round=$i: $pat"
      OK=0
    fi
  done
  for secret in aw_alice aw_bob AwkSubjectQx AWK_BODY_MARKER_Zq81 \
                Awk-alice-Pw-3141 Awk-bob-Pw-2718 Awk-wrong-Pw-0000 Awk-shared-Pp-1618; do
    if grep -q -- "$secret" "$SYSLOG_VIEW"; then
      echo "  LEAK in syslog round=$i: forbidden literal present in dmesg/syslog.log"
      OK=0
    fi
  done
  # Secrets typed at hidden prompts must never be echoed anywhere on the console
  for secret in Awk-alice-Pw-3141 Awk-bob-Pw-2718 Awk-wrong-Pw-0000 Awk-shared-Pp-1618; do
    if grep -q -- "$secret" "$LOG"; then
      echo "  LEAK on console round=$i: hidden-prompt secret was echoed"
      OK=0
    fi
  done
  if grep -q "\[user:vmail\] FAIL\|\[svc:vmail\] FATAL\|\[PANIC\]" "$LOG"; then
    echo "  FORBIDDEN vmail failure marker in round=$i"
    OK=0
  fi

  if [[ "$SUITE" == horizon ]]; then
    for marker in '[horizon] HORIZON_STABILITY_READY' '[awakening] AWAKENING_READY'; do
      grep -Fq "$marker" "$LOG" || { echo "MISSING $marker"; OK=0; }
    done
    if grep -Eq '\[(net:nf|horizon)\] FAIL|AWAKENING_FAIL' "$LOG"; then
      echo "FAIL guest subsystem"
      OK=0
    fi
  fi
  if [ "$OK" -eq 1 ]; then
    echo "PASS awakening round=$i (all 16 Alpha markers incl. VirtIO-Net ARP/ICMP/UDP/TCP+HTTP + pkg + SDK + config + syslog + 0-leak)"
    PASS=$((PASS + 1))
  else
    echo "FAIL awakening round=$i (see $LOG)"
    FAIL=$((FAIL + 1))
  fi
done

if [[ "$SUITE" == horizon ]]; then
  echo "horizon_pass=$PASS horizon_fail=$FAIL total=$ROUNDS"
  [[ "$FAIL" == 0 ]]
  exit
fi

echo "[test_awakening] 4) Building standalone distribution package (scripts/mkdist.sh)"
"$ROOT/scripts/mkdist.sh"
DIST_OK=0
if [ -f "$ROOT/target/dist/veltrix-0.1.0-alpha-aarch64/MANIFEST.json" ] \
   && [ -f "$ROOT/target/dist/veltrix-0.1.0-alpha-aarch64/esp/EFI/BOOT/BOOTAA64.EFI" ] \
   && [ -f "$ROOT/target/dist/veltrix-0.1.0-alpha-aarch64/bootfs.img" ]; then
  DIST_OK=1
  echo "PASS mkdist standalone distribution image verified"
fi

echo "---"
echo "awakening_pass=$PASS awakening_fail=$FAIL total=$ROUNDS dist_ok=$DIST_OK"
[ "$FAIL" -eq 0 ] && [ "$DIST_OK" -eq 1 ]
