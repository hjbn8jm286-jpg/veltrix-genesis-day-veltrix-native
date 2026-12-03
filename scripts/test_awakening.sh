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

ROUNDS="${1:-5}"
mkdir -p "$ROOT/reports" "$ROOT/target/qemu-awakening"

echo "[test_awakening] 1) Building native SDK sample app (sdk_hello)"
"$ROOT/sdk/bin/veltrix-build-app" "$ROOT/sdk/templates/sdk_hello"

echo "[test_awakening] 2) Building Veltrix OS 0.1.0 Awakening Alpha image"
"$ROOT/scripts/build.sh" --features awakening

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
  LOG="$ROOT/reports/awakening-boot-round-$i.log"
  VARS_COPY="$ROOT/target/qemu-awakening/vars-$i.fd"
  DATA_IMG="$ROOT/target/qemu-awakening/data-$i.img"
  cp "$VELTRIX_EFI_VARS" "$VARS_COPY"
  dd if=/dev/zero of="$DATA_IMG" bs=512 count=4096 2>/dev/null

  python3 -u -c "
import subprocess, time, sys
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
]
p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
buf = bytearray()
t0 = time.time()
done = False
while time.time() - t0 < 90:
  chunk = p.stdout.read1(4096) if hasattr(p.stdout, 'read1') else p.stdout.read(256)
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
    'Veltrix OS 0.1.0 (Awakening)' \
    '\[config\] saved hostname=veltrix-alpha-node1' \
    '\[pkg\] installed hello_app -> /data/apps/hello_app' \
    '\[pkg\] installed sdk_hello -> /data/apps/sdk_hello' \
    '\[sdk:hello\] Veltrix Native SDK 0.1.0 app running' \
    '\[pkg\] uninstalled hello_app' \
    '\[net\] PING 10.0.2.2 reply rtt=' \
    '\[net\] UDP reply: UDP_ECHO:veltrix_udp_ping' \
    'VELTRIX_HTTP_OK_010 path=/health' \
    '\[log\] persisted .* -> /data/var/syslog.log' \
    '\[awakening\] PASS awakening_alpha_teardown_zero_leak' \
    '\[awakening\] AWAKENING_ALL_PASS'; do
    if ! grep -q "$pat" "$LOG"; then
      echo "  MISSING marker in round=$i: $pat"
      OK=0
    fi
  done

  if [ "$OK" -eq 1 ]; then
    echo "PASS awakening round=$i (all 16 Alpha markers incl. VirtIO-Net ARP/ICMP/UDP/TCP+HTTP + pkg + SDK + config + syslog + 0-leak)"
    PASS=$((PASS + 1))
  else
    echo "FAIL awakening round=$i (see $LOG)"
    FAIL=$((FAIL + 1))
  fi
done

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
