#!/usr/bin/env bash
# 30-minute two-VM network soak on QEMU virt (HVF). Virtual hardware only.
# Counts real UDP and TCP exchanges. Does not invent results.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
source "$ROOT/scripts/env.sh"
DIST="$ROOT/target/dist/veltrix-0.1.0-alpha-aarch64"
if [[ ! -s "$DIST/esp/EFI/BOOT/BOOTAA64.EFI" ]]; then
  echo "[soak] dist image missing; building"
  "$ROOT/scripts/mkdist.sh" >/dev/null
fi
WORK="$ROOT/target/qemu-net-soak"
rm -rf "$WORK"; mkdir -p "$WORK" "$ROOT/reports"
STAMP="$(date +%Y%m%d-%H%M%S)"
REPORT="$ROOT/reports/net-soak-$STAMP.txt"
PORT="${VELTRIX_LINK_PORT:-$((25000 + RANDOM % 15000))}"
SECONDS_N="${SOAK_SECONDS:-1800}"
export VELTRIX_QEMU VELTRIX_EFI VELTRIX_EFI_VARS DIST WORK PORT REPORT SECONDS_N

python3 - "$REPORT" <<'PYEOF'
import os, subprocess, sys, time, shutil
QEMU = os.environ['VELTRIX_QEMU']; EFI = os.environ['VELTRIX_EFI']; VARS = os.environ['VELTRIX_EFI_VARS']
DIST = os.environ['DIST']; WORK = os.environ['WORK']; PORT = os.environ['PORT']
report = sys.argv[1]
duration = int(os.environ['SECONDS_N'])

def boot(tag, role, mac):
    shutil.copy(VARS, f'{WORK}/vars-{tag}.fd')
    esp = f'{WORK}/esp-{tag}'
    shutil.copytree(f'{DIST}/esp', esp)
    shutil.copy(f'{DIST}/data.img', f'{WORK}/data-{tag}.img')
    open(f'{WORK}/data-{tag}.img', 'r+b').write(bytes(512 * 4096))
    link = f'socket,id=n0,{role}=127.0.0.1:{PORT}'
    cmd = [QEMU, '-machine', 'virt,gic-version=3', '-accel', 'hvf', '-cpu', 'host', '-m', '512M',
           '-nographic', '-serial', 'stdio', '-monitor', 'none',
           '-drive', f'if=pflash,format=raw,readonly=on,file={EFI}',
           '-drive', f'if=pflash,format=raw,file={WORK}/vars-{tag}.fd',
           '-drive', f'format=raw,file=fat:rw:{esp}',
           '-drive', f'if=none,id=bootblk,format=raw,readonly=on,file={DIST}/bootfs.img',
           '-device', 'virtio-blk-device,drive=bootblk',
           '-drive', f'if=none,id=datablk,format=raw,file={WORK}/data-{tag}.img',
           '-device', 'virtio-blk-device,drive=datablk',
           '-netdev', link, '-device', f'virtio-net-device,netdev=n0,mac={mac}',
           '-device', 'virtio-rng-device']
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0)
    os.set_blocking(p.stdout.fileno(), False)
    return p

class Vm:
    def __init__(self, name, p):
        self.name = name; self.p = p; self.buf = bytearray(); self.pos = 0
    def pump(self):
        try:
            d = os.read(self.p.stdout.fileno(), 65536)
            if d: self.buf.extend(d)
        except BlockingIOError:
            pass
    def expect(self, token, timeout=30):
        t0 = time.time(); tok = token.encode()
        while time.time() - t0 < timeout:
            self.pump()
            i = self.buf.find(tok, self.pos)
            if i >= 0:
                self.pos = i + len(tok); return True
            if self.p.poll() is not None:
                return False
            time.sleep(0.05)
        return False
    def send(self, text, delay=0.012):
        for ch in text:
            self.p.stdin.write(ch.encode()); self.p.stdin.flush(); time.sleep(delay)
    def grab_int(self):
        self.pump()
        chunk = self.buf[self.pos:self.pos+24].decode('utf-8', 'replace').replace('\r', ' ')
        for tok in chunk.split():
            if tok.isdigit():
                return tok
        return ''
    def kill(self):
        self.pump()
        try: self.p.kill(); self.p.wait()
        except Exception: pass

udp_ok = udp_fail = tcp_ok = tcp_fail = 0
panics = 0
A = B = None
t_start = time.time()
try:
    A = Vm('A', boot('a', 'listen', '52:54:00:aa:00:01'))
    time.sleep(1.5)
    B = Vm('B', boot('b', 'connect', '52:54:00:aa:00:02'))
    if not (A.expect('veltrix> ', 150) and B.expect('veltrix> ', 150)):
        raise SystemExit('boot failed')
    A.send('net cfg 10.9.0.1 10.9.0.254 255.255.255.0\n')
    B.send('net cfg 10.9.0.2 10.9.0.254 255.255.255.0\n')
    if not (A.expect('[net] cfg applied', 20) and B.expect('[net] cfg applied', 20)):
        raise SystemExit('cfg failed')
    A.expect('veltrix> ', 10); B.expect('veltrix> ', 10)
    A.send('net ubind 7001\n'); B.send('net ubind 7002\n')
    if not (A.expect('udp bound port=7001 sock=0', 15) and B.expect('udp bound port=7002 sock=0', 15)):
        raise SystemExit('bind failed')
    A.expect('veltrix> ', 10); B.expect('veltrix> ', 10)
    deadline = time.time() + duration
    next_hb = time.time() + 60
    n = 0
    while time.time() < deadline:
        n += 1
        B.send('net urecv 0 4000\n')
        time.sleep(0.3)
        A.send('net usend 0 10.9.0.2 7002 soak_ab\n')
        ok_s = A.expect('[net] udp sent bytes=7', 8)
        ok_r = B.expect('data=soak_ab', 8)
        A.expect('veltrix> ', 6); B.expect('veltrix> ', 6)
        if ok_s and ok_r:
            udp_ok += 1
        else:
            udp_fail += 1
        if n % 5 == 0 and time.time() < deadline - 20:
            A.send('net nlisten tcp 7401\n')
            if not A.expect('[net] listen handle=', 8):
                tcp_fail += 1
                A.expect('veltrix> ', 4)
            else:
                lh = A.grab_int()
                A.expect('veltrix> ', 6)
                A.send(f'net naccept {lh} 6000\n')
                time.sleep(0.3)
                B.send('net nconnect 10.9.0.1 7401 6000\n')
                ok_c = B.expect('[net] connected handle=', 12)
                bh = B.grab_int() if ok_c else ''
                ok_a = A.expect('[net] accept handle=', 8)
                ch = A.grab_int() if ok_a else ''
                if ok_c:
                    B.expect('veltrix> ', 6)
                    B.send(f'net nsend {bh} soak_tcp\n')
                    ok_tx = B.expect('[net] tcp sent bytes=8', 8)
                else:
                    ok_tx = False
                if ok_a:
                    A.expect('veltrix> ', 6)
                    A.send(f'net nrecv {ch} 3000\n')
                    ok_rx = A.expect('data=soak_tcp', 8)
                else:
                    ok_rx = False
                A.expect('veltrix> ', 6); B.expect('veltrix> ', 6)
                if lh:
                    A.send(f'net nclose {lh}\n')
                if bh:
                    B.send(f'net nclose {bh}\n')
                if ch:
                    A.send(f'net nclose {ch}\n')
                A.expect('veltrix> ', 6); B.expect('veltrix> ', 6)
                if ok_c and ok_a and ok_tx and ok_rx:
                    tcp_ok += 1
                else:
                    tcp_fail += 1
                time.sleep(0.4)
        if time.time() >= next_hb:
            elapsed = int(time.time() - t_start)
            print(f'[soak] t={elapsed}s udp_ok={udp_ok} udp_fail={udp_fail} tcp_ok={tcp_ok} tcp_fail={tcp_fail}', flush=True)
            next_hb = time.time() + 60
    A.pump(); B.pump()
finally:
    ta = A.buf.decode('utf-8', 'replace') if A else ''
    tb = B.buf.decode('utf-8', 'replace') if B else ''
    if A: A.kill()
    if B: B.kill()
elapsed = int(time.time() - t_start)
panics = sum(s in ta + tb for s in ('KERNEL PANIC', '[user] PANIC', '[svc:net] FATAL'))
with open(report, 'w') as f:
    f.write('VOS network soak. Virtual QEMU virt/HVF only, not physical ARM64.\n')
    f.write(f'elapsed_s={elapsed} requested_s={duration}\n')
    f.write(f'udp_ok={udp_ok} udp_fail={udp_fail} tcp_ok={tcp_ok} tcp_fail={tcp_fail} panic_markers={panics}\n')
    f.write('Payloads are synthetic (soak_ab / soak_tcp). Not mail, not TLS.\n')
print(f'soak_elapsed={elapsed} udp_ok={udp_ok} udp_fail={udp_fail} tcp_ok={tcp_ok} tcp_fail={tcp_fail} panics={panics} report={report}', flush=True)
sys.exit(0 if udp_fail == 0 and tcp_fail == 0 and panics == 0 and udp_ok > 0 else 1)
PYEOF
