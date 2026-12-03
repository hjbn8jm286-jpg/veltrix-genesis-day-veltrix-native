#!/usr/bin/env bash
# Phase 4: two INDEPENDENT QEMU instances exchanging real UDP datagrams through each guest's svc_net.
#
# Topology: VM-A (10.9.0.1) <== QEMU socket netdev (L2 link over 127.0.0.1 TCP) ==> VM-B (10.9.0.2)
# Each guest runs the shipped interactive dist image; the test drives the real V-Shell over the serial
# console (net cfg / ubind / usend / urecv / ping). Frames really leave one guest's VirtIO-Net device,
# cross the QEMU link and enter the other guest's VirtIO-Net device; ARP is resolved by the guests.
#
# HONEST SCOPE: raw UDP datagrams (<= 41 bytes), plaintext, unauthenticated, NOT encrypted, NOT SMTP,
# NOT TLS, NOT Federation, NOT public mail. This only proves the packet transport that those layers
# will later sit on.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
source "$ROOT/scripts/env.sh"

echo "[test_net_two_vm] building dist (interactive) image"
"$ROOT/scripts/mkdist.sh" >/dev/null 2>&1
DIST="$ROOT/target/dist/veltrix-0.1.0-alpha-aarch64"
WORK="$ROOT/target/qemu-net2vm"
rm -rf "$WORK"; mkdir -p "$WORK" "$ROOT/reports"
STAMP="$(date +%Y%m%d-%H%M%S)"
REPORT="$ROOT/reports/net-two-vm-udp-$STAMP.txt"
PORT="${VELTRIX_LINK_PORT:-$((20000 + RANDOM % 20000))}"
export VELTRIX_QEMU VELTRIX_EFI VELTRIX_EFI_VARS DIST WORK PORT

python3 - "$REPORT" <<'PYEOF'
import os, subprocess, sys, time, shutil

QEMU = os.environ['VELTRIX_QEMU']; EFI = os.environ['VELTRIX_EFI']; VARS = os.environ['VELTRIX_EFI_VARS']
DIST = os.environ['DIST']; WORK = os.environ['WORK']; PORT = os.environ['PORT']
report = sys.argv[1]

def boot(tag, role, mac):
    shutil.copy(VARS, f'{WORK}/vars-{tag}.fd')
    esp = f'{WORK}/esp-{tag}'
    shutil.copytree(f'{DIST}/esp', esp)
    shutil.copy(f'{DIST}/data.img', f'{WORK}/data-{tag}.img')
    open(f'{WORK}/data-{tag}.img', 'r+b').write(bytes(512 * 4096))   # fresh blank data volume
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
            time.sleep(0.05)
        return False
    def send(self, text, delay=0.02):
        for ch in text:
            self.p.stdin.write(ch.encode()); self.p.stdin.flush(); time.sleep(delay)
    def text(self): self.pump(); return self.buf.decode('utf-8', 'replace')
    def kill(self):
        self.pump()
        try: self.p.kill(); self.p.wait()
        except Exception: pass

results = []
def check(name, ok):
    results.append((name, bool(ok)))
    print(('PASS ' if ok else 'FAIL ') + name, flush=True)
    return ok

A = B = None
try:
    A = Vm('A', boot('a', 'listen', '52:54:00:aa:00:01'))
    time.sleep(1.5)
    B = Vm('B', boot('b', 'connect', '52:54:00:aa:00:02'))
    okA = check('VM-A reaches v_shell prompt', A.expect('veltrix> ', 150))
    okB = check('VM-B reaches v_shell prompt', B.expect('veltrix> ', 150))
    if okA and okB:
        A.send('net cfg 10.9.0.1 10.9.0.254 255.255.255.0\n'); check('A static ip applied', A.expect('[net] cfg applied', 15))
        B.send('net cfg 10.9.0.2 10.9.0.254 255.255.255.0\n'); check('B static ip applied', B.expect('[net] cfg applied', 15))
        A.expect('veltrix> ', 10); B.expect('veltrix> ', 10)

        A.send('net ubind 7001\n'); check('A udp bind 7001', A.expect('udp bound port=7001 sock=0', 15))
        B.send('net ubind 7002\n'); check('B udp bind 7002', B.expect('udp bound port=7002 sock=0', 15))
        A.expect('veltrix> ', 10); B.expect('veltrix> ', 10)

        # A -> B : B sits in a pending recv (its svc_net pumps the NIC: answers ARP, receives UDP)
        B.send('net urecv 0 7000\n')
        time.sleep(0.7)
        A.send('net usend 0 10.9.0.2 7002 hello_from_vm_A\n')
        check('A sends UDP to B (ARP resolved by guests)', A.expect('[net] udp sent bytes=15', 20))
        check('B receives A datagram over the QEMU link', B.expect('[net] udp recv from 10.9.0.1:7001 data=hello_from_vm_A', 20))
        A.expect('veltrix> ', 10); B.expect('veltrix> ', 10)

        # B -> A
        A.send('net urecv 0 7000\n')
        time.sleep(0.7)
        B.send('net usend 0 10.9.0.1 7001 reply_from_vm_B\n')
        check('B sends UDP to A', B.expect('[net] udp sent bytes=15', 20))
        check('A receives B datagram over the QEMU link', A.expect('[net] udp recv from 10.9.0.2:7002 data=reply_from_vm_B', 20))
        A.expect('veltrix> ', 10); B.expect('veltrix> ', 10)

        # ICMP across the link: B pumps (urecv pending) and answers A's echo request
        B.send('net urecv 0 4000\n')
        time.sleep(0.5)
        A.send('net ping 10.9.0.2\n')
        check('A pings B across the link', A.expect('[net] PING 10.9.0.2 reply rtt=', 20))
        B.expect('veltrix> ', 10); A.expect('veltrix> ', 10)

        # wire counters: frames really crossed the VirtIO-Net devices
        A.send('net info\n'); a_info = A.expect('[net] ip=10.9.0.1', 15)
        B.send('net info\n'); b_info = B.expect('[net] ip=10.9.0.2', 15)
        check('both guests report the static address in net info', a_info and b_info)
        A.send('net arp\n');         check('A learned B via ARP', A.expect('[net] arp: ', 15))
        A.expect('veltrix> ', 10); B.expect('veltrix> ', 10)

        # TCP byte stream over the same L2 link. Plaintext, not mail.
        A.send('net nlisten tcp 7401\n')
        if not check('A tcp listen', A.expect('[net] listen handle=', 15)):
            pass
        else:
            A.pump()
            line = A.buf[A.pos:A.pos+32].decode('utf-8', 'replace')
            handle = ''
            for tok in line.replace('\r',' ').split():
                if tok.isdigit():
                    handle = tok
                    break
            A.expect('veltrix> ', 10)
            A.send(f'net naccept {handle} 8000\n')
            time.sleep(0.4)
            B.send('net nconnect 10.9.0.1 7401 8000\n')
            check('B tcp connect to A', B.expect('[net] connected handle=', 20))
            B.pump()
            bh = ''
            for tok in B.buf[B.pos:B.pos+24].decode('utf-8','replace').replace('\r',' ').split():
                if tok.isdigit():
                    bh = tok
                    break
            check('A tcp accept', A.expect('[net] accept handle=', 15))
            A.pump()
            ch = ''
            for tok in A.buf[A.pos:A.pos+24].decode('utf-8','replace').replace('\r',' ').split():
                if tok.isdigit():
                    ch = tok
                    break
            B.expect('veltrix> ', 10)
            B.send(f'net nsend {bh} hello_tcp_ab\n')
            check('B tcp send', B.expect('[net] tcp sent bytes=12', 15))
            A.expect('veltrix> ', 10)
            A.send(f'net nrecv {ch} 3000\n')
            check('A tcp recv', A.expect('[net] tcp recv data=hello_tcp_ab', 15))
            A.expect('veltrix> ', 10); B.expect('veltrix> ', 10)
            A.send(f'net nclose {handle}\n')
            B.send(f'net nclose {bh}\n')
            A.send(f'net nclose {ch}\n')
        time.sleep(0.5)
    A.pump(); B.pump()
finally:
    ta = A.text() if A else ''
    tb = B.text() if B else ''
    if A: A.kill()
    if B: B.kill()

check('no PANIC in either guest', not any(m in ta + tb for m in ('[PANIC]', 'KERNEL PANIC', '[svc:net] FATAL')))
with open(report, 'w') as f:
    f.write('Two independent QEMU instances, UDP/ICMP over svc_net (plaintext, unauthenticated; NOT SMTP/TLS/E2E)\n')
    for n, ok in results: f.write(('PASS ' if ok else 'FAIL ') + n + '\n')
    f.write('\n--- VM-A console ---\n' + ta + '\n--- VM-B console ---\n' + tb + '\n')
bad = [n for n, ok in results if not ok]
print(f'net2vm_pass={len(results)-len(bad)} net2vm_fail={len(bad)} report={report}')
sys.exit(1 if bad else 0)
PYEOF
