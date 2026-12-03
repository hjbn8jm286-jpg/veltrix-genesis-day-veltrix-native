#!/usr/bin/env bash
# Task 5: End-to-End TLS 1.3 QEMU Verification Suite
#  - Suite A: VOS EL0 `rustls` (u_tls_test) <-> Host OpenSSL 4.1.1 TLS 1.3 servers
#             (valid Ed25519 interop, rogue CA, wrong hostname, expired cert,
#              plaintext HTTP downgrade trap, 1-bit MITM proxy tampering, zero heap leak)
#  - Suite B: Two independent QEMU VMs over L2 WireRelay (VM-A u_tls_srv <-> VM-B u_tls_test)
#             (8 KiB encrypted roundtrip, spoofed SNI, wrong CA, plaintext trap,
#              wire-level L2 TCP-checksum-recomputed 1-bit MITM attack rejection, 0 leaks)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
source "$ROOT/scripts/env.sh"

echo "[test_tls] 1) Running host crates/tls unit & security tests"
(cd "$ROOT" && cargo test -p veltrix-tls --target aarch64-apple-darwin)
(cd "$ROOT" && cargo check -p veltrix-tls --target aarch64-unknown-none)

echo "[test_tls] 2) Building dist image"
"$ROOT/scripts/mkdist.sh" >/dev/null 2>&1
DIST="$ROOT/target/dist/veltrix-0.1.0-alpha-aarch64"
WORK="$ROOT/target/qemu-tls-test"
rm -rf "$WORK"; mkdir -p "$WORK" "$ROOT/reports"
trap 'rm -rf "$WORK"' EXIT
bash "$ROOT/scripts/gen_tls_test_certs.sh"
STAMP="$(date +%Y%m%d-%H%M%S)"
REPORT="$ROOT/reports/tls-e2e-$STAMP.txt"

OPENSSL_BIN="$(command -v openssl)"
"$OPENSSL_BIN" x509 -inform DER -in "$ROOT/crates/tls/testdata/srv_ed25519.der" -outform PEM -out "$WORK/valid.crt"
"$OPENSSL_BIN" pkey -inform DER -in "$ROOT/crates/tls/testdata/srv_ed25519.key.der" -outform PEM -out "$WORK/valid.key"
"$OPENSSL_BIN" x509 -inform DER -in "$ROOT/crates/tls/testdata/rogue.der" -outform PEM -out "$WORK/rogue.crt"
"$OPENSSL_BIN" pkey -inform DER -in "$ROOT/crates/tls/testdata/rogue.key.der" -outform PEM -out "$WORK/rogue.key"
"$OPENSSL_BIN" x509 -inform DER -in "$ROOT/crates/tls/testdata/wronghost.der" -outform PEM -out "$WORK/wronghost.crt"
"$OPENSSL_BIN" pkey -inform DER -in "$ROOT/crates/tls/testdata/wronghost.key.der" -outform PEM -out "$WORK/wronghost.key"
"$OPENSSL_BIN" x509 -inform DER -in "$ROOT/crates/tls/testdata/expired.der" -outform PEM -out "$WORK/expired.crt"
"$OPENSSL_BIN" pkey -inform DER -in "$ROOT/crates/tls/testdata/expired.key.der" -outform PEM -out "$WORK/expired.key"

export VELTRIX_QEMU VELTRIX_EFI VELTRIX_EFI_VARS DIST WORK OPENSSL_BIN

python3 - "$REPORT" <<'PYEOF'
import os, re, shutil, socket, struct, subprocess, sys, threading, time

QEMU = os.environ['VELTRIX_QEMU']
EFI = os.environ['VELTRIX_EFI']
VARS = os.environ['VELTRIX_EFI_VARS']
DIST = os.environ['DIST']
WORK = os.environ['WORK']
OPENSSL = os.environ['OPENSSL_BIN']
report = sys.argv[1]

procs = []
stop_ev = threading.Event()

def start_openssl_srv(port, crt, key):
    cmd = [
        OPENSSL, 's_server', '-tls1_3', '-accept', f'127.0.0.1:{port}',
        '-cert', crt, '-key', key, '-www', '-quiet',
        '-ciphersuites', 'TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256',
    ]
    p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    procs.append(p)
    return p

start_openssl_srv(18443, f'{WORK}/valid.crt', f'{WORK}/valid.key')
start_openssl_srv(18444, f'{WORK}/rogue.crt', f'{WORK}/rogue.key')
start_openssl_srv(18445, f'{WORK}/wronghost.crt', f'{WORK}/wronghost.key')
start_openssl_srv(18446, f'{WORK}/expired.crt', f'{WORK}/expired.key')

def plaintext_trap_srv():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('127.0.0.1', 18447)); s.listen(8); s.settimeout(0.5)
    while not stop_ev.is_set():
        try:
            c, _ = s.accept()
            c.settimeout(1.0)
            try: c.recv(1024)
            except Exception: pass
            c.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\nPLAINTEXT_TRAP')
            c.close()
        except socket.timeout:
            continue
        except Exception:
            break
    s.close()

def mitm_proxy_srv():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('127.0.0.1', 18448)); s.listen(8); s.settimeout(0.5)
    def handle(c):
        u = socket.create_connection(('127.0.0.1', 18443), timeout=3.0)
        def fwd(src, dst, flip):
            seen = 0
            try:
                while not stop_ev.is_set():
                    d = src.recv(4096)
                    if not d: break
                    if flip and seen + len(d) > 90:
                        b = bytearray(d)
                        idx = max(0, 90 - seen)
                        if idx < len(b):
                            b[idx] ^= 0x01
                        d = bytes(b)
                        flip = False
                    seen += len(d)
                    dst.sendall(d)
            except Exception:
                pass
            try: dst.shutdown(socket.SHUT_WR)
            except Exception: pass
        t1 = threading.Thread(target=fwd, args=(c, u, False), daemon=True)
        t2 = threading.Thread(target=fwd, args=(u, c, True), daemon=True)
        t1.start(); t2.start(); t1.join(); t2.join()
        c.close(); u.close()
    while not stop_ev.is_set():
        try:
            c, _ = s.accept()
            threading.Thread(target=handle, args=(c,), daemon=True).start()
        except socket.timeout:
            continue
        except Exception:
            break
    s.close()

threading.Thread(target=plaintext_trap_srv, daemon=True).start()
threading.Thread(target=mitm_proxy_srv, daemon=True).start()
time.sleep(0.4)

def boot(tag, netdev_arg, mac=None):
    shutil.copy(VARS, f'{WORK}/vars-{tag}.fd')
    esp = f'{WORK}/esp-{tag}'
    shutil.copytree(f'{DIST}/esp', esp)
    shutil.copy(f'{DIST}/data.img', f'{WORK}/data-{tag}.img')
    open(f'{WORK}/data-{tag}.img', 'r+b').write(bytes(512 * 4096))
    dev = 'virtio-net-device,netdev=n0' + (f',mac={mac}' if mac else '')
    cmd = [QEMU, '-machine', 'virt,gic-version=3', '-accel', 'hvf', '-cpu', 'host', '-m', '512M',
           '-nographic', '-serial', 'stdio', '-monitor', 'none',
           '-drive', f'if=pflash,format=raw,readonly=on,file={EFI}',
           '-drive', f'if=pflash,format=raw,file={WORK}/vars-{tag}.fd',
           '-drive', f'format=raw,file=fat:rw:{esp}',
           '-drive', f'if=none,id=bootblk,format=raw,readonly=on,file={DIST}/bootfs.img',
           '-device', 'virtio-blk-device,drive=bootblk',
           '-drive', f'if=none,id=datablk,format=raw,file={WORK}/data-{tag}.img',
           '-device', 'virtio-blk-device,drive=datablk',
           '-netdev', netdev_arg, '-device', dev,
           '-device', 'virtio-rng-device']
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0)
    os.set_blocking(p.stdout.fileno(), False)
    return p

class Vm:
    def __init__(self, p):
        self.p = p; self.buf = bytearray(); self.pos = 0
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
    def read_line_after(self, marker, timeout=15):
        if not self.expect(marker, timeout): return ''
        t0 = time.time()
        while time.time() - t0 < 2.0:
            self.pump()
            nl = self.buf.find(b'\n', self.pos)
            if nl >= 0: return self.buf[self.pos:nl].decode('utf-8', 'replace').strip()
            time.sleep(0.03)
        return ''
    def send(self, text, delay=0.012):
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

# ---- Suite A: Single-VM QEMU SLIRP vs Live Host OpenSSL 4.1.1 ----
log_a = ''
vm = Vm(boot('host', 'user,id=n0'))
try:
    if check('Suite A: reaches v_shell', vm.expect('veltrix> ', 120)):
        vm.send('write /data/etc/tls_target.txt host\n')
        vm.expect('veltrix> ', 10)
        vm.send('run /bin/u_tls_test\n')
        check('Suite A: OpenSSL 4.1.1 TLS 1.3 interop OK', vm.expect('[tls:test] PASS openssl_tls13_interop', 30))
        check('Suite A: rejects Rogue CA cert', vm.expect('[tls:test] PASS reject_rogue_ca', 20))
        check('Suite A: rejects Wrong Hostname SAN', vm.expect('[tls:test] PASS reject_wrong_hostname', 20))
        check('Suite A: rejects Expired cert', vm.expect('[tls:test] PASS reject_expired_cert', 20))
        check('Suite A: rejects Plaintext HTTP downgrade trap', vm.expect('[tls:test] PASS reject_plaintext_downgrade', 20))
        check('Suite A: rejects MITM 1-bit wire tamper', vm.expect('[tls:test] PASS reject_mitm_tamper', 20))
        check('Suite A: zero TLS heap leak', vm.expect('[tls:test] PASS zero_heap_leak', 15))
        check('Suite A: TLS_HOST_ALL_PASS', vm.expect('[tls:test] TLS_HOST_ALL_PASS', 15))
        vm.expect('veltrix> ', 15)
        time.sleep(2.2)
        vm.send('net nstats\n')
        st = vm.read_line_after('[net] stats ', 15)
        check('Suite A: zero leaked sockets/waiters', 'socks=0 waiters=0' in st)
finally:
    log_a = vm.text()
    vm.kill()

# ---- Suite B: Two Independent QEMU Instances + L2 MITM Wire Tamper ----
def csum16(data):
    if len(data) & 1:
        data += b'\x00'
    s = sum(struct.unpack('!' + 'H' * (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF

class TlsWireRelay:
    def __init__(self):
        self.sa = socket.socket(socket.AF_INET, socket.SOCK_STREAM); self.sa.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sa.bind(('127.0.0.1', 0)); self.sa.listen(1); self.pa = self.sa.getsockname()[1]
        self.sb = socket.socket(socket.AF_INET, socket.SOCK_STREAM); self.sb.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sb.bind(('127.0.0.1', 0)); self.sb.listen(1); self.pb = self.sb.getsockname()[1]
        self.ca = self.cb = None
        self.stop = threading.Event()
        self.mitm_flipped = 0
        self.frames = 0
        self.lock = threading.Lock()
    def start(self): threading.Thread(target=self._run, daemon=True).start()
    def _rx(self, c, n):
        b = bytearray()
        while len(b) < n and not self.stop.is_set():
            d = c.recv(n - len(b))
            if not d: return None
            b.extend(d)
        return bytes(b) if len(b) == n else None
    def _maybe_mitm_flip(self, frame):
        if len(frame) < 54 or struct.unpack('!H', frame[12:14])[0] != 0x0800:
            return frame
        ihl = (frame[14] & 0x0F) * 4
        if frame[23] != 6 or len(frame) < 14 + ihl + 20:
            return frame
        ip_tot = struct.unpack('!H', frame[16:18])[0]
        toff = 14 + ihl
        sport, dport = struct.unpack('!HH', frame[toff:toff + 4])
        doff = ((frame[toff + 12] >> 4) & 0x0F) * 4
        pay_off = toff + doff
        pay_len = ip_tot - ihl - doff
        if (sport == 7444 or dport == 7444) and pay_len >= 40:
            with self.lock:
                if self.mitm_flipped == 0:
                    self.mitm_flipped += 1
                    f = bytearray(frame)
                    f[pay_off + 20] ^= 0x01
                    # Recompute valid TCP checksum so svc_net delivers corrupted TLS bytes to rustls
                    f[toff + 16:toff + 18] = b'\x00\x00'
                    tcp_seg = bytes(f[toff:14 + ip_tot])
                    pseudo = struct.pack('!4s4sBBH', f[26:30], f[30:34], 0, 6, len(tcp_seg))
                    c = csum16(pseudo + tcp_seg)
                    struct.pack_into('!H', f, toff + 16, c)
                    return bytes(f)
        return frame
    def _pump(self, src, dst):
        try:
            while not self.stop.is_set():
                hdr = self._rx(src, 4)
                if hdr is None: break
                flen = struct.unpack('!I', hdr)[0]
                if flen == 0 or flen > 65536: break
                fr = self._rx(src, flen)
                if fr is None: break
                with self.lock: self.frames += 1
                fr = self._maybe_mitm_flip(fr)
                dst.sendall(hdr + fr)
        except Exception:
            pass
    def _run(self):
        try:
            self.ca, _ = self.sa.accept(); self.cb, _ = self.sb.accept()
            t1 = threading.Thread(target=self._pump, args=(self.ca, self.cb), daemon=True)
            t2 = threading.Thread(target=self._pump, args=(self.cb, self.ca), daemon=True)
            t1.start(); t2.start(); t1.join(); t2.join()
        except Exception:
            pass
    def close(self):
        self.stop.set()
        for s in (self.ca, self.cb, self.sa, self.sb):
            if s:
                try: s.close()
                except Exception: pass

relay = TlsWireRelay()
relay.start()
log_b1 = log_b2 = ''
A = B = None
try:
    A = Vm(boot('2a', f'socket,id=n0,connect=127.0.0.1:{relay.pa}', '52:54:00:bb:00:01'))
    time.sleep(0.8)
    B = Vm(boot('2b', f'socket,id=n0,connect=127.0.0.1:{relay.pb}', '52:54:00:bb:00:02'))
    ok1 = check('Suite B: VM-A reaches v_shell', A.expect('veltrix> ', 150))
    ok2 = check('Suite B: VM-B reaches v_shell', B.expect('veltrix> ', 150))
    if ok1 and ok2:
        A.send('net cfg 10.9.0.1 10.9.0.254 255.255.255.0\n'); A.expect('[net] cfg applied', 15); A.expect('veltrix> ', 10)
        B.send('net cfg 10.9.0.2 10.9.0.254 255.255.255.0\n'); B.expect('[net] cfg applied', 15); B.expect('veltrix> ', 10)
        A.send('run /bin/u_tls_srv\n')
        check('Suite B: VM-A TLS 1.3 server listening', A.expect('[tls:srv] listening 0.0.0.0:7443', 25))
        B.send('write /data/etc/tls_target.txt 2vm:10.9.0.1\n')
        B.expect('veltrix> ', 10)
        B.send('run /bin/u_tls_test\n')
        check('Suite B: 2-VM TLS 1.3 8KiB encrypted roundtrip', B.expect('[tls:test] PASS two_vm_tls13_8k', 35))
        check('Suite B: 2-VM rejects spoofed SNI identity', B.expect('[tls:test] PASS two_vm_reject_spoofed_sni', 20))
        check('Suite B: 2-VM rejects rogue/wrong CA', B.expect('[tls:test] PASS two_vm_reject_wrong_ca', 20))
        check('Suite B: 2-VM rejects plaintext downgrade trap', B.expect('[tls:test] PASS two_vm_reject_plaintext_trap', 20))
        check('Suite B: 2-VM rejects L2 wire MITM bit-flip', B.expect('[tls:test] PASS two_vm_reject_mitm_wire', 20))
        check('Suite B: 2-VM wire really injected 1-bit flip', relay.mitm_flipped >= 1)
        check('Suite B: VM-B TLS_2VM_ALL_PASS', B.expect('[tls:test] TLS_2VM_ALL_PASS', 20))
        check('Suite B: VM-A server clean exit (0 heap leak)', A.expect('[tls:srv] PASS server_clean_exit', 20))
        A.expect('veltrix> ', 15); B.expect('veltrix> ', 15)
        time.sleep(0.45)
        A.send('net nstats\n'); ast = A.read_line_after('[net] stats ', 15); A.expect('veltrix> ', 10)
        B.send('net nstats\n'); bst = B.read_line_after('[net] stats ', 15); B.expect('veltrix> ', 10)
        check('Suite B: zero leaked sockets on VM-A', 'socks=0 waiters=0' in ast)
        check('Suite B: zero leaked sockets on VM-B', 'socks=0 waiters=0' in bst)
finally:
    log_b1 = A.text() if A else ''
    log_b2 = B.text() if B else ''
    if A: A.kill()
    if B: B.kill()
    relay.close()
    stop_ev.set()
    for p in procs:
        try: p.terminate(); p.wait(timeout=2)
        except Exception:
            try: p.kill()
            except Exception: pass

check('no PANIC in any VM', not any(m in log_a + log_b1 + log_b2 for m in ('[PANIC]', 'KERNEL PANIC', '[svc:net] FATAL')))
with open(report, 'w') as f:
    f.write(f'Task 5 TLS 1.3 QEMU E2E Report (frames={relay.frames} mitm_flipped={relay.mitm_flipped})\n')
    for n, ok in results: f.write(('PASS ' if ok else 'FAIL ') + n + '\n')
    f.write('\n--- Suite A (Host OpenSSL 4.1.1 Interop) ---\n' + log_a)
    f.write('\n--- Suite B VM-A (u_tls_srv) ---\n' + log_b1)
    f.write('\n--- Suite B VM-B (u_tls_test) ---\n' + log_b2)
bad = [n for n, ok in results if not ok]
print(f'tls_e2e_pass={len(results)-len(bad)} tls_e2e_fail={len(bad)} mitm_flipped={relay.mitm_flipped} report={report}')
sys.exit(1 if bad else 0)
PYEOF
