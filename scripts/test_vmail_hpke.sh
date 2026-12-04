#!/usr/bin/env bash
# V-Mail Treaty HPKE 1:1 — host unit tests + same-host QEMU + dual-VM TLS peer verification.
# Honest scope: HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305 client seal/open; daemon blind store;
# group MLS still sidecar-only. QEMU virtual hardware only (not physical ARM64).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
source "$ROOT/scripts/env.sh"

echo "[test_vmail_hpke] 1) Host unit tests (abi + federation-sdk HPKE V-Mail envelope)"
(cd "$ROOT" && cargo test -p veltrix-abi --target aarch64-apple-darwin --quiet)
(cd "$ROOT" && cargo test -p veltrix-federation-sdk --target aarch64-apple-darwin --quiet)

echo "[test_vmail_hpke] 2) Build dist image"
"$ROOT/scripts/mkdist.sh" >/dev/null
DIST="$ROOT/target/dist/veltrix-0.1.0-alpha-aarch64"
WORK="$ROOT/target/qemu-vmail-hpke"
rm -rf "$WORK"; mkdir -p "$WORK" "$ROOT/reports"
trap 'rm -rf "$WORK"' EXIT

STAMP="$(date +%Y%m%d-%H%M%S)"
REPORT="$ROOT/reports/vmail-hpke-$STAMP.txt"
export VELTRIX_QEMU VELTRIX_EFI VELTRIX_EFI_VARS DIST WORK REPORT

python3 - "$REPORT" <<'PYEOF'
import os, re, shutil, socket, struct, subprocess, sys, threading, time

QEMU = os.environ['VELTRIX_QEMU']
EFI = os.environ['VELTRIX_EFI']
VARS = os.environ['VELTRIX_EFI_VARS']
DIST = os.environ['DIST']
WORK = os.environ['WORK']
report = sys.argv[1]

ALICE_PW = 'Hpke-Alice-Pw-8101'
BOB_PW = 'Hpke-Bob-Pw-8202'
BODY_A2B = 'VMAIL_HPKE_A2B_BODY_991'
BODY_LOCAL = 'VMAIL_HPKE_LOCAL_BODY_882'
SENSITIVE = [ALICE_PW, BOB_PW, BODY_A2B, BODY_LOCAL, 'HpkeSubject', 'LocalHpkeSubj']

def csum16(data):
    if len(data) & 1:
        data += b'\x00'
    s = sum(struct.unpack('!' + 'H' * (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF

class MailWireRelay:
    def __init__(self):
        self.sa = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sa.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sa.bind(('127.0.0.1', 0)); self.sa.listen(1)
        self.pa = self.sa.getsockname()[1]
        self.sb = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sb.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sb.bind(('127.0.0.1', 0)); self.sb.listen(1)
        self.pb = self.sb.getsockname()[1]
        self.ca = self.cb = None
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.wire_7525 = bytearray()

    def start(self):
        threading.Thread(target=self._run, daemon=True).start()

    def _rx(self, c, n):
        b = bytearray()
        while len(b) < n and not self.stop.is_set():
            d = c.recv(n - len(b))
            if not d:
                return None
            b.extend(d)
        return bytes(b) if len(b) == n else None

    def _process(self, frame):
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
        pay_len = max(0, ip_tot - ihl - doff)
        if (sport == 7525 or dport == 7525) and pay_len > 0:
            with self.lock:
                self.wire_7525.extend(frame[pay_off:pay_off + pay_len])
        return frame

    def _pump(self, src, dst):
        try:
            while not self.stop.is_set():
                hdr = self._rx(src, 4)
                if hdr is None:
                    break
                flen = struct.unpack('!I', hdr)[0]
                if flen == 0 or flen > 65536:
                    break
                fr = self._rx(src, flen)
                if fr is None:
                    break
                fr = self._process(fr)
                dst.sendall(hdr + fr)
        except Exception:
            pass

    def _run(self):
        try:
            self.ca, _ = self.sa.accept()
            self.cb, _ = self.sb.accept()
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

def init_disk(name):
    p = f'{WORK}/data-{name}.img'
    shutil.copy(f'{DIST}/data.img', p)
    open(p, 'r+b').write(bytes(512 * 4096))
    return p

def boot_vm(tag, port, mac, data_img):
    shutil.copy(VARS, f'{WORK}/vars-{tag}.fd')
    esp = f'{WORK}/esp-{tag}'
    shutil.rmtree(esp, ignore_errors=True)
    shutil.copytree(f'{DIST}/esp', esp)
    cmd = [
        QEMU, '-machine', 'virt,gic-version=3', '-accel', 'hvf', '-cpu', 'host', '-m', '512M',
        '-nographic', '-serial', 'stdio', '-monitor', 'none',
        '-drive', f'if=pflash,format=raw,readonly=on,file={EFI}',
        '-drive', f'if=pflash,format=raw,file={WORK}/vars-{tag}.fd',
        '-drive', f'format=raw,file=fat:rw:{esp}',
        '-drive', f'if=none,id=bootblk,format=raw,readonly=on,file={DIST}/bootfs.img',
        '-device', 'virtio-blk-device,drive=bootblk',
        '-drive', f'if=none,id=datablk,format=raw,file={data_img}',
        '-device', 'virtio-blk-device,drive=datablk',
        '-netdev', f'socket,id=n0,connect=127.0.0.1:{port}',
        '-device', f'virtio-net-device,netdev=n0,mac={mac}',
        '-device', 'virtio-rng-device',
    ]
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
            time.sleep(0.04)
        return False
    def wait_any(self, token, timeout=30):
        t0 = time.time(); tok = token.encode()
        while time.time() - t0 < timeout:
            self.pump()
            if tok in self.buf:
                return True
            time.sleep(0.05)
        return False
    def send(self, text, delay=0.012):
        for ch in text:
            self.p.stdin.write(ch.encode()); self.p.stdin.flush(); time.sleep(delay)
    def text(self):
        self.pump(); return self.buf.decode('utf-8', 'replace')
    def kill(self):
        self.pump()
        try: self.p.kill(); self.p.wait()
        except Exception: pass
    def grab_pubkey(self, timeout=15):
        t0 = time.time()
        while time.time() - t0 < timeout:
            self.pump()
            m = re.search(rb'pubkey=([0-9a-f]{64})', self.buf[self.pos:])
            if m:
                self.pos += m.end()
                return m.group(1).decode()
            time.sleep(0.05)
        return ''

results = []
def check(name, ok):
    results.append((name, bool(ok)))
    print(('PASS ' if ok else 'FAIL ') + name, flush=True)
    return ok

def reg_login(vm, box, pw):
    vm.send(f'vmail register {box}\n'); vm.expect('new password: ', 15)
    vm.send(pw + '\n'); vm.expect('confirm: ', 10); vm.send(pw + '\n')
    ok1 = vm.expect(f'mailbox registered: {box}', 15); vm.expect('veltrix> ', 10)
    vm.send(f'vmail login {box}\n'); vm.expect('password: ', 15); vm.send(pw + '\n')
    ok2 = vm.expect(f'logged in as {box}', 15); vm.expect('veltrix> ', 10)
    return ok1 and ok2

def keygen_pk(vm):
    vm.send('vmail keygen\n')
    pk = vm.grab_pubkey(20)
    vm.expect('veltrix> ', 10)
    return pk

def send_hpke_tls(vm, to, dst, sni, subj, body):
    vm.send(f'vmail send-hpke-tls {to} {dst} {sni} {subj}\n')
    vm.expect('body (end with', 15)
    vm.send(body + '\n.\n')
    return vm.expect('vmail: queued job=', 25) and vm.expect('TREATY_HPKE', 5)

disk_a = init_disk('a')
disk_b = init_disk('b')
relay = MailWireRelay(); relay.start()
A = B = None
try:
    A = Vm('A', boot_vm('a', relay.pa, '52:54:00:ce:00:01', disk_a))
    time.sleep(0.8)
    B = Vm('B', boot_vm('b', relay.pb, '52:54:00:ce:00:02', disk_b))
    okA = check('Boot VM-A shell+vmail-net', A.expect('veltrix> ', 150) and A.wait_any('[svc:vmail-net] online', 20))
    okB = check('Boot VM-B shell+vmail-net', B.expect('veltrix> ', 150) and B.wait_any('[svc:vmail-net] online', 20))
    if okA and okB:
        A.send('net cfg 10.9.0.1 10.9.0.254 255.255.255.0\n'); A.expect('[net] cfg applied', 15); A.expect('veltrix> ', 10)
        B.send('net cfg 10.9.0.2 10.9.0.254 255.255.255.0\n'); B.expect('[net] cfg applied', 15); B.expect('veltrix> ', 10)

        check('Register/login alice on A', reg_login(A, 'hp_alice', ALICE_PW))
        check('Register/login bob on B', reg_login(B, 'hp_bob', BOB_PW))
        B.wait_any('[svc:vmail-net] listening', 15)

        pk_a = keygen_pk(A)
        pk_b = keygen_pk(B)
        check('Alice keygen produced 64-hex pk', len(pk_a) == 64)
        check('Bob keygen produced 64-hex pk', len(pk_b) == 64)

        A.send(f'vmail peer-key hp_bob {pk_b}\n')
        check('Alice trusts Bob pk', A.expect('trusted peer hp_bob', 15)); A.expect('veltrix> ', 10)
        B.send(f'vmail peer-key hp_alice {pk_a}\n')
        check('Bob trusts Alice pk', B.expect('trusted peer hp_alice', 15)); B.expect('veltrix> ', 10)

        # Same-host local HPKE on VM-A: register bob locally too for directory path
        A.send('vmail register hp_bob_local\n'); A.expect('new password: ', 15)
        A.send(BOB_PW + '\n'); A.expect('confirm: ', 10); A.send(BOB_PW + '\n')
        A.expect('mailbox registered', 15); A.expect('veltrix> ', 10)
        # Switch session to bob_local, keygen, publish; back to alice
        A.send('vmail login hp_bob_local\n'); A.expect('password: ', 15); A.send(BOB_PW + '\n')
        A.expect('logged in as hp_bob_local', 15); A.expect('veltrix> ', 10)
        pk_local = keygen_pk(A)
        check('Local bob keygen ok', len(pk_local) == 64)
        A.send(f'vmail export-sk\n')
        m = re.search(r'sk=([0-9a-f]{64})', A.text())
        sk_local = m.group(1) if m else ''
        A.expect('veltrix> ', 10)
        A.send('vmail login hp_alice\n'); A.expect('password: ', 15); A.send(ALICE_PW + '\n')
        A.expect('logged in as hp_alice', 15); A.expect('veltrix> ', 10)
        # Re-keygen alice after session wipe
        pk_a2 = keygen_pk(A)
        check('Alice re-keygen after session switch', len(pk_a2) == 64)
        A.send(f'vmail peer-key hp_bob_local {pk_local}\n'); A.expect('trusted peer', 15); A.expect('veltrix> ', 10)
        A.send(f'vmail send-hpke hp_bob_local LocalHpkeSubj\n')
        A.expect('body (end with', 15); A.send(BODY_LOCAL + '\n.\n')
        check('Same-host HPKE send', A.expect('TREATY_HPKE 1:1, same-machine', 25)); A.expect('veltrix> ', 10)
        A.send('vmail login hp_bob_local\n'); A.expect('password: ', 15); A.send(BOB_PW + '\n')
        A.expect('logged in as hp_bob_local', 15); A.expect('veltrix> ', 10)
        if sk_local:
            A.send(f'vmail import-sk {sk_local}\n')
            check('Import local bob sk', A.expect('imported HPKE sk', 15)); A.expect('veltrix> ', 10)
        A.send('vmail read last\n')
        check('Same-host HPKE open subject+body', A.expect('Subject: LocalHpkeSubj', 20) and A.expect(BODY_LOCAL, 10))
        A.expect('veltrix> ', 10)

        # Dual-VM TLS+HPKE A->B (re-login alice with fresh key already published; re-trust bob)
        A.send('vmail login hp_alice\n'); A.expect('password: ', 15); A.send(ALICE_PW + '\n')
        A.expect('logged in as hp_alice', 15); A.expect('veltrix> ', 10)
        pk_a3 = keygen_pk(A)
        B.send(f'vmail peer-key hp_alice {pk_a3}\n'); B.expect('trusted peer', 15); B.expect('veltrix> ', 10)
        A.send(f'vmail peer-key hp_bob {pk_b}\n'); A.expect('trusted peer', 15); A.expect('veltrix> ', 10)
        check('Dual-VM queue HPKE+TLS mail A->B', send_hpke_tls(A, 'hp_bob', '10.9.0.2:7525', 'vos-peer.local', 'HpkeSubject', BODY_A2B))
        A.expect('veltrix> ', 10)
        check('Dual-VM TLS transport ok', A.wait_any('[svc:vmail-net] TX_TLS ok', 30) and B.wait_any('[svc:vmail-net] RX_TLS ok', 30))
        B.send('vmail list\n'); check('Bob inbox shows alice', B.expect('hp_alice', 15)); B.expect('veltrix> ', 10)
        B.send('vmail read last\n')
        check('Bob opens HPKE without passphrase', B.expect('Subject: HpkeSubject', 20) and B.expect(BODY_A2B, 10))
        B.expect('veltrix> ', 10)

        with relay.lock:
            wire = bytes(relay.wire_7525)
        leaked = [s for s in SENSITIVE if s.encode() in wire]
        check('Wire 7525 has no plaintext secrets/body', len(leaked) == 0)
        # Probe syslog; do not scan full UART (typed bodies appear in shell echo).
        for vm in (A, B):
            before = len(vm.buf)
            vm.send('dmesg\n'); vm.expect('svc_log online', 15); vm.expect('veltrix> ', 10)
            chunk = vm.buf[before:].decode('utf-8', 'replace')
            leaked_log = [s for s in SENSITIVE if s in chunk]
            check(f'{vm.name} dmesg dump has no HPKE secrets/body', len(leaked_log) == 0)
finally:
    log = (A.text() if A else '') + '\n==== B ====\n' + (B.text() if B else '')
    if A: A.kill()
    if B: B.kill()
    relay.close()

pass_n = sum(1 for _, ok in results if ok)
fail_n = sum(1 for _, ok in results if not ok)
with open(report, 'w') as f:
    f.write(f'vmail_hpke_pass={pass_n} vmail_hpke_fail={fail_n}\n')
    for name, ok in results:
        f.write(('PASS ' if ok else 'FAIL ') + name + '\n')
    f.write('\n---- serial ----\n')
    f.write(log)
print(f'vmail_hpke_pass={pass_n} vmail_hpke_fail={fail_n}', flush=True)
sys.exit(0 if fail_n == 0 else 1)
PYEOF
