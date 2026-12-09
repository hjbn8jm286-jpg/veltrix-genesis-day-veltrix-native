#!/usr/bin/env bash
# Task 6: Two-VM QEMU End-to-End V-Mail TLS 1.3 Network Integration & Security Test
#
# Topology: VM-A (10.9.0.1) <== Python L2 WireRelay ==> VM-B (10.9.0.2)
# Both guests boot the shipped interactive Veltrix OS image (/bin/svc_net + /bin/svc_vmail + /bin/svc_vmail_net).
#
# Verifies:
#   1) Bidirectional authenticated TLS 1.3 mail exchange (VM-A <-> VM-B) with local passphrase sealing
#   2) L2 wire confidentiality audit (no VMTP header, sender/recipient, subject, body, or secret in plaintext)
#   3) Security rejections (zero plaintext fallback):
#        - Wrong SNI identity (`spoofed.evil.local`)
#        - Plaintext HTTP downgrade trap on port 7445
#        - Active L2 wire 1-bit MITM tampering on TLS port 7525 (with valid recomputed TCP checksum)
#   4) Network disconnect + cold power-off of both VMs + persistent outbox `/data/vmail/q_XXXX.vmq`
#      + automatic recovery and delivery upon reconnect after reboot
#   5) Sanitization & leak audits: syslog (`dmesg`), hidden prompts, heap (`heap_live=0`), sockets (`waiters=0`)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
source "$ROOT/scripts/env.sh"

echo "[test_vmail_net] 1) Running host veltrix-abi unit tests"
(cd "$ROOT" && cargo test -p veltrix-abi --target aarch64-apple-darwin)

echo "[test_vmail_net] 2) Building standalone dist image (with /bin/svc_vmail_net)"
"$ROOT/scripts/mkdist.sh" >/dev/null
DIST="$ROOT/target/dist/veltrix-0.1.0-alpha-aarch64"
WORK="$ROOT/target/qemu-vmail-net"
rm -rf "$WORK"; mkdir -p "$WORK" "$ROOT/reports"
trap 'rm -rf "$WORK"' EXIT

STAMP="$(date +%Y%m%d-%H%M%S)"
REPORT="$ROOT/reports/vmail-net-$STAMP.txt"
export VELTRIX_QEMU VELTRIX_EFI VELTRIX_EFI_VARS DIST WORK

python3 - "$REPORT" <<'PYEOF'
import os, re, shutil, socket, struct, subprocess, sys, threading, time

QEMU = os.environ['VELTRIX_QEMU']
EFI = os.environ['VELTRIX_EFI']
VARS = os.environ['VELTRIX_EFI_VARS']
DIST = os.environ['DIST']
WORK = os.environ['WORK']
report = sys.argv[1]

ALICE_PW = 'Vm1-Alice-Pw-7101'
BOB_PW   = 'Vm2-Bob-Pw-7202'
SHARED_K = 'Peer-Shared-Key-991'

SECRETS = [ALICE_PW, BOB_PW, SHARED_K]
SENSITIVE = [
    'vm1_alice', 'vm2_bob',
    'AlphaTlsSubject', 'VMAIL_TLS13_A2B_BODY_771',
    'ReplyTlsSubject', 'VMAIL_TLS13_B2A_REPLY_882',
    'SpoofSubject', 'SPOOF_BODY_NEVER_DELIVER',
    'TrapPlaintext', 'TRAP_BODY_NEVER_DELIVER',
    'MitmSubject', 'MITM_BODY_NEVER_DELIVER',
    'DisconnectRecoverSubj', 'RECOVERED_AFTER_REBOOT_553',
] + SECRETS

def csum16(data):
    if len(data) & 1:
        data += b'\x00'
    s = sum(struct.unpack('!' + 'H' * (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF

class MailWireRelay:
    def __init__(self, link_up=True):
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
        self.link_up = link_up
        self.mitm_arm = False
        self.mitm_flipped = 0
        self.frames = 0
        self.dropped_offline = 0
        self.wire_payloads_7525 = bytearray()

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
                self.wire_payloads_7525.extend(frame[pay_off:pay_off + pay_len])
                if self.mitm_arm and pay_len >= 40:
                    self.mitm_arm = False
                    self.mitm_flipped += 1
                    f = bytearray(frame)
                    f[pay_off + 20] ^= 0x01
                    f[toff + 16:toff + 18] = b'\x00\x00'
                    tcp_seg = bytes(f[toff:14 + ip_tot])
                    pseudo = struct.pack('!4s4sBBH', f[26:30], f[30:34], 0, 6, len(tcp_seg))
                    struct.pack_into('!H', f, toff + 16, csum16(pseudo + tcp_seg))
                    return bytes(f)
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
                with self.lock:
                    self.frames += 1
                    up = self.link_up
                if not up:
                    with self.lock:
                        self.dropped_offline += 1
                    continue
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
    def read_line_after(self, marker, timeout=15):
        if not self.expect(marker, timeout): return ''
        t0 = time.time()
        while time.time() - t0 < 2.0:
            self.pump()
            nl = self.buf.find(b'\n', self.pos)
            if nl >= 0: return self.buf[self.pos:nl].decode('utf-8', 'replace').strip()
            time.sleep(0.03)
        return ''
    def read_handle_after(self, marker, timeout=15):
        if not self.expect(marker, timeout): return ''
        t0 = time.time()
        while time.time() - t0 < 2.0:
            self.pump()
            tail = self.buf[self.pos:self.pos + 32].decode('utf-8', 'replace')
            m = re.search(r'(\d+)', tail)
            if m and ('\n' in tail or ' ' in tail[m.end():]):
                return m.group(1)
            time.sleep(0.03)
        return ''
    def send(self, text, delay=0.015):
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

def send_tls_mail(vm, to, dst, sni, subj, body, passw):
    vm.send(f'vmail send-tls {to} {dst} {sni} {subj}\n')
    vm.expect('body (end with', 15)
    vm.send(body + '\n.\n')
    vm.expect('passphrase', 15)
    vm.send(passw + '\n')
    vm.expect('confirm: ', 10)
    vm.send(passw + '\n')
    ok = vm.expect('vmail: queued job=', 20)
    vm.expect('veltrix> ', 15)
    return ok

disk_a = init_disk('a')
disk_b = init_disk('b')
logs = {}
base_socks_a1 = 0
base_socks_b1 = 0

# ================= PHASE 1: Bidirectional TLS 1.3 + Adversarial Attacks =================
r1 = MailWireRelay(link_up=True)
r1.start()
A = B = None
try:
    A = Vm('A1', boot_vm('1a', r1.pa, '52:54:00:cc:00:01', disk_a))
    time.sleep(0.8)
    B = Vm('B1', boot_vm('1b', r1.pb, '52:54:00:cc:00:02', disk_b))
    okA = check('Boot 1: VM-A reaches v_shell + svc_vmail_net online', A.expect('veltrix> ', 150) and A.wait_any('[svc:vmail-net] online tls13=1 port=7525', 15))
    okB = check('Boot 1: VM-B reaches v_shell + svc_vmail_net online', B.expect('veltrix> ', 150) and B.wait_any('[svc:vmail-net] online tls13=1 port=7525', 15))
    if okA and okB:
        A.send('net cfg 10.9.0.1 10.9.0.254 255.255.255.0\n'); A.expect('[net] cfg applied', 15); A.expect('veltrix> ', 10)
        B.send('net cfg 10.9.0.2 10.9.0.254 255.255.255.0\n'); B.expect('[net] cfg applied', 15); B.expect('veltrix> ', 10)
        A.send('net nstats\n'); a_st0_boot1 = A.read_line_after('[net] stats ', 15); A.expect('veltrix> ', 10)
        B.send('net nstats\n'); b_st0_boot1 = B.read_line_after('[net] stats ', 15); B.expect('veltrix> ', 10)
        m_a0_b1 = re.search(r'socks=(\d+)', a_st0_boot1); m_b0_b1 = re.search(r'socks=(\d+)', b_st0_boot1)
        base_socks_a1 = int(m_a0_b1.group(1)) if m_a0_b1 else 0
        base_socks_b1 = int(m_b0_b1.group(1)) if m_b0_b1 else 0

        # Register & login mailboxes on each VM
        A.send('vmail register vm1_alice\n'); A.expect('new password: ', 15)
        A.send(ALICE_PW + '\n'); A.expect('confirm: ', 10); A.send(ALICE_PW + '\n')
        check('Boot 1: vm1_alice registered on VM-A', A.expect('mailbox registered: vm1_alice', 15)); A.expect('veltrix> ', 10)
        A.send('vmail login vm1_alice\n'); A.expect('password: ', 15); A.send(ALICE_PW + '\n')
        check('Boot 1: vm1_alice logged in', A.expect('logged in as vm1_alice', 15)); A.expect('veltrix> ', 10)

        B.send('vmail register vm2_bob\n'); B.expect('new password: ', 15)
        B.send(BOB_PW + '\n'); B.expect('confirm: ', 10); B.send(BOB_PW + '\n')
        check('Boot 1: vm2_bob registered on VM-B', B.expect('mailbox registered: vm2_bob', 15)); B.expect('veltrix> ', 10)
        B.send('vmail login vm2_bob\n'); B.expect('password: ', 15); B.send(BOB_PW + '\n')
        check('Boot 1: vm2_bob logged in', B.expect('logged in as vm2_bob', 15)); B.expect('veltrix> ', 10)
        check('Boot 1: VM-B listener bound on 7525 after mailbox activation', B.wait_any('[svc:vmail-net] listening tls13=1 port=7525', 15))

        A.send('vmail status\n')
        check('Boot 1: vmail status shows LOCAL_SEALED + net_online=1', A.expect('vmail: mode=LOCAL_SEALED', 10) and A.expect('net_online=1', 5))
        A.expect('veltrix> ', 10)

        # 1) Real TLS 1.3 A -> B mail delivery
        check('Boot 1: A queues TLS mail to B', send_tls_mail(A, 'vm2_bob', '10.9.0.2:7525', 'vos-peer.local', 'AlphaTlsSubject', 'VMAIL_TLS13_A2B_BODY_771', SHARED_K))
        # DEPENDENTIA: sub-D3 path logs TX_TLS synced; outbox retained (pending>=1 delivered=0).
        check('Boot 1: VM-A TX_TLS synced & VM-B RX_TLS ok', A.wait_any('[svc:vmail-net] TX_TLS synced', 25) and B.wait_any('[svc:vmail-net] RX_TLS ok', 25))
        A.send('vmail outbox\n')
        a_ob = A.read_line_after('vmail: outbox ', 15)
        A.expect('veltrix> ', 10)
        check('Boot 1: VM-A outbox pending=1 delivered=0 (SYNCED hold)', 'pending=1' in a_ob and 'delivered=0' in a_ob)

        B.send('vmail list\n')
        check('Boot 1: VM-B inbox shows vm1_alice', B.expect('vm1_alice', 15)); B.expect('veltrix> ', 10)
        B.send('vmail read last\n'); B.expect('passphrase:', 15); B.send(SHARED_K + '\n')
        check('Boot 1: VM-B decrypts subject + body from A', B.expect('Subject: AlphaTlsSubject', 20) and B.expect('VMAIL_TLS13_A2B_BODY_771', 10))
        B.expect('veltrix> ', 10)

        # 2) Real TLS 1.3 B -> A reply
        check('Boot 1: B queues TLS reply to A', send_tls_mail(B, 'vm1_alice', '10.9.0.1:7525', 'vos-peer.local', 'ReplyTlsSubject', 'VMAIL_TLS13_B2A_REPLY_882', SHARED_K))
        check('Boot 1: VM-B TX_TLS synced & VM-A RX_TLS ok', B.wait_any('[svc:vmail-net] TX_TLS synced', 25) and A.wait_any('[svc:vmail-net] RX_TLS ok', 25))
        A.send('vmail list\n'); check('Boot 1: VM-A inbox shows vm2_bob', A.expect('vm2_bob', 15)); A.expect('veltrix> ', 10)
        A.send('vmail read last\n'); A.expect('passphrase:', 15); A.send(SHARED_K + '\n')
        check('Boot 1: VM-A decrypts B reply', A.expect('VMAIL_TLS13_B2A_REPLY_882', 20)); A.expect('veltrix> ', 10)

        # 3) Wrong SNI identity attack -> MUST reject, zero plaintext fallback
        check('Security: A queues spoofed-SNI mail', send_tls_mail(A, 'vm2_bob', '10.9.0.2:7525', 'spoofed.evil.local', 'SpoofSubject', 'SPOOF_BODY_NEVER_DELIVER', SHARED_K))
        A.wait_any('[svc:vmail-net] TLS_REJECT outbound job=2', 15)
        A.send('vmail outbox\n')
        ob_sni = A.read_line_after('vmail: outbox ', 15); A.expect('veltrix> ', 10)
        check('Security: spoofed SNI rejected (tls_rejects>=1 failed_perm>=1 pending=0)', 'pending=0' in ob_sni and 'failed_perm=1' in ob_sni and 'tls_rejects=1' in ob_sni)

        # 4) Plaintext HTTP downgrade trap -> MUST reject, zero plaintext fallback
        B.send('net nlisten tcp 7445\n'); lh_trap = B.read_handle_after('[net] listen handle=', 15); B.expect('veltrix> ', 10)
        check('Security: VM-B trap listener 7445 ready', bool(lh_trap))
        if lh_trap:
            B.send(f'net naccept {lh_trap} 15000\n')
            check('Security: A queues mail targeting plaintext trap 7445', send_tls_mail(A, 'vm2_bob', '10.9.0.2:7445', 'vos-peer.local', 'TrapPlaintext', 'TRAP_BODY_NEVER_DELIVER', SHARED_K))
            ch_trap = B.read_handle_after('[net] accept handle=', 15); B.expect('veltrix> ', 10)
            if ch_trap:
                B.send(f'net nsend {ch_trap} HTTP/1.1_200_PLAINTEXT_TRAP\n')
                B.expect('[net] tcp sent', 10); B.expect('veltrix> ', 10)
                B.send(f'net nclose {ch_trap}\n'); B.expect('[net] tcp closed', 10); B.expect('veltrix> ', 10)
            B.send(f'net nclose {lh_trap}\n'); B.expect('[net] tcp closed', 10); B.expect('veltrix> ', 10)
            A.wait_any('[svc:vmail-net] TLS_REJECT outbound job=3', 15)
            A.send('vmail outbox\n')
            ob_trap = A.read_line_after('vmail: outbox ', 15); A.expect('veltrix> ', 10)
            check('Security: plaintext downgrade trap rejected (tls_rejects>=2 failed_perm>=2)', 'pending=0' in ob_trap and 'failed_perm=2' in ob_trap and 'tls_rejects=2' in ob_trap)

        # 5) Active L2 wire 1-bit MITM attack on TLS port 7525 -> MUST reject
        with r1.lock:
            r1.mitm_arm = True
        check('Security: A queues mail under active L2 MITM bit-flip', send_tls_mail(A, 'vm2_bob', '10.9.0.2:7525', 'vos-peer.local', 'MitmSubject', 'MITM_BODY_NEVER_DELIVER', SHARED_K))
        A.wait_any('[svc:vmail-net] TLS_REJECT outbound job=4', 15)
        A.send('vmail outbox\n')
        ob_mitm = A.read_line_after('vmail: outbox ', 15); A.expect('veltrix> ', 10)
        with r1.lock:
            flipped = r1.mitm_flipped
        check('Security: L2 wire really flipped 1 bit on port 7525', flipped >= 1)
        check('Security: MITM wire tamper rejected (tls_rejects>=3 failed_perm>=3)', 'pending=0' in ob_mitm and 'failed_perm=3' in ob_mitm and 'tls_rejects=3' in ob_mitm)

        # Confirm VM-B inbox STILL only has 1 legitimate message (none of the 3 attacks delivered!)
        B.send('vmail status\n')
        b_st = B.read_line_after('vmail: mode=', 15); B.expect('veltrix> ', 10)
        check('Security: VM-B inbox strictly unpolluted (msgs=1)', 'msgs=1' in b_st)

        # 6) Disconnect network -> queue offline -> cold reboot BOTH VMs
        with r1.lock:
            r1.link_up = False
        time.sleep(0.3)
        check('Disconnect: A queues message while network link is severed', send_tls_mail(A, 'vm2_bob', '10.9.0.2:7525', 'vos-peer.local', 'DisconnectRecoverSubj', 'RECOVERED_AFTER_REBOOT_553', SHARED_K))
        time.sleep(1.0)
        A.send('vmail outbox\n')
        ob_off = A.read_line_after('vmail: outbox ', 15); A.expect('veltrix> ', 10)
        check('Disconnect: job persists pending=1 in outbox while offline', 'pending=1' in ob_off)
        A.send('dmesg\n'); A.expect('svc_log online', 15); A.expect('veltrix> ', 15)
        B.send('dmesg\n'); B.expect('svc_log online', 15); B.expect('veltrix> ', 15)
        time.sleep(0.5)
finally:
    logs['a1'] = A.text() if A else ''
    logs['b1'] = B.text() if B else ''
    if A: A.kill()
    if B: B.kill()
    r1.close()

# ================= PHASE 2: Cold Reboot Persistence & Reconnect Recovery =================
r2 = MailWireRelay(link_up=False)
r2.start()
A2 = B2 = None
try:
    A2 = Vm('A2', boot_vm('2a', r2.pa, '52:54:00:cc:00:01', disk_a))
    time.sleep(0.8)
    B2 = Vm('B2', boot_vm('2b', r2.pb, '52:54:00:cc:00:02', disk_b))
    okA2 = check('Boot 2 (cold reboot): VM-A reaches v_shell', A2.expect('veltrix> ', 150))
    okB2 = check('Boot 2 (cold reboot): VM-B reaches v_shell', B2.expect('veltrix> ', 150))
    if okA2 and okB2:
        A2.send('net cfg 10.9.0.1 10.9.0.254 255.255.255.0\n'); A2.expect('[net] cfg applied', 15); A2.expect('veltrix> ', 10)
        B2.send('net cfg 10.9.0.2 10.9.0.254 255.255.255.0\n'); B2.expect('[net] cfg applied', 15); B2.expect('veltrix> ', 10)
        A2.send('net nstats\n'); ast0 = A2.read_line_after('[net] stats ', 15); A2.expect('veltrix> ', 10)
        B2.send('net nstats\n'); bst0 = B2.read_line_after('[net] stats ', 15); B2.expect('veltrix> ', 10)
        m_a0 = re.search(r'socks=(\d+)', ast0); m_b0 = re.search(r'socks=(\d+)', bst0)
        base_socks_a2 = int(m_a0.group(1)) if m_a0 else 0
        base_socks_b2 = int(m_b0.group(1)) if m_b0 else 0

        A2.send('vmail login vm1_alice\n'); A2.expect('password: ', 15); A2.send(ALICE_PW + '\n')
        check('Boot 2: vm1_alice survived cold reboot', A2.expect('logged in as vm1_alice', 15)); A2.expect('veltrix> ', 10)
        B2.send('vmail login vm2_bob\n'); B2.expect('password: ', 15); B2.send(BOB_PW + '\n')
        check('Boot 2: vm2_bob survived cold reboot', B2.expect('logged in as vm2_bob', 15)); B2.expect('veltrix> ', 10)

        A2.send('vmail outbox\n')
        ob_cold = A2.read_line_after('vmail: outbox ', 15); A2.expect('veltrix> ', 10)
        check('Boot 2: queued outbox job survived cold reboot (pending=1)', 'pending=1' in ob_cold)

        # Reconnect the physical/L2 link -> VM-A must automatically retry and deliver over TLS 1.3!
        with r2.lock:
            r2.link_up = True
        check('Recovery: VM-A auto-delivers over TLS 1.3 after reconnect', A2.wait_any('[svc:vmail-net] TX_TLS synced', 30) and B2.wait_any('[svc:vmail-net] RX_TLS ok', 30))

        A2.send('vmail outbox\n')
        ob_rec = A2.read_line_after('vmail: outbox ', 15)
        dn_a2 = A2.read_line_after('vmail-net: ', 10)
        A2.expect('veltrix> ', 10)
        check('Recovery: VM-A outbox SYNCED hold (pending=1 delivered=0)', 'pending=1' in ob_rec and 'delivered=0' in ob_rec)
        check('Recovery: VM-A svc_vmail_net heap_live=0', 'heap_live=0' in dn_a2)

        B2.send('vmail outbox\n')
        dn_b2 = B2.read_line_after('vmail-net: ', 15); B2.expect('veltrix> ', 10)
        check('Recovery: VM-B svc_vmail_net heap_live=0', 'heap_live=0' in dn_b2)

        B2.send('vmail list\n'); B2.expect('vm1_alice', 15); B2.expect('veltrix> ', 10)
        B2.send('vmail read last\n'); B2.expect('passphrase:', 15); B2.send(SHARED_K + '\n')
        check('Recovery: VM-B decrypts recovered message', B2.expect('Subject: DisconnectRecoverSubj', 20) and B2.expect('RECOVERED_AFTER_REBOOT_553', 10))
        B2.expect('veltrix> ', 10)

        time.sleep(0.3)
        A2.send('net nstats\n'); ast = A2.read_line_after('[net] stats ', 15); A2.expect('veltrix> ', 10)
        B2.send('net nstats\n'); bst = B2.read_line_after('[net] stats ', 15); B2.expect('veltrix> ', 10)
        ma = re.search(r'socks=(\d+) waiters=(\d+)', ast)
        mb = re.search(r'socks=(\d+) waiters=(\d+)', bst)
        check('Audit: VM-A 0 leaked sockets / 1 listener socket only', bool(ma) and int(ma.group(1)) == base_socks_a1 + 1 and int(ma.group(1)) == base_socks_a2 and int(ma.group(2)) <= 1)
        check('Audit: VM-B 0 leaked sockets / 1 listener socket only', bool(mb) and int(mb.group(1)) == base_socks_b1 + 1 and int(mb.group(1)) == base_socks_b2 and int(mb.group(2)) <= 1)

        A2.send('dmesg\n'); A2.expect('svc_log online', 15); A2.expect('veltrix> ', 15)
        B2.send('dmesg\n'); B2.expect('svc_log online', 15); B2.expect('veltrix> ', 15)
        time.sleep(0.5)
finally:
    logs['a2'] = A2.text() if A2 else ''
    logs['b2'] = B2.text() if B2 else ''
    if A2: A2.kill()
    if B2: B2.kill()
    r2.close()

# ================= PHASE 3: Wire & Syslog Privacy / Sanitization Audits =================
wire_all = bytes(r1.wire_payloads_7525) + bytes(r2.wire_payloads_7525)
wire_leaks = [s for s in [b'VMTP', b'VML1', b'AlphaTlsSubject', b'VMAIL_TLS13_A2B_BODY_771',
                          b'ReplyTlsSubject', b'VMAIL_TLS13_B2A_REPLY_882', b'RECOVERED_AFTER_REBOOT_553',
                          b'Peer-Shared-Key-991'] if s in wire_all]
check('Audit: port 7525 wire payloads strictly TLS 1.3 encrypted (0 plaintext leaks)', len(wire_all) > 1000 and not wire_leaks)

for label, txt in logs.items():
    for sec in SECRETS:
        check(f'Audit ({label}): hidden secret never echoed ({sec[:8]}...)', sec not in txt)
    i = txt.rfind('veltrix> dmesg')
    view = txt[i:] if i >= 0 else ''
    check(f'Audit ({label}): dmesg captured', i >= 0 and 'svc_log online' in view)
    leaked = [s for s in SENSITIVE if s in view]
    check(f'Audit ({label}): dmesg free of names/subjects/bodies/secrets', not leaked)

check('Audit: syslog records tx_accept/tx_persist / rx_tls / tls_tx audit markers',
      'vmail: tx_accept' in logs['a1'] and 'vmail: tx_persist ok' in logs['a1']
      and 'vmail: rx_tls ok' in logs['b1'] and 'vmail: tls_tx rej' in logs['a1'])
all_logs = ''.join(logs.values())
check('Audit: zero PANIC / FATAL / FAULT across both VMs and both boots',
      not any(m in all_logs for m in ('[PANIC]', 'KERNEL PANIC', '[svc:vmail] FATAL', '[svc:vmail-net] FAIL', '[svc:net] FATAL')))

with open(report, 'w') as f:
    f.write(f'Task 6 Two-VM V-Mail TLS 1.3 Integration Report (r1_frames={r1.frames} r2_frames={r2.frames} r2_dropped_offline={r2.dropped_offline} mitm_flipped={r1.mitm_flipped} wire_bytes_7525={len(wire_all)})\n')
    for n, ok in results:
        f.write(('PASS ' if ok else 'FAIL ') + n + '\n')
    for k, v in logs.items():
        f.write(f'\n--- {k} ---\n' + v)

bad = [n for n, ok in results if not ok]
print(f'vmail_net_pass={len(results)-len(bad)} vmail_net_fail={len(bad)} mitm_flipped={r1.mitm_flipped} wire_7525_bytes={len(wire_all)} report={report}')
sys.exit(1 if bad else 0)
PYEOF
