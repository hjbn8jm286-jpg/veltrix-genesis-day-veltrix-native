#!/usr/bin/env bash
# Phase 4 / Task 3: two INDEPENDENT QEMU instances exchanging real UDP, ICMP, and full TCP
# (bidirectional, multi-connection, wire-level packet-drop retransmission, graceful 4-way FIN close
# with zero RST, and disconnect/reconnect recovery) through each guest's svc_net.
#
# Topology: VM-A (10.9.0.1) <== Python L2 wire relay (QEMU socket netdev) ==> VM-B (10.9.0.2)
# Each guest runs the shipped interactive dist image; the test drives the real V-Shell over the serial
# console. Frames really leave one guest's VirtIO-Net device, cross the L2 wire relay, and enter the
# other guest's VirtIO-Net device; ARP is resolved by the guests.
#
# HONEST SCOPE: plaintext TCP/UDP over virtual QEMU L2 link (NOT TLS, NOT E2EE, NOT physical ARM64).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
source "$ROOT/scripts/env.sh"

echo "[test_net_two_vm] building dist (interactive) image"
"$ROOT/scripts/mkdist.sh" >/dev/null 2>&1
DIST="$ROOT/target/dist/veltrix-0.1.0-alpha-aarch64"
WORK="$ROOT/target/qemu-net2vm"
rm -rf "$WORK"; mkdir -p "$WORK" "$ROOT/reports"
STAMP="$(date +%Y%m%d-%H%M%S)"
REPORT="$ROOT/reports/net-two-vm-tcp-$STAMP.txt"
export VELTRIX_QEMU VELTRIX_EFI VELTRIX_EFI_VARS DIST WORK

python3 - "$REPORT" <<'PYEOF'
import os, re, socket, struct, subprocess, sys, threading, time, shutil

QEMU = os.environ['VELTRIX_QEMU']; EFI = os.environ['VELTRIX_EFI']; VARS = os.environ['VELTRIX_EFI_VARS']
DIST = os.environ['DIST']; WORK = os.environ['WORK']
report = sys.argv[1]

class WireRelay:
    """Transparent QEMU socket-netdev L2 frame relay with wire inspection & fault injection."""
    def __init__(self):
        self.srv_a = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv_a.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv_a.bind(('127.0.0.1', 0)); self.srv_a.listen(1)
        self.port_a = self.srv_a.getsockname()[1]

        self.srv_b = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv_b.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv_b.bind(('127.0.0.1', 0)); self.srv_b.listen(1)
        self.port_b = self.srv_b.getsockname()[1]

        self.conn_a = None
        self.conn_b = None
        self.stop_ev = threading.Event()
        self.lock = threading.Lock()
        self.frames = 0
        self.rst_seen = 0
        self.drop_data_port = 0
        self.drop_fin_port = 0
        self.dropped_data = 0
        self.dropped_fin = 0

    def start(self):
        threading.Thread(target=self._run, daemon=True).start()

    def _recv_exact(self, conn, n):
        out = bytearray()
        while len(out) < n and not self.stop_ev.is_set():
            chunk = conn.recv(n - len(out))
            if not chunk:
                return None
            out.extend(chunk)
        return bytes(out) if len(out) == n else None

    def _inspect_and_maybe_drop(self, frame):
        # Ethernet(14) + IPv4(>=20) + TCP(>=20)
        if len(frame) < 54:
            return False
        eth_type = struct.unpack('!H', frame[12:14])[0]
        if eth_type != 0x0800:
            return False
        ihl = (frame[14] & 0x0F) * 4
        proto = frame[23]
        if proto != 6 or len(frame) < 14 + ihl + 20:
            return False
        ip_tot = struct.unpack('!H', frame[16:18])[0]
        t_off = 14 + ihl
        sport, dport = struct.unpack('!HH', frame[t_off:t_off + 4])
        doff = ((frame[t_off + 12] >> 4) & 0x0F) * 4
        flags = frame[t_off + 13]
        pay_len = max(0, ip_tot - ihl - doff)
        with self.lock:
            if (flags & 0x04) != 0:
                self.rst_seen += 1
            if self.drop_data_port and dport == self.drop_data_port and pay_len > 0 and self.dropped_data == 0:
                self.dropped_data += 1
                return True
            if self.drop_fin_port and dport == self.drop_fin_port and (flags & 0x01) != 0 and self.dropped_fin == 0:
                self.dropped_fin += 1
                return True
        return False

    def _pump(self, src, dst):
        try:
            while not self.stop_ev.is_set():
                hdr = self._recv_exact(src, 4)
                if hdr is None:
                    break
                flen = struct.unpack('!I', hdr)[0]
                if flen == 0 or flen > 65536:
                    break
                frame = self._recv_exact(src, flen)
                if frame is None:
                    break
                with self.lock:
                    self.frames += 1
                if self._inspect_and_maybe_drop(frame):
                    continue
                dst.sendall(hdr + frame)
        except Exception:
            pass

    def _run(self):
        try:
            self.conn_a, _ = self.srv_a.accept()
            self.conn_b, _ = self.srv_b.accept()
            t1 = threading.Thread(target=self._pump, args=(self.conn_a, self.conn_b), daemon=True)
            t2 = threading.Thread(target=self._pump, args=(self.conn_b, self.conn_a), daemon=True)
            t1.start(); t2.start()
            t1.join(); t2.join()
        except Exception:
            pass

    def close(self):
        self.stop_ev.set()
        for s in (self.conn_a, self.conn_b, self.srv_a, self.srv_b):
            if s:
                try: s.close()
                except Exception: pass

relay = WireRelay()
relay.start()

def boot(tag, port, mac):
    shutil.copy(VARS, f'{WORK}/vars-{tag}.fd')
    esp = f'{WORK}/esp-{tag}'
    shutil.copytree(f'{DIST}/esp', esp)
    shutil.copy(f'{DIST}/data.img', f'{WORK}/data-{tag}.img')
    open(f'{WORK}/data-{tag}.img', 'r+b').write(bytes(512 * 4096))   # fresh blank data volume
    link = f'socket,id=n0,connect=127.0.0.1:{port}'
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
    def read_handle_after(self, marker, timeout=15):
        if not self.expect(marker, timeout):
            return ''
        t0 = time.time()
        while time.time() - t0 < 2.0:
            self.pump()
            tail = self.buf[self.pos:self.pos + 32].decode('utf-8', 'replace')
            m = re.search(r'(\d+)', tail)
            if m and ('\n' in tail or ' ' in tail[m.end():]):
                return m.group(1)
            time.sleep(0.03)
        tail = self.buf[self.pos:self.pos + 32].decode('utf-8', 'replace')
        m = re.search(r'(\d+)', tail)
        return m.group(1) if m else ''
    def read_line_after(self, marker, timeout=15):
        if not self.expect(marker, timeout):
            return ''
        t0 = time.time()
        while time.time() - t0 < 2.0:
            self.pump()
            nl = self.buf.find(b'\n', self.pos)
            if nl >= 0:
                return self.buf[self.pos:nl].decode('utf-8', 'replace').strip()
            time.sleep(0.03)
        return self.buf[self.pos:self.pos + 120].decode('utf-8', 'replace').strip()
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

A = B = None
try:
    A = Vm('A', boot('a', relay.port_a, '52:54:00:aa:00:01'))
    time.sleep(1.0)
    B = Vm('B', boot('b', relay.port_b, '52:54:00:aa:00:02'))
    okA = check('VM-A reaches v_shell prompt', A.expect('veltrix> ', 150))
    okB = check('VM-B reaches v_shell prompt', B.expect('veltrix> ', 150))
    if okA and okB:
        A.send('net cfg 10.9.0.1 10.9.0.254 255.255.255.0\n'); check('A static ip applied', A.expect('[net] cfg applied', 15))
        B.send('net cfg 10.9.0.2 10.9.0.254 255.255.255.0\n'); check('B static ip applied', B.expect('[net] cfg applied', 15))
        A.expect('veltrix> ', 10); B.expect('veltrix> ', 10)

        A.send('net nstats\n'); a_st0 = A.read_line_after('[net] stats ', 15); A.expect('veltrix> ', 10)
        B.send('net nstats\n'); b_st0 = B.read_line_after('[net] stats ', 15); B.expect('veltrix> ', 10)
        m_a0 = re.search(r'socks=(\d+)', a_st0); m_b0 = re.search(r'socks=(\d+)', b_st0)
        base_socks_a = int(m_a0.group(1)) if m_a0 else 0
        base_socks_b = int(m_b0.group(1)) if m_b0 else 0

        # 1) UDP + ARP + ICMP baseline
        A.send('net ubind 7001\n')
        uh_a = A.read_handle_after('udp bound port=7001 sock=', 15)
        check('A udp bind 7001', bool(uh_a))
        B.send('net ubind 7002\n')
        uh_b = B.read_handle_after('udp bound port=7002 sock=', 15)
        check('B udp bind 7002', bool(uh_b))
        A.expect('veltrix> ', 10); B.expect('veltrix> ', 10)

        B.send(f'net urecv {uh_b} 7000\n'); time.sleep(0.5)
        A.send(f'net usend {uh_a} 10.9.0.2 7002 hello_from_vm_A\n')
        check('A sends UDP to B (ARP resolved by guests)', A.expect('[net] udp sent bytes=15', 20))
        check('B receives A datagram over the QEMU link', B.expect('[net] udp recv from 10.9.0.1:7001 data=hello_from_vm_A', 20))
        A.expect('veltrix> ', 10); B.expect('veltrix> ', 10)

        A.send(f'net urecv {uh_a} 7000\n'); time.sleep(0.5)
        B.send(f'net usend {uh_b} 10.9.0.1 7001 reply_from_vm_B\n')
        check('B sends UDP to A', B.expect('[net] udp sent bytes=15', 20))
        check('A receives B datagram over the QEMU link', A.expect('[net] udp recv from 10.9.0.2:7002 data=reply_from_vm_B', 20))
        A.expect('veltrix> ', 10); B.expect('veltrix> ', 10)

        B.send(f'net urecv {uh_b} 4000\n'); time.sleep(0.4)
        A.send('net ping 10.9.0.2\n')
        check('A pings B across the link', A.expect('[net] PING 10.9.0.2 reply rtt=', 20))
        B.expect('veltrix> ', 10); A.expect('veltrix> ', 10)

        A.send('net info\n'); a_info = A.expect('[net] ip=10.9.0.1', 15)
        B.send('net info\n'); b_info = B.expect('[net] ip=10.9.0.2', 15)
        check('both guests report the static address in net info', a_info and b_info)
        A.send('net arp\n'); check('A learned B via ARP', A.expect('[net] arp: ', 15))
        A.expect('veltrix> ', 10); B.expect('veltrix> ', 10)
        A.send(f'net uclose {uh_a}\n'); A.expect('veltrix> ', 10)
        B.send(f'net uclose {uh_b}\n'); B.expect('veltrix> ', 10)

        # 2) Multi-connection concurrent bidirectional TCP + graceful 4-way FIN close
        A.send('net nlisten tcp 7401\n')
        lh = A.read_handle_after('[net] listen handle=', 15)
        check('A tcp listen 7401', bool(lh))
        A.expect('veltrix> ', 10)

        # Open TWO simultaneous connections from B -> A before accepting either (backlog test!)
        B.send('net nconnect 10.9.0.1 7401 8000\n')
        bh1 = B.read_handle_after('[net] connected handle=', 15)
        check('B tcp connect #1 to A', bool(bh1))
        B.expect('veltrix> ', 10)

        B.send('net nconnect 10.9.0.1 7401 8000\n')
        bh2 = B.read_handle_after('[net] connected handle=', 15)
        check('B tcp connect #2 to A (concurrent backlog)', bool(bh2))
        B.expect('veltrix> ', 10)

        A.send(f'net naccept {lh} 5000\n')
        ch1 = A.read_handle_after('[net] accept handle=', 15)
        check('A tcp accept #1', bool(ch1))
        A.expect('veltrix> ', 10)

        A.send(f'net naccept {lh} 5000\n')
        ch2 = A.read_handle_after('[net] accept handle=', 15)
        check('A tcp accept #2 (multi-connection)', bool(ch2))
        A.expect('veltrix> ', 10)

        # Interleaved bidirectional exchange across both connections
        B.send(f'net nsend {bh1} conn1_b2a\n'); check('B->A conn1 send', B.expect('[net] tcp sent bytes=9', 15)); B.expect('veltrix> ', 10)
        B.send(f'net nsend {bh2} conn2_b2a\n'); check('B->A conn2 send', B.expect('[net] tcp sent bytes=9', 15)); B.expect('veltrix> ', 10)
        A.send(f'net nrecv {ch2} 3000\n'); check('A recv conn2', A.expect('[net] tcp recv data=conn2_b2a', 15)); A.expect('veltrix> ', 10)
        A.send(f'net nrecv {ch1} 3000\n'); check('A recv conn1', A.expect('[net] tcp recv data=conn1_b2a', 15)); A.expect('veltrix> ', 10)

        A.send(f'net nsend {ch1} conn1_a2b\n'); check('A->B conn1 send', A.expect('[net] tcp sent bytes=9', 15)); A.expect('veltrix> ', 10)
        A.send(f'net nsend {ch2} conn2_a2b\n'); check('A->B conn2 send', A.expect('[net] tcp sent bytes=9', 15)); A.expect('veltrix> ', 10)
        B.send(f'net nrecv {bh1} 3000\n'); check('B recv conn1', B.expect('[net] tcp recv data=conn1_a2b', 15)); B.expect('veltrix> ', 10)
        B.send(f'net nrecv {bh2} 3000\n'); check('B recv conn2', B.expect('[net] tcp recv data=conn2_a2b', 15)); B.expect('veltrix> ', 10)

        # Graceful 4-way FIN close on both connections: B closes -> A observes EOF -> A closes
        B.send(f'net nclose {bh1}\n'); B.expect('[net] tcp closed', 10); B.expect('veltrix> ', 10)
        A.send(f'net nrecv {ch1} 3000\n'); check('A observes EOF on conn1 close', A.expect('[net] tcp recv eof', 15)); A.expect('veltrix> ', 10)
        A.send(f'net nclose {ch1}\n'); A.expect('[net] tcp closed', 10); A.expect('veltrix> ', 10)

        B.send(f'net nclose {bh2}\n'); B.expect('[net] tcp closed', 10); B.expect('veltrix> ', 10)
        A.send(f'net nrecv {ch2} 3000\n'); check('A observes EOF on conn2 close', A.expect('[net] tcp recv eof', 15)); A.expect('veltrix> ', 10)
        A.send(f'net nclose {ch2}\n'); A.expect('[net] tcp closed', 10); A.expect('veltrix> ', 10)
        A.send(f'net nclose {lh}\n'); A.expect('[net] tcp closed', 10); A.expect('veltrix> ', 10)
        time.sleep(0.35)
        check('zero RST packets on wire after graceful close', relay.rst_seen == 0)

        # 3) Real wire-level packet-loss retransmission (drop 1st DATA and 1st FIN on port 7402!)
        with relay.lock:
            relay.drop_data_port = 7402
            relay.drop_fin_port = 7402
        A.send('net nlisten tcp 7402\n')
        lh2 = A.read_handle_after('[net] listen handle=', 15)
        check('A tcp listen 7402 (lossy wire)', bool(lh2))
        A.expect('veltrix> ', 10)

        B.send('net nconnect 10.9.0.1 7402 8000\n')
        bh3 = B.read_handle_after('[net] connected handle=', 15)
        check('B tcp connect to 7402', bool(bh3))
        B.expect('veltrix> ', 10)
        A.send(f'net naccept {lh2} 5000\n')
        ch3 = A.read_handle_after('[net] accept handle=', 15)
        check('A tcp accept on 7402', bool(ch3))
        A.expect('veltrix> ', 10)

        B.send(f'net nsend {bh3} survive_drop_retrans\n')
        check('B sends TCP data across lossy wire', B.expect('[net] tcp sent bytes=20', 15))
        B.expect('veltrix> ', 10)
        A.send(f'net nrecv {ch3} 5000\n')
        check('A receives full TCP data after real RTO retransmit', A.expect('[net] tcp recv data=survive_drop_retrans', 15))
        A.expect('veltrix> ', 10)

        # B closes -> first FIN dropped by wire relay -> FIN retransmitted -> A still gets EOF!
        B.send(f'net nclose {bh3}\n'); B.expect('[net] tcp closed', 10); B.expect('veltrix> ', 10)
        A.send(f'net nrecv {ch3} 5000\n')
        check('A receives EOF after real FIN retransmit', A.expect('[net] tcp recv eof', 15))
        A.expect('veltrix> ', 10)
        A.send(f'net nclose {ch3}\n'); A.expect('[net] tcp closed', 10); A.expect('veltrix> ', 10)
        A.send(f'net nclose {lh2}\n'); A.expect('[net] tcp closed', 10); A.expect('veltrix> ', 10)
        check('wire relay really dropped 1 DATA and 1 FIN frame', relay.dropped_data == 1 and relay.dropped_fin == 1)

        B.send('net nstats\n')
        b_stats = B.read_line_after('[net] stats ', 15)
        B.expect('veltrix> ', 10)
        m_rt = re.search(r'retrans=(\d+)', b_stats)
        check('VM-B reports real tcp_retrans >= 2 (DATA + FIN)', m_rt is not None and int(m_rt.group(1)) >= 2)

        # 4) Disconnect & immediate reconnect recovery on SAME port 7401 + 0 leaked sockets
        A.send('net nlisten tcp 7401\n')
        lh3 = A.read_handle_after('[net] listen handle=', 15)
        check('A re-listens on same port 7401 after close', bool(lh3))
        A.expect('veltrix> ', 10)
        B.send('net nconnect 10.9.0.1 7401 8000\n')
        bh4 = B.read_handle_after('[net] connected handle=', 15)
        check('B reconnects to 7401', bool(bh4))
        B.expect('veltrix> ', 10)
        A.send(f'net naccept {lh3} 5000\n')
        ch4 = A.read_handle_after('[net] accept handle=', 15)
        check('A accepts reconnected peer', bool(ch4))
        A.expect('veltrix> ', 10)
        B.send(f'net nsend {bh4} reconnected_ok\n'); B.expect('[net] tcp sent bytes=14', 15); B.expect('veltrix> ', 10)
        A.send(f'net nrecv {ch4} 3000\n'); check('A receives post-reconnect TCP data', A.expect('[net] tcp recv data=reconnected_ok', 15)); A.expect('veltrix> ', 10)
        B.send(f'net nclose {bh4}\n'); B.expect('[net] tcp closed', 10); B.expect('veltrix> ', 10)
        A.send(f'net nrecv {ch4} 3000\n'); A.expect('[net] tcp recv eof', 15); A.expect('veltrix> ', 10)
        A.send(f'net nclose {ch4}\n'); A.expect('[net] tcp closed', 10); A.expect('veltrix> ', 10)
        A.send(f'net nclose {lh3}\n'); A.expect('[net] tcp closed', 10); A.expect('veltrix> ', 10)

        time.sleep(0.45)
        A.send('net nstats\n'); a_st = A.read_line_after('[net] stats ', 15); A.expect('veltrix> ', 10)
        B.send('net nstats\n'); b_st = B.read_line_after('[net] stats ', 15); B.expect('veltrix> ', 10)
        check('zero leaked sockets/waiters on VM-A after TIME_WAIT', f'socks={base_socks_a} waiters=0' in a_st)
        check('zero leaked sockets/waiters on VM-B after TIME_WAIT', f'socks={base_socks_b} waiters=0' in b_st)
        check('zero RST packets across entire two-VM TCP suite', relay.rst_seen == 0)
    A.pump(); B.pump()
finally:
    ta = A.text() if A else ''
    tb = B.text() if B else ''
    if A: A.kill()
    if B: B.kill()
    relay.close()

check('no PANIC in either guest', not any(m in ta + tb for m in ('[PANIC]', 'KERNEL PANIC', '[svc:net] FATAL')))
with open(report, 'w') as f:
    f.write(f'Two independent QEMU instances, full TCP + wire packet-drop relay (frames={relay.frames} dropped_data={relay.dropped_data} dropped_fin={relay.dropped_fin} rst_seen={relay.rst_seen})\n')
    for n, ok in results: f.write(('PASS ' if ok else 'FAIL ') + n + '\n')
    f.write('\n--- VM-A console ---\n' + ta + '\n--- VM-B console ---\n' + tb + '\n')
bad = [n for n, ok in results if not ok]
print(f'net2vm_pass={len(results)-len(bad)} net2vm_fail={len(bad)} frames={relay.frames} dropped_data={relay.dropped_data} dropped_fin={relay.dropped_fin} rst_seen={relay.rst_seen} report={report}')
sys.exit(1 if bad else 0)
PYEOF
