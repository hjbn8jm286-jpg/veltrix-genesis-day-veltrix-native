#!/usr/bin/env bash
# >=30-minute two-VM network stability soak on QEMU virt (HVF). Virtual hardware only.
# Exercises continuous UDP, V-SHM TCP, multi-client concurrent TCP, dual-VM V-Mail TLS 1.3,
# Federation SDK / native HPKE, memory/PMM leak audits, and socket/waiter leak audits.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
source "$ROOT/scripts/env.sh"

DIST="$ROOT/target/dist/veltrix-0.1.0-alpha-aarch64"
if [[ ! -s "$DIST/esp/EFI/BOOT/BOOTAA64.EFI" ]] || [[ ! -s "$DIST/bootfs.img" ]]; then
  echo "[soak] dist image missing; building"
  "$ROOT/scripts/mkdist.sh" >/dev/null
fi

WORK="$ROOT/target/qemu-net-soak"
rm -rf "$WORK"; mkdir -p "$WORK" "$ROOT/reports"
trap 'rm -rf "$WORK"' EXIT

STAMP="$(date +%Y%m%d-%H%M%S)"
REPORT="$ROOT/reports/net-soak-$STAMP.txt"
PORT="${VELTRIX_LINK_PORT:-$((25000 + RANDOM % 15000))}"
SECONDS_N="${SOAK_SECONDS:-1830}"
export VELTRIX_QEMU VELTRIX_EFI VELTRIX_EFI_VARS DIST WORK PORT REPORT SECONDS_N

python3 - "$REPORT" <<'PYEOF'
import os, re, shutil, subprocess, sys, time

QEMU = os.environ['VELTRIX_QEMU']
EFI = os.environ['VELTRIX_EFI']
VARS = os.environ['VELTRIX_EFI_VARS']
DIST = os.environ['DIST']
WORK = os.environ['WORK']
PORT = os.environ['PORT']
report = sys.argv[1]
duration = int(os.environ['SECONDS_N'])

ALICE_PW = 'Soak-alice-Pw-101'
BOB_PW = 'Soak-bob-Pw-202'
SHARED_K = 'Soak-shared-Pp-303'

def boot(tag, role, mac):
    shutil.copy(VARS, f'{WORK}/vars-{tag}.fd')
    esp = f'{WORK}/esp-{tag}'
    shutil.copytree(f'{DIST}/esp', esp)
    data_p = f'{WORK}/data-{tag}.img'
    shutil.copy(f'{DIST}/data.img', data_p)
    open(data_p, 'r+b').write(bytes(512 * 4096))
    link = f'socket,id=n0,{role}=127.0.0.1:{PORT}'
    cmd = [
        QEMU, '-machine', 'virt,gic-version=3', '-accel', 'hvf', '-cpu', 'host', '-m', '512M',
        '-nographic', '-serial', 'stdio', '-monitor', 'none',
        '-drive', f'if=pflash,format=raw,readonly=on,file={EFI}',
        '-drive', f'if=pflash,format=raw,file={WORK}/vars-{tag}.fd',
        '-drive', f'format=raw,file=fat:rw:{esp}',
        '-drive', f'if=none,id=bootblk,format=raw,readonly=on,file={DIST}/bootfs.img',
        '-device', 'virtio-blk-device,drive=bootblk',
        '-drive', f'if=none,id=datablk,format=raw,file={data_p}',
        '-device', 'virtio-blk-device,drive=datablk',
        '-netdev', link, '-device', f'virtio-net-device,netdev=n0,mac={mac}',
        '-device', 'virtio-rng-device',
    ]
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0)
    os.set_blocking(p.stdout.fileno(), False)
    return p

class Vm:
    def __init__(self, name, p):
        self.name = name
        self.p = p
        self.buf = bytearray()
        self.pos = 0

    def pump(self):
        try:
            d = os.read(self.p.stdout.fileno(), 65536)
            if d:
                self.buf.extend(d)
        except BlockingIOError:
            pass

    def expect(self, token, timeout=30):
        t0 = time.time()
        tok = token.encode()
        while time.time() - t0 < timeout:
            self.pump()
            i = self.buf.find(tok, self.pos)
            if i >= 0:
                self.pos = i + len(tok)
                return True
            if self.p.poll() is not None:
                return False
            time.sleep(0.04)
        return False

    def wait_from(self, start_pos, token, timeout=25):
        t0 = time.time()
        tok = token.encode()
        while time.time() - t0 < timeout:
            self.pump()
            if self.buf.find(tok, start_pos) >= 0:
                return True
            if self.p.poll() is not None:
                return False
            time.sleep(0.05)
        return False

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
        return ''

    def read_handle_after(self, marker, timeout=12):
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
        return ''

    def send(self, text, delay=0.012):
        for ch in text:
            self.p.stdin.write(ch.encode())
            self.p.stdin.flush()
            time.sleep(delay)

    def kill(self):
        self.pump()
        try:
            self.p.kill()
            self.p.wait(timeout=3)
        except Exception:
            pass

def sample_mem(vm):
    vm.send('mem\n')
    line = vm.read_line_after('PMM: ', 10)
    shm_line = vm.read_line_after('SHM: ', 10)
    vm.expect('veltrix> ', 8)
    m = re.search(r'pages=(\d+)/(\d+)', line)
    free_pages = int(m.group(1)) if m else -1
    tot_pages = int(m.group(2)) if m else -1
    m_shm = re.search(r'objects=(\d+)\s+pages=(\d+)', shm_line)
    shm_objs = int(m_shm.group(1)) if m_shm else -1
    return free_pages, tot_pages, shm_objs

def sample_nstats(vm):
    vm.send('net nstats\n')
    line = vm.read_line_after('[net] stats ', 10)
    vm.expect('veltrix> ', 8)
    d = {}
    for k in ('socks', 'waiters', 'tcp_tx', 'tcp_rx', 'retrans', 'bad'):
        m = re.search(rf'{k}=(\d+)', line)
        d[k] = int(m.group(1)) if m else -1
    return d

def send_tls_mail(src_vm, dst_vm, to_user, dst_ip, subj, body):
    src_mark = len(src_vm.buf)
    dst_mark = len(dst_vm.buf)
    src_vm.send(f'vmail send-tls {to_user} {dst_ip}:7525 vos-peer.local {subj}\n')
    if not src_vm.expect('body (end with', 15):
        return False
    src_vm.send(body + '\n.\n')
    if not src_vm.expect('passphrase', 15):
        return False
    src_vm.send(SHARED_K + '\n')
    if not src_vm.expect('confirm: ', 10):
        return False
    src_vm.send(SHARED_K + '\n')
    q_ok = src_vm.expect('vmail: queued job=', 20)
    src_vm.expect('veltrix> ', 15)
    tx_ok = src_vm.wait_from(src_mark, '[svc:vmail-net] TX_TLS ok', 25)
    rx_ok = dst_vm.wait_from(dst_mark, '[svc:vmail-net] RX_TLS ok', 25)
    if not (q_ok and tx_ok and rx_ok):
        return False
    dst_vm.send('vmail read last\n')
    if not dst_vm.expect('passphrase:', 15):
        return False
    dst_vm.send(SHARED_K + '\n')
    dec_ok = dst_vm.expect(body, 20)
    dst_vm.expect('veltrix> ', 15)
    return dec_ok

def run_multiclient_tcp(vm_srv, vm_cli, seq):
    vm_srv.send('net nlisten tcp 7405\n')
    lh = vm_srv.read_handle_after('[net] listen handle=', 10)
    vm_srv.expect('veltrix> ', 6)
    if not lh:
        return False
    c1 = c2 = a1 = a2 = ''
    try:
        vm_srv.send(f'net naccept {lh} 8000\n')
        time.sleep(0.25)
        vm_cli.send('net nconnect 10.9.0.1 7405 8000\n')
        c1 = vm_cli.read_handle_after('[net] connected handle=', 12)
        vm_cli.expect('veltrix> ', 6)
        a1 = vm_srv.read_handle_after('[net] accept handle=', 10)
        vm_srv.expect('veltrix> ', 6)

        vm_srv.send(f'net naccept {lh} 8000\n')
        time.sleep(0.25)
        vm_cli.send('net nconnect 10.9.0.1 7405 8000\n')
        c2 = vm_cli.read_handle_after('[net] connected handle=', 12)
        vm_cli.expect('veltrix> ', 6)
        a2 = vm_srv.read_handle_after('[net] accept handle=', 10)
        vm_srv.expect('veltrix> ', 6)
        if not (c1 and c2 and a1 and a2):
            return False

        p1 = f'conc1_{seq}'
        p2 = f'conc2_{seq}'
        vm_cli.send(f'net nsend {c1} {p1}\n')
        ok1s = vm_cli.expect(f'[net] tcp sent bytes={len(p1)}', 8)
        vm_cli.expect('veltrix> ', 6)
        vm_cli.send(f'net nsend {c2} {p2}\n')
        ok2s = vm_cli.expect(f'[net] tcp sent bytes={len(p2)}', 8)
        vm_cli.expect('veltrix> ', 6)

        vm_srv.send(f'net nrecv {a2} 4000\n')
        ok2r = vm_srv.expect(f'data={p2}', 8)
        vm_srv.expect('veltrix> ', 6)
        vm_srv.send(f'net nrecv {a1} 4000\n')
        ok1r = vm_srv.expect(f'data={p1}', 8)
        vm_srv.expect('veltrix> ', 6)
        return ok1s and ok2s and ok1r and ok2r
    finally:
        for h in (c1, c2):
            if h:
                vm_cli.send(f'net nclose {h}\n')
                vm_cli.expect('veltrix> ', 6)
        for h in (a1, a2, lh):
            if h:
                vm_srv.send(f'net nclose {h}\n')
                vm_srv.expect('veltrix> ', 6)

def run_sdk_check(vm):
    vm.send('run /bin/sdk_federation_check\n')
    ok1 = vm.expect('[sdk:fed] native_hpke_el0=OK', 20)
    ok2 = vm.expect('[sdk:fed] pass=5 fail=0 heap_live=0', 10)
    vm.expect('veltrix> ', 10)
    return ok1 and ok2

udp_ok = udp_fail = tcp_ok = tcp_fail = 0
conc_ok = conc_fail = vmail_tls_ok = vmail_tls_fail = sdk_ok = sdk_fail = 0
sock_leak_events = 0
mem_samples = []
nstat_samples = []
secret_leak = 0
A = B = None
t_start = time.time()

try:
    A = Vm('A', boot('a', 'listen', '52:54:00:aa:00:01'))
    time.sleep(1.2)
    B = Vm('B', boot('b', 'connect', '52:54:00:aa:00:02'))
    if not (A.expect('veltrix> ', 150) and B.expect('veltrix> ', 150)):
        raise SystemExit('boot failed')
    if not (A.wait_from(0, '[svc:vmail-net] online tls13=1 port=7525', 15) and
            B.wait_from(0, '[svc:vmail-net] online tls13=1 port=7525', 15)):
        raise SystemExit('svc_vmail_net offline')

    A.send('net cfg 10.9.0.1 10.9.0.254 255.255.255.0\n')
    B.send('net cfg 10.9.0.2 10.9.0.254 255.255.255.0\n')
    if not (A.expect('[net] cfg applied', 20) and B.expect('[net] cfg applied', 20)):
        raise SystemExit('cfg failed')
    A.expect('veltrix> ', 10); B.expect('veltrix> ', 10)

    # Pre-mailbox socket baseline MUST be 0
    ns_a0 = sample_nstats(A)
    ns_b0 = sample_nstats(B)
    if ns_a0['socks'] != 0 or ns_b0['socks'] != 0 or ns_a0['waiters'] != 0 or ns_b0['waiters'] != 0:
        sock_leak_events += 1

    # Register & login V-Mail mailboxes (activates TLS 1.3 port 7525 listener)
    A.send('vmail register soak_alice\n'); A.expect('new password: ', 15)
    A.send(ALICE_PW + '\n'); A.expect('confirm: ', 10); A.send(ALICE_PW + '\n')
    assert A.expect('mailbox registered: soak_alice', 15); A.expect('veltrix> ', 10)
    A.send('vmail login soak_alice\n'); A.expect('password: ', 15); A.send(ALICE_PW + '\n')
    assert A.expect('logged in as soak_alice', 15); A.expect('veltrix> ', 10)

    B.send('vmail register soak_bob\n'); B.expect('new password: ', 15)
    B.send(BOB_PW + '\n'); B.expect('confirm: ', 10); B.send(BOB_PW + '\n')
    assert B.expect('mailbox registered: soak_bob', 15); B.expect('veltrix> ', 10)
    B.send('vmail login soak_bob\n'); B.expect('password: ', 15); B.send(BOB_PW + '\n')
    assert B.expect('logged in as soak_bob', 15); B.expect('veltrix> ', 10)
    assert A.wait_from(0, '[svc:vmail-net] listening tls13=1 port=7525', 15)
    assert B.wait_from(0, '[svc:vmail-net] listening tls13=1 port=7525', 15)

    # Initial V-Mail TLS 1.3 bidirectional verification
    if send_tls_mail(A, B, 'soak_bob', '10.9.0.2', 'SoakInitA2B', 'SOAK_VMAIL_TLS_INIT_01', ):
        vmail_tls_ok += 1
    else:
        vmail_tls_fail += 1
    if send_tls_mail(B, A, 'soak_alice', '10.9.0.1', 'SoakInitB2A', 'SOAK_VMAIL_TLS_INIT_02'):
        vmail_tls_ok += 1
    else:
        vmail_tls_fail += 1

    if run_sdk_check(A):
        sdk_ok += 1
    else:
        sdk_fail += 1

    mem_a_base = sample_mem(A)
    mem_b_base = sample_mem(B)
    mem_samples.append((0, mem_a_base, mem_b_base))
    nstat_samples.append((0, sample_nstats(A), sample_nstats(B)))

    A.send('net ubind 7001\n'); B.send('net ubind 7002\n')
    ua_h = A.read_handle_after('udp bound port=7001 sock=', 15)
    ub_h = B.read_handle_after('udp bound port=7002 sock=', 15)
    if not (ua_h and ub_h):
        print('DEBUG_A_TAIL:', A.buf[-600:].decode('utf-8', 'replace'), flush=True)
        print('DEBUG_B_TAIL:', B.buf[-600:].decode('utf-8', 'replace'), flush=True)
        raise SystemExit('bind failed')
    A.expect('veltrix> ', 10); B.expect('veltrix> ', 10)

    loop_start = time.time()
    deadline = loop_start + duration
    next_hb = loop_start + 60
    ckpt_interval = 18 if duration < 120 else 300
    next_ckpt = loop_start + ckpt_interval
    mid_mail_done = False
    end_mail_done = False
    n = 0

    while time.time() < deadline:
        n += 1
        upay = f'soak_ab_{n}'
        B.send(f'net urecv {ub_h} 4000\n')
        time.sleep(0.25)
        A.send(f'net usend {ua_h} 10.9.0.2 7002 {upay}\n')
        ok_s = A.expect(f'[net] udp sent bytes={len(upay)}', 8)
        ok_r = B.expect(f'data={upay}', 8)
        A.expect('veltrix> ', 6); B.expect('veltrix> ', 6)
        if ok_s and ok_r:
            udp_ok += 1
        else:
            udp_fail += 1

        if n % 5 == 0 and time.time() < deadline - 10:
            tpay = f'soak_tcp_{n}'
            A.send('net nlisten tcp 7401\n')
            lh = A.read_handle_after('[net] listen handle=', 8)
            A.expect('veltrix> ', 6)
            if not lh:
                tcp_fail += 1
            else:
                bh = ch = ''
                A.send(f'net naccept {lh} 6000\n')
                time.sleep(0.25)
                B.send('net nconnect 10.9.0.1 7401 6000\n')
                bh = B.read_handle_after('[net] connected handle=', 12)
                B.expect('veltrix> ', 6)
                ch = A.read_handle_after('[net] accept handle=', 8)
                A.expect('veltrix> ', 6)
                ok_tx = ok_rx = False
                if bh:
                    B.send(f'net nsend {bh} {tpay}\n')
                    ok_tx = B.expect(f'[net] tcp sent bytes={len(tpay)}', 8)
                    B.expect('veltrix> ', 6)
                if ch:
                    A.send(f'net nrecv {ch} 3000\n')
                    ok_rx = A.expect(f'data={tpay}', 8)
                    A.expect('veltrix> ', 6)
                if bh:
                    B.send(f'net nclose {bh}\n'); B.expect('veltrix> ', 6)
                if ch:
                    A.send(f'net nclose {ch}\n'); A.expect('veltrix> ', 6)
                A.send(f'net nclose {lh}\n'); A.expect('veltrix> ', 6)
                if bh and ch and ok_tx and ok_rx:
                    tcp_ok += 1
                else:
                    tcp_fail += 1

        now = time.time()
        if now >= next_ckpt and now < deadline - 8:
            elapsed = int(now - loop_start)
            if run_multiclient_tcp(A, B, n):
                conc_ok += 1
            else:
                conc_fail += 1
            if run_sdk_check(B):
                sdk_ok += 1
            else:
                sdk_fail += 1
            if (not mid_mail_done) and elapsed >= duration * 0.45:
                mid_mail_done = True
                if send_tls_mail(A, B, 'soak_bob', '10.9.0.2', 'SoakMid', f'SOAK_VMAIL_TLS_MID_{n}'):
                    vmail_tls_ok += 1
                else:
                    vmail_tls_fail += 1
            ma = sample_mem(A)
            mb = sample_mem(B)
            na = sample_nstats(A)
            nb = sample_nstats(B)
            mem_samples.append((elapsed, ma, mb))
            nstat_samples.append((elapsed, na, nb))
            if na['waiters'] > 1 or nb['waiters'] > 1 or na['socks'] > 2 or nb['socks'] > 2:
                sock_leak_events += 1
            print(f'[soak:ckpt] t={elapsed}s conc={conc_ok}/{conc_fail} vmail_tls={vmail_tls_ok}/{vmail_tls_fail} sdk={sdk_ok}/{sdk_fail} memA_free_p={ma[0]} memB_free_p={mb[0]} socks=({na["socks"]},{nb["socks"]}) waiters=({na["waiters"]},{nb["waiters"]})', flush=True)
            next_ckpt = now + ckpt_interval

        if now >= next_hb:
            elapsed = int(now - loop_start)
            print(f'[soak] t={elapsed}s udp_ok={udp_ok} udp_fail={udp_fail} tcp_ok={tcp_ok} tcp_fail={tcp_fail}', flush=True)
            next_hb = now + 60

    # End-of-soak TLS V-Mail delivery + UDP close + final leak & syslog audit
    if not end_mail_done and duration >= 30:
        if send_tls_mail(B, A, 'soak_alice', '10.9.0.1', 'SoakEnd', f'SOAK_VMAIL_TLS_END_{n}'):
            vmail_tls_ok += 1
        else:
            vmail_tls_fail += 1

    A.send(f'net uclose {ua_h}\n'); A.expect('veltrix> ', 6)
    B.send(f'net uclose {ub_h}\n'); B.expect('veltrix> ', 6)
    elapsed_end = int(time.time() - loop_start)
    mem_a_end = sample_mem(A)
    mem_b_end = sample_mem(B)
    na_end = sample_nstats(A)
    nb_end = sample_nstats(B)
    mem_samples.append((elapsed_end, mem_a_end, mem_b_end))
    nstat_samples.append((elapsed_end, na_end, nb_end))
    # After net uclose, only svc_vmail_net's 1 listener socket (and <=1 accept waiter) should remain
    if na_end['socks'] != 1 or nb_end['socks'] != 1 or na_end['waiters'] > 1 or nb_end['waiters'] > 1:
        sock_leak_events += 1

    # Audit syslog for zero credential/plaintext leakage
    dmesg_mark = len(A.buf)
    A.send('dmesg\n')
    A.expect('veltrix> ', 10)
    dmesg_tail = A.buf[dmesg_mark:].decode('utf-8', 'replace')
    for forbidden in (ALICE_PW, BOB_PW, SHARED_K, 'SOAK_VMAIL_TLS_INIT_01', 'SOAK_VMAIL_TLS_END_'):
        if forbidden in dmesg_tail:
            secret_leak += 1

    A.pump(); B.pump()
finally:
    ta = A.buf.decode('utf-8', 'replace') if A else ''
    tb = B.buf.decode('utf-8', 'replace') if B else ''
    if A: A.kill()
    if B: B.kill()

elapsed_soak = int(time.time() - loop_start) if 'loop_start' in locals() else 0
elapsed_wall = int(time.time() - t_start)
panics = sum(s in ta + tb for s in ('KERNEL PANIC', '[user] PANIC', '[svc:net] FATAL', '[svc:vmail] FATAL'))
pmm_a_start = mem_samples[0][1][0] if mem_samples else -1
pmm_a_end = mem_samples[-1][1][0] if mem_samples else -1
pmm_b_start = mem_samples[0][2][0] if mem_samples else -1
pmm_b_end = mem_samples[-1][2][0] if mem_samples else -1
pmm_leak = (pmm_a_start >= 0 and pmm_a_end + 128 < pmm_a_start) or (pmm_b_start >= 0 and pmm_b_end + 128 < pmm_b_start)
shm_leaks = sum(1 for row in mem_samples if row[1][2] != 0 or row[2][2] != 0)

with open(report, 'w') as f:
    f.write('VOS >=30-minute dual-VM network stability soak. Virtual QEMU virt/HVF only, not physical ARM64.\n')
    f.write(f'soak_loop_s={elapsed_soak} total_wall_s={elapsed_wall} requested_s={duration}\n')
    f.write(f'udp_ok={udp_ok} udp_fail={udp_fail} tcp_ok={tcp_ok} tcp_fail={tcp_fail}\n')
    f.write(f'conc_ok={conc_ok} conc_fail={conc_fail} vmail_tls_ok={vmail_tls_ok} vmail_tls_fail={vmail_tls_fail} sdk_ok={sdk_ok} sdk_fail={sdk_fail}\n')
    f.write(f'sock_leak_events={sock_leak_events} pmm_leak={int(pmm_leak)} shm_leaks={shm_leaks} secret_leak={secret_leak} panic_markers={panics}\n')
    f.write(f'pmm_free_pages_A_start={pmm_a_start} pmm_free_pages_A_end={pmm_a_end}\n')
    f.write(f'pmm_free_pages_B_start={pmm_b_start} pmm_free_pages_B_end={pmm_b_end}\n')
    f.write('--- Memory Timeline (t_s, (freeA, totA, shmObjA), (freeB, totB, shmObjB)) ---\n')
    for row in mem_samples:
        f.write(f'{row}\n')
    f.write('--- NetStats Timeline (t_s, nstatsA, nstatsB) ---\n')
    for row in nstat_samples:
        f.write(f'{row}\n')

print(f'soak_loop_s={elapsed_soak} wall_s={elapsed_wall} udp_ok={udp_ok} udp_fail={udp_fail} tcp_ok={tcp_ok} tcp_fail={tcp_fail} conc_ok={conc_ok} conc_fail={conc_fail} vmail_tls_ok={vmail_tls_ok} vmail_tls_fail={vmail_tls_fail} sdk_ok={sdk_ok} sdk_fail={sdk_fail} sock_leaks={sock_leak_events} pmm_leak={int(pmm_leak)} shm_leaks={shm_leaks} secret_leak={secret_leak} panics={panics} report={report}', flush=True)
ok = (
    udp_fail == 0
    and tcp_fail == 0
    and conc_fail == 0
    and vmail_tls_fail == 0
    and sdk_fail == 0
    and sock_leak_events == 0
    and not pmm_leak
    and shm_leaks == 0
    and secret_leak == 0
    and panics == 0
    and udp_ok > 0
    and tcp_ok > 0
    and conc_ok > 0
    and vmail_tls_ok >= 2
)
sys.exit(0 if ok else 1)
PYEOF
