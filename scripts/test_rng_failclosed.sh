#!/usr/bin/env bash
# Task 4: Trusted Entropy & CSPRNG QEMU verification — BOTH:
#   Case A: WITH -device virtio-rng-device (CSPRNG online, distinct random output, TCP & V-Mail seal OK)
#   Case B: WITHOUT -device virtio-rng-device (strict fail-closed: SYS_GETRANDOM -> E_NOTFOUND,
#           TCP socket creation refused, V-Mail cryptographic sealing refused with zero timer fallback)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
source "$ROOT/scripts/env.sh"

echo "[test_rng_failclosed] building dist (interactive) image"
"$ROOT/scripts/mkdist.sh" >/dev/null 2>&1
DIST="$ROOT/target/dist/veltrix-0.1.0-alpha-aarch64"
WORK="$ROOT/target/qemu-rng-test"
rm -rf "$WORK"; mkdir -p "$WORK" "$ROOT/reports"
STAMP="$(date +%Y%m%d-%H%M%S)"
REPORT="$ROOT/reports/rng-failclosed-$STAMP.txt"
export VELTRIX_QEMU VELTRIX_EFI VELTRIX_EFI_VARS DIST WORK

python3 - "$REPORT" <<'PYEOF'
import os, subprocess, sys, time, shutil

QEMU = os.environ['VELTRIX_QEMU']; EFI = os.environ['VELTRIX_EFI']; VARS = os.environ['VELTRIX_EFI_VARS']
DIST = os.environ['DIST']; WORK = os.environ['WORK']
report = sys.argv[1]

def boot(tag, with_rng):
    shutil.copy(VARS, f'{WORK}/vars-{tag}.fd')
    esp = f'{WORK}/esp-{tag}'
    shutil.copytree(f'{DIST}/esp', esp)
    shutil.copy(f'{DIST}/data.img', f'{WORK}/data-{tag}.img')
    open(f'{WORK}/data-{tag}.img', 'r+b').write(bytes(512 * 4096))
    cmd = [QEMU, '-machine', 'virt,gic-version=3', '-accel', 'hvf', '-cpu', 'host', '-m', '512M',
           '-nographic', '-serial', 'stdio', '-monitor', 'none',
           '-drive', f'if=pflash,format=raw,readonly=on,file={EFI}',
           '-drive', f'if=pflash,format=raw,file={WORK}/vars-{tag}.fd',
           '-drive', f'format=raw,file=fat:rw:{esp}',
           '-drive', f'if=none,id=bootblk,format=raw,readonly=on,file={DIST}/bootfs.img',
           '-device', 'virtio-blk-device,drive=bootblk',
           '-drive', f'if=none,id=datablk,format=raw,file={WORK}/data-{tag}.img',
           '-device', 'virtio-blk-device,drive=datablk',
           '-netdev', 'user,id=n0', '-device', 'virtio-net-device,netdev=n0']
    if with_rng:
        cmd += ['-device', 'virtio-rng-device']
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

log_on = log_off = ''

# ---- Case A: WITH VirtIO-RNG ----
vm = Vm(boot('on', True))
try:
    ok = check('Case A (with VirtIO-RNG): reaches v_shell', vm.expect('veltrix> ', 120))
    log_a = vm.text()
    check('Case A: kernel reports CSPRNG online (virtio_rng=1)', 'CSPRNG online' in log_a and 'virtio_rng=1' in log_a)
    if ok:
        vm.send('rng\n')
        check('Case A: rng info reports seeded=1 hw_sources=2', vm.expect('seeded=1 hw_sources=2', 15))
        check('Case A: getrandom returns 2 distinct non-zero 16B samples', vm.expect('distinct=1', 15))
        vm.expect('veltrix> ', 10)

        vm.send('net nlisten tcp 7501\n')
        check('Case A: TCP listen succeeds with trusted entropy', vm.expect('[net] listen handle=', 15))
        vm.expect('veltrix> ', 10)

        vm.send('vmail register alice\n')
        vm.expect('new password: ', 15); vm.send('AliceRngTest1!\n'); vm.send('AliceRngTest1!\n')
        vm.expect('mailbox registered: alice', 25)
        vm.expect('veltrix> ', 15)
        vm.send('vmail login alice\n')
        vm.expect('password: ', 15); vm.send('AliceRngTest1!\n')
        vm.expect('logged in as alice', 25)
        vm.expect('veltrix> ', 15)
        vm.send('vmail send alice CSPRNG_OK\n')
        time.sleep(0.5); vm.send('sealed with csprng nonce\n.\n')
        vm.expect('passphrase', 15); vm.send('SharedRngPass1!\n'); vm.send('SharedRngPass1!\n')
        check('Case A: V-Mail seals & sends using CSPRNG nonce', vm.expect('vmail: sent id=', 40))
        vm.expect('veltrix> ', 15)
finally:
    log_on = vm.text()
    vm.kill()

# ---- Case B: WITHOUT VirtIO-RNG (strict fail-closed) ----
vm = Vm(boot('off', False))
try:
    ok = check('Case B (NO entropy device): reaches v_shell', vm.expect('veltrix> ', 120))
    log_b = vm.text()
    check('Case B: kernel logs CSPRNG FAIL-CLOSED', 'CSPRNG FAIL-CLOSED: no trusted hardware entropy source' in log_b)
    if ok:
        vm.send('rng\n')
        check('Case B: rng info reports seeded=0 hw_sources=0', vm.expect('seeded=0 hw_sources=0', 15))
        check('Case B: SYS_GETRANDOM fails closed with E_NOTFOUND (-6)', vm.expect('[rng] fail_closed rc=-6', 15))
        vm.expect('veltrix> ', 10)

        vm.send('net nlisten tcp 7501\n')
        check('Case B: TCP listen REFUSED without trusted entropy', vm.expect('[net] tcp listen create failed', 15))
        vm.expect('veltrix> ', 10)

        vm.send('net nconnect 127.0.0.1 7501 500\n')
        check('Case B: TCP connect REFUSED without trusted entropy', vm.expect('[net] tcp connect create failed', 15))
        vm.expect('veltrix> ', 10)

        vm.send('vmail register bob\n')
        vm.expect('new password: ', 15); vm.send('BobRngTest1!\n'); vm.send('BobRngTest1!\n')
        vm.expect('mailbox registered: bob', 25)
        vm.expect('veltrix> ', 15)
        vm.send('vmail login bob\n')
        vm.expect('password: ', 15); vm.send('BobRngTest1!\n')
        vm.expect('logged in as bob', 25)
        vm.expect('veltrix> ', 15)
        vm.send('vmail send bob NO_ENTROPY\n')
        time.sleep(0.5); vm.send('must refuse sealing\n.\n')
        vm.expect('passphrase', 15); vm.send('SharedRngPass2!\n'); vm.send('SharedRngPass2!\n')
        check('Case B: V-Mail REFUSES sealing without trusted entropy', vm.expect('vmail: ERR no trusted entropy (CSPRNG offline)', 30))
        vm.expect('veltrix> ', 15)

        vm.send('run /bin/u_tls_test\n')
        check('Case B: TLS 1.3 handshake REFUSED without trusted entropy', vm.expect('[tls:test] NO_RNG_PASS', 25))
        vm.expect('veltrix> ', 15)
finally:
    log_off = vm.text()
    vm.kill()

check('no PANIC in either boot', not any(m in log_on + log_off for m in ('[PANIC]', 'KERNEL PANIC')))
with open(report, 'w') as f:
    f.write('Task 4 Trusted Entropy & CSPRNG Fail-Closed QEMU Verification\n')
    for n, ok in results: f.write(('PASS ' if ok else 'FAIL ') + n + '\n')
    f.write('\n--- Case A (WITH VirtIO-RNG) ---\n' + log_on + '\n--- Case B (NO ENTROPY) ---\n' + log_off + '\n')
bad = [n for n, ok in results if not ok]
print(f'rng_pass={len(results)-len(bad)} rng_fail={len(bad)} report={report}')
sys.exit(1 if bad else 0)
PYEOF
