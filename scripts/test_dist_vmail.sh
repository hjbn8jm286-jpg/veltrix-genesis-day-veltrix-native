#!/usr/bin/env bash
# Distribution-image V-Mail cold-reboot test (Phase 3).
#
# Boots the *shipped* interactive dist image (target/dist/veltrix-0.1.0-alpha-aarch64) in real QEMU
# and drives the real V-Shell over the serial console (no kernel test hooks), twice, with the SAME
# persistent data.img:
#   boot 1: register two mailboxes, send a sealed message, log out
#   (QEMU is terminated = cold power-off)
#   boot 2: log in as the recipient, list, read (decrypt), delete
# Also verifies that nothing typed at a hidden prompt is ever echoed and that the syslog never
# contains mailbox names / subject / body / secrets.
#
# Honest scope: LOCAL_SEALED, same machine only. No network delivery, no SMTP, no HPKE/MLS.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
source "$ROOT/scripts/env.sh"

DIST="$ROOT/target/dist/veltrix-0.1.0-alpha-aarch64"
if [ ! -f "$DIST/MANIFEST.json" ]; then
  echo "[test_dist_vmail] dist missing; running scripts/mkdist.sh"
  "$ROOT/scripts/mkdist.sh" >/dev/null
fi

WORK="$ROOT/target/qemu-dist-vmail"
rm -rf "$WORK"
mkdir -p "$WORK" "$ROOT/reports"
cp "$DIST/data.img" "$WORK/data.img"
dd if=/dev/zero of="$WORK/data.img" bs=512 count=4096 2>/dev/null
STAMP="$(date +%Y%m%d-%H%M%S)"
REPORT="$ROOT/reports/dist-vmail-cold-reboot-$STAMP.txt"

export VELTRIX_QEMU VELTRIX_EFI VELTRIX_EFI_VARS DIST WORK

python3 - "$REPORT" <<'PYEOF'
import os, subprocess, sys, time, shutil

QEMU = os.environ['VELTRIX_QEMU']; EFI = os.environ['VELTRIX_EFI']; VARS = os.environ['VELTRIX_EFI_VARS']
DIST = os.environ['DIST']; WORK = os.environ['WORK']
report_path = sys.argv[1]

SECRETS = ['Dist-alice-Pw-1111', 'Dist-bob-Pw-2222', 'Dist-shared-Pp-3333']
BODY = 'DIST_BODY_MARKER_Kq42'
SUBJ = 'DistSubjectRx'
NAMES = ['dist_alice', 'dist_bob']

def boot(n):
    shutil.copy(VARS, f'{WORK}/vars{n}.fd')
    esp = f'{WORK}/esp{n}'
    shutil.rmtree(esp, ignore_errors=True)
    shutil.copytree(f'{DIST}/esp', esp)
    cmd = [QEMU, '-machine', 'virt,gic-version=3', '-accel', 'hvf', '-cpu', 'host', '-m', '512M',
           '-nographic', '-serial', 'stdio', '-monitor', 'none',
           '-drive', f'if=pflash,format=raw,readonly=on,file={EFI}',
           '-drive', f'if=pflash,format=raw,file={WORK}/vars{n}.fd',
           '-drive', f'format=raw,file=fat:rw:{esp}',
           '-drive', f'if=none,id=bootblk,format=raw,readonly=on,file={DIST}/bootfs.img',
           '-device', 'virtio-blk-device,drive=bootblk',
           '-drive', f'if=none,id=datablk,format=raw,file={WORK}/data.img',
           '-device', 'virtio-blk-device,drive=datablk',
           '-netdev', 'user,id=net0', '-device', 'virtio-net-device,netdev=net0',
           '-device', 'virtio-rng-device']
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0)
    os.set_blocking(p.stdout.fileno(), False)
    return p

class Session:
    def __init__(self, p):
        self.p = p; self.buf = bytearray(); self.pos = 0
    def pump(self):
        try:
            d = os.read(self.p.stdout.fileno(), 65536)
            if d: self.buf.extend(d)
        except BlockingIOError:
            pass
    def expect(self, token, timeout=60):
        t0 = time.time(); tok = token.encode()
        while time.time() - t0 < timeout:
            self.pump()
            i = self.buf.find(tok, self.pos)
            if i >= 0:
                self.pos = i + len(tok); return True
            time.sleep(0.05)
        return False
    def send(self, text, delay=0.03):
        for ch in text:
            self.p.stdin.write(ch.encode()); self.p.stdin.flush(); time.sleep(delay)
    def text(self):
        return self.buf.decode('utf-8', 'replace')
    def kill(self):
        self.pump(); self.p.kill(); self.p.wait()

results = []
def check(name, ok):
    results.append((name, bool(ok)))
    print(('PASS ' if ok else 'FAIL ') + name, flush=True)
    return ok

def step(s, cmd_text, expect_token, label, timeout=40):
    s.send(cmd_text)
    return check(label, s.expect(expect_token, timeout))

# ---------------- boot 1 ----------------
s1 = Session(boot(1))
ok = check('boot1 reaches v_shell prompt', s1.expect('veltrix> ', 150))
if ok:
    step(s1, 'vmail register dist_alice\n', 'new password: ', 'boot1 register prompt')
    s1.send(SECRETS[0] + '\n'); s1.send(SECRETS[0] + '\n')
    step(s1, '', 'mailbox registered: dist_alice', 'boot1 alice registered')
    s1.expect('veltrix> ', 20)
    step(s1, 'vmail register dist_bob\n', 'new password: ', 'boot1 register bob prompt')
    s1.send(SECRETS[1] + '\n'); s1.send(SECRETS[1] + '\n')
    step(s1, '', 'mailbox registered: dist_bob', 'boot1 bob registered')
    s1.expect('veltrix> ', 20)
    step(s1, 'vmail login dist_alice\n', 'password: ', 'boot1 login prompt')
    s1.send(SECRETS[0] + '\n')
    step(s1, '', 'logged in as dist_alice', 'boot1 alice logged in')
    s1.expect('veltrix> ', 20)
    s1.send(f'vmail send dist_bob {SUBJ}\n')
    time.sleep(1.0)
    s1.send(BODY + '\n.\n')
    s1.expect('passphrase', 20)
    s1.send(SECRETS[2] + '\n'); s1.send(SECRETS[2] + '\n')
    check('boot1 sealed send ok', s1.expect('vmail: sent id=', 60))
    s1.expect('veltrix> ', 20)
    s1.send('vmail logout\n')
    s1.expect('vmail: logged out', 20)
    s1.send('dmesg\n')
    s1.expect('veltrix> ', 20)
    time.sleep(1.0)
s1.kill()   # cold power-off: no clean shutdown path
text1 = s1.text()

# ---------------- boot 2 (same data.img) ----------------
s2 = Session(boot(2))
ok = check('boot2 (cold reboot) reaches v_shell prompt', s2.expect('veltrix> ', 150))
if ok:
    step(s2, 'vmail status\n', 'vmail: mode=LOCAL_SEALED', 'boot2 status LOCAL_SEALED net_online=0')
    s2.expect('veltrix> ', 20)
    step(s2, 'vmail login dist_bob\n', 'password: ', 'boot2 bob login prompt')
    s2.send(SECRETS[1] + '\n')
    step(s2, '', 'logged in as dist_bob', 'boot2 bob logged in (account survived reboot)')
    s2.expect('veltrix> ', 20)
    s2.send('vmail list\n')
    check('boot2 inbox lists persisted message', s2.expect('dist_alice', 20))
    s2.expect('veltrix> ', 20)
    s2.send('vmail read last\n')
    s2.expect('passphrase', 20)
    s2.send(SECRETS[2] + '\n')
    check('boot2 decrypts persisted message body', s2.expect(BODY, 60))
    s2.expect('veltrix> ', 20)
    s2.send('vmail rm last\n')
    check('boot2 delete ok', s2.expect('vmail: deleted id=', 30))
    s2.expect('veltrix> ', 20)
    s2.send('dmesg\n')
    s2.expect('veltrix> ', 20)
    time.sleep(1.0)
s2.kill()
text2 = s2.text()

# ---------------- leak checks ----------------
for n, txt in ((1, text1), (2, text2)):
    for sec in SECRETS:
        check(f'boot{n} hidden-prompt secret never echoed ({sec[:9]}...)', sec not in txt)
    # syslog view = everything after the last "dmesg" command
    i = txt.rfind('veltrix> dmesg')
    view = txt[i:] if i >= 0 else ''
    check(f'boot{n} dmesg captured', i >= 0 and 'svc_log online' in view)
    leaked = [x for x in NAMES + [SUBJ, BODY] + SECRETS if x in view]
    check(f'boot{n} syslog free of names/subject/body/secrets', not leaked)
check('boot1 syslog has vmail audit lines', 'vmail: send ok id=' in text1)
check('boot2 syslog has vmail audit lines', 'vmail: delete ok id=' in text2)
check('no PANIC/FAULT of vmail services', all(m not in text1 + text2 for m in ('[PANIC]', 'KERNEL PANIC', '[svc:vmail] FATAL')))

with open(report_path, 'w') as f:
    f.write('Distribution image V-Mail cold-reboot test (LOCAL_SEALED, same machine, no network)\n')
    for name, ok in results:
        f.write(('PASS ' if ok else 'FAIL ') + name + '\n')
    f.write('\n--- boot 1 console ---\n' + text1 + '\n--- boot 2 console ---\n' + text2 + '\n')
bad = [n for n, ok in results if not ok]
print(f'dist_vmail_pass={len(results)-len(bad)} dist_vmail_fail={len(bad)} report={report_path}')
sys.exit(1 if bad else 0)
PYEOF
