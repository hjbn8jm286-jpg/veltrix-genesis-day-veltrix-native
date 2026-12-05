#!/usr/bin/env python3
"""
VELTRIX OS 0.3.0 — HORIZON Full End-to-End Integration, Isolation, Multi-Reboot,
V-Lens Media, VTX Metering & Benchmark Suite (against real `--features horizon` image).

Tests on REAL QEMU ARM64 (HVF/TCG) + EDK2 + VirtIO (blk/net/rng/sound):
  1. Dual-VM V-Federation over L2 WireRelay:
     - Ed25519 node discovery (`vmail fed discover`), node list, trust/revoke/re-trust
     - Cross-node RPC (`vmail fed call` ping/echo/status/vtx_status) + private RPC deny (aurum/vault/vmail -> E_PERM)
     - Non-AURUM caller attempting `aurum://` forward rejected (`E_PERM`)
  2. Dual-VM AURUM IV Native Olm v3 + V-Vault + Private Letters + Public/Private Isolation:
     - `aurum init`, `aurum prekey`, strict 1:1 `aurum bind` (2nd bind -> E_BUSY)
     - Bidirectional Olm v3 E2EE chat & private letter across two VMs (`aurum fed-send` -> `aurum fed-poll`)
     - Public V-Mail cannot read/search AURUM private letters; V-Shell cannot read `/data/aurum/vault.bin`
     - `aurum mem` / `aurum book` (`LOCKED_1YR_GATE` < 365d) / `aurum compile` (`E_PERM`) / `aurum export`
     - `aurum diag` (`production_clearance=false`)
     - Offline federation queue across wire sever + cold reboot + `vmail fed flush` + peer `aurum fed-poll`
     - L2 wire confidentiality audit (0 plaintext Olm chat/letter contents on wire)
  3. V-Lens Native Media & Multi-Agent Collaboration:
     - `media status` (VirtIO-Sound present, `camera_hw=0`), `media perm 1`, `media tone`, `media mic`, `media submit`
     - `media perm 1 1` sets `aurum_private=1` gate; `app launch vlens-probe` (`u_vlens_entity_probe` passes)
  4. VTX Native Resource Metering:
     - `vtx status` (`live_market=0`), `vtx budget`, `vtx meter`, `vtx resources`, `vtx verify`
  5. Multi-Cold-Boot (3x), Multi-Warm-PSCI-Reboot (3x), Sys Backup/Restore & Real Performance Benchmarks.
"""
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import threading
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
QEMU = os.environ.get("VELTRIX_QEMU") or os.path.expanduser(
    "~/Veltrix-Native-tools/cellar/qemu/11.1.3/bin/qemu-system-aarch64"
)
def _resolve_first(cands):
    for p in cands:
        if p and os.path.exists(p):
            return p
    return cands[0]


EFI = _resolve_first([
    os.environ.get("VELTRIX_EFI"),
    os.path.join(ROOT, "third_party/edk2-aarch64-code.fd"),
    os.path.expanduser("~/Veltrix-Native-tools/cellar/qemu/11.1.3/share/qemu/edk2-aarch64-code.fd"),
    "/Applications/UTM.app/Contents/Resources/qemu/edk2-aarch64-code.fd",
])
VARS = _resolve_first([
    os.environ.get("VELTRIX_EFI_VARS"),
    os.path.join(ROOT, "third_party/edk2-arm-vars.fd"),
    os.path.expanduser("~/Veltrix-Native-tools/cellar/qemu/11.1.3/share/qemu/edk2-arm-vars.fd"),
    "/Applications/UTM.app/Contents/Resources/qemu/edk2-arm-vars.fd",
])
BOOTFS = os.path.join(ROOT, "target/disks/bootfs.img")
ESP_SRC = os.path.join(ROOT, "esp")
WORK = os.path.join(ROOT, "target/qemu-horizon-e2e")
REPORTS = os.path.join(ROOT, "reports")
os.makedirs(REPORTS, exist_ok=True)
STAMP = time.strftime("%Y%m%d-%H%M%S")
REPORT = os.path.join(REPORTS, f"horizon-e2e-{STAMP}.txt")

AURUM_CHAT_SECRET = "AurumChatPlaintext_2026_991X"
AURUM_LETTER_SECRET = "AurumLetterPlaintext_2026_882Y"
AURUM_OFFLINE_SECRET = "AurumOfflineRecover_2026_773Z"
AURUM_MEM_SECRET = "FirstSnowHorizonMemory_2026"


class FedWireRelay:
    def __init__(self, link_up=True):
        self.sa = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sa.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sa.bind(("127.0.0.1", 0))
        self.sa.listen(1)
        self.pa = self.sa.getsockname()[1]

        self.sb = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sb.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sb.bind(("127.0.0.1", 0))
        self.sb.listen(1)
        self.pb = self.sb.getsockname()[1]

        self.ca = None
        self.cb = None
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.link_up = link_up
        self.frames = 0
        self.dropped = 0
        self.wire_bytes = bytearray()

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

    def _pump(self, src, dst):
        try:
            while not self.stop.is_set():
                hdr = self._rx(src, 4)
                if hdr is None:
                    break
                flen = struct.unpack("!I", hdr)[0]
                if flen == 0 or flen > 65536:
                    break
                fr = self._rx(src, flen)
                if fr is None:
                    break
                with self.lock:
                    self.frames += 1
                    self.wire_bytes.extend(fr)
                    up = self.link_up
                if not up:
                    with self.lock:
                        self.dropped += 1
                    continue
                dst.sendall(hdr + fr)
        except Exception:
            pass

    def _run(self):
        try:
            self.ca, _ = self.sa.accept()
            self.cb, _ = self.sb.accept()
            t1 = threading.Thread(target=self._pump, args=(self.ca, self.cb), daemon=True)
            t2 = threading.Thread(target=self._pump, args=(self.cb, self.ca), daemon=True)
            t1.start()
            t2.start()
            t1.join()
            t2.join()
        except Exception:
            pass

    def close(self):
        self.stop.set()
        for s in (self.ca, self.cb, self.sa, self.sb):
            if s:
                try:
                    s.close()
                except Exception:
                    pass


def fresh_disk(name):
    if not re.fullmatch(r"[A-Za-z0-9_-]+", name):
        raise ValueError("Invalid virtual disk name")
    p = os.path.join(WORK, f"data-{name}.img")
    # Exclusive creation protects existing images and rejects pre-existing links.
    with open(p, "xb") as f:
        f.truncate(512 * 32768)
    return p


def spawn_vm(tag, data_img, net_port=None, mac="52:54:00:dd:00:01", with_sound=True, *, qmp=None, block_debug=False, display=False):
    vars_fd = os.path.join(WORK, f"vars-{tag}.fd")
    esp = os.path.join(WORK, f"esp-{tag}")
    shutil.copy(VARS, vars_fd)
    shutil.rmtree(esp, ignore_errors=True)
    shutil.copytree(ESP_SRC, esp)
    cmd = [
        QEMU,
        "-machine",
        "virt,gic-version=3",
        "-accel",
        "hvf",
        "-cpu",
        "host",
        "-m",
        "512M",
        "-smp",
        "2",
        *(["-display", "none", "-device", "ramfb"] if display else ["-nographic"]),
        "-serial",
        "stdio",
        "-monitor",
        "none",
        "-global",
        "virtio-mmio.force-legacy=false",
        "-drive",
        f"if=pflash,format=raw,readonly=on,file={EFI}",
        "-drive",
        f"if=pflash,format=raw,file={vars_fd}",
        "-drive",
        f"format=raw,file=fat:rw:{esp}",
        "-drive",
        f"if=none,id=bootblk,format=raw,readonly=on,file={BOOTFS}",
        "-device",
        "virtio-blk-device,drive=bootblk",
        "-drive",
        f"if=none,id=datablk,format=raw,file={'blkdebug::' if block_debug else ''}{data_img}",
        "-device",
        "virtio-blk-device,drive=datablk",
        "-object",
        "rng-random,filename=/dev/urandom,id=rng0",
        "-device",
        "virtio-rng-device,rng=rng0",
    ]
    if qmp is not None:
        cmd += ["-qmp", f"unix:{qmp},server=on,wait=off"]
    if net_port is not None:
        cmd += [
            "-netdev",
            f"socket,id=n0,connect=127.0.0.1:{net_port}",
            "-device",
            f"virtio-net-device,netdev=n0,mac={mac}",
        ]
    else:
        cmd += ["-netdev", "user,id=n0", "-device", f"virtio-net-device,netdev=n0,mac={mac}"]
    if with_sound:
        cmd += ["-audiodev", "none,id=snd0", "-device", "virtio-sound-device,audiodev=snd0"]
    p = subprocess.Popen(
        cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0
    )
    os.set_blocking(p.stdout.fileno(), False)
    return p


class Vm:
    def __init__(self, name, p):
        self.name = name
        self.p = p
        self.buf = bytearray()
        self.pos = 0
        self.t0 = time.time()

    def pump(self):
        try:
            d = os.read(self.p.stdout.fileno(), 65536)
            if d:
                self.buf.extend(d)
        except BlockingIOError:
            pass

    def expect(self, token, timeout=30):
        t0 = time.time()
        tok = token.encode() if isinstance(token, str) else token
        while time.time() - t0 < timeout:
            self.pump()
            i = self.buf.find(tok, self.pos)
            if i >= 0:
                self.pos = i + len(tok)
                return True
            time.sleep(0.03)
        return False

    def send_cmd(self, cmd, timeout=20):
        start_pos = len(self.buf)
        for ch in cmd + "\n":
            self.p.stdin.write(ch.encode())
            self.p.stdin.flush()
            time.sleep(0.008)
        if not self.expect("veltrix> ", timeout=timeout):
            out = self.buf[start_pos:].decode("utf-8", "replace")
            return False, out
        out = self.buf[start_pos:self.pos].decode("utf-8", "replace")
        return True, out

    def text(self):
        self.pump()
        return self.buf.decode("utf-8", "replace")

    def kill(self):
        self.pump()
        try:
            self.p.kill()
            self.p.wait(timeout=5)
        except Exception:
            pass


results = []
metrics = {}
logs = {}


def check(name, ok, detail=""):
    results.append((name, bool(ok), detail))
    tag = "PASS" if ok else "FAIL"
    print(f"{tag} {name}" + (f" ({detail})" if detail else ""), flush=True)
    return bool(ok)


def run_suite():
    global WORK
    WORK = tempfile.mkdtemp(prefix="qemu-horizon-e2e-", dir=os.path.join(ROOT, "target"))
    disk_a = fresh_disk("a")
    disk_b = fresh_disk("b")

    # ================= PART 1 & 2: Dual-VM Federation + AURUM IV Olm v3 =================
    relay = FedWireRelay(link_up=True)
    relay.start()
    A = B = None
    node_a = node_b = ""
    prekey_a = prekey_b = ""
    shared_domain = "horizon030aurumdomain01"
    try:
        t_boot = time.time()
        A = Vm("A1", spawn_vm("1a", disk_a, relay.pa, "52:54:00:dd:00:01"))
        time.sleep(0.6)
        B = Vm("B1", spawn_vm("1b", disk_b, relay.pb, "52:54:00:dd:00:02"))
        ok_a = A.expect("veltrix> ", 120)
        boot_a_ms = int((time.time() - t_boot) * 1000)
        ok_b = B.expect("veltrix> ", 120)
        metrics["cold_boot_ms"] = boot_a_ms
        check("Dual-VM Boot 1: VM-A & VM-B Horizon v_shell ready", ok_a and ok_b, f"boot_ms={boot_a_ms}")

        if ok_a and ok_b:
            _, out = A.send_cmd("version")
            check("Horizon 0.3.0 version banner verified", "Veltrix OS 0.3.0 (Horizon)" in out)

            A.send_cmd("net cfg 10.9.0.1 10.9.0.254 255.255.255.0")
            B.send_cmd("net cfg 10.9.0.2 10.9.0.254 255.255.255.0")

            # Bind UDP 18777 on both nodes before discovery
            _, na = A.send_cmd("vmail fed nodes")
            _, nb = B.send_cmd("vmail fed nodes")
            ma = re.search(r"SELF\|([^|]+)\|", na)
            mb = re.search(r"SELF\|([^|]+)\|", nb)
            node_a = ma.group(1) if ma else ""
            node_b = mb.group(1) if mb else ""
            check("Federation self node IDs generated", bool(node_a and node_b and node_a != node_b), f"{node_a} <-> {node_b}")

            t_disc = time.time()
            _, da = A.send_cmd("vmail fed discover 10.9.0.2")
            disc_ms = int((time.time() - t_disc) * 1000)
            metrics["fed_discover_ms"] = disc_ms
            _, db = B.send_cmd("vmail fed discover 10.9.0.1")
            check("Dual-VM Ed25519 node discovery A->B & B->A", "verified=1" in da and "verified=1" in db, f"disc_ms={disc_ms}")

            # Verify trust revoke -> remote call E_PERM -> re-trust -> remote call OK
            _, rrev = A.send_cmd(f"vmail fed trust revoke {node_b}")
            _, rden = A.send_cmd(f"vmail fed call {node_b} ping")
            _, rtru = A.send_cmd(f"vmail fed trust trust {node_b}")
            check(
                "Federation node revoke denies RPC & re-trust restores",
                "NODE_REVOKED" in rrev and "permission denied" in rden and "NODE_TRUSTED" in rtru,
                rden.strip(),
            )

            _, r_echo = A.send_cmd(f"vmail fed call {node_b} echo HorizonFedRPC")
            _, r_vtx = A.send_cmd(f"vmail fed call {node_b} vtx_status")
            _, r_priv = A.send_cmd(f"vmail fed call {node_b} aurum dump")
            _, r_vault = A.send_cmd(f"vmail fed call {node_b} vault dump")
            _, r_fwd_deny = A.send_cmd(f"vmail fed forward aurum://hijack {node_b} chat leak")
            check(
                "Federation cross-node RPC (echo + vtx_status) & private isolation (aurum/vault E_PERM)",
                "REMOTE_OK|ECHO|" in r_echo
                and "HorizonFedRPC" in r_echo
                and "REMOTE_OK|VTX|" in r_vtx
                and "live_market=0" in r_vtx
                and "permission denied" in r_priv
                and "permission denied" in r_vault
                and "permission denied" in r_fwd_deny,
            )

            # ---- AURUM IV Native Olm v3 Setup & Dual-VM E2EE ----
            _, ia = A.send_cmd("aurum init vid:alice|Alice")
            _, ib = B.send_cmd("aurum init vid:bob|Bob")
            _, pa = A.send_cmd("aurum prekey")
            _, pb = B.send_cmd("aurum prekey")
            mpa = re.search(r"PREKEY_OK\|([^|]+)\|([^|]+)\|([^|]+)\|([^|\s]+)", pa)
            mpb = re.search(r"PREKEY_OK\|([^|]+)\|([^|]+)\|([^|]+)\|([^|\s]+)", pb)
            check("AURUM IV Native Olm v3 init & prekey bundles", bool(mpa and mpb and "ID_OK|" in ia and "ID_OK|" in ib))

            if mpa and mpb:
                vid_a, ed_a, cv_a, otk_a = mpa.groups()
                vid_b, ed_b, cv_b, otk_b = mpb.groups()
                _, ba = A.send_cmd(f"aurum bind {vid_b}|Bob|{ed_b}|{cv_b}|{otk_b}|{shared_domain}")
                _, bb = B.send_cmd(f"aurum bind {vid_a}|Alice|{ed_a}|{cv_a}|{otk_a}|{shared_domain}")
                _, b2 = A.send_cmd(f"aurum bind vid:evil|Eve|{ed_b}|{cv_b}|{otk_b}|evildom")
                check(
                    "AURUM IV 1:1 unique bind & second-bind rejection (E_BUSY)",
                    f"BOUND_OK|aurum://{shared_domain}" in ba
                    and f"BOUND_OK|aurum://{shared_domain}" in bb
                    and "err=-14" in b2,
                )

                # Extract safety numbers to verify bilateral match!
                sa_m = re.search(r"BOUND_OK\|aurum://[^|]+\|([0-9A-F-]+)\|", ba)
                sb_m = re.search(r"BOUND_OK\|aurum://[^|]+\|([0-9A-F-]+)\|", bb)
                check(
                    "AURUM IV bilateral safety numbers match identically",
                    bool(sa_m and sb_m and sa_m.group(1) == sb_m.group(1)),
                    sa_m.group(1) if sa_m else "",
                )

                # Dual-VM Olm v3 Chat A -> B
                t_olm = time.time()
                _, fs = A.send_cmd(f"aurum fed-send {node_b}|chat|{AURUM_CHAT_SECRET}")
                _, fp = B.send_cmd("aurum fed-poll")
                olm_ms = int((time.time() - t_olm) * 1000)
                metrics["olm_dual_vm_send_poll_ms"] = olm_ms
                _, bc = B.send_cmd("aurum chats")
                check(
                    "Dual-VM AURUM IV Olm v3 chat A->B encrypted & decrypted in EL0",
                    "FED_SENT|FORWARDED|" in fs and "FED_POLL_OK|opened=1" in fp and AURUM_CHAT_SECRET in bc,
                    f"olm_ms={olm_ms}",
                )

                # Dual-VM Olm v3 Private Letter B -> A (double ratchet reply!)
                _, fl = B.send_cmd(f"aurum fed-send {node_a}|letter|{AURUM_LETTER_SECRET}")
                _, fpa = A.send_cmd("aurum fed-poll")
                _, al = A.send_cmd("aurum letters")
                check(
                    "Dual-VM AURUM IV Olm v3 Private Letter B->A reply decrypted in EL0",
                    "FED_SENT|FORWARDED|" in fl and "FED_POLL_OK|opened=1" in fpa and AURUM_LETTER_SECRET in al,
                )

                # Public/Private Isolation Checks (real logged-in Public V-Mail vs AURUM IV)
                A.p.stdin.write(b"vmail register pub_alice\n")
                A.expect("new password: ", 10)
                A.p.stdin.write(b"PubAlicePw1!\n")
                A.expect("confirm: ", 10)
                A.p.stdin.write(b"PubAlicePw1!\n")
                A.expect("veltrix> ", 15)
                A.p.stdin.write(b"vmail login pub_alice\n")
                A.expect("password: ", 10)
                A.p.stdin.write(b"PubAlicePw1!\n")
                A.expect("veltrix> ", 15)
                A.p.stdin.write(b"vmail send pub_alice PublicMailSubj\n")
                A.expect("body (end with", 10)
                A.p.stdin.write(b"Public domain body\n.\n")
                A.expect("passphrase", 10)
                A.p.stdin.write(b"PubPassphrase1!\n")
                A.expect("confirm: ", 10)
                A.p.stdin.write(b"PubPassphrase1!\n")
                A.expect("veltrix> ", 20)
                s_start = len(A.buf)
                A.p.stdin.write(f"vmail search {AURUM_LETTER_SECRET}\n".encode())
                A.p.stdin.flush()
                A.expect("passphrase", 10)
                A.p.stdin.write(b"PubPassphrase1!\n")
                A.p.stdin.flush()
                A.expect("veltrix> ", 20)
                pub_srch = A.buf[s_start:A.pos].decode("utf-8", "replace")
                pub_srch_body = pub_srch.split("\n", 1)[1] if "\n" in pub_srch else pub_srch
                _, pub_list = A.send_cmd("vmail list")
                _, vfs_acl = A.send_cmd("cat /data/aurum/vault.bin")
                check(
                    "Strict AURUM vs Public V-Mail & V-FS /data/aurum owner-PID ACL isolation",
                    "LOCAL" in pub_list
                    and "pub_alice" in pub_list
                    and AURUM_LETTER_SECRET not in pub_srch_body
                    and "0 match(es)" in pub_srch_body
                    and AURUM_LETTER_SECRET not in pub_list
                    and ("not found" in vfs_acl or "permission" in vfs_acl or "denied" in vfs_acl)
                    and "AURUM" not in vfs_acl
                    and AURUM_CHAT_SECRET not in vfs_acl,
                )

                # Memory + 1-Year Book Lock + Unconditional Data Export + Honest Clearance Flag
                _, amem = A.send_cmd(f"aurum mem HorizonFirstSnow|{AURUM_MEM_SECRET}")
                _, amems = A.send_cmd("aurum mems")
                _, abook = A.send_cmd("aurum book")
                _, acomp = A.send_cmd("aurum compile")
                _, aexp = A.send_cmd("aurum export")
                _, adiag = A.send_cmd("aurum diag")
                check(
                    "AURUM IV Memory, 1-yr Book Gate, Export & production_clearance=false",
                    "MEM_OK|" in amem
                    and AURUM_MEM_SECRET in amems
                    and "LOCKED_1YR_GATE" in abook
                    and "rule=CALENDAR_NATURAL_YEAR" in abook
                    and "personal_export_allowed=true" in abook
                    and "permission denied" in acomp
                    and AURUM_CHAT_SECRET in aexp
                    and AURUM_LETTER_SECRET in aexp
                    and AURUM_MEM_SECRET in aexp
                    and "production_clearance=false" in adiag,
                )

                # Offline queue across wire sever + cold reboot + reconnect + flush
                with relay.lock:
                    relay.link_up = False
                time.sleep(0.2)
                _, foff = A.send_cmd(f"aurum fed-send {node_b}|chat|{AURUM_OFFLINE_SECRET}")
                check("AURUM IV queues sealed Olm ciphertext offline when wire severed", "QUEUED|offline_pending=1" in foff)

            # ---- PART 3: V-Lens Native Media & Multi-Agent (on VM-A) ----
            _, mst0 = A.send_cmd("media status")
            _, no_access = A.send_cmd("media poll")
            _, mperm = A.send_cmd("media perm 1")
            _, mtone = A.send_cmd("media tone 440 40")
            _, mmic = A.send_cmd("media mic")
            _, msub = A.send_cmd("media submit")
            _, latest_public = A.send_cmd("media poll")
            _, mpriv = A.send_cmd("media perm 1 1")
            _, start_private = A.send_cmd("media poll")
            _, private_submit = A.send_cmd("media submit")
            _, mst1 = A.send_cmd("media status")
            _, mrel = A.send_cmd("media perm 0 1")
            _, denied = A.send_cmd("media poll")
            _, public_again = A.send_cmd("media perm 1")
            _, after_private = A.send_cmd("media poll")
            A.send_cmd("media perm 0")
            check("Native media denies ungranted reads and clears cached frames on private session transitions",
                  "permission denied" in no_access and "latest frame 160x90 bytes=28800" in latest_public
                  and "no frame available" in start_private and "frame submitted seq=" in private_submit
                  and "permission denied" in denied and "perm updated" in public_again
                  and "no frame available" in after_private)
            _, vprobe = A.send_cmd("app launch vlens-probe")
            check(
                "V-Lens Native Media (VirtIO-Sound TX/RX, frame submit, camera_hw=0, AURUM priv gate)",
                "sound_hw=1" in mst0
                and "camera_hw=0" in mst0
                and "perm updated" in mperm
                and "tone played ok" in mtone
                and "mic rx_bytes=" in mmic
                and "frame submitted seq=" in msub
                and "aurum_private=1" in mst1
                and "perm updated" in mrel
                and "PASS hello/caps/register/unimplemented-fail-closed/stop-denied" in vprobe,
            )

            # ---- PART 4: VTX Resource Metering (on VM-A) ----
            _, vst = A.send_cmd("vtx status")
            _, vbud = A.send_cmd("vtx budget sdk_demo 5000")
            _, vmet = A.send_cmd("vtx meter sdk_demo 120 256 64 128 2 1")
            _, vres = A.send_cmd("vtx resources sdk_demo")
            _, vver = A.send_cmd("vtx verify")
            check(
                "VTX Native Resource Metering (integer budget/meter/resources/verify, live_market=0)",
                "live_market=0" in vst
                and "budget set acct=sdk_demo limit=5000" in vbud
                and "meter acct=sdk_demo cost=" in vmet
                and "resources acct=sdk_demo limit=5000" in vres
                and "cpu=120" in vres
                and "ai=2" in vres
                and "VERIFY OK" in vver,
            )

            ok, sample = A.send_cmd("vtx cpu")
            check("VTX samples caller scheduler ticks directly", ok and
                  "source=scheduler pid=" in sample and "run_ticks=" in sample and
                  "active_cores=1 smp_enabled=0" in sample and "charged=0" in sample)
            ok, probe = A.send_cmd("app launch vtx-test", timeout=60)
            check("VTX CPU counter advances under EL0 workload and rejects foreign target",
                  ok and "PASS caller_cpu_scheduler_ticks" in probe and "foreign_target_denied=1" in probe)
            # ---- PART 5a: Sys Init/Backup/Verify + Micro-Benchmark ----
            _, syi = A.send_cmd("sys init")
            _, syb = A.send_cmd("sys backup")
            _, syv = A.send_cmd("sys verify")
            t_vfs = time.time()
            A.send_cmd("write /data/bench_tmp.txt BENCH_PAYLOAD_2026")
            A.send_cmd("sync")
            metrics["vfs_write_sync_ms"] = int((time.time() - t_vfs) * 1000)
            check(
                "System virtual disk backup & CRC32 verify",
                "initialized" in syi and "snapshot saved OK" in syb and "CRC32 VERIFIED" in syv,
            )
    finally:
        logs["boot1_a"] = A.text() if A else ""
        logs["boot1_b"] = B.text() if B else ""
        if A:
            A.kill()
        if B:
            B.kill()
        relay.close()

    # ================= PART 2b & 5b: Cold Reboot 2 (Reconnect + Flush + AURUM Vault Recovery) =================
    relay2 = FedWireRelay(link_up=True)
    relay2.start()
    A2 = B2 = None
    try:
        A2 = Vm("A2", spawn_vm("2a", disk_a, relay2.pa, "52:54:00:dd:00:01"))
        time.sleep(0.6)
        B2 = Vm("B2", spawn_vm("2b", disk_b, relay2.pb, "52:54:00:dd:00:02"))
        ok_a2 = A2.expect("veltrix> ", 120)
        ok_b2 = B2.expect("veltrix> ", 120)
        check("Cold Reboot 2: VM-A & VM-B recover v_shell", ok_a2 and ok_b2)
        if ok_a2 and ok_b2:
            A2.send_cmd("net cfg 10.9.0.1 10.9.0.254 255.255.255.0")
            B2.send_cmd("net cfg 10.9.0.2 10.9.0.254 255.255.255.0")
            _, st_a2 = A2.send_cmd("aurum status")
            _, st_b2 = B2.send_cmd("aurum status")
            check(
                "Cold Reboot 2: AURUM IV V-Vault encrypted identity/binding/ratchet recovered",
                "init=1 bound=1" in st_a2 and "init=1 bound=1" in st_b2 and "mems=1" in st_a2,
            )
            B2.send_cmd("vmail fed nodes")  # ensure UDP 18777 open
            _, fl2 = A2.send_cmd("vmail fed flush")
            _, fp2 = B2.send_cmd("aurum fed-poll")
            _, bc2 = B2.send_cmd("aurum chats")
            check(
                "Cold Reboot 2: offline queued AURUM Olm msg flushed & decrypted on peer",
                "sealed_sent=1" in fl2 and "FED_POLL_OK|opened=1" in fp2 and AURUM_OFFLINE_SECRET in bc2,
            )
            _, vres2 = A2.send_cmd("vtx resources sdk_demo")
            check("Cold Reboot 2: VTX resource ledger persisted across reboot", "cpu=120" in vres2)
    finally:
        logs["boot2_a"] = A2.text() if A2 else ""
        logs["boot2_b"] = B2.text() if B2 else ""
        if A2:
            A2.kill()
        if B2:
            B2.kill()
        relay2.close()

    # Wire confidentiality audit
    wire_all = bytes(relay.wire_bytes) + bytes(relay2.wire_bytes)
    leaks = [
        s.encode()
        for s in (AURUM_CHAT_SECRET, AURUM_LETTER_SECRET, AURUM_OFFLINE_SECRET)
        if s.encode() in wire_all
    ]
    check(
        "L2 Wire Confidentiality: 0 plaintext AURUM chats/letters on network wire",
        len(wire_all) > 500 and not leaks,
        f"wire_bytes={len(wire_all)}",
    )

    # ================= PART 5c: Multi-Warm-Reboot (3x PSCI `reboot`) + Cold Boot 3 + Sustained Stress =================
    A3 = Vm("A3", spawn_vm("3a", disk_a, None, "52:54:00:dd:00:01"))
    try:
        ok3 = A3.expect("veltrix> ", 120)
        check("Cold Reboot 3: VM-A ready for 3x PSCI warm reboot cycle", ok3)
        if ok3:
            warm_times = []
            for r in range(1, 4):
                t_w = time.time()
                A3.p.stdin.write(b"reboot\n")
                A3.p.stdin.flush()
                ok_r = A3.expect("veltrix> ", 120)
                dt = int((time.time() - t_w) * 1000)
                warm_times.append(dt)
                check(f"Warm PSCI Reboot #{r}/3 clean recovery", ok_r, f"ms={dt}")
                if not ok_r:
                    break
            if warm_times:
                metrics["warm_reboot_avg_ms"] = sum(warm_times) // len(warm_times)

            # Corrupt config & restore from snapshot after 3x warm reboots
            A3.send_cmd("write /data/etc/horizon.conf CORRUPTED_DATA")
            _, sres = A3.send_cmd("sys restore")
            _, hcat = A3.send_cmd("cat /data/etc/horizon.conf")
            _, schk = A3.send_cmd("sys check")
            check(
                "Post-reboot Virtual Disk sys restore & VFSW integrity check",
                "restored OK" in sres and "os=veltrix-0.3.0-horizon" in hcat and "PASSED" in schk,
            )

            # Sustained workload + IPC/spawn RTT measurement across 10 cycles
            t_ipc0 = time.time()
            ipc_ok = True
            for i in range(10):
                ok_c, out_c = A3.send_cmd("uptime")
                if not ok_c or "uptime:" not in out_c:
                    ipc_ok = False
                    break
            metrics["shell_roundtrip_10x_ms"] = int((time.time() - t_ipc0) * 1000)
            _, mem_out = A3.send_cmd("mem")
            _, svc_out = A3.send_cmd("service status")
            _, app_out = A3.send_cmd("app launch calc")
            check(
                "Sustained stability & multi-service sanity after 3x cold + 3x warm reboots",
                ipc_ok
                and "PMM:" in mem_out
                and "active=9" in svc_out
                and "restarts=3 capped=1" in svc_out
                and "veltrix.aurum" in svc_out
                and "veltrix.federation" in svc_out
                and "veltrix.vtx" in svc_out
                and "veltrix.media" in svc_out
                and "faulted=0" in app_out,
            )
    finally:
        logs["boot3_a"] = A3.text()
        A3.kill()

    all_logs = "\n".join(logs.values())
    check(
        "Global Audit: 0 KERNEL PANIC / 0 FATAL across all Horizon E2E boots",
        not any(tok in all_logs for tok in ("[PANIC]", "KERNEL PANIC", "svc_aurum] FATAL", "svc_federation] FATAL")),
    )

    with open(REPORT, "w") as f:
        f.write(f"VELTRIX OS 0.3.0 HORIZON E2E REPORT ({STAMP})\n")
        f.write(f"Metrics: {metrics}\n\n")
        for n, ok, det in results:
            f.write(f"{'PASS' if ok else 'FAIL'} {n}" + (f" ({det})" if det else "") + "\n")
        for k, v in logs.items():
            f.write(f"\n=== {k} ===\n{v}\n")

    passed = sum(1 for _, ok, _ in results if ok)
    failed = len(results) - passed
    print(f"horizon_e2e_pass={passed} horizon_e2e_fail={failed} metrics={metrics} report={REPORT}")
    if failed == 0:
        shutil.rmtree(WORK, ignore_errors=True)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(run_suite())
