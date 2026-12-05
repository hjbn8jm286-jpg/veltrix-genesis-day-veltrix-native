#!/usr/bin/env python3
"""Single-VM domain boundary check on a real QEMU boot.

Proves a second EL0 process can create a private child, the parent shell cannot
read that secret, an outsider cannot discover the child, and the same data disk
still enforces the boundary after reboot.
"""

import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
QEMU = os.path.expanduser("~/Veltrix-Native-tools/cellar/qemu/11.1.3/bin/qemu-system-aarch64")
FW = os.path.expanduser("~/Veltrix-Native-tools/cellar/qemu/11.1.3/share/qemu/edk2-aarch64-code.fd")
VARS = os.path.expanduser("~/Veltrix-Native-tools/cellar/qemu/11.1.3/share/qemu/edk2-arm-vars.fd")
ESP_SRC = os.path.join(ROOT, "esp")
BOOTFS = os.path.join(ROOT, "target", "disks", "bootfs.img")
WORK = os.path.join(ROOT, "target", "sovereignty-domain")
os.makedirs(WORK, exist_ok=True)


class Vm:
    def __init__(self):
        self.chunks = []
        self.cond = threading.Condition()
        self.stop = threading.Event()
        self.proc = None

    def start(self, data_img, tag):
        vars_fd = os.path.join(WORK, f"vars-{tag}.fd")
        esp = os.path.join(WORK, f"esp-{tag}")
        shutil.copy(VARS, vars_fd)
        shutil.rmtree(esp, ignore_errors=True)
        shutil.copytree(ESP_SRC, esp)
        cmd = [
            QEMU, "-machine", "virt,gic-version=3", "-accel", "hvf", "-cpu", "host",
            "-m", "512M", "-smp", "2", "-nographic", "-serial", "stdio", "-monitor", "none",
            "-global", "virtio-mmio.force-legacy=false",
            "-drive", f"if=pflash,format=raw,readonly=on,file={FW}",
            "-drive", f"if=pflash,format=raw,file={vars_fd}",
            "-drive", f"format=raw,file=fat:rw:{esp}",
            "-drive", f"if=none,id=bootblk,format=raw,readonly=on,file={BOOTFS}",
            "-device", "virtio-blk-device,drive=bootblk",
            "-drive", f"if=none,id=datablk,format=raw,file={data_img}",
            "-device", "virtio-blk-device,drive=datablk",
            "-object", "rng-random,filename=/dev/urandom,id=rng0",
            "-device", "virtio-rng-device,rng=rng0",
            "-netdev", "user,id=n0",
            "-device", "virtio-net-device,netdev=n0,mac=52:54:00:dd:00:21",
            "-audiodev", "none,id=snd0",
            "-device", "virtio-sound-device,audiodev=snd0",
        ]
        self.proc = subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0
        )
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        while not self.stop.is_set():
            chunk = self.proc.stdout.read(256)
            if not chunk:
                break
            with self.cond:
                self.chunks.append(chunk)
                self.cond.notify_all()

    def text_from(self, start):
        with self.cond:
            return b"".join(self.chunks)[start:].decode("utf-8", "replace")

    def expect(self, token, timeout):
        start = 0
        with self.cond:
            start = sum(len(c) for c in self.chunks)
        deadline = time.time() + timeout
        while time.time() < deadline:
            if token in self.text_from(start):
                return True
            with self.cond:
                self.cond.wait(0.2)
        return False

    def send(self, line, token="veltrix> ", timeout=25):
        start = 0
        with self.cond:
            start = sum(len(c) for c in self.chunks)
        self.proc.stdin.write((line + "\n").encode())
        self.proc.stdin.flush()
        deadline = time.time() + timeout
        while time.time() < deadline:
            if token in self.text_from(start):
                return self.text_from(start)
            with self.cond:
                self.cond.wait(0.2)
        return self.text_from(start)

    def kill(self):
        self.stop.set()
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()


def fail(msg, text=""):
    print("FAIL:", msg)
    if text:
        print(text[-2000:])
    sys.exit(1)


def main():
    data = os.path.join(WORK, "data-domain.img")
    if os.path.exists(data):
        os.remove(data)
    with open(data, "wb") as f:
        f.truncate(512 * 32768)
    vm = Vm()
    vm.start(data, "boot1")
    if not vm.expect("veltrix> ", 150):
        fail("first shell prompt missing", vm.text_from(0))
    created = vm.send(
        "domain create public-root public persistent 100 - root-secret"
    )
    match = re.search(r"OK\|([0-9a-f]{32})", created)
    if not match:
        fail("public root was not created", created)
    root = match.group(1)
    member = vm.send(f"domain member {root} u_domain_child")
    if "MEMBER" not in member:
        fail("child principal was not admitted", member)
    child = vm.send(f"domain child {root}", timeout=40)
    if "CHILD_OK" not in child or "exit=0" not in child:
        fail("private child process failed", child)
    listed = vm.send(f"domain children {root}")
    ids = re.findall(r"[0-9a-f]{32}", listed)
    child_id = next((item for item in ids if item != root), None)
    if not child_id:
        fail("parent could not list the child id", listed)
    denied = vm.send(f"domain read {child_id}")
    if "permission denied" not in denied:
        fail("parent read the private child secret", denied)
    hidden = vm.send(f"domain outsider {child_id}", timeout=40)
    if "OUTSIDER_HIDDEN" not in hidden or "exit=0" not in hidden:
        fail("outsider discovered the private child", hidden)
    vm.send("reboot", token="[power] VFS synced", timeout=20)
    if not vm.expect("veltrix> ", 150):
        fail("shell did not return after reboot", vm.text_from(0))
    again = vm.send(f"domain discover {root}")
    if "public-root" not in again:
        fail("public root did not survive reboot", again)
    still = vm.send(f"domain read {child_id}")
    if "permission denied" not in still:
        fail("private boundary did not survive reboot", still)
    vm.kill()
    report = os.path.join(ROOT, "reports", "sovereignty-domain-qemu.txt")
    os.makedirs(os.path.dirname(report), exist_ok=True)
    with open(report, "w", encoding="utf-8") as f:
        f.write(
            "QEMU single-VM domain proof\n"
            f"public_root={root}\n"
            f"private_child={child_id}\n"
            "parent_read=permission denied\n"
            "outsider=OUTSIDER_HIDDEN\n"
            "reboot=public root visible, private read still denied\n"
        )
    print(f"PASS root={root} child={child_id}")


if __name__ == "__main__":
    main()
