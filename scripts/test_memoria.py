#!/usr/bin/env python3
"""Anonymous memory and KDF 2 on a disk that is not the Puritas soak disk."""
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import test_horizon_e2e as h
import test_prisma_guest as g

ROOT = os.path.dirname(HERE)
h.ROOT = ROOT
h.BOOTFS = os.path.join(ROOT, "target", "disks", "bootfs.img")
h.ESP_SRC = os.path.join(ROOT, "esp")
h.WORK = os.path.join(ROOT, "target", "memoria")
os.makedirs(h.WORK, exist_ok=True)
HOST = os.path.expanduser("~/Veltrix-Universalis/target/debug/prisma")


def free_kib(text):
    found = re.findall(r"free=(\d+) KiB", text)
    if not found:
        raise SystemExit("no free counter:\n" + text[-400:])
    return int(found[-1])


def boot(tag, disk):
    vm = h.Vm(tag, h.spawn_vm(tag, disk, with_sound=False, mac="52:54:00:dd:00:31"))
    if not vm.expect("veltrix> ", timeout=120):
        print(vm.text())
        vm.kill()
        raise SystemExit("boot failed")
    return vm


def main():
    disk = h.fresh_disk("memoria")
    vm = boot("memoria", disk)
    try:
        ok, before = vm.send_cmd("mem", timeout=20)
        print(before)
        if not ok:
            return 1
        base = free_kib(before)
        ok, out = vm.send_cmd("app launch /bin/u_memoria", timeout=60)
        print(out)
        if not ok or "[memoria] OK" not in out:
            print("FAIL memoria")
            return 1
        ok, second = vm.send_cmd("app launch /bin/u_memoria", timeout=60)
        print(second)
        if not ok or "[memoria] OK" not in second:
            print("FAIL second process")
            return 1
        ok, stale = vm.send_cmd("app launch /bin/u_memoria_stale", timeout=20)
        print(stale)
        if not ok or "faulted=1" not in stale or "BREACH" in stale:
            print("FAIL stale access")
            return 1
        ok, foreign = vm.send_cmd("app launch /bin/u_memoria_foreign", timeout=20)
        print(foreign)
        if not ok or "faulted=1" not in foreign or "BREACH" in foreign:
            print("FAIL foreign access")
            return 1
        ok, after = vm.send_cmd("mem", timeout=20)
        print(after)
        now = free_kib(after)
        if abs(base - now) > 64:
            print(f"FAIL reclaim {base} -> {now}")
            return 1
        ok, hello = vm.send_cmd("app launch /bin/u_ext_hello", timeout=20)
        if not ok or "[ext:hello]" not in hello:
            print("FAIL hello")
            return 1
        ok, created = vm.send_cmd("app launch /bin/u_prisma", timeout=180)
        print(created)
        if not ok or "[prisma] kdf2-ok" not in created or "[vid] pop-ok" not in created or "[prisma] OK" not in created:
            print("FAIL guest kdf2 create")
            return 1
        vm.p.stdin.write(b"reboot\n")
        vm.p.stdin.flush()
        if not vm.expect("veltrix> ", timeout=120):
            print("FAIL reboot")
            return 1
        ok, again = vm.send_cmd("app launch /bin/u_prisma", timeout=180)
        print(again)
        if not ok or "[prisma] kdf2-ok" not in again:
            print("FAIL reboot unlock")
            return 1
    finally:
        vm.kill()

    files = g.inspect_disk(disk)
    blob = files.get("guest-kdf2.prsm")
    if blob is None:
        print(sorted(files))
        print("FAIL missing guest container")
        return 1
    guest_path = os.path.join(h.WORK, "guest-kdf2.prsm")
    auth_blob = files.get("guest-kdf2.prsm.auth")
    if auth_blob is None:
        print("FAIL missing guest auth record")
        return 1
    with open(guest_path, "wb") as handle:
        handle.write(blob)
    with open(guest_path + ".auth", "wb") as handle:
        handle.write(auth_blob)
    denied = subprocess.run(
        [HOST, "read-name", "--container", guest_path, "--password", "wrong", "--partition", "private", "--name", "private.txt", "--output", os.path.join(h.WORK, "bad.txt")],
        capture_output=True,
    )
    if denied.returncode == 0:
        print("FAIL wrong password accepted")
        return 1
    out = os.path.join(h.WORK, "secret.txt")
    subprocess.check_call(
        [HOST, "read-name", "--container", guest_path, "--password", "kdf2-guest", "--partition", "private", "--name", "private.txt", "--output", out]
    )
    if open(out, "rb").read() != b"kdf2-secret":
        print("FAIL host unlock")
        return 1
    tampered = bytearray(blob)
    tampered[len(tampered) // 2] ^= 0x5A
    bad = os.path.join(h.WORK, "tampered.prsm")
    with open(bad, "wb") as handle:
        handle.write(tampered)
    if subprocess.run([HOST, "verify", "--container", bad, "--password", "kdf2-guest"]).returncode == 0:
        print("FAIL tamper accepted")
        return 1

    note = os.path.join(h.WORK, "host.txt")
    with open(note, "wb") as handle:
        handle.write(b"from-host-kdf2")
    host_path = os.path.join(h.WORK, "host-kdf2.prsm")
    for stale in (host_path, host_path + ".auth"):
        if os.path.exists(stale):
            os.remove(stale)
    subprocess.check_call([HOST, "create", "--out", host_path, "--password", "host-kdf2-pw", "--kdf", "deploy"])
    subprocess.check_call([HOST, "import", "--container", host_path, "--password", "host-kdf2-pw", "--partition", "private", "--input", note])
    g.insert_file(disk, "host-kdf2.prsm", open(host_path, "rb").read())
    g.insert_file(disk, "host-kdf2.prsm.auth", open(host_path + ".auth", "rb").read())
    vm = boot("memoria-host", disk)
    try:
        ok, out = vm.send_cmd("app launch /bin/u_prisma", timeout=180)
        print(out)
        if not ok or "[prisma] host-kdf2-ok" not in out or "[prisma] kdf2-ok" not in out:
            print("FAIL host kdf2 on guest")
            return 1
    finally:
        vm.kill()
    print("MEMORIA_OK")
    return 0


if __name__ == "__main__":
    sys.exit(main() or 0)
