#!/usr/bin/env python3
"""Boot a separate image and check the EL0 Prisma program.

Does not open the Puritas soak disks.
"""
import os
import shutil
import struct
import sys
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import test_horizon_e2e as h

ROOT = os.path.dirname(HERE)
h.ROOT = ROOT
h.BOOTFS = os.path.join(ROOT, "target", "disks", "bootfs.img")
h.ESP_SRC = os.path.join(ROOT, "esp")
h.WORK = os.path.join(ROOT, "target", "prisma-guest")
os.makedirs(h.WORK, exist_ok=True)
PURITAS_ESP = os.path.expanduser("~/Veltrix-Puritas/Veltrix-Native/esp")


def inspect_disk(image):
    files = {}
    with open(image, "rb") as handle:
        sb = handle.read(512)
        if sb[:8] != b"VFSWVELT":
            raise SystemExit("data image has no VFSW header")
        capacity, = struct.unpack_from("<I", sb, 12)
        handle.seek(1024)
        table = handle.read(capacity * 64)
        for offset in range(0, len(table), 64):
            row = table[offset:offset + 64]
            if not row[0]:
                continue
            name = row[8:44].split(b"\0")[0].decode()
            size, sector, _, crc = struct.unpack_from("<4I", row, 44)
            handle.seek(sector * 512)
            data = handle.read(size)
            if len(data) != size or zlib.crc32(data) != crc:
                raise SystemExit(f"bad crc for {name}")
            files[name] = data
    return files


def insert_file(image, name, data):
    with open(image, "r+b") as handle:
        sb = handle.read(512)
        capacity, = struct.unpack_from("<I", sb, 12)
        if capacity != 128:
            raise SystemExit(f"unexpected inode cap {capacity}")
        bitmap_at = 18 * 512
        blocks = 32
        handle.seek(bitmap_at)
        bitmap = bytearray(handle.read(8 * 512))

        def used(sector):
            return (bitmap[sector // 8] >> (sector % 8)) & 1

        need = max(1, (len(data) + 511) // 512)
        run = 0
        start = blocks
        found = None
        for sector in range(blocks, len(bitmap) * 8):
            if not used(sector):
                if run == 0:
                    start = sector
                run += 1
                if run == need:
                    found = start
                    break
            else:
                run = 0
        if found is None:
            raise SystemExit("no free sectors")
        for sector in range(found, found + need):
            bitmap[sector // 8] |= 1 << (sector % 8)
        handle.seek(found * 512)
        handle.write(data)
        if len(data) % 512:
            handle.write(b"\0" * (512 - (len(data) % 512)))
        placed = False
        raw = name.encode()
        if len(raw) > 35:
            raise SystemExit("name too long")
        for sector in range(2, 18):
            handle.seek(sector * 512)
            table = bytearray(handle.read(512))
            for slot in range(8):
                off = slot * 64
                if table[off] != 0:
                    continue
                table[off] = 1
                struct.pack_into("<I", table, off + 4, 1)
                table[off + 8:off + 8 + len(raw)] = raw
                struct.pack_into("<IIII", table, off + 44, len(data), found, need, zlib.crc32(data) & 0xFFFFFFFF)
                handle.seek(sector * 512)
                handle.write(table)
                placed = True
                break
            if placed:
                break
        if not placed:
            raise SystemExit("no free inode")
        handle.seek(bitmap_at)
        handle.write(bitmap)


def main():
    if not os.path.exists(os.path.join(h.ESP_SRC, "EFI", "BOOT", "BOOTAA64.EFI")):
        shutil.copytree(PURITAS_ESP, h.ESP_SRC)
    disk = h.fresh_disk("prisma-guest")
    vm = h.Vm("prisma", h.spawn_vm("prisma-guest", disk, with_sound=False, mac="52:54:00:dd:00:21"))
    try:
        if not vm.expect("veltrix> ", timeout=120):
            print(vm.text())
            return 1
        ok, out = vm.send_cmd("app launch /bin/u_prisma", timeout=180)
        print(out)
        if not ok or "[prisma] OK" not in out:
            print("FAIL first launch")
            return 1
        vm.p.stdin.write(b"reboot\n")
        vm.p.stdin.flush()
        if not vm.expect("veltrix> ", timeout=120):
            print(vm.text())
            print("FAIL reboot prompt")
            return 1
        ok, out = vm.send_cmd("app launch /bin/u_prisma", timeout=180)
        print(out)
        if not ok or "[prisma] OK" not in out:
            print("FAIL reread after reboot")
            return 1
    finally:
        vm.kill()
    files = inspect_disk(disk)
    blob = files.get("prisma.prsm")
    if blob is None:
        print("names", sorted(files))
        print("FAIL missing container")
        return 1
    out_path = os.path.join(h.WORK, "prisma.prsm")
    with open(out_path, "wb") as handle:
        handle.write(blob)
    print(f"WROTE {out_path} bytes={len(blob)}")
    import subprocess
    host = os.path.expanduser("~/Veltrix-Universalis/target/debug/prisma")
    note = os.path.join(h.WORK, "host.txt")
    with open(note, "wb") as handle:
        handle.write(b"from-host")
    test_path = os.path.join(h.WORK, "host-test.prsm")
    deploy_path = os.path.join(h.WORK, "host-deploy.prsm")
    subprocess.check_call([host, "create", "--out", test_path, "--password", "host-test-pw", "--kdf", "test-only"])
    subprocess.check_call([host, "import", "--container", test_path, "--password", "host-test-pw", "--allow-test-kdf", "--partition", "public", "--input", note])
    subprocess.check_call([host, "create", "--out", deploy_path, "--password", "host-deploy-pw", "--kdf", "deploy"])
    subprocess.check_call([host, "import", "--container", deploy_path, "--password", "host-deploy-pw", "--partition", "public", "--input", note])
    denied = subprocess.run([host, "read-name", "--container", out_path, "--password", "guest-prisma-pw", "--partition", "private", "--name", "private.txt", "--output", os.path.join(h.WORK, "nope.txt")], capture_output=True)
    if denied.returncode == 0:
        print("FAIL test container opened without --allow-test-kdf")
        return 1
    allowed = subprocess.run([host, "read-name", "--container", out_path, "--password", "guest-prisma-pw", "--allow-test-kdf", "--partition", "private", "--name", "private.txt", "--output", os.path.join(h.WORK, "priv.txt")])
    if allowed.returncode != 0 or open(os.path.join(h.WORK, "priv.txt"), "rb").read() != b"private-fact":
        print("FAIL host read of guest container")
        return 1
    insert_file(disk, "host-test.prsm", open(test_path, "rb").read())
    insert_file(disk, "host-deploy.prsm", open(deploy_path, "rb").read())
    vm = h.Vm("prisma2", h.spawn_vm("prisma-guest-2", disk, with_sound=False, mac="52:54:00:dd:00:22"))
    try:
        if not vm.expect("veltrix> ", timeout=120):
            print(vm.text())
            return 1
        ok, out = vm.send_cmd("app launch /bin/u_prisma", timeout=180)
        print(out)
        if not ok or "[prisma] host-test-ok" not in out or "[prisma] deploy-rejected" not in out or "[prisma] OK" not in out:
            print("FAIL host-to-guest")
            return 1
    finally:
        vm.kill()
    print("PRISMA_INTEROP_OK")
    return 0


if __name__ == "__main__":
    sys.exit(main() or 0)
