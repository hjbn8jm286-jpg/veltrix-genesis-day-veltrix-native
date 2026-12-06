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
    return 0


if __name__ == "__main__":
    sys.exit(main() or 0)
