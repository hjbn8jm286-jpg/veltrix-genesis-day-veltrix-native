#!/usr/bin/env python3
"""Boot the persona runtime twice on its own disk."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import test_horizon_e2e as h

ROOT = os.path.dirname(HERE)
h.ROOT = ROOT
h.BOOTFS = os.path.join(ROOT, "target", "disks", "bootfs.img")
h.ESP_SRC = os.path.join(ROOT, "esp")
h.WORK = os.path.join(ROOT, "target", "persona")
os.makedirs(h.WORK, exist_ok=True)


def boot(tag, disk):
    vm = h.Vm(tag, h.spawn_vm(tag, disk, with_sound=False, mac="52:54:00:dd:00:41"))
    if not vm.expect("veltrix> ", timeout=120):
        print(vm.text()[-800:])
        vm.kill()
        raise SystemExit("boot failed")
    return vm


def main():
    disk = h.fresh_disk("persona")
    vm = boot("persona", disk)
    try:
        ok, out = vm.send_cmd("app launch /bin/u_persona", timeout=120)
        print(out)
        if not ok or "[persona] loop-ok" not in out or "[persona] OK" not in out:
            print("FAIL loop")
            return 1
        vm.p.stdin.write(b"reboot\n")
        vm.p.stdin.flush()
        if not vm.expect("veltrix> ", timeout=120):
            print("FAIL reboot")
            return 1
        ok, again = vm.send_cmd("app launch /bin/u_persona", timeout=60)
        print(again)
        if not ok or "[persona] resume-ok" not in again:
            print("FAIL resume")
            return 1
    finally:
        vm.kill()
    print("PERSONA_OK")
    return 0


if __name__ == "__main__":
    sys.exit(main() or 0)
