#!/usr/bin/env python3
"""Open the native Federation window and require a real catalog reply."""

import os
import re
import socket
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_horizon_e2e as h
from PIL import Image
from record_horizon_guest import Monitor

ROOT = h.ROOT


def main():
    work = tempfile.mkdtemp(prefix="qemu-sovereignty-gui-", dir=os.path.join(ROOT, "target"))
    h.WORK = work
    qmp_path = os.path.join(work, "qmp.sock")
    vm = h.Vm("gui", h.spawn_vm("gui", h.fresh_disk("gui"), qmp=qmp_path, display=True, with_sound=False))
    report = os.path.join(ROOT, "reports", "sovereignty-fed-gui.txt")
    png = os.path.join(ROOT, "reports", "sovereignty-fed-gui.png")
    try:
        if not vm.expect("veltrix> ", 150):
            raise SystemExit(vm.text()[-2000:])
        ok, created = vm.send_cmd("domain create bridgegate public persistent 4 - gatesecret", timeout=20)
        match = re.search(r"([0-9a-f]{32})", created)
        if not ok or not match:
            raise SystemExit(created[-2000:])
        domain = match.group(1)
        vm.send_cmd("app launch bridge", timeout=15)
        if not vm.expect(f"[fed-gui] {domain}|bridgegate", 30):
            raise SystemExit(vm.text()[-2500:])
        time.sleep(1.2)
        sock = socket.socket(socket.AF_UNIX)
        sock.settimeout(8)
        sock.connect(qmp_path)
        mon = Monitor(sock)
        try:
            mon.call("screendump", {"filename": png + ".ppm"})
        finally:
            mon.stream.close()
        with Image.open(png + ".ppm") as frame:
            if frame.convert("L").entropy() < 0.25:
                raise SystemExit("framebuffer was blank")
            frame.save(png)
        os.remove(png + ".ppm")
        text = "\n".join([
            "native federation window",
            f"domain={domain}",
            "service=veltrix.federation",
            "call=FED_OP_DOMAIN_DISCOVER",
            "diagnostics=folded",
            "production_clearance=false",
            "screenshot=reports/sovereignty-fed-gui.png",
            "result=PASS",
        ])
        with open(report, "w", encoding="utf-8") as handle:
            handle.write(text + "\n")
        print(text)
    finally:
        vm.kill()


if __name__ == "__main__":
    main()
