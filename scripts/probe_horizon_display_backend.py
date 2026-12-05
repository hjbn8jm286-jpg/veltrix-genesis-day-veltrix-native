#!/usr/bin/env python3
"""Capture the guest framebuffer and report the desktop mode for a QEMU display device."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tempfile
import time

from PIL import Image
from record_horizon_guest import Monitor, ROOT, digest, stop


def probe(args):
    args.output.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="hzn-gop-", dir="/tmp") as temp:
        work = Path(temp).resolve()
        source = args.snapshot or ROOT
        esp = shutil.copytree(source / "esp", work / "esp")
        boot = work / "bootfs.img"
        shutil.copyfile(source / ("bootfs.img" if args.snapshot else "target/disks/bootfs.img"), boot)
        (esp / "EFI/BOOT/display.cfg").write_text(args.mode + "\n")
        width, height = args.mode.split("x")
        device = args.device
        if device != "ramfb":
            device += f",xres={width},yres={height}"
        # Keep the default launcher in the release intact. Substitute only the display
        # hardware in an isolated copy; QEMU settings for disks, CPU and input stay identical.
        launch = work / "start-vos.sh"
        script = (ROOT / "start-vos.sh").read_text()
        token = "-device ramfb"
        if script.count(token) != 1:
            raise RuntimeError("Launcher display argument changed, review the probe")
        root_line = 'ROOT="$(cd "$(dirname "$0")" && pwd)"'
        if script.count(root_line) != 1:
            raise RuntimeError("Launcher root layout changed, review the probe")
        script = script.replace(root_line, 'ROOT="${VELTRIX_PROBE_PROJECT:?}"')
        launch.write_text(script.replace(token, "-device " + device))
        launch.chmod(0o700)
        serial = args.output / "guest.serial"
        addr = work / "qmp"
        env = dict(os.environ, VELTRIX_PROBE_PROJECT=str(ROOT), VELTRIX_ESP=str(esp), VELTRIX_BOOTFS=str(boot),
                   VELTRIX_DATAFS=str(work / "data.img"), VELTRIX_QEMU_WORKDIR=str(work / "runtime"))
        cmd = [str(launch), "--no-gui", "--serial-file", str(serial), "--qmp", str(addr)]
        if args.pci_esp:
            # Some local AArch64 firmware enumerates PCI boot disks only. The same kernel
            # is exposed there as a read-only copy, leaving the OS's normal MMIO disks alone.
            alt = shutil.copytree(esp, work / "pci-esp")
            cmd.extend(["--", "-drive", f"file=fat:{alt},format=raw,if=none,id=pciesp,readonly=on",
                        "-device", "virtio-blk-pci,drive=pciesp,bootindex=1"])
        with (args.output / "emulator.log").open("w") as log:
            proc = subprocess.Popen(cmd, env=env, stdout=log, stderr=subprocess.STDOUT)
            try:
                deadline = time.monotonic() + 45
                while time.monotonic() < deadline:
                    text = serial.read_text(errors="replace") if serial.exists() else ""
                    if "veltrix>" in text and "[gop]" in text:
                        break
                    if proc.poll() is not None:
                        raise RuntimeError("QEMU exited; inspect emulator.log")
                    time.sleep(.2)
                else:
                    raise RuntimeError("Guest startup did not reach the VOS shell")
                time.sleep(1.5)
                with socket.socket(socket.AF_UNIX) as sock:
                    sock.settimeout(5)
                    sock.connect(str(addr))
                    qmp = Monitor(sock)
                    try:
                        ppm = work / "frame.ppm"
                        qmp.call("screendump", {"filename": str(ppm)})
                    finally:
                        qmp.stream.close()
                with Image.open(ppm) as frame:
                    dimensions = "%dx%d" % frame.size
                    frame.save(args.output / "screen.png")
                text = serial.read_text(errors="replace")
                match = re.search(r"\[gop\] res=(\d+x\d+)", text)
                desktop = match.group(1) if match and "veltrix.wm registered" in text else None
                if desktop is not None and desktop != dimensions:
                    raise RuntimeError("Framebuffer differs from the configured desktop size")
                report = {
                    "device": device, "requested": args.mode, "desktop": desktop,
                    "qemu_surface": dimensions, "requested_desktop_observed": desktop == args.mode,
                    "bootfs_sha256": digest(boot), "kernel_sha256": digest(esp / "EFI/BOOT/BOOTAA64.EFI"),
                    "display_log": [line for line in text.splitlines() if "[gop]" in line],
                }
                (args.output / "result.json").write_text(json.dumps(report, indent=2) + "\n")
                print(json.dumps(report))
            finally:
                stop(proc)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("device", choices=["ramfb", "bochs-display", "virtio-gpu-pci"])
    p.add_argument("mode", choices=["1280x720", "1920x1080"])
    p.add_argument("output", type=Path)
    p.add_argument("--pci-esp", action="store_true")
    p.add_argument("--snapshot", type=Path, help="Directory with esp/ and bootfs.img")
    args = p.parse_args()
    args.output = args.output.resolve()
    probe(args)
