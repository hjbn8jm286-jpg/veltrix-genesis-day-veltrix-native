#!/usr/bin/env python3
"""Measure a real V-Mail window before/after native title-bar dragging and maximize/restore."""
import argparse
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from PIL import Image

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from record_horizon_guest import Monitor, digest, stop


def focused_bounds(frame):
    # The native dark theme paints the focused window's blue upper border three
    # pixels deep. Read its extent and both side borders directly from the pixels.
    pixels = frame.load()
    blue = (93, 164, 255)
    for y in range(34, 400):
        row = frame.crop((0, y, frame.width, y + 1)).tobytes()
        ix = row.find(bytes(blue) * 430)
        if ix < 0 or ix % 3:
            continue
        x = ix // 3
        end = x
        while end < frame.width and pixels[end, y] == blue:
            end += 1
        left, right = x - 2, end + 1
        if pixels[left, y + 9] != blue or pixels[right, y + 9] != blue:
            continue
        bottom = y + 9
        while bottom < frame.height and pixels[left, bottom] == blue:
            bottom += 1
        return [left, y, right - left + 1, bottom + 2 - y]
    raise RuntimeError("Cannot locate focused client border")


def run(snapshot, out):
    if out.exists() and any(out.iterdir()):
        raise RuntimeError("Use an empty output directory")
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="hzn-window-", dir="/tmp") as tmp:
        tmp = Path(tmp).resolve()
        esp = shutil.copytree(snapshot / "esp", tmp / "esp")
        boot = tmp / "bootfs.img"
        shutil.copyfile(snapshot / "bootfs.img", boot)
        (esp / "EFI/BOOT/display.cfg").write_text("1024x768\n")
        serial = out / "guest.serial"
        qmp = tmp / "qmp"
        env = dict(os.environ, VELTRIX_BOOTFS=str(boot), VELTRIX_ESP=str(esp),
                   VELTRIX_DATAFS=str(tmp / "data.img"), VELTRIX_QEMU_WORKDIR=str(tmp / "runtime"))
        with (out / "emulator.log").open("w") as log:
            proc = subprocess.Popen([str(ROOT / "start-vos.sh"), "--no-gui", "--serial-file",
                                     str(serial), "--qmp", str(qmp)], env=env, stdout=log, stderr=subprocess.STDOUT)
            try:
                deadline = time.monotonic() + 45
                while not serial.exists() or b"veltrix.wm registered" not in serial.read_bytes():
                    if proc.poll() is not None or time.monotonic() > deadline:
                        raise RuntimeError("Guest window manager did not start")
                    time.sleep(.2)
                with socket.socket(socket.AF_UNIX) as sock:
                    sock.settimeout(5)
                    sock.connect(str(qmp))
                    mon = Monitor(sock)
                    def move(x, y):
                        mon.call("input-send-event", {"events": [
                            {"type":"abs", "data":{"axis":axis, "value":round(value * 32767 / size)}}
                            for axis, value, size in (("x", x, 1024), ("y", y, 768))]})
                        time.sleep(.18)
                    def press(down):
                        mon.call("input-send-event", {"events":[{"type":"btn", "data":{"button":"left", "down":down}}]})
                        time.sleep(.18)
                    def capture(name):
                        time.sleep(.7)
                        ppm = tmp / "screen.ppm"
                        mon.call("screendump", {"filename":str(ppm)})
                        with Image.open(ppm) as src:
                            image = src.convert("RGB")
                        image.save(out / (name + ".png"))
                        if image.size != (1024, 768):
                            raise RuntimeError("Unexpected screen size")
                        return focused_bounds(image)
                    try:
                        time.sleep(.6)
                        mon.click(464, 738)
                        time.sleep(1.2)
                        before = capture("opened")
                        x, y, w, h = before
                        move(x + 110, y + 13)
                        press(True)
                        for dx, dy in [(-20, 8), (-45, 18), (-80, 34)]:
                            move(x + 110 + dx, y + 13 + dy)
                        press(False)
                        moved = capture("dragged")
                        if moved[2:] != [w,h] or abs(moved[0] - x + 80) > 2 or abs(moved[1] - y - 34) > 2:
                            raise RuntimeError(f"Drag changed geometry unexpectedly: {before} -> {moved}")
                        mx, my, mw, mh = moved
                        mon.click(mx + mw - 39, my + 13)
                        full = capture("maximized")
                        if full[:3] != [4,36,1016] or full[3] < mh + 80:
                            raise RuntimeError(f"Maximized bounds were {full}")
                        mon.click(full[0] + full[2] - 39, full[1] + 13)
                        restored = capture("restored")
                        if restored != moved:
                            raise RuntimeError(f"Restore failed: {moved} -> {restored}")
                        result = dict(passed=True, client="V-Mail", geometry_units="guest pixels (x, y, width, height)",
                                      opened=before, dragged=moved, maximized=full, restored=restored,
                                      kernel_sha256=digest(esp / "EFI/BOOT/BOOTAA64.EFI"), bootfs_sha256=digest(boot))
                        (out / "result.json").write_text(json.dumps(result, indent=2) + "\n")
                        print(json.dumps(result))
                    finally:
                        mon.stream.close()
            finally:
                stop(proc)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("snapshot", type=Path, help="Folder containing esp/ and bootfs.img")
    ap.add_argument("output", type=Path)
    opt = ap.parse_args()
    run(opt.snapshot.resolve(), opt.output.resolve())
