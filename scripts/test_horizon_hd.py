"""Start the staged kernel with a private data disk and verify the actual guest output."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

from PIL import Image

args = argparse.ArgumentParser()
args.add_argument("snapshot", type=Path)
args.add_argument("mode", choices=["default", "9999x9999", "1280x720", "1920x1080"])
args.add_argument("output", type=Path)
cfg = args.parse_args()
root = Path(__file__).resolve().parents[1]
snapshot, out = cfg.snapshot.resolve(), cfg.output.resolve()
sys.path.insert(0, str(root / "scripts"))
from record_horizon_guest import Monitor, stop

out.mkdir(exist_ok=False, parents=True)
native = cfg.mode in {"1280x720", "1920x1080"}
expected = cfg.mode if native else "1024x768"
with tempfile.TemporaryDirectory(dir="/tmp", prefix="horizon-hd-verify-") as tmp:
    tmp = Path(tmp).resolve()
    esp = shutil.copytree(snapshot / "esp", tmp / "esp")
    config = esp / "EFI/BOOT/display.cfg"
    if cfg.mode == "default":
        config.unlink(missing_ok=True)
    elif not native:
        config.write_text(cfg.mode + "\n")
    serial = out / "guest.serial"
    sockpath = tmp / "qmp"
    boot = snapshot / "bootfs.img"
    env = dict(os.environ, VELTRIX_ESP=str(esp), VELTRIX_DATAFS=str(tmp / "data.img"),
               VELTRIX_BOOTFS=str(boot), VELTRIX_QEMU_WORKDIR=str(tmp / "fw"))
    with (out / "qemu.log").open("w") as log:
        display_args = ["--resolution", cfg.mode] if native else []
        proc = subprocess.Popen([str(snapshot / "Start HORIZON.command"), *display_args, "--no-gui", "--serial-file", str(serial),
                                 "--qmp", str(sockpath)], env=env, stdout=log, stderr=subprocess.STDOUT)
        try:
            end = time.monotonic() + 50
            while not serial.exists() or b"veltrix.wm registered" not in serial.read_bytes():
                if time.monotonic() > end or proc.poll() is not None:
                    raise RuntimeError("No native desktop")
                time.sleep(.2)
            text = serial.read_text(errors="replace")
            selected = re.search(r"\[gop\] res=(\d+x\d+) stride=(\d+).* size=(\d+)", text)
            assert selected and selected[1] == expected
            assert ("[ramfb] native scanout configured" in text) == native
            w, h = map(int, expected.split("x"))
            assert int(selected[2]) == w and int(selected[3]) == w * h * 4
            with socket.socket(socket.AF_UNIX) as sock:
                sock.settimeout(5)
                sock.connect(str(sockpath))
                mon = Monitor(sock)
                try:
                    def snap(name):
                        time.sleep(.9)
                        ppm = tmp / "frame.ppm"
                        mon.call("screendump", {"filename": str(ppm)})
                        with Image.open(ppm) as shot:
                            assert shot.size == (w,h)
                            shot.save(out / (name + ".png"))
                    snap("desktop")
                    mon.click(round((w / 2 - 48) * 1024 / w), round((h - 29) * 768 / h))
                    time.sleep(.8)
                    snap("vmail")
                    a = Image.open(out / "desktop.png").convert("RGB")
                    b = Image.open(out / "vmail.png").convert("RGB")
                    pane = (199, 169, 915, 590)
                    changes = sum(x != y for x, y in zip(a.crop(pane).getdata(), b.crop(pane).getdata()))
                    assert changes > 100000, f"Expected client window to paint; {changes} pixels changed"
                finally:
                    mon.stream.close()
            result = dict(requested=cfg.mode, actual=expected, native_ramfb=native,
                          stride=int(selected[2]), bytes=int(selected[3]), changed_client_pixels=changes,
                          kernel_sha256=hashlib.sha256((esp / "EFI/BOOT/BOOTAA64.EFI").read_bytes()).hexdigest(),
                          bootfs_sha256=hashlib.sha256(boot.read_bytes()).hexdigest())
            (out / "result.json").write_text(json.dumps(result, indent=2) + "\n")
            print(result)
        finally:
            stop(proc)
