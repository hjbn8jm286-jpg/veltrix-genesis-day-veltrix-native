"""Boot the native desktop at different requested firmware modes and verify the real frame."""
import argparse
import hashlib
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
from record_horizon_guest import Monitor, stop

ROOT = Path(__file__).resolve().parents[1]


def verify_mode(snapshot, output, requested, fallback=False):
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="hzn-display-") as temp:
        work = Path(temp)
        esp = shutil.copytree(snapshot / "esp", work / "esp")
        (esp / "EFI/BOOT/display.cfg").write_text(requested + "\n")
        serial = work / "serial.log"
        address = work / "monitor"
        env = dict(os.environ, VELTRIX_ESP=str(esp), VELTRIX_BOOTFS=str(snapshot / "bootfs.img"),
                   VELTRIX_DATAFS=str(work / "data.img"), VELTRIX_QEMU_WORKDIR=str(work / "runtime"))
        with (output / (requested + ".log")).open("w") as log:
            proc = subprocess.Popen([str(ROOT / "start-vos.sh"), "--no-gui", "--serial-file", str(serial),
                                     "--qmp", str(address)], env=env, stdout=log, stderr=subprocess.STDOUT)
            try:
                deadline = time.monotonic() + 50
                while time.monotonic() < deadline:
                    text = serial.read_text(errors="replace") if serial.exists() else ""
                    if "veltrix>" in text and "[v_desktop]" in text:
                        break
                    if proc.poll() is not None:
                        raise RuntimeError("QEMU exited during startup")
                    time.sleep(.1)
                else:
                    raise TimeoutError("Native desktop startup timed out")
                match = re.search(r"\[gop\] res=(\d+)x(\d+)", text)
                if not match or "[v_desktop] FATAL" in text:
                    raise RuntimeError("No guest framebuffer")
                (output / (requested + ".serial")).write_text(text)
                mode = "x".join(match.groups())
                if fallback != ("preferred mode unavailable" in text) or (not fallback and mode != requested):
                    raise RuntimeError(f"Requested {requested}, firmware picked {mode}, fallback={fallback}")
                with socket.socket(socket.AF_UNIX) as sock:
                    sock.settimeout(5)
                    sock.connect(str(address))
                    qmp = Monitor(sock)
                    try:
                        ppm = work / "screen.ppm"
                        qmp.call("screendump", {"filename": str(ppm)})
                    finally:
                        qmp.stream.close()
                with Image.open(ppm) as frame:
                    if frame.size != tuple(map(int, match.groups())) or frame.convert("L").entropy() < 0.25:
                        raise RuntimeError("Framebuffer dimensions or painted output differ")
                    frame.save(output / (requested + ".png"))
                return {"requested": requested, "observed": mode, "fallback": fallback}
            finally:
                stop(proc)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--modes", nargs="+", default=["800x600", "1024x768"])
    args = parser.parse_args()
    if not all(re.fullmatch(r"[1-9][0-9]{1,4}x[1-9][0-9]{1,4}", m) for m in args.modes):
        parser.error("Use WIDTHxHEIGHT")
    args.output.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory() as snap:
        root = Path(snap)
        shutil.copytree(ROOT / "esp", root / "esp")
        shutil.copyfile(ROOT / "target/disks/bootfs.img", root / "bootfs.img")
        results = [verify_mode(root, args.output, mode) for mode in args.modes]
        results.append(verify_mode(root, args.output, "9999x9999", fallback=True))
        metadata = {"modes": results, "inputs": {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                    for p in (root / "bootfs.img", root / "esp/EFI/BOOT/BOOTAA64.EFI")}}
        (args.output / "verified.json").write_text(json.dumps(metadata, indent=2) + "\n")
        print(json.dumps(results))
