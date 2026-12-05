#!/usr/bin/env python3
"""Record QEMU's guest framebuffer and exercise Horizon's actual VirtIO tablet path."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time
from contextlib import ExitStack
from PIL import Image, ImageChops

ROOT = Path(__file__).resolve().parents[1]
FPS = 6


def digest(path):
    with path.open("rb") as stream:
        h = hashlib.sha256()
        for block in iter(lambda: stream.read(1 << 20), b""):
            h.update(block)
        return h.hexdigest()


class Monitor:
    def __init__(self, sock):
        self.stream = sock.makefile("rwb")
        self.stream.readline()
        self.call("qmp_capabilities")

    def call(self, cmd, args=None):
        req = {"execute": cmd}
        if args is not None:
            req["arguments"] = args
        self.stream.write(json.dumps(req).encode() + b"\n")
        self.stream.flush()
        while True:
            reply = json.loads(self.stream.readline())
            if "error" in reply:
                raise RuntimeError(reply["error"])
            if "return" in reply:
                return reply["return"]

    def click(self, x, y):
        self.call("input-send-event", {"events": [
            {"type": "abs", "data": {"axis": axis, "value": value}}
            for axis, value in (("x", round(x * 32767 / 1024)), ("y", round(y * 32767 / 768)))
        ]})
        for down in [True, False]:
            time.sleep(0.09)
            self.call("input-send-event", {"events": [
                {"type": "btn", "data": {"button": "left", "down": down}}
            ]})


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def record(out):
    ffmpeg = shutil.which("ffmpeg")
    if not ffmpeg:
        import imageio_ffmpeg
        ffmpeg = imageio_ffmpeg.get_ffmpeg_exe()
    out.mkdir(exist_ok=False, parents=True)
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="vos-gui-") as temp, ExitStack() as stack:
        work = Path(temp)
        shutil.copytree(ROOT / "esp", work / "esp")
        bootfs = work / "bootfs.img"
        shutil.copyfile(ROOT / "target/disks/bootfs.img", bootfs)
        source = {"kernel": digest(work / "esp/EFI/BOOT/BOOTAA64.EFI"), "bootfs": digest(bootfs)}
        serial = out / "guest-serial.log"
        address = str(work / "monitor.sock")
        env = dict(os.environ, VELTRIX_ESP=str(work / "esp"), VELTRIX_BOOTFS=str(bootfs),
                   VELTRIX_DATAFS=str(work / "data.img"), VELTRIX_QEMU_WORKDIR=str(work / "firmware"))
        log = stack.enter_context((out / "emulator.log").open("wb"))
        proc = subprocess.Popen([str(ROOT / "start-vos.sh"), "--no-gui", "--fresh-data",
                                 "--serial-file", str(serial), "--qmp", address],
                                env=env, stdout=log, stderr=subprocess.STDOUT)
        stack.callback(stop, proc)
        deadline = time.monotonic() + 60
        while not (serial.exists() and b"veltrix>" in serial.read_bytes()):
            if proc.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError("Guest shell did not start; inspect emulator and serial logs")
            time.sleep(.2)
        sock = stack.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
        sock.settimeout(8)
        sock.connect(address)
        monitor = Monitor(sock)
        stack.callback(monitor.stream.close)
        # Deterministic fresh GUI initially has Monitor and Terminal, then window id 3.
        # Dock geometry is from v_desktop::dock_rects at the firmware's 1024x768 mode.
        timeline = [(0.5, "desktop", None), (2, None, (750, 738)),
                    (5, None, (485, 266)), (6, "approval-required", None),
                    (7, None, (274, 266)), (8, None, (485, 266)), (10, "vlens-agents", None),
                    (11, None, (443, 215)), (11.6, None, (270, 259)),
                    (12.3, None, (711, 259)), (13.4, "vlens-media", None),
                    (14, None, (637, 215)), (16, "vlens-audit", None),
                    (17, None, (464, 738)), (20, "vmail", None),
                    (21, None, (561, 738)), (24, "vtx", None),
                    (25, None, (654, 738)), (28, "aurum", None)]
        video = out / "horizon-guest.mp4"
        encoder = subprocess.Popen(
            [ffmpeg, "-hide_banner", "-loglevel", "error", "-f", "image2pipe",
             "-vcodec", "ppm", "-framerate", str(FPS), "-i", "pipe:0",
             "-c:v", "libx264", "-crf", "20", "-pix_fmt", "yuv420p",
             "-movflags", "+faststart", str(video)], stdin=subprocess.PIPE, stderr=log)
        stack.callback(stop, encoder)
        start = time.monotonic()
        cursor = 0
        frames = 0
        samples = []
        ppm = work / "frame.ppm"
        while time.monotonic() - start < 29.5:
            elapsed = time.monotonic() - start
            label = None
            if cursor < len(timeline) and elapsed >= timeline[cursor][0]:
                _, label, xy = timeline[cursor]
                if xy:
                    monitor.click(*xy)
                cursor += 1
            monitor.call("screendump", {"filename": str(ppm)})
            if label == "approval-required" and b"[user:worker_a] start pid=" in serial.read_bytes():
                raise RuntimeError("A worker started before approval")
            if label:
                with Image.open(ppm) as shot:
                    if shot.size != (1024, 768):
                        raise RuntimeError(f"Unsupported guest display size: {shot.size}")
                    shot.save(out / (label + ".png"))
                samples.append({"seconds": round(elapsed, 2), "screen": label})
            encoder.stdin.write(ppm.read_bytes())
            frames += 1
            time.sleep(max(0, start + frames / FPS - time.monotonic()))
        encoder.stdin.close()
        if encoder.wait(timeout=20):
            raise RuntimeError("Video encoding failed")
        if len(samples) != 8:
            raise RuntimeError("Missing guest screenshot")
        # Exclude cursor, title bars and clock. A tab switch must repaint the client body.
        def body(label):
            with Image.open(out / (label + ".png")) as im:
                return im.convert("RGB").crop((242, 249, 862, 556))
        diffs = {}
        for a, b in [("vlens-agents", "vlens-media"), ("vlens-media", "vlens-audit")]:
            histogram = ImageChops.difference(body(a), body(b)).convert("L").histogram()
            diffs[a + " -> " + b] = sum(histogram[15:])
        report = {"source_sha256": source, "capture": "guest QMP screendump / VirtIO tablet",
                  "writable_storage": "fresh disposable data.img + private ESP and firmware variables",
                  "frames": frames, "fps": FPS, "wall_seconds": round(time.monotonic()-start,2),
                  "screens": samples, "changed_body_pixels": diffs, "video_sha256": digest(video)}
        (out / "recording.json").write_text(json.dumps(report, indent=2) + "\n")
        serial_text = serial.read_text(errors="replace")
        import re
        receipt = re.search(r"vlens ok (\d+)/42 (\d+)/77", serial_text)
        if not receipt or receipt[1] == receipt[2]:
            raise RuntimeError("Missing independent verified EL0 worker PIDs")
        for letter, pid in zip("ab", receipt.groups()):
            if f"[user:worker_{letter}] start pid={pid} " not in serial_text:
                raise RuntimeError(f"Worker {letter} PID differs from the audit receipt")
        if "[vlens] compositor capture 160x90 bytes=28800" not in serial_text:
            raise RuntimeError("Missing capture after guest media permission was granted")
        report["compositor_frame_bytes"] = 28800
        report["worker_pids"] = list(map(int, receipt.groups()))
        report["approval_required"] = True
        (out / "recording.json").write_text(json.dumps(report, indent=2) + "\n")
        if min(diffs.values()) < 2500:
            raise RuntimeError("Tab change lacked framebuffer evidence")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path, help="New reports/ subdirectory")
    args = parser.parse_args()
    out = args.output.resolve()
    out.relative_to((ROOT / "reports").resolve())
    record(out)
