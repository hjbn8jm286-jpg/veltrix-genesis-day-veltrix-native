#!/usr/bin/env python3
"""Exercise author-private draft save, edit, resave and reload from a new guest GUI."""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time

from PIL import Image
from record_horizon_guest import Monitor, ROOT, digest, stop


def run(boot, out):
    out.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="vos-draft-") as tmp, ExitStack() as stack:
        tmp = Path(tmp).resolve()
        shutil.copytree(ROOT / "esp", tmp / "esp")
        serial = out / "guest.log"
        qmp = tmp / "qmp"
        log = stack.enter_context((out / "emulator.log").open("wb"))
        env = dict(os.environ, VELTRIX_BOOTFS=str(boot), VELTRIX_ESP=str(tmp / "esp"),
                   VELTRIX_DATAFS=str(tmp / "data.img"), VELTRIX_QEMU_WORKDIR=str(tmp / "fw"))
        proc = subprocess.Popen([str(ROOT / "start-vos.sh"), "--no-gui", "--fresh-data",
                                 "--serial-file", str(serial), "--qmp", str(qmp)], env=env,
                                stdout=log, stderr=subprocess.STDOUT)
        stack.callback(stop, proc)
        deadline = time.monotonic() + 55
        while not serial.exists() or b"veltrix>" not in serial.read_bytes():
            if proc.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError("No guest desktop")
            time.sleep(.15)
        sock = stack.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
        sock.settimeout(5)
        sock.connect(str(qmp))
        mon = Monitor(sock)
        stack.callback(mon.stream.close)
        def type_text(value):
            for char in value:
                key = {" ": "spc", "\n": "ret"}.get(char, char)
                for down in (True, False):
                    mon.call("input-send-event", {"events": [{"type":"key","data":{"down":down,"key":{"type":"qcode","data":key}}}]})
                    time.sleep(.09)
        def screenshot(name, bounds, need):
            ppm = tmp / "frame.ppm"
            mon.call("screendump", {"filename": str(ppm)})
            with Image.open(ppm) as image:
                image.save(out / (name + ".png"))
                crop = image.crop(bounds)
                if name.startswith("delivered-"):
                    # Remove the selected row background while retaining the guest's glyphs.
                    crop = crop.convert("L").point(lambda pixel: 255 if pixel < 130 else 0)
                crop.resize((crop.width * 3, crop.height * 3)).save(tmp / "text.png")
            text = subprocess.check_output(["tesseract", str(tmp / "text.png"), "stdout", "--psm", "6"], stderr=subprocess.DEVNULL, text=True).lower()
            print(name, text.strip(), flush=True)
            if not all(word.lower() in text for word in need):
                raise RuntimeError(f"{name}: expected {need!r}, OCR: {text!r}")
            return text
        origins = [(199,152),(225,178),(121,74),(147,100)]
        def click(x,y):
            mon.click(base_x+x, base_y+y)
            time.sleep(.22)
        def field(x,y,txt):
            click(x,y); type_text(txt)
        def auth(user, register):
            field(220,127,user); field(220,177,"localtest88")
            snap("user-" + user + str(register), (145,114,545,147), [user])
            click(100 if register else 300, 282)
            time.sleep(2)
            snap("login-" + user + str(register),(8,465,710,500),["logged in"])
        def snap(name,rect,words):
            x1,y1,x2,y2=rect
            return screenshot(name,(base_x+x1,base_y+y1,base_x+x2,base_y+y2),words)
        base_x, base_y = origins[0]
        time.sleep(2); mon.click(464,738); time.sleep(2.5)
        auth("writer", True)
        click(420,21)
        field(220,107,"reader"); field(220,145,"subjectone"); field(220,181,"firstbody")
        click(201,430)
        snap("saved",(8,446,710,500),["draft saved"])
        click(560,434)
        snap("reopened",(12,88,710,280),["reader","subjectone","firstbody"])
        type_text(" revised")
        click(201,430)
        snap("resaved",(8,446,710,500),["draft saved"])
        click(670,21); time.sleep(.5)
        base_x, base_y = origins[1]
        mon.click(464,738); time.sleep(.9)
        auth("reader",True)
        snap("recipient-inbox",(9,112,232,227),["empty"])
        click(175,94)
        snap("recipient-drafts",(9,112,232,227),["empty"])
        click(670,21); time.sleep(.5)
        base_x, base_y = origins[2]
        mon.click(464,738); time.sleep(.9)
        auth("writer",False)
        click(174,95); click(560,434)
        snap("author-after-login",(10,85,710,280),["reader","subjectone","revised"])
        click(330,430); time.sleep(.35)
        snap("sent",(10,445,710,500),["sent","hpke"])
        click(174,95)
        snap("author-draft-after-send",(9,112,232,227),["empty"])
        click(670,21); time.sleep(.5)
        base_x, base_y = origins[3]
        mon.click(464,738); time.sleep(1.5)
        auth("reader",False)
        rows = snap("delivered-list",(13,120,215,430),["writer"])
        if rows.count("writer") != 1:
            raise RuntimeError("Expected exactly one delivered message in the fresh mailbox")
        snap("delivered-open",(242,119,705,408),["subjectone", "firstbody revised"])
        (out/"result.json").write_text(json.dumps({"passed": True, "bootfs_sha256": digest(boot),
            "kernel_sha256": digest(tmp / "esp/EFI/BOOT/BOOTAA64.EFI"),
            "screens": [p.name for p in sorted(out.glob("*.png"))]},indent=2)+"\n")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("output", type=Path)
    ap.add_argument("--bootfs", type=Path, default=ROOT/"target/disks/bootfs.img")
    a = ap.parse_args()
    a.output.resolve().relative_to((ROOT/"reports").resolve())
    run(a.bootfs.resolve(strict=True), a.output.resolve())
