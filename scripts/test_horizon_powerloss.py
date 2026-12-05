#!/usr/bin/env python3
"""Interrupt a synced guest and a block write in flight; recover and boot a full-volume copy."""
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
import tempfile
import time
import traceback

import horizon_volume as volume
import test_horizon_e2e as guest

ROOT = Path(__file__).resolve().parents[1]
MARKER_PATH = "/data/powercheck.txt"


def boot(tag, disk, commands, report, evidence):
    vm = guest.Vm(tag, guest.spawn_vm(tag, str(disk)))
    observations = []
    report["boots"].append({"name": tag, "qemu_pid": vm.p.pid, "commands": observations})
    try:
        if not vm.expect("veltrix> ", timeout=60):
            raise RuntimeError(f"{tag}: shell did not start")
        for command, expected in commands:
            ok, response = vm.send_cmd(command)
            observed = expected in response.replace("\r", "").splitlines()
            observations.append({"cmd": command, "expected_line": expected, "observed": observed})
            if not ok or not observed:
                raise RuntimeError(f"{tag}: missing shell response for {command!r}: {response[-320:]}")
    finally:
        vm.p.kill()
        rc = vm.p.wait(timeout=10)
        report["boots"][-1]["qemu_exit"] = rc
        (evidence / f"{tag}.log").write_text(vm.text())
        vm.p.stdin.close()
        vm.p.stdout.close()
    if rc != -signal.SIGKILL:
        raise RuntimeError(f"{tag}: expected abrupt exit via SIGKILL, observed {rc}")


def interrupt_replacement(disk, marker, report, evidence):
    # Arm a real block-layer breakpoint after the guest is quiet. Stop before the
    # replacement write is acknowledged, independently of host/guest timing.
    with tempfile.TemporaryDirectory(prefix="vos-qmp-", dir="/tmp") as short_path:
        address = str(Path(short_path) / "monitor")
        vm = guest.Vm("in-flight", guest.spawn_vm("in-flight", str(disk), qmp=address, block_debug=True))
        try:
            if not vm.expect("veltrix> ", timeout=60):
                raise RuntimeError("Crash fixture did not boot")
            ok, text = vm.send_cmd(f"cat {MARKER_PATH}")
            if not ok or marker not in text.replace("\r", "").splitlines():
                raise RuntimeError("Pre-crash data is missing")
            with socket.socket(socket.AF_UNIX) as sock:
                sock.settimeout(6)
                sock.connect(address)
                with sock.makefile("rwb") as stream:
                    if "QMP" not in json.loads(stream.readline()):
                        raise RuntimeError("Missing QMP greeting")
                    for request in ({"execute": "qmp_capabilities"},
                                    {"execute": "human-monitor-command", "arguments": {
                                        "command-line": 'qemu-io datablk "break pwritev horizonwrite"'}}):
                        stream.write(json.dumps(request).encode() + b"\n")
                        stream.flush()
                        while True:
                            response = json.loads(stream.readline())
                            if "event" in response:
                                continue
                            if response.get("return") not in ({}, ""):
                                raise RuntimeError(f"QMP refused breakpoint: {response}")
                            break
                    command = f"write {MARKER_PATH} replacement-in-flight"
                    start = len(vm.buf)
                    for byte in (command + "\n").encode():
                        vm.p.stdin.write(bytes([byte]))
                        vm.p.stdin.flush()
                        time.sleep(.004)
                    if not vm.expect("blkdebug: Suspended request 'horizonwrite'", timeout=8):
                        raise RuntimeError("Storage backend did not observe an in-flight write")
                    trace = vm.buf[start:].decode(errors="replace")
                    if command not in trace or "wrote " in trace:
                        raise RuntimeError("Write acknowledgement boundary could not be verified")
                    report["inflight"] = {"event": "pwritev", "backend": "blkdebug", "acknowledged": False}
        finally:
            vm.p.kill()
            status = vm.p.wait(timeout=10)
            (evidence / "in-flight.log").write_text(vm.text())
            vm.p.stdin.close()
            vm.p.stdout.close()
        if status != -signal.SIGKILL:
            raise RuntimeError(f"Unexpected guest exit {status}")
        report["inflight"]["exit"] = status


def check(root, report, evidence):
    guest.WORK = str(root)
    original_bootfs = Path(guest.BOOTFS)
    original_esp = Path(guest.ESP_SRC)
    guest.BOOTFS = str(root / "bootfs.snapshot.img")
    guest.ESP_SRC = str(root / "esp.snapshot")
    shutil.copyfile(original_bootfs, guest.BOOTFS)
    shutil.copytree(original_esp, guest.ESP_SRC)
    report["bootfs_sha256"] = volume.digest(Path(guest.BOOTFS))
    report["bootaa64_sha256"] = volume.digest(Path(guest.ESP_SRC) / "EFI/BOOT/BOOTAA64.EFI")
    disk = Path(guest.fresh_disk("crash"))
    marker = "HORIZON_" + secrets.token_hex(14)
    report["marker"] = marker
    boot("write-sync-crash", disk,
         [(f"write {MARKER_PATH} {marker}", f"wrote {len(marker)} bytes to {MARKER_PATH}"),
          ("sync", "sync ok")], report, evidence)
    interrupt_replacement(disk, marker, report, evidence)
    boot("cold-recover", disk, [(f"cat {MARKER_PATH}", marker)], report, evidence)

    backup = root / "backup"
    manifest = volume.backup(disk, backup)
    if volume.verify(backup) != manifest or volume.digest(disk) != manifest["sha256"]:
        raise RuntimeError("Stopped source image differs from its full-volume backup")
    report["backup"] = manifest

    tampered = root / "tampered"
    shutil.copytree(backup, tampered)
    with (tampered / "data.img").open("r+b") as stream:
        stream.seek(-1, os.SEEK_END)
        previous = stream.read(1)
        stream.seek(-1, os.SEEK_END)
        stream.write(bytes([previous[0] ^ 1]))
    rejected = root / "must-not-exist.img"
    try:
        volume.restore(tampered, rejected)
    except ValueError as error:
        if rejected.exists() or "digest" not in str(error):
            raise
        report["tamper_rejected"] = str(error)
    else:
        raise RuntimeError("A modified backup was accepted")

    restored = root / "restored.img"
    volume.restore(backup, restored)
    if volume.digest(restored) != manifest["sha256"]:
        raise RuntimeError("Restore differs from verified backup")
    try:
        volume.restore(backup, restored)
    except ValueError as error:
        if volume.digest(restored) != manifest["sha256"]:
            raise RuntimeError("Existing destination changed") from error
        report["overwrite_rejected"] = str(error)
    else:
        raise RuntimeError("Existing restore destination was accepted")
    boot("boot-restored-copy", restored, [(f"cat {MARKER_PATH}", marker)], report, evidence)


def main():
    evidence = Path(tempfile.mkdtemp(prefix="horizon-powerloss-", dir=ROOT / "reports"))
    report = {"suite": "horizon-vfsw-synced-and-inflight-crash-restore/2", "boots": [], "pass": False,
              "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    print(f"Evidence {evidence}", flush=True)
    try:
        with tempfile.TemporaryDirectory(prefix="horizon-powerloss-", dir=ROOT/"target") as temp:
            check(Path(temp), report, evidence)
        report["pass"] = True
    except Exception as error:
        report["error"] = str(error)
        traceback.print_exc()
    finally:
        (evidence / "result.json").write_text(json.dumps(report, indent=2) + "\n")
    print(f"pass={report['pass']} boots={len(report['boots'])}", flush=True)
    return 0 if report["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
