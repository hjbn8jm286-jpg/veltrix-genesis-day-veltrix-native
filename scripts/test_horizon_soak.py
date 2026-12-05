"""Exercise the interactive HORIZON guest continuously, using only temporary virtual disks."""
import argparse
import hashlib
import json
import re
import shutil
import tempfile
import time
from pathlib import Path

import test_horizon_e2e as guest


def command(vm, name, marker):
    ok, output = vm.send_cmd(name)
    if not ok or marker not in output:
        raise RuntimeError(f"{name!r} failed: {output[-400:]}")
    return output


def sample(vm):
    command(vm, "app launch hello", "[ext:hello] loaded_from_disk")
    command(vm, "vtx cpu", "source=scheduler pid=")
    command(vm, "service status", "veltrix.federation")
    raw = command(vm, "mem", "PMM: total=")
    pages = re.search(r"\(pages=(\d+)/(\d+)\)", raw)
    objects = re.search(r"SHM: objects=(\d+) pages=(\d+) \| active procs=(\d+) threads=(\d+)", raw)
    if not pages or not objects:
        raise ValueError("Invalid memory counters")
    return dict(zip(("free_pages","total_pages","shm_objects","shm_pages","processes","threads"),
                    map(int, pages.groups() + objects.groups())))


def exercise(duration, output):
    output.mkdir(parents=True, exist_ok=False)
    receipt = {"status": "running", "requested_seconds": duration, "cycles": 0}
    report = output / "summary.json"
    def persist():
        tmp = report.with_suffix(".tmp")
        tmp.write_text(json.dumps(receipt, indent=2) + "\n")
        tmp.replace(report)
    persist()
    try:
        with tempfile.TemporaryDirectory(prefix="horizon-soak-") as tmp:
            root = Path(tmp)
            guest.WORK = str(root)
            guest.BOOTFS = shutil.copy2(guest.BOOTFS, root / "bootfs.img")
            guest.ESP_SRC = str(shutil.copytree(guest.ESP_SRC, root / "source-esp"))
            receipt["inputs"] = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                                 for p in (Path(guest.BOOTFS), Path(guest.ESP_SRC)/"EFI/BOOT/BOOTAA64.EFI")}
            vm = guest.Vm("soak",guest.spawn_vm("soak",guest.fresh_disk("soak")))
            last_serial = ""
            try:
                if not vm.expect("veltrix> ", 120):
                    raise RuntimeError("Guest startup timed out")
                sample(vm)  # warm file and program caches before measuring
                base = sample(vm)
                receipt["baseline"] = base
                start = time.monotonic()
                with (output / "samples.jsonl").open("x") as stream:
                    while True:
                        counters = sample(vm)
                        elapsed = time.monotonic() - start
                        receipt.update(cycles=receipt["cycles"]+1, elapsed_seconds=round(elapsed,2), last=counters)
                        stream.write(json.dumps({"seconds": round(elapsed,2), **counters})+"\n")
                        stream.flush()
                        if (counters["shm_objects"] != base["shm_objects"]
                                or counters["shm_pages"] != base["shm_pages"]
                                or counters["processes"] != base["processes"]
                                or counters["threads"] != base["threads"]
                                or counters["free_pages"] < base["free_pages"]):
                            raise RuntimeError("Guest resources did not return to the warm baseline")
                        if b"KERNEL PANIC" in vm.buf or b"[PANIC]" in vm.buf:
                            raise RuntimeError("Guest panic")
                        last_serial = vm.text()[-16384:]
                        vm.buf.clear()
                        vm.pos = 0
                        persist()
                        if elapsed >= duration:
                            break
                        time.sleep(min(5, duration-elapsed))
            finally:
                vm.kill()
                (output/"last-serial.txt").write_text((last_serial + vm.text())[-16384:])
        receipt["status"] = "passed"
    except BaseException as exc:
        receipt.update(status="failed",error=str(exc))
        raise
    finally:
        persist()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, default=1800, choices=range(1,86401), metavar="1..86400")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    exercise(args.seconds,args.output)
