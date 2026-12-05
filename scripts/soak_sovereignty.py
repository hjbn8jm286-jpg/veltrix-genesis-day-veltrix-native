#!/usr/bin/env python3
"""Keep the current sovereignty image answering for two hours.

This is a stability log of the image under test. It is not a final-image
clearance and it does not set production_clearance.
"""

import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_horizon_e2e as h

ROOT = h.ROOT
SECONDS = 2 * 60 * 60
INTERVAL = 60


def rss(pid):
    raw = os.popen(f"ps -o rss= -p {pid}").read().strip()
    return int(raw) if raw.isdigit() else 0


def main():
    work = tempfile.mkdtemp(prefix="qemu-sovereignty-soak-", dir=os.path.join(ROOT, "target"))
    h.WORK = work
    vm = h.Vm("soak", h.spawn_vm("soak", h.fresh_disk("soak"), with_sound=False))
    report = os.path.join(ROOT, "reports", sys.argv[1] if len(sys.argv) > 1 else "sovereignty-soak.txt")
    lines = [
        "sovereignty image stability",
        "image=horizon build with /bin/u_vtx_mercatus",
        "mercatus_in_image=true",
        "production_clearance=false",
        "live_market=0",
        "ops_17_19=meter budget resource",
        "ops_20_31=bot market",
    ]
    try:
        if not vm.expect("veltrix> ", 180):
            lines.append("result=FAIL boot")
            raise SystemExit(1)
        started = time.time()
        sample = 0
        while time.time() - started < SECONDS:
            ok, text = vm.send_cmd("echo soak-alive", timeout=30)
            listed_ok, listed = vm.send_cmd("domain list", timeout=20)
            sample += 1
            alive = ok and "soak-alive" in text and listed_ok and vm.p.poll() is None
            lines.append(
                f"t={int(time.time() - started)} sample={sample} alive={str(alive).lower()} qemu_rss_kib={rss(vm.p.pid)}"
            )
            with open(report, "w", encoding="utf-8") as handle:
                handle.write("\n".join(lines) + "\n")
            if not alive:
                lines.append("result=FAIL")
                raise SystemExit(1)
            time.sleep(INTERVAL)
        lines.append(f"samples={sample}")
        lines.append("result=PASS")
    finally:
        vm.kill()
        with open(report, "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
        print("\n".join(lines[-8:]))


if __name__ == "__main__":
    main()
