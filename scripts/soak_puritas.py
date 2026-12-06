#!/usr/bin/env python3
"""Four-hour probe of the puritas candidate. Host RSS and guest mem/ps are separate."""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_horizon_e2e as h

ROOT = h.ROOT
SECONDS = 4 * 60 * 60
INTERVAL = 60


def rss(pid):
    raw = os.popen(f"ps -o rss= -p {pid}").read().strip()
    return int(raw) if raw.isdigit() else 0


def main():
    work = os.path.join(ROOT, "target", "puritas-soak")
    os.makedirs(work, exist_ok=True)
    h.WORK = work
    vm = h.Vm("soak", h.spawn_vm("soak", h.fresh_disk("soak"), with_sound=False))
    report = os.path.join(ROOT, "reports", "puritas-soak.txt")
    lines = [
        "puritas candidate four-hour probe",
        "image_commit=bb3a107",
        "baseline=0780fc4",
        "production_clearance=false",
        "live_market=0",
        "guest_capability_count=not_exported_by_sysinfo",
        "guest_net_connection_count=not_exported_by_shell",
    ]
    try:
        if not vm.expect("veltrix> ", 180):
            lines.append("result=FAIL boot")
            raise SystemExit(1)
        boot = vm.text()
        lines.append(f"boot_restart_capped={str('RESTART_CAPPED' in boot).lower()}")
        started = time.time()
        sample = 0
        while time.time() - started < SECONDS:
            ok_echo, echo = vm.send_cmd("echo puritas-alive", timeout=30)
            ok_mem, mem = vm.send_cmd("mem", timeout=20)
            ok_ps, ps = vm.send_cmd("ps", timeout=20)
            ok_dom, dom = vm.send_cmd("domain list", timeout=20)
            sample += 1
            alive = ok_echo and "puritas-alive" in echo and ok_mem and ok_ps and ok_dom and vm.p.poll() is None
            alive_n = ps.count("ALIVE")
            lines.append(
                f"t={int(time.time() - started)} sample={sample} alive={str(alive).lower()} "
                f"guest_alive_procs={alive_n} qemu_rss_kib={rss(vm.p.pid)}"
            )
            lines.append(mem.strip().replace("\n", " | "))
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
        os.makedirs(os.path.dirname(report), exist_ok=True)
        with open(report, "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
        print("\n".join(lines[-6:]))


if __name__ == "__main__":
    main()
