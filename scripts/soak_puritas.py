#!/usr/bin/env python3
"""Stability probe of the final puritas candidate. Does not replace puritas-soak.txt."""
import os
import subprocess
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


def business(vm):
    checks = [
        ("write /data/puritas-probe.txt tick", "wrote"),
        ("rm /data/puritas-probe.txt", "removed"),
        ("vtx status", "live_market=0"),
        ("app launch /bin/u_ext_hello", "[ext:hello]"),
        ("net info", "ip="),
        ("net ping 10.0.2.15", "reply"),
        ("res", "caps="),
    ]
    text = []
    for command, token in checks:
        ok, out = vm.send_cmd(command, timeout=25)
        text.append(out.strip().replace("\n", " | "))
        if not ok or token not in out:
            return False, " | ".join(text)
    if "sockets=" not in text[-1] or "free_inodes=" not in text[-1]:
        return False, " | ".join(text)
    return True, " | ".join(text)


def main():
    work = os.path.join(ROOT, "target", "puritas-soak-final")
    os.makedirs(work, exist_ok=True)
    h.WORK = work
    vm = h.Vm("soak", h.spawn_vm("soak-final", h.fresh_disk("soak-final"), with_sound=False))
    report = os.path.join(ROOT, "reports", "puritas-soak-final.txt")
    head = subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, text=True).strip()
    lines = [
        "puritas final candidate stability probe",
        f"image_commit={head}",
        "image_bytes_commit=4b8509c",
        "baseline=0780fc4",
        "production_clearance=false",
        "live_market=0",
        "previous_probe=reports/puritas-soak.txt",
        "minimum_seconds=14400",
    ]
    try:
        if not vm.expect("veltrix> ", 180):
            lines.append("result=FAIL boot")
            raise SystemExit(1)
        boot = vm.text()
        lines.append(f"boot_restart_capped={str('RESTART_CAPPED' in boot).lower()}")
        lines.append(f"pkg_before_prompt={str(boot.rfind('[svc:pkg] online') < boot.rfind('veltrix>')).lower()}")
        started = time.time()
        sample = 0
        while True:
            ok_echo, echo = vm.send_cmd("echo puritas-alive", timeout=30)
            ok_mem, mem = vm.send_cmd("mem", timeout=20)
            ok_ps, ps = vm.send_cmd("ps", timeout=20)
            ok_dom, dom = vm.send_cmd("domain list", timeout=20)
            ok_res, res = vm.send_cmd("res", timeout=20)
            sample += 1
            alive = (
                ok_echo and "puritas-alive" in echo and ok_mem and ok_ps and ok_dom and ok_res
                and "caps=" in res and "sockets=" in res and "free_inodes=" in res
                and vm.p.poll() is None
            )
            probe = ""
            if sample == 1 or sample % 10 == 0:
                ok_biz, probe = business(vm)
                alive = alive and ok_biz
            alive_n = ps.count("ALIVE")
            elapsed = int(time.time() - started)
            lines.append(
                f"t={elapsed} sample={sample} alive={str(alive).lower()} "
                f"guest_alive_procs={alive_n} qemu_rss_kib={rss(vm.p.pid)}"
            )
            lines.append(mem.strip().replace("\n", " | "))
            lines.append(res.strip().replace("\n", " | "))
            if probe:
                lines.append("business=" + probe.replace("\n", " | "))
            with open(report, "w", encoding="utf-8") as handle:
                handle.write("\n".join(lines) + "\n")
            if not alive:
                lines.append("result=FAIL")
                raise SystemExit(1)
            if elapsed >= SECONDS:
                break
            time.sleep(INTERVAL)
        lines.append(f"samples={sample}")
        lines.append(f"elapsed_s={int(time.time() - started)}")
        lines.append("result=PASS")
    finally:
        vm.kill()
        os.makedirs(os.path.dirname(report), exist_ok=True)
        with open(report, "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
        print("\n".join(lines[-6:]))


if __name__ == "__main__":
    main()
