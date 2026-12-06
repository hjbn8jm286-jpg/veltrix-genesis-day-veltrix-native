#!/usr/bin/env python3
"""Boot the puritas candidate once and record real guest counters."""
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import test_horizon_e2e as h

ROOT = os.path.dirname(HERE)
h.ROOT = ROOT
h.WORK = os.path.join(ROOT, "target", "puritas-probe")
os.makedirs(h.WORK, exist_ok=True)
REPORT = os.path.join(ROOT, "reports", "puritas-boot.txt")


def main():
    disk = h.fresh_disk("probe")
    t0 = time.time()
    proc = h.spawn_vm("probe", disk, with_sound=False)
    vm = h.Vm("probe", proc)
    lines = ["puritas candidate boot", "image_commit=bb3a107", "baseline=0780fc4"]
    try:
        if not vm.expect("veltrix> ", timeout=120):
            lines.append("result=FAIL boot")
            return 1
        lines.append(f"cold_boot_ms={int((time.time() - t0) * 1000)}")
        for cmd in (
            "mem",
            "ps",
            "vtx status",
            "app launch /bin/u_vtx_mercatus",
            "domain list",
        ):
            ok, out = vm.send_cmd(cmd, timeout=30)
            lines.append(f"cmd={cmd} ok={str(ok).lower()}")
            lines.append(out.rstrip())
        text = vm.text()
        lines.append(f"boot_restart_capped={str('RESTART_CAPPED' in text).lower()}")
        lines.append("result=PASS")
        return 0
    finally:
        vm.kill()
        os.makedirs(os.path.dirname(REPORT), exist_ok=True)
        with open(REPORT, "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
        sys.stdout.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    raise SystemExit(main())
