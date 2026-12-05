#!/usr/bin/env python3
"""Boot the sovereignty image and run the in-guest Mercatus engine."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import test_horizon_e2e as h  # noqa: E402

ROOT = os.path.dirname(HERE)
h.ROOT = ROOT
h.WORK = os.path.join(ROOT, "target", "sovereignty-mercatus")
os.makedirs(h.WORK, exist_ok=True)
REPORT = os.path.join(ROOT, "reports", "sovereignty-mercatus.txt")


def main():
    disk = h.fresh_disk("mercatus")
    proc = h.spawn_vm("mercatus", disk, with_sound=False)
    vm = h.Vm("mercatus", proc)
    lines = []
    try:
        if not vm.expect("veltrix> ", timeout=90):
            lines.append("FAIL boot")
            return 1
        ok, out = vm.send_cmd("app launch /bin/u_vtx_mercatus", timeout=30)
        lines.append(out)
        if "live_market=0 prompt_only=denied bot=registered" not in out:
            lines.append("FAIL mercatus")
            return 1
        lines.append("MERCATUS_GUEST_OK")
        return 0
    finally:
        vm.kill()
        text = "\n".join(lines)
        os.makedirs(os.path.dirname(REPORT), exist_ok=True)
        with open(REPORT, "w") as f:
            f.write(text)
            if not text.endswith("\n"):
                f.write("\n")
        sys.stdout.write(text)


if __name__ == "__main__":
    sys.exit(main())
