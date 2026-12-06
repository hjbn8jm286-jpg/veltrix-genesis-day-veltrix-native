#!/usr/bin/env python3
"""Guest Mercatus service dispatch and the read-only resource command."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import test_horizon_e2e as h

ROOT = os.path.dirname(HERE)
h.ROOT = ROOT
h.WORK = os.path.join(ROOT, "target", "puritas-mercatus")
os.makedirs(h.WORK, exist_ok=True)
REPORT = os.path.join(ROOT, "reports", "puritas-mercatus.txt")


def main():
    disk = h.fresh_disk("puritas-mercatus")
    vm = h.Vm("mercatus", h.spawn_vm("puritas-mercatus", disk, with_sound=False))
    lines = []
    try:
        if not vm.expect("veltrix> ", timeout=120):
            lines.append("FAIL boot")
            return 1
        boot = vm.text()
        if boot.rfind("[svc:pkg] online") > boot.rfind("veltrix>"):
            lines.append("FAIL prompt before package recovery")
            return 1
        ok, out = vm.send_cmd("app launch /bin/u_vtx_mercatus", timeout=60)
        lines.append(out)
        if "live_market=0 prompt_only=denied bot=registered" not in out:
            lines.append("FAIL in-process mercatus")
            return 1
        if "dispatch=ok live_market=0" not in out:
            lines.append("FAIL service dispatch")
            return 1
        if "res denied" in out:
            lines.append("FAIL resource permission")
            return 1
        ok, res = vm.send_cmd("res", timeout=20)
        lines.append(res)
        if not ok or "caps=" not in res or "sockets=" not in res or "free_inodes=" not in res:
            lines.append("FAIL res")
            return 1
        ok, vtx = vm.send_cmd("vtx status", timeout=20)
        lines.append(vtx)
        if not ok or "live_market=0" not in vtx:
            lines.append("FAIL vtx status")
            return 1
        ok, wrote = vm.send_cmd("write /data/puritas-probe.txt tick", timeout=20)
        ok_rm, removed = vm.send_cmd("rm /data/puritas-probe.txt", timeout=20)
        ok_hello, hello = vm.send_cmd("app launch /bin/u_ext_hello", timeout=20)
        ok_ping, ping = vm.send_cmd("net ping 10.0.2.15", timeout=20)
        lines.extend((wrote, removed, hello, ping))
        if not (ok and "wrote" in wrote and ok_rm and "removed" in removed and ok_hello and "[ext:hello]" in hello and ok_ping and "reply" in ping):
            lines.append("FAIL business probe")
            return 1
        lines.append("PURITAS_MERCATUS_OK")
        return 0
    finally:
        vm.kill()
        text = "\n".join(lines)
        os.makedirs(os.path.dirname(REPORT), exist_ok=True)
        with open(REPORT, "w") as handle:
            handle.write(text)
            if not text.endswith("\n"):
                handle.write("\n")
        sys.stdout.write(text)


if __name__ == "__main__":
    sys.exit(main() or 0)
