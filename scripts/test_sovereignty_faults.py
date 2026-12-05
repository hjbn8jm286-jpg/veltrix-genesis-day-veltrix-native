#!/usr/bin/env python3
"""Crash restart, pid reuse, and two domain writers on one QEMU boot."""

import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_horizon_e2e as h

ROOT = h.ROOT


def fail(msg, text=""):
    print("FAIL:", msg)
    if text:
        print(text[-2500:])
    sys.exit(1)


def main():
    work = tempfile.mkdtemp(prefix="qemu-sovereignty-faults-", dir=os.path.join(ROOT, "target"))
    h.WORK = work
    vm = h.Vm("faults", h.spawn_vm("faults", h.fresh_disk("faults"), with_sound=False))
    report = os.path.join(ROOT, "reports", "sovereignty-faults.txt")
    try:
        if not vm.expect("veltrix> ", 150):
            fail("shell did not start", vm.text())
        boot = vm.text()
        restarts = re.findall(r"restarting svc_crash_demo faulted=1 attempt=([123])/3", boot)
        capped = boot.count("RESTART_CAPPED svc_crash_demo")
        crash_pids = re.findall(r"started svc_crash_demo from /bin/u_ext_crash pid=(\d+)", boot)
        if restarts != ["1", "2", "3"] or capped < 1 or len(set(crash_pids[:4])) != 4:
            fail("crash demo did not restart and then stop", boot[-2000:])
        ok, created = vm.send_cmd("domain create race-root public persistent 1 - race-secret")
        root = re.search(r"OK\|([0-9a-f]{32})", created)
        if not ok or not root:
            fail("race root was not created", created)
        root_id = root.group(1)
        member = vm.send_cmd(f"domain member {root_id} u_domain_racer")[1]
        if "MEMBER" not in member:
            fail("racer was not admitted", member)
        raced = vm.send_cmd(f"domain race {root_id}", timeout=30)[1]
        if raced.count("RACE_OK") != 1 or raced.count("RACE_NOSPC") != 1:
            fail("concurrent create did not keep a single winner", raced)
        children = vm.send_cmd(f"domain children {root_id}")[1]
        child_ids = [item for item in re.findall(r"[0-9a-f]{32}", children) if item != root_id]
        if len(child_ids) != 1:
            fail("parent did not keep exactly one child", children)
        reused = vm.send_cmd("domain pidreuse", timeout=30)[1]
        held = re.search(r"HOLDER_OK pid=(\d+)", reused)
        now = re.search(r"PID_NOW=(\d+)", reused)
        if not held or not now or held.group(1) != now.group(1) or "PID_REUSED_DENIED" not in reused or "PID_REUSED_LEAK" in reused:
            fail("reused pid kept or missed the old grant", reused)
        lines = [
            "sovereignty fault proofs",
            "crash_demo=restarted 1/3 2/3 3/3 then RESTART_CAPPED",
            "crash_pids=" + ",".join(crash_pids[:4]),
            "federation_after_cap=domain create succeeded",
            f"race_parent={root_id}",
            f"race_child={child_ids[0]}",
            "race=one RACE_OK and one RACE_NOSPC",
            f"pid_reused={held.group(1)}",
            "old_grant_after_reuse=denied",
            "production_clearance=false",
            "result=PASS",
        ]
        with open(report, "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
        print("\n".join(lines))
    finally:
        vm.kill()


if __name__ == "__main__":
    main()
