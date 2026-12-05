#!/usr/bin/env python3
"""Local QEMU proofs that do not claim a live external Bridge.

Covers AURUM unbind, personal export after unbind, a rejected post-unbind
send, VTX test-credit exhaustion, and a domain chain that stops at the depth
limit. live_market stays 0. These credits are not a supplier balance.
"""

import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_horizon_e2e as h

ROOT = h.ROOT
CHAT = "AurumReleaseProbe"
MEM = "PersonalExportProbe"
DOMAIN = "sovereigntyrelease01"


def fail(msg, text=""):
    print("FAIL:", msg)
    if text:
        print(text[-2000:])
    sys.exit(1)


def need(ok, msg, text=""):
    if not ok:
        fail(msg, text)


def ident(text):
    match = re.search(r"OK\|([0-9a-f]{32})", text)
    return match.group(1) if match else ""


def main():
    work = tempfile.mkdtemp(prefix="qemu-sovereignty-phase2-", dir=os.path.join(ROOT, "target"))
    h.WORK = work
    relay = h.FedWireRelay(link_up=True)
    relay.start()
    a = h.Vm("A", h.spawn_vm("p2a", h.fresh_disk("a"), relay.pa, "52:54:00:dd:00:41"))
    b = h.Vm("B", h.spawn_vm("p2b", h.fresh_disk("b"), relay.pb, "52:54:00:dd:00:42"))
    try:
        need(a.expect("veltrix> ", 150) and b.expect("veltrix> ", 150), "shells did not start")
        a.send_cmd("net cfg 10.9.0.1 10.9.0.254 255.255.255.0")
        b.send_cmd("net cfg 10.9.0.2 10.9.0.254 255.255.255.0")
        _, nodes_a = a.send_cmd("vmail fed nodes")
        _, nodes_b = b.send_cmd("vmail fed nodes")
        node_a = re.search(r"SELF\|([^|]+)\|", nodes_a).group(1)
        node_b = re.search(r"SELF\|([^|]+)\|", nodes_b).group(1)
        _, disc_a = a.send_cmd("vmail fed discover 10.9.0.2", timeout=30)
        _, disc_b = b.send_cmd("vmail fed discover 10.9.0.1", timeout=30)
        need("verified=1" in disc_a and "verified=1" in disc_b, "discovery failed", disc_a + disc_b)
        a.send_cmd("aurum init vid:alice|Alice")
        b.send_cmd("aurum init vid:bob|Bob")
        _, pa = a.send_cmd("aurum prekey")
        _, pb = b.send_cmd("aurum prekey")
        mpa = re.search(r"PREKEY_OK\|([^|]+)\|([^|]+)\|([^|]+)\|([^|\s]+)", pa)
        mpb = re.search(r"PREKEY_OK\|([^|]+)\|([^|]+)\|([^|]+)\|([^|\s]+)", pb)
        need(mpa and mpb, "prekey failed", pa + pb)
        vid_b, ed_b, cv_b, otk_b = mpb.groups()
        vid_a, ed_a, cv_a, otk_a = mpa.groups()
        _, bound = a.send_cmd(f"aurum bind {vid_b}|Bob|{ed_b}|{cv_b}|{otk_b}|{DOMAIN}")
        b.send_cmd(f"aurum bind {vid_a}|Alice|{ed_a}|{cv_a}|{otk_a}|{DOMAIN}")
        need(f"BOUND_OK|aurum://{DOMAIN}" in bound, "bind failed", bound)
        _, sent = a.send_cmd(f"aurum fed-send {node_b}|chat|{CHAT}")
        _, polled = b.send_cmd("aurum fed-poll")
        need("FED_SENT|" in sent and "opened=1" in polled, "chat did not arrive", sent + polled)
        _, mem = a.send_cmd(f"aurum mem KeepMine|{MEM}")
        need("ERR" not in mem and "failed" not in mem, "memory was not stored", mem)
        _, exported = a.send_cmd("aurum export")
        need(MEM in exported and "production_clearance=false" in exported, "export missed personal data", exported[-1500:])
        _, unbound = a.send_cmd("aurum unbind")
        need("UNBOUND_OK|retired=" in unbound, "unbind failed", unbound)
        _, again = a.send_cmd(f"aurum fed-send {node_b}|chat|after-unbind")
        need("permission denied" in again, "send still worked after unbind", again)
        _, kept = a.send_cmd("aurum export")
        need(MEM in kept and "bound=false" in kept, "unbind withheld personal data", kept[-1500:])
        _, remote = b.send_cmd(f"vmail fed call {node_a} aurum dump", timeout=20)
        need("permission denied" in remote, "remote aurum read was allowed", remote)

        _, status = a.send_cmd("vtx status")
        need("live_market=0" in status, "live market was not closed", status)
        _, budget = a.send_cmd("vtx budget probe 1")
        need("limit=1" in budget, "test budget was not set", budget)
        _, first = a.send_cmd("vtx meter probe 0 0 0 0")
        _, second = a.send_cmd("vtx meter probe 0 0 0 0")
        need("insufficient" in second, "budget did not stop the next charge", first + second)

        _, root_out = a.send_cmd("domain create depth-root public persistent 80 - depth-secret")
        parent = ident(root_out)
        need(parent, "depth root was not created", root_out)
        for level in range(1, 8):
            _, made = a.send_cmd(f"domain create d{level} private temporary 1 {parent} s{level}")
            parent = ident(made)
            need(parent, f"depth {level} was rejected early", made)
        _, too_deep = a.send_cmd(f"domain create d8 private temporary 1 {parent} s8")
        need("err=-15" in too_deep, "the ninth domain level was accepted", too_deep)
        _, narrow = a.send_cmd("domain create budget-root public persistent 10 - budget-secret")
        narrow_id = ident(narrow)
        a.send_cmd(f"domain create spend-a public temporary 6 {narrow_id} a")
        _, over = a.send_cmd(f"domain create spend-b public temporary 6 {narrow_id} b")
        need("no space" in over, "over-budget child was accepted", over)

        report = os.path.join(ROOT, "reports", "sovereignty-phase2-local.txt")
        with open(report, "w", encoding="utf-8") as handle:
            handle.write(
                "QEMU local phase-2 proofs\n"
                "aurum_unbind=UNBOUND_OK\n"
                "post_unbind_send=permission denied\n"
                "personal_export_after_unbind=kept\n"
                "remote_aurum=permission denied\n"
                "vtx_live_market=0\n"
                "vtx_budget=test credit exhausted; not a supplier balance\n"
                "domain_depth=ninth level err=-15\n"
                "domain_budget=second child no space\n"
                "external_bridge=not run\n"
                "production_clearance=false\n"
            )
        print("PASS phase2-local")
    finally:
        a.kill()
        b.kill()
        relay.close()


if __name__ == "__main__":
    main()
