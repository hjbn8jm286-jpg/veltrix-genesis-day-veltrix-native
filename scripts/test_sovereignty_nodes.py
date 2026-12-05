#!/usr/bin/env python3
"""Two-node domain proof on real QEMU.

Node A creates the domain tree. Node B may see only the public catalog.
Private secrets stay off the wire. A public child can be restricted, and a
lateral treaty does not turn either root into a child. The same data disk
keeps the boundary across a reboot, and a cut wire fails closed.
"""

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


def need(ok, msg, text=""):
    if not ok:
        fail(msg, text)


def ident(text):
    match = re.search(r"OK\|([0-9a-f]{32})", text)
    return match.group(1) if match else ""


def main():
    work = tempfile.mkdtemp(prefix="qemu-sovereignty-nodes-", dir=os.path.join(ROOT, "target"))
    h.WORK = work
    disk_a = h.fresh_disk("a")
    disk_b = h.fresh_disk("b")
    relay = h.FedWireRelay(link_up=True)
    relay.start()
    a = h.Vm("A", h.spawn_vm("na", disk_a, relay.pa, "52:54:00:dd:00:11"))
    b = h.Vm("B", h.spawn_vm("nb", disk_b, relay.pb, "52:54:00:dd:00:12"))
    try:
        need(a.expect("veltrix> ", 150) and b.expect("veltrix> ", 150), "both shells did not start", a.text() + b.text())
        a.send_cmd("net cfg 10.9.0.1 10.9.0.254 255.255.255.0")
        b.send_cmd("net cfg 10.9.0.2 10.9.0.254 255.255.255.0")
        _, nodes_a = a.send_cmd("vmail fed nodes")
        _, nodes_b = b.send_cmd("vmail fed nodes")
        node_a = re.search(r"SELF\|([^|]+)\|", nodes_a)
        node_b = re.search(r"SELF\|([^|]+)\|", nodes_b)
        need(node_a and node_b and node_a.group(1) != node_b.group(1), "node identities missing", nodes_a + nodes_b)
        node_a = node_a.group(1)
        node_b = node_b.group(1)
        _, disc_a = a.send_cmd("vmail fed discover 10.9.0.2", timeout=30)
        _, disc_b = b.send_cmd("vmail fed discover 10.9.0.1", timeout=30)
        need("verified=1" in disc_a and "verified=1" in disc_b, "node discovery failed", disc_a + disc_b)

        _, created = a.send_cmd("domain create public-root public persistent 100 - root-secret")
        root = ident(created)
        need(root, "public root was not created", created)
        _, child_out = a.send_cmd(f"domain create public-child public persistent 20 {root} old-secret")
        child = ident(child_out)
        need(child, "public child was not created", child_out)
        _, grand_out = a.send_cmd(f"domain create public-grand public persistent 5 {child} grand-secret")
        grand = ident(grand_out)
        need(grand, "grandchild was not created", grand_out)
        _, task_out = a.send_cmd(f"domain create task-child private task 5 {root} task-secret")
        task = ident(task_out)
        need(task, "task domain was not created", task_out)
        _, agent_out = a.send_cmd("domain create agent-root public persistent 15 - agent-secret")
        agent = ident(agent_out)
        need(agent, "agent root was not created", agent_out)
        _, member = a.send_cmd(f"domain member {root} u_domain_child")
        need("MEMBER" in member, "child principal was not admitted", member)
        _, private_out = a.send_cmd(f"domain child {root}", timeout=40)
        need("CHILD_OK" in private_out and "exit=0" in private_out, "private child process failed", private_out)
        _, listed = a.send_cmd(f"domain children {root}")
        private = next((item for item in re.findall(r"[0-9a-f]{32}", listed) if item not in {root, child, task}), "")
        need(private, "private child id was not listed", listed)
        _, denied = a.send_cmd(f"domain read {private}")
        need("permission denied" in denied, "parent read the private child", denied)
        _, budget = a.send_cmd(f"domain create over-budget public persistent 1000 {root} no-secret")
        need("no space" in budget, "over-budget child was accepted", budget)

        _, catalog = b.send_cmd(f"vmail fed call {node_a} domain_public", timeout=30)
        need("REMOTE_OK|" in catalog and "public-root" in catalog and "public-child" in catalog and "public-grand" in catalog, "public catalog did not cross the wire", catalog)
        need("task-child" not in catalog and "old-secret" not in catalog and "root-secret" not in catalog and private not in catalog, "private data crossed the wire", catalog)
        _, hidden = b.send_cmd(f"vmail fed call {node_a} domain_public {private}", timeout=30)
        need("E_NOTFOUND" in hidden or "not found" in hidden, "private id was remotely discoverable", hidden)
        _, secret = b.send_cmd(f"vmail fed call {node_a} domain_secret {private}", timeout=30)
        need("permission denied" in secret, "remote secret read was allowed", secret)
        _, vtx = b.send_cmd(f"vmail fed call {node_a} vtx_status", timeout=30)
        need("live_market=0" in vtx, "vtx status was not the closed market", vtx)

        _, left = a.send_cmd("domain create lateral-a public persistent 10 - lateral-a-secret")
        _, right = b.send_cmd("domain create lateral-b public persistent 10 - lateral-b-secret")
        left_id = ident(left)
        right_id = ident(right)
        need(left_id and right_id, "lateral roots were not created", left + right)
        _, treaty = a.send_cmd(f"domain treaty {left_id} {node_b} {right_id}", timeout=30)
        need("TREATY_ACCEPTED" in treaty and "parent=-" in treaty, "lateral treaty was not accepted", treaty)
        _, children = a.send_cmd(f"domain children {left_id}")
        need(right_id not in children, "treaty turned the peer into a child", children)

        _, restricted = a.send_cmd(f"domain restrict {child} rotated-secret")
        need("RESTRICTED" in restricted, "public child was not restricted", restricted)
        _, after = b.send_cmd(f"vmail fed call {node_a} domain_public", timeout=30)
        need("public-root" in after and "public-child" not in after and "public-grand" not in after, "restricted domain stayed public", after)

        relay.link_up = False
        _, cut = b.send_cmd(f"vmail fed call {node_a} domain_public", timeout=20)
        need("REMOTE_OK|" not in cut, "a cut wire still returned the catalog", cut)
        relay.link_up = True
        _, restored = b.send_cmd(f"vmail fed call {node_a} domain_public", timeout=30)
        need("public-root" in restored, "catalog did not return after the wire was restored", restored)

        wire = bytes(relay.wire_bytes).decode("utf-8", "replace")
        for secret_text in ("root-secret", "old-secret", "grand-secret", "task-secret", "agent-secret", "rotated-secret", "child-secret", "lateral-a-secret", "lateral-b-secret"):
            need(secret_text not in wire, f"{secret_text} appeared on the wire", wire[-1500:])

        ok, boot = a.send_cmd("reboot", timeout=150)
        need(ok, "shell did not return after reboot", boot)
        a.send_cmd("net cfg 10.9.0.1 10.9.0.254 255.255.255.0")
        _, again = a.send_cmd(f"domain discover {root}")
        need("public-root" in again, "public root did not survive reboot", again)
        _, still = a.send_cmd(f"domain read {private}")
        need("permission denied" in still, "private boundary did not survive reboot", still)
        _, redisc = a.send_cmd("vmail fed discover 10.9.0.2", timeout=30)
        need("verified=1" in redisc, "peer was not rediscovered after reboot", redisc)
        _, remote_again = b.send_cmd(f"vmail fed call {node_a} domain_public", timeout=30)
        need("public-root" in remote_again and "public-child" not in remote_again, "remote catalog was wrong after reboot", remote_again)

        report = os.path.join(ROOT, "reports", "sovereignty-nodes-qemu.txt")
        os.makedirs(os.path.dirname(report), exist_ok=True)
        with open(report, "w", encoding="utf-8") as handle:
            handle.write(
                "QEMU two-node domain proof\n"
                f"node_a={node_a}\nnode_b={node_b}\n"
                f"public_root={root}\npublic_child={child}\npublic_grand={grand}\n"
                f"task_domain={task}\nagent_root={agent}\nprivate_child={private}\n"
                f"lateral_a={left_id}\nlateral_b={right_id}\n"
                "remote_public_catalog=public-root visible, private and restricted hidden\n"
                "remote_secret=permission denied\n"
                "treaty=accepted parent=-\n"
                "wire=no domain secrets\n"
                "link_cut=catalog withheld, restored afterward\n"
                "reboot=public root kept, private read still denied\n"
                "vtx=live_market=0\n"
            )
        print(f"PASS root={root} private={private} treaty_nodes={node_a}->{node_b}")
    finally:
        a.kill()
        b.kill()
        relay.close()


if __name__ == "__main__":
    main()
