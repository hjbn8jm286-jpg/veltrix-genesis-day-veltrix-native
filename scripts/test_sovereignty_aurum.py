#!/usr/bin/env python3
"""Native two-node AURUM private-federation checks.

Uses the existing EL0 AURUM commands. A third bind is rejected, public mail
cannot retrieve the private letter, and the letter plaintext does not appear
on the federation wire.
"""

import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_horizon_e2e as h

ROOT = h.ROOT
CHAT = "AurumSovereigntyProbe"
LETTER = "AurumLetterSovereigntyProbe"
DOMAIN = "sovereigntyaurum01"


def fail(msg, text=""):
    print("FAIL:", msg)
    if text:
        print(text[-2500:])
    sys.exit(1)


def need(ok, msg, text=""):
    if not ok:
        fail(msg, text)


def main():
    work = tempfile.mkdtemp(prefix="qemu-sovereignty-aurum-", dir=os.path.join(ROOT, "target"))
    h.WORK = work
    relay = h.FedWireRelay(link_up=True)
    relay.start()
    a = h.Vm("A", h.spawn_vm("aa", h.fresh_disk("a"), relay.pa, "52:54:00:dd:00:31"))
    b = h.Vm("B", h.spawn_vm("bb", h.fresh_disk("b"), relay.pb, "52:54:00:dd:00:32"))
    try:
        need(a.expect("veltrix> ", 150) and b.expect("veltrix> ", 150), "shells did not start", a.text()[-1500:] + b.text()[-1500:])
        a.send_cmd("net cfg 10.9.0.1 10.9.0.254 255.255.255.0")
        b.send_cmd("net cfg 10.9.0.2 10.9.0.254 255.255.255.0")
        _, nodes_a = a.send_cmd("vmail fed nodes")
        _, nodes_b = b.send_cmd("vmail fed nodes")
        node_a = re.search(r"SELF\|([^|]+)\|", nodes_a).group(1)
        node_b = re.search(r"SELF\|([^|]+)\|", nodes_b).group(1)
        _, disc_a = a.send_cmd("vmail fed discover 10.9.0.2", timeout=30)
        _, disc_b = b.send_cmd("vmail fed discover 10.9.0.1", timeout=30)
        need("verified=1" in disc_a and "verified=1" in disc_b, "discovery failed", disc_a + disc_b)
        _, ia = a.send_cmd("aurum init vid:alice|Alice")
        _, ib = b.send_cmd("aurum init vid:bob|Bob")
        _, pa = a.send_cmd("aurum prekey")
        _, pb = b.send_cmd("aurum prekey")
        mpa = re.search(r"PREKEY_OK\|([^|]+)\|([^|]+)\|([^|]+)\|([^|\s]+)", pa)
        mpb = re.search(r"PREKEY_OK\|([^|]+)\|([^|]+)\|([^|]+)\|([^|\s]+)", pb)
        need(mpa and mpb and "ID_OK|" in ia and "ID_OK|" in ib, "aurum init failed", ia + ib + pa + pb)
        vid_a, ed_a, cv_a, otk_a = mpa.groups()
        vid_b, ed_b, cv_b, otk_b = mpb.groups()
        _, ba = a.send_cmd(f"aurum bind {vid_b}|Bob|{ed_b}|{cv_b}|{otk_b}|{DOMAIN}")
        _, bb = b.send_cmd(f"aurum bind {vid_a}|Alice|{ed_a}|{cv_a}|{otk_a}|{DOMAIN}")
        _, third = a.send_cmd(f"aurum bind vid:evil|Eve|{ed_b}|{cv_b}|{otk_b}|evildom")
        need(f"BOUND_OK|aurum://{DOMAIN}" in ba and f"BOUND_OK|aurum://{DOMAIN}" in bb and "err=-14" in third, "bind constraint failed", ba + bb + third)
        _, sent = a.send_cmd(f"aurum fed-send {node_b}|chat|{CHAT}")
        _, polled = b.send_cmd("aurum fed-poll")
        _, chats = b.send_cmd("aurum chats")
        need("FED_SENT|FORWARDED|" in sent and "FED_POLL_OK|opened=1" in polled and CHAT in chats, "private chat did not arrive", sent + polled + chats)
        _, letter = b.send_cmd(f"aurum fed-send {node_a}|letter|{LETTER}")
        _, letter_poll = a.send_cmd("aurum fed-poll")
        _, letters = a.send_cmd("aurum letters")
        need("FED_POLL_OK|opened=1" in letter_poll and LETTER in letters, "private letter did not arrive", letter + letter_poll + letters)
        _, vault = a.send_cmd("stat /data/aurum/vault.bin")
        _, remote_aurum = b.send_cmd(f"vmail fed call {node_a} aurum dump", timeout=20)
        _, remote_domain = b.send_cmd(f"vmail fed call {node_a} domain_secret", timeout=20)
        vault_closed = ("not found" in vault) or ("permission" in vault) or ("denied" in vault) or ("read error" in vault)
        need(
            vault_closed
            and LETTER not in vault
            and CHAT not in vault
            and "permission denied" in remote_aurum
            and "permission denied" in remote_domain,
            "private data was readable outside the pair",
            vault[-800:] + remote_aurum + remote_domain,
        )
        wire = bytes(relay.wire_bytes).decode("utf-8", "replace")
        need(CHAT not in wire and LETTER not in wire, "private plaintext appeared on the wire")
        report = os.path.join(ROOT, "reports", "sovereignty-aurum-qemu.txt")
        with open(report, "w", encoding="utf-8") as handle:
            handle.write(
                "QEMU two-node AURUM private federation\n"
                f"node_a={node_a}\nnode_b={node_b}\n"
                "bind=1:1, third bind err=-14\n"
                "chat=opened on the peer only\n"
                "letter=opened on the peer only\n"
                "vault_stat=hidden from the shell\n"
                "remote_aurum=permission denied\n"
                "remote_domain_secret=permission denied\n"
                "wire=plaintext absent\n"
                "production_clearance=false\n"
            )
        print(f"PASS aurum {node_a}->{node_b}")
    finally:
        a.kill()
        b.kill()
        relay.close()


if __name__ == "__main__":
    main()
