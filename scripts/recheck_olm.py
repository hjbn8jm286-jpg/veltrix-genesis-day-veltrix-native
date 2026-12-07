#!/usr/bin/env python3
"""Three independent dual-VM rounds of the three AURUM Olm cases plus cold-reboot decrypt.

Uses the same VM configuration, relay, commands, and assertions as test_horizon_e2e.py.
"""
import os
import re
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import test_horizon_e2e as h

CHAT = h.AURUM_CHAT_SECRET
LETTER = h.AURUM_LETTER_SECRET
OFFLINE = h.AURUM_OFFLINE_SECRET
DOMAIN = "horizon030aurumdomain01"


def one_round(n):
    h.WORK = tempfile.mkdtemp(prefix=f"qemu-olm-r{n}-", dir=os.path.join(h.ROOT, "target"))
    disk_a = h.fresh_disk("a")
    disk_b = h.fresh_disk("b")
    relay = h.FedWireRelay(link_up=True)
    relay.start()
    A = h.Vm("A", h.spawn_vm("a", disk_a, relay.pa, "52:54:00:dd:00:01"))
    time.sleep(0.6)
    B = h.Vm("B", h.spawn_vm("b", disk_b, relay.pb, "52:54:00:dd:00:02"))
    try:
        if not (A.expect("veltrix> ", 120) and B.expect("veltrix> ", 120)):
            return False, "boot"
        A.send_cmd("net cfg 10.9.0.1 10.9.0.254 255.255.255.0")
        B.send_cmd("net cfg 10.9.0.2 10.9.0.254 255.255.255.0")
        _, na = A.send_cmd("vmail fed nodes")
        _, nb = B.send_cmd("vmail fed nodes")
        node_a = re.search(r"SELF\|([^|]+)\|", na).group(1)
        node_b = re.search(r"SELF\|([^|]+)\|", nb).group(1)
        _, da = A.send_cmd("vmail fed discover 10.9.0.2")
        _, db = B.send_cmd("vmail fed discover 10.9.0.1")
        if "verified=1" not in da or "verified=1" not in db:
            return False, "discover"
        _, ia = A.send_cmd("aurum init vid:alice|Alice")
        _, ib = B.send_cmd("aurum init vid:bob|Bob")
        _, pa = A.send_cmd("aurum prekey")
        _, pb = B.send_cmd("aurum prekey")
        mpa = re.search(r"PREKEY_OK\|([^|]+)\|([^|]+)\|([^|]+)\|([^|\s]+)", pa)
        mpb = re.search(r"PREKEY_OK\|([^|]+)\|([^|]+)\|([^|]+)\|([^|\s]+)", pb)
        if not (mpa and mpb and "ID_OK|" in ia and "ID_OK|" in ib):
            return False, "prekey"
        vid_a, ed_a, cv_a, otk_a = mpa.groups()
        vid_b, ed_b, cv_b, otk_b = mpb.groups()
        A.send_cmd(f"aurum bind {vid_b}|Bob|{ed_b}|{cv_b}|{otk_b}|{DOMAIN}")
        B.send_cmd(f"aurum bind {vid_a}|Alice|{ed_a}|{cv_a}|{otk_a}|{DOMAIN}")
        _, fs = A.send_cmd(f"aurum fed-send {node_b}|chat|{CHAT}")
        _, fp = B.send_cmd("aurum fed-poll")
        _, bc = B.send_cmd("aurum chats")
        chat_ok = "FED_SENT|FORWARDED|" in fs and "FED_POLL_OK|opened=1" in fp and CHAT in bc
        _, fl = B.send_cmd(f"aurum fed-send {node_a}|letter|{LETTER}")
        _, fpa = A.send_cmd("aurum fed-poll")
        _, al = A.send_cmd("aurum letters")
        letter_ok = "FED_SENT|FORWARDED|" in fl and "FED_POLL_OK|opened=1" in fpa and LETTER in al
        with relay.lock:
            relay.link_up = False
        time.sleep(0.2)
        _, foff = A.send_cmd(f"aurum fed-send {node_b}|chat|{OFFLINE}")
        offline_ok = "QUEUED|offline_pending=1" in foff
    finally:
        text_a = A.text()
        text_b = B.text()
        A.kill()
        B.kill()
        relay.close()

    relay2 = h.FedWireRelay(link_up=True)
    relay2.start()
    A2 = h.Vm("A2", h.spawn_vm("2a", disk_a, relay2.pa, "52:54:00:dd:00:01"))
    time.sleep(0.6)
    B2 = h.Vm("B2", h.spawn_vm("2b", disk_b, relay2.pb, "52:54:00:dd:00:02"))
    try:
        if not (A2.expect("veltrix> ", 120) and B2.expect("veltrix> ", 120)):
            return False, "reboot-boot"
        A2.send_cmd("net cfg 10.9.0.1 10.9.0.254 255.255.255.0")
        B2.send_cmd("net cfg 10.9.0.2 10.9.0.254 255.255.255.0")
        B2.send_cmd("vmail fed nodes")
        _, fl2 = A2.send_cmd("vmail fed flush")
        _, fp2 = B2.send_cmd("aurum fed-poll")
        _, bc2 = B2.send_cmd("aurum chats")
        cold_ok = "sealed_sent=1" in fl2 and "FED_POLL_OK|opened=1" in fp2 and OFFLINE in bc2
    finally:
        A2.kill()
        B2.kill()
        relay2.close()

    ok = chat_ok and letter_ok and offline_ok and cold_ok
    detail = f"chat={chat_ok} letter={letter_ok} offline={offline_ok} cold={cold_ok}"
    path = os.path.join(h.ROOT, "reports", f"olm-recheck-r{n}.txt")
    with open(path, "w") as f:
        f.write(detail + "\n\n=== A ===\n" + text_a + "\n=== B ===\n" + text_b + "\n")
    return ok, detail


def main():
    fails = 0
    for n in (1, 2, 3):
        ok, detail = one_round(n)
        print(f"ROUND {n} {'PASS' if ok else 'FAIL'} {detail}", flush=True)
        if not ok:
            fails += 1
    print(f"olm_recheck_fail={fails}")
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
