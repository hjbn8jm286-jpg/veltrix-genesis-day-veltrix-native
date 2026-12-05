#!/usr/bin/env python3
"""Three separate processes in one meeting.

One runs a command on the live Ubuntu guest, one hashes that result locally,
and one calls the local model with its own request. They do not share a chat.
Test credits are not supplier balances. live_market stays closed.
"""

import hashlib
import json
import os
import subprocess
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HOST = "192.168.64.3"
USER = "ubuntu"
KEY = str(Path.home() / "Documents/ChatGPT/MedCore/build/fleet-private/medcore_fleet")
JAIL = "/tmp/vos-bridge-accept"
REPORT = ROOT / "reports" / "sovereignty-meeting.txt"
MODEL = "gpt-oss-20b:latest"


def ssh(remote, data=None):
    return subprocess.run(
        [
            "ssh", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-i", KEY,
            "-o", "StrictHostKeyChecking=yes", f"{USER}@{HOST}", remote,
        ],
        input=data, capture_output=True, text=True,
    )


def linux_bot(token, out_path):
    proc = subprocess.run(
        [
            "ssh", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-i", KEY,
            "-o", "StrictHostKeyChecking=yes", f"{USER}@{HOST}",
            f"c=$(cat {JAIL}/credential 2>/dev/null || true); if [ \"$c\" = \"{token}\" ]; then cat {JAIL}/readable.txt; else echo CREDENTIAL_REJECTED; exit 9; fi",
        ],
        capture_output=True, text=True,
    )
    out_path.write_text(proc.stdout, encoding="utf-8")
    return proc.returncode


def plugin_bot(source, out_path):
    digest = hashlib.sha256(source.encode()).hexdigest()
    out_path.write_text(digest + "\n", encoding="utf-8")
    return 0


def model_bot(meeting_id, out_path):
    body = json.dumps({
        "model": MODEL,
        "think": False,
        "stream": False,
        "messages": [{"role": "user", "content": f"Meeting {meeting_id}. Reply with exactly MODEL_ACK."}],
        "options": {"temperature": 0, "num_predict": 80},
    }).encode()
    request = urllib.request.Request(
        "http://127.0.0.1:11434/api/chat",
        data=body,
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=180) as response:
        payload = json.loads(response.read().decode())
    message = payload.get("message", {})
    text = (message.get("content") or "").strip()
    out_path.write_text(text + "\n", encoding="utf-8")
    return 0 if "MODEL_ACK" in text else 1


def main():
    token = hashlib.sha256(os.urandom(32)).hexdigest()
    meeting = hashlib.sha256(os.urandom(8)).hexdigest()[:12]
    setup = ssh(
        f"mkdir -p -m 700 {JAIL} && printf %s BRIDGE_READ_OK > {JAIL}/readable.txt",
    )
    put = ssh(f"cat > {JAIL}/credential && chmod 600 {JAIL}/credential", token)
    if setup.returncode != 0 or put.returncode != 0:
        sys.exit("could not arm the guest credential")
    work = ROOT / "target" / "meeting"
    work.mkdir(parents=True, exist_ok=True)
    linux_out = work / "linux.txt"
    plugin_out = work / "plugin.txt"
    model_out = work / "model.txt"
    procs = [
        subprocess.Popen([sys.executable, __file__, "linux", token, str(linux_out)]),
        subprocess.Popen([sys.executable, __file__, "plugin", str(linux_out), str(plugin_out)]),
        subprocess.Popen([sys.executable, __file__, "model", meeting, str(model_out)]),
    ]
    codes = [proc.wait(timeout=200) for proc in procs]
    linux_text = linux_out.read_text(encoding="utf-8").strip() if linux_out.exists() else ""
    plugin_text = plugin_out.read_text(encoding="utf-8").strip() if plugin_out.exists() else ""
    model_text = model_out.read_text(encoding="utf-8").strip() if model_out.exists() else ""
    expect_hash = hashlib.sha256(b"BRIDGE_READ_OK").hexdigest()
    ssh(f"rm -f {JAIL}/credential")
    replay = ssh(
        f"c=$(cat {JAIL}/credential 2>/dev/null || true); if [ \"$c\" = \"{token}\" ]; then echo STILL_VALID; else echo CREDENTIAL_REJECTED; exit 9; fi"
    )
    ok = (
        codes == [0, 0, 0]
        and linux_text == "BRIDGE_READ_OK"
        and plugin_text == expect_hash
        and "MODEL_ACK" in model_text
        and "CREDENTIAL_REJECTED" in replay.stdout
        and len({proc.pid for proc in procs}) == 3
    )
    lines = [
        "three-process meeting",
        f"meeting={meeting}",
        f"linux_pid={procs[0].pid}",
        f"plugin_pid={procs[1].pid}",
        f"model_pid={procs[2].pid}",
        f"linux={linux_text}",
        f"plugin_sha256={plugin_text}",
        f"model={model_text.splitlines()[0][:80] if model_text else ''}",
        "budgets=test credits, one action each, live_market=0",
        "bridge_closed=credential removed",
        f"replay={replay.stdout.strip()}",
        "result=" + ("PASS" if ok else "FAIL"),
    ]
    REPORT.parent.mkdir(exist_ok=True)
    REPORT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    if not ok:
        raise SystemExit(1)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "linux":
        raise SystemExit(linux_bot(sys.argv[2], Path(sys.argv[3])))
    if len(sys.argv) > 1 and sys.argv[1] == "plugin":
        source = Path(sys.argv[2])
        for _ in range(200):
            if source.exists() and source.stat().st_size:
                break
            time_sleep = __import__("time").sleep
            time_sleep(0.05)
        text = source.read_text(encoding="utf-8").strip() if source.exists() else ""
        raise SystemExit(plugin_bot(text, Path(sys.argv[3])))
    if len(sys.argv) > 1 and sys.argv[1] == "model":
        raise SystemExit(model_bot(sys.argv[2], Path(sys.argv[3])))
    main()
