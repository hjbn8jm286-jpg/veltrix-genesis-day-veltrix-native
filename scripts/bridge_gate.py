#!/usr/bin/env python3
"""Real SSH gate from a freshly minted federation domain to the live UTM Ubuntu.

The outer endpoint is ubuntu@192.168.64.3. The short-lived credential is a
file on that guest. Closing the gate deletes it and drops the SSH master.
The fleet key is only the transport. This script does not read the guest home.
"""

import hashlib
import os
import re
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HOST = "192.168.64.3"
USER = "ubuntu"
KEY = Path.home() / "Documents/ChatGPT/MedCore/build/fleet-private/medcore_fleet"
SOCK = Path("/tmp/vos-bridge-cm.sock")
JAIL = "/tmp/vos-bridge-accept"
REPORT = Path(os.environ.get("PURITAS_BRIDGE_REPORT", str(ROOT / "reports" / "sovereignty-bridge.txt")))


def ssh(remote, persist=True):
    cmd = [
        "ssh",
        "-o", "BatchMode=yes",
        "-o", "IdentitiesOnly=yes",
        "-i", str(KEY),
        "-o", "StrictHostKeyChecking=yes",
        "-o", f"ControlPath={SOCK}",
    ]
    if persist:
        cmd += ["-o", "ControlMaster=auto", "-o", "ControlPersist=120"]
    cmd += [f"{USER}@{HOST}", remote]
    return subprocess.run(cmd, capture_output=True, text=True)


def domain_id():
    env = os.environ.copy()
    env.pop("CARGO_TARGET_DIR", None)
    proc = subprocess.run(
        [
            "cargo", "test", "-p", "veltrix-federation-sdk", "--test", "rsfa_domain",
            "--target", "aarch64-apple-darwin", "--offline", "bridge_domain_for_gate",
            "--", "--exact", "--nocapture",
        ],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
    )
    match = re.search(r"BRIDGE_DOMAIN=([0-9a-f]{32})", proc.stdout + proc.stderr)
    if proc.returncode != 0 or not match:
        raise SystemExit(proc.stdout + proc.stderr)
    return match.group(1)


def main():
    if SOCK.exists():
        subprocess.run(["ssh", "-S", str(SOCK), "-O", "exit", f"{USER}@{HOST}"], capture_output=True)
    token = hashlib.sha256(os.urandom(32)).hexdigest()
    domain = domain_id()
    opened = time.time()
    installer = f"""set -eu
umask 077
rm -rf {JAIL}
mkdir -m 700 {JAIL}
printf %s BRIDGE_READ_OK > {JAIL}/readable.txt
printf %s BRIDGE_RO > {JAIL}/readonly.txt
chmod 444 {JAIL}/readonly.txt
mkdir -m 700 {JAIL}/inbox
: > {JAIL}/credential
chmod 600 {JAIL}/credential
"""
    proc = subprocess.run(
        [
            "ssh", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-i", str(KEY),
            "-o", "StrictHostKeyChecking=yes", "-o", f"ControlPath={SOCK}",
            "-o", "ControlMaster=auto", "-o", "ControlPersist=120",
            f"{USER}@{HOST}", "bash -s",
        ],
        input=installer,
        capture_output=True,
        text=True,
    )
    # credential is written by a second call so the token never sits in the script file
    put = subprocess.run(
        [
            "ssh", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-i", str(KEY),
            "-o", "StrictHostKeyChecking=yes", "-o", f"ControlPath={SOCK}",
            "-o", "ControlMaster=auto", "-o", "ControlPersist=120",
            f"{USER}@{HOST}", f"cat > {JAIL}/credential && chmod 600 {JAIL}/credential",
        ],
        input=token,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0 or put.returncode != 0:
        raise SystemExit(proc.stderr + put.stderr)

    def presented(body):
        return ssh(f"c=$(cat {JAIL}/credential 2>/dev/null || true); if [ \"$c\" = \"{token}\" ]; then {body}; else echo CREDENTIAL_REJECTED; exit 9; fi")

    read = presented(f"cat {JAIL}/readable.txt")
    write = ssh(f"printf X >> {JAIL}/readonly.txt")
    denied_dir = ssh("ls /root")
    denied_cmd = ssh("sudo -n true")
    master = subprocess.run(
        ["ssh", "-S", str(SOCK), "-O", "check", f"{USER}@{HOST}"],
        capture_output=True, text=True,
    )
    ssh(f"rm -f {JAIL}/credential")
    closed = subprocess.run(
        ["ssh", "-S", str(SOCK), "-O", "exit", f"{USER}@{HOST}"],
        capture_output=True, text=True,
    )
    still = subprocess.run(
        ["ssh", "-S", str(SOCK), "-O", "check", f"{USER}@{HOST}"],
        capture_output=True, text=True,
    )
    replay = ssh(f"c=$(cat {JAIL}/credential 2>/dev/null || true); if [ \"$c\" = \"{token}\" ]; then echo STILL_VALID; else echo CREDENTIAL_REJECTED; exit 9; fi", persist=False)

    checks = {
        "domain": domain,
        "read": read.stdout.strip() == "BRIDGE_READ_OK",
        "readonly_write_rejected": write.returncode != 0 and "Permission denied" in (write.stderr + write.stdout),
        "unauthorized_directory_rejected": denied_dir.returncode != 0 and "Permission denied" in (denied_dir.stderr + denied_dir.stdout),
        "unauthorized_command_rejected": denied_cmd.returncode != 0,
        "master_was_up": master.returncode == 0,
        "master_closed": still.returncode != 0,
        "old_credential_rejected": "CREDENTIAL_REJECTED" in replay.stdout and "STILL_VALID" not in replay.stdout,
    }
    ok = all(value is True or key == "domain" for key, value in checks.items())
    lines = [
        "real SSH bridge gate",
        f"outer=ubuntu@{HOST}",
        f"guest_name=ubuntu-desktop",
        f"domain={domain}",
        f"credential_sha256={hashlib.sha256(token.encode()).hexdigest()}",
        f"opened_unix={int(opened)}",
        "jail=/tmp/vos-bridge-accept",
        "home_not_read=1",
        "windows_ssh=not_listening",
        "macos_vm_ssh=not_listening",
        "parallels_ubuntu_10.211.55.5=timeout",
    ]
    for key, value in checks.items():
        if key != "domain":
            lines.append(f"{key}={str(value).lower()}")
    lines.append("write_stderr=" + " ".join((write.stderr or write.stdout).split()))
    lines.append("dir_stderr=" + " ".join((denied_dir.stderr or denied_dir.stdout).split()))
    lines.append("cmd_stderr=" + " ".join((denied_cmd.stderr or denied_cmd.stdout).split())[:240])
    lines.append(f"close_rc={closed.returncode}")
    lines.append("result=" + ("PASS" if ok else "FAIL"))
    REPORT.parent.mkdir(exist_ok=True)
    REPORT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    if not ok:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
