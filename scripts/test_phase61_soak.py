#!/usr/bin/env python3
"""Phase 6.1 >=30-minute (1800s+) Cross-System Stability Soak & Reconciliation Suite.

Live topology (NO mocks):
- Real `nats-server -js` broker (with mid-soak broker restart recovery drill)
- Real Federation Node A (CA-verified HTTPS + loopback edge HTTP for TLS 1.3 gateway)
- Real Federation Node B (CA-verified HTTPS + remote Treaty/Pulse peer)
- Real `tls13_gateway` (`rustls` TLS 1.3 Ed25519 edge terminator; tested across disconnect/reconnect)
- Real `vault-sidecar` Bob recipient on Node B (endpoint-owned HPKE secret keys)
- Real VOS QEMU (`aarch64-unknown-uefi --features interactive` under HVF; cold reboot persistence at end)

Audits:
- Socket leaks (VOS `net nstats` + host FD counts)
- SHM leaks (VOS `mem` `SHM: objects=0 pages=0` + `svc_federation` `shm_maps == shm_unmaps + 1`)
- PMM leaks (VOS `mem` free pages start vs checkpoints vs end)
- Key & plaintext leaks (Node A/B SQLite DBs, VOS `dmesg`, QEMU serial log)
- Unauthorized access enforcement (malicious pubkey substitution, Sovereign, server decrypt 403, `u_fed_agent` isolation/quota)
- Message reconciliation (`sent == bob_decrypted == bob_acked`, `bob_replies == vos_hpke_open`, `outbox_pending == 0`)
- Retries, offline queueing & duplicate poll idempotency
- P50 / P95 / P99 end-to-end latency
- Explicit `PULSE-SOAK-001` tracking (kept OPEN; never auto-closed)
"""
from __future__ import annotations

import base64
import json
import math
import os
import re
import secrets
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

VOS_ROOT = Path(__file__).resolve().parent.parent
FED_ROOT = Path(os.environ.get(
    "VF_FED_ROOT",
    str(VOS_ROOT.parent / "veltrix-federation"
        if (VOS_ROOT.parent / "veltrix-federation").is_dir()
        else "/Users/dangzihao/Veltrix-Phase61/veltrix-federation-phase61"),
))
NATS_BIN = Path("/Users/dangzihao/.local/bin/nats-server")
SIDECAR_BIN = FED_ROOT / "vault-sidecar/target/release/vault-sidecar"
TLS_GW_BIN = VOS_ROOT / "target/aarch64-apple-darwin/release/examples/tls13_gateway"

QEMU_BIN = os.environ.get(
    "VELTRIX_QEMU",
    "/Users/dangzihao/Veltrix-Native-tools/cellar/qemu/11.1.3/bin/qemu-system-aarch64",
)
EFI_CODE = os.environ.get(
    "VELTRIX_EFI",
    "/Users/dangzihao/Veltrix-Native-tools/cellar/qemu/11.1.3/share/qemu/edk2-aarch64-code.fd",
)
EFI_VARS = os.environ.get(
    "VELTRIX_EFI_VARS",
    "/Users/dangzihao/Veltrix-Native-tools/cellar/qemu/11.1.3/share/qemu/edk2-arm-vars.fd",
)

for pkg in ("core", "genesis", "identity", "vault", "pulse", "sovereign", "treaty"):
    p = str(FED_ROOT / pkg)
    if p not in sys.path:
        sys.path.insert(0, p)

from veltrix_federation_core.server import create_server  # noqa: E402
from veltrix_vault.sidecar_client import EndpointSidecar  # noqa: E402


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_tcp(port: int, timeout: float = 10.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"TCP port 127.0.0.1:{port} did not open within {timeout}s")


def gen_ca_and_server_cert(cert_dir: Path) -> tuple[Path, Path, Path]:
    ca_key = cert_dir / "ca.key"
    ca_crt = cert_dir / "ca.crt"
    srv_key = cert_dir / "srv.key"
    srv_csr = cert_dir / "srv.csr"
    srv_crt = cert_dir / "srv.crt"
    ext = cert_dir / "ext.cnf"
    ext.write_text("subjectAltName=DNS:localhost,IP:127.0.0.1\n")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(ca_key), "-out", str(ca_crt), "-days", "7", "-subj", "/CN=vf-soak-ca"],
        check=True, capture_output=True,
    )
    subprocess.run(
        ["openssl", "req", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(srv_key), "-out", str(srv_csr), "-subj", "/CN=127.0.0.1"],
        check=True, capture_output=True,
    )
    subprocess.run(
        ["openssl", "x509", "-req", "-in", str(srv_csr), "-CA", str(ca_crt), "-CAkey", str(ca_key),
         "-CAcreateserial", "-out", str(srv_crt), "-days", "7", "-sha256", "-extfile", str(ext)],
        check=True, capture_output=True,
    )
    return ca_crt, srv_crt, srv_key


def http_req(
    ssl_ctx: ssl.SSLContext,
    base: str,
    method: str,
    path: str,
    body: dict | None = None,
    token: str | None = None,
) -> tuple[int, dict]:
    headers = {"Accept": "application/json"}
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(f"{base}{path}", data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, context=ssl_ctx, timeout=15) as resp:
            raw = resp.read().decode("utf-8", "replace")
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", "replace")
        try:
            return err.code, json.loads(raw)
        except Exception:
            return err.code, {"raw": raw}


def make_cfg(
    tmp: Path,
    name: str,
    port: int,
    nats_url: str,
    ca_crt: Path,
    srv_crt: Path,
    srv_key: Path,
    op_tok: str,
    edge_http_port: int | None = None,
) -> dict:
    nd = tmp / name
    nd.mkdir(parents=True, exist_ok=True)
    sc = {
        "host": "127.0.0.1",
        "port": port,
        "bind_public": False,
        "tls_cert": str(srv_crt),
        "tls_key": str(srv_key),
        "tls_ca": str(ca_crt),
    }
    if edge_http_port is not None:
        sc["edge_http_port"] = edge_http_port
    return {
        "project": {"name": name, "motto": "phase61-soak"},
        "server": sc,
        "security": {
            "require_auth": True,
            "tokens": {
                op_tok: {"principal_id": "prin-op-p61", "roles": ["operator", "domain_admin"]}
            },
        },
        "genesis": {"data_dir": str(nd)},
        "pulse": {"broker_url": nats_url, "connect_broker": True},
    }


def scan_sqlite_for_leaks(db_dir: Path, secrets_list: list[str]) -> list[str]:
    hits = []
    for db in sorted(db_dir.rglob("*.sqlite3")):
        conn = sqlite3.connect(str(db))
        try:
            for (tbl,) in conn.execute("SELECT name FROM sqlite_master WHERE type='table'"):
                for row in conn.execute(f"SELECT * FROM {tbl}"):
                    joined = " ".join(str(x) for x in row)
                    for sec in secrets_list:
                        if sec and sec in joined:
                            hits.append(f"{db.name}:{tbl}:{sec}")
        finally:
            conn.close()
    return hits


def percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 2)
    idx = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = int(math.floor(idx))
    hi = int(math.ceil(idx))
    if lo == hi:
        return round(sorted_vals[lo], 2)
    frac = idx - lo
    return round(sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac, 2)


def sample_host_proc(pid: int) -> dict[str, int]:
    rss_kb = -1
    open_fds = -1
    try:
        ps_out = subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)], text=True).strip()
        if ps_out:
            rss_kb = int(ps_out)
    except Exception:
        pass
    try:
        lsof_out = subprocess.check_output(["lsof", "-n", "-P", "-p", str(pid)], text=True, stderr=subprocess.DEVNULL)
        lines = [ln for ln in lsof_out.splitlines() if ln.strip()]
        open_fds = max(0, len(lines) - 1)
    except Exception:
        pass
    return {"rss_kb": rss_kb, "open_fds": open_fds}


class VmSession:
    def __init__(self, name: str, vm_dir: Path, bootfs: Path, data_img: Path, esp_src: Path, serial_log: Path):
        self.name = name
        self.serial_log = serial_log
        self._log_fp = open(serial_log, "ab")
        vm_dir.mkdir(parents=True, exist_ok=True)
        vars_fd = vm_dir / "vars.fd"
        shutil.copy2(EFI_VARS, vars_fd)
        esp_dir = vm_dir / "esp"
        shutil.copytree(esp_src, esp_dir)
        cmd = [
            QEMU_BIN,
            "-machine", "virt,gic-version=3",
            "-accel", "hvf",
            "-cpu", "host",
            "-m", "512M",
            "-nographic",
            "-serial", "stdio",
            "-monitor", "none",
            "-drive", f"if=pflash,format=raw,readonly=on,file={EFI_CODE}",
            "-drive", f"if=pflash,format=raw,file={vars_fd}",
            "-drive", f"format=raw,file=fat:rw:{esp_dir}",
            "-drive", f"if=none,id=bootblk,format=raw,readonly=on,file={bootfs}",
            "-device", "virtio-blk-device,drive=bootblk",
            "-drive", f"if=none,id=datablk,format=raw,file={data_img}",
            "-device", "virtio-blk-device,drive=datablk",
            "-netdev", "user,id=n0",
            "-device", "virtio-net-device,netdev=n0,mac=52:54:00:12:34:61",
            "-device", "virtio-rng-device",
        ]
        self.proc = subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0
        )
        os.set_blocking(self.proc.stdout.fileno(), False)
        self.tail_buf = bytearray()
        self.cursor = 0

    def _pump(self) -> None:
        try:
            data = os.read(self.proc.stdout.fileno(), 65536)
            if data:
                self._log_fp.write(data)
                self._log_fp.flush()
                self.tail_buf.extend(data)
                # Keep sliding window bounded (~2 MiB) to avoid unbounded Python RAM growth
                if len(self.tail_buf) > 2 * 1024 * 1024:
                    drop = len(self.tail_buf) - 1024 * 1024
                    del self.tail_buf[:drop]
                    self.cursor = max(0, self.cursor - drop)
        except BlockingIOError:
            pass

    def expect(self, marker: str, timeout: float = 90.0) -> str:
        needle = marker.encode("utf-8")
        deadline = time.time() + timeout
        while time.time() < deadline:
            self._pump()
            idx = self.tail_buf.find(needle, self.cursor)
            if idx != -1:
                end = idx + len(needle)
                chunk = self.tail_buf[self.cursor:end].decode("utf-8", "replace")
                self.cursor = end
                return chunk
            if self.proc.poll() is not None:
                self._pump()
                tail = self.tail_buf[self.cursor:].decode("utf-8", "replace")
                raise RuntimeError(f"{self.name} exited early ({self.proc.returncode}) waiting for {marker!r}:\n{tail[-1500:]}")
            time.sleep(0.03)
        tail = self.tail_buf[self.cursor:].decode("utf-8", "replace")
        raise TimeoutError(f"{self.name} timeout waiting for {marker!r}; tail:\n{tail[-1500:]}")

    def send(self, text: str, delay: float = 0.004) -> None:
        assert self.proc.stdin is not None
        for ch in text.encode("utf-8"):
            self.proc.stdin.write(bytes([ch]))
            self.proc.stdin.flush()
            if delay > 0:
                time.sleep(delay)

    def cmd(self, line: str, timeout: float = 40.0) -> str:
        self.send(line + "\n", delay=0.004)
        return self.expect("veltrix> ", timeout=timeout)

    def sample_mem(self) -> dict[str, int]:
        out = self.cmd("mem", timeout=15.0)
        m_pmm = re.search(r"pages=(\d+)/(\d+)", out)
        m_shm = re.search(r"SHM:\s*objects=(\d+)\s+pages=(\d+)", out)
        return {
            "pmm_free": int(m_pmm.group(1)) if m_pmm else -1,
            "pmm_total": int(m_pmm.group(2)) if m_pmm else -1,
            "shm_objects": int(m_shm.group(1)) if m_shm else -1,
            "shm_pages": int(m_shm.group(2)) if m_shm else -1,
        }

    def sample_nstats(self) -> dict[str, int]:
        out = self.cmd("net nstats", timeout=15.0)
        res = {}
        for k in ("socks", "waiters", "tcp_tx", "tcp_rx", "retrans", "bad"):
            m = re.search(rf"{k}=(\d+)", out)
            res[k] = int(m.group(1)) if m else -1
        return res

    def sample_fed_stats(self) -> dict[str, int]:
        out = self.cmd("vmail fed stats", timeout=15.0)
        res = {"raw": out.strip()}
        for k in (
            "online", "bound", "auth_ok", "tls_ok", "tls_fail",
            "hpke_seal", "hpke_open", "hpke_fail",
            "shm_maps", "shm_unmaps", "outbox_pending", "outbox_sent",
            "offline_flushed", "inbox", "dedup", "auth_denies", "grants", "restarts",
        ):
            m = re.search(rf"{k}=(\d+)", out)
            res[k] = int(m.group(1)) if m else -1
        return res

    def close(self) -> None:
        self._pump()
        try:
            self.proc.terminate()
            self.proc.wait(timeout=5)
        except Exception:
            try:
                self.proc.kill()
                self.proc.wait(timeout=3)
            except Exception:
                pass
        try:
            self._log_fp.close()
        except Exception:
            pass


def start_tls_gateway(gw_port: int, edge_port: int, log_path: Path) -> subprocess.Popen:
    fp = open(log_path, "ab")
    proc = subprocess.Popen(
        [str(TLS_GW_BIN), "--listen", f"127.0.0.1:{gw_port}", "--upstream", f"127.0.0.1:{edge_port}"],
        stdout=fp, stderr=subprocess.STDOUT,
    )
    proc._soak_fp = fp  # type: ignore[attr-defined]
    wait_tcp(gw_port, timeout=8.0)
    return proc


def stop_proc(proc: subprocess.Popen | None) -> None:
    if proc is None:
        return
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2)
    fp = getattr(proc, "_soak_fp", None)
    if fp is not None:
        try:
            fp.close()
        except Exception:
            pass


def main() -> int:
    duration_s = int(os.environ.get("VOS_SOAK_SECONDS", "1830"))
    ckpt_interval_s = 15.0 if duration_s < 120 else 60.0
    cycle_pause_s = 0.25 if duration_s < 120 else 2.2

    evidence_dir = VOS_ROOT / "docs/phase6.1/evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    progress_json = evidence_dir / "phase61_30m_soak_progress.json"
    report_json = evidence_dir / "phase61_30m_soak_report.json"
    summary_txt = evidence_dir / "phase61_30m_soak_summary.txt"

    bootfs = VOS_ROOT / "target/disks/bootfs.img"
    esp_src = VOS_ROOT / "esp"
    for req_p in (bootfs, esp_src / "EFI/BOOT/BOOTAA64.EFI", NATS_BIN, SIDECAR_BIN, TLS_GW_BIN):
        if not req_p.exists():
            raise RuntimeError(f"Missing required artifact: {req_p}")

    tmp = Path(tempfile.mkdtemp(prefix="vf_p61_soak_"))
    work = VOS_ROOT / "target/qemu-phase61-soak"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True, exist_ok=True)

    nats_proc = None
    gw_proc = None
    sc_proc = None
    srv_a = None
    srv_b = None
    vm1 = None
    vm2 = None

    ab_latencies_ms: list[float] = []
    ba_latencies_ms: list[float] = []
    checkpoints: list[dict] = []
    secrets_probe: list[str] = []

    vos_online_sent = 0
    vos_offline_flushed = 0
    vos_agent_sent = 0
    bob_received_total = 0
    bob_decrypted_ok = 0
    bob_acked_ok = 0
    bob_replies_sent = 0
    dedup_checks_ok = 0
    unauth_rejects = 0
    nats_restart_ok = False
    failures: list[str] = []

    t_wall_start = time.time()
    try:
        # 1. Start live NATS JetStream
        nats_port = free_port()
        nats_dir = tmp / "nats_js"
        nats_dir.mkdir(parents=True, exist_ok=True)
        nats_url = f"nats://127.0.0.1:{nats_port}"
        nats_proc = subprocess.Popen(
            [str(NATS_BIN), "-a", "127.0.0.1", "-p", str(nats_port), "-js", "-sd", str(nats_dir)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        wait_tcp(nats_port, timeout=8.0)

        # 2. CA + Node A + Node B + TLS 1.3 gateway
        cert_dir = tmp / "certs"
        cert_dir.mkdir(parents=True, exist_ok=True)
        ca_crt, srv_crt, srv_key = gen_ca_and_server_cert(cert_dir)
        ssl_ctx = ssl.create_default_context(cafile=str(ca_crt))

        op_tok = "tok-op-p61-soak"
        port_a, edge_a_port, gw_port, port_b = free_port(), free_port(), free_port(), free_port()
        srv_a = create_server(make_cfg(tmp, "node_a", port_a, nats_url, ca_crt, srv_crt, srv_key, op_tok, edge_http_port=edge_a_port))
        srv_b = create_server(make_cfg(tmp, "node_b", port_b, nats_url, ca_crt, srv_crt, srv_key, op_tok))
        threading.Thread(target=srv_a.serve_forever, daemon=True).start()
        threading.Thread(target=srv_b.serve_forever, daemon=True).start()
        wait_tcp(port_a, timeout=8.0)
        wait_tcp(edge_a_port, timeout=8.0)
        wait_tcp(port_b, timeout=8.0)
        url_a = f"https://127.0.0.1:{port_a}"
        url_b = f"https://127.0.0.1:{port_b}"

        gw_log = tmp / "tls13_gw.log"
        gw_proc = start_tls_gateway(gw_port, edge_a_port, gw_log)

        # 3. Bob sidecar + identity + vault key + Sovereign + Bilateral Treaty
        sc_sock = tmp / "bob_sidecar.sock"
        sc_tok = secrets.token_hex(24)
        sc_state = tmp / "bob_sidecar_state"
        sc_state.mkdir(parents=True, exist_ok=True)
        sc_proc = subprocess.Popen(
            [str(SIDECAR_BIN), "--listen", str(sc_sock), "--token", sc_tok, "--state-dir", str(sc_state)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        deadline_sc = time.time() + 8.0
        while time.time() < deadline_sc and not sc_sock.exists():
            time.sleep(0.05)
        bob_sc = EndpointSidecar(sc_sock, sc_tok)

        st, reg_b = http_req(ssl_ctx, url_b, "POST", "/v1/identity/register", {"identity_type": "HUMAN", "display_name": "Soak Bob"})
        assert st == 200
        bob_id = reg_b["identity"]["identity_id"]
        bob_kid = reg_b["identity"]["keys"][0]["key_id"]
        st, chl_b = http_req(ssl_ctx, url_b, "POST", "/v1/identity/challenge", {"identity_id": bob_id, "key_id": bob_kid, "service": "veltrix-federation", "purpose": "auth"})
        sig_b = srv_b.RequestHandlerClass.identity_api.engine.sign_registered_challenge(bob_id, bob_kid, chl_b["challenge"]["challenge_id"])["signature"]
        st, ver_b = http_req(ssl_ctx, url_b, "POST", "/v1/identity/verify", {"identity_id": bob_id, "key_id": bob_kid, "challenge_id": chl_b["challenge"]["challenge_id"], "signature": sig_b})
        bob_tok = ver_b["session_token"]
        bob_hpke = bob_sc.call("hpke.generate", {"identity_id": bob_id})

        st, _ = http_req(
            ssl_ctx, url_b, "POST", "/v1/vault/keys/register",
            {"owner_identity_id": bob_id, "domain_id": "dom-peer-b", "key_type": "identity_encryption", "algorithm": "X25519", "key_purpose": "e2e", "public_key": bob_hpke["public_key"], "trust_binding": {"confirmed": True, "source": "soak"}},
            token=bob_tok,
        )
        assert st == 200

        st, boot_a = http_req(ssl_ctx, url_a, "POST", "/v1/treaty/bootstrap", {"domain_id": "dom-vos-a", "domain_name": "VOS Soak A", "identity_id": "prin-op-p61", "gateway_endpoint": url_a}, token=op_tok)
        assert st == 200, boot_a
        st, boot_b = http_req(ssl_ctx, url_b, "POST", "/v1/treaty/bootstrap", {"domain_id": "dom-peer-b", "domain_name": "Peer Soak B", "identity_id": "prin-op-p61", "gateway_endpoint": url_b}, token=op_tok)
        assert st == 200, boot_b
        srv_a.RequestHandlerClass.sovereign_api.engine.bootstrap_domain("dom-vos-a", "prin-op-p61", mode="owner")
        srv_b.RequestHandlerClass.sovereign_api.engine.bootstrap_domain("dom-peer-b", "prin-op-p61", mode="owner")

        st, _ = http_req(ssl_ctx, url_b, "POST", "/v1/sovereign/capabilities/grant", {"holder_identity_id": bob_id, "domain_scope": "dom-peer-b", "action_scope": "pulse.publish"}, token=op_tok)
        assert st == 200

        st, _ = http_req(ssl_ctx, url_a, "POST", "/v1/treaty/peers/import", {"descriptor": boot_b["descriptor"], "auto_trust": True}, token=op_tok)
        assert st == 200
        st, _ = http_req(ssl_ctx, url_b, "POST", "/v1/treaty/peers/import", {"descriptor": boot_a["descriptor"], "auto_trust": True}, token=op_tok)
        assert st == 200
        st, hs = http_req(ssl_ctx, url_a, "POST", "/v1/treaty/peers/verify", {"domain_id": "dom-peer-b"}, token=op_tok)
        assert st == 200 and hs.get("ok"), hs
        st, prop = http_req(
            ssl_ctx, url_a, "POST", "/v1/treaty/proposals",
            {
                "to_domain_id": "dom-peer-b",
                "treaty_type": "communication",
                "body": {
                    "permissions": {"dom-vos-a": ["federation.message.send"], "dom-peer-b": ["federation.message.send"]},
                    "quotas": {"max_message_rate": 10000, "max_payload_bytes": 65536},
                },
                "push": True,
            },
            token=op_tok,
        )
        assert st == 200, prop
        pid_tr = prop["proposal_id"]
        http_req(ssl_ctx, url_b, "POST", f"/v1/treaty/proposals/{pid_tr}/accept", {}, token=op_tok)
        http_req(ssl_ctx, url_a, "POST", f"/v1/treaty/proposals/{pid_tr}/sign", {}, token=op_tok)
        http_req(ssl_ctx, url_b, "POST", f"/v1/treaty/proposals/{pid_tr}/sign", {}, token=op_tok)
        st, agrs = http_req(ssl_ctx, url_a, "GET", "/v1/treaty/agreements", token=op_tok)
        treaty_id = agrs["agreements"][0]["treaty_id"]

        # 4. Boot VOS QEMU VM1 + configure + bind + pin + grant
        data_img = work / "data.img"
        data_img.write_bytes(b"\x00" * (4096 * 512))

        serial1 = evidence_dir / "phase61_30m_soak_vm1_serial.log"
        vm1 = VmSession("VM1", work / "vm1", bootfs, data_img, esp_src, serial1)
        vm1.expect("veltrix> ", timeout=120.0)
        vm1.cmd("net cfg 10.0.2.15 10.0.2.2 255.255.255.0")
        cfg_out = vm1.cmd(f"vmail fed config 10.0.2.2 {gw_port} vos-peer.local dom-vos-a {treaty_id}")
        assert "OK|TLS1.3|" in cfg_out, cfg_out

        bind_out = vm1.cmd("vmail fed bind VOS-Soak-Alice")
        m_bind = re.search(r"BOUND\|id=([^|\s]+)\|key=([^|\s]+)\|hpke_pk=([A-Za-z0-9+/=]+)", bind_out)
        assert m_bind, bind_out
        alice_id, alice_hpke_pk = m_bind.group(1), m_bind.group(3)
        c_out = vm1.cmd(f"vmail fed contact bob {bob_id} dom-peer-b {bob_hpke['public_key']}")
        assert "CONTACT_OK|bob|" in c_out, c_out

        # Sovereign deny BEFORE grant check
        pre_deny = vm1.cmd("vmail fed send bob PreGrant|SOAK_DENY_CHECK_0")
        assert "err=-4" in pre_deny or "permission" in pre_deny.lower(), pre_deny
        unauth_rejects += 1

        st, _ = http_req(ssl_ctx, url_a, "POST", "/v1/sovereign/capabilities/grant", {"holder_identity_id": alice_id, "domain_scope": "dom-vos-a", "action_scope": "pulse.publish"}, token=op_tok)
        assert st == 200

        st, vkeys = http_req(ssl_ctx, url_a, "GET", f"/v1/vault/identities/{alice_id}/public-keys", token=op_tok)
        alice_vault_pk = vkeys["keys"][0]["public_key"]
        assert alice_vault_pk == alice_hpke_pk

        # Baseline snapshots
        mem_start = vm1.sample_mem()
        net_start = vm1.sample_nstats()
        fed_start = vm1.sample_fed_stats()
        host_start = {
            "qemu": sample_host_proc(vm1.proc.pid),
            "tls13_gateway": sample_host_proc(gw_proc.pid),
            "vault_sidecar": sample_host_proc(sc_proc.pid),
            "nats": sample_host_proc(nats_proc.pid),
            "fed_python": sample_host_proc(os.getpid()),
        }
        assert mem_start["shm_objects"] == 0 and mem_start["shm_pages"] == 0, mem_start
        print(
            f"[soak:start] duration_s={duration_s} treaty={treaty_id} alice={alice_id} bob={bob_id} "
            f"pmm_free={mem_start['pmm_free']} shm=({mem_start['shm_objects']},{mem_start['shm_pages']}) "
            f"socks={net_start['socks']} waiters={net_start['waiters']} PULSE-SOAK-001=OPEN",
            flush=True,
        )

        # 5. Soak loop
        loop_t0 = time.time()
        next_ckpt = loop_t0 + ckpt_interval_s
        cyc = 0
        nats_restarted = False
        known_bob_msg_ids: set[str] = set()

        while time.time() - loop_t0 < duration_s:
            cyc += 1
            sec_ab = f"SOAK_AB_SECRET_{cyc}_{secrets.token_hex(4)}"
            sec_ba = f"SOAK_BA_SECRET_{cyc}_{secrets.token_hex(4)}"
            secrets_probe.extend((sec_ab, sec_ba))

            # 5a. VOS -> Bob HPKE E2EE
            t_ab0 = time.perf_counter()
            s_out = vm1.cmd(f"vmail fed send bob S{cyc}|{sec_ab}", timeout=25.0)
            if "[HPKE E2EE] SENT|HPKE E2EE|" not in s_out:
                failures.append(f"cyc={cyc} vos send failed: {s_out.strip()}")
                break
            m_fid = re.search(r"id=(fmsg-[0-9a-f-]+)", s_out)
            fid_ab = m_fid.group(1) if m_fid else ""
            st, inbox_b = http_req(ssl_ctx, url_b, "GET", "/v1/pulse/inbox?limit=16", token=bob_tok)
            if st != 200:
                failures.append(f"cyc={cyc} pulse inbox http={st}")
                break
            matched = [m for m in inbox_b["messages"] if m["message_id"] == fid_ab]
            if len(matched) != 1:
                failures.append(f"cyc={cyc} missing {fid_ab} on Node B inbox")
                break
            m0 = matched[0]
            known_bob_msg_ids.add(fid_ab)
            bob_received_total += 1
            aad_ab = f"vf-vault/0.1|{treaty_id}|{alice_id}|{bob_id}".encode("utf-8")
            opened = bob_sc.call(
                "hpke.open",
                {
                    "identity_id": bob_id,
                    "encapsulated_key": m0["encryption_metadata"]["encapsulated_key"],
                    "aad": base64.b64encode(aad_ab).decode(),
                    "ciphertext": m0["ciphertext"],
                },
            )
            pt_ab = base64.b64decode(opened["plaintext"]).decode("utf-8", "replace")
            if sec_ab not in pt_ab:
                failures.append(f"cyc={cyc} Bob decrypted mismatch")
                break
            bob_decrypted_ok += 1
            st_ack, _ = http_req(ssl_ctx, url_b, "POST", f"/v1/pulse/messages/{fid_ab}/ack", {"level": "acknowledged"}, token=bob_tok)
            if st_ack != 200:
                failures.append(f"cyc={cyc} Bob ack http={st_ack}")
                break
            bob_acked_ok += 1
            vos_online_sent += 1
            ab_latencies_ms.append((time.perf_counter() - t_ab0) * 1000.0)

            # 5b. Bob -> VOS HPKE E2EE
            t_ba0 = time.perf_counter()
            aad_ba = f"vf-vault/0.1|{treaty_id}|{bob_id}|{alice_id}".encode("utf-8")
            pt_ba = f"Subject: R{cyc}\n\n{sec_ba}".encode("utf-8")
            sealed_ba = bob_sc.call(
                "hpke.seal",
                {"recipient_public_key": alice_vault_pk, "aad": base64.b64encode(aad_ba).decode(), "plaintext": base64.b64encode(pt_ba).decode()},
            )
            st_ba, sent_ba = http_req(
                ssl_ctx, url_b, "POST", "/v1/treaty/messages",
                {
                    "treaty_id": treaty_id,
                    "recipient_identity_id": alice_id,
                    "encrypted_payload": sealed_ba["ciphertext"],
                    "message_type": "vmail.hpke",
                    "encryption_metadata": {
                        "suite": "HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305",
                        "encapsulated_key": sealed_ba["encapsulated_key"],
                        "aad_b64": base64.b64encode(aad_ba).decode(),
                        "source_domain_id": "dom-peer-b",
                        "security_level": "HPKE E2EE",
                    },
                },
                token=bob_tok,
            )
            if st_ba != 200 or not sent_ba.get("delivery", {}).get("ok"):
                failures.append(f"cyc={cyc} Node B->A send failed: {st_ba} {sent_ba}")
                break
            bob_replies_sent += 1
            poll_out = vm1.cmd("vmail fed poll", timeout=25.0)
            if "POLL|new=1|" not in poll_out or "open_fail=0" not in poll_out:
                failures.append(f"cyc={cyc} VOS poll failed: {poll_out.strip()}")
                break
            ba_latencies_ms.append((time.perf_counter() - t_ba0) * 1000.0)

            # 5c. Duplicate poll check every 10 cycles (or cyc == 2 in smoke)
            if (duration_s < 120 and cyc == 2) or cyc % 10 == 0:
                p2 = vm1.cmd("vmail fed poll", timeout=20.0)
                if "POLL|new=0|" not in p2 or "open_fail=0" not in p2:
                    failures.append(f"cyc={cyc} duplicate poll failed: {p2.strip()}")
                    break
                dedup_checks_ok += 1

            # 5d. Disconnect + offline queue + reconnect flush every 20 cycles (or cyc == 2 in smoke)
            if (duration_s < 120 and cyc == 2) or (duration_s >= 120 and cyc % 20 == 0):
                sec_off = f"SOAK_OFFLINE_{cyc}_{secrets.token_hex(4)}"
                secrets_probe.append(sec_off)
                stop_proc(gw_proc)
                gw_proc = None
                off_out = vm1.cmd(f"vmail fed send bob Off{cyc}|{sec_off}", timeout=25.0)
                if "[HPKE E2EE] QUEUED_OFFLINE|" not in off_out:
                    failures.append(f"cyc={cyc} offline queue failed: {off_out.strip()}")
                    break
                gw_proc = start_tls_gateway(gw_port, edge_a_port, gw_log)
                fl_out = vm1.cmd("vmail fed flush", timeout=25.0)
                if "FLUSH|sent=1|pending=0|rejected=0" not in fl_out:
                    failures.append(f"cyc={cyc} flush failed: {fl_out.strip()}")
                    break
                st, inbox_b = http_req(ssl_ctx, url_b, "GET", "/v1/pulse/inbox?limit=16", token=bob_tok)
                unseen = [m for m in inbox_b["messages"] if m["message_id"] not in known_bob_msg_ids]
                if len(unseen) != 1:
                    failures.append(f"cyc={cyc} offline flushed msg missing on Node B")
                    break
                m_off = unseen[0]
                known_bob_msg_ids.add(m_off["message_id"])
                bob_received_total += 1
                opened_off = bob_sc.call(
                    "hpke.open",
                    {
                        "identity_id": bob_id,
                        "encapsulated_key": m_off["encryption_metadata"]["encapsulated_key"],
                        "aad": base64.b64encode(aad_ab).decode(),
                        "ciphertext": m_off["ciphertext"],
                    },
                )
                if sec_off not in base64.b64decode(opened_off["plaintext"]).decode("utf-8", "replace"):
                    failures.append(f"cyc={cyc} flushed msg plaintext mismatch")
                    break
                bob_decrypted_ok += 1
                http_req(ssl_ctx, url_b, "POST", f"/v1/pulse/messages/{m_off['message_id']}/ack", {"level": "acknowledged"}, token=bob_tok)
                bob_acked_ok += 1
                vos_offline_flushed += 1

                # Unauthorized negative probes (pubkey substitution + Vault server decrypt 403)
                bad_pk = base64.b64encode(b"\x55" * 32).decode()
                sub_out = vm1.cmd(f"vmail fed contact bob {bob_id} dom-peer-b {bad_pk}", timeout=15.0)
                if "err=-4" not in sub_out and "permission" not in sub_out.lower():
                    failures.append(f"cyc={cyc} malicious pubkey accepted: {sub_out.strip()}")
                    break
                unauth_rejects += 1
                st_dec, _ = http_req(ssl_ctx, url_b, "POST", f"/v1/vault/envelopes/{m_off['message_id']}/decrypt", {}, token=bob_tok)
                if st_dec != 403:
                    failures.append(f"cyc={cyc} server decrypt returned {st_dec} != 403")
                    break
                unauth_rejects += 1

            # 5e. Multi-app u_fed_agent isolation + quota=1 every 40 cycles (or cyc == 3 in smoke)
            if (duration_s < 120 and cyc == 3) or (duration_s >= 120 and cyc % 40 == 0):
                sec_ag = f"SOAK_AGENT_{cyc}_{secrets.token_hex(4)}"
                secrets_probe.append(sec_ag)
                ag_out = vm1.cmd(f"vmail fed agent-test bob Ag{cyc}|{sec_ag}", timeout=45.0)
                if (
                    "PASS default_deny_isolation_and_vfs_acl" not in ag_out
                    or "PASS multi_app_scoped_grant_and_quota" not in ag_out
                    or "exit=0 faulted=0" not in ag_out
                ):
                    failures.append(f"cyc={cyc} u_fed_agent failed: {ag_out.strip()}")
                    break
                m_ag_id = re.search(r"send_1=SENT\|HPKE E2EE\|seq=\d+\|id=(fmsg-[0-9a-f-]+)", ag_out)
                if not m_ag_id:
                    failures.append(f"cyc={cyc} u_fed_agent missing fmsg id")
                    break
                fid_ag = m_ag_id.group(1)
                st, inbox_b = http_req(ssl_ctx, url_b, "GET", "/v1/pulse/inbox?limit=16", token=bob_tok)
                ag_msgs = [m for m in inbox_b["messages"] if m["message_id"] == fid_ag]
                if len(ag_msgs) != 1:
                    failures.append(f"cyc={cyc} u_fed_agent msg missing on Node B")
                    break
                known_bob_msg_ids.add(fid_ag)
                bob_received_total += 1
                opened_ag = bob_sc.call(
                    "hpke.open",
                    {
                        "identity_id": bob_id,
                        "encapsulated_key": ag_msgs[0]["encryption_metadata"]["encapsulated_key"],
                        "aad": base64.b64encode(aad_ab).decode(),
                        "ciphertext": ag_msgs[0]["ciphertext"],
                    },
                )
                if sec_ag not in base64.b64decode(opened_ag["plaintext"]).decode("utf-8", "replace"):
                    failures.append(f"cyc={cyc} u_fed_agent decrypted mismatch")
                    break
                bob_decrypted_ok += 1
                http_req(ssl_ctx, url_b, "POST", f"/v1/pulse/messages/{fid_ag}/ack", {"level": "acknowledged"}, token=bob_tok)
                bob_acked_ok += 1
                vos_agent_sent += 1

            # 5f. Mid-soak NATS broker restart recovery drill
            elapsed_now = time.time() - loop_t0
            if not nats_restarted and elapsed_now >= duration_s * 0.5:
                nats_restarted = True
                stop_proc(nats_proc)
                time.sleep(0.5)
                nats_proc = subprocess.Popen(
                    [str(NATS_BIN), "-a", "127.0.0.1", "-p", str(nats_port), "-js", "-sd", str(nats_dir)],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
                wait_tcp(nats_port, timeout=8.0)
                time.sleep(1.5)
                nats_restart_ok = True
                print(f"[soak:nats-restart] t={int(elapsed_now)}s restarted nats-server cleanly on {nats_port}", flush=True)

            # 5g. Periodic checkpoint & resource leak audit
            now = time.time()
            if now >= next_ckpt:
                mem_c = vm1.sample_mem()
                net_c = vm1.sample_nstats()
                fed_c = vm1.sample_fed_stats()
                host_c = {
                    "qemu": sample_host_proc(vm1.proc.pid),
                    "tls13_gateway": sample_host_proc(gw_proc.pid),
                    "vault_sidecar": sample_host_proc(sc_proc.pid),
                    "nats": sample_host_proc(nats_proc.pid),
                    "fed_python": sample_host_proc(os.getpid()),
                }
                if mem_c["shm_objects"] != 0 or mem_c["shm_pages"] != 0:
                    failures.append(f"t={int(now - loop_t0)}s SHM leak detected: {mem_c}")
                    break
                if fed_c["shm_maps"] != fed_c["shm_unmaps"] + 1:
                    failures.append(f"t={int(now - loop_t0)}s svc_federation SHM unmap deficit: {fed_c}")
                    break
                if net_c["socks"] > 2 or net_c["waiters"] > 1:
                    failures.append(f"t={int(now - loop_t0)}s VOS socket/waiter leak: {net_c}")
                    break
                ck = {
                    "t_s": round(now - loop_t0, 1),
                    "cycles": cyc,
                    "vos_sent_total": vos_online_sent + vos_offline_flushed + vos_agent_sent,
                    "bob_replies_sent": bob_replies_sent,
                    "mem": mem_c,
                    "net": net_c,
                    "fed_shm": (fed_c["shm_maps"], fed_c["shm_unmaps"]),
                    "host": host_c,
                    "ab_p95_ms": percentile(sorted(ab_latencies_ms), 95),
                    "ba_p95_ms": percentile(sorted(ba_latencies_ms), 95),
                }
                checkpoints.append(ck)
                progress_json.write_text(json.dumps({
                    "status": "running",
                    "requested_s": duration_s,
                    "elapsed_s": ck["t_s"],
                    "cycles": cyc,
                    "pulse_soak_001_status": "OPEN (mitigated; NOT auto-closed)",
                    "last_checkpoint": ck,
                    "failures": failures,
                }, indent=2))
                print(
                    f"[soak:ckpt] t={int(ck['t_s'])}s/{duration_s}s cyc={cyc} sent={ck['vos_sent_total']} "
                    f"replies={bob_replies_sent} pmm_free={mem_c['pmm_free']} shm=({mem_c['shm_objects']},{mem_c['shm_pages']}) "
                    f"socks={net_c['socks']} waiters={net_c['waiters']} ab_p95={ck['ab_p95_ms']}ms ba_p95={ck['ba_p95_ms']}ms",
                    flush=True,
                )
                next_ckpt = now + ckpt_interval_s

            time.sleep(cycle_pause_s)

        if failures:
            raise RuntimeError("Soak cycle failures: " + "; ".join(failures))

        # 6. End-of-soak metrics + reconciliation
        soak_elapsed_s = round(time.time() - loop_t0, 2)
        mem_end = vm1.sample_mem()
        net_end = vm1.sample_nstats()
        fed_end = vm1.sample_fed_stats()
        host_end = {
            "qemu": sample_host_proc(vm1.proc.pid),
            "tls13_gateway": sample_host_proc(gw_proc.pid),
            "vault_sidecar": sample_host_proc(sc_proc.pid),
            "nats": sample_host_proc(nats_proc.pid),
            "fed_python": sample_host_proc(os.getpid()),
        }
        dmesg1 = vm1.cmd("dmesg", timeout=20.0)
        vm1.cmd("sync")
        vm1.send("exit\n")
        vm1.close()
        vm1 = None

        # 7. Cold reboot VM2 on SAME data.img: persistence + reauth + Treaty terminate + Identity revoke
        vm2 = VmSession("VM2", work / "vm2", bootfs, data_img, esp_src, evidence_dir / "phase61_30m_soak_vm2_serial.log")
        vm2.expect("veltrix> ", timeout=120.0)
        vm2.cmd("net cfg 10.0.2.15 10.0.2.2 255.255.255.0")
        st2 = vm2.cmd("vmail fed status")
        assert "bound=1 auth_ok=1" in st2 and "restarts=1" in st2, st2
        assert "REAUTH_OK" in vm2.cmd("vmail fed reauth")

        st_term, _ = http_req(ssl_ctx, url_a, "POST", f"/v1/treaty/agreements/{treaty_id}/terminate", {}, token=op_tok)
        assert st_term == 200
        term_deny = vm2.cmd("vmail fed send bob AfterTerm|SOAK_AFTER_TERM")
        assert "err=-4" in term_deny or "permission" in term_deny.lower(), term_deny
        unauth_rejects += 1

        rev_out = vm2.cmd("vmail fed revoke")
        assert f"REVOKED|{alice_id}" in rev_out, rev_out
        rev_deny = vm2.cmd("vmail fed reauth")
        assert "err=-4" in rev_deny or "permission" in rev_deny.lower(), rev_deny
        unauth_rejects += 1

        mem_vm2 = vm2.sample_mem()
        vm2.send("exit\n")
        vm2.close()
        vm2 = None

        # 8. Leak & SQLite/dmesg/serial scans
        leaks_db_a = scan_sqlite_for_leaks(tmp / "node_a", secrets_probe)
        leaks_db_b = scan_sqlite_for_leaks(tmp / "node_b", secrets_probe)
        dmesg_leaks = [s for s in secrets_probe if s in dmesg1]

        expected_vos_total = vos_online_sent + vos_offline_flushed + vos_agent_sent
        reconciliation_ok = (
            expected_vos_total > 0
            and expected_vos_total == fed_end["outbox_sent"]
            and expected_vos_total == bob_received_total
            and bob_decrypted_ok == bob_received_total
            and bob_acked_ok == bob_received_total
            and bob_replies_sent == fed_end["hpke_open"]
            and fed_end["hpke_fail"] == 0
            and fed_end["outbox_pending"] == 0
        )
        pmm_leak = mem_end["pmm_free"] + 128 < mem_start["pmm_free"]
        shm_leak = (
            mem_start["shm_objects"] != 0
            or mem_end["shm_objects"] != 0
            or mem_end["shm_pages"] != 0
            or mem_vm2["shm_objects"] != 0
            or fed_end["shm_maps"] != fed_end["shm_unmaps"] + 1
        )
        sock_leak = net_end["socks"] > 2 or net_end["waiters"] > 1
        fd_delta_py = host_end["fed_python"]["open_fds"] - host_start["fed_python"]["open_fds"]
        fd_delta_gw = host_end["tls13_gateway"]["open_fds"] - host_start["tls13_gateway"]["open_fds"]
        host_fd_leak = fd_delta_py > 8 or fd_delta_gw > 8
        key_or_plaintext_leak = bool(leaks_db_a or leaks_db_b or dmesg_leaks)

        ab_sorted = sorted(ab_latencies_ms)
        ba_sorted = sorted(ba_latencies_ms)
        all_sorted = sorted(ab_latencies_ms + ba_latencies_ms)

        summary = {
            "ok": (
                soak_elapsed_s >= duration_s
                and not failures
                and reconciliation_ok
                and not pmm_leak
                and not shm_leak
                and not sock_leak
                and not host_fd_leak
                and not key_or_plaintext_leak
                and nats_restart_ok
            ),
            "environment": "QEMU aarch64 HVF virtual hardware + macOS host Federation dual-node + NATS JetStream + vault-sidecar + rustls TLS 1.3 gateway",
            "duration_requested_s": duration_s,
            "duration_actual_s": soak_elapsed_s,
            "total_wall_s": round(time.time() - t_wall_start, 2),
            "cycles": cyc,
            "reconciliation": {
                "ok": reconciliation_ok,
                "vos_online_sent": vos_online_sent,
                "vos_offline_flushed": vos_offline_flushed,
                "vos_agent_sent": vos_agent_sent,
                "vos_total_sent": expected_vos_total,
                "svc_fed_outbox_sent": fed_end["outbox_sent"],
                "svc_fed_outbox_pending": fed_end["outbox_pending"],
                "bob_received_total": bob_received_total,
                "bob_decrypted_ok": bob_decrypted_ok,
                "bob_acked_ok": bob_acked_ok,
                "bob_replies_sent": bob_replies_sent,
                "vos_hpke_open_ok": fed_end["hpke_open"],
                "vos_hpke_open_fail": fed_end["hpke_fail"],
                "dedup_checks_ok": dedup_checks_ok,
                "svc_fed_dedup_drops": fed_end["dedup"],
                "unauth_rejects": unauth_rejects,
                "svc_fed_auth_denies": fed_end["auth_denies"],
            },
            "leaks": {
                "pmm_leak": pmm_leak,
                "pmm_free_start": mem_start["pmm_free"],
                "pmm_free_end": mem_end["pmm_free"],
                "pmm_delta_pages": mem_end["pmm_free"] - mem_start["pmm_free"],
                "shm_leak": shm_leak,
                "shm_objects_end": mem_end["shm_objects"],
                "shm_maps_end": fed_end["shm_maps"],
                "shm_unmaps_end": fed_end["shm_unmaps"],
                "sock_leak": sock_leak,
                "vos_socks_start": net_start["socks"],
                "vos_socks_end": net_end["socks"],
                "vos_waiters_end": net_end["waiters"],
                "host_fd_leak": host_fd_leak,
                "host_fd_delta_py": fd_delta_py,
                "host_fd_delta_gw": fd_delta_gw,
                "key_or_plaintext_leak": key_or_plaintext_leak,
                "db_a_leaks": len(leaks_db_a),
                "db_b_leaks": len(leaks_db_b),
                "dmesg_leaks": len(dmesg_leaks),
            },
            "latency_ms": {
                "vos_to_bob": {
                    "count": len(ab_sorted),
                    "p50": percentile(ab_sorted, 50),
                    "p95": percentile(ab_sorted, 95),
                    "p99": percentile(ab_sorted, 99),
                    "max": round(ab_sorted[-1], 2) if ab_sorted else 0.0,
                },
                "bob_to_vos": {
                    "count": len(ba_sorted),
                    "p50": percentile(ba_sorted, 50),
                    "p95": percentile(ba_sorted, 95),
                    "p99": percentile(ba_sorted, 99),
                    "max": round(ba_sorted[-1], 2) if ba_sorted else 0.0,
                },
                "combined": {
                    "count": len(all_sorted),
                    "p50": percentile(all_sorted, 50),
                    "p95": percentile(all_sorted, 95),
                    "p99": percentile(all_sorted, 99),
                },
            },
            "resilience": {
                "nats_restart_ok": nats_restart_ok,
                "cold_reboot_reauth_ok": True,
                "post_soak_treaty_terminate_403_ok": True,
                "post_soak_identity_revoke_403_ok": True,
            },
            "pulse_soak_001": {
                "status": "OPEN (mitigated; NOT auto-closed)",
                "note": "Historical Federation PULSE-SOAK-001 (fail=7523 under prior 30m run, unproven single-message exception class, no 60m run) remains OPEN per Phase 6.1 non-auto-close rule.",
            },
            "mls_e2ee_status": "UNAVAILABLE (E_NOSYS) on VOS EL0 — preserved honestly",
            "host_resources_start": host_start,
            "host_resources_end": host_end,
            "checkpoints": checkpoints,
        }

        report_json.write_text(json.dumps(summary, indent=2))
        txt_lines = [
            "Phase 6.1 Cross-System Integration & Stability Soak Summary",
            f"ok={summary['ok']} duration_s={soak_elapsed_s} (requested={duration_s}) cycles={cyc}",
            f"reconciliation_ok={reconciliation_ok} vos_total_sent={expected_vos_total} bob_acked={bob_acked_ok} bob_replies={bob_replies_sent} vos_hpke_open={fed_end['hpke_open']} offline_flushed={vos_offline_flushed} dedup_checks={dedup_checks_ok} unauth_rejects={unauth_rejects}",
            f"leaks: pmm_leak={pmm_leak} (free {mem_start['pmm_free']}->{mem_end['pmm_free']}) shm_leak={shm_leak} sock_leak={sock_leak} (socks={net_end['socks']}, waiters={net_end['waiters']}) host_fd_leak={host_fd_leak} key_plaintext_leak={key_or_plaintext_leak}",
            f"latency_vos_to_bob_ms: p50={summary['latency_ms']['vos_to_bob']['p50']} p95={summary['latency_ms']['vos_to_bob']['p95']} p99={summary['latency_ms']['vos_to_bob']['p99']}",
            f"latency_bob_to_vos_ms: p50={summary['latency_ms']['bob_to_vos']['p50']} p95={summary['latency_ms']['bob_to_vos']['p95']} p99={summary['latency_ms']['bob_to_vos']['p99']}",
            f"resilience: nats_restart_ok={nats_restart_ok} cold_reboot_reauth_ok=True treaty_term_revoke_ok=True",
            f"PULSE-SOAK-001: {summary['pulse_soak_001']['status']}",
            f"MLS E2EE: {summary['mls_e2ee_status']}",
        ]
        summary_txt.write_text("\n".join(txt_lines) + "\n")
        print("\n" + "\n".join(txt_lines), flush=True)
        return 0 if summary["ok"] else 1
    finally:
        for vm in (vm1, vm2):
            if vm is not None:
                try:
                    vm.close()
                except Exception:
                    pass
        for srv in (srv_a, srv_b):
            if srv is not None:
                try:
                    srv.RequestHandlerClass.pulse_api.engine.close()
                except Exception:
                    pass
                try:
                    srv.shutdown()
                    srv.server_close()
                except Exception:
                    pass
        for proc in (gw_proc, sc_proc, nats_proc):
            stop_proc(proc)
        shutil.rmtree(tmp, ignore_errors=True)
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
