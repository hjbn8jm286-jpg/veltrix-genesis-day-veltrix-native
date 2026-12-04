#!/usr/bin/env python3
"""
Phase 7 Full End-to-End Real Integration Acceptance:
  V-Mail (QEMU AArch64 v_shell -> svc_federation EL0)
  -> VOS Native SDK (Ed25519 + RFC9180 HPKE) -> svc_net -> TCP/TLS 1.3 (tls13_gateway)
  -> Live Federation + Mail Node A (alpha.veltrix.test: SMTP/IMAP/JMAP/Treaty/Vault/Identity/Sovereign)
  <-> Live Federation + Mail Node B (beta.veltrix.test: SMTP/IMAP/JMAP/Treaty/Vault/Identity/Sovereign)
  + Live NATS JetStream + Live vault-sidecar + Python smtplib/imaplib standard clients.

Proves in real QEMU VOS:
  1. Email <-> Federation Identity binding via VOS EL0 (`vmail mail bind`).
  2. Dual-system route probing (`STANDARD TLS`, `FEDERATION HPKE E2EE`, `FEDERATION MLS E2EE UNAVAILABLE E_NOSYS`).
  3. VOS QEMU sending real Standard Email -> Node A DKIM sign -> SMTP STARTTLS -> Node B -> verified via standard `imaplib.IMAP4` STARTTLS + JMAP RFC 8620/8621 + SPF/DKIM/DMARC=pass.
  4. VOS QEMU sending real Federation HPKE E2EE Email -> sealed in VOS EL0 -> Treaty HTTPS -> Node B unified INBOX -> decrypted by Bob's `vault-sidecar`, with ZERO plaintext in Node A/B SQLite DBs.
  5. External standard SMTP sender (`smtplib` + STARTTLS + AUTH) & Bob HPKE reply -> VOS QEMU `vmail mail inbox`, `vmail mail search`, `vmail mail read` showing clear `[STANDARD TLS]` and `[FEDERATION HPKE E2EE]` labels + decrypted body + auth verdicts + zero SHM/secret leaks.
"""
from __future__ import annotations

import base64
from email.message import EmailMessage
import imaplib
import json
import os
import re
import secrets
import shutil
import smtplib
import socket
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
    str(VOS_ROOT.parent / "veltrix-federation"),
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

for pkg in ("core", "genesis", "identity", "vault", "pulse", "sovereign", "treaty", "mail"):
    p = str(FED_ROOT / pkg)
    if p not in sys.path:
        sys.path.insert(0, p)

from veltrix_federation_core.server import create_server  # noqa: E402
from veltrix_mail.dns_auth import SharedDnsHub  # noqa: E402
from veltrix_vault.sidecar_client import EndpointSidecar  # noqa: E402


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_port(host: str, port: int, timeout: float = 10.0) -> None:
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            with socket.create_connection((host, port), timeout=0.4):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {host}:{port} did not open within {timeout}s")


def gen_https_certs(d: Path) -> tuple[Path, Path, Path]:
    ca_key = d / "ca.key"
    ca_crt = d / "ca.crt"
    ca_ext = d / "ca.ext"
    srv_key = d / "srv.key"
    srv_csr = d / "srv.csr"
    srv_crt = d / "srv.crt"
    ext = d / "srv.ext"
    ca_ext.write_text(
        "[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n",
        encoding="utf-8",
    )
    ext.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid,issuer\n"
        "subjectAltName=DNS:localhost,IP:127.0.0.1\n",
        encoding="utf-8",
    )
    subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(ca_key)], check=True, capture_output=True)
    subprocess.run(
        ["openssl", "req", "-x509", "-new", "-key", str(ca_key), "-sha256", "-days", "7",
         "-subj", "/CN=Veltrix-P7-CA", "-config", str(ca_ext), "-extensions", "v3_ca", "-out", str(ca_crt)],
        check=True, capture_output=True,
    )
    subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(srv_key)], check=True, capture_output=True)
    subprocess.run(["openssl", "req", "-new", "-key", str(srv_key), "-subj", "/CN=localhost", "-out", str(srv_csr)], check=True, capture_output=True)
    subprocess.run(
        ["openssl", "x509", "-req", "-in", str(srv_csr), "-CA", str(ca_crt), "-CAkey", str(ca_key),
         "-CAcreateserial", "-out", str(srv_crt), "-days", "7", "-sha256", "-extfile", str(ext)],
        check=True, capture_output=True,
    )
    return ca_crt, srv_crt, srv_key


class VmSession:
    def __init__(self, name: str, work: Path, bootfs: Path, data_img: Path, esp_src: Path):
        self.name = name
        self.work = work
        self.work.mkdir(parents=True, exist_ok=True)
        esp_copy = work / "esp"
        if esp_copy.exists():
            shutil.rmtree(esp_copy)
        shutil.copytree(esp_src, esp_copy)
        vars_copy = work / "vars.fd"
        shutil.copy2(EFI_VARS, vars_copy)

        cmd = [
            QEMU_BIN,
            "-machine", "virt,gic-version=3",
            "-accel", "hvf",
            "-cpu", "host",
            "-m", "512M",
            "-nographic",
            "-serial", "stdio",
            "-monitor", "none",
            "-global", "virtio-mmio.force-legacy=false",
            "-drive", f"if=pflash,format=raw,readonly=on,file={EFI_CODE}",
            "-drive", f"if=pflash,format=raw,file={vars_copy}",
            "-drive", f"format=raw,file=fat:rw:{esp_copy}",
            "-drive", f"if=none,id=bootdisk,format=raw,readonly=on,file={bootfs}",
            "-device", "virtio-blk-device,drive=bootdisk",
            "-drive", f"if=none,id=datablk,format=raw,file={data_img}",
            "-device", "virtio-blk-device,drive=datablk",
            "-device", "virtio-rng-device",
            "-netdev", "user,id=net0",
            "-device", "virtio-net-device,netdev=net0,mac=52:54:00:70:70:01",
        ]
        self.p = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
        )
        assert self.p.stdout is not None
        os.set_blocking(self.p.stdout.fileno(), False)
        self.buf = bytearray()
        self.pos = 0

    def pump(self) -> None:
        if not self.p.stdout:
            return
        while True:
            try:
                chunk = self.p.stdout.read(8192)
            except BlockingIOError:
                break
            if not chunk:
                break
            self.buf.extend(chunk)

    def expect(self, token: str, timeout: float = 40.0) -> str:
        t0 = time.time()
        tb = token.encode("utf-8")
        while time.time() - t0 < timeout:
            self.pump()
            idx = self.buf.find(tb, self.pos)
            if idx != -1:
                seg = bytes(self.buf[self.pos:idx + len(tb)]).decode("utf-8", "replace")
                self.pos = idx + len(tb)
                return seg
            if self.p.poll() is not None:
                self.pump()
                break
            time.sleep(0.03)
        tail = bytes(self.buf[max(0, self.pos - 500):]).decode("utf-8", "replace")
        raise TimeoutError(f"[{self.name}] timeout waiting for {token!r}; tail:\n{tail}")

    def send(self, text: str, delay: float = 0.006) -> None:
        assert self.p.stdin
        for ch in text.encode("utf-8"):
            self.p.stdin.write(bytes([ch]))
            self.p.stdin.flush()
            if delay > 0:
                time.sleep(delay)

    def cmd(self, line: str, timeout: float = 40.0) -> str:
        self.send(line + "\n", delay=0.004)
        return self.expect("veltrix> ", timeout=timeout)

    def text(self) -> str:
        self.pump()
        return self.buf.decode("utf-8", "replace")

    def close(self) -> None:
        if self.p.poll() is None:
            try:
                self.p.terminate()
                self.p.wait(timeout=3)
            except Exception:
                self.p.kill()
                self.p.wait()


def http_req(
    ssl_ctx: ssl.SSLContext,
    base: str,
    method: str,
    path: str,
    body: dict | None = None,
    token: str | None = None,
    basic: tuple[str, str] | None = None,
) -> tuple[int, dict]:
    headers = {}
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    elif basic:
        headers["Authorization"] = "Basic " + base64.b64encode(f"{basic[0]}:{basic[1]}".encode("utf-8")).decode("ascii")
    req = urllib.request.Request(base + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=10, context=ssl_ctx) as r:
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"ok": False, "raw": raw}


def main() -> int:
    for req_path in (NATS_BIN, SIDECAR_BIN, TLS_GW_BIN):
        if not req_path.exists():
            print(f"MISSING binary: {req_path}", file=sys.stderr)
            return 2

    bootfs = VOS_ROOT / "target/disks/bootfs.img"
    esp_src = VOS_ROOT / "esp"
    work = VOS_ROOT / "target/qemu-p7-mail-e2e"
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)

    results: list[tuple[str, bool, str]] = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        results.append((name, bool(ok), detail))
        mark = "PASS" if ok else "FAIL"
        print(f"{mark} {name}" + (f" ({detail})" if detail else ""), flush=True)
        if not ok:
            raise AssertionError(f"Failed check: {name}: {detail}")

    tmp = Path(tempfile.mkdtemp(prefix="vf-p7-vos-e2e-"))
    nats_proc = None
    gw_proc = None
    sc_proc = None
    srv_a = None
    srv_b = None
    vm1 = None

    try:
        nats_port = free_port()
        port_a_https = free_port()
        port_a_edge = free_port()
        port_b_https = free_port()
        gw_port = 18445

        nats_dir = tmp / "nats"
        nats_dir.mkdir()
        nats_proc = subprocess.Popen(
            [str(NATS_BIN), "-js", "-p", str(nats_port), "-sd", str(nats_dir)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        wait_port("127.0.0.1", nats_port)

        ca_crt, srv_crt, srv_key = gen_https_certs(tmp)
        ssl_ctx = ssl.create_default_context(cafile=str(ca_crt))
        dns_hub = SharedDnsHub()
        op_tok = "tok-op-p7-vos-e2e"

        def mk_cfg(name: str, host: str, port: int, edge_port: int | None = None) -> dict:
            d = tmp / name
            d.mkdir(parents=True, exist_ok=True)
            sc = {
                "host": "127.0.0.1",
                "port": port,
                "bind_public": False,
                "tls_cert": str(srv_crt),
                "tls_key": str(srv_key),
                "tls_ca": str(ca_crt),
            }
            if edge_port is not None:
                sc["edge_http_port"] = edge_port
            return {
                "project": {"name": name, "motto": "phase7"},
                "server": sc,
                "security": {
                    "require_auth": True,
                    "tokens": {
                        op_tok: {"principal_id": "prin-op-p7", "roles": ["operator", "domain_admin"]},
                    },
                },
                "genesis": {"data_dir": str(d)},
                "pulse": {"broker_url": f"nats://127.0.0.1:{nats_port}", "connect_broker": True},
                "mail": {
                    "hostname": host,
                    "shared_dns_hub": dns_hub,
                    "enable_servers": True,
                    "smtp_port": 0,
                    "imap_port": 0,
                },
                "logging": {"level": "WARNING", "json": True},
            }

        srv_a = create_server(mk_cfg("node_a", "mail.alpha.veltrix.test", port_a_https, edge_port=port_a_edge))
        srv_b = create_server(mk_cfg("node_b", "mail.beta.veltrix.test", port_b_https))
        threading.Thread(target=srv_a.serve_forever, daemon=True).start()
        threading.Thread(target=srv_b.serve_forever, daemon=True).start()
        url_a = f"https://127.0.0.1:{port_a_https}"
        url_b = f"https://127.0.0.1:{port_b_https}"
        wait_port("127.0.0.1", port_a_https)
        wait_port("127.0.0.1", port_a_edge)
        wait_port("127.0.0.1", port_b_https)

        gw_proc = subprocess.Popen(
            [str(TLS_GW_BIN), "--listen", f"127.0.0.1:{gw_port}", "--upstream", f"127.0.0.1:{port_a_edge}"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        wait_port("127.0.0.1", gw_port)

        # Provision Bob on Node B via real vault-sidecar (endpoint-owned HPKE keys)
        sc_sock = tmp / "bob_sidecar.sock"
        sc_tok = secrets.token_hex(24)
        sc_state = tmp / "bob_sidecar_state"
        sc_state.mkdir(parents=True, exist_ok=True)
        sc_proc = subprocess.Popen(
            [str(SIDECAR_BIN), "--listen", str(sc_sock), "--token", sc_tok, "--state-dir", str(sc_state)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        t_sc = time.time()
        while time.time() - t_sc < 8.0 and not sc_sock.exists():
            time.sleep(0.05)
        bob_sc = EndpointSidecar(sc_sock, sc_tok)

        st, reg_b = http_req(ssl_ctx, url_b, "POST", "/v1/identity/register", {"identity_type": "HUMAN", "display_name": "Peer Bob", "metadata": {"email": "bob@beta.veltrix.test"}})
        check("Node B registers Bob Identity", st == 200)
        bob_id = reg_b["identity"]["identity_id"]
        bob_kid = reg_b["identity"]["keys"][0]["key_id"]
        st, chl_b = http_req(ssl_ctx, url_b, "POST", "/v1/identity/challenge", {"identity_id": bob_id, "key_id": bob_kid, "service": "veltrix-federation", "purpose": "auth"})
        sig_b = srv_b.RequestHandlerClass.identity_api.engine.sign_registered_challenge(bob_id, bob_kid, chl_b["challenge"]["challenge_id"])["signature"]
        st, ver_b = http_req(ssl_ctx, url_b, "POST", "/v1/identity/verify", {"identity_id": bob_id, "key_id": bob_kid, "challenge_id": chl_b["challenge"]["challenge_id"], "signature": sig_b})
        bob_tok = ver_b["session_token"]
        bob_hpke = bob_sc.call("hpke.generate", {"identity_id": bob_id})
        bob_pk = bob_hpke["public_key"]
        st, _ = http_req(
            ssl_ctx, url_b, "POST", "/v1/vault/keys/register",
            {
                "owner_identity_id": bob_id,
                "domain_id": "dom-beta",
                "key_type": "identity_encryption",
                "algorithm": "X25519",
                "key_purpose": "e2e",
                "public_key": bob_pk,
                "secure_storage_reference": "sidecar://bob",
                "trust_binding": {"confirmed": True, "source": "sidecar"},
            },
            token=bob_tok,
        )
        check("Node B Vault stores Bob X25519 pk", st == 200)

        # Bootstrap Sovereign & Treaty between dom-alpha and dom-beta
        st, boot_a = http_req(ssl_ctx, url_a, "POST", "/v1/treaty/bootstrap", {"domain_id": "dom-alpha", "domain_name": "alpha.veltrix.test", "identity_id": "prin-op-p7", "gateway_endpoint": url_a}, token=op_tok)
        check("Node A Treaty bootstrap", st == 200)
        st, boot_b = http_req(ssl_ctx, url_b, "POST", "/v1/treaty/bootstrap", {"domain_id": "dom-beta", "domain_name": "beta.veltrix.test", "identity_id": "prin-op-p7", "gateway_endpoint": url_b}, token=op_tok)
        check("Node B Treaty bootstrap", st == 200)
        srv_a.RequestHandlerClass.sovereign_api.engine.bootstrap_domain("dom-alpha", "prin-op-p7", mode="owner")
        srv_b.RequestHandlerClass.sovereign_api.engine.bootstrap_domain("dom-beta", "prin-op-p7", mode="owner")
        http_req(ssl_ctx, url_b, "POST", "/v1/sovereign/capabilities/grant", {"holder_identity_id": bob_id, "domain_scope": "dom-beta", "action_scope": "pulse.publish"}, token=op_tok)

        http_req(ssl_ctx, url_a, "POST", "/v1/treaty/peers/import", {"descriptor": boot_b["descriptor"], "auto_trust": True}, token=op_tok)
        http_req(ssl_ctx, url_b, "POST", "/v1/treaty/peers/import", {"descriptor": boot_a["descriptor"], "auto_trust": True}, token=op_tok)
        http_req(ssl_ctx, url_a, "POST", "/v1/treaty/peers/verify", {"domain_id": "dom-beta"}, token=op_tok)
        st, prop = http_req(
            ssl_ctx, url_a, "POST", "/v1/treaty/proposals",
            {
                "to_domain_id": "dom-beta",
                "treaty_type": "communication",
                "body": {"permissions": {"dom-alpha": ["federation.message.send"], "dom-beta": ["federation.message.send"]}, "quotas": {"max_message_rate": 5000, "max_payload_bytes": 65536}},
                "push": True,
            },
            token=op_tok,
        )
        pid = prop["proposal_id"]
        http_req(ssl_ctx, url_b, "POST", f"/v1/treaty/proposals/{pid}/accept", {}, token=op_tok)
        http_req(ssl_ctx, url_a, "POST", f"/v1/treaty/proposals/{pid}/sign", {}, token=op_tok)
        http_req(ssl_ctx, url_b, "POST", f"/v1/treaty/proposals/{pid}/sign", {}, token=op_tok)
        st, ags = http_req(ssl_ctx, url_a, "GET", "/v1/treaty/agreements", token=op_tok)
        treaty_id = ags["agreements"][0]["treaty_id"]
        check("Bilateral Treaty active", st == 200 and ags["agreements"][0]["status"] == "active", treaty_id)

        # Register Mail Domains & Accounts (Alice unbound yet; Bob bound; Carol pure standard email)
        smtp_a = srv_a.smtp_server.port  # type: ignore[attr-defined]
        smtp_b = srv_b.smtp_server.port  # type: ignore[attr-defined]
        imap_b = srv_b.imap_server.port  # type: ignore[attr-defined]
        check("Register alpha.veltrix.test mail domain", http_req(ssl_ctx, url_a, "POST", "/v1/mail/domains", {"domain_name": "alpha.veltrix.test", "domain_id": "dom-alpha", "mx_port": smtp_a}, token=op_tok)[0] == 200)
        check("Register beta.veltrix.test mail domain", http_req(ssl_ctx, url_b, "POST", "/v1/mail/domains", {"domain_name": "beta.veltrix.test", "domain_id": "dom-beta", "mx_port": smtp_b}, token=op_tok)[0] == 200)
        check("Create alice@alpha.veltrix.test", http_req(ssl_ctx, url_a, "POST", "/v1/mail/accounts", {"email_address": "alice@alpha.veltrix.test", "password": "AliceMailPass-77"}, token=op_tok)[0] == 200)
        check("Create bob@beta.veltrix.test (Federation bound)", http_req(ssl_ctx, url_b, "POST", "/v1/mail/accounts", {"email_address": "bob@beta.veltrix.test", "password": "BobMailPass-88", "identity_id": bob_id, "vault_hpke_pk": bob_pk, "routing_policy": "auto"}, token=op_tok)[0] == 200)
        check("Create carol@beta.veltrix.test (standard email only)", http_req(ssl_ctx, url_b, "POST", "/v1/mail/accounts", {"email_address": "carol@beta.veltrix.test", "password": "CarolMailPass-99"}, token=op_tok)[0] == 200)

        # Boot QEMU VOS VM
        data_img = work / "data.img"
        data_img.write_bytes(b"\x00" * (4096 * 512))
        vm1 = VmSession("VM1", work / "vm1", bootfs, data_img, esp_src)
        vm1.expect("[awakening] Interactive Veltrix OS Alpha ready", timeout=120.0)
        vm1.expect("veltrix> ", timeout=30.0)
        check("VM1 reaches v_shell + svc_federation online", "[svc:fed] online" in vm1.text())
        out_net = vm1.cmd("net cfg 10.0.2.15 10.0.2.2 255.255.255.0")
        check("VM1 net cfg applied", "[net] cfg applied" in out_net, f"out={out_net!r}\ntext={vm1.text()[-1200:]!r}")

        cfg_out = vm1.cmd(f"vmail fed config 10.0.2.2 {gw_port} vos-peer.local dom-alpha {treaty_id}")
        check("vmail fed config verifies TLS 1.3 gateway", "OK|TLS1.3|" in cfg_out, cfg_out.strip())

        bind_out = vm1.cmd("vmail fed bind VOS-Alice-P7")
        m_bind = re.search(r"BOUND\|id=([^|\s]+)\|key=([^|\s]+)\|hpke_pk=([A-Za-z0-9+/=]+)", bind_out)
        check("vmail fed bind succeeds with VOS EL0 keys", m_bind is not None, bind_out.strip())
        assert m_bind is not None
        alice_id, alice_hpke_pk = m_bind.group(1), m_bind.group(3)
        http_req(ssl_ctx, url_a, "POST", "/v1/sovereign/capabilities/grant", {"holder_identity_id": alice_id, "domain_scope": "dom-alpha", "action_scope": "pulse.publish"}, token=op_tok)

        # Bind Alice's email <-> Federation Identity inside VOS QEMU
        mb_out = vm1.cmd("vmail mail bind alice@alpha.veltrix.test AliceMailPass-77")
        check("vmail mail bind succeeds with password check + Vault pubkey", f"MAIL_BOUND|email=alice@alpha.veltrix.test|id={alice_id}" in mb_out, mb_out.strip())

        # Route probes + honest MLS E_NOSYS
        rc_carol = vm1.cmd("vmail mail route carol@beta.veltrix.test")
        check("Route to carol@beta.veltrix.test selects STANDARD TLS", "sec=STANDARD TLS|channel=standard_smtp|available=true" in rc_carol, rc_carol.strip())
        rc_bob = vm1.cmd("vmail mail route bob@beta.veltrix.test")
        check("Route to bob@beta.veltrix.test selects FEDERATION HPKE E2EE", "sec=FEDERATION HPKE E2EE|channel=federation_hpke_e2ee|available=true" in rc_bob, rc_bob.strip())
        rc_mls = vm1.cmd("vmail mail send-mls bob@beta.veltrix.test Probe")
        check("vmail mail send-mls returns honest E_NOSYS", "FEDERATION MLS E2EE UNAVAILABLE (E_NOSYS)" in rc_mls, rc_mls.strip())

        # 1. VOS QEMU sends STANDARD Email to carol@beta.veltrix.test -> real SMTP STARTTLS + DKIM/SPF/DMARC -> verified by imaplib + JMAP
        STD_SECRET = "VOS_GLOBAL_STD_SMTP_9101"
        s_std = vm1.cmd(f"vmail mail send carol@beta.veltrix.test GlobalStdSubj|{STD_SECRET}")
        check("VOS sends Standard Email cleanly", "SENT|STANDARD TLS|standard_smtp|" in s_std, s_std.strip())

        # Verify via standard Python imaplib.IMAP4 + STARTTLS as Carol
        ca_ctx_b = ssl.create_default_context(cafile=str(srv_b.mail_engine.tls.ca_crt_path))  # type: ignore[attr-defined]
        carol_got = False
        deadline = time.time() + 10.0
        while time.time() < deadline and not carol_got:
            with imaplib.IMAP4("127.0.0.1", imap_b) as im:
                im.starttls(ssl_context=ca_ctx_b)
                im.login("carol@beta.veltrix.test", "CarolMailPass-99")
                im.select("INBOX")
                typ, data = im.search(None, "ALL")
                if typ == "OK" and data[0]:
                    typ2, msg_data = im.fetch(b"1", "(RFC822)")
                    raw_email = msg_data[0][1]
                    if STD_SECRET.encode() in raw_email and b"dkim=pass" in raw_email and b"spf=pass" in raw_email and b"dmarc=pass" in raw_email:
                        carol_got = True
                        break
            time.sleep(0.15)
        check("Carol receives VOS email via imaplib STARTTLS with SPF/DKIM/DMARC=pass", carol_got)

        # Verify via JMAP discovery (/.well-known/jmap) + Email/query+get on Node B as Carol
        st_wk, wk = http_req(ssl_ctx, url_b, "GET", "/.well-known/jmap", basic=("carol@beta.veltrix.test", "CarolMailPass-99"))
        check("JMAP /.well-known/jmap session discovery succeeds", st_wk == 200 and "urn:ietf:params:jmap:mail" in (wk.get("primaryAccounts") or {}), str(wk))
        carol_jmap_acc = wk["primaryAccounts"]["urn:ietf:params:jmap:mail"]
        st_j, j_resp = http_req(
            ssl_ctx, url_b, "POST", "/v1/mail/jmap",
            {"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
             "methodCalls": [["Email/query", {"accountId": carol_jmap_acc, "filter": {"text": STD_SECRET}}, "q0"],
                             ["Email/get", {"accountId": carol_jmap_acc, "#ids": {"resultOf": "q0", "name": "Email/query", "path": "/ids"}}, "g0"]]},
            basic=("carol@beta.veltrix.test", "CarolMailPass-99"),
        )
        check("JMAP Email/query+get finds VOS email for Carol", st_j == 200 and len(j_resp["methodResponses"][1][1]["list"]) == 1, str(j_resp))

        # 2. VOS QEMU sends FEDERATION HPKE E2EE Email to bob@beta.veltrix.test -> sealed inside EL0 -> Treaty -> vault-sidecar open!
        HPKE_SECRET = "VOS_GLOBAL_HPKE_SECRET_7331"
        s_hpke = vm1.cmd(f"vmail mail send bob@beta.veltrix.test GlobalHpkeSubj|{HPKE_SECRET}")
        check("VOS sends FEDERATION HPKE E2EE mail across Treaty", "SENT|FEDERATION HPKE E2EE|federation_treaty|" in s_hpke, s_hpke.strip())

        # Verify ZERO plaintext in ALL Node A & Node B SQLite databases
        leaks = []
        for db in list((tmp / "node_a").glob("*.sqlite3")) + list((tmp / "node_b").glob("*.sqlite3")):
            if HPKE_SECRET.encode() in db.read_bytes():
                leaks.append(str(db))
        check("Zero HPKE plaintext in Node A / Node B SQLite DBs", len(leaks) == 0, f"leaks={leaks}")

        st_bm, b_msgs = http_req(ssl_ctx, url_b, "GET", "/v1/mail/messages?mailbox=INBOX", token=bob_tok)
        check("Bob unified INBOX has HPKE E2EE mail", st_bm == 200 and any(m["security_level"] == "FEDERATION HPKE E2EE" for m in b_msgs["messages"]))
        bm0 = [m for m in b_msgs["messages"] if m["security_level"] == "FEDERATION HPKE E2EE"][-1]
        env_b = bm0["hpke_envelope"]
        opened_b = bob_sc.call(
            "hpke.open",
            {
                "identity_id": bob_id,
                "encapsulated_key": env_b["encapsulated_key"],
                "aad": env_b["aad_b64"],
                "ciphertext": env_b["ciphertext"],
            },
        )
        pt_b = base64.b64decode(opened_b["plaintext"]).decode("utf-8")
        check("Bob vault-sidecar decrypts VOS HPKE mail", HPKE_SECRET in pt_b and "GlobalHpkeSubj" in pt_b)

        # 3. External Carol (smtplib STARTTLS) + Bob (HPKE reply) -> VOS QEMU unified INBOX + search + read!
        CAROL_SECRET = "CAROL_EXTERNAL_SMTP_MSG_5542"
        em_carol = EmailMessage()
        em_carol["From"] = "carol@beta.veltrix.test"
        em_carol["To"] = "alice@alpha.veltrix.test"
        em_carol["Subject"] = "ExternalSmtpGreeting"
        em_carol.set_content(CAROL_SECRET)
        with smtplib.SMTP("127.0.0.1", smtp_b, timeout=8) as sc:
            sc._host = "mail.beta.veltrix.test"  # noqa: SLF001
            sc.starttls(context=ca_ctx_b)
            sc.ehlo("client.beta.veltrix.test")
            sc.login("carol@beta.veltrix.test", "CarolMailPass-99")
            sc.send_message(em_carol)

        # Wait for Node B async queue worker to deliver Carol's SMTP STARTTLS mail to Alice
        t_wait = time.time() + 10.0
        alice_std_id = None
        while time.time() < t_wait:
            _, a_msgs = http_req(ssl_ctx, url_a, "GET", "/v1/mail/messages?mailbox=INBOX", basic=("alice@alpha.veltrix.test", "AliceMailPass-77"))
            std_hits = [m for m in a_msgs.get("messages", []) if CAROL_SECRET in (m.get("text_body") or "")]
            if std_hits:
                alice_std_id = std_hits[-1]["msg_id"]
                break
            time.sleep(0.15)
        check("Node A receives Carol external SMTP STARTTLS email", alice_std_id is not None)

        # Bob sends HPKE E2EE reply to Alice
        BOB_REPLY_SECRET = "BOB_HPKE_MAIL_REPLY_8824"
        aad_ba = f"vf-mail/v1|{bob_id}|{alice_id}".encode("utf-8")
        pt_ba = f"Subject: BobHpkeReply\n\n{BOB_REPLY_SECRET}".encode("utf-8")
        sealed_ba = bob_sc.call(
            "hpke.seal",
            {
                "recipient_public_key": alice_hpke_pk,
                "aad": base64.b64encode(aad_ba).decode("ascii"),
                "plaintext": base64.b64encode(pt_ba).decode("ascii"),
            },
        )
        st_rep, rep_res = http_req(
            ssl_ctx, url_b, "POST", "/v1/mail/send",
            {
                "to": ["alice@alpha.veltrix.test"],
                "policy": "federation_required",
                "hpke_envelope": {
                    "suite": "HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305",
                    "encapsulated_key": sealed_ba["encapsulated_key"],
                    "ciphertext": sealed_ba["ciphertext"],
                    "aad_b64": base64.b64encode(aad_ba).decode("ascii"),
                },
            },
            token=bob_tok,
        )
        check("Bob sends HPKE reply via /v1/mail/send", st_rep == 200 and rep_res.get("ok"))

        # Check VOS QEMU unified INBOX displays BOTH [STANDARD TLS] and [FEDERATION HPKE E2EE] decrypted!
        inbox_vos = vm1.cmd("vmail mail inbox", timeout=45.0)
        check(
            "VOS unified inbox shows [STANDARD TLS] + [FEDERATION HPKE E2EE] decrypted",
            "[STANDARD TLS]" in inbox_vos
            and CAROL_SECRET in inbox_vos
            and "[FEDERATION HPKE E2EE]" in inbox_vos
            and BOB_REPLY_SECRET in inbox_vos,
            inbox_vos.strip(),
        )

        srch_vos = vm1.cmd("vmail mail search CAROL_EXTERNAL")
        check("VOS FTS5 mail search finds Carol email", CAROL_SECRET in srch_vos and "[STANDARD TLS]" in srch_vos, srch_vos.strip())

        m_hpke_id = re.search(r"\[FEDERATION HPKE E2EE\]\s+(mmsg-[a-z0-9-]+)", inbox_vos)
        check("Extracted HPKE msg_id from VOS inbox", m_hpke_id is not None)
        assert m_hpke_id is not None and alice_std_id is not None

        rd_std = vm1.cmd(f"vmail mail read {alice_std_id}")
        check("VOS read standard email shows Security: [STANDARD TLS] & spf/dkim/dmarc=pass",
              "Security: [STANDARD TLS]" in rd_std and "spf=pass dkim=pass dmarc=pass" in rd_std and CAROL_SECRET in rd_std and f"{CAROL_SECRET}?" not in rd_std,
              rd_std.strip())

        rd_hpke = vm1.cmd(f"vmail mail read {m_hpke_id.group(1)}")
        check("VOS read HPKE email decrypts locally & labels [FEDERATION HPKE E2EE]",
              "Security: [FEDERATION HPKE E2EE]" in rd_hpke and BOB_REPLY_SECRET in rd_hpke and "BobHpkeReply" in rd_hpke,
              rd_hpke.strip())

        stats = vm1.cmd("vmail fed stats")
        check("svc_federation stats shows bound mail & zero mail password persistence", "mail=alice@alpha.veltrix.test" in stats and "AliceMailPass-77" not in stats)
        mem = vm1.cmd("mem")
        check("Zero SHM leak in VOS", "SHM: objects=0 pages=0" in mem)
        dmesg = vm1.cmd("dmesg")
        check("dmesg audit contains vmail_global_bound without secrets", "vmail_global_bound" in dmesg and HPKE_SECRET not in dmesg and "AliceMailPass-77" not in dmesg)

        vm1.send("exit\n")
        vm1.close()

        print(f"\nALL PHASE 7 VOS GLOBAL MAIL E2E CHECKS PASSED ({len(results)}/{len(results)})", flush=True)
        return 0
    finally:
        if vm1 is not None:
            try:
                vm1.close()
            except Exception:
                pass
        for srv in (srv_a, srv_b):
            if srv is not None:
                try:
                    srv.shutdown()
                    srv.server_close()
                except Exception:
                    pass
        for proc in (gw_proc, sc_proc):
            if proc is not None and proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=3)
                except Exception:
                    proc.kill()
        if nats_proc is not None and nats_proc.poll() is None:
            try:
                nats_proc.terminate()
                nats_proc.wait(timeout=3)
            except Exception:
                nats_proc.kill()
        shutil.rmtree(tmp, ignore_errors=True)
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
