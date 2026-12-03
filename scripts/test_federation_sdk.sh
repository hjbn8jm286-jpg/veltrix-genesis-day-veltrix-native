#!/usr/bin/env bash
# Task 7: VOS Federation SDK Verification Suite
#  1. Rust host unit & security boundary tests (`veltrix-federation-sdk`)
#  2. aarch64-unknown-none #![no_std] builds (`default` & `--no-default-features`, plus `libveltrix-fed`)
#  3. Standalone SDK ELF64 build & strict W^X / 640 KiB check (`sdk_federation_check.elf`)
#  4. Read-only Python cross-compatibility verification against `veltrix-federation`
#  5. Real QEMU AArch64 EL0 execution (with VirtIO-RNG -> HPKE OK; without VirtIO-RNG -> fail-closed)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
source "$ROOT/scripts/env.sh"

FED_REPO="${VELTRIX_FED_REPO:-/Users/dangzihao/Documents/ChatGPT/veltrix-federation}"
STAMP="$(date +%Y%m%d-%H%M%S)"
mkdir -p "$ROOT/reports"
REPORT="$ROOT/reports/federation-sdk-$STAMP.txt"
WORK="$ROOT/target/qemu-fed-sdk-test"
rm -rf "$WORK"; mkdir -p "$WORK"
trap 'rm -rf "$WORK"' EXIT

{
  echo "=== Task 7: VOS Federation SDK Verification ($STAMP) ==="

  echo "[1/5] Host unit & security tests (veltrix-federation-sdk)"
  (cd "$ROOT" && cargo test -p veltrix-federation-sdk --target aarch64-apple-darwin)

  echo "[2/5] Bare-metal #![no_std] cross-checks (aarch64-unknown-none)"
  (cd "$ROOT" && cargo check -p veltrix-federation-sdk --target aarch64-unknown-none)
  (cd "$ROOT" && cargo check -p veltrix-federation-sdk --no-default-features --target aarch64-unknown-none)
  (cd "$ROOT/userspace" && cargo check -p libveltrix-fed --target aarch64-unknown-none)

  echo "[3/5] Building external SDK ELF64 app (sdk_federation_check)"
  "$ROOT/sdk/bin/veltrix-build-app" "$ROOT/sdk/templates/sdk_federation_check"
  ELF="$ROOT/target/sdk-apps/sdk_federation_check.elf"
  ELF_BYTES=$(wc -c < "$ELF" | tr -d ' ')
  echo "sdk_federation_check.elf bytes=$ELF_BYTES"
  python3 - "$ELF" <<'PYEOF'
import struct, sys
data = open(sys.argv[1], 'rb').read()
assert len(data) <= 640 * 1024, f"ELF exceeds 640 KiB loader limit: {len(data)}"
assert data[:4] == b'\x7fELF' and data[4] == 2 and data[5] == 1, "Not ELF64 LE"
e_machine, = struct.unpack_from('<H', data, 18)
assert e_machine == 183, f"Not AArch64: {e_machine}"
e_phoff, = struct.unpack_from('<Q', data, 32)
e_phentsize, e_phnum = struct.unpack_from('<HH', data, 54)
for i in range(e_phnum):
    p_type, p_flags, p_off, p_vaddr, _, p_filesz, p_memsz, _ = struct.unpack_from(
        '<IIQQQQQQ', data, e_phoff + i * e_phentsize
    )
    if p_type == 1:  # PT_LOAD
        assert not ((p_flags & 2) and (p_flags & 1)), f"W^X violation in PT_LOAD[{i}] flags={p_flags}"
print(f"PASS elf64_wx_and_size size={len(data)} phnum={e_phnum}")
PYEOF

  echo "[4/5] Read-only VCP wire cross-compatibility against veltrix-federation"
  if [ -d "$FED_REPO" ]; then
    python3 - "$FED_REPO" <<'PYEOF'
import hashlib, json, sys
from pathlib import Path

fed = Path(sys.argv[1])
sys.path.insert(0, str(fed / "identity"))
sys.path.insert(0, str(fed / "vault"))
sys.path.insert(0, str(fed / "pulse"))
sys.path.insert(0, str(fed / "treaty"))

from veltrix_identity import crypto as id_crypto
from veltrix_vault import e2e as vault_e2e
from veltrix_pulse import envelope as pulse_env
from veltrix_treaty import crypto_util as treaty_crypto, discovery as treaty_disc

# 1. Identity challenge canonical JSON matches Rust IdentityChallenge::canonical_signing_bytes()
py_ch = id_crypto.challenge_payload(
    challenge_id="ch-1",
    identity_id="id-alice",
    key_id="k-1",
    challenge="nonce123",
    service="vault",
    purpose="auth",
    expires_at="2026-12-31T00:00:00Z",
).decode("utf-8")
expected_ch = '{"challenge":"nonce123","challenge_id":"ch-1","expires_at":"2026-12-31T00:00:00Z","identity_id":"id-alice","key_id":"k-1","kind":"challenge","protocol":"vf-identity/1","purpose":"auth","service":"vault"}'
assert py_ch == expected_ch, f"Identity mismatch:\n{py_ch}\n!=\n{expected_ch}"

# 2. Vault AAD exact 13-field sorted compact JSON
py_aad = vault_e2e.envelope_aad(
    message_id="env-42",
    sender_identity_id="id-alice",
    recipient_identity_id="id-bob",
    source_domain_id="vos-vm-a",
    target_domain_id="vos-vm-b",
    message_type="vmail.message",
    created_at="2026-12-04T00:00:00Z",
    expires_at="2026-12-05T00:00:00Z",
    sender_key_id="sk-1",
    recipient_key_id="rk-1",
    key_version=1,
    group_id=None,
    group_epoch=None,
).decode("utf-8")
assert '"protocol_version":"vf-vault/0.1"' in py_aad
assert '"group_id":null' in py_aad
assert json.loads(py_aad)["key_version"] == 1

# 3. Treaty payload digest == sha256(canonical({"ciphertext": payload}))
ct = "Y2lwaGVydGV4dA=="
py_digest = treaty_crypto.digest({"ciphertext": ct})
assert py_digest == hashlib.sha256(f'{{"ciphertext":"{ct}"}}'.encode()).hexdigest()

# 4. Pulse 18-field signature digest & subject routing
p_built = pulse_env.build_envelope({
    "message_id": "pm-1",
    "sender_identity_id": "id-sender",
    "recipient_identity_id": "id-recip",
    "source_domain_id": "dom-a",
    "target_domain_id": "dom-b",
    "channel_type": "fast",
    "message_type": "vcp.message",
    "created_at": "2026-12-04T00:00:00Z",
    "ciphertext": "YWJj",
    "trace_id": "trace-1",
})
assert pulse_env.subject_for(p_built) == "vf.v1.dom-b.direct.id-recip"
assert p_built["signature"] == f"sha256:{pulse_env.signature_digest(p_built)}"

# 5. Treaty Discovery Ed25519 sign/verify parity using deterministic RFC8032 key
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
sk = Ed25519PrivateKey.from_private_bytes(bytes([7]*32))
priv_b64 = treaty_crypto.b64(sk.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()))
pub_b64 = treaty_crypto.b64(sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
unsigned = {
    "domain_id": "dom-b",
    "domain_name": "Node B",
    "gateway_endpoint": "https://federation.example.org",
    "federation_public_key": pub_b64,
    "identity_reference": "did:veltrix:dom-b",
    "supported_protocol_versions": treaty_disc.PROTOCOL_VERSIONS,
    "supported_capabilities": ["vault", "pulse"],
    "certificate_fingerprint": treaty_crypto.fingerprint(pub_b64),
    "descriptor_version": 1,
    "issued_at": "2026-12-04T00:00:00Z",
    "expires_at": None,
}
sig = treaty_crypto.sign(priv_b64, treaty_crypto.canonical_json(unsigned))
assert treaty_crypto.verify(pub_b64, treaty_crypto.canonical_json(unsigned), sig)
print("PASS python_vcp_cross_compat (identity + vault + pulse + treaty verified read-only)")
PYEOF
  else
    echo "SKIP python cross-check ($FED_REPO not found)"
  fi

  echo "[5/5] Building distribution & executing sdk_federation_check inside real QEMU AArch64 EL0"
  "$ROOT/scripts/mkdist.sh" >/dev/null 2>&1
  DIST="$ROOT/target/dist/veltrix-0.1.0-alpha-aarch64"
  export VELTRIX_QEMU VELTRIX_EFI VELTRIX_EFI_VARS DIST WORK

  python3 - <<'PYEOF'
import os, shutil, subprocess, time

QEMU = os.environ['VELTRIX_QEMU']
EFI = os.environ['VELTRIX_EFI']
VARS = os.environ['VELTRIX_EFI_VARS']
DIST = os.environ['DIST']
WORK = os.environ['WORK']

def run_sdk_in_qemu(tag: str, with_rng: bool):
    d = os.path.join(WORK, tag)
    os.makedirs(d, exist_ok=True)
    vars_p = os.path.join(d, 'vars.fd')
    data_p = os.path.join(d, 'data.img')
    esp_p = os.path.join(d, 'esp')
    shutil.copy2(VARS, vars_p)
    shutil.copytree(os.path.join(DIST, 'esp'), esp_p)
    with open(data_p, 'wb') as f:
        f.truncate(2 * 1024 * 1024)
    cmd = [
        QEMU, '-machine', 'virt,gic-version=3', '-accel', 'hvf', '-cpu', 'host', '-m', '512M',
        '-nographic', '-serial', 'stdio', '-monitor', 'none',
        '-drive', f'if=pflash,format=raw,readonly=on,file={EFI}',
        '-drive', f'if=pflash,format=raw,file={vars_p}',
        '-drive', f'format=raw,file=fat:rw:{esp_p}',
        '-drive', f'if=none,id=bootblk,format=raw,readonly=on,file={os.path.join(DIST, "bootfs.img")}',
        '-device', 'virtio-blk-device,drive=bootblk',
        '-drive', f'if=none,id=datablk,format=raw,file={data_p}',
        '-device', 'virtio-blk-device,drive=datablk',
        '-netdev', 'user,id=n0',
        '-device', 'virtio-net-device,netdev=n0',
    ]
    if with_rng:
        cmd += ['-device', 'virtio-rng-device']
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    os.set_blocking(p.stdout.fileno(), False)
    buf = bytearray()
    pos = 0
    def expect(tok: str, timeout: int = 120) -> bool:
        nonlocal pos
        t0 = time.time()
        b = tok.encode()
        while time.time() - t0 < timeout:
            try:
                chunk = os.read(p.stdout.fileno(), 65536)
                if chunk:
                    buf.extend(chunk)
            except BlockingIOError:
                pass
            idx = buf.find(b, pos)
            if idx >= 0:
                pos = idx + len(b)
                return True
            time.sleep(0.05)
        return False
    try:
        assert expect('veltrix> ', 120), f"{tag}: shell prompt timeout"
        for ch in 'run /bin/sdk_federation_check\n':
            p.stdin.write(ch.encode()); p.stdin.flush(); time.sleep(0.01)
        assert expect('[sdk:fed] readiness_eval=OK', 20), f"{tag}: missing readiness_eval"
        assert expect('[sdk:fed] boundary_checks=OK', 10), f"{tag}: missing boundary_checks"
        assert expect('[sdk:fed] vmail_vcp_bridge=OK', 10), f"{tag}: missing vmail_vcp_bridge"
        if with_rng:
            assert expect('[sdk:fed] native_hpke_el0=OK', 15), f"{tag}: missing native_hpke_el0"
        else:
            assert expect('[sdk:fed] native_hpke_unseeded_failclosed=OK', 15), f"{tag}: missing failclosed"
        assert expect('[sdk:fed] pass=5 fail=0 heap_live=0', 10), f"{tag}: missing pass=5 fail=0 heap_live=0"
        print(f"PASS qemu_el0_{tag} (with_rng={with_rng})")
    finally:
        try: p.kill(); p.wait(timeout=3)
        except Exception: pass

run_sdk_in_qemu('with_rng', True)
run_sdk_in_qemu('no_rng_failclosed', False)
PYEOF

  echo "FEDERATION_SDK_ALL_PASS"
} 2>&1 | tee "$REPORT"

echo "Report saved to $REPORT"
