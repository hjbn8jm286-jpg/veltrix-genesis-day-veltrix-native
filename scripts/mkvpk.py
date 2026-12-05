#!/usr/bin/env python3
"""Build and Ed25519-sign Veltrix OS 0.3.0 `.vpk` (`VPK1`) native application packages.

Binary format `VPK1`:
  [0..4]     magic = b"VPK1"
  [4..6]     format_ver = 1 (u16 LE)
  [6..8]     flags = 0 (u16 LE)
  [8..12]    app_version (u32 LE)
  [12..16]   perm_mask (u32 LE)
  [16..48]   app_id (32B NUL-padded ASCII, max 20 chars for VFSW paths)
  [48..80]   deps (32B NUL-padded CSV)
  [80..84]   elf_len (u32 LE)
  [84..88]   res_len (u32 LE)
  [88..120]  payload_sha256 (32B SHA-256 over header[0..88] || elf || res)
  [120..152] signer_pubkey (32B raw Ed25519 public key)
  [152..160] reserved (8B zero)
  [160..224] signature (64B Ed25519 signature over header[0..160] || elf || res)
  [224..]    elf_bytes || res_bytes
"""

from __future__ import annotations

import argparse
import hashlib
import os
import tempfile
import struct
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization


def ensure_dev_keypair(root: Path) -> tuple[Ed25519PrivateKey, bytes]:
    key_dir = root / "target" / "keys"
    key_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    priv_path = key_dir / "vpk_dev_ed25519.key"
    pub_path = key_dir / "vpk_dev_ed25519.pub"

    def publish_once(path, data):
        # A second builder can only see a fully written key and cannot replace it.
        with tempfile.NamedTemporaryFile(dir=key_dir) as temp:
            temp.write(data)
            temp.flush()
            os.fsync(temp.fileno())
            try:
                os.link(temp.name, path)
            except FileExistsError:
                pass

    if not priv_path.exists():
        if pub_path.exists() and not priv_path.exists():
            raise ValueError("Existing VPK trust anchor has no signing key")
        generated = Ed25519PrivateKey.generate()
        publish_once(priv_path, generated.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        ))
    priv_path.chmod(0o600)
    priv = Ed25519PrivateKey.from_private_bytes(priv_path.read_bytes())
    pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if not pub_path.exists():
        publish_once(pub_path, pub)
    if pub_path.read_bytes() != pub:
        raise ValueError("VPK signing key does not match the existing trust anchor")
    return priv, pub


def pack_vpk(
    root: Path,
    app_id: str,
    version: int,
    elf_path: Path,
    out_path: Path,
    perms: int = 0x1F,
    deps: str = "",
    res_bytes: bytes = b"",
    tamper_elf: bool = False,
) -> None:
    id_b = app_id.encode("ascii")
    if not (1 <= len(id_b) <= 20):
        raise ValueError("app_id must be 1..20 ASCII bytes")
    deps_b = deps.encode("ascii")
    if len(deps_b) > 31:
        raise ValueError("deps must be <= 31 bytes")
    elf_bytes = elf_path.read_bytes()
    if len(elf_bytes) < 64 or elf_bytes[:4] != b"\x7fELF":
        raise ValueError(f"not an ELF binary: {elf_path}")

    priv, pub = ensure_dev_keypair(root)
    id_pad = id_b.ljust(32, b"\x00")
    deps_pad = deps_b.ljust(32, b"\x00")

    head_88 = struct.pack(
        "<4sHHII32s32sII",
        b"VPK1",
        1,
        0,
        version,
        perms,
        id_pad,
        deps_pad,
        len(elf_bytes),
        len(res_bytes),
    )
    digest = hashlib.sha256(head_88 + elf_bytes + res_bytes).digest()
    head_160 = head_88 + digest + pub + (b"\x00" * 8)
    sig = priv.sign(head_160 + elf_bytes + res_bytes)
    assert len(head_160) == 160 and len(sig) == 64

    pkg = bytearray(head_160 + sig + elf_bytes + res_bytes)
    if tamper_elf:
        pkg[224 + 40] ^= 0xFF
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(bytes(pkg))
    print(f"[mkvpk] wrote {out_path} id={app_id} v={version} elf={len(elf_bytes)} res={len(res_bytes)} total={len(pkg)} tampered={tamper_elf}")


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    ap = argparse.ArgumentParser()
    ap.add_argument("--ensure-key-only", action="store_true")
    ap.add_argument("--id", default="sdk_horizon_demo")
    ap.add_argument("--version", type=int, default=1)
    ap.add_argument("--perms", type=lambda x: int(x, 0), default=0x1F)
    ap.add_argument("--deps", default="")
    ap.add_argument("--elf", type=Path)
    ap.add_argument("--res", type=Path)
    ap.add_argument("--out", type=Path)
    ap.add_argument("--tamper", action="store_true")
    args = ap.parse_args()

    if args.ensure_key_only:
        _, pub = ensure_dev_keypair(root)
        print(f"[mkvpk] trust pubkey ready ({len(pub)} bytes, sha256_prefix={hashlib.sha256(pub).hexdigest()[:16]})")
        return

    if not args.elf or not args.out:
        raise SystemExit("--elf and --out are required unless --ensure-key-only")
    res_b = args.res.read_bytes() if args.res else b""
    pack_vpk(root, args.id, args.version, args.elf, args.out, args.perms, args.deps, res_b, args.tamper)


if __name__ == "__main__":
    main()
