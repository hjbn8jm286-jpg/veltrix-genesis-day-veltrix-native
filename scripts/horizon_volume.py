#!/usr/bin/env python3
"""Copy a stopped guest's VFSW data disk, or restore that backup to a new raw image."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import tempfile
import zlib


def check_volume(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or path.suffix != ".img" or info.st_size % 512:
        raise ValueError("Expected a regular raw .img virtual disk")
    with path.open("rb") as reader:
        for _ in range(2):
            sector = reader.read(512)
            if len(sector) < 512 or sector[:8] != b"VFSWVELT":
                continue
            version, inodes, sectors, _, crc = struct.unpack_from("<IIQQI", sector, 8)
            if (version == 1 and inodes in (64, 128) and sectors == info.st_size // 512
                    and crc == zlib.crc32(sector[:32])):
                return
    raise ValueError("Neither VFSW superblock matches this disk")


def digest(path):
    value = hashlib.sha256()
    with path.open("rb") as reader:
        for chunk in iter(lambda: reader.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def verify(folder):
    manifest = json.loads((folder / "manifest.json").read_text())
    image = folder / "data.img"
    check_volume(image)
    if (manifest.get("format") != "horizon-vfsw-backup/1" or
            manifest.get("bytes") != image.stat().st_size or manifest.get("sha256") != digest(image)):
        raise ValueError("Backup digest or length mismatch")
    return manifest


def backup(source, folder):
    check_volume(source)
    tool = os.environ.get("QEMU_IMG") or shutil.which("qemu-img")
    if not tool:
        tool = Path.home()/"Veltrix-Native-tools/cellar/qemu/11.1.3/bin/qemu-img"
    if os.path.lexists(folder):
        raise FileExistsError(folder)
    # Stage alongside the destination. A busy source or failed conversion leaves it free for retry.
    with tempfile.TemporaryDirectory(dir=folder.parent) as temporary:
        copy = Path(temporary)/"data.img"
        # qemu-img requests a consistent read lock by default. Never force shared access.
        subprocess.run([str(tool),"convert","-f","raw","-O","raw",str(source.absolute()),str(copy)], check=True)
        copy.chmod(0o600)
        check_volume(copy)
        receipt = dict(format="horizon-vfsw-backup/1", bytes=copy.stat().st_size, sha256=digest(copy))
        manifest = Path(temporary)/"manifest.json"
        manifest.write_text(json.dumps(receipt,indent=2)+"\n")
        folder.mkdir(mode=0o700)
        try:
            os.link(copy, folder / "data.img")
            os.link(manifest, folder / "manifest.json")
        except OSError:
            published = folder / "data.img"
            if published.is_file() and published.samefile(copy):
                published.unlink()
            try:
                folder.rmdir()
            except OSError:
                pass
            raise
    return receipt


def restore(folder, target):
    if target.suffix != ".img" or os.path.lexists(target):
        raise ValueError("Restore destination must be a new .img file")
    expected = verify(folder)
    with tempfile.TemporaryDirectory(dir=target.parent) as temporary:
        image = Path(temporary)/"data.img"
        shutil.copyfile(folder/"data.img", image)
        image.chmod(0o600)
        check_volume(image)
        if image.stat().st_size != expected["bytes"] or digest(image) != expected["sha256"]:
            raise ValueError("Restored bytes failed verification")
        os.link(image,target)
    return expected


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action",required=True)
    b = commands.add_parser("backup")
    b.add_argument("source",type=Path)
    b.add_argument("folder",type=Path)
    v = commands.add_parser("verify")
    v.add_argument("folder",type=Path)
    r = commands.add_parser("restore")
    r.add_argument("folder",type=Path)
    r.add_argument("target",type=Path)
    args = parser.parse_args()
    if args.action == "backup":
        result = backup(args.source,args.folder)
    elif args.action == "restore":
        result = restore(args.folder,args.target)
    else:
        result = verify(args.folder)
    print(json.dumps(result))
