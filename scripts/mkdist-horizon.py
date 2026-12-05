#!/usr/bin/env python3
"""Package an existing HORIZON native-qemu build, without copying mutable guest data."""
import argparse
import hashlib
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import zlib

ROOT = Path(__file__).resolve().parents[1]
REQUIRED = {
    "/bin/v_init", "/bin/v_desktop", "/bin/v_shell", "/bin/svc_pkg", "/bin/u_installer",
    "/bin/u_aurum_gui", "/bin/u_vmail_gui", "/bin/u_vtx_gui", "/bin/u_vlens_gui",
    "/bin/svc_federation", "/bin/svc_media", "/boot/vpk_trust.pub", "/boot/fonts/vos_ui16.vfn",
}
QUICKSTART = """# VELTRIX OS 0.3.0 HORIZON development snapshot

Requires qemu-system-aarch64 and Python 3.9+. Double-click Start HORIZON.command
in Finder or run ./start-vos.sh for the native desktop.
For Full HD, run `./start-vos.sh --resolution 1920x1080`. Choose 800x600, 1024x768,
1280x720 or 1920x1080. The choice applies to this launch only.

高清桌面可运行 `./start-vos.sh --resolution 1920x1080`，也可将参数改为
800x600、1024x768 或 1280x720。分辨率仅对本次启动生效。

For the serial console use ./start-vos.sh --headless. Use --tcg for software emulation.
On first start the launcher creates a blank virtual data volume inside this folder.
Keep data.img and target/qemu-run/vars.fd to preserve guest state. The package
contains firmware, the ARM64 UEFI kernel and the read-only VFS0 system volume.
Verify the immutable package files with shasum -a 256 -c SHA256SUMS.

To request another display size, stop the guest, copy esp into a new directory,
write a mode such as 800x600 to its EFI/BOOT/display.cfg, and boot with
VELTRIX_ESP pointing to that copied esp directory. The default mode requires no file.

For a complete offline volume backup, shut down the guest, then run:

    python3 scripts/horizon_volume.py backup data.img ../horizon-backup
    python3 scripts/horizon_volume.py verify ../horizon-backup
    python3 scripts/horizon_volume.py restore ../horizon-backup ../restored-data.img
    VELTRIX_DATAFS="$(cd .. && pwd)/restored-data.img" ./start-vos.sh

Backup requires qemu-img. Restore takes a new image filename. The restored guest
uses that data disk together with this preview's kernel and boot volume.

Target: native-qemu. Release qualification is in progress.
"""


def validate_image(path):
    data = path.read_bytes()
    if len(data) < 512 or data[:8] != b"VFS0VELT":
        raise ValueError("invalid VFS0 boot disk")
    version, count, sectors, checksum = struct.unpack_from("<IIII", data, 8)
    if (version != 1 or len(data) != sectors * 512 or count > (len(data) - 512) // 64
            or zlib.crc32(data[:20]) != checksum):
        raise ValueError("inconsistent VFS0 header")
    names = set()
    min_sector = 1 + (count + 7) // 8
    for i in range(count):
        pos = 512 + i * 64
        name = data[pos:pos + 40].split(b"\0", 1)[0].decode("ascii")
        _, sector, length, expected_crc = struct.unpack_from("<IIII", data, pos + 40)
        end = sector * 512 + length
        if sector < min_sector or end > len(data) or name in names:
            raise ValueError("invalid VFS0 entry " + name)
        payload = data[sector * 512:end]
        if zlib.crc32(payload) != expected_crc:
            raise ValueError("VFS0 checksum mismatch: " + name)
        if name == "/boot/version.txt" and not {b"version=0.3.0", b"codename=Horizon"} <= set(payload.splitlines()):
            raise ValueError("wrong guest version for this package")
        names.add(name)
    missing = (REQUIRED | {"/boot/version.txt"}) - names
    if missing:
        raise ValueError("incomplete native boot disk: " + ", ".join(sorted(missing)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "target/dist/veltrix-0.3.0-horizon-preview-aarch64")
    parser.add_argument("--firmware-dir", type=Path, help="QEMU data folder with EDK2 AArch64 code, vars and license notices")
    args = parser.parse_args()
    output = args.output.absolute()
    if os.path.lexists(output):
        parser.error("output exists; choose a new directory")
    fw = args.firmware_dir
    if fw is None:
        qemu = shutil.which("qemu-system-aarch64")
        dirs = [Path.home() / "Veltrix-Native-tools/opt/qemu/share/qemu",
                Path.home() / "Veltrix-Native-tools/cellar/qemu/11.1.3/share/qemu"]
        if qemu:
            dirs.append(Path(qemu).resolve().parents[1] / "share/qemu")
        fw = next((d for d in dirs if (d / "edk2-aarch64-code.fd").is_file()), None)
    if fw is None:
        parser.error("supply an EDK2 directory with --firmware-dir")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent, prefix=".horizon-pack-") as scratch:
        stage = Path(scratch) / "package"
        sources = {"esp/EFI/BOOT/BOOTAA64.EFI": ROOT / "esp/EFI/BOOT/BOOTAA64.EFI",
                   "bootfs.img": ROOT / "target/disks/bootfs.img", "start-vos.sh": ROOT / "start-vos.sh",
                   "scripts/horizon_volume.py": ROOT / "scripts/horizon_volume.py",
                   "scripts/horizon_guest_disk.py": ROOT / "scripts/horizon_guest_disk.py"}
        for name in ("edk2-aarch64-code.fd", "edk2-arm-vars.fd", "edk2-licenses.txt"):
            sources["firmware/" + name] = fw / name
        for name, source in sources.items():
            dst = stage / name
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, dst)
        launcher = stage / "Start HORIZON.command"
        launcher.write_text('#!/bin/bash\ncd "$(dirname "$0")" || exit 1\nexec ./start-vos.sh "$@"\n')
        launcher.chmod(0o755)
        validate_image(stage / "bootfs.img")
        (stage / "QUICKSTART.md").write_text(QUICKSTART)
        commit = subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True).strip()
        (stage / "BUILD-INFO").write_text("product=HORIZON\nversion=0.3.0\nchannel=development-snapshot\n"
                                          "packaging_checkout_head=" + commit + "\nruntime=native-qemu\n")
        lines = []
        for item in sorted(p for p in stage.rglob("*") if p.is_file()):
            lines.append(hashlib.sha256(item.read_bytes()).hexdigest() + "  " + item.relative_to(stage).as_posix())
        (stage / "SHA256SUMS").write_text("\n".join(lines) + "\n")
        stage.rename(output)
    print(output)


if __name__ == "__main__":
    main()
