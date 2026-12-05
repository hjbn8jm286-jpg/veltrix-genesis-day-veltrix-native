#!/usr/bin/env python3
"""Hold an instance lock while QEMU owns its virtual data disk (Unix hosts)."""
import argparse
from contextlib import ExitStack
import fcntl
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tempfile

from horizon_volume import check_volume

BLANK_SIZE = 16 * 1024 * 1024


def regular(info):
    return stat.S_ISREG(info.st_mode) and info.st_nlink == 1


def blank_image(target, replace):
    fd, path = tempfile.mkstemp(prefix=".vos-blank-", dir=target.parent)
    try:
        with os.fdopen(fd, "w+b") as blank:
            blank.truncate(BLANK_SIZE)
            blank.flush()
            os.fsync(blank.fileno())
        if replace:
            os.replace(path, target)
        else:
            os.link(path, target)  # atomic create, never replace an existing name
    finally:
        Path(path).unlink(missing_ok=True)


def prepare(target, fresh):
    if target.suffix != ".img" or "," in str(target):
        raise ValueError("Expected a .img virtual disk path without QEMU option separators")
    try:
        info = target.lstat()
    except FileNotFoundError:
        blank_image(target, False)
        return
    if not regular(info) or info.st_size < 1024 or info.st_size % 512:
        raise ValueError("Expected a regular, sector-aligned virtual disk with a single link")
    with os.fdopen(os.open(target, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK), "r+b") as disk:
        current = os.fstat(disk.fileno())
        if not regular(current) or not os.path.samestat(info, current):
            raise ValueError("Virtual disk identity changed")
        fcntl.lockf(disk, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            check_volume(target)
        except ValueError:
            if any(any(chunk) for chunk in iter(lambda: disk.read(1024 * 1024), b"")):
                raise ValueError("Disk has neither a valid VFSW superblock nor a blank volume")
        if fresh:
            # check_volume opens a second descriptor. Closing it releases POSIX locks.
            fcntl.lockf(disk, fcntl.LOCK_EX | fcntl.LOCK_NB)
            # Lock ranges used by external QEMU depend on the host backend. On macOS
            # also check open holders when replacing a disk used by an older launcher.
            if sys.platform == "darwin":
                held = subprocess.run(["/usr/sbin/lsof", "-t", "--", str(target)], capture_output=True, text=True)
                if held.returncode not in (0, 1) or any(pid != str(os.getpid()) for pid in held.stdout.split()):
                    raise ValueError("Another process has this virtual disk open")
            if not os.path.samestat(info, target.lstat()):
                raise ValueError("Virtual disk path changed")
            blank_image(target, True)


def run_guest(args):
    guest = None
    pending = None

    def forward(signum, frame):
        nonlocal pending
        pending = signum
        if guest is not None:
            guest.send_signal(signum)

    with ExitStack() as session:
        for signum in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
            previous = signal.signal(signum, forward)
            session.callback(signal.signal, signum, previous)

        command = args.command
        if args.resolution:
            drive = "file=fat:rw:@VOS_PRIVATE_ESP@,format=raw,if=none,id=esp"
            if command.count(drive) != 1:
                raise ValueError("Expected a single private guest boot drive")
            tmp = session.enter_context(tempfile.TemporaryDirectory(prefix="vos-esp-"))
            private = shutil.copytree(args.esp, Path(tmp) / "esp")
            boot = private / "EFI/BOOT"
            boot.chmod(boot.stat().st_mode | stat.S_IWUSR | stat.S_IXUSR)
            config = boot / "display.cfg"
            config.unlink(missing_ok=True)
            config.write_text(args.resolution + "\n", encoding="ascii")
            command = list(command)
            command[command.index(drive)] = drive.replace("@VOS_PRIVATE_ESP@", str(private).replace(",", ",,"))
        if pending is not None:
            return 128 + pending
        guest = subprocess.Popen(command)
        if pending is not None:
            guest.send_signal(pending)
        return guest.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--resolution", choices=["800x600", "1024x768", "1280x720", "1920x1080"])
    parser.add_argument("--esp", type=Path)
    parser.add_argument("image", type=Path)
    parser.add_argument("fresh", choices=["0", "1"])
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if bool(args.resolution) != bool(args.esp):
        parser.error("--resolution requires an ESP to copy")
    target = args.image.absolute()
    if not args.command or target.suffix != ".img":
        parser.error("Expected a .img virtual disk and a QEMU command")
    lock = target.with_name(target.name + ".lock")
    if os.path.lexists(lock) and not regular(lock.lstat()):
        raise ValueError("Invalid virtual disk lock")
    fd = os.open(lock, os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDWR, 0o600)
    with os.fdopen(fd, "r+b") as owner:
        if not regular(os.fstat(fd)):
            raise ValueError("Invalid virtual disk lock")
        fcntl.flock(owner, fcntl.LOCK_EX | fcntl.LOCK_NB)
        prepare(target, args.fresh == "1")
        return run_guest(args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError) as error:
        sys.exit("Guest disk refused: " + str(error))
