#!/usr/bin/env python3
"""Live QEMU E2E test for Phase 3:
- svc_pkg (VPK1 Ed25519+SHA256 verification, HTTP pull via svc_net, install, v1->v2 upgrade, rollback, appdata preservation)
- sys (VFS0/VFSW disk layout init, snapshot backup, CRC32 verify, corrupt->restore, warm reboot persistence)
Does NOT rebuild bootfs.img between v1/v2 installs!
"""

from __future__ import annotations

import functools
import http.server
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def find_qemu() -> tuple[str, str, str]:
    qemu = os.environ.get("VELTRIX_QEMU") or str(
        Path.home() / "Veltrix-Native-tools/cellar/qemu/11.1.3/bin/qemu-system-aarch64"
    )
    efi = os.environ.get("VELTRIX_EFI") or str(
        Path.home() / "Veltrix-Native-tools/cellar/qemu/11.1.3/share/qemu/edk2-aarch64-code.fd"
    )
    vars_fd = os.environ.get("VELTRIX_EFI_VARS") or str(
        Path.home() / "Veltrix-Native-tools/cellar/qemu/11.1.3/share/qemu/edk2-arm-vars.fd"
    )
    return qemu, efi, vars_fd


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        pass


class QemuHarness:
    def __init__(self, tmp: Path, existing_data: Path | None = None, *, qmp: Path | None = None) -> None:
        qemu, efi, vars_fd = find_qemu()
        self.vars = tmp / "vars.fd"
        shutil.copy2(vars_fd, self.vars)
        self.esp = tmp / "esp"
        shutil.copytree(ROOT / "esp", self.esp)
        self.data_img = existing_data or tmp / "data.img"
        if existing_data is None:
            with self.data_img.open("xb") as f:
                f.truncate(16 * 1024 * 1024)
        elif not self.data_img.is_file():
            raise ValueError("existing data image is missing")
        bootfs = ROOT / "target" / "disks" / "bootfs.img"
        assert bootfs.is_file(), f"missing {bootfs}"

        cmd = [
            qemu,
            "-machine", "virt,gic-version=3",
            "-accel", "hvf",
            "-cpu", "host",
            "-m", "512M",
            "-nographic",
            "-serial", "stdio",
            "-monitor", "none",
            "-global", "virtio-mmio.force-legacy=false",
            "-drive", f"if=pflash,format=raw,readonly=on,file={efi}",
            "-drive", f"if=pflash,format=raw,file={self.vars}",
            "-drive", f"format=raw,file=fat:rw:{self.esp}",
            "-drive", f"if=none,id=bootdisk,format=raw,readonly=on,file={bootfs}",
            "-device", "virtio-blk-device,drive=bootdisk",
            "-drive", f"if=none,id=datablk,format=raw,file={'blkdebug::' if qmp else ''}{self.data_img}",
            "-device", "virtio-blk-device,drive=datablk",
            "-device", "virtio-rng-device",
            "-netdev", "user,id=n0",
            "-device", "virtio-net-device,netdev=n0,mac=52:54:00:30:30:01",
        ]
        if qmp:
            cmd += ["-qmp", f"unix:{qmp},server=on,wait=off"]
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
        assert self.p.stdout is not None
        while True:
            try:
                ch = self.p.stdout.read(8192)
            except BlockingIOError:
                break
            if not ch:
                break
            self.buf.extend(ch)

    def expect(self, token: str, timeout: float = 35.0) -> str:
        t0 = time.time()
        tb = token.encode("utf-8")
        while time.time() - t0 < timeout:
            self.pump()
            idx = self.buf.find(tb, self.pos)
            if idx != -1:
                out = bytes(self.buf[self.pos : idx + len(tb)]).decode("utf-8", "replace")
                self.pos = idx + len(tb)
                return out
            if self.p.poll() is not None:
                self.pump()
                break
            time.sleep(0.03)
        tail = bytes(self.buf[max(0, len(self.buf) - 1200) :]).decode("utf-8", "replace")
        raise TimeoutError(f"timeout waiting for {token!r}; tail:\n{tail}")

    def cmd(self, s: str, timeout: float = 25.0) -> str:
        assert self.p.stdin is not None
        for b in (s + "\n").encode("utf-8"):
            self.p.stdin.write(bytes([b]))
            self.p.stdin.flush()
            time.sleep(0.004)
        return self.expect("veltrix> ", timeout=timeout)

    def close(self) -> None:
        if self.p.poll() is None:
            self.p.terminate()
            try:
                self.p.wait(timeout=4)
            except subprocess.TimeoutExpired:
                self.p.kill()


def main() -> None:
    vpk_dir = ROOT / "target" / "vpk"
    from mkvpk import pack_vpk

    demo = ROOT / "sdk/templates/sdk_horizon_demo"
    signer = ROOT / "target/keys/vpk_dev_ed25519.key"
    if not signer.is_file():
        raise SystemExit("Build the HORIZON guest first so its VPK trust anchor matches the test packages")
    for version in (1, 2):
        subprocess.run(
            [str(ROOT / "sdk/bin/veltrix-build-app"), str(demo)],
            env=dict(os.environ, VPK_DEMO_VER=str(version)), check=True,
        )
        elf = ROOT / "target/sdk-apps/sdk_horizon_demo.elf"
        pack_vpk(ROOT, "sdk_horizon_demo", version, elf, vpk_dir / f"sdk_horizon_demo_v{version}.vpk")
        if version == 1:
            pack_vpk(ROOT, "sdk_horizon_demo", version, elf, vpk_dir / "sdk_horizon_demo_tampered.vpk",
                     tamper_elf=True)

    port = free_port()
    handler = functools.partial(QuietHandler, directory=str(vpk_dir))
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", port), handler)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    print(f"[test_pkg_installer] HTTP VPK repo listening on 127.0.0.1:{port}")

    with tempfile.TemporaryDirectory(prefix="vos_p3_") as td:
        vm = QemuHarness(Path(td))
        try:
            vm.expect("[svc:pkg] online", timeout=35.0)
            vm.expect("veltrix> ", timeout=25.0)
            print("[PASS] boot + svc_pkg online + v_shell ready")

            out = vm.cmd("sys info")
            assert "disk_scope=virtio-virtual-only" in out and "data=mounted" in out, out
            out = vm.cmd("sys init")
            assert "initialized" in out, out
            out = vm.cmd("sys check")
            assert "VFSW integrity check PASSED" in out, out
            out = vm.cmd("sys backup")
            assert "snapshot saved OK" in out, out
            out = vm.cmd("sys verify")
            assert "snapshot CRC32 VERIFIED" in out, out
            print("[PASS] sys init / check / backup / verify")

            out = vm.cmd("net cfg 10.0.2.15 10.0.2.2 255.255.255.0")
            assert "cfg applied" in out, out

            # 1. Tampered package MUST be rejected with E_PERM (-4)
            out = vm.cmd(f"pkg pull 10.0.2.2 {port} /sdk_horizon_demo_tampered.vpk")
            assert "REJECTED err=-4" in out, f"expected tampered rejection, got:\n{out}"
            print("[PASS] tampered VPK rejected by Ed25519/SHA256 verification")

            # 2. Signed v1 over HTTP
            out = vm.cmd(f"pkg pull 10.0.2.2 {port} /sdk_horizon_demo_v1.vpk")
            assert "pulled & installed v=1" in out, out
            out = vm.cmd("pkg run sdk_horizon_demo")
            assert "[sdk_horizon_demo] ver=1 runs=1 sdk=0.3.0-horizon" in out, out
            print("[PASS] signed v1 pulled over HTTP & executed (runs=1)")

            # 3. Signed v2 upgrade over HTTP (no bootfs rebuild!)
            out = vm.cmd(f"pkg pull 10.0.2.2 {port} /sdk_horizon_demo_v2.vpk")
            assert "pulled & upgraded v=2" in out, out
            out = vm.cmd("pkg run sdk_horizon_demo")
            assert "[sdk_horizon_demo] ver=2 runs=2 sdk=0.3.0-horizon" in out, out
            print("[PASS] signed v2 upgrade & appdata preserved (runs=2)")

            # 4. Rollback v2 -> v1 preserving appdata
            out = vm.cmd("pkg rollback sdk_horizon_demo")
            assert "rolled back sdk_horizon_demo to v=1" in out, out
            out = vm.cmd("pkg run sdk_horizon_demo")
            assert "[sdk_horizon_demo] ver=1 runs=3 sdk=0.3.0-horizon" in out, out
            print("[PASS] rollback v2->v1 verified with appdata preserved (runs=3)")

            # 5. Snapshot backup & restore after config corruption
            out = vm.cmd("sys backup")
            assert "snapshot saved OK" in out, out
            _ = vm.cmd("write /data/etc/horizon.conf CORRUPTED")
            out = vm.cmd("sys restore")
            assert "snapshot restored OK" in out, out
            out = vm.cmd("cat /data/etc/horizon.conf")
            assert "os=veltrix-0.3.0-horizon" in out, out
            print("[PASS] system snapshot restore after config corruption")

            # 6. Warm reboot persistence check (installed VPK + appdata survive reboot!)
            assert vm.p.stdin is not None
            for b in b"reboot\n":
                vm.p.stdin.write(bytes([b]))
                vm.p.stdin.flush()
                time.sleep(0.004)
            vm.expect("[svc:pkg] online", timeout=35.0)
            vm.expect("veltrix> ", timeout=25.0)
            out = vm.cmd("pkg list")
            assert "sdk_horizon_demo v=1" in out, out
            out = vm.cmd("pkg run sdk_horizon_demo")
            assert "[sdk_horizon_demo] ver=1 runs=4 sdk=0.3.0-horizon" in out, out
            print("[PASS] warm reboot persistence verified (v=1 runs=4)")

            print("ALL PHASE 3 TESTS PASSED!")
        finally:
            vm.close()
            httpd.shutdown()


if __name__ == "__main__":
    main()
