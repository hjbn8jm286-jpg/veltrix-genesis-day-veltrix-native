#!/usr/bin/env python3
"""Exercise signed package rollback metadata, legacy installs and a real VFSW ENOSPC."""
import functools
import http.server
import json
import socket
from pathlib import Path
import struct
import tempfile
import threading
import time
import zlib

from mkvpk import pack_vpk
from test_pkg_installer import QemuHarness, QuietHandler, ROOT


def inspect_disk(image):
    """Read the virtual disk's actual inode directory and validate each file CRC."""
    files = {}
    with image.open("rb") as f:
        sb = f.read(512)
        assert sb[:8] == b"VFSWVELT"
        capacity, = struct.unpack_from("<I", sb, 12)
        assert capacity in (64, 128)
        f.seek(1024)
        table = f.read(capacity * 64)
        for offset in range(0, len(table), 64):
            row = table[offset:offset + 64]
            if not row[0]:
                continue
            name = row[8:44].split(b"\0")[0].decode()
            size, sector, _, crc = struct.unpack_from("<4I", row, 44)
            f.seek(sector * 512)
            data = f.read(size)
            assert len(data) == size and zlib.crc32(data) == crc, name
            files[name] = data
    return files, capacity


def check_release(vm, app_id, vpk):
    files, _ = inspect_disk(vm.data_img)
    registry = files["apps/reg.bin"]
    rec, = [row for row in (registry[n:n + 112] for n in range(0, len(registry), 112))
            if row[0] and row[24:48].split(b"\0")[0].decode() == app_id]
    version, perms = struct.unpack_from("<II", vpk, 8)
    elf_len, res_len = struct.unpack_from("<II", vpk, 80)
    assert struct.unpack_from("<I", rec, 4)[0] == version
    assert struct.unpack_from("<III", rec, 12) == (perms, elf_len, res_len)
    assert rec[48:80] == vpk[48:80] and rec[80:112] == vpk[88:120]
    assert files[f"app/{app_id}/cur.elf"] == vpk[224:224 + elf_len]
    assert files.get(f"app/{app_id}/res.bin") == (vpk[224 + elf_len:] if res_len else None)
    assert "apps/.vpk_txn" not in files
    return files


def boot_ready(vm, timeout=50):
    """The prompt is valid only after package recovery has published veltrix.pkg."""
    text = vm.expect("veltrix> ", timeout)
    if "[svc:pkg] online" not in text and "[svc:pkg] recovery incomplete" not in text:
        raise AssertionError("shell prompt arrived before package recovery:\n" + text[-800:])
    return text


def reboot(vm):
    vm.p.stdin.write(b"reboot\n")
    vm.p.stdin.flush()
    return boot_ready(vm)


def cut_during_upgrade(vm, endpoint, command, old_vpk, new_vpk):
    """Advance this disposable guest's data disk one real write at a time."""
    def resource(vpk):
        elf_len, = struct.unpack_from("<I", vpk, 80)
        return vpk[224 + elf_len:]
    assert resource(old_vpk) != resource(new_vpk)
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(8)
        sock.connect(str(endpoint))
        with sock.makefile("rwb") as qmp:
            assert "QMP" in json.loads(qmp.readline())
            def request(name, arguments=None):
                msg = {"execute": name}
                if arguments:
                    msg["arguments"] = arguments
                qmp.write(json.dumps(msg).encode() + b"\n")
                qmp.flush()
                while True:
                    reply = json.loads(qmp.readline())
                    if "event" not in reply:
                        assert reply.get("return") in ({}, ""), reply
                        return
            request("qmp_capabilities")
            def block_op(action):
                request("human-monitor-command", {"command-line": f'qemu-io datablk "{action}"'})
            tag = 0
            block_op("break pwritev vpk0")
            for attempt in range(3):
                check_release(vm, "hist_demo", old_vpk)
                for c in (command + "\n").encode():
                    vm.p.stdin.write(bytes([c]))
                    vm.p.stdin.flush()
                    time.sleep(.004)
                deadline = time.monotonic() + 45
                while time.monotonic() < deadline:
                    vm.pump()
                    trace = vm.buf[vm.pos:]
                    marker = f"blkdebug: Suspended request 'vpk{tag}'".encode()
                    if marker in trace:
                        vm.pos += trace.index(marker) + len(marker)
                        files, _ = inspect_disk(vm.data_img)
                        if (files.get("apps/.vpk_txn")
                                and files.get("app/hist_demo/res.bin") == resource(new_vpk)):
                            # Guest write is still suspended. The test always
                            # requires a changed public payload and live journal.
                            print(f"OBSERVED real disk write #{tag+1}, journal present and new resource published", flush=True)
                            vm.p.kill()
                            vm.p.wait(timeout=5)
                            return
                        next_tag = tag + 1
                        block_op(f"break pwritev vpk{next_tag}")
                        block_op(f"resume vpk{tag}")
                        tag = next_tag
                        continue
                    if b"veltrix> " in trace:
                        end = trace.index(b"veltrix> ") + len(b"veltrix> ")
                        response = bytes(trace[:end]).decode(errors="replace")
                        vm.pos += end
                        if "[pkg] HTTP pull failed err=-8" in response and attempt < 2:
                            check_release(vm, "hist_demo", old_vpk)
                            print("RETRY HTTP timeout before submission during crash test", flush=True)
                            time.sleep(1)
                            break
                        raise AssertionError(f"upgrade ended before requested disk state: {response}")
                    if vm.p.poll() is not None:
                        raise AssertionError("guest exited before requested disk state")
                    time.sleep(.0003)
                else:
                    raise AssertionError(f"deadline at write {tag}; serial tail {bytes(trace[-200:])!r}")


def main():
    with tempfile.TemporaryDirectory(prefix="vos-qpk-", dir="/tmp") as work:
        root = Path(work)
        vpk_dir = root / "packages"
        vpk_dir.mkdir()
        elf = ROOT / "target/sdk-apps/sdk_horizon_demo.elf"
        if not elf.is_file():
            raise SystemExit("Build the SDK demo and the guest bootfs first")
        handler = functools.partial(QuietHandler, directory=str(vpk_dir))
        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            monitor = root / "qmp"
            vm = QemuHarness(root, qmp=monitor)
            try:
                boot_ready(vm)
                def cmd(s, expected):
                    text = vm.cmd(s)
                    assert expected in text, text
                def pull(tag, expected):
                    request = f"pkg pull 10.0.2.2 {server.server_port} /{tag}.vpk"
                    for attempt in range(3):
                        out = vm.cmd(request)
                        # A post-reboot TCP timeout occurs before any VPK is
                        # submitted. Keep every package rejection final.
                        if "[pkg] HTTP pull failed err=-8" not in out or attempt == 2:
                            assert expected in out, out
                            break
                        print(f"RETRY HTTP transport timeout before submitting {tag}", flush=True)
                        time.sleep(1)
                def pack(tag, app_id, version, perm, dep="", resource=b""):
                    path = vpk_dir / f"{tag}.vpk"
                    pack_vpk(ROOT, app_id, version, elf, path, perms=perm, deps=dep, res_bytes=resource)
                    return path.read_bytes()
                cmd("net cfg 10.0.2.15 10.0.2.2 255.255.255.0", "cfg applied")
                app = "hist_demo"
                pack("dependency", "hist_dep", 1, 1)
                v1 = pack("v1", app, 1, 1, "hist_dep", b"v1 sealed resource")
                v2 = pack("v2", app, 2, 14, "veltrix.vfs", b"v2 resource: different")
                v3 = pack("v3", app, 3, 3, "", b"")
                v4 = pack("v4", app, 4, 4, "", b"fresh resource")
                pull("dependency", "installed v=1")
                pull("v1", "installed v=1")
                cmd("write /data/ad/hist_demo.dat preserve-user-note", "wrote")
                check_release(vm, app, v1)
                # Leave five free inodes: three old-file backups, then the
                # journal and previous ELF fit; publishing previous resources fails.
                files, capacity = inspect_disk(vm.data_img)
                fillers = [f"/data/fill{i}" for i in range(capacity - len(files) - 5)]
                for path in fillers:
                    cmd(f"write {path} x", "wrote")
                for tag in ("new_first", "new_again"):
                    # Four free inodes remain after the package directory is
                    # created; fail after the journal and one staged object.
                    pack(tag, tag, 1, 1, "", b"resource")
                    before_new, _ = inspect_disk(vm.data_img)
                    pull(tag, "REJECTED err=-13")
                    after_new, _ = inspect_disk(vm.data_img)
                    assert after_new == before_new and f"app/{tag}" not in after_new
                print("PASS failed first installs for two distinct IDs reclaim all directory and scratch inodes", flush=True)
                pull("v2", "REJECTED err=-13")
                remaining = check_release(vm, app, v1)
                assert remaining["ad/hist_demo.dat"] == b"preserve-user-note"
                assert not any(k.startswith("apps/.vpk_undo") for k in remaining)
                cmd("pkg run hist_demo", "[sdk_horizon_demo]")
                print("PASS live VFSW out of inodes during upgrade; previous executable, resources, manifest and user data survive", flush=True)
                for path in fillers:
                    vm.cmd(f"rm {path}")
                pull("v2", "upgraded v=2")
                check_release(vm, app, v2)
                cmd("write /data/app/hist_demo/prs.bin v1 forged resource", "wrote")
                cmd("pkg rollback hist_demo", "rollback failed")
                check_release(vm, app, v2)
                cmd("write /data/app/hist_demo/prs.bin v1 sealed resource", "wrote")
                print("PASS changed rollback resource with the same length is rejected; installed v2 remains complete", flush=True)
                cmd("pkg uninstall hist_dep", "uninstalled")
                cmd("pkg run hist_demo", "[sdk_horizon_demo]")
                cmd("pkg rollback hist_demo", "to v=1")
                check_release(vm, app, v1)
                assert "[sdk_horizon_demo]" not in vm.cmd("pkg run hist_demo")
                pull("dependency", "installed v=1")
                cmd("pkg run hist_demo", "[sdk_horizon_demo]")
                reboot(vm)
                assert check_release(vm, app, v1)["ad/hist_demo.dat"] == b"preserve-user-note"
                cmd("net cfg 10.0.2.15 10.0.2.2 255.255.255.0", "cfg applied")
                print("PASS full signed v1 manifest restored; previous dependency enforced on launch, SHA and permissions survive reboot", flush=True)
                pull("v3", "upgraded v=3")
                check_release(vm, app, v3)
                pull("v4", "upgraded v=4")
                check_release(vm, app, v4)
                cmd("pkg rollback hist_demo", "to v=3")
                check_release(vm, app, v3)
                print("PASS rollback to release with zero resources removes new resource", flush=True)
                pull("v4", "upgraded v=4")
                vm.cmd("rm /data/app/hist_demo/old.rec")
                reboot(vm)
                check_release(vm, app, v4)
                cmd("pkg rollback hist_demo", "rollback failed")
                cmd("pkg run hist_demo", "[sdk_horizon_demo]")
                cmd("net cfg 10.0.2.15 10.0.2.2 255.255.255.0", "cfg applied")
                pull("v2", "upgraded v=2")
                cmd("pkg rollback hist_demo", "to v=4")
                assert check_release(vm, app, v4)["ad/hist_demo.dat"] == b"preserve-user-note"
                print("PASS legacy registry without previous metadata keeps current app and data; next upgrade restores verifiable rollback", flush=True)
                # Cut guest power after the undo record and the first changed
                # package file are both observable on the actual virtual disk.
                command = f"pkg pull 10.0.2.2 {server.server_port} /v2.vpk"
                cut_during_upgrade(vm, monitor, command, v4, v2)
                crashed_disk = vm.data_img
                cold = root / "cold"
                cold.mkdir()
                vm = QemuHarness(cold, existing_data=crashed_disk)
                boot_ready(vm)
                assert check_release(vm, app, v4)["ad/hist_demo.dat"] == b"preserve-user-note"
                cmd("pkg run hist_demo", "[sdk_horizon_demo]")
                print("PASS cold boot after forced power loss during live upgrade restores previous release and user data", flush=True)
                cmd("pkg uninstall hist_demo", "uninstalled")
                files, _ = inspect_disk(vm.data_img)
                assert files["ad/hist_demo.dat"] == b"preserve-user-note"
                assert not any(k.startswith("app/hist_demo/") for k in files)
                assert "app/hist_demo" not in files
                cmd("write /data/app/hist_dep/custom my-extra-file", "wrote")
                cmd("pkg uninstall hist_dep", "uninstalled")
                files, _ = inspect_disk(vm.data_img)
                assert "app/hist_dep" in files and files["app/hist_dep/custom"] == b"my-extra-file"
                cmd("write /data/apps/.vpk_undo0 staged-orphan", "wrote")
                reboot(vm)
                files, _ = inspect_disk(vm.data_img)
                assert "apps/.vpk_undo0" not in files
                print("PASS uninstall removes an empty package directory, preserves a nonempty directory and user document; boot reclaims abandoned staging", flush=True)
            finally:
                vm.close()
                server.shutdown()


def test_sector_exhaustion():
    with tempfile.TemporaryDirectory(prefix="vos-vpk-disk-full-") as td:
        root = Path(td)
        disk = root / "small.img"
        with disk.open("xb") as fh:
            fh.truncate(512 * 1024)
        packages = root / "packages"
        packages.mkdir()
        elf = ROOT / "target/sdk-apps/sdk_horizon_demo.elf"
        pack_vpk(ROOT, "space_demo", 1, elf, packages / "old.vpk", perms=1, res_bytes=b"old")
        pack_vpk(ROOT, "space_demo", 2, elf, packages / "new.vpk", perms=7, res_bytes=b"R" * (192 * 1024))
        old = (packages / "old.vpk").read_bytes()
        handler = functools.partial(QuietHandler, directory=str(packages))
        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            vm = QemuHarness(root, existing_data=disk)
            try:
                boot_ready(vm)
                network = vm.cmd("net cfg 10.0.2.15 10.0.2.2 255.255.255.0")
                assert "cfg applied" in network
                def pull(file):
                    return vm.cmd(f"pkg pull 10.0.2.2 {server.server_port} /{file}.vpk")
                out = pull("old")
                assert "installed v=1" in out, out
                # Approximate free sectors from measured per-inode payloads;
                # this dedicated 512 KiB VFSW volume has 32 reserved sectors.
                for i in range(16):
                    files, cap = inspect_disk(disk)
                    free = 512 * 1024 - 32 * 512 - sum(((len(d)+511)//512)*512 for d in files.values())
                    if free < 170 * 1024:
                        break
                    out = vm.cmd(f"cp /bin/u_vlens_gui /data/reserve{i}")
                    assert "copied " in out, out
                else:
                    raise AssertionError("unable to drive disk to expected free-sector bound")
                assert cap - len(files) >= 12, "inode exhaustion would mask the block-allocation failure"
                out = pull("new")
                assert "REJECTED err=-13" in out, out
                check_release(vm, "space_demo", old)
                assert "[sdk_horizon_demo]" in vm.cmd("pkg run space_demo")
                reboot(vm)
                check_release(vm, "space_demo", old)
                print(f"PASS VFSW sector exhaustion with {free} bytes free and {cap-len(files)} available inodes; old executable and resource survive reboot", flush=True)
            finally:
                vm.close()
                server.shutdown()


if __name__ == "__main__":
    main()
    test_sector_exhaustion()
