"""Verify snapshot failure handling through the native shell on a fresh test volume."""
from pathlib import Path
from tempfile import TemporaryDirectory

from test_pkg_installer import QemuHarness


def main():
    config = "/data/etc/horizon.conf"
    snapshot = "/data/backup/sys_snapshot.vdb"
    with TemporaryDirectory(prefix="vos-system-snapshot-") as folder:
        vm = QemuHarness(Path(folder))
        try:
            vm.expect("veltrix> ", 60)

            def check(command, marker):
                out = vm.cmd(command)
                if marker not in out:
                    raise AssertionError(out)
                print(f"{command} -> {marker}", flush=True)

            check("sys init", "initialized")
            check(f"write {config} preserved-marker", "wrote")
            check("sys backup", "snapshot saved OK")
            check(f"cp /bin/u_ext_hello {config}", "copied")
            check("sys backup", "snapshot FAILED")
            check("sys verify", "snapshot CRC32 VERIFIED")
            check("sys restore", "snapshot restored OK")
            check(f"cat {config}", "preserved-marker")
            check(f"write {snapshot} invalid-data", "wrote")
            check("sys verify", "verify FAILED")
            check("sys restore", "restore FAILED")
            check(f"cat {config}", "preserved-marker")
        finally:
            vm.close()


if __name__ == "__main__":
    main()
