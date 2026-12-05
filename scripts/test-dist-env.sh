# Source after env.sh. A supplied package is read-only; each run owns its guest disks.
WORK="$(mktemp -d "${TMPDIR:-/tmp}/veltrix-guest-test.XXXXXXXX")"
trap 'rm -rf "$WORK"' EXIT
REPORT_DIR="${VELTRIX_TEST_REPORT_DIR:-$ROOT/reports}"
mkdir -p "$REPORT_DIR"
if [[ -n "${VELTRIX_TEST_DIST:-}" ]]; then
  PACKAGE="$(cd "$VELTRIX_TEST_DIST" && pwd)"
  (cd "$PACKAGE" && shasum -a 256 -c SHA256SUMS)
  DIST="$WORK/input"
  mkdir "$DIST"
  ln -s "$PACKAGE/esp" "$DIST/esp"
  ln -s "$PACKAGE/bootfs.img" "$DIST/bootfs.img"
  dd if=/dev/zero of="$DIST/data.img" bs=512 count=32768 2>/dev/null
  VELTRIX_EFI="$PACKAGE/firmware/edk2-aarch64-code.fd"
  VELTRIX_EFI_VARS="$PACKAGE/firmware/edk2-arm-vars.fd"
else
  "$ROOT/scripts/mkdist.sh" >/dev/null
  DIST="$ROOT/target/dist/veltrix-0.1.0-alpha-aarch64"
fi
