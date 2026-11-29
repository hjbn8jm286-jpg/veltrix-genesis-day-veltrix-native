# Third-party notices

## uefi (Rust crate)

- License: MPL-2.0 / Apache-2.0 / MIT (upstream crate metadata)
- Used for PE/COFF UEFI entry, helpers, panic handler.

## QEMU + EDK2 firmware

- QEMU: GPL-2.0-only (upstream)
- EDK2 firmware blobs shipped with QEMU bottles / UTM Resources
- See `third_party/edk2-licenses.txt` (symlink to UTM/QEMU license text when present)

## Local bottle extract

Runtime libraries (glib, gnutls, capstone, …) are used only as **host tools**
to run QEMU. They are not linked into `veltrix-kernel.efi`.
