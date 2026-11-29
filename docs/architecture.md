# Architecture — Genesis 0.0.1

## Boot flow

```
QEMU aarch64 virt
  → EDK2 (edk2-aarch64-code.fd + vars)
  → ESP FAT (virtio): EFI/BOOT/BOOTAA64.EFI
  → veltrix-kernel (uefi::entry)
  → HAL early_init + PL011 UART
  → Hello World + boot breadcrumbs
  → idle loop (or force_panic for evidence)
```

## Crates

- **veltrix-kernel** — PE/COFF UEFI application; dual console (UEFI + UART).
- **veltrix-uart** — MMIO PL011 (`0x0900_0000`), panic/early print path.
- **veltrix-hal** — `Platform` / `Console` traits; `VirtAarch64`; `ExceptionFrame` stub.

## Explicit non-goals (this milestone)

- No Linux/BSD kernel reuse
- No host Mac boot modification
- No Bridge / MedCore coupling
- No scheduler / IPC / MMU policy yet (stubs only)

## Next (post-Genesis)

Exit boot services, own EL1, exception vectors (`asm/`), capability-gated IPC.
