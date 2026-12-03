# Veltrix OS 0.1.0 (Awakening) — Native Application Development SDK v0.1

Build standalone `#![no_std]` AArch64 ELF64 native applications for Veltrix OS microkernel without rebuilding the kernel.

## Quick Start

```bash
# Build the included sample native application:
./sdk/bin/veltrix-build-app sdk/templates/sdk_hello

# Pack into bootfs.img (or install live via V-Shell `pkg install /bin/sdk_hello sdk_hello`):
python3 scripts/mkbootfs.py target/disks/bootfs.img
```

## Available Libraries (`libveltrix`)
- **Core Syscalls**: `print`, `exit`, `yield_now`, `sleep_ms`, `getpid`, `gettid`, `uptime_ms`, `console_read`
- **Nexus IPC & Capabilities**: `ep_create`, `ipc_send`, `ipc_recv`, `ipc_call`, `ipc_reply`, `cap_derive`, `cap_close`, `svc_register`, `svc_lookup`, `wait_for_service`
- **V-SHM Shared Memory**: `shm_create`, `shm_map`, `shm_unmap`, `shm_info`
- **V-FS Client**: `vfs_open`, `vfs_read_shm`, `vfs_write_file`, `vfs_close`, `vfs_stat`, `vfs_mkdir`, `vfs_unlink`, `vfs_listdir`, `vfs_sync`
- **Syslog & Diagnostics**: `syslog(log_ep, LOG_LEVEL_INFO|WARN|ERR, "msg")`
- **Networking (`veltrix.net`)**: IPC opcodes `NET_OP_INFO`, `NET_OP_PING`, `NET_OP_UDP_ECHO`, `NET_OP_TCP_HTTP`, `NET_OP_ARP_LIST`

## Security & ABI Requirements
- Target triple: `aarch64-unknown-none`
- Linker script: `userspace/user.ld` (strict W^X segment separation: RX `.text` at `0x0040_0000`, RO `.rodata`, RW `.data`/`.bss` at `0x0041_0000`)
- All executables are validated by `veltrix-elf` (magic, ELF64, AArch64, non-overlapping segments, strict W^X, valid user VA window).
