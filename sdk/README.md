# Veltrix OS 0.1.0 (Awakening) — Native Application Development SDK v0.2

Build standalone `#![no_std]` AArch64 ELF64 native applications for Veltrix OS microkernel without rebuilding the kernel.

## Quick Start

```bash
# Build the included sample native applications:
./sdk/bin/veltrix-build-app sdk/templates/sdk_hello
./sdk/bin/veltrix-build-app sdk/templates/sdk_federation_check

# Pack into bootfs.img (or install live via V-Shell `pkg install /bin/sdk_hello sdk_hello`):
python3 scripts/mkbootfs.py target/disks/bootfs.img
```

## Available Libraries
- **`libveltrix`**:
  - Core Syscalls (`print`, `exit`, `yield_now`, `sleep_ms`, `getpid`, `gettid`, `uptime_ms`, `getrandom`, `console_read`)
  - Nexus IPC & Capabilities (`ep_create`, `ipc_send`, `ipc_recv`, `ipc_call`, `ipc_reply`, `cap_derive`, `cap_close`, `svc_register`, `svc_lookup`, `wait_for_service`)
  - V-SHM Shared Memory (`shm_create`, `shm_map`, `shm_unmap`, `shm_info`)
  - V-FS Client (`vfs_open`, `vfs_read_shm`, `vfs_write_file`, `vfs_close`, `vfs_stat`, `vfs_mkdir`, `vfs_unlink`, `vfs_listdir`, `vfs_sync`)
  - Syslog & Networking (`syslog`, `VeltrixTcpStream`, `NET_OP_*`)
- **`libveltrix-tls`** (`crates/tls` + `rustls 0.23` `#![no_std]`):
  - `TlsStream<VeltrixTlsTransport>` TLS 1.3 client/server over V-SHM TCP + `SYS_GETRANDOM` (`vos_tls_rng`).
- **`libveltrix-fed`** (`crates/federation-sdk`):
  - `#![no_std]` VCP envelope compatibility (`FederationEnvelope` `vf-federation/0.1`, `PulseEnvelope` `vf-pulse/0.1`, `VaultEnvelopeAad` `vf-vault/0.1`, `IdentityChallenge` `vf-identity/1`).
  - `IdentityAdapter`, `VaultAdapter`, `PulseAdapter`, `SovereignAdapter`, `TreatyAdapter`, and `BoundaryCheckedClient`.
  - `VmailVcpBridge` mapping V-Mail `VmailEnvelopeHeader` to `FederationEnvelope` while enforcing `e2e_negotiated=false` for local/TLS-peer mode.
  - `NativeHpkeEndpoint` (`hpke-rs 0.8.1` + `VeltrixHpkeCrypto` over `SYS_GETRANDOM`) implementing `HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305`.
  - Note: RFC 9420 MLS (`openmls 0.10.0-rc.1`) is NOT `#![no_std]`-compatible due to unconditional `rayon`/OS-thread/`std` dependencies; group MLS operations route over authenticated endpoint sidecar proxy (`ExecutionLocality`).

## Security & ABI Requirements
- Target triple: `aarch64-unknown-none`
- Linker script: `userspace/user.ld` (strict W^X segment separation: RX `.text` at `0x0040_0000`, RO `.rodata`, RW `.data`/`.bss` at `0x0041_0000`)
- All executables are validated by `veltrix-elf` (magic, ELF64, AArch64, non-overlapping segments, strict W^X, valid user VA window, `<= 640 KiB`).
