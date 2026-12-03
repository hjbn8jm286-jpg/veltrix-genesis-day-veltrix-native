# VOS TLS 1.3 Evaluation & Integration Report (Task 5)

**Branch**: `net-foundation-0.1`  
**Environment**: QEMU 11.1.3 ARM64 `virt,gic-version=3` + HVF + EDK2 UEFI (virtualized hardware; not physical ARM64 bare metal)

## 1. Rust `no_std` TLS Library Evaluation

| Candidate | `no_std` + `aarch64-unknown-none` | Client & Server | Cipher / X.509 / SAN / Time | Evaluation Result |
|---|---|---|---|---|
| `embedded-tls` `0.19.0` | Yes (no `alloc` required, ~96 KiB ELF) | **Client-only** (`ServerConfig` absent) | P-256 + AES-128-GCM + `CertVerifier` | Rejected as sole stack because VOS-to-VOS requires both TLS Client and Server |
| `rustls` `0.23.48` (`custom-provider`, `hashbrown`) + `rustls-webpki` `0.103.17` + pure-Rust RustCrypto | Yes (`alloc` + `CoalescingHeap`, zero C code / no `aws-lc-rs` / no `ring`) | **Both TLS 1.3 Client & Server** (`UnbufferedClientConnection` + `UnbufferedServerConnection`, optional mTLS) | `TLS13_CHACHA20_POLY1305_SHA256`, `TLS13_AES_128_GCM_SHA256`, X25519, secp256r1, Ed25519, ECDSA-P256, SAN DNS/IP, `TimeProvider` | **Selected** |

## 2. Implementation Architecture & Security Controls

1. **`crates/tls` (`veltrix-tls`, `#![cfg_attr(not(test), no_std)]`)**:
   - Pure-Rust `CryptoProvider` (`crates/tls/src/provider.rs`) using zero-leak lock-free static provider slots (`RNG_SLOTS`), strictly binding `SecureRandom`, `X25519Kx`, `SecP256R1Kx`, and `EcdsaP256Signer` to caller-supplied `RngFn`.
   - `TlsStream<T: TlsTransport>` (`crates/tls/src/stream.rs`) drives `rustls::unbuffered` synchronously:
     - Enforces non-empty `RootCertStore` (fails closed on empty trust store).
     - Enforces X.509 chain, SAN hostname/IP, validity period (`VeltrixTimeProvider`), and `CertificateVerify`.
     - Zero plaintext fallback upon handshake/certificate/AEAD failure or unauthenticated TCP EOF without `close_notify`.
     - Zeroizes staging buffers on drop.
2. **VOS EL0 Runtime & Loader Headroom**:
   - `userspace/libveltrix/src/heap.rs`: `CoalescingHeap<N>` (`no_std` coalescing freelist allocator with immediate zeroization on `dealloc` and live/peak leak tracking).
   - `userspace/libveltrix/src/net_io.rs` + `userspace/libveltrix_tls/src/lib.rs`: `VeltrixTcpStream` / `VeltrixTlsTransport` over `svc_net` TCP+V-SHM, binding `vos_tls_rng` strictly to `SYS_GETRANDOM` (returns `FailedToGetRandomBytes` whenever hardware entropy is missing) and `vos_tls_time` to monotonic uptime.
   - `userspace/user.ld`: `. = MAX(0x00410000, ALIGN(4096));` preserving strict W^X page separation for `304 KiB`–`388 KiB` TLS ELFs (`u_tls_srv` / `u_tls_test`), plus `USER_STACK_PAGES = 16` (64 KiB), `MAX_SHM_PAGES = 160`, `640 KiB` V-FS/V-Loader cap, dynamic `spawn_disk_elf` sizing, and `8192`-sector `bootfs.img`.
   - Note: `userspace/apps` (`svc_net`, `v_shell`, etc.) remains 100% `alloc`-free with zero footprint growth (`svc_net` = 40 KiB, `v_shell` = 60 KiB).

## 3. Verification Results (Real Host + QEMU ARM64 HVF)

- **Host `crates/tls` (`cargo test -p veltrix-tls --target aarch64-apple-darwin`)**: **11/11 PASS**
  - Ed25519 12 KiB TLS 1.3 roundtrip, ECDSA P-256 IP-SAN roundtrip, empty trust store rejection, rogue CA rejection, wrong-hostname SAN rejection, expired cert rejection, 1-bit wire MITM rejection, mid-stream AppData tampering rejection, plaintext server downgrade rejection, unavailable clock rejection, missing-entropy `FailedToGetRandomBytes` refusal.
- **Cross-compile `no_std` (`cargo check -p veltrix-tls --target aarch64-unknown-none`)**: **PASS**.
- **QEMU TLS E2E (`./scripts/test_tls.sh`)**: **24/24 PASS** (`reports/tls-e2e-20261204-034115.txt`):
  - **Suite A (VOS EL0 `rustls` <-> Host OpenSSL 4.1.1 TLS 1.3)**: real OpenSSL 4.1.1 HTTPS/1.0 TLS 1.3 interop (4096 B), Rogue CA rejected, Wrong Hostname rejected, Expired Cert rejected, Plaintext HTTP downgrade trap rejected, 1-bit MITM proxy tampering rejected, `heap_live=0` (`peak=20816 B`), `socks=0 waiters=0`.
  - **Suite B (Two Independent QEMU VMs over `WireRelay`)**: 8 KiB TLS 1.3 encrypted transfer, Spoofed SNI rejected, Wrong CA rejected, Plaintext trap rejected, L2 Wire MITM 1-bit flip (valid recomputed TCP checksum, `mitm_flipped=1`) rejected, `heap_live=0` on both client & server, `socks=0 waiters=0` on both VMs.
- **Fail-Closed Entropy (`./scripts/test_rng_failclosed.sh`)**: **15/15 PASS** (`reports/rng-failclosed-20261204-033541.txt`), confirming QEMU booted without `-device virtio-rng-device` refuses TLS 1.3 handshake (`FailedToGetRandomBytes`) with zero fallback.
- **Regressions**:
  - `./scripts/test_awakening.sh 1`: **PASS** (`awakening_pass=1 dist_ok=1`, includes in-guest `u_tls_srv` <-> `u_tls_test` loopback TLS 1.3 + `leaked=0`).
  - `./scripts/test_vmail.sh 1`: **PASS** (`56` markers + persistence + tamper + backup superblock).
  - `./scripts/test_net_two_vm.sh`: **45/45 PASS** (`rst_seen=0`).

## 4. Honest Scope & Limits

- All test certificates/keys in `crates/tls/testdata/` are non-secret synthetic ephemeral fixtures generated locally on demand via `scripts/gen_tls_test_certs.sh` and excluded from Git (`crates/tls/testdata/.gitignore`); production deployments must provision external trust anchors and protected device identity keys.
- All runs occurred under QEMU 11.1.3 ARM64 HVF virtualized hardware, not physical ARM64 boards.
- Wall-clock validity (`vos_tls_time`) currently derives from a build-baseline epoch + `uptime_ms()/1000` (no RTC/NTS sync yet).
