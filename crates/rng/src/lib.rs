#![no_std]

//! VOS Network Foundation 0.1.0 — Cryptographically Secure Random Number Generator (`veltrix-rng`).
//!
//! Security policy (strict fail-closed):
//! - NEVER seeds from system time, monotonic counters, fixed seeds, or non-crypto PRNGs.
//! - Requires at least one verified hardware/hypervisor entropy source (`ARM64 FEAT_RNG RNDR/RNDRRS`
//!   and/or `VirtIO-RNG`).
//! - Performs startup & per-reseed health checks (all-zero, all-0xFF, and 64-bit repetition-count checks).
//! - Uses RFC 8439 ChaCha20 in fast-key-erasure mode (every `fill_bytes` draws a fresh 32-byte key
//!   for the next state and zeroizes the previous key, providing backtracking resistance).
//! - Automatically requests reseed from hardware entropy every `RESEED_INTERVAL_BYTES` (64 KiB).
//! - If no trusted entropy source is present or health checks fail, `fill_bytes()` returns
//!   `Err(RngError::NoEntropy)` and refuses to output bytes.

use core::ptr::{addr_of_mut, write_volatile};
use veltrix_abi::{RngInfo, RNG_SRC_ARM64_RNDR, RNG_SRC_VIRTIO_RNG};

const RESEED_INTERVAL_BYTES: u64 = 65_536;
const MAX_REQUEST_BYTES: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RngError {
    /// No verified hardware/hypervisor entropy source available or CSPRNG unseeded.
    NoEntropy,
    /// Entropy health check failed (stuck/degenerate output).
    HealthCheckFailed,
    /// Invalid request length (0 or > 256).
    InvalidLen,
}

pub type EntropySourceFn = fn(&mut [u8]) -> Result<usize, ()>;

/// Probe ARM64 `ID_AA64ISAR0_EL1.RNDR` (bits [63:60] >= 1) on aarch64 bare-metal targets.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub fn probe_arm64_rndr() -> bool {
    let isar0: u64;
    unsafe {
        core::arch::asm!("mrs {}, id_aa64isar0_el1", out(reg) isar0, options(nomem, nostack, preserves_flags));
    }
    ((isar0 >> 60) & 0xF) >= 1
}

#[cfg(all(target_arch = "aarch64", target_os = "uefi"))]
pub fn probe_arm64_rndr() -> bool {
    let isar0: u64;
    unsafe {
        core::arch::asm!("mrs {}, id_aa64isar0_el1", out(reg) isar0, options(nomem, nostack, preserves_flags));
    }
    ((isar0 >> 60) & 0xF) >= 1
}

#[cfg(not(any(
    all(target_arch = "aarch64", target_os = "none"),
    all(target_arch = "aarch64", target_os = "uefi")
)))]
pub fn probe_arm64_rndr() -> bool {
    false
}

/// Read 64 bits from ARM64 `RNDRRS` (reseeded true random) or `RNDR`.
/// ARMv8.5-RNG sets NZCV.Z = 1 on failure and Z = 0 on valid entropy.
#[cfg(any(
    all(target_arch = "aarch64", target_os = "none"),
    all(target_arch = "aarch64", target_os = "uefi")
))]
pub fn read_arm64_rndr_u64() -> Option<u64> {
    if !probe_arm64_rndr() {
        return None;
    }
    for _ in 0..8 {
        let val: u64;
        let ok: u64;
        unsafe {
            // s3_3_c2_c4_0 = RNDR; returns valid random number and clears Z flag on success.
            core::arch::asm!(
                "mrs {val}, s3_3_c2_c4_0",
                "cset {ok}, ne",
                val = out(reg) val,
                ok = out(reg) ok,
                options(nomem, nostack)
            );
        }
        if ok != 0 {
            return Some(val);
        }
    }
    None
}

#[cfg(not(any(
    all(target_arch = "aarch64", target_os = "none"),
    all(target_arch = "aarch64", target_os = "uefi")
)))]
pub fn read_arm64_rndr_u64() -> Option<u64> {
    None
}

/// Read `out.len()` bytes from ARM64 RNDR if supported.
pub fn read_arm64_rndr_bytes(out: &mut [u8]) -> Result<usize, ()> {
    if !probe_arm64_rndr() {
        return Err(());
    }
    let mut off = 0usize;
    while off < out.len() {
        let Some(v) = read_arm64_rndr_u64() else {
            return Err(());
        };
        let bytes = v.to_le_bytes();
        let n = (out.len() - off).min(8);
        out[off..off + n].copy_from_slice(&bytes[..n]);
        off += n;
    }
    Ok(out.len())
}

/// Health check for a 32-byte raw entropy seed sample:
/// - Rejects all-zero or all-0xFF samples
/// - Rejects samples where any two 8-byte words are identical (repetition-count check)
/// - Rejects samples with fewer than 64 set bits or more than 192 set bits (monobit sanity)
pub fn health_check_seed(sample: &[u8; 32]) -> bool {
    let all_zero = sample.iter().all(|&b| b == 0);
    let all_ff = sample.iter().all(|&b| b == 0xFF);
    if all_zero || all_ff {
        return false;
    }
    let mut words = [0u64; 4];
    for i in 0..4 {
        let off = i * 8;
        words[i] = u64::from_le_bytes([
            sample[off],
            sample[off + 1],
            sample[off + 2],
            sample[off + 3],
            sample[off + 4],
            sample[off + 5],
            sample[off + 6],
            sample[off + 7],
        ]);
    }
    for i in 0..4 {
        for j in (i + 1)..4 {
            if words[i] == words[j] {
                return false;
            }
        }
    }
    let ones: u32 = sample.iter().map(|b| b.count_ones()).sum();
    (64..=192).contains(&ones)
}

#[inline]
fn zeroize(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            write_volatile(b as *mut u8, 0);
        }
    }
}

// ---- RFC 8439 ChaCha20 block function ----

#[inline]
fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(16);

    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(12);

    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(8);

    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(7);
}

/// Standard RFC 8439 ChaCha20 block (key: 32B, counter: u32, nonce: 12B -> 64B block).
pub fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut init = [0u32; 16];
    init[0] = 0x6170_7865; // "expa"
    init[1] = 0x3320_646e; // "nd 3"
    init[2] = 0x7962_2d32; // "2-by"
    init[3] = 0x6b20_6574; // "te k"
    for i in 0..8 {
        let o = i * 4;
        init[4 + i] = u32::from_le_bytes([key[o], key[o + 1], key[o + 2], key[o + 3]]);
    }
    init[12] = counter;
    for i in 0..3 {
        let o = i * 4;
        init[13 + i] = u32::from_le_bytes([nonce[o], nonce[o + 1], nonce[o + 2], nonce[o + 3]]);
    }

    let mut st = init;
    for _ in 0..10 {
        quarter_round(&mut st, 0, 4, 8, 12);
        quarter_round(&mut st, 1, 5, 9, 13);
        quarter_round(&mut st, 2, 6, 10, 14);
        quarter_round(&mut st, 3, 7, 11, 15);
        quarter_round(&mut st, 0, 5, 10, 15);
        quarter_round(&mut st, 1, 6, 11, 12);
        quarter_round(&mut st, 2, 7, 8, 13);
        quarter_round(&mut st, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let w = st[i].wrapping_add(init[i]).to_le_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&w);
    }
    out
}

/// Core ChaCha20 fast-key-erasure CSPRNG state.
pub struct CsPrng {
    seeded: bool,
    hw_sources: u32,
    key: [u8; 32],
    nonce_counter: u64,
    bytes_since_reseed: u64,
    bytes_generated: u64,
    reseed_count: u64,
    health_failures: u64,
    virtio_source: Option<EntropySourceFn>,
    arm64_rndr: bool,
}

impl CsPrng {
    pub const fn new() -> Self {
        Self {
            seeded: false,
            hw_sources: 0,
            key: [0u8; 32],
            nonce_counter: 0,
            bytes_since_reseed: 0,
            bytes_generated: 0,
            reseed_count: 0,
            health_failures: 0,
            virtio_source: None,
            arm64_rndr: false,
        }
    }

    /// Initialize CSPRNG from verified hardware/hypervisor entropy sources ONLY.
    /// Returns `Ok(hw_sources_bitmask)` if seeded, or `Err(RngError)` if no trusted entropy exists.
    pub fn init(&mut self, virtio_source: Option<EntropySourceFn>, try_arm64_rndr: bool) -> Result<u32, RngError> {
        self.seeded = false;
        zeroize(&mut self.key);
        self.hw_sources = 0;
        self.virtio_source = virtio_source;
        self.arm64_rndr = try_arm64_rndr && probe_arm64_rndr();
        self.reseed()?;
        Ok(self.hw_sources)
    }

    /// Collect fresh 32 bytes from every available trusted hardware source, health-check each source
    /// independently, and XOR-mix into the CSPRNG key (then run one ChaCha20 mixing step).
    pub fn reseed(&mut self) -> Result<(), RngError> {
        let mut mixed = [0u8; 32];
        let mut active_sources = 0u32;

        if self.arm64_rndr {
            let mut s = [0u8; 32];
            if read_arm64_rndr_bytes(&mut s) == Ok(32) {
                if health_check_seed(&s) {
                    for i in 0..32 {
                        mixed[i] ^= s[i];
                    }
                    active_sources |= RNG_SRC_ARM64_RNDR;
                } else {
                    self.health_failures += 1;
                }
            }
            zeroize(&mut s);
        }

        if let Some(vfn) = self.virtio_source {
            let mut s = [0u8; 32];
            if vfn(&mut s) == Ok(32) {
                if health_check_seed(&s) {
                    for i in 0..32 {
                        mixed[i] ^= s[i];
                    }
                    active_sources |= RNG_SRC_VIRTIO_RNG;
                } else {
                    self.health_failures += 1;
                }
            }
            zeroize(&mut s);
        }

        if active_sources == 0 {
            // Strict fail-closed: if we were never seeded or lost all entropy sources, refuse!
            self.seeded = false;
            zeroize(&mut self.key);
            zeroize(&mut mixed);
            return Err(if self.health_failures > 0 {
                RngError::HealthCheckFailed
            } else {
                RngError::NoEntropy
            });
        }

        if !health_check_seed(&mixed) {
            self.health_failures += 1;
            self.seeded = false;
            zeroize(&mut self.key);
            zeroize(&mut mixed);
            return Err(RngError::HealthCheckFailed);
        }

        // Mix into current key with domain-separated ChaCha20 block
        let mut combined = [0u8; 32];
        for i in 0..32 {
            combined[i] = self.key[i] ^ mixed[i];
        }
        let mut nonce = [0u8; 12];
        self.nonce_counter = self.nonce_counter.wrapping_add(1);
        nonce[0..8].copy_from_slice(&self.nonce_counter.to_le_bytes());
        nonce[8..12].copy_from_slice(b"SEED");
        let block = chacha20_block(&combined, 0, &nonce);
        self.key.copy_from_slice(&block[..32]);
        zeroize(&mut mixed);
        zeroize(&mut combined);

        self.hw_sources = active_sources;
        self.seeded = true;
        self.bytes_since_reseed = 0;
        self.reseed_count += 1;
        Ok(())
    }

    /// Generate cryptographically secure random bytes with fast-key-erasure backtracking resistance.
    /// Fails closed with `Err(RngError::NoEntropy)` if unseeded.
    pub fn fill_bytes(&mut self, out: &mut [u8]) -> Result<usize, RngError> {
        if out.is_empty() || out.len() > MAX_REQUEST_BYTES {
            return Err(RngError::InvalidLen);
        }
        if !self.seeded || self.hw_sources == 0 {
            return Err(RngError::NoEntropy);
        }
        if self.bytes_since_reseed >= RESEED_INTERVAL_BYTES {
            self.reseed()?;
        }

        let mut nonce = [0u8; 12];
        self.nonce_counter = self.nonce_counter.wrapping_add(1);
        nonce[0..8].copy_from_slice(&self.nonce_counter.to_le_bytes());
        nonce[8..12].copy_from_slice(b"DRAW");

        // Block 0: first 32B becomes the NEW key (fast key erasure); last 32B can serve output.
        let mut b0 = chacha20_block(&self.key, 0, &nonce);
        let mut next_key = [0u8; 32];
        next_key.copy_from_slice(&b0[..32]);

        let mut off = 0usize;
        let first = out.len().min(32);
        out[..first].copy_from_slice(&b0[32..32 + first]);
        off += first;

        let mut blk_ctr = 1u32;
        while off < out.len() {
            let mut blk = chacha20_block(&self.key, blk_ctr, &nonce);
            let n = (out.len() - off).min(64);
            out[off..off + n].copy_from_slice(&blk[..n]);
            zeroize(&mut blk);
            off += n;
            blk_ctr += 1;
        }

        // Erase old key & replace with fresh key for backtracking resistance
        zeroize(&mut b0);
        zeroize(&mut self.key);
        self.key.copy_from_slice(&next_key);
        zeroize(&mut next_key);

        self.bytes_since_reseed += out.len() as u64;
        self.bytes_generated += out.len() as u64;
        Ok(out.len())
    }

    pub fn info(&self) -> RngInfo {
        RngInfo {
            seeded: if self.seeded { 1 } else { 0 },
            hw_sources: self.hw_sources,
            bytes_generated: self.bytes_generated,
            reseed_count: self.reseed_count,
            health_failures: self.health_failures,
        }
    }

    pub fn is_seeded(&self) -> bool {
        self.seeded
    }
}

static mut GLOBAL_RNG: CsPrng = CsPrng::new();

pub fn init_global(virtio_source: Option<EntropySourceFn>) -> Result<u32, RngError> {
    unsafe { (*addr_of_mut!(GLOBAL_RNG)).init(virtio_source, true) }
}

pub fn fill_bytes(out: &mut [u8]) -> Result<usize, RngError> {
    unsafe { (*addr_of_mut!(GLOBAL_RNG)).fill_bytes(out) }
}

pub fn info() -> RngInfo {
    unsafe { (*addr_of_mut!(GLOBAL_RNG)).info() }
}

pub fn is_seeded() -> bool {
    unsafe { (*addr_of_mut!(GLOBAL_RNG)).is_seeded() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc8439_chacha20_block_vector() {
        // RFC 8439 Section 2.3.2 test vector
        let mut key = [0u8; 32];
        for i in 0..32 {
            key[i] = i as u8;
        }
        let nonce = [0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00];
        let block = chacha20_block(&key, 1, &nonce);
        let expected_first_16: [u8; 16] = [
            0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15,
            0x50, 0x0f, 0xdd, 0x1f, 0xa3, 0x20, 0x71, 0xc4,
        ];
        assert_eq!(&block[..16], &expected_first_16);
    }

    #[test]
    fn fail_closed_when_no_entropy_source() {
        let mut rng = CsPrng::new();
        assert_eq!(rng.init(None, false), Err(RngError::NoEntropy));
        let mut buf = [0xAAu8; 32];
        assert_eq!(rng.fill_bytes(&mut buf), Err(RngError::NoEntropy));
        assert!(!rng.is_seeded());
        assert_eq!(rng.info().seeded, 0);
        assert_eq!(rng.info().hw_sources, 0);
    }

    #[test]
    fn health_check_rejects_zero_and_repeating_entropy() {
        fn bad_zero(out: &mut [u8]) -> Result<usize, ()> {
            out.fill(0);
            Ok(out.len())
        }
        fn bad_repeat(out: &mut [u8]) -> Result<usize, ()> {
            let pat = [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0];
            for (i, b) in out.iter_mut().enumerate() {
                *b = pat[i % 8];
            }
            Ok(out.len())
        }
        let mut rng = CsPrng::new();
        assert_eq!(rng.init(Some(bad_zero), false), Err(RngError::HealthCheckFailed));
        assert!(!rng.is_seeded());
        assert_eq!(rng.init(Some(bad_repeat), false), Err(RngError::HealthCheckFailed));
        assert!(!rng.is_seeded());
    }

    #[test]
    fn seeded_csprng_produces_distinct_blocks_and_rekeys() {
        fn good_mock(out: &mut [u8]) -> Result<usize, ()> {
            let seed: [u8; 32] = [
                0x3a, 0x7f, 0xc1, 0x04, 0x92, 0x55, 0xee, 0x18,
                0x6d, 0x2b, 0x89, 0x41, 0xf3, 0x0c, 0xa7, 0x62,
                0x19, 0xe4, 0x70, 0xbd, 0x58, 0x33, 0x9e, 0xc6,
                0x47, 0x81, 0x2f, 0xd5, 0x0a, 0x94, 0x6b, 0xfe,
            ];
            let n = out.len().min(32);
            out[..n].copy_from_slice(&seed[..n]);
            Ok(n)
        }
        let mut rng = CsPrng::new();
        assert_eq!(rng.init(Some(good_mock), false), Ok(RNG_SRC_VIRTIO_RNG));
        let k0 = rng.key;
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        assert_eq!(rng.fill_bytes(&mut a), Ok(32));
        let k1 = rng.key;
        assert_ne!(k0, k1, "key must rotate on every draw (fast key erasure)");
        assert_eq!(rng.fill_bytes(&mut b), Ok(32));
        assert_ne!(a, b);
        assert_eq!(rng.info().bytes_generated, 64);
    }
}
