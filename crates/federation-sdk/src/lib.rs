#![no_std]

//! Veltrix OS Federation SDK (`veltrix-federation-sdk`).
//!
//! Pure `#![no_std]` (`alloc`-backed) preparation layer for VOS × Federation × V-Mail
//! Phase 6.1 interoperability. Does NOT bypass local security boundaries or implement
//! unverified E2E claims.

extern crate alloc;

pub mod boundary;
pub mod contracts;
pub mod domain;
#[cfg(feature = "native-hpke")]
pub mod hpke;
pub mod json;
pub mod vcp;

use alloc::string::String;
use core::fmt;
use sha2::{Digest, Sha256};

pub const PROTOCOL_IDENTITY: &str = "vf-identity/1";
pub const PROTOCOL_VAULT: &str = "vf-vault/0.1";
pub const PROTOCOL_PULSE: &str = "vf-pulse/0.1";
pub const PROTOCOL_FEDERATION: &str = "vf-federation/0.1";
pub const TREATY_WIRE_PROTOCOL: &str = "0.1";

pub const PULSE_MAX_MESSAGE_BYTES: usize = 1024 * 1024;
pub const PULSE_MAX_FAST_BYTES: usize = 64 * 1024;
pub const TREATY_DEFAULT_MAX_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SdkError {
    MissingField(&'static str),
    InvalidField(&'static str),
    InvalidJson(&'static str),
    PlaintextForbidden(&'static str),
    ProtocolMismatch,
    DigestMismatch,
    SignatureInvalid,
    AnomalousKeyChange,
    UntrustedPeer,
    HopLimitExceeded,
    PayloadTooLarge,
    MessageExpired,
    LoopDetected,
    RelayNotAuthorized,
    EntropyUnavailable,
    SecurityBoundaryViolation(&'static str),
    GovernanceViolation(&'static str),
    UnsupportedNativeCapability(&'static str),
    CryptoError(&'static str),
    TransportError(i64),
    RemoteRejected { status: u16, code: String },
}

impl fmt::Display for SdkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SdkError::MissingField(k) => write!(f, "missing required field: {k}"),
            SdkError::InvalidField(k) => write!(f, "invalid field: {k}"),
            SdkError::InvalidJson(msg) => write!(f, "invalid JSON: {msg}"),
            SdkError::PlaintextForbidden(k) => {
                write!(f, "plaintext/secret forbidden in federation path: {k}")
            }
            SdkError::ProtocolMismatch => write!(f, "protocol_version mismatch"),
            SdkError::DigestMismatch => write!(f, "payload/canonical digest mismatch"),
            SdkError::SignatureInvalid => write!(f, "cryptographic signature invalid"),
            SdkError::AnomalousKeyChange => write!(f, "anomalous peer public key change"),
            SdkError::UntrustedPeer => write!(f, "peer domain not trusted"),
            SdkError::HopLimitExceeded => write!(f, "hop_count exceeds hop_limit"),
            SdkError::PayloadTooLarge => write!(f, "ciphertext exceeds channel/treaty limit"),
            SdkError::MessageExpired => write!(f, "message expired"),
            SdkError::LoopDetected => write!(f, "routing loop detected"),
            SdkError::RelayNotAuthorized => write!(f, "relay not authorized by treaty"),
            SdkError::EntropyUnavailable => {
                write!(f, "CSPRNG unseeded or hardware entropy unavailable (fail-closed)")
            }
            SdkError::SecurityBoundaryViolation(msg) => {
                write!(f, "security boundary violation: {msg}")
            }
            SdkError::GovernanceViolation(msg) => write!(f, "governance violation: {msg}"),
            SdkError::UnsupportedNativeCapability(msg) => {
                write!(f, "unsupported natively in no_std VOS: {msg}")
            }
            SdkError::CryptoError(msg) => write!(f, "crypto error: {msg}"),
            SdkError::TransportError(rc) => write!(f, "transport error: {rc}"),
            SdkError::RemoteRejected { status, code } => {
                write!(f, "remote rejected ({status}): {code}")
            }
        }
    }
}

/// Fail-closed hardware CSPRNG abstraction.
///
/// Implementations on VOS MUST call `SYS_GETRANDOM` and return `Err(SdkError::EntropyUnavailable)`
/// whenever the kernel CSPRNG reports unseeded or returns fewer bytes than requested.
pub trait EntropySource {
    fn is_seeded(&self) -> bool;
    fn fill_random(&mut self, out: &mut [u8]) -> Result<(), SdkError>;
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex_lower(&sha256_bytes(data))
}

pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode_32(s: &str) -> Result<[u8; 32], SdkError> {
    if s.len() != 64 {
        return Err(SdkError::InvalidField("hex_32_length"));
    }
    let b = s.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nib(b[i * 2])?;
        let lo = hex_nib(b[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nib(c: u8) -> Result<u8, SdkError> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(SdkError::InvalidField("hex_char")),
    }
}
