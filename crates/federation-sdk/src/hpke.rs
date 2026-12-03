//! Native `#![no_std]` RFC 9180 HPKE (`hpke-rs 0.8.1`) over VOS `EntropySource` (`SYS_GETRANDOM`)
//! plus factual `no_std` readiness evaluation for HPKE and MLS (`openmls 0.10.0-rc.1`).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use aes_gcm::{Aes128Gcm, Aes256Gcm};
use base64ct::{Base64, Encoding};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use hpke_rs::{Hpke, HpkePrivateKey, HpkePublicKey, Mode};
use hpke_rs_crypto::error::Error as CryptoErr;
use hpke_rs_crypto::types::{
    AeadAlgorithm, KdfAlgorithm, KemAlgorithm, SingleStageKdfAlgorithm, TwoStageKdfAlgorithm,
};
use hpke_rs_crypto::{HpkeCrypto, TryCryptoRng, TryRng};
use sha2::{Sha256, Sha384, Sha512};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::boundary::EncryptionSuite;
use crate::json::JsonValue;
use crate::vcp::{FederationEnvelope, VaultEnvelopeAad};
use crate::SdkError;

pub const VF_VAULT_HPKE_INFO: &[u8] = b"vf-vault/0.1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeCryptoStatus {
    SupportedNoStd,
    BlockedRequiresStdOrSidecar,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CryptoReadinessEval {
    pub protocol: &'static str,
    pub crate_evaluated: &'static str,
    pub status: NativeCryptoStatus,
    pub ciphersuite: &'static str,
    pub blockers: &'static [&'static str],
    pub recommendation: &'static str,
}

/// Empirical `aarch64-unknown-none` `#![no_std]` readiness report based on workspace crate
/// inspection and compiled target verification.
pub fn evaluate_native_crypto_readiness() -> [CryptoReadinessEval; 2] {
    [
        CryptoReadinessEval {
            protocol: "HPKE (RFC 9180 Base, 1:1 E2EE)",
            crate_evaluated: "hpke-rs 0.8.1 (default-features=false) + VeltrixHpkeCrypto (x25519-dalek 3.0 + hkdf 0.13 + chacha20poly1305 0.11)",
            status: NativeCryptoStatus::SupportedNoStd,
            ciphersuite: "HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305",
            blockers: &[
                "hpke-rs-rust-crypto pulls rand/sys_rng (getrandom unsupported on aarch64-unknown-none); replaced cleanly by VeltrixHpkeCrypto over SYS_GETRANDOM",
                "Requires alloc (provided by libveltrix CoalescingHeap in EL0 userspace)",
                "Phase 6.1 cross-repo identity/vault key-directory sync pending user authorization",
            ],
            recommendation: "Use hpke-rs 0.8.1 + VeltrixHpkeCrypto natively in EL0 apps/services when Phase 6.1 enables remote public-key directory & V-Mail E2EE",
        },
        CryptoReadinessEval {
            protocol: "MLS (RFC 9420 Group E2EE)",
            crate_evaluated: "openmls 0.10.0-rc.1 + openmls_rust_crypto 0.7.0-rc.1 + tls_codec 0.5",
            status: NativeCryptoStatus::BlockedRequiresStdOrSidecar,
            ciphersuite: "MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519",
            blockers: &[
                "openmls depends unconditionally on rayon ^1.12.0 (OS threads) and log/std",
                "openmls & thiserror require std::error::Error (pre-RFC/edition std assumptions) and tls_codec std::io::{Read,Write}",
                "Single EL0 loader limit (640 KiB ELF, 160 SHM pages) & lack of multi-threaded ratchet-tree storage in svc_vmail",
            ],
            recommendation: "Proxy group MLS operations to authenticated endpoint vault-sidecar over V-SHM/TLS 1.3 in Personal/Sovereign mode (or develop an alloc-only no_std TreeKEM crate post-Phase 6.1)",
        },
    ]
}

/// Fail-closed PRNG wrapper over a VOS CSPRNG fill callback (`SYS_GETRANDOM`).
pub struct VeltrixHpkeRng {
    fill_fn: fn(&mut [u8]) -> Result<(), SdkError>,
}

impl VeltrixHpkeRng {
    pub const fn new(fill_fn: fn(&mut [u8]) -> Result<(), SdkError>) -> Self {
        Self { fill_fn }
    }
}

impl TryRng for VeltrixHpkeRng {
    type Error = CryptoErr;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        (self.fill_fn)(dst).map_err(|_| CryptoErr::InsufficientRandomness)
    }
}

impl TryCryptoRng for VeltrixHpkeRng {}

/// Pure `#![no_std]` `HpkeCrypto` backend backed by workspace RustCrypto + `SYS_GETRANDOM`.
#[derive(Debug)]
pub struct VeltrixHpkeCrypto;

impl fmt::Display for VeltrixHpkeCrypto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VeltrixHpkeCrypto")
    }
}

impl HpkeCrypto for VeltrixHpkeCrypto {
    type HpkePrng = VeltrixHpkeRng;

    fn name() -> String {
        "VeltrixHpkeCrypto".into()
    }

    fn supports_kdf(alg: KdfAlgorithm) -> Result<(), CryptoErr> {
        match alg {
            KdfAlgorithm::HkdfSha256 | KdfAlgorithm::HkdfSha384 | KdfAlgorithm::HkdfSha512 => {
                Ok(())
            }
            _ => Err(CryptoErr::UnknownKdfAlgorithm),
        }
    }

    fn supports_kem(alg: KemAlgorithm) -> Result<(), CryptoErr> {
        match alg {
            KemAlgorithm::DhKem25519 => Ok(()),
            _ => Err(CryptoErr::UnknownKemAlgorithm),
        }
    }

    fn supports_aead(alg: AeadAlgorithm) -> Result<(), CryptoErr> {
        match alg {
            AeadAlgorithm::Aes128Gcm
            | AeadAlgorithm::Aes256Gcm
            | AeadAlgorithm::ChaCha20Poly1305
            | AeadAlgorithm::HpkeExport => Ok(()),
        }
    }

    fn kdf_extract(alg: TwoStageKdfAlgorithm, salt: &[u8], ikm: &[u8]) -> Result<Vec<u8>, CryptoErr> {
        Ok(match alg {
            TwoStageKdfAlgorithm::HkdfSha256 => {
                Hkdf::<Sha256>::extract(Some(salt), ikm).0.as_slice().to_vec()
            }
            TwoStageKdfAlgorithm::HkdfSha384 => {
                Hkdf::<Sha384>::extract(Some(salt), ikm).0.as_slice().to_vec()
            }
            TwoStageKdfAlgorithm::HkdfSha512 => {
                Hkdf::<Sha512>::extract(Some(salt), ikm).0.as_slice().to_vec()
            }
        })
    }

    fn kdf_expand(
        alg: TwoStageKdfAlgorithm,
        prk: &[u8],
        info: &[u8],
        output_size: usize,
    ) -> Result<Vec<u8>, CryptoErr> {
        let mut okm = vec![0u8; output_size];
        match alg {
            TwoStageKdfAlgorithm::HkdfSha256 => {
                let hk = Hkdf::<Sha256>::from_prk(prk)
                    .map_err(|_| CryptoErr::HpkeInvalidOutputLength)?;
                hk.expand(info, &mut okm)
                    .map_err(|_| CryptoErr::HpkeInvalidOutputLength)?;
            }
            TwoStageKdfAlgorithm::HkdfSha384 => {
                let hk = Hkdf::<Sha384>::from_prk(prk)
                    .map_err(|_| CryptoErr::HpkeInvalidOutputLength)?;
                hk.expand(info, &mut okm)
                    .map_err(|_| CryptoErr::HpkeInvalidOutputLength)?;
            }
            TwoStageKdfAlgorithm::HkdfSha512 => {
                let hk = Hkdf::<Sha512>::from_prk(prk)
                    .map_err(|_| CryptoErr::HpkeInvalidOutputLength)?;
                hk.expand(info, &mut okm)
                    .map_err(|_| CryptoErr::HpkeInvalidOutputLength)?;
            }
        }
        Ok(okm)
    }

    fn kdf_derive(_alg: SingleStageKdfAlgorithm, _ikm: &[u8], _l: usize) -> Result<Vec<u8>, CryptoErr> {
        Err(CryptoErr::UnknownKdfAlgorithm)
    }

    fn dh(alg: KemAlgorithm, pk: &[u8], sk: &[u8]) -> Result<Vec<u8>, CryptoErr> {
        if alg != KemAlgorithm::DhKem25519 {
            return Err(CryptoErr::UnknownKemAlgorithm);
        }
        let sk_arr: [u8; 32] = sk.try_into().map_err(|_| CryptoErr::KemInvalidSecretKey)?;
        let pk_arr: [u8; 32] = pk.try_into().map_err(|_| CryptoErr::KemInvalidPublicKey)?;
        let sk_static = X25519StaticSecret::from(sk_arr);
        let ss = sk_static
            .diffie_hellman(&X25519PublicKey::from(pk_arr))
            .as_bytes()
            .to_vec();
        if ss.ct_eq(&[0u8; 32]).into() {
            return Err(CryptoErr::KemInvalidPublicKey);
        }
        Ok(ss)
    }

    fn secret_to_public(alg: KemAlgorithm, sk: &[u8]) -> Result<Vec<u8>, CryptoErr> {
        if alg != KemAlgorithm::DhKem25519 {
            return Err(CryptoErr::UnsupportedKemOperation);
        }
        let sk_arr: [u8; 32] = sk.try_into().map_err(|_| CryptoErr::KemInvalidSecretKey)?;
        let sk_static = X25519StaticSecret::from(sk_arr);
        Ok(X25519PublicKey::from(&sk_static).as_bytes().to_vec())
    }

    fn kem_key_gen(
        alg: KemAlgorithm,
        prng: &mut Self::HpkePrng,
    ) -> Result<(Vec<u8>, Vec<u8>), CryptoErr> {
        if alg != KemAlgorithm::DhKem25519 {
            return Err(CryptoErr::UnknownKemAlgorithm);
        }
        let mut raw = [0u8; 32];
        prng.try_fill_bytes(&mut raw)?;
        let sk = X25519StaticSecret::from(raw);
        raw.zeroize();
        let pk = X25519PublicKey::from(&sk).as_bytes().to_vec();
        let sk_bytes = sk.to_bytes().to_vec();
        Ok((pk, sk_bytes))
    }

    fn kem_key_gen_derand(_alg: KemAlgorithm, _seed: &[u8]) -> Result<(Vec<u8>, Vec<u8>), CryptoErr> {
        Err(CryptoErr::UnsupportedKemOperation)
    }

    fn kem_encaps(
        _alg: KemAlgorithm,
        _pk_r: &[u8],
        _prng: &mut Self::HpkePrng,
    ) -> Result<(Vec<u8>, Vec<u8>), CryptoErr> {
        Err(CryptoErr::UnsupportedKemOperation)
    }

    fn kem_encaps_derand(
        _alg: KemAlgorithm,
        _pk_r: &[u8],
        _randomness: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), CryptoErr> {
        Err(CryptoErr::UnsupportedKemOperation)
    }

    fn kem_decaps(_alg: KemAlgorithm, _ct: &[u8], _sk_r: &[u8]) -> Result<Vec<u8>, CryptoErr> {
        Err(CryptoErr::UnsupportedKemOperation)
    }

    fn dh_validate_sk(_alg: KemAlgorithm, _sk: &[u8]) -> Result<Vec<u8>, CryptoErr> {
        Err(CryptoErr::UnknownKemAlgorithm)
    }

    fn aead_seal(
        alg: AeadAlgorithm,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        msg: &[u8],
    ) -> Result<Vec<u8>, CryptoErr> {
        match alg {
            AeadAlgorithm::Aes128Gcm => {
                let n = nonce.try_into().map_err(|_| CryptoErr::AeadInvalidNonce)?;
                let c = Aes128Gcm::new_from_slice(key)
                    .map_err(|e| CryptoErr::CryptoLibraryError(format!("{e:?}")))?;
                c.encrypt(n, Payload { msg, aad })
                    .map_err(|e| CryptoErr::CryptoLibraryError(format!("{e:?}")))
            }
            AeadAlgorithm::Aes256Gcm => {
                let n = nonce.try_into().map_err(|_| CryptoErr::AeadInvalidNonce)?;
                let c = Aes256Gcm::new_from_slice(key)
                    .map_err(|e| CryptoErr::CryptoLibraryError(format!("{e:?}")))?;
                c.encrypt(n, Payload { msg, aad })
                    .map_err(|e| CryptoErr::CryptoLibraryError(format!("{e:?}")))
            }
            AeadAlgorithm::ChaCha20Poly1305 => {
                let n = nonce.try_into().map_err(|_| CryptoErr::AeadInvalidNonce)?;
                let c = ChaCha20Poly1305::new_from_slice(key)
                    .map_err(|e| CryptoErr::CryptoLibraryError(format!("{e:?}")))?;
                c.encrypt(n, Payload { msg, aad })
                    .map_err(|e| CryptoErr::CryptoLibraryError(format!("{e:?}")))
            }
            AeadAlgorithm::HpkeExport => Err(CryptoErr::UnknownAeadAlgorithm),
        }
    }

    fn aead_open(
        alg: AeadAlgorithm,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        msg: &[u8],
    ) -> Result<Vec<u8>, CryptoErr> {
        if msg.len() < Self::aead_tag_length(alg) {
            return Err(CryptoErr::AeadInvalidCiphertext);
        }
        match alg {
            AeadAlgorithm::Aes128Gcm => {
                let n = nonce.try_into().map_err(|_| CryptoErr::AeadInvalidNonce)?;
                let c = Aes128Gcm::new_from_slice(key)
                    .map_err(|e| CryptoErr::CryptoLibraryError(format!("{e:?}")))?;
                c.decrypt(n, Payload { msg, aad })
                    .map_err(|_| CryptoErr::AeadOpenError)
            }
            AeadAlgorithm::Aes256Gcm => {
                let n = nonce.try_into().map_err(|_| CryptoErr::AeadInvalidNonce)?;
                let c = Aes256Gcm::new_from_slice(key)
                    .map_err(|e| CryptoErr::CryptoLibraryError(format!("{e:?}")))?;
                c.decrypt(n, Payload { msg, aad })
                    .map_err(|_| CryptoErr::AeadOpenError)
            }
            AeadAlgorithm::ChaCha20Poly1305 => {
                let n = nonce.try_into().map_err(|_| CryptoErr::AeadInvalidNonce)?;
                let c = ChaCha20Poly1305::new_from_slice(key)
                    .map_err(|e| CryptoErr::CryptoLibraryError(format!("{e:?}")))?;
                c.decrypt(n, Payload { msg, aad })
                    .map_err(|_| CryptoErr::AeadOpenError)
            }
            AeadAlgorithm::HpkeExport => Err(CryptoErr::UnknownAeadAlgorithm),
        }
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct HpkeSecretKey(pub [u8; 32]);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HpkePublicKey32(pub [u8; 32]);

impl HpkePublicKey32 {
    pub fn to_base64(&self) -> String {
        Base64::encode_string(&self.0)
    }

    pub fn from_base64(s: &str) -> Result<Self, SdkError> {
        let raw = Base64::decode_vec(s).map_err(|_| SdkError::InvalidField("hpke_pk_b64"))?;
        if raw.len() != 32 {
            return Err(SdkError::InvalidField("hpke_pk_len"));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&raw);
        Ok(Self(out))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HpkeSealedBox {
    pub encapsulated_key: [u8; 32],
    pub ciphertext: Vec<u8>,
}

/// Local endpoint HPKE (`HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305`) facade matching
/// `veltrix-federation/vault-sidecar` ciphersuite and `vf-vault/0.1` domain info.
pub struct NativeHpkeEndpoint;

impl NativeHpkeEndpoint {
    fn new_hpke(fill_fn: fn(&mut [u8]) -> Result<(), SdkError>) -> Hpke<VeltrixHpkeCrypto> {
        Hpke::new_with_rng(
            Mode::Base,
            KemAlgorithm::DhKem25519,
            KdfAlgorithm::HkdfSha256,
            AeadAlgorithm::ChaCha20Poly1305,
            VeltrixHpkeRng::new(fill_fn),
        )
    }

    pub fn generate_keypair(
        fill_fn: fn(&mut [u8]) -> Result<(), SdkError>,
    ) -> Result<(HpkeSecretKey, HpkePublicKey32), SdkError> {
        let mut rng = VeltrixHpkeRng::new(fill_fn);
        let (pk, mut sk) = VeltrixHpkeCrypto::kem_key_gen(KemAlgorithm::DhKem25519, &mut rng)
            .map_err(|e| match e {
                CryptoErr::InsufficientRandomness => SdkError::EntropyUnavailable,
                _ => SdkError::CryptoError("hpke_keygen"),
            })?;
        let sk_arr: [u8; 32] = sk
            .as_slice()
            .try_into()
            .map_err(|_| SdkError::CryptoError("hpke_sk_len"))?;
        sk.zeroize();
        let pk_arr: [u8; 32] = pk
            .as_slice()
            .try_into()
            .map_err(|_| SdkError::CryptoError("hpke_pk_len"))?;
        Ok((HpkeSecretKey(sk_arr), HpkePublicKey32(pk_arr)))
    }

    pub fn seal(
        fill_fn: fn(&mut [u8]) -> Result<(), SdkError>,
        recipient_pk: &HpkePublicKey32,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<HpkeSealedBox, SdkError> {
        let mut hpke = Self::new_hpke(fill_fn);
        let pk = HpkePublicKey::new(recipient_pk.0.to_vec());
        let (enc, ct) = hpke
            .seal(&pk, VF_VAULT_HPKE_INFO, aad, plaintext, None, None, None)
            .map_err(|e| match e {
                hpke_rs::HpkeError::InsufficientRandomness => SdkError::EntropyUnavailable,
                _ => SdkError::CryptoError("hpke_seal"),
            })?;
        let enc_arr: [u8; 32] = enc
            .try_into()
            .map_err(|_| SdkError::CryptoError("hpke_enc_len"))?;
        Ok(HpkeSealedBox {
            encapsulated_key: enc_arr,
            ciphertext: ct,
        })
    }

    pub fn open(
        recipient_sk: &HpkeSecretKey,
        aad: &[u8],
        boxed: &HpkeSealedBox,
    ) -> Result<Vec<u8>, SdkError> {
        fn fail_rng(_: &mut [u8]) -> Result<(), SdkError> {
            Err(SdkError::EntropyUnavailable)
        }
        let hpke = Self::new_hpke(fail_rng);
        let sk = HpkePrivateKey::new(recipient_sk.0.to_vec());
        hpke.open(
            &boxed.encapsulated_key,
            &sk,
            VF_VAULT_HPKE_INFO,
            aad,
            &boxed.ciphertext,
            None,
            None,
            None,
        )
        .map_err(|_| SdkError::CryptoError("hpke_open_failed"))
    }

    /// Seal a plaintext payload into a canonical `vf-federation/0.1` `FederationEnvelope`
    /// bound to `VaultEnvelopeAad` (`vf-vault/0.1`). Zero plaintext enters the envelope.
    #[allow(clippy::too_many_arguments)]
    pub fn seal_federation_envelope(
        fill_fn: fn(&mut [u8]) -> Result<(), SdkError>,
        treaty_id: &str,
        federation_message_id: &str,
        recipient_pk: &HpkePublicKey32,
        aad: &VaultEnvelopeAad<'_>,
        expires_at: &str,
        plaintext: &[u8],
    ) -> Result<FederationEnvelope, SdkError> {
        let aad_bytes = aad.to_canonical_bytes();
        let boxed = Self::seal(fill_fn, recipient_pk, &aad_bytes, plaintext)?;
        let ct_b64 = Base64::encode_string(&boxed.ciphertext);
        let enc_b64 = Base64::encode_string(&boxed.encapsulated_key);
        let mut env = FederationEnvelope::new_ciphertext(
            federation_message_id,
            treaty_id,
            1,
            aad.source_domain_id,
            aad.target_domain_id,
            aad.sender_identity_id,
            aad.recipient_identity_id,
            &ct_b64,
            aad.created_at,
            expires_at,
        )?;
        env.message_type = aad.message_type.to_string();
        env.encryption_metadata.insert(
            "suite".to_string(),
            JsonValue::Str(EncryptionSuite::HpkeX25519HkdfSha256ChaCha20Poly1305.as_str().to_string()),
        );
        env.encryption_metadata
            .insert("encapsulated_key".to_string(), JsonValue::Str(enc_b64));
        env.encryption_metadata.insert(
            "sender_key_id".to_string(),
            JsonValue::Str(aad.sender_key_id.to_string()),
        );
        env.encryption_metadata.insert(
            "recipient_key_id".to_string(),
            JsonValue::Str(aad.recipient_key_id.to_string()),
        );
        env.encryption_metadata
            .insert("key_version".to_string(), JsonValue::Int(aad.key_version));
        env.validate(usize::MAX)?;
        Ok(env)
    }

    pub fn open_federation_envelope(
        recipient_sk: &HpkeSecretKey,
        aad: &VaultEnvelopeAad<'_>,
        env: &FederationEnvelope,
    ) -> Result<Vec<u8>, SdkError> {
        env.validate(usize::MAX)?;
        let enc_b64 = env
            .encryption_metadata
            .get("encapsulated_key")
            .and_then(|v| v.as_str())
            .ok_or(SdkError::MissingField("encapsulated_key"))?;
        let enc_vec = Base64::decode_vec(enc_b64).map_err(|_| SdkError::InvalidField("enc_b64"))?;
        let enc: [u8; 32] = enc_vec
            .try_into()
            .map_err(|_| SdkError::InvalidField("enc_len"))?;
        let ct = Base64::decode_vec(&env.encrypted_payload)
            .map_err(|_| SdkError::InvalidField("ciphertext_b64"))?;
        let boxed = HpkeSealedBox {
            encapsulated_key: enc,
            ciphertext: ct,
        };
        let aad_bytes = aad.to_canonical_bytes();
        Self::open(recipient_sk, &aad_bytes, &boxed)
    }
}
