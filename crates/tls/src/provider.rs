//! Pure-Rust, `no_std`, fail-closed `rustls::crypto::CryptoProvider` for Veltrix OS.
//!
//! Supported TLS 1.3 suites and algorithms (NO legacy TLS <=1.2, NO custom crypto):
//! - Cipher suites: `TLS13_CHACHA20_POLY1305_SHA256`, `TLS13_AES_128_GCM_SHA256`
//! - Key exchange: `X25519`, `secp256r1` (P-256)
//! - Certificate / handshake signatures: `Ed25519`, `ECDSA_NISTP256_SHA256`
//! - Hashing / HKDF: `SHA-256` / `HMAC-SHA256`
//! - CSPRNG: caller-injected `RngFn` (strictly backed by `SYS_GETRANDOM` on VOS; fails closed).

use alloc::boxed::Box;
use alloc::format;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicUsize, Ordering};

use aead::{AeadInOut, Buffer};
use crypto_common::rand_core::{TryCryptoRng, TryRng};
use crypto_common::{Generate, KeyInit as CryptoKeyInit, KeySizeUser};
use der::Decode;
use pkcs8::DecodePrivateKey;
use rustls::crypto::cipher::{
    AeadKey, BorrowedPayload, Iv, MessageDecrypter, MessageEncrypter, Nonce, InboundOpaqueMessage,
    InboundPlainMessage, OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload,
    Tls13AeadAlgorithm, UnsupportedOperationError, make_tls13_aad,
};
use rustls::crypto::{
    ActiveKeyExchange, CipherSuiteCommon, CryptoProvider, GetRandomFailed, KeyProvider,
    SecureRandom, SharedSecret, SupportedKxGroup, WebPkiSupportedAlgorithms, hash, hmac as rhmac,
};
use rustls::pki_types::{
    AlgorithmIdentifier, InvalidSignature, PrivateKeyDer, SignatureVerificationAlgorithm, UnixTime,
    alg_id,
};
use rustls::sign::{Signer, SigningKey};
use rustls::time_provider::TimeProvider;
use rustls::{
    CipherSuite, ConnectionTrafficSecrets, ContentType, Error, NamedGroup, PeerMisbehaved,
    ProtocolVersion, SignatureAlgorithm, SignatureScheme, SupportedCipherSuite, Tls13CipherSuite,
};
use sha2::Digest;
use signature::hazmat::PrehashVerifier;
use signature::{RandomizedSigner, SignatureEncoding, Signer as SyncSigner, Verifier};

/// Fail-closed entropy source callback: returns `Err(GetRandomFailed)` when CSPRNG is unseeded.
pub type RngFn = fn(&mut [u8]) -> Result<(), GetRandomFailed>;

/// Clock callback returning Unix timestamp in seconds (`None` if no clock is available).
pub type TimeFn = fn() -> Option<u64>;

static RNG_SLOTS: [AtomicUsize; 8] = [
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
];

#[inline]
fn slot_rng_fn(idx: usize) -> RngFn {
    let addr = RNG_SLOTS[idx].load(Ordering::Acquire);
    debug_assert!(addr != 0);
    unsafe { core::mem::transmute::<usize, RngFn>(addr) }
}

#[derive(Debug)]
struct SlotRng<const I: usize>;
impl<const I: usize> SecureRandom for SlotRng<I> {
    fn fill(&self, bytes: &mut [u8]) -> Result<(), GetRandomFailed> {
        (slot_rng_fn(I))(bytes)
    }
}

#[derive(Debug)]
struct SlotX25519<const I: usize>;
impl<const I: usize> SupportedKxGroup for SlotX25519<I> {
    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        X25519Kx(slot_rng_fn(I)).start()
    }
}

#[derive(Debug)]
struct SlotP256<const I: usize>;
impl<const I: usize> SupportedKxGroup for SlotP256<I> {
    fn name(&self) -> NamedGroup {
        NamedGroup::secp256r1
    }
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        SecP256R1Kx(slot_rng_fn(I)).start()
    }
}

#[derive(Debug)]
struct SlotKeyProv<const I: usize>;
impl<const I: usize> KeyProvider for SlotKeyProv<I> {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, Error> {
        VeltrixKeyProvider(slot_rng_fn(I)).load_private_key(key_der)
    }
}

type ProviderBundle = (
    &'static dyn SecureRandom,
    &'static dyn SupportedKxGroup,
    &'static dyn SupportedKxGroup,
    &'static dyn KeyProvider,
);

const fn bundle_for<const I: usize>() -> ProviderBundle {
    (&SlotRng::<I>, &SlotX25519::<I>, &SlotP256::<I>, &SlotKeyProv::<I>)
}

static STATIC_BUNDLES: [ProviderBundle; 8] = [
    bundle_for::<0>(),
    bundle_for::<1>(),
    bundle_for::<2>(),
    bundle_for::<3>(),
    bundle_for::<4>(),
    bundle_for::<5>(),
    bundle_for::<6>(),
    bundle_for::<7>(),
];

fn acquire_static_bundle(rng_fn: RngFn) -> Option<ProviderBundle> {
    let target = rng_fn as usize;
    for (idx, slot) in RNG_SLOTS.iter().enumerate() {
        let cur = slot.load(Ordering::Acquire);
        if cur == target {
            return Some(STATIC_BUNDLES[idx]);
        }
        if cur == 0
            && slot
                .compare_exchange(0, target, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            return Some(STATIC_BUNDLES[idx]);
        }
    }
    None
}

/// Build a `rustls::crypto::CryptoProvider` bound to `rng_fn` for all random generation
/// (ClientHello/ServerHello randoms, ECDHE ephemeral key generation, ECDSA nonces)
/// without leaking heap allocations across connections.
pub fn veltrix_crypto_provider(rng_fn: RngFn) -> Arc<CryptoProvider> {
    if let Some((rng, kx_x25519, kx_p256, key_prov)) = acquire_static_bundle(rng_fn) {
        return Arc::new(CryptoProvider {
            cipher_suites: vec![
                TLS13_CHACHA20_POLY1305_SHA256,
                TLS13_AES_128_GCM_SHA256,
            ],
            kx_groups: vec![kx_x25519, kx_p256],
            signature_verification_algorithms: VERIFY_ALGORITHMS,
            secure_random: rng,
            key_provider: key_prov,
        });
    }

    let rng: &'static VeltrixRng = Box::leak(Box::new(VeltrixRng(rng_fn)));
    let kx_x25519: &'static dyn SupportedKxGroup = Box::leak(Box::new(X25519Kx(rng_fn)));
    let kx_p256: &'static dyn SupportedKxGroup = Box::leak(Box::new(SecP256R1Kx(rng_fn)));
    let key_prov: &'static VeltrixKeyProvider = Box::leak(Box::new(VeltrixKeyProvider(rng_fn)));

    Arc::new(CryptoProvider {
        cipher_suites: vec![
            TLS13_CHACHA20_POLY1305_SHA256,
            TLS13_AES_128_GCM_SHA256,
        ],
        kx_groups: vec![kx_x25519, kx_p256],
        signature_verification_algorithms: VERIFY_ALGORITHMS,
        secure_random: rng,
        key_provider: key_prov,
    })
}

/// Build a `rustls::crypto::CryptoProvider` using a static `'static` RNG descriptor without leaking.
pub fn veltrix_crypto_provider_static(
    rng: &'static VeltrixRng,
    kx_x25519: &'static X25519Kx,
    kx_p256: &'static SecP256R1Kx,
    key_prov: &'static VeltrixKeyProvider,
) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        cipher_suites: vec![
            TLS13_CHACHA20_POLY1305_SHA256,
            TLS13_AES_128_GCM_SHA256,
        ],
        kx_groups: vec![kx_x25519, kx_p256],
        signature_verification_algorithms: VERIFY_ALGORITHMS,
        secure_random: rng,
        key_provider: key_prov,
    })
}

#[derive(Debug, Clone, Copy)]
pub struct VeltrixRng(pub RngFn);

impl SecureRandom for VeltrixRng {
    fn fill(&self, bytes: &mut [u8]) -> Result<(), GetRandomFailed> {
        (self.0)(bytes)
    }
}

#[derive(Debug)]
struct RngError;

impl fmt::Display for RngError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CSPRNG entropy unavailable")
    }
}

impl core::error::Error for RngError {}

struct CallbackCryptoRng(RngFn);

impl TryRng for CallbackCryptoRng {
    type Error = RngError;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        (self.0)(&mut b).map_err(|_| RngError)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        (self.0)(&mut b).map_err(|_| RngError)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        (self.0)(dst).map_err(|_| RngError)
    }
}

impl TryCryptoRng for CallbackCryptoRng {}

struct PreSeededRng32 {
    bytes: [u8; 32],
    pos: usize,
}

impl PreSeededRng32 {
    fn from_rng_fn(rng_fn: RngFn) -> Result<Self, Error> {
        let mut bytes = [0u8; 32];
        rng_fn(&mut bytes).map_err(|_| Error::FailedToGetRandomBytes)?;
        Ok(Self { bytes, pos: 0 })
    }
}

impl Drop for PreSeededRng32 {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.bytes.zeroize();
    }
}

impl TryRng for PreSeededRng32 {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut out = [0u8; 4];
        let _ = self.try_fill_bytes(&mut out);
        Ok(u32::from_le_bytes(out))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut out = [0u8; 8];
        let _ = self.try_fill_bytes(&mut out);
        Ok(u64::from_le_bytes(out))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for b in dst.iter_mut() {
            *b = self.bytes[self.pos % 32];
            self.pos += 1;
        }
        Ok(())
    }
}

impl TryCryptoRng for PreSeededRng32 {}

#[derive(Debug, Clone, Copy)]
pub struct VeltrixTimeProvider(pub TimeFn);

impl TimeProvider for VeltrixTimeProvider {
    fn current_time(&self) -> Option<UnixTime> {
        (self.0)().map(|secs| UnixTime::since_unix_epoch(core::time::Duration::from_secs(secs)))
    }
}

// ---- Cipher Suites (TLS 1.3 AEAD only) ----

pub static TLS13_CHACHA20_POLY1305_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            hash_provider: &Sha256Hash,
            confidentiality_limit: u64::MAX,
        },
        hkdf_provider: &rustls::crypto::tls13::HkdfUsingHmac(&HmacSha256),
        aead_alg: &ChaCha20Poly1305Alg,
        quic: None,
    });

pub static TLS13_AES_128_GCM_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
            hash_provider: &Sha256Hash,
            confidentiality_limit: 1 << 23,
        },
        hkdf_provider: &rustls::crypto::tls13::HkdfUsingHmac(&HmacSha256),
        aead_alg: &Aes128GcmAlg,
        quic: None,
    });

// ---- SHA-256 Hash & HMAC-SHA256 ----

struct Sha256Hash;

impl hash::Hash for Sha256Hash {
    fn start(&self) -> Box<dyn hash::Context> {
        Box::new(Sha256Ctx(sha2::Sha256::new()))
    }

    fn hash(&self, data: &[u8]) -> hash::Output {
        hash::Output::new(&sha2::Sha256::digest(data))
    }

    fn output_len(&self) -> usize {
        32
    }

    fn algorithm(&self) -> hash::HashAlgorithm {
        hash::HashAlgorithm::SHA256
    }
}

struct Sha256Ctx(sha2::Sha256);

impl hash::Context for Sha256Ctx {
    fn fork_finish(&self) -> hash::Output {
        hash::Output::new(&self.0.clone().finalize())
    }

    fn fork(&self) -> Box<dyn hash::Context> {
        Box::new(Sha256Ctx(self.0.clone()))
    }

    fn finish(self: Box<Self>) -> hash::Output {
        hash::Output::new(&self.0.finalize())
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
}

struct HmacSha256;

impl rhmac::Hmac for HmacSha256 {
    fn with_key(&self, key: &[u8]) -> Box<dyn rhmac::Key> {
        use ::hmac::KeyInit;
        Box::new(HmacSha256Key(
            ::hmac::Hmac::<sha2::Sha256>::new_from_slice(key)
                .expect("HMAC accepts any key length"),
        ))
    }

    fn hash_output_len(&self) -> usize {
        32
    }
}

struct HmacSha256Key(::hmac::Hmac<sha2::Sha256>);

impl rhmac::Key for HmacSha256Key {
    fn sign_concat(&self, first: &[u8], middle: &[&[u8]], last: &[u8]) -> rhmac::Tag {
        use ::hmac::Mac;
        let mut ctx = self.0.clone();
        ctx.update(first);
        for m in middle {
            ctx.update(m);
        }
        ctx.update(last);
        rhmac::Tag::new(&ctx.finalize().into_bytes())
    }

    fn tag_len(&self) -> usize {
        32
    }
}

// ---- TLS 1.3 AEAD Implementations ----

struct EncryptBufferAdapter<'a>(&'a mut PrefixedPayload);

impl AsRef<[u8]> for EncryptBufferAdapter<'_> {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl AsMut<[u8]> for EncryptBufferAdapter<'_> {
    fn as_mut(&mut self) -> &mut [u8] {
        self.0.as_mut()
    }
}

impl Buffer for EncryptBufferAdapter<'_> {
    fn extend_from_slice(&mut self, other: &[u8]) -> aead::Result<()> {
        self.0.extend_from_slice(other);
        Ok(())
    }

    fn truncate(&mut self, len: usize) {
        self.0.truncate(len);
    }
}

struct DecryptBufferAdapter<'a, 'p>(&'a mut BorrowedPayload<'p>);

impl AsRef<[u8]> for DecryptBufferAdapter<'_, '_> {
    fn as_ref(&self) -> &[u8] {
        self.0
    }
}

impl AsMut<[u8]> for DecryptBufferAdapter<'_, '_> {
    fn as_mut(&mut self) -> &mut [u8] {
        self.0
    }
}

impl Buffer for DecryptBufferAdapter<'_, '_> {
    fn extend_from_slice(&mut self, _: &[u8]) -> aead::Result<()> {
        Err(aead::Error)
    }

    fn truncate(&mut self, len: usize) {
        self.0.truncate(len);
    }
}

struct ChaCha20Poly1305Alg;

impl Tls13AeadAlgorithm for ChaCha20Poly1305Alg {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        let cipher = chacha20poly1305::ChaCha20Poly1305::new_from_slice(key.as_ref())
            .expect("valid ChaCha20Poly1305 key len");
        Box::new(ChaChaCipher(cipher, iv))
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        let cipher = chacha20poly1305::ChaCha20Poly1305::new_from_slice(key.as_ref())
            .expect("valid ChaCha20Poly1305 key len");
        Box::new(ChaChaCipher(cipher, iv))
    }

    fn key_len(&self) -> usize {
        chacha20poly1305::ChaCha20Poly1305::key_size()
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv })
    }
}

struct ChaChaCipher(chacha20poly1305::ChaCha20Poly1305, Iv);

impl MessageEncrypter for ChaChaCipher {
    fn encrypt(
        &mut self,
        m: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let total = self.encrypted_payload_len(m.payload.len());
        let mut payload = PrefixedPayload::with_capacity(total);
        let nonce = Nonce::new(&self.1, seq).0;
        let aad = make_tls13_aad(total);
        payload.extend_from_chunks(&m.payload);
        payload.extend_from_slice(&m.typ.to_array());
        self.0
            .encrypt_in_place(&nonce.into(), &aad, &mut EncryptBufferAdapter(&mut payload))
            .map_err(|_| Error::EncryptError)?;
        Ok(OutboundOpaqueMessage::new(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            payload,
        ))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + 16
    }
}

impl MessageDecrypter for ChaChaCipher {
    fn decrypt<'a>(
        &mut self,
        mut m: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let nonce = Nonce::new(&self.1, seq).0;
        let aad = make_tls13_aad(m.payload.len());
        self.0
            .decrypt_in_place(&nonce.into(), &aad, &mut DecryptBufferAdapter(&mut m.payload))
            .map_err(|_| Error::DecryptError)?;
        m.into_tls13_unpadded_message()
    }
}

struct Aes128GcmAlg;

impl Tls13AeadAlgorithm for Aes128GcmAlg {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        let cipher =
            aes_gcm::Aes128Gcm::new_from_slice(key.as_ref()).expect("valid AES-128-GCM key len");
        Box::new(Aes128GcmCipher(cipher, iv))
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        let cipher =
            aes_gcm::Aes128Gcm::new_from_slice(key.as_ref()).expect("valid AES-128-GCM key len");
        Box::new(Aes128GcmCipher(cipher, iv))
    }

    fn key_len(&self) -> usize {
        aes_gcm::Aes128Gcm::key_size()
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(ConnectionTrafficSecrets::Aes128Gcm { key, iv })
    }
}

struct Aes128GcmCipher(aes_gcm::Aes128Gcm, Iv);

impl MessageEncrypter for Aes128GcmCipher {
    fn encrypt(
        &mut self,
        m: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let total = self.encrypted_payload_len(m.payload.len());
        let mut payload = PrefixedPayload::with_capacity(total);
        let nonce = Nonce::new(&self.1, seq).0;
        let aad = make_tls13_aad(total);
        payload.extend_from_chunks(&m.payload);
        payload.extend_from_slice(&m.typ.to_array());
        self.0
            .encrypt_in_place(&nonce.into(), &aad, &mut EncryptBufferAdapter(&mut payload))
            .map_err(|_| Error::EncryptError)?;
        Ok(OutboundOpaqueMessage::new(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            payload,
        ))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + 16
    }
}

impl MessageDecrypter for Aes128GcmCipher {
    fn decrypt<'a>(
        &mut self,
        mut m: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let nonce = Nonce::new(&self.1, seq).0;
        let aad = make_tls13_aad(m.payload.len());
        self.0
            .decrypt_in_place(&nonce.into(), &aad, &mut DecryptBufferAdapter(&mut m.payload))
            .map_err(|_| Error::DecryptError)?;
        m.into_tls13_unpadded_message()
    }
}

// ---- Key Exchange (X25519 + secp256r1) strictly fed by RngFn ----

#[derive(Clone, Copy)]
pub struct X25519Kx(pub RngFn);

impl fmt::Debug for X25519Kx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("X25519Kx")
    }
}

impl SupportedKxGroup for X25519Kx {
    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }

    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let seeded = PreSeededRng32::from_rng_fn(self.0)?;
        let mut rng = crypto_common::rand_core::UnwrapErr(seeded);
        let priv_key = x25519_dalek::EphemeralSecret::random_from_rng(&mut rng);
        let pub_key = x25519_dalek::PublicKey::from(&priv_key);
        Ok(Box::new(X25519Active { priv_key, pub_key }))
    }
}

struct X25519Active {
    priv_key: x25519_dalek::EphemeralSecret,
    pub_key: x25519_dalek::PublicKey,
}

impl ActiveKeyExchange for X25519Active {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let peer_arr: [u8; 32] = peer_pub_key
            .try_into()
            .map_err(|_| Error::from(PeerMisbehaved::InvalidKeyShare))?;
        let shared = self.priv_key.diffie_hellman(&peer_arr.into());
        Ok(SharedSecret::from(shared.as_bytes().as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        self.pub_key.as_bytes()
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

#[derive(Clone, Copy)]
pub struct SecP256R1Kx(pub RngFn);

impl fmt::Debug for SecP256R1Kx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecP256R1Kx")
    }
}

impl SupportedKxGroup for SecP256R1Kx {
    fn name(&self) -> NamedGroup {
        NamedGroup::secp256r1
    }

    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let mut rng = CallbackCryptoRng(self.0);
        let priv_key = p256::ecdh::EphemeralSecret::try_generate_from_rng(&mut rng)
            .map_err(|_| Error::FailedToGetRandomBytes)?;
        let pub_key = p256::PublicKey::from(&priv_key);
        Ok(Box::new(SecP256R1Active {
            priv_key,
            pub_key: pub_key.to_sec1_bytes(),
        }))
    }
}

struct SecP256R1Active {
    priv_key: p256::ecdh::EphemeralSecret,
    pub_key: Box<[u8]>,
}

impl ActiveKeyExchange for SecP256R1Active {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let their_pub = p256::PublicKey::from_sec1_bytes(peer_pub_key)
            .map_err(|_| Error::from(PeerMisbehaved::InvalidKeyShare))?;
        let shared = self.priv_key.diffie_hellman(&their_pub);
        Ok(SharedSecret::from(shared.raw_secret_bytes().as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::secp256r1
    }
}

// ---- Signing Keys (Ed25519 + ECDSA P-256) ----

#[derive(Clone, Copy)]
pub struct VeltrixKeyProvider(pub RngFn);

impl fmt::Debug for VeltrixKeyProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VeltrixKeyProvider")
    }
}

impl KeyProvider for VeltrixKeyProvider {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, Error> {
        if let Ok(ed) = Ed25519SigningKey::try_from(&key_der) {
            return Ok(Arc::new(ed));
        }
        if let Ok(ec) = EcdsaP256SigningKey::from_der(&key_der, self.0) {
            return Ok(Arc::new(ec));
        }
        Err(Error::General(
            "unsupported private key (expected Ed25519 PKCS8 or ECDSA P-256 PKCS8/SEC1)".into(),
        ))
    }
}

#[derive(Debug)]
struct Ed25519SigningKey {
    key: Arc<ed25519_dalek::SigningKey>,
}

impl TryFrom<&PrivateKeyDer<'_>> for Ed25519SigningKey {
    type Error = Error;

    fn try_from(value: &PrivateKeyDer<'_>) -> Result<Self, Self::Error> {
        match value {
            PrivateKeyDer::Pkcs8(der) => {
                let kp = ed25519_dalek::SigningKey::from_pkcs8_der(der.secret_pkcs8_der())
                    .map_err(|e| Error::General(format!("invalid Ed25519 PKCS8 key: {e}")))?;
                Ok(Self { key: Arc::new(kp) })
            }
            _ => Err(Error::General("Ed25519 requires PKCS#8 DER".into())),
        }
    }
}

impl SigningKey for Ed25519SigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        if offered.contains(&SignatureScheme::ED25519) {
            Some(Box::new(Ed25519Signer(self.key.clone())))
        } else {
            None
        }
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }
}

#[derive(Debug)]
struct Ed25519Signer(Arc<ed25519_dalek::SigningKey>);

impl Signer for Ed25519Signer {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.0
            .try_sign(message)
            .map(|sig| sig.to_vec())
            .map_err(|_| Error::General("Ed25519 signing failed".into()))
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

struct EcdsaP256SigningKey {
    key: Arc<p256::ecdsa::SigningKey>,
    rng_fn: RngFn,
}

impl fmt::Debug for EcdsaP256SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EcdsaP256SigningKey")
    }
}

impl EcdsaP256SigningKey {
    fn from_der(value: &PrivateKeyDer<'_>, rng_fn: RngFn) -> Result<Self, Error> {
        let kp = match value {
            PrivateKeyDer::Pkcs8(der) => {
                p256::ecdsa::SigningKey::from_pkcs8_der(der.secret_pkcs8_der())
                    .map_err(|e| Error::General(format!("invalid P-256 PKCS8 key: {e}")))?
            }
            PrivateKeyDer::Sec1(der) => {
                let ec = sec1::EcPrivateKey::from_der(der.secret_sec1_der())
                    .map_err(|e| Error::General(format!("invalid P-256 SEC1 key: {e}")))?;
                p256::ecdsa::SigningKey::from_slice(ec.private_key)
                    .map_err(|e| Error::General(format!("invalid P-256 scalar: {e}")))?
            }
            _ => return Err(Error::General("unsupported ECDSA key format".into())),
        };
        Ok(Self {
            key: Arc::new(kp),
            rng_fn,
        })
    }
}

impl SigningKey for EcdsaP256SigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        if offered.contains(&SignatureScheme::ECDSA_NISTP256_SHA256) {
            Some(Box::new(EcdsaP256Signer {
                key: self.key.clone(),
                rng_fn: self.rng_fn,
            }))
        } else {
            None
        }
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

struct EcdsaP256Signer {
    key: Arc<p256::ecdsa::SigningKey>,
    rng_fn: RngFn,
}

impl fmt::Debug for EcdsaP256Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EcdsaP256Signer")
    }
}

impl Signer for EcdsaP256Signer {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let mut rng = CallbackCryptoRng(self.rng_fn);
        let sig: p256::ecdsa::DerSignature = self
            .key
            .try_sign_with_rng(&mut rng, message)
            .map_err(|_| Error::FailedToGetRandomBytes)?;
        Ok(sig.to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP256_SHA256
    }
}

// ---- WebPKI Certificate Signature Verification (Ed25519 + ECDSA P-256) ----

#[derive(Debug)]
struct Ed25519Verifier;

impl SignatureVerificationAlgorithm for Ed25519Verifier {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED25519
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED25519
    }

    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let pk: [u8; 32] = public_key.try_into().map_err(|_| InvalidSignature)?;
        let sig = ed25519_dalek::Signature::from_slice(signature).map_err(|_| InvalidSignature)?;
        ed25519_dalek::VerifyingKey::from_bytes(&pk)
            .map_err(|_| InvalidSignature)?
            .verify(message, &sig)
            .map_err(|_| InvalidSignature)
    }
}

#[derive(Debug)]
struct EcdsaP256Sha256Verifier;

impl SignatureVerificationAlgorithm for EcdsaP256Sha256Verifier {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_P256
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_SHA256
    }

    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let sig = p256::ecdsa::DerSignature::from_der(signature).map_err(|_| InvalidSignature)?;
        let vk =
            p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key).map_err(|_| InvalidSignature)?;
        let digest = sha2::Sha256::digest(message);
        vk.verify_prehash(&digest, &sig)
            .map_err(|_| InvalidSignature)
    }
}

static ED25519_VERIFY: &dyn SignatureVerificationAlgorithm = &Ed25519Verifier;
static ECDSA_P256_SHA256_VERIFY: &dyn SignatureVerificationAlgorithm = &EcdsaP256Sha256Verifier;

pub static VERIFY_ALGORITHMS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[ED25519_VERIFY, ECDSA_P256_SHA256_VERIFY],
    mapping: &[
        (SignatureScheme::ED25519, &[ED25519_VERIFY]),
        (
            SignatureScheme::ECDSA_NISTP256_SHA256,
            &[ECDSA_P256_SHA256_VERIFY],
        ),
    ],
};
