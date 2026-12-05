#![no_std]

//! Veltrix OS `#![no_std]` Matrix Olm v3 Cryptographic Engine (`vos-olm`).
//!
//! Implements the Matrix Olm v3 specification identically to `vodozemac`:
//! - Ed25519 signing identity + Curve25519 X3DH identity & one-time keys
//! - Triple Diffie-Hellman (3DH): `ECDH(Ia, Eb) || ECDH(Ea, Ib) || ECDH(Ea, Eb)` -> `HKDF(0, S, "OLM_ROOT", 64)`
//! - Double Ratchet: DH ratchet (`HKDF(R_i, dh, "OLM_RATCHET", 64)`) + symmetric chain (`HMAC(C, 0x01)` / `HMAC(C, 0x02)`)
//! - Per-message cipher: `HKDF(0, M, "OLM_KEYS", 80)` -> 32B AES-256-CBC-PKCS7 + 32B HMAC-SHA256 (truncated 8B) + 16B IV
//! - Exact Matrix Olm v3 wire encoding for `PreKeyMessage` (`type=0`) and normal `Message` (`type=1`)
//! - Fail-closed contributory DH checks and binary pickle serialization for persistent Vault storage.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use aes::cipher::{block_padding::Pkcs7, Array, BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use aes::Aes256;
use base64ct::{Base64Unpadded, Encoding};
use ed25519_dalek::{Signature as EdSig, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as XPublic, StaticSecret as XSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

pub const OLM_VERSION: u8 = 3;
pub const OLM_MSG_TYPE_PREKEY: u8 = 0;
pub const OLM_MSG_TYPE_NORMAL: u8 = 1;
const MAX_MESSAGE_GAP: u64 = 2000;
const MAX_SKIPPED_KEYS: usize = 40;
const MAX_RECEIVING_CHAINS: usize = 5;
const MAX_ONE_TIME_KEYS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OlmError {
    RngFailed,
    NonContributoryKey,
    MissingOneTimeKey,
    MismatchedIdentityKey,
    InvalidFormat,
    InvalidVersion,
    InvalidMac,
    InvalidPadding,
    MissingMessageKey,
    TooBigMessageGap,
    InvalidSignature,
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey32(pub [u8; 32]);

impl SecretKey32 {
    pub fn random<E, F: FnMut(&mut [u8]) -> Result<(), E>>(rng: &mut F) -> Result<Self, OlmError> {
        let mut b = [0u8; 32];
        rng(&mut b).map_err(|_| OlmError::RngFailed)?;
        Ok(Self(b))
    }

    pub fn public_x25519(&self) -> [u8; 32] {
        let sk = XSecret::from(self.0);
        XPublic::from(&sk).to_bytes()
    }

    fn diffie_hellman(&self, their_pk: &[u8; 32]) -> Result<[u8; 32], OlmError> {
        let sk = XSecret::from(self.0);
        let pk = XPublic::from(*their_pk);
        let ss = sk.diffie_hellman(&pk);
        if !ss.was_contributory() {
            return Err(OlmError::NonContributoryKey);
        }
        Ok(*ss.as_bytes())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SessionKeys {
    pub identity_key: [u8; 32],
    pub base_key: [u8; 32],
    pub one_time_key: [u8; 32],
}

impl SessionKeys {
    pub fn session_id_bytes(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(self.identity_key);
        hasher.update(self.base_key);
        hasher.update(self.one_time_key);
        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }

    pub fn session_id(&self) -> String {
        Base64Unpadded::encode_string(&self.session_id_bytes())
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct OlmNormalMessage {
    pub ratchet_key: [u8; 32],
    pub chain_index: u64,
    pub ciphertext: Vec<u8>,
    pub mac: [u8; 8],
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct OlmPreKeyMessage {
    pub session_keys: SessionKeys,
    pub message: OlmNormalMessage,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum OlmMessage {
    PreKey(OlmPreKeyMessage),
    Normal(OlmNormalMessage),
}

impl OlmMessage {
    pub fn message_type(&self) -> u8 {
        match self {
            OlmMessage::PreKey(_) => OLM_MSG_TYPE_PREKEY,
            OlmMessage::Normal(_) => OLM_MSG_TYPE_NORMAL,
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            OlmMessage::PreKey(m) => m.to_bytes(),
            OlmMessage::Normal(m) => m.to_bytes(),
        }
    }

    pub fn to_base64(&self) -> String {
        Base64Unpadded::encode_string(&self.to_bytes())
    }

    pub fn from_bytes(msg_type: u8, bytes: &[u8]) -> Result<Self, OlmError> {
        match msg_type {
            OLM_MSG_TYPE_PREKEY => Ok(OlmMessage::PreKey(OlmPreKeyMessage::from_bytes(bytes)?)),
            OLM_MSG_TYPE_NORMAL => Ok(OlmMessage::Normal(OlmNormalMessage::from_bytes(bytes)?)),
            _ => Err(OlmError::InvalidFormat),
        }
    }

    pub fn from_base64(msg_type: u8, b64: &str) -> Result<Self, OlmError> {
        let raw = Base64Unpadded::decode_vec(b64).map_err(|_| OlmError::InvalidFormat)?;
        Self::from_bytes(msg_type, &raw)
    }
}

fn push_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn read_varint(input: &[u8], pos: &mut usize) -> Result<u64, OlmError> {
    let mut val = 0u64;
    let mut shift = 0u32;
    loop {
        if *pos >= input.len() || shift >= 64 {
            return Err(OlmError::InvalidFormat);
        }
        let b = input[*pos];
        *pos += 1;
        val |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
    }
}

fn push_bytes_field(out: &mut Vec<u8>, tag_byte: u8, data: &[u8]) {
    out.push(tag_byte);
    push_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

fn read_bytes_field<'a>(input: &'a [u8], pos: &mut usize) -> Result<&'a [u8], OlmError> {
    let len = read_varint(input, pos)? as usize;
    if *pos + len > input.len() {
        return Err(OlmError::InvalidFormat);
    }
    let slice = &input[*pos..*pos + len];
    *pos += len;
    Ok(slice)
}

impl OlmNormalMessage {
    pub fn to_mac_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(48 + self.ciphertext.len());
        out.push(OLM_VERSION);
        push_bytes_field(&mut out, 0x0a, &self.ratchet_key);
        out.push(0x10);
        push_varint(&mut out, self.chain_index);
        push_bytes_field(&mut out, 0x22, &self.ciphertext);
        out
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.to_mac_bytes();
        out.extend_from_slice(&self.mac);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, OlmError> {
        if bytes.is_empty() {
            return Err(OlmError::InvalidFormat);
        }
        if bytes[0] != OLM_VERSION {
            return Err(OlmError::InvalidVersion);
        }
        if bytes.len() < 10 {
            return Err(OlmError::InvalidFormat);
        }
        let payload = &bytes[1..bytes.len() - 8];
        let mut mac = [0u8; 8];
        mac.copy_from_slice(&bytes[bytes.len() - 8..]);

        let mut pos = 0usize;
        let mut ratchet_key: Option<[u8; 32]> = None;
        let mut chain_index: Option<u64> = None;
        let mut ciphertext: Option<Vec<u8>> = None;

        while pos < payload.len() {
            let tag = read_varint(payload, &mut pos)?;
            match tag {
                0x0a => {
                    let s = read_bytes_field(payload, &mut pos)?;
                    if s.len() != 32 {
                        return Err(OlmError::InvalidFormat);
                    }
                    let mut rk = [0u8; 32];
                    rk.copy_from_slice(s);
                    ratchet_key = Some(rk);
                }
                0x10 => {
                    chain_index = Some(read_varint(payload, &mut pos)?);
                }
                0x22 => {
                    let s = read_bytes_field(payload, &mut pos)?;
                    ciphertext = Some(s.to_vec());
                }
                _ => {
                    // Skip unknown protobuf wire types cleanly or reject malformed
                    match tag & 0x7 {
                        0 => {
                            let _ = read_varint(payload, &mut pos)?;
                        }
                        2 => {
                            let _ = read_bytes_field(payload, &mut pos)?;
                        }
                        _ => return Err(OlmError::InvalidFormat),
                    }
                }
            }
        }

        Ok(Self {
            ratchet_key: ratchet_key.ok_or(OlmError::InvalidFormat)?,
            chain_index: chain_index.ok_or(OlmError::InvalidFormat)?,
            ciphertext: ciphertext.ok_or(OlmError::InvalidFormat)?,
            mac,
        })
    }
}

impl OlmPreKeyMessage {
    pub fn to_bytes(&self) -> Vec<u8> {
        let inner = self.message.to_bytes();
        let mut out = Vec::with_capacity(110 + inner.len());
        out.push(OLM_VERSION);
        push_bytes_field(&mut out, 0x0a, &self.session_keys.one_time_key);
        push_bytes_field(&mut out, 0x12, &self.session_keys.base_key);
        push_bytes_field(&mut out, 0x1a, &self.session_keys.identity_key);
        push_bytes_field(&mut out, 0x22, &inner);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, OlmError> {
        if bytes.is_empty() {
            return Err(OlmError::InvalidFormat);
        }
        if bytes[0] != OLM_VERSION {
            return Err(OlmError::InvalidVersion);
        }
        let payload = &bytes[1..];
        let mut pos = 0usize;
        let mut one_time_key: Option<[u8; 32]> = None;
        let mut base_key: Option<[u8; 32]> = None;
        let mut identity_key: Option<[u8; 32]> = None;
        let mut inner_msg: Option<OlmNormalMessage> = None;

        while pos < payload.len() {
            let tag = read_varint(payload, &mut pos)?;
            match tag {
                0x0a => {
                    let s = read_bytes_field(payload, &mut pos)?;
                    if s.len() != 32 {
                        return Err(OlmError::InvalidFormat);
                    }
                    let mut k = [0u8; 32];
                    k.copy_from_slice(s);
                    one_time_key = Some(k);
                }
                0x12 => {
                    let s = read_bytes_field(payload, &mut pos)?;
                    if s.len() != 32 {
                        return Err(OlmError::InvalidFormat);
                    }
                    let mut k = [0u8; 32];
                    k.copy_from_slice(s);
                    base_key = Some(k);
                }
                0x1a => {
                    let s = read_bytes_field(payload, &mut pos)?;
                    if s.len() != 32 {
                        return Err(OlmError::InvalidFormat);
                    }
                    let mut k = [0u8; 32];
                    k.copy_from_slice(s);
                    identity_key = Some(k);
                }
                0x22 => {
                    let s = read_bytes_field(payload, &mut pos)?;
                    inner_msg = Some(OlmNormalMessage::from_bytes(s)?);
                }
                _ => match tag & 0x7 {
                    0 => {
                        let _ = read_varint(payload, &mut pos)?;
                    }
                    2 => {
                        let _ = read_bytes_field(payload, &mut pos)?;
                    }
                    _ => return Err(OlmError::InvalidFormat),
                },
            }
        }

        Ok(Self {
            session_keys: SessionKeys {
                one_time_key: one_time_key.ok_or(OlmError::InvalidFormat)?,
                base_key: base_key.ok_or(OlmError::InvalidFormat)?,
                identity_key: identity_key.ok_or(OlmError::InvalidFormat)?,
            },
            message: inner_msg.ok_or(OlmError::InvalidFormat)?,
        })
    }
}

fn expand_cipher_keys(msg_key: &[u8; 32]) -> ([u8; 32], [u8; 32], [u8; 16]) {
    let hkdf: Hkdf<Sha256> = Hkdf::new(Some(&[0]), msg_key);
    let mut expanded = [0u8; 80];
    let _ = hkdf.expand(b"OLM_KEYS", &mut expanded);
    let mut aes_key = [0u8; 32];
    let mut mac_key = [0u8; 32];
    let mut iv = [0u8; 16];
    aes_key.copy_from_slice(&expanded[0..32]);
    mac_key.copy_from_slice(&expanded[32..64]);
    iv.copy_from_slice(&expanded[64..80]);
    expanded.zeroize();
    (aes_key, mac_key, iv)
}

fn cipher_encrypt(msg_key: &[u8; 32], ratchet_key: [u8; 32], chain_index: u64, plaintext: &[u8]) -> OlmNormalMessage {
    let (mut aes_key, mut mac_key, mut iv) = expand_cipher_keys(msg_key);
    let ak = Array::<u8, _>::from(aes_key);
    let aiv = Array::<u8, _>::from(iv);
    let enc = Aes256CbcEnc::new(&ak, &aiv);
    let ciphertext = enc.encrypt_padded_vec::<Pkcs7>(plaintext);

    let mut msg = OlmNormalMessage {
        ratchet_key,
        chain_index,
        ciphertext,
        mac: [0u8; 8],
    };
    let mac_in = msg.to_mac_bytes();
    let mut hmac = <HmacSha256 as HmacKeyInit>::new_from_slice(&mac_key).unwrap();
    hmac.update(&mac_in);
    let tag = hmac.finalize().into_bytes();
    msg.mac.copy_from_slice(&tag[..8]);

    aes_key.zeroize();
    mac_key.zeroize();
    iv.zeroize();
    msg
}

fn cipher_decrypt(msg_key: &[u8; 32], msg: &OlmNormalMessage) -> Result<Vec<u8>, OlmError> {
    let (mut aes_key, mut mac_key, mut iv) = expand_cipher_keys(msg_key);
    let mac_in = msg.to_mac_bytes();
    let mut hmac = <HmacSha256 as HmacKeyInit>::new_from_slice(&mac_key).map_err(|_| OlmError::InvalidMac)?;
    hmac.update(&mac_in);
    if hmac.verify_truncated_left(&msg.mac).is_err() {
        aes_key.zeroize();
        mac_key.zeroize();
        iv.zeroize();
        return Err(OlmError::InvalidMac);
    }
    let ak = Array::<u8, _>::from(aes_key);
    let aiv = Array::<u8, _>::from(iv);
    let dec = Aes256CbcDec::new(&ak, &aiv);
    let res = dec.decrypt_padded_vec::<Pkcs7>(&msg.ciphertext).map_err(|_| OlmError::InvalidPadding);
    aes_key.zeroize();
    mac_key.zeroize();
    iv.zeroize();
    res
}

fn hkdf_olm_root(shared_3dh: &[u8; 96]) -> ([u8; 32], [u8; 32]) {
    let hk: Hkdf<Sha256> = Hkdf::new(Some(&[0]), shared_3dh);
    let mut out = [0u8; 64];
    let _ = hk.expand(b"OLM_ROOT", &mut out);
    let mut r = [0u8; 32];
    let mut c = [0u8; 32];
    r.copy_from_slice(&out[0..32]);
    c.copy_from_slice(&out[32..64]);
    out.zeroize();
    (r, c)
}

fn hkdf_olm_ratchet(root_key: &[u8; 32], sk: &SecretKey32, remote_rk: &[u8; 32]) -> Result<([u8; 32], [u8; 32]), OlmError> {
    let mut ss = sk.diffie_hellman(remote_rk)?;
    let hk: Hkdf<Sha256> = Hkdf::new(Some(root_key), &ss);
    let mut out = [0u8; 64];
    let _ = hk.expand(b"OLM_RATCHET", &mut out);
    ss.zeroize();
    let mut next_r = [0u8; 32];
    let mut next_c = [0u8; 32];
    next_r.copy_from_slice(&out[0..32]);
    next_c.copy_from_slice(&out[32..64]);
    out.zeroize();
    Ok((next_r, next_c))
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct ChainState {
    key: [u8; 32],
    index: u64,
}

impl ChainState {
    fn expand_msg_key(&self) -> [u8; 32] {
        let mut h = <HmacSha256 as HmacKeyInit>::new_from_slice(&self.key).unwrap();
        h.update(b"\x01");
        let b = h.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&b);
        out
    }

    fn advance(&mut self) {
        let mut h = <HmacSha256 as HmacKeyInit>::new_from_slice(&self.key).unwrap();
        h.update(b"\x02");
        let b = h.finalize().into_bytes();
        self.key.copy_from_slice(&b);
        self.index += 1;
    }

    fn next_message_key(&mut self) -> ([u8; 32], u64) {
        let mk = self.expand_msg_key();
        let idx = self.index;
        self.advance();
        (mk, idx)
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct SkippedKey {
    index: u64,
    key: [u8; 32],
}

#[derive(Clone)]
struct ReceiverChain {
    ratchet_key: [u8; 32],
    chain: ChainState,
    skipped: Vec<SkippedKey>,
}

impl ReceiverChain {
    fn new(ratchet_key: [u8; 32], chain_key: [u8; 32]) -> Self {
        Self {
            ratchet_key,
            chain: ChainState { key: chain_key, index: 0 },
            skipped: Vec::new(),
        }
    }

    fn push_skipped(&mut self, index: u64, key: [u8; 32]) {
        if self.skipped.len() >= MAX_SKIPPED_KEYS {
            self.skipped.remove(0);
        }
        self.skipped.push(SkippedKey { index, key });
    }

    fn decrypt(&mut self, msg: &OlmNormalMessage) -> Result<Vec<u8>, OlmError> {
        let target = msg.chain_index;
        let gap = target.saturating_sub(self.chain.index);
        if gap > MAX_MESSAGE_GAP {
            return Err(OlmError::TooBigMessageGap);
        }
        if self.chain.index > target {
            let pos = self
                .skipped
                .iter()
                .position(|k| k.index == target)
                .ok_or(OlmError::MissingMessageKey)?;
            let pt = cipher_decrypt(&self.skipped[pos].key, msg)?;
            self.skipped.remove(pos);
            return Ok(pt);
        }

        let mut tmp_chain = self.chain.clone();
        let mut tmp_skipped: Vec<SkippedKey> = Vec::new();
        while tmp_chain.index < target {
            if target - tmp_chain.index > MAX_SKIPPED_KEYS as u64 {
                tmp_chain.advance();
            } else {
                let (mk, idx) = tmp_chain.next_message_key();
                if tmp_skipped.len() >= MAX_SKIPPED_KEYS {
                    tmp_skipped.remove(0);
                }
                tmp_skipped.push(SkippedKey { index: idx, key: mk });
            }
        }
        let (mut mk, _) = tmp_chain.next_message_key();
        let res = cipher_decrypt(&mk, msg);
        mk.zeroize();
        let pt = res?;

        self.chain = tmp_chain;
        for s in tmp_skipped {
            let idx = s.index;
            let k = s.key;
            self.push_skipped(idx, k);
        }
        Ok(pt)
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
enum SendingRatchet {
    Active {
        root_key: [u8; 32],
        ratchet_sk: SecretKey32,
        chain: ChainState,
    },
    Inactive {
        root_key: [u8; 32],
        remote_ratchet_pk: [u8; 32],
    },
}

pub struct OlmSession {
    session_keys: SessionKeys,
    sending_ratchet: SendingRatchet,
    receiving_chains: Vec<ReceiverChain>,
}

impl OlmSession {
    pub fn session_id(&self) -> String {
        self.session_keys.session_id()
    }

    pub fn session_keys(&self) -> SessionKeys {
        self.session_keys
    }

    pub fn has_received_message(&self) -> bool {
        !self.receiving_chains.is_empty()
    }

    pub fn encrypt<E, F: FnMut(&mut [u8]) -> Result<(), E>>(
        &mut self,
        plaintext: &[u8],
        rng: &mut F,
    ) -> Result<OlmMessage, OlmError> {
        let mut fresh_sk: Option<SecretKey32> = None;
        if matches!(self.sending_ratchet, SendingRatchet::Inactive { .. }) {
            fresh_sk = Some(SecretKey32::random(rng)?);
        }

        let (mut mk, rk_pub, idx) = match &mut self.sending_ratchet {
            SendingRatchet::Active { ratchet_sk, chain, .. } => {
                let (mk, idx) = chain.next_message_key();
                (mk, ratchet_sk.public_x25519(), idx)
            }
            SendingRatchet::Inactive { root_key, remote_ratchet_pk } => {
                let new_sk = fresh_sk.take().ok_or(OlmError::RngFailed)?;
                let (next_root, next_chain) = hkdf_olm_ratchet(root_key, &new_sk, remote_ratchet_pk)?;
                let rk_pub = new_sk.public_x25519();
                let mut chain = ChainState { key: next_chain, index: 0 };
                let (mk, idx) = chain.next_message_key();
                self.sending_ratchet = SendingRatchet::Active {
                    root_key: next_root,
                    ratchet_sk: new_sk,
                    chain,
                };
                (mk, rk_pub, idx)
            }
        };

        let normal = cipher_encrypt(&mk, rk_pub, idx, plaintext);
        mk.zeroize();

        if self.has_received_message() {
            Ok(OlmMessage::Normal(normal))
        } else {
            Ok(OlmMessage::PreKey(OlmPreKeyMessage {
                session_keys: self.session_keys,
                message: normal,
            }))
        }
    }

    pub fn decrypt<E, F: FnMut(&mut [u8]) -> Result<(), E>>(
        &mut self,
        msg: &OlmMessage,
        rng: &mut F,
    ) -> Result<Vec<u8>, OlmError> {
        let inner = match msg {
            OlmMessage::Normal(m) => m,
            OlmMessage::PreKey(p) => &p.message,
        };
        if let Some(rc) = self
            .receiving_chains
            .iter_mut()
            .rev()
            .find(|c| c.ratchet_key == inner.ratchet_key)
        {
            return rc.decrypt(inner);
        }

        // Need to advance DH ratchet using peer's new ratchet_key
        let (next_sending, mut new_recv_chain) = match &self.sending_ratchet {
            SendingRatchet::Active { root_key, ratchet_sk, .. } => {
                let (remote_root, remote_chain) = hkdf_olm_ratchet(root_key, ratchet_sk, &inner.ratchet_key)?;
                (
                    SendingRatchet::Inactive {
                        root_key: remote_root,
                        remote_ratchet_pk: inner.ratchet_key,
                    },
                    ReceiverChain::new(inner.ratchet_key, remote_chain),
                )
            }
            SendingRatchet::Inactive { root_key, remote_ratchet_pk } => {
                // Rare case: remote opened multiple chains before hearing from us; activate temporarily
                let temp_sk = SecretKey32::random(rng)?;
                let (act_root, _) = hkdf_olm_ratchet(root_key, &temp_sk, remote_ratchet_pk)?;
                let (remote_root, remote_chain) = hkdf_olm_ratchet(&act_root, &temp_sk, &inner.ratchet_key)?;
                (
                    SendingRatchet::Inactive {
                        root_key: remote_root,
                        remote_ratchet_pk: inner.ratchet_key,
                    },
                    ReceiverChain::new(inner.ratchet_key, remote_chain),
                )
            }
        };

        let pt = new_recv_chain.decrypt(inner)?;
        self.sending_ratchet = next_sending;
        if self.receiving_chains.len() >= MAX_RECEIVING_CHAINS {
            self.receiving_chains.remove(0);
        }
        self.receiving_chains.push(new_recv_chain);
        Ok(pt)
    }

    pub fn pickle_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(b"VOS1");
        out.extend_from_slice(&self.session_keys.identity_key);
        out.extend_from_slice(&self.session_keys.base_key);
        out.extend_from_slice(&self.session_keys.one_time_key);
        match &self.sending_ratchet {
            SendingRatchet::Active { root_key, ratchet_sk, chain } => {
                out.push(1);
                out.extend_from_slice(root_key);
                out.extend_from_slice(&ratchet_sk.0);
                out.extend_from_slice(&chain.key);
                out.extend_from_slice(&chain.index.to_le_bytes());
            }
            SendingRatchet::Inactive { root_key, remote_ratchet_pk } => {
                out.push(0);
                out.extend_from_slice(root_key);
                out.extend_from_slice(remote_ratchet_pk);
            }
        }
        out.extend_from_slice(&(self.receiving_chains.len() as u32).to_le_bytes());
        for rc in &self.receiving_chains {
            out.extend_from_slice(&rc.ratchet_key);
            out.extend_from_slice(&rc.chain.key);
            out.extend_from_slice(&rc.chain.index.to_le_bytes());
            out.extend_from_slice(&(rc.skipped.len() as u32).to_le_bytes());
            for s in &rc.skipped {
                out.extend_from_slice(&s.index.to_le_bytes());
                out.extend_from_slice(&s.key);
            }
        }
        out
    }

    pub fn unpickle_bytes(b: &[u8]) -> Result<Self, OlmError> {
        if b.len() < 4 + 96 + 1 + 64 + 4 || &b[..4] != b"VOS1" {
            return Err(OlmError::InvalidFormat);
        }
        let mut p = 4usize;
        let mut ik = [0u8; 32];
        let mut bk = [0u8; 32];
        let mut otk = [0u8; 32];
        ik.copy_from_slice(&b[p..p + 32]);
        p += 32;
        bk.copy_from_slice(&b[p..p + 32]);
        p += 32;
        otk.copy_from_slice(&b[p..p + 32]);
        p += 32;

        let active = b[p];
        p += 1;
        let sending_ratchet = if active == 1 {
            if p + 32 + 32 + 32 + 8 > b.len() {
                return Err(OlmError::InvalidFormat);
            }
            let mut rk = [0u8; 32];
            let mut rsk = [0u8; 32];
            let mut ck = [0u8; 32];
            rk.copy_from_slice(&b[p..p + 32]);
            p += 32;
            rsk.copy_from_slice(&b[p..p + 32]);
            p += 32;
            ck.copy_from_slice(&b[p..p + 32]);
            p += 32;
            let idx = u64::from_le_bytes(b[p..p + 8].try_into().unwrap());
            p += 8;
            SendingRatchet::Active {
                root_key: rk,
                ratchet_sk: SecretKey32(rsk),
                chain: ChainState { key: ck, index: idx },
            }
        } else {
            if p + 32 + 32 > b.len() {
                return Err(OlmError::InvalidFormat);
            }
            let mut rk = [0u8; 32];
            let mut rpk = [0u8; 32];
            rk.copy_from_slice(&b[p..p + 32]);
            p += 32;
            rpk.copy_from_slice(&b[p..p + 32]);
            p += 32;
            SendingRatchet::Inactive {
                root_key: rk,
                remote_ratchet_pk: rpk,
            }
        };

        if p + 4 > b.len() {
            return Err(OlmError::InvalidFormat);
        }
        let n_chains = (u32::from_le_bytes(b[p..p + 4].try_into().unwrap()) as usize).min(MAX_RECEIVING_CHAINS);
        p += 4;
        let mut receiving_chains = Vec::with_capacity(n_chains);
        for _ in 0..n_chains {
            if p + 32 + 32 + 8 + 4 > b.len() {
                return Err(OlmError::InvalidFormat);
            }
            let mut rk = [0u8; 32];
            let mut ck = [0u8; 32];
            rk.copy_from_slice(&b[p..p + 32]);
            p += 32;
            ck.copy_from_slice(&b[p..p + 32]);
            p += 32;
            let cidx = u64::from_le_bytes(b[p..p + 8].try_into().unwrap());
            p += 8;
            let n_skip = (u32::from_le_bytes(b[p..p + 4].try_into().unwrap()) as usize).min(MAX_SKIPPED_KEYS);
            p += 4;
            let mut skipped = Vec::with_capacity(n_skip);
            for _ in 0..n_skip {
                if p + 8 + 32 > b.len() {
                    return Err(OlmError::InvalidFormat);
                }
                let sidx = u64::from_le_bytes(b[p..p + 8].try_into().unwrap());
                p += 8;
                let mut sk = [0u8; 32];
                sk.copy_from_slice(&b[p..p + 32]);
                p += 32;
                skipped.push(SkippedKey { index: sidx, key: sk });
            }
            receiving_chains.push(ReceiverChain {
                ratchet_key: rk,
                chain: ChainState { key: ck, index: cidx },
                skipped,
            });
        }

        Ok(Self {
            session_keys: SessionKeys {
                identity_key: ik,
                base_key: bk,
                one_time_key: otk,
            },
            sending_ratchet,
            receiving_chains,
        })
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct OneTimeKeyEntry {
    secret: SecretKey32,
    public: [u8; 32],
    published: bool,
}

pub struct OlmAccount {
    ed25519_sk: SecretKey32,
    curve25519_sk: SecretKey32,
    one_time_keys: Vec<OneTimeKeyEntry>,
}

impl OlmAccount {
    pub fn new<E, F: FnMut(&mut [u8]) -> Result<(), E>>(rng: &mut F) -> Result<Self, OlmError> {
        Ok(Self {
            ed25519_sk: SecretKey32::random(rng)?,
            curve25519_sk: SecretKey32::random(rng)?,
            one_time_keys: Vec::new(),
        })
    }

    pub fn ed25519_public_key(&self) -> [u8; 32] {
        SigningKey::from_bytes(&self.ed25519_sk.0).verifying_key().to_bytes()
    }

    pub fn curve25519_public_key(&self) -> [u8; 32] {
        self.curve25519_sk.public_x25519()
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        SigningKey::from_bytes(&self.ed25519_sk.0).sign(message).to_bytes()
    }

    pub fn verify_ed25519(pk: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> Result<(), OlmError> {
        let vk = VerifyingKey::from_bytes(pk).map_err(|_| OlmError::InvalidSignature)?;
        let s = EdSig::from_bytes(sig);
        vk.verify(msg, &s).map_err(|_| OlmError::InvalidSignature)
    }

    pub fn generate_one_time_keys<E, F: FnMut(&mut [u8]) -> Result<(), E>>(
        &mut self,
        count: usize,
        rng: &mut F,
    ) -> Result<Vec<[u8; 32]>, OlmError> {
        let mut created = Vec::new();
        for _ in 0..count {
            if self.one_time_keys.len() >= MAX_ONE_TIME_KEYS {
                if let Some(pos) = self.one_time_keys.iter().position(|k| k.published) {
                    self.one_time_keys.remove(pos);
                } else {
                    self.one_time_keys.remove(0);
                }
            }
            let secret = SecretKey32::random(rng)?;
            let public = secret.public_x25519();
            created.push(public);
            self.one_time_keys.push(OneTimeKeyEntry {
                secret,
                public,
                published: false,
            });
        }
        Ok(created)
    }

    pub fn unpublished_one_time_keys(&self) -> Vec<[u8; 32]> {
        self.one_time_keys
            .iter()
            .filter(|k| !k.published)
            .map(|k| k.public)
            .collect()
    }

    pub fn mark_keys_as_published(&mut self) {
        for k in &mut self.one_time_keys {
            k.published = true;
        }
    }

    pub fn one_time_key_count(&self) -> usize {
        self.one_time_keys.len()
    }

    pub fn create_outbound_session<E, F: FnMut(&mut [u8]) -> Result<(), E>>(
        &self,
        their_identity_key: [u8; 32],
        their_one_time_key: [u8; 32],
        rng: &mut F,
    ) -> Result<OlmSession, OlmError> {
        let base_sk = SecretKey32::random(rng)?;
        let base_pk = base_sk.public_x25519();
        let ratchet_sk = SecretKey32::random(rng)?;

        let mut ss1 = self.curve25519_sk.diffie_hellman(&their_one_time_key)?;
        let mut ss2 = base_sk.diffie_hellman(&their_identity_key)?;
        let mut ss3 = base_sk.diffie_hellman(&their_one_time_key)?;

        let mut shared_3dh = [0u8; 96];
        shared_3dh[0..32].copy_from_slice(&ss1);
        shared_3dh[32..64].copy_from_slice(&ss2);
        shared_3dh[64..96].copy_from_slice(&ss3);
        ss1.zeroize();
        ss2.zeroize();
        ss3.zeroize();

        let (root_key, chain_key) = hkdf_olm_root(&shared_3dh);
        shared_3dh.zeroize();

        Ok(OlmSession {
            session_keys: SessionKeys {
                identity_key: self.curve25519_public_key(),
                base_key: base_pk,
                one_time_key: their_one_time_key,
            },
            sending_ratchet: SendingRatchet::Active {
                root_key,
                ratchet_sk,
                chain: ChainState { key: chain_key, index: 0 },
            },
            receiving_chains: Vec::new(),
        })
    }

    pub fn create_inbound_session(
        &mut self,
        expected_their_identity_key: Option<[u8; 32]>,
        prekey: &OlmPreKeyMessage,
    ) -> Result<(OlmSession, Vec<u8>), OlmError> {
        if let Some(exp) = expected_their_identity_key {
            if exp != prekey.session_keys.identity_key {
                return Err(OlmError::MismatchedIdentityKey);
            }
        }
        let otk_pos = self
            .one_time_keys
            .iter()
            .position(|k| k.public == prekey.session_keys.one_time_key)
            .ok_or(OlmError::MissingOneTimeKey)?;
        let otk_sk = self.one_time_keys[otk_pos].secret.clone();

        let mut ss1 = otk_sk.diffie_hellman(&prekey.session_keys.identity_key)?;
        let mut ss2 = self.curve25519_sk.diffie_hellman(&prekey.session_keys.base_key)?;
        let mut ss3 = otk_sk.diffie_hellman(&prekey.session_keys.base_key)?;

        let mut shared_3dh = [0u8; 96];
        shared_3dh[0..32].copy_from_slice(&ss1);
        shared_3dh[32..64].copy_from_slice(&ss2);
        shared_3dh[64..96].copy_from_slice(&ss3);
        ss1.zeroize();
        ss2.zeroize();
        ss3.zeroize();

        let (root_key, remote_chain_key) = hkdf_olm_root(&shared_3dh);
        shared_3dh.zeroize();

        let mut recv_chain = ReceiverChain::new(prekey.message.ratchet_key, remote_chain_key);
        let plaintext = recv_chain.decrypt(&prekey.message)?;

        // Consume OTK only after verifying & decrypting the prekey message
        self.one_time_keys.remove(otk_pos);

        let mut receiving_chains = Vec::new();
        receiving_chains.push(recv_chain);

        let session = OlmSession {
            session_keys: prekey.session_keys,
            sending_ratchet: SendingRatchet::Inactive {
                root_key,
                remote_ratchet_pk: prekey.message.ratchet_key,
            },
            receiving_chains,
        };
        Ok((session, plaintext))
    }

    pub fn pickle_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128 + self.one_time_keys.len() * 33);
        out.extend_from_slice(b"VOA1");
        out.extend_from_slice(&self.ed25519_sk.0);
        out.extend_from_slice(&self.curve25519_sk.0);
        out.extend_from_slice(&(self.one_time_keys.len() as u32).to_le_bytes());
        for k in &self.one_time_keys {
            out.push(if k.published { 1 } else { 0 });
            out.extend_from_slice(&k.secret.0);
        }
        out
    }

    pub fn unpickle_bytes(b: &[u8]) -> Result<Self, OlmError> {
        if b.len() < 4 + 32 + 32 + 4 || &b[..4] != b"VOA1" {
            return Err(OlmError::InvalidFormat);
        }
        let mut p = 4usize;
        let mut ed = [0u8; 32];
        let mut cv = [0u8; 32];
        ed.copy_from_slice(&b[p..p + 32]);
        p += 32;
        cv.copy_from_slice(&b[p..p + 32]);
        p += 32;
        let n = (u32::from_le_bytes(b[p..p + 4].try_into().unwrap()) as usize).min(MAX_ONE_TIME_KEYS);
        p += 4;
        let mut one_time_keys = Vec::with_capacity(n);
        for _ in 0..n {
            if p + 33 > b.len() {
                return Err(OlmError::InvalidFormat);
            }
            let published = b[p] != 0;
            p += 1;
            let mut sec_b = [0u8; 32];
            sec_b.copy_from_slice(&b[p..p + 32]);
            p += 32;
            let secret = SecretKey32(sec_b);
            let public = secret.public_x25519();
            one_time_keys.push(OneTimeKeyEntry { secret, public, published });
        }
        Ok(Self {
            ed25519_sk: SecretKey32(ed),
            curve25519_sk: SecretKey32(cv),
            one_time_keys,
        })
    }
}

const VAULT_MAGIC: &[u8; 4] = b"VAV2";

/// Authenticated V-Vault blob encryption: AES-256-CBC-PKCS7 + HMAC-SHA256 Encrypt-then-MAC
/// with domain-separated keys (`HKDF-SHA256(master_key, "AURUM_VAULT_V2")`).
pub fn vault_seal(master_key: &[u8; 32], iv: &[u8; 16], plaintext: &[u8]) -> Vec<u8> {
    let hk: Hkdf<Sha256> = Hkdf::new(Some(iv), master_key);
    let mut keys = [0u8; 64];
    let _ = hk.expand(b"AURUM_VAULT_V2", &mut keys);
    let mut aes_key = [0u8; 32];
    let mut mac_key = [0u8; 32];
    aes_key.copy_from_slice(&keys[0..32]);
    mac_key.copy_from_slice(&keys[32..64]);
    keys.zeroize();

    let ak = Array::<u8, _>::from(aes_key);
    let aiv = Array::<u8, _>::from(*iv);
    let ct = Aes256CbcEnc::new(&ak, &aiv).encrypt_padded_vec::<Pkcs7>(plaintext);
    aes_key.zeroize();

    let mut mac = <HmacSha256 as HmacKeyInit>::new_from_slice(&mac_key).unwrap();
    mac.update(VAULT_MAGIC);
    mac.update(iv);
    mac.update(&ct);
    let tag = mac.finalize().into_bytes();
    mac_key.zeroize();

    let mut out = Vec::with_capacity(4 + 16 + 32 + ct.len());
    out.extend_from_slice(VAULT_MAGIC);
    out.extend_from_slice(iv);
    out.extend_from_slice(&tag);
    out.extend_from_slice(&ct);
    out
}

pub fn vault_open(master_key: &[u8; 32], blob: &[u8]) -> Result<Vec<u8>, OlmError> {
    if blob.len() < 4 + 16 + 32 + 16 || &blob[..4] != VAULT_MAGIC {
        return Err(OlmError::InvalidFormat);
    }
    let iv: [u8; 16] = blob[4..20].try_into().unwrap();
    let tag = &blob[20..52];
    let ct = &blob[52..];

    let hk: Hkdf<Sha256> = Hkdf::new(Some(&iv), master_key);
    let mut keys = [0u8; 64];
    let _ = hk.expand(b"AURUM_VAULT_V2", &mut keys);
    let mut aes_key = [0u8; 32];
    let mut mac_key = [0u8; 32];
    aes_key.copy_from_slice(&keys[0..32]);
    mac_key.copy_from_slice(&keys[32..64]);
    keys.zeroize();

    let mut mac = <HmacSha256 as HmacKeyInit>::new_from_slice(&mac_key).map_err(|_| OlmError::InvalidMac)?;
    mac.update(VAULT_MAGIC);
    mac.update(&iv);
    mac.update(ct);
    if mac.verify_slice(tag).is_err() {
        aes_key.zeroize();
        mac_key.zeroize();
        return Err(OlmError::InvalidMac);
    }
    mac_key.zeroize();

    let ak = Array::<u8, _>::from(aes_key);
    let aiv = Array::<u8, _>::from(iv);
    let res = Aes256CbcDec::new(&ak, &aiv)
        .decrypt_padded_vec::<Pkcs7>(ct)
        .map_err(|_| OlmError::InvalidPadding);
    aes_key.zeroize();
    res
}
