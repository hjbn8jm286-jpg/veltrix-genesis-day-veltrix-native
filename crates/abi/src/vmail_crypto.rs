//! Pure `no_std` cryptographic primitives and local sealed-envelope helpers for V-Mail.
//!
//! Security boundary (honest Foundation 0.0.5 scope):
//! - Implements standard FIPS 180-4 SHA-256 and RFC 2104 HMAC-SHA256 with zero external crates.
//! - Implements `VMAIL_MODE_LOCAL_SEALED`: client-side Encrypt-then-MAC (SHA256-CTR + HMAC-SHA256)
//!   with domain-separated subkeys (`enc_key`, `mac_key`) and AAD binding all routing/mode metadata.
//! - `svc_vmail` only verifies auth verifiers and envelope CRC32; it NEVER possesses decryption keys.
//! - `VMAIL_MODE_TREATY_HPKE_MLS` sealing/opening lives in `veltrix-federation-sdk` (`NativeHpkeEndpoint`);
//!   this module stays passphrase EtM only. SMTP transport remains reserved.

use crate::{
    crc32, VmailEnvelopeHeader, E_INVAL, E_PERM, VMAIL_FLAG_OFFLINE_LOCAL, VMAIL_FLAG_SEALED,
    VMAIL_MAGIC, VMAIL_MAX_BODY_LEN, VMAIL_MAX_CIPHER_LEN, VMAIL_MAX_ID_LEN,
    VMAIL_MAX_SUBJECT_LEN, VMAIL_MODE_LOCAL_SEALED, VMAIL_VERSION,
};

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
    0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
    0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
    0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
    0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
    0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
    0xc67178f2,
];

const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
    0x5be0cd19,
];

/// Streaming FIPS 180-4 SHA-256 hasher (`no_std`, zero heap).
#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    pub const fn new() -> Self {
        Self {
            state: SHA256_IV,
            buf: [0; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        let mut off = 0usize;
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            off += take;
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while off + 64 <= data.len() {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[off..off + 64]);
            self.compress(&block);
            off += 64;
        }
        if off < data.len() {
            let rem = data.len() - off;
            self.buf[..rem].copy_from_slice(&data[off..]);
            self.buf_len = rem;
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            let block = self.buf;
            self.compress(&block);
            self.buf = [0; 64];
            self.buf_len = 0;
        } else {
            for b in &mut self.buf[self.buf_len..56] {
                *b = 0;
            }
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = [0u8; 32];
        for i in 0..8 {
            out[i * 4..i * 4 + 4].copy_from_slice(&self.state[i].to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

/// Streaming RFC 2104 HMAC-SHA256.
pub struct HmacSha256 {
    inner: Sha256,
    okey: [u8; 64],
}

impl HmacSha256 {
    pub fn new(key: &[u8]) -> Self {
        let mut kbuf = [0u8; 64];
        if key.len() > 64 {
            let hashed = sha256(key);
            kbuf[..32].copy_from_slice(&hashed);
        } else {
            kbuf[..key.len()].copy_from_slice(key);
        }
        let mut ikey = [0u8; 64];
        let mut okey = [0u8; 64];
        for i in 0..64 {
            ikey[i] = kbuf[i] ^ 0x36;
            okey[i] = kbuf[i] ^ 0x5c;
        }
        let mut inner = Sha256::new();
        inner.update(&ikey);
        Self { inner, okey }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    pub fn finalize(self) -> [u8; 32] {
        let inner_hash = self.inner.finalize();
        let mut outer = Sha256::new();
        outer.update(&self.okey);
        outer.update(&inner_hash);
        outer.finalize()
    }
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut m = HmacSha256::new(key);
    m.update(data);
    m.finalize()
}

/// Constant-time 32-byte equality check.
#[inline(never)]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// MAXIMA Candidate C — additive metadata MAC (experimental).
/// Binds `msg_id || flags || conversation_id` under a domain-separated HMAC key.
/// Does **not** replace envelope AEAD; blocks CRC-only storage rewrite of thread/folder meta.
/// Wire adoption is opt-in; CURSUS freeze path unchanged.
pub fn derive_meta_mac_key(seal_key: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"VMAIL_META_MAC_V1\0");
    h.update(seal_key);
    h.finalize()
}

pub fn vmail_meta_mac(meta_key: &[u8; 32], msg_id: u32, flags: u32, conversation_id: u32) -> [u8; 32] {
    let mut data = [0u8; 12];
    data[0..4].copy_from_slice(&msg_id.to_le_bytes());
    data[4..8].copy_from_slice(&flags.to_le_bytes());
    data[8..12].copy_from_slice(&conversation_id.to_le_bytes());
    hmac_sha256(meta_key, &data)
}

pub fn vmail_meta_mac_verify(
    meta_key: &[u8; 32],
    msg_id: u32,
    flags: u32,
    conversation_id: u32,
    tag: &[u8; 32],
) -> bool {
    let expect = vmail_meta_mac(meta_key, msg_id, flags, conversation_id);
    ct_eq_32(&expect, tag)
}

// ---------------------------------------------------------------------------
// FIDES EPISTULAE — persist transaction identity + authenticated durable receipt
// ---------------------------------------------------------------------------

/// Canonical persist-tx preimage (DURABILITAS / FIDES). Never includes wall-clock / uptime.
///
/// Scope (must all bind):
/// - `remote_msg_id`: receiver durable store record id
/// - `envelope_msg_id`: header msg_id (sender-assigned logical id)
/// - `nonce`: 16-byte envelope nonce (distinguishes same-plaintext reseals)
/// - `content_digest`: sealed envelope digest
/// - `sender` / `recipient`: party binding (mailbox identity)
/// - `domain_id`: 0 if none; FOEDUS domain when present
///
/// Identical plaintext resealed under a new nonce ⇒ different persist_tx (no false merge).
pub fn vmail_persist_tx_preimage(
    proto_ver: u32,
    remote_msg_id: u32,
    envelope_msg_id: u32,
    nonce: &[u8; 16],
    content_digest: &[u8; 32],
    sender: &[u8],
    recipient: &[u8],
    domain_id: u32,
    out: &mut [u8; 192],
) -> usize {
    let mut n = 0usize;
    let tag = b"VMAIL_PERSIST_TX_V2\0";
    out[n..n + tag.len()].copy_from_slice(tag);
    n += tag.len();
    out[n..n + 4].copy_from_slice(&proto_ver.to_le_bytes());
    n += 4;
    out[n..n + 4].copy_from_slice(&remote_msg_id.to_le_bytes());
    n += 4;
    out[n..n + 4].copy_from_slice(&envelope_msg_id.to_le_bytes());
    n += 4;
    out[n..n + 16].copy_from_slice(nonce);
    n += 16;
    out[n..n + 32].copy_from_slice(content_digest);
    n += 32;
    out[n..n + 4].copy_from_slice(&domain_id.to_le_bytes());
    n += 4;
    let sl = sender.len().min(VMAIL_MAX_ID_LEN);
    let rl = recipient.len().min(VMAIL_MAX_ID_LEN);
    out[n..n + sl].copy_from_slice(&sender[..sl]);
    n += sl;
    out[n] = 0;
    n += 1;
    out[n..n + rl].copy_from_slice(&recipient[..rl]);
    n += rl;
    out[n] = 0;
    n += 1;
    n
}

/// Stable persist transaction id: first 8 bytes of SHA-256(preimage) as little-endian u64.
pub fn vmail_persist_tx_id(
    proto_ver: u32,
    remote_msg_id: u32,
    envelope_msg_id: u32,
    nonce: &[u8; 16],
    content_digest: &[u8; 32],
    sender: &[u8],
    recipient: &[u8],
    domain_id: u32,
) -> u64 {
    let mut pre = [0u8; 192];
    let n = vmail_persist_tx_preimage(
        proto_ver,
        remote_msg_id,
        envelope_msg_id,
        nonce,
        content_digest,
        sender,
        recipient,
        domain_id,
        &mut pre,
    );
    let mut h = Sha256::new();
    h.update(&pre[..n]);
    let dig = h.finalize();
    u64::from_le_bytes([
        dig[0], dig[1], dig[2], dig[3], dig[4], dig[5], dig[6], dig[7],
    ])
}

/// Domain-separated receipt MAC key (FIDES/DEPENDENTIA).
/// `node_or_mailbox_secret` MUST be a confidential node/mailbox secret — **never** a
/// public content digest or other attacker-known value.
pub fn derive_receipt_mac_key(node_or_mailbox_secret: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"VMAIL_RECEIPT_MAC_V1\0");
    h.update(node_or_mailbox_secret);
    h.finalize()
}

/// Authenticated durable receipt MAC (DEPENDENTIA VMP3 binds durability_grade).
/// Excludes unbound uptime. Grade 0 (unspecified) must not clear D3 outbox.
pub fn vmail_receipt_mac(
    receipt_key: &[u8; 32],
    proto_ver: u32,
    job_id: u32,
    remote_msg_id: u32,
    persist_tx_id: u64,
    content_digest: &[u8; 32],
    sender: &[u8; VMAIL_MAX_ID_LEN],
    recipient: &[u8; VMAIL_MAX_ID_LEN],
    durability_grade: u32,
) -> [u8; 32] {
    let mut data = [0u8; 4 + 4 + 4 + 4 + 8 + 32 + VMAIL_MAX_ID_LEN + VMAIL_MAX_ID_LEN + 4];
    let mut n = 0usize;
    data[n..n + 4].copy_from_slice(b"VMP3");
    n += 4;
    data[n..n + 4].copy_from_slice(&proto_ver.to_le_bytes());
    n += 4;
    data[n..n + 4].copy_from_slice(&job_id.to_le_bytes());
    n += 4;
    data[n..n + 4].copy_from_slice(&remote_msg_id.to_le_bytes());
    n += 4;
    data[n..n + 8].copy_from_slice(&persist_tx_id.to_le_bytes());
    n += 8;
    data[n..n + 32].copy_from_slice(content_digest);
    n += 32;
    data[n..n + VMAIL_MAX_ID_LEN].copy_from_slice(sender);
    n += VMAIL_MAX_ID_LEN;
    data[n..n + VMAIL_MAX_ID_LEN].copy_from_slice(recipient);
    n += VMAIL_MAX_ID_LEN;
    data[n..n + 4].copy_from_slice(&durability_grade.to_le_bytes());
    n += 4;
    hmac_sha256(receipt_key, &data[..n])
}

pub fn vmail_receipt_mac_verify(
    receipt_key: &[u8; 32],
    proto_ver: u32,
    job_id: u32,
    remote_msg_id: u32,
    persist_tx_id: u64,
    content_digest: &[u8; 32],
    sender: &[u8; VMAIL_MAX_ID_LEN],
    recipient: &[u8; VMAIL_MAX_ID_LEN],
    durability_grade: u32,
    tag: &[u8; 32],
) -> bool {
    let expect = vmail_receipt_mac(
        receipt_key,
        proto_ver,
        job_id,
        remote_msg_id,
        persist_tx_id,
        content_digest,
        sender,
        recipient,
        durability_grade,
    );
    ct_eq_32(&expect, tag)
}

/// Derive stored authentication verifier from a mailbox's secret token.
/// `svc_vmail` only stores this verifier and compares `derive_auth_verifier(secret)` on login.
pub fn derive_auth_verifier(secret: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"VMAIL_AUTH_V1\0");
    h.update(secret);
    h.finalize()
}

/// PBKDF2-HMAC-SHA256 (RFC 8018), single 32-byte output block.
/// Used by the shell to stretch human passwords / passphrases. Not a memory-hard KDF.
pub fn pbkdf2_hmac_sha256_32(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let iters = if iterations == 0 { 1 } else { iterations };
    let mut m = HmacSha256::new(password);
    m.update(salt);
    m.update(&1u32.to_be_bytes());
    let mut u = m.finalize();
    let mut acc = u;
    let mut i = 1u32;
    while i < iters {
        u = hmac_sha256(password, &u);
        for j in 0..32 {
            acc[j] ^= u[j];
        }
        i += 1;
    }
    acc
}

/// Number of PBKDF2 rounds for interactive shell passwords / passphrases.
pub const VMAIL_KDF_ROUNDS: u32 = 4096;

/// Mailbox login secret derived from a user password (domain-separated per mailbox).
/// The service only ever sees `derive_auth_verifier(secret)` (registration) or `secret` (login).
pub fn derive_account_secret(password: &[u8], mailbox: &[u8], rounds: u32) -> [u8; 32] {
    let mut salt = [0u8; 14 + VMAIL_MAX_ID_LEN];
    salt[..14].copy_from_slice(b"VMAIL_ACCT_V1\0");
    let n = mailbox.len().min(VMAIL_MAX_ID_LEN);
    salt[14..14 + n].copy_from_slice(&mailbox[..n]);
    pbkdf2_hmac_sha256_32(password, &salt[..14 + n], rounds)
}

/// Local pre-shared seal key derived from a passphrase (domain-separated, bound to the
/// ordered `(sender, recipient)` pair). Both parties must know the same passphrase out-of-band.
pub fn derive_seal_key(passphrase: &[u8], sender: &[u8], recipient: &[u8], rounds: u32) -> [u8; 32] {
    let mut salt = [0u8; 14 + 2 * VMAIL_MAX_ID_LEN + 1];
    salt[..14].copy_from_slice(b"VMAIL_SEAL_V1\0");
    let s = sender.len().min(VMAIL_MAX_ID_LEN);
    let r = recipient.len().min(VMAIL_MAX_ID_LEN);
    let mut off = 14;
    salt[off..off + s].copy_from_slice(&sender[..s]);
    off += s;
    salt[off] = 0;
    off += 1;
    salt[off..off + r].copy_from_slice(&recipient[..r]);
    off += r;
    pbkdf2_hmac_sha256_32(passphrase, &salt[..off], rounds)
}

/// Opaque wrapped HPKE secret: `nonce[16] || ct[32] || tag[32]`.
pub const VMAIL_SK_WRAP_LEN: usize = 16 + 32 + 32;

/// Encrypt an HPKE secret key with the mailbox password (client-side only; daemon stores blindly).
pub fn wrap_hpke_secret(
    password: &[u8],
    mailbox: &[u8],
    sk: &[u8; 32],
    nonce: &[u8; 16],
) -> [u8; VMAIL_SK_WRAP_LEN] {
    let key = derive_seal_key(password, mailbox, b"hpke-sk", VMAIL_KDF_ROUNDS);
    let (enc_key, mac_key) = derive_subkeys(&key, nonce);
    let mut ct = *sk;
    xor_keystream(&enc_key, nonce, &mut ct);
    let mut tag_msg = [0u8; 16 + 32];
    tag_msg[..16].copy_from_slice(nonce);
    tag_msg[16..].copy_from_slice(&ct);
    let tag = hmac_sha256(&mac_key, &tag_msg);
    let mut out = [0u8; VMAIL_SK_WRAP_LEN];
    out[..16].copy_from_slice(nonce);
    out[16..48].copy_from_slice(&ct);
    out[48..].copy_from_slice(&tag);
    out
}

/// Open a wrapped HPKE secret. Returns `E_PERM` on MAC failure (wrong password / tamper).
pub fn unwrap_hpke_secret(
    password: &[u8],
    mailbox: &[u8],
    wrap: &[u8; VMAIL_SK_WRAP_LEN],
) -> Result<[u8; 32], i64> {
    let mut nonce = [0u8; 16];
    let mut ct = [0u8; 32];
    let mut tag = [0u8; 32];
    nonce.copy_from_slice(&wrap[..16]);
    ct.copy_from_slice(&wrap[16..48]);
    tag.copy_from_slice(&wrap[48..]);
    let key = derive_seal_key(password, mailbox, b"hpke-sk", VMAIL_KDF_ROUNDS);
    let (enc_key, mac_key) = derive_subkeys(&key, &nonce);
    let mut tag_msg = [0u8; 16 + 32];
    tag_msg[..16].copy_from_slice(&nonce);
    tag_msg[16..].copy_from_slice(&ct);
    let expect = hmac_sha256(&mac_key, &tag_msg);
    if !ct_eq_32(&expect, &tag) {
        return Err(E_PERM);
    }
    xor_keystream(&enc_key, &nonce, &mut ct);
    Ok(ct)
}

/// Synthetic-IV nonce: unique per `(key, uptime, pid, seq, plaintext)`. Identical plaintext
/// under an identical key can only ever repeat an identical nonce, so keystream reuse leaks nothing.
pub fn derive_synthetic_nonce(
    seal_key: &[u8; 32],
    entropy: &[u8],
    subject: &[u8],
    body: &[u8],
) -> [u8; 16] {
    let mut m = HmacSha256::new(seal_key);
    m.update(b"VMAIL_NONCE_V1\0");
    m.update(&(entropy.len() as u32).to_le_bytes());
    m.update(entropy);
    m.update(&(subject.len() as u32).to_le_bytes());
    m.update(subject);
    m.update(body);
    let h = m.finalize();
    let mut n = [0u8; 16];
    n.copy_from_slice(&h[..16]);
    n
}

// ---- Service-hardening primitives (pure, host-testable) ----

/// Highest message id the on-disk namespace `/data/vmail/m_NNNN.vml` can represent without collision.
pub const VMAIL_MAX_MSG_ID: u32 = 9999;
/// Consecutive failed logins before exponential backoff starts.
pub const VMAIL_AUTH_FREE_TRIES: u32 = 5;
/// Max messages one sender may have outstanding service-wide (anti-spam / table exhaustion).
pub const VMAIL_MAX_PER_SENDER: usize = 12;
/// Max mailboxes one live process may register.
pub const VMAIL_MAX_REG_PER_PID: u8 = 4;

/// Pick a free message id in `1..=VMAIL_MAX_MSG_ID`, scanning (with wraparound) from `start`.
/// Never returns an id for which `in_use` is true, so ids can never alias an existing file name.
pub fn next_free_msg_id(start: u32, mut in_use: impl FnMut(u32) -> bool) -> Option<u32> {
    let mut id = if start == 0 || start > VMAIL_MAX_MSG_ID { 1 } else { start };
    let mut tried = 0u32;
    while tried < VMAIL_MAX_MSG_ID {
        if !in_use(id) {
            return Some(id);
        }
        id = if id >= VMAIL_MAX_MSG_ID { 1 } else { id + 1 };
        tried += 1;
    }
    None
}

/// Parse `m_NNNN.vml` into its numeric id (`1..=9999`).
pub fn msg_id_from_filename(name: &[u8]) -> Option<u32> {
    if name.len() != 10 || &name[0..2] != b"m_" || &name[6..10] != b".vml" {
        return None;
    }
    let mut v = 0u32;
    for &c in &name[2..6] {
        if !(b'0'..=b'9').contains(&c) {
            return None;
        }
        v = v * 10 + (c - b'0') as u32;
    }
    if v == 0 || v > VMAIL_MAX_MSG_ID {
        None
    } else {
        Some(v)
    }
}

/// Login-failure backoff: 0 for the first `VMAIL_AUTH_FREE_TRIES - 1` failures, then 1 s, 2 s, 4 s ...
/// capped at 5 minutes.
pub fn auth_backoff_ms(consecutive_fails: u32) -> u64 {
    if consecutive_fails < VMAIL_AUTH_FREE_TRIES {
        return 0;
    }
    let shift = (consecutive_fails - VMAIL_AUTH_FREE_TRIES).min(8);
    let ms = 1000u64 << shift;
    if ms > 300_000 {
        300_000
    } else {
        ms
    }
}

/// True if `path` is the V-Mail private V-FS namespace: exactly `/data/vmail`, or anything below it
/// (`/data/vmail/...`, including the bare `/data/vmail/` form).
pub fn vfs_path_is_vmail_private(path: &[u8]) -> bool {
    const P: &[u8] = b"/data/vmail";
    path.len() >= P.len() && &path[..P.len()] == P && (path.len() == P.len() || path[P.len()] == b'/')
}

/// Validate a mailbox identifier (`1..=24` lowercase ASCII alphanumeric / `.` / `_` / `-`).
pub fn valid_mailbox_id(id: &[u8]) -> bool {
    if id.is_empty() || id.len() > VMAIL_MAX_ID_LEN {
        return false;
    }
    for &c in id {
        let ok = (c >= b'a' && c <= b'z')
            || (c >= b'0' && c <= b'9')
            || c == b'.'
            || c == b'_'
            || c == b'-';
        if !ok {
            return false;
        }
    }
    true
}

/// Historical drafts may name a different recipient in their VML1 header. The
/// authenticated writer alone may read, replace or delete any draft.
pub fn is_draft(flags: u32) -> bool {
    flags & crate::VMAIL_FLAG_FOLDER_MASK == crate::VMAIL_FOLDER_DRAFTS << crate::VMAIL_FLAG_FOLDER_SHIFT
}

pub fn mailbox_can_read(flags: u32, sender: &[u8], recipient: &[u8], account: &[u8]) -> bool {
    if is_draft(flags) { sender == account } else { recipient == account }
}

/// Validate a TLS peer SNI / DNS / IPv4 identifier (`1..=64` ASCII hostname chars).
pub fn valid_sni(sni: &[u8]) -> bool {
    if sni.is_empty() || sni.len() > crate::VMAIL_MAX_SNI_LEN {
        return false;
    }
    for &c in sni {
        let ok = (c >= b'a' && c <= b'z')
            || (c >= b'A' && c <= b'Z')
            || (c >= b'0' && c <= b'9')
            || c == b'.'
            || c == b'-';
        if !ok {
            return false;
        }
    }
    true
}

/// Parse a persistent outbox filename `q_XXXX.vmq` (`XXXX` in `0001..=9999`).
pub fn queue_id_from_filename(name: &[u8]) -> Option<u32> {
    if name.len() != 10 || &name[0..2] != b"q_" || &name[6..10] != b".vmq" {
        return None;
    }
    let mut v = 0u32;
    for &c in &name[2..6] {
        if c < b'0' || c > b'9' {
            return None;
        }
        v = v * 10 + (c - b'0') as u32;
    }
    if v == 0 || v > VMAIL_MAX_MSG_ID {
        return None;
    }
    Some(v)
}

pub fn id_slice(buf: &[u8; VMAIL_MAX_ID_LEN]) -> &[u8] {
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    &buf[..len]
}

fn derive_subkeys(shared_key: &[u8; 32], nonce: &[u8; 16]) -> ([u8; 32], [u8; 32]) {
    let mut m_enc = HmacSha256::new(shared_key);
    m_enc.update(b"VMAIL_ENC_V1\0");
    m_enc.update(nonce);
    let enc_key = m_enc.finalize();

    let mut m_mac = HmacSha256::new(shared_key);
    m_mac.update(b"VMAIL_MAC_V1\0");
    m_mac.update(nonce);
    let mac_key = m_mac.finalize();

    (enc_key, mac_key)
}

fn compute_auth_tag(
    mac_key: &[u8; 32],
    hdr: &VmailEnvelopeHeader,
    ciphertext: &[u8],
) -> [u8; 32] {
    let mut m = HmacSha256::new(mac_key);
    m.update(&hdr.magic);
    m.update(&hdr.version.to_le_bytes());
    m.update(&hdr.security_mode.to_le_bytes());
    m.update(&hdr.sender);
    m.update(&hdr.recipient);
    m.update(&hdr.cipher_len.to_le_bytes());
    m.update(&hdr.flags.to_le_bytes());
    m.update(&hdr.nonce);
    m.update(ciphertext);
    m.finalize()
}

fn xor_keystream(enc_key: &[u8; 32], nonce: &[u8; 16], data: &mut [u8]) {
    let mut ctr = 0u32;
    let mut off = 0usize;
    while off < data.len() {
        let mut h = Sha256::new();
        h.update(enc_key);
        h.update(nonce);
        h.update(&ctr.to_le_bytes());
        let ks = h.finalize();
        let take = (data.len() - off).min(32);
        for i in 0..take {
            data[off + i] ^= ks[i];
        }
        off += take;
        ctr = ctr.wrapping_add(1);
    }
}

/// Compute integrity CRC32 over header (with `envelope_crc32` zeroed) + ciphertext.
/// `conversation_id` is authenticated (former `_pad` was ignored; CIVITAS wires it).
pub fn compute_envelope_crc32(hdr: &VmailEnvelopeHeader, ciphertext: &[u8]) -> u32 {
    let mut copy = *hdr;
    copy.envelope_crc32 = 0;
    let hdr_bytes = unsafe {
        core::slice::from_raw_parts(
            (&copy as *const VmailEnvelopeHeader) as *const u8,
            VmailEnvelopeHeader::SIZE,
        )
    };
    let mut crc: u32 = 0xFFFF_FFFF;
    let mut feed = |slice: &[u8]| {
        let mut i = 0;
        while i < slice.len() {
            crc ^= slice[i] as u32;
            let mut b = 0;
            while b < 8 {
                if (crc & 1) != 0 {
                    crc = (crc >> 1) ^ 0xEDB8_8320;
                } else {
                    crc >>= 1;
                }
                b += 1;
            }
            i += 1;
        }
    };
    feed(hdr_bytes);
    feed(ciphertext);
    !crc
}

/// Client-side Encrypt-then-MAC sealing for `VMAIL_MODE_LOCAL_SEALED`.
/// Writes `[VmailEnvelopeHeader | ciphertext]` into `out_buf` and returns total byte length.
pub fn seal_local_envelope(
    shared_key: &[u8; 32],
    nonce: &[u8; 16],
    sender: &[u8],
    recipient: &[u8],
    subject: &[u8],
    body: &[u8],
    out_buf: &mut [u8],
) -> Result<usize, i64> {
    seal_local_envelope_with_flags(
        shared_key,
        nonce,
        sender,
        recipient,
        subject,
        body,
        VMAIL_FLAG_SEALED | VMAIL_FLAG_OFFLINE_LOCAL,
        out_buf,
    )
}

/// Client-side Encrypt-then-MAC sealing with explicit `VmailEnvelopeHeader.flags` included in HMAC.
pub fn seal_local_envelope_with_flags(
    shared_key: &[u8; 32],
    nonce: &[u8; 16],
    sender: &[u8],
    recipient: &[u8],
    subject: &[u8],
    body: &[u8],
    flags: u32,
    out_buf: &mut [u8],
) -> Result<usize, i64> {
    if !valid_mailbox_id(sender) || !valid_mailbox_id(recipient) {
        return Err(E_INVAL);
    }
    if subject.len() > VMAIL_MAX_SUBJECT_LEN || body.len() > VMAIL_MAX_BODY_LEN {
        return Err(E_INVAL);
    }
    let plain_len = 2 + subject.len() + body.len();
    let total_len = VmailEnvelopeHeader::SIZE + plain_len;
    if plain_len > VMAIL_MAX_CIPHER_LEN || out_buf.len() < total_len {
        return Err(E_INVAL);
    }

    let mut hdr = VmailEnvelopeHeader::empty();
    hdr.magic = VMAIL_MAGIC;
    hdr.version = VMAIL_VERSION;
    hdr.security_mode = VMAIL_MODE_LOCAL_SEALED;
    hdr.flags = flags;
    hdr.sender[..sender.len()].copy_from_slice(sender);
    hdr.recipient[..recipient.len()].copy_from_slice(recipient);
    hdr.cipher_len = plain_len as u32;
    hdr.nonce = *nonce;

    let cipher_slice = &mut out_buf[VmailEnvelopeHeader::SIZE..total_len];
    cipher_slice[0..2].copy_from_slice(&(subject.len() as u16).to_le_bytes());
    cipher_slice[2..2 + subject.len()].copy_from_slice(subject);
    cipher_slice[2 + subject.len()..plain_len].copy_from_slice(body);

    let (enc_key, mac_key) = derive_subkeys(shared_key, nonce);
    xor_keystream(&enc_key, nonce, cipher_slice);
    hdr.auth_tag = compute_auth_tag(&mac_key, &hdr, cipher_slice);
    hdr.envelope_crc32 = compute_envelope_crc32(&hdr, cipher_slice);

    let hdr_bytes = unsafe {
        core::slice::from_raw_parts(
            (&hdr as *const VmailEnvelopeHeader) as *const u8,
            VmailEnvelopeHeader::SIZE,
        )
    };
    out_buf[..VmailEnvelopeHeader::SIZE].copy_from_slice(hdr_bytes);
    let _ = crc32(&[]); // keep import used cleanly
    Ok(total_len)
}

/// Client-side authenticated decryption for `VMAIL_MODE_LOCAL_SEALED`.
/// Verifies header, CRC32, and HMAC-SHA256 tag in constant time BEFORE decrypting.
/// Writes decrypted subject into `subject_out` and body into `body_out`, returning `(hdr, subj_len, body_len)`.
pub fn open_local_envelope(
    shared_key: &[u8; 32],
    envelope: &[u8],
    subject_out: &mut [u8],
    body_out: &mut [u8],
) -> Result<(VmailEnvelopeHeader, usize, usize), i64> {
    if envelope.len() < VmailEnvelopeHeader::SIZE {
        return Err(E_INVAL);
    }
    let mut hdr = VmailEnvelopeHeader::empty();
    unsafe {
        core::ptr::copy_nonoverlapping(
            envelope.as_ptr(),
            (&mut hdr as *mut VmailEnvelopeHeader) as *mut u8,
            VmailEnvelopeHeader::SIZE,
        );
    }
    if hdr.magic != VMAIL_MAGIC || hdr.version != VMAIL_VERSION {
        return Err(E_INVAL);
    }
    if hdr.security_mode != VMAIL_MODE_LOCAL_SEALED {
        return Err(E_INVAL);
    }
    let clen = hdr.cipher_len as usize;
    if clen < 2 || clen > VMAIL_MAX_CIPHER_LEN || envelope.len() < VmailEnvelopeHeader::SIZE + clen {
        return Err(E_INVAL);
    }
    let ciphertext = &envelope[VmailEnvelopeHeader::SIZE..VmailEnvelopeHeader::SIZE + clen];

    if compute_envelope_crc32(&hdr, ciphertext) != hdr.envelope_crc32 {
        return Err(E_PERM);
    }

    let (enc_key, mac_key) = derive_subkeys(shared_key, &hdr.nonce);
    let expected_tag = compute_auth_tag(&mac_key, &hdr, ciphertext);
    if !ct_eq_32(&expected_tag, &hdr.auth_tag) {
        return Err(E_PERM);
    }

    let mut plain = [0u8; VMAIL_MAX_CIPHER_LEN];
    plain[..clen].copy_from_slice(ciphertext);
    xor_keystream(&enc_key, &hdr.nonce, &mut plain[..clen]);

    let subj_len = u16::from_le_bytes([plain[0], plain[1]]) as usize;
    if 2 + subj_len > clen || subj_len > VMAIL_MAX_SUBJECT_LEN {
        return Err(E_INVAL);
    }
    let body_len = clen - 2 - subj_len;
    if body_len > VMAIL_MAX_BODY_LEN || subject_out.len() < subj_len || body_out.len() < body_len {
        return Err(E_INVAL);
    }
    subject_out[..subj_len].copy_from_slice(&plain[2..2 + subj_len]);
    body_out[..body_len].copy_from_slice(&plain[2 + subj_len..clen]);
    Ok((hdr, subj_len, body_len))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::VMAIL_MAX_ENVELOPE_LEN;

    #[test]
    fn nist_sha256_vectors() {
        // SHA-256("")
        let empty = sha256(b"");
        let exp_empty: [u8; 32] = [
            0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
            0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b,
            0x78, 0x52, 0xb8, 0x55,
        ];
        assert_eq!(empty, exp_empty);

        // SHA-256("abc")
        let abc = sha256(b"abc");
        let exp_abc: [u8; 32] = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        assert_eq!(abc, exp_abc);
    }

    #[test]
    fn rfc4231_hmac_sha256_case1_and_case2() {
        // Test Case 1: key = 0x0b * 20, data = "Hi There"
        let mac1 = hmac_sha256(&[0x0b; 20], b"Hi There");
        let exp1: [u8; 32] = [
            0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b,
            0xf1, 0x2b, 0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7, 0x26, 0xe9, 0x37, 0x6c,
            0x2e, 0x32, 0xcf, 0xf7,
        ];
        assert_eq!(mac1, exp1);

        // Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
        let mac2 = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        let exp2: [u8; 32] = [
            0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95,
            0x75, 0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9,
            0x64, 0xec, 0x38, 0x43,
        ];
        assert_eq!(mac2, exp2);
    }

    #[test]
    fn hpke_sk_wrap_roundtrip_and_wrong_password() {
        let sk = [0xABu8; 32];
        let nonce = [0x5Au8; 16];
        let wrap = wrap_hpke_secret(b"mailbox-pass", b"alice", &sk, &nonce);
        let opened = unwrap_hpke_secret(b"mailbox-pass", b"alice", &wrap).expect("unwrap");
        assert_eq!(opened, sk);
        assert_eq!(
            unwrap_hpke_secret(b"wrong-pass", b"alice", &wrap),
            Err(E_PERM)
        );
    }

    #[test]
    fn local_envelope_seal_open_and_tamper_rejection() {
        let key = sha256(b"alice-bob-local-test-key");
        let wrong_key = sha256(b"carol-wrong-key");
        let nonce = [0x11u8; 16];
        let mut env = [0u8; VMAIL_MAX_ENVELOPE_LEN];
        let subject = b"V-Mail Native Greeting";
        let body = b"Secret medical note sealed on Veltrix Native EL0.";

        let len = seal_local_envelope(&key, &nonce, b"alice", b"bob", subject, body, &mut env)
            .expect("seal ok");

        // Ciphertext must NOT contain plaintext body or subject
        let cipher = &env[VmailEnvelopeHeader::SIZE..len];
        assert!(!cipher.windows(6).any(|w| w == b"Secret"));
        assert!(!cipher.windows(6).any(|w| w == b"V-Mail"));

        // Valid open
        let mut s_out = [0u8; VMAIL_MAX_SUBJECT_LEN];
        let mut b_out = [0u8; VMAIL_MAX_BODY_LEN];
        let (hdr, sl, bl) = open_local_envelope(&key, &env[..len], &mut s_out, &mut b_out)
            .expect("open ok");
        assert_eq!(id_slice(&hdr.sender), b"alice");
        assert_eq!(id_slice(&hdr.recipient), b"bob");
        assert_eq!(&s_out[..sl], subject);
        assert_eq!(&b_out[..bl], body);

        // Wrong key must fail
        assert_eq!(
            open_local_envelope(&wrong_key, &env[..len], &mut s_out, &mut b_out).err(),
            Some(E_PERM)
        );

        // 1-bit ciphertext tamper (even with CRC recomputed) must fail HMAC check
        let mut tampered = env;
        tampered[VmailEnvelopeHeader::SIZE + 3] ^= 0x01;
        let mut thdr = VmailEnvelopeHeader::empty();
        unsafe {
            core::ptr::copy_nonoverlapping(
                tampered.as_ptr(),
                (&mut thdr as *mut VmailEnvelopeHeader) as *mut u8,
                VmailEnvelopeHeader::SIZE,
            );
        }
        thdr.envelope_crc32 = compute_envelope_crc32(&thdr, &tampered[VmailEnvelopeHeader::SIZE..len]);
        unsafe {
            core::ptr::copy_nonoverlapping(
                (&thdr as *const VmailEnvelopeHeader) as *const u8,
                tampered.as_mut_ptr(),
                VmailEnvelopeHeader::SIZE,
            );
        }
        assert_eq!(
            open_local_envelope(&key, &tampered[..len], &mut s_out, &mut b_out).err(),
            Some(E_PERM)
        );

        // AAD tamper (changing sender in header even with CRC recomputed) must fail HMAC check
        let mut aad_tampered = env;
        aad_tampered[24] = b'z'; // inside sender field
        let mut ahdr = VmailEnvelopeHeader::empty();
        unsafe {
            core::ptr::copy_nonoverlapping(
                aad_tampered.as_ptr(),
                (&mut ahdr as *mut VmailEnvelopeHeader) as *mut u8,
                VmailEnvelopeHeader::SIZE,
            );
        }
        ahdr.envelope_crc32 =
            compute_envelope_crc32(&ahdr, &aad_tampered[VmailEnvelopeHeader::SIZE..len]);
        unsafe {
            core::ptr::copy_nonoverlapping(
                (&ahdr as *const VmailEnvelopeHeader) as *const u8,
                aad_tampered.as_mut_ptr(),
                VmailEnvelopeHeader::SIZE,
            );
        }
        assert_eq!(
            open_local_envelope(&key, &aad_tampered[..len], &mut s_out, &mut b_out).err(),
            Some(E_PERM)
        );
    }

    fn unhex32(h: &str) -> [u8; 32] {
        let hb = h.as_bytes();
        let mut out = [0u8; 32];
        let nib = |c: u8| -> u8 {
            match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                _ => panic!("bad hex"),
            }
        };
        for i in 0..32 {
            out[i] = (nib(hb[2 * i]) << 4) | nib(hb[2 * i + 1]);
        }
        out
    }

    #[test]
    fn pbkdf2_matches_rfc7914_and_python_reference() {
        assert_eq!(
            &pbkdf2_hmac_sha256_32(b"passwd", b"salt", 1),
            &unhex32("55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc")
        );
        assert_eq!(
            &derive_account_secret(b"hunter2 horse", b"alice", 2000),
            &unhex32("579500b6b1c49720dfc173a5fba5700388c6af5c3c827c9b31456b7dec19d150")
        );
        assert_eq!(
            &derive_seal_key(b"pass", b"alice", b"bob", 2000),
            &unhex32("fe0915ec4d2e42bb878ddd0b4ed22c814dfe56d500e8e0c071c910c098330c89")
        );
    }

    #[test]
    fn kdf_domain_separation_and_nonce_properties() {
        let a = derive_account_secret(b"pw", b"alice", 8);
        let b = derive_account_secret(b"pw", b"bob", 8);
        assert_ne!(a, b);
        let k_ab = derive_seal_key(b"pw", b"alice", b"bob", 8);
        let k_ba = derive_seal_key(b"pw", b"bob", b"alice", 8);
        assert_ne!(k_ab, k_ba);
        assert_ne!(k_ab, a);
        let n1 = derive_synthetic_nonce(&k_ab, b"e1", b"s", b"body");
        let n2 = derive_synthetic_nonce(&k_ab, b"e2", b"s", b"body");
        let n3 = derive_synthetic_nonce(&k_ab, b"e1", b"s", b"bodz");
        assert_ne!(n1, n2);
        assert_ne!(n1, n3);
        assert_eq!(n1, derive_synthetic_nonce(&k_ab, b"e1", b"s", b"body"));
    }

    #[test]
    fn hardening_primitives() {
        // id allocation wraps, skips used ids, never exceeds 9999, never aliases
        assert_eq!(next_free_msg_id(1, |_| false), Some(1));
        assert_eq!(next_free_msg_id(9999, |i| i == 9999), Some(1));
        assert_eq!(next_free_msg_id(10_000, |_| false), Some(1));
        assert_eq!(next_free_msg_id(0, |_| false), Some(1));
        assert_eq!(next_free_msg_id(5, |i| i < 8), Some(8));
        assert_eq!(next_free_msg_id(1, |_| true), None);
        // filename <-> id parse is strict
        assert_eq!(msg_id_from_filename(b"m_0001.vml"), Some(1));
        assert_eq!(msg_id_from_filename(b"m_9999.vml"), Some(9999));
        assert_eq!(msg_id_from_filename(b"m_0000.vml"), None);
        assert_eq!(msg_id_from_filename(b"m_00a1.vml"), None);
        assert_eq!(msg_id_from_filename(b"m_0001.vmx"), None);
        assert_eq!(msg_id_from_filename(b"m_00001.vml"), None);
        // backoff schedule
        assert_eq!(auth_backoff_ms(0), 0);
        assert_eq!(auth_backoff_ms(4), 0);
        assert_eq!(auth_backoff_ms(5), 1000);
        assert_eq!(auth_backoff_ms(6), 2000);
        assert_eq!(auth_backoff_ms(13), 256_000);
        assert_eq!(auth_backoff_ms(1000), 256_000.min(300_000));
        // private namespace predicate (regression: trailing-slash form used to bypass the ACL)
        assert!(vfs_path_is_vmail_private(b"/data/vmail"));
        assert!(vfs_path_is_vmail_private(b"/data/vmail/"));
        assert!(vfs_path_is_vmail_private(b"/data/vmail/boxes.bin"));
        assert!(vfs_path_is_vmail_private(b"/data/vmail//x"));
        assert!(!vfs_path_is_vmail_private(b"/data/vmailx"));
        assert!(!vfs_path_is_vmail_private(b"/data/vmai"));
        assert!(!vfs_path_is_vmail_private(b"/data"));
        assert!(!vfs_path_is_vmail_private(b"/data/notes.txt"));
    }

    // Deterministic xorshift64* fuzz driver (reproducible failures).
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545F4914F6CDD1D)
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % (n as u64)) as usize
        }
    }

    #[test]
    fn fuzz_open_never_panics_and_rejects_forged_envelopes() {
        let key = derive_seal_key(b"fuzz-passphrase", b"alice", b"bob", 4);
        let nonce = derive_synthetic_nonce(&key, b"n", b"subject", b"body text");
        let mut env = [0u8; VMAIL_MAX_ENVELOPE_LEN];
        let total = seal_local_envelope(&key, &nonce, b"alice", b"bob", b"subject", b"body text", &mut env)
            .unwrap();
        let mut s_out = [0u8; 64];
        let mut b_out = [0u8; 2048];
        assert!(open_local_envelope(&key, &env[..total], &mut s_out, &mut b_out).is_ok());

        // Offsets not covered by AEAD/MAC (svc may rewrite + repair CRC32).
        // conversation_id is CRC-bound but not AEAD AAD — same class as msg_id/ts.
        let off_msg_id = core::mem::offset_of!(VmailEnvelopeHeader, msg_id);
        let off_ts = core::mem::offset_of!(VmailEnvelopeHeader, timestamp_ms);
        let off_conv = core::mem::offset_of!(VmailEnvelopeHeader, conversation_id);
        let off_crc = core::mem::offset_of!(VmailEnvelopeHeader, envelope_crc32);
        let unauth = |i: usize| -> bool {
            (off_msg_id..off_msg_id + 4).contains(&i)
                || (off_ts..off_ts + 8).contains(&i)
                || (off_conv..off_conv + 4).contains(&i)
                || (off_crc..off_crc + 4).contains(&i)
        };

        let mut rng = Rng(0x00C0_FFEE_1234_5678);
        let mut accepted_forged = 0usize;
        for iter in 0..50_000usize {
            // (a) pure random garbage: must never panic, must never be accepted.
            let glen = rng.below(VMAIL_MAX_ENVELOPE_LEN + 64);
            let mut junk = [0u8; VMAIL_MAX_ENVELOPE_LEN + 64];
            for b in junk[..glen].iter_mut() {
                *b = rng.next() as u8;
            }
            assert!(open_local_envelope(&key, &junk[..glen], &mut s_out, &mut b_out).is_err());

            // (b) 1-3 random byte mutations of a valid envelope, optionally CRC-repaired
            //     (an attacker with storage access can always repair CRC32; only the HMAC stops them).
            let mut m = env;
            let flips = 1 + rng.below(3);
            for _ in 0..flips {
                let i = rng.below(total);
                let mask = 1u8 << rng.below(8);
                m[i] ^= mask;
            }
            // Net effect after possible self-cancelling flips: did any MAC-covered byte change?
            let touched_auth_field = (0..total).any(|i| m[i] != env[i] && !unauth(i));
            if iter % 2 == 0 {
                let mut hdr = VmailEnvelopeHeader::empty();
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        m.as_ptr(),
                        (&mut hdr as *mut VmailEnvelopeHeader) as *mut u8,
                        VmailEnvelopeHeader::SIZE,
                    );
                }
                hdr.envelope_crc32 = compute_envelope_crc32(&hdr, &m[VmailEnvelopeHeader::SIZE..total]);
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        (&hdr as *const VmailEnvelopeHeader) as *const u8,
                        m.as_mut_ptr(),
                        VmailEnvelopeHeader::SIZE,
                    );
                }
            }
            let _ = off_crc;
            let res = open_local_envelope(&key, &m[..total], &mut s_out, &mut b_out);
            if touched_auth_field && res.is_ok() {
                accepted_forged += 1;
            }
            // (c) truncations of a valid envelope never panic and never succeed.
            let cut = rng.below(total);
            assert!(open_local_envelope(&key, &env[..cut], &mut s_out, &mut b_out).is_err());
        }
        assert_eq!(accepted_forged, 0, "MAC-covered mutation was accepted");
    }

    #[test]
    fn header_sizes_match_abi() {
        assert_eq!(VmailEnvelopeHeader::SIZE, 136);
        assert_eq!(crate::VmailAuthPayload::SIZE, 64);
        assert_eq!(crate::VmailStatus::SIZE, 32);
        assert_eq!(crate::VmailPeerJobHeader::SIZE, 96);
        assert_eq!(crate::VmailPeerStats::SIZE, 28);
        assert_eq!(crate::VmailNetDaemonStatus::SIZE, 28);
    }

    #[test]
    fn peer_sni_and_queue_filename_validation() {
        assert!(valid_sni(b"vos-peer.local"));
        assert!(valid_sni(b"10.9.0.2"));
        assert!(!valid_sni(b""));
        assert!(!valid_sni(b"bad host!"));
        assert!(!valid_sni(b"bad\nline"));
        assert!(!valid_sni(&[b'a'; 65]));

        assert_eq!(queue_id_from_filename(b"q_0001.vmq"), Some(1));
        assert_eq!(queue_id_from_filename(b"q_9999.vmq"), Some(9999));
        assert_eq!(queue_id_from_filename(b"q_0000.vmq"), None);
        assert_eq!(queue_id_from_filename(b"m_0001.vml"), None);
        assert_eq!(queue_id_from_filename(b"q_001.vmq"), None);
    }

    #[test]
    fn tls_peer_flag_roundtrip_sealed_envelope() {
        let key = derive_seal_key(b"peer-passphrase-123", b"vm1_alice", b"vm2_bob", 32);
        let nonce = [0x42u8; 16];
        let mut out = [0u8; 512];
        let total = seal_local_envelope_with_flags(
            &key,
            &nonce,
            b"vm1_alice",
            b"vm2_bob",
            b"TLS Subject",
            b"TLS Peer Payload",
            crate::VMAIL_FLAG_SEALED | crate::VMAIL_FLAG_TLS_PEER,
            &mut out,
        )
        .unwrap();
        let mut subj = [0u8; 64];
        let mut body = [0u8; 256];
        let (hdr, sl, bl) = open_local_envelope(&key, &out[..total], &mut subj, &mut body).unwrap();
        assert_eq!(hdr.flags, crate::VMAIL_FLAG_SEALED | crate::VMAIL_FLAG_TLS_PEER);
        assert_eq!(&subj[..sl], b"TLS Subject");
        assert_eq!(&body[..bl], b"TLS Peer Payload");
    }

    #[test]
    fn maxima_meta_mac_blocks_crc_style_conversation_forge() {
        let seal = derive_seal_key(b"meta-mac-pass", b"alice", b"bob", 32);
        let mk = derive_meta_mac_key(&seal);
        let msg_id = 42u32;
        let flags = 0u32;
        let conv = 7u32;
        let tag = vmail_meta_mac(&mk, msg_id, flags, conv);
        assert!(vmail_meta_mac_verify(&mk, msg_id, flags, conv, &tag));
        // Storage adversary rewrites conversation_id / folder bits (CRC would be repaired in svc).
        let forged_flags = crate::vmail_folder_set(flags, crate::VMAIL_FOLDER_TRASH);
        let forged_conv = 99u32;
        assert!(!vmail_meta_mac_verify(&mk, msg_id, forged_flags, forged_conv, &tag));
        assert!(!vmail_meta_mac_verify(&mk, msg_id, flags, forged_conv, &tag));
    }

    #[test]
    fn fides_persist_tx_stable_and_not_uptime() {
        let dig = sha256(b"sealed-env");
        let nonce = [7u8; 16];
        let a = vmail_persist_tx_id(2, 9, 42, &nonce, &dig, b"alice", b"bob", 0);
        let b = vmail_persist_tx_id(2, 9, 42, &nonce, &dig, b"alice", b"bob", 0);
        assert_eq!(a, b);
        assert_ne!(a, 0);
        let c = vmail_persist_tx_id(2, 10, 42, &nonce, &dig, b"alice", b"bob", 0);
        assert_ne!(a, c);
        // Same plaintext digest but different nonce ⇒ distinct tx (no false merge).
        let nonce2 = [8u8; 16];
        let d = vmail_persist_tx_id(2, 9, 42, &nonce2, &dig, b"alice", b"bob", 0);
        assert_ne!(a, d);
        let mut sender = [0u8; VMAIL_MAX_ID_LEN];
        let mut recipient = [0u8; VMAIL_MAX_ID_LEN];
        sender[..5].copy_from_slice(b"alice");
        recipient[..3].copy_from_slice(b"bob");
        let node_secret = sha256(b"node-receipt-secret-test");
        let rkey = derive_receipt_mac_key(&node_secret);
        let grade = crate::VMAIL_DURABILITY_D3_FLUSH_COMMIT;
        let mac = vmail_receipt_mac(&rkey, 2, 1, 9, a, &dig, &sender, &recipient, grade);
        assert!(vmail_receipt_mac_verify(
            &rkey, 2, 1, 9, a, &dig, &sender, &recipient, grade, &mac
        ));
        assert!(!vmail_receipt_mac_verify(
            &rkey, 2, 1, 9, a ^ 1, &dig, &sender, &recipient, grade, &mac
        ));
        // Grade swap must invalidate MAC (no silent D3 upgrade).
        assert!(!vmail_receipt_mac_verify(
            &rkey,
            2,
            1,
            9,
            a,
            &dig,
            &sender,
            &recipient,
            crate::VMAIL_DURABILITY_D4_FAULT_RECOVERED,
            &mac
        ));
        // Digest must not work as the MAC key material.
        let bad_key = derive_receipt_mac_key(&dig);
        assert!(!vmail_receipt_mac_verify(
            &bad_key, 2, 1, 9, a, &dig, &sender, &recipient, grade, &mac
        ));
    }
}
