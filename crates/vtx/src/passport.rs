//! VTX Mercatus — V-Agent Passport (`#![no_std]` core).
//!
//! Combines:
//! - Base identity anchor (V-ID `agent_id` + public key fingerprint)
//! - VTX hiring contract, resource budget, and service authorization scope
//! - V-Federation cross-node trust metadata & key epoch
//!
//! Security invariants:
//! - Passports NEVER carry plaintext API keys, bearer tokens, or raw secrets.
//! - Short-lived per-meeting/task credentials with explicit expiry, scope, permissions,
//!   and monotonic nonce replay protection.
//! - Revoking a meeting passport invalidates meeting access immediately while keeping
//!   the Bot's long-term base identity intact.
//! - Zero floating-point arithmetic (`f32`/`f64` strictly forbidden).

use veltrix_abi::vmail_crypto::{ct_eq_32, hmac_sha256, Sha256};

use crate::VtxError;

pub const PASSPORT_DOMAIN: &[u8] = b"VTX-AGENT-PASSPORT-v1\0";
pub const MAX_PASSPORTS: usize = 32;
pub const MAX_REVOKED_PASSPORTS: usize = 64;
pub const MAX_SEEN_NONCES: usize = 64;

/// Scoped permission bits granted inside a temporary V-Agent Passport.
pub const PPERM_MEETING_JOIN: u32 = 1 << 0;
pub const PPERM_MEETING_SPEAK: u32 = 1 << 1;
pub const PPERM_TASK_EXECUTE: u32 = 1 << 2;
pub const PPERM_PLUGIN_TOOLS: u32 = 1 << 3;
pub const PPERM_BUDGET_DEBIT: u32 = 1 << 4;
pub const PPERM_CROSS_NODE_FED: u32 = 1 << 5;
/// Explicitly forbidden for Market Bots — checked by anti-escalation guards.
pub const PPERM_FORBIDDEN_AURUM_PRIVATE: u32 = 1 << 30;
pub const PPERM_FORBIDDEN_HIRE_OTHER_BOT: u32 = 1 << 31;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VAgentPassport {
    pub in_use: bool,
    pub passport_id: u64,
    pub agent_id_len: u8,
    pub agent_id: [u8; 24],
    pub vendor_id_len: u8,
    pub vendor_id: [u8; 24],
    pub hirer_id_len: u8,
    pub hirer_id: [u8; 24],
    pub meeting_id_len: u8,
    pub meeting_id: [u8; 24],
    pub contract_id: u64,
    pub budget_id: u64,
    pub capabilities: u64,
    pub permissions: u32,
    pub plugin_scope: u32,
    pub issued_ms: u64,
    pub expires_ms: u64,
    pub nonce: u64,
    pub key_epoch: u32,
    pub pubkey_fingerprint: [u8; 32],
    pub signature: [u8; 32],
}

impl VAgentPassport {
    pub const fn empty() -> Self {
        Self {
            in_use: false,
            passport_id: 0,
            agent_id_len: 0,
            agent_id: [0; 24],
            vendor_id_len: 0,
            vendor_id: [0; 24],
            hirer_id_len: 0,
            hirer_id: [0; 24],
            meeting_id_len: 0,
            meeting_id: [0; 24],
            contract_id: 0,
            budget_id: 0,
            capabilities: 0,
            permissions: 0,
            plugin_scope: 0,
            issued_ms: 0,
            expires_ms: 0,
            nonce: 0,
            key_epoch: 0,
            pubkey_fingerprint: [0; 32],
            signature: [0; 32],
        }
    }

    pub fn agent_id_bytes(&self) -> &[u8] {
        &self.agent_id[..(self.agent_id_len as usize).min(24)]
    }

    pub fn meeting_id_bytes(&self) -> &[u8] {
        &self.meeting_id[..(self.meeting_id_len as usize).min(24)]
    }

    pub fn canonical_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(PASSPORT_DOMAIN);
        h.update(&self.passport_id.to_le_bytes());
        h.update(&[self.agent_id_len]);
        h.update(self.agent_id_bytes());
        h.update(&[self.vendor_id_len]);
        h.update(&self.vendor_id[..(self.vendor_id_len as usize).min(24)]);
        h.update(&[self.hirer_id_len]);
        h.update(&self.hirer_id[..(self.hirer_id_len as usize).min(24)]);
        h.update(&[self.meeting_id_len]);
        h.update(self.meeting_id_bytes());
        h.update(&self.contract_id.to_le_bytes());
        h.update(&self.budget_id.to_le_bytes());
        h.update(&self.capabilities.to_le_bytes());
        h.update(&self.permissions.to_le_bytes());
        h.update(&self.plugin_scope.to_le_bytes());
        h.update(&self.issued_ms.to_le_bytes());
        h.update(&self.expires_ms.to_le_bytes());
        h.update(&self.nonce.to_le_bytes());
        h.update(&self.key_epoch.to_le_bytes());
        h.update(&self.pubkey_fingerprint);
        h.finalize()
    }
}

/// Reject any field that appears to embed raw API keys or bearer secrets.
pub fn contains_forbidden_secret_marker(b: &[u8]) -> bool {
    const PATTERNS: &[&[u8]] = &[
        b"sk-",
        b"SK-",
        b"api_key",
        b"API_KEY",
        b"bearer ",
        b"Bearer ",
        b"xoxb-",
        b"ghp_",
        b"AIza",
    ];
    for pat in PATTERNS {
        if pat.len() <= b.len() {
            let mut i = 0;
            while i + pat.len() <= b.len() {
                if &b[i..i + pat.len()] == *pat {
                    return true;
                }
                i += 1;
            }
        }
    }
    false
}

fn copy_id24(src: &[u8], dst: &mut [u8; 24]) -> Result<u8, VtxError> {
    if src.is_empty() || src.len() > 24 || contains_forbidden_secret_marker(src) {
        return Err(VtxError::InvalidInput);
    }
    for &c in src {
        if c < 0x21 || c > 0x7E {
            return Err(VtxError::InvalidInput);
        }
    }
    dst.fill(0);
    dst[..src.len()].copy_from_slice(src);
    Ok(src.len() as u8)
}

#[derive(Clone)]
pub struct PassportRegistry {
    pub signing_key: [u8; 32],
    pub key_epoch: u32,
    pub next_passport_id: u64,
    pub next_nonce: u64,
    pub passports: [VAgentPassport; MAX_PASSPORTS],
    pub revoked_ids: [u64; MAX_REVOKED_PASSPORTS],
    pub revoked_count: usize,
    pub seen_nonces: [u64; MAX_SEEN_NONCES],
    pub seen_nonce_cursor: usize,
}

impl PassportRegistry {
    pub const fn new(signing_key: [u8; 32]) -> Self {
        Self {
            signing_key,
            key_epoch: 1,
            next_passport_id: 1,
            next_nonce: 1,
            passports: [VAgentPassport::empty(); MAX_PASSPORTS],
            revoked_ids: [0; MAX_REVOKED_PASSPORTS],
            revoked_count: 0,
            seen_nonces: [0; MAX_SEEN_NONCES],
            seen_nonce_cursor: 0,
        }
    }

    pub fn is_revoked(&self, passport_id: u64) -> bool {
        let mut i = 0;
        while i < self.revoked_count {
            if self.revoked_ids[i] == passport_id {
                return true;
            }
            i += 1;
        }
        false
    }

    fn has_seen_nonce(&self, nonce: u64) -> bool {
        if nonce == 0 {
            return false;
        }
        for &n in &self.seen_nonces {
            if n == nonce {
                return true;
            }
        }
        false
    }

    fn record_nonce(&mut self, nonce: u64) {
        self.seen_nonces[self.seen_nonce_cursor % MAX_SEEN_NONCES] = nonce;
        self.seen_nonce_cursor = self.seen_nonce_cursor.wrapping_add(1);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn issue_passport(
        &mut self,
        agent_id: &[u8],
        vendor_id: &[u8],
        hirer_id: &[u8],
        meeting_id: &[u8],
        contract_id: u64,
        budget_id: u64,
        capabilities: u64,
        permissions: u32,
        plugin_scope: u32,
        pubkey_fingerprint: [u8; 32],
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<VAgentPassport, VtxError> {
        if ttl_ms == 0 || contract_id == 0 {
            return Err(VtxError::InvalidInput);
        }
        // Hard block forbidden privileges at issuance time.
        if (permissions & (PPERM_FORBIDDEN_AURUM_PRIVATE | PPERM_FORBIDDEN_HIRE_OTHER_BOT)) != 0 {
            return Err(VtxError::PrivilegeEscalation);
        }
        let expires_ms = now_ms
            .checked_add(ttl_ms)
            .ok_or(VtxError::ArithmeticOverflow)?;

        let slot = self
            .passports
            .iter()
            .position(|p| !p.in_use)
            .or_else(|| {
                // Reclaim an already-revoked or expired slot.
                self.passports
                    .iter()
                    .position(|p| self.is_revoked(p.passport_id) || p.expires_ms <= now_ms)
            })
            .ok_or(VtxError::CapacityExceeded)?;

        let mut p = VAgentPassport::empty();
        p.in_use = true;
        p.passport_id = self.next_passport_id;
        p.agent_id_len = copy_id24(agent_id, &mut p.agent_id)?;
        p.vendor_id_len = copy_id24(vendor_id, &mut p.vendor_id)?;
        p.hirer_id_len = copy_id24(hirer_id, &mut p.hirer_id)?;
        p.meeting_id_len = copy_id24(meeting_id, &mut p.meeting_id)?;
        p.contract_id = contract_id;
        p.budget_id = budget_id;
        p.capabilities = capabilities;
        p.permissions = permissions;
        p.plugin_scope = plugin_scope;
        p.issued_ms = now_ms;
        p.expires_ms = expires_ms;
        p.nonce = self.next_nonce;
        p.key_epoch = self.key_epoch;
        p.pubkey_fingerprint = pubkey_fingerprint;

        let digest = p.canonical_digest();
        p.signature = hmac_sha256(&self.signing_key, &digest);

        self.next_passport_id = self
            .next_passport_id
            .checked_add(1)
            .ok_or(VtxError::ArithmeticOverflow)?;
        self.next_nonce = self
            .next_nonce
            .checked_add(1)
            .ok_or(VtxError::ArithmeticOverflow)?;
        self.passports[slot] = p;
        Ok(p)
    }

    pub fn get_passport(&self, passport_id: u64) -> Option<&VAgentPassport> {
        self.passports
            .iter()
            .find(|p| p.in_use && p.passport_id == passport_id)
    }

    /// Verify passport signature, epoch, expiry, revocation, meeting scope, permissions,
    /// and optionally consume the replay nonce for one-shot challenges.
    pub fn verify_passport(
        &mut self,
        passport: &VAgentPassport,
        now_ms: u64,
        expected_meeting_id: Option<&[u8]>,
        required_perm: u32,
        enforce_one_time_nonce: bool,
    ) -> Result<(), VtxError> {
        if !passport.in_use || passport.passport_id == 0 {
            return Err(VtxError::PassportInvalid);
        }
        if self.is_revoked(passport.passport_id) {
            return Err(VtxError::PassportRevoked);
        }
        if passport.key_epoch != self.key_epoch {
            return Err(VtxError::PassportInvalid);
        }
        if now_ms >= passport.expires_ms {
            return Err(VtxError::PassportInvalid);
        }
        if (passport.permissions & (PPERM_FORBIDDEN_AURUM_PRIVATE | PPERM_FORBIDDEN_HIRE_OTHER_BOT))
            != 0
        {
            return Err(VtxError::PrivilegeEscalation);
        }
        if (passport.permissions & required_perm) != required_perm {
            return Err(VtxError::Unauthorized);
        }
        if let Some(mid) = expected_meeting_id {
            if passport.meeting_id_bytes() != mid {
                return Err(VtxError::Unauthorized);
            }
        }
        let digest = passport.canonical_digest();
        let expected_sig = hmac_sha256(&self.signing_key, &digest);
        if !ct_eq_32(&passport.signature, &expected_sig) {
            return Err(VtxError::PassportInvalid);
        }
        if enforce_one_time_nonce {
            if self.has_seen_nonce(passport.nonce) {
                return Err(VtxError::PassportInvalid);
            }
            self.record_nonce(passport.nonce);
        }
        Ok(())
    }

    /// Revoke a single temporary passport without deleting the Bot's base identity.
    pub fn revoke_passport(&mut self, passport_id: u64) -> Result<(), VtxError> {
        if passport_id == 0 {
            return Err(VtxError::InvalidInput);
        }
        if !self.is_revoked(passport_id) {
            if self.revoked_count < MAX_REVOKED_PASSPORTS {
                self.revoked_ids[self.revoked_count] = passport_id;
                self.revoked_count += 1;
            } else {
                let idx = (passport_id as usize) % MAX_REVOKED_PASSPORTS;
                self.revoked_ids[idx] = passport_id;
            }
        }
        Ok(())
    }

    /// Revoke all meeting-scoped passports when a meeting ends (base Bot identities remain intact).
    pub fn revoke_meeting_passports(&mut self, meeting_id: &[u8]) -> u32 {
        let mut ids = [0u64; MAX_PASSPORTS];
        let mut n = 0usize;
        for p in &self.passports {
            if p.in_use && p.meeting_id_bytes() == meeting_id && !self.is_revoked(p.passport_id) {
                ids[n] = p.passport_id;
                n += 1;
            }
        }
        let mut revoked = 0u32;
        for id in &ids[..n] {
            if self.revoke_passport(*id).is_ok() {
                revoked = revoked.saturating_add(1);
            }
        }
        revoked
    }

    /// Rotate signing key and increment key epoch (immediately invalidates prior-epoch passports).
    pub fn rotate_key(&mut self, new_key: [u8; 32]) -> Result<u32, VtxError> {
        if new_key == [0u8; 32] {
            return Err(VtxError::InvalidInput);
        }
        self.signing_key = new_key;
        self.key_epoch = self
            .key_epoch
            .checked_add(1)
            .ok_or(VtxError::ArithmeticOverflow)?;
        Ok(self.key_epoch)
    }

    pub fn active_count(&self, now_ms: u64) -> u32 {
        let mut c = 0u32;
        for p in &self.passports {
            if p.in_use && !self.is_revoked(p.passport_id) && p.expires_ms > now_ms {
                c = c.saturating_add(1);
            }
        }
        c
    }
}
