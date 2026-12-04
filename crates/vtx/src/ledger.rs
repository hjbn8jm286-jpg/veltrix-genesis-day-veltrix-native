//! Pure `#![no_std]` integer double-entry quota ledger & hash-chained audit engine.
//! Zero floating-point operations anywhere in this module.

use veltrix_abi::vmail_crypto::{ct_eq_32, Sha256};
use veltrix_abi::{
    VTX_ASSET_FLAG_ISOLATED_TEST, VTX_ASSET_FLAG_REAL_FUNDS, VTX_ASSET_FLAG_THIRD_PARTY_SUB,
    VTX_MAX_CODE_LEN, VTX_MAX_SYMBOL_LEN, VTX_MAX_UNIT_LEN, VTX_ROLE_AUDITOR,
    VTX_ROLE_ISSUER_ADMIN, VTX_ROLE_STANDARD, VTX_ROLE_SUSPENDED,
};

use crate::{
    derive_auth_verifier, derive_identity_fingerprint, hash_idem_key, validate_account_code,
    validate_auth_token, validate_idem_key, validate_isolated_test_asset, validate_unit_name,
    VtxError, BUCKET_AVAILABLE, BUCKET_FROZEN, BUCKET_SYSTEM_CONTRA, PERMS_AUDITOR,
    PERMS_ISSUER_ADMIN, PERMS_STANDARD, PERM_BURN, PERM_CONSUME, PERM_CREATE_PRIV_ACCOUNT,
    PERM_FREEZE_ANY, PERM_FREEZE_SELF, PERM_MINT, PERM_REGISTER_ASSET, PERM_TRANSFER,
    SYS_BURNED_ACCOUNT_ID, SYS_CONSUMED_ACCOUNT_ID, SYS_ISSUANCE_ACCOUNT_ID,
    VTX_LIVE_MARKET_ENABLED,
};

pub const MAX_ACCOUNTS: usize = 32;
pub const MAX_ASSETS: usize = 8;
pub const MAX_WALLETS: usize = 128;
pub const MAX_IDEMPOTENCY: usize = 256;
pub const MAX_JOURNAL: usize = 512;
pub const MAX_AUDIT: usize = 512;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountRole {
    IssuerAdmin = VTX_ROLE_ISSUER_ADMIN,
    Standard = VTX_ROLE_STANDARD,
    Auditor = VTX_ROLE_AUDITOR,
    Suspended = VTX_ROLE_SUSPENDED,
}

impl AccountRole {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            VTX_ROLE_ISSUER_ADMIN => Some(Self::IssuerAdmin),
            VTX_ROLE_STANDARD => Some(Self::Standard),
            VTX_ROLE_AUDITOR => Some(Self::Auditor),
            VTX_ROLE_SUSPENDED => Some(Self::Suspended),
            _ => None,
        }
    }

    pub const fn default_perms(self) -> u32 {
        match self {
            Self::IssuerAdmin => PERMS_ISSUER_ADMIN,
            Self::Standard => PERMS_STANDARD,
            Self::Auditor => PERMS_AUDITOR,
            Self::Suspended => 0,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IssuerAdmin => "issuer_admin",
            Self::Standard => "standard",
            Self::Auditor => "auditor",
            Self::Suspended => "suspended",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Account {
    pub used: bool,
    pub account_id: u64,
    pub code_len: u8,
    pub code: [u8; VTX_MAX_CODE_LEN],
    pub role: AccountRole,
    pub permissions: u32,
    pub active: bool,
    pub created_ms: u64,
    pub auth_verifier: [u8; 32],
    pub identity_fingerprint: [u8; 32],
}

impl Account {
    pub const fn empty() -> Self {
        Self {
            used: false,
            account_id: 0,
            code_len: 0,
            code: [0; VTX_MAX_CODE_LEN],
            role: AccountRole::Standard,
            permissions: 0,
            active: false,
            created_ms: 0,
            auth_verifier: [0; 32],
            identity_fingerprint: [0; 32],
        }
    }

    pub fn code_bytes(&self) -> &[u8] {
        &self.code[..(self.code_len as usize).min(VTX_MAX_CODE_LEN)]
    }

    pub fn code_str(&self) -> &str {
        core::str::from_utf8(self.code_bytes()).unwrap_or("")
    }
}

#[derive(Clone, Copy, Debug)]
pub struct AssetDef {
    pub used: bool,
    pub asset_id: u32,
    pub symbol_len: u8,
    pub symbol: [u8; VTX_MAX_SYMBOL_LEN],
    pub unit_len: u8,
    pub unit: [u8; VTX_MAX_UNIT_LEN],
    pub flags: u32,
    pub active: bool,
    pub max_supply: u64, // 0 = uncapped (up to u64::MAX)
    pub total_minted: u64,
    pub total_burned: u64,
    pub total_consumed: u64,
    pub circulating_supply: u64,
    pub created_ms: u64,
}

impl AssetDef {
    pub const fn empty() -> Self {
        Self {
            used: false,
            asset_id: 0,
            symbol_len: 0,
            symbol: [0; VTX_MAX_SYMBOL_LEN],
            unit_len: 0,
            unit: [0; VTX_MAX_UNIT_LEN],
            flags: 0,
            active: false,
            max_supply: 0,
            total_minted: 0,
            total_burned: 0,
            total_consumed: 0,
            circulating_supply: 0,
            created_ms: 0,
        }
    }

    pub fn symbol_bytes(&self) -> &[u8] {
        &self.symbol[..(self.symbol_len as usize).min(VTX_MAX_SYMBOL_LEN)]
    }

    pub fn symbol_str(&self) -> &str {
        core::str::from_utf8(self.symbol_bytes()).unwrap_or("")
    }

    pub fn unit_bytes(&self) -> &[u8] {
        &self.unit[..(self.unit_len as usize).min(VTX_MAX_UNIT_LEN)]
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Wallet {
    pub used: bool,
    pub account_id: u64,
    pub asset_id: u32,
    pub available: u64,
    pub frozen: u64,
}

impl Wallet {
    pub const fn empty() -> Self {
        Self {
            used: false,
            account_id: 0,
            asset_id: 0,
            available: 0,
            frozen: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WalletSnapshot {
    pub account_id: u64,
    pub asset_id: u32,
    pub available: u64,
    pub frozen: u64,
    pub total: u64,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxKind {
    Mint = 1,
    Transfer = 2,
    Freeze = 3,
    Unfreeze = 4,
    Consume = 5,
    Burn = 6,
}

impl TxKind {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Mint),
            2 => Some(Self::Transfer),
            3 => Some(Self::Freeze),
            4 => Some(Self::Unfreeze),
            5 => Some(Self::Consume),
            6 => Some(Self::Burn),
            _ => None,
        }
    }
}

/// Atomic double-entry journal transaction.
/// Invariant: `debit_amount == credit_amount == amount` and `amount > 0`.
#[derive(Clone, Copy, Debug)]
pub struct JournalTx {
    pub tx_id: u64,
    pub kind: TxKind,
    pub asset_id: u32,
    pub debit_account_id: u64,
    pub debit_bucket: u8,
    pub credit_account_id: u64,
    pub credit_bucket: u8,
    pub debit_amount: u64,
    pub credit_amount: u64,
    pub actor_account_id: u64,
    pub timestamp_ms: u64,
}

impl JournalTx {
    pub const fn empty() -> Self {
        Self {
            tx_id: 0,
            kind: TxKind::Mint,
            asset_id: 0,
            debit_account_id: 0,
            debit_bucket: 0,
            credit_account_id: 0,
            credit_bucket: 0,
            debit_amount: 0,
            credit_amount: 0,
            actor_account_id: 0,
            timestamp_ms: 0,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct IdempotencyEntry {
    pub used: bool,
    pub actor_account_id: u64,
    pub kind: TxKind,
    pub key_hash: [u8; 32],
    pub request_digest: [u8; 32],
    pub tx_id: u64,
    pub audit_seq: u64,
}

impl IdempotencyEntry {
    pub const fn empty() -> Self {
        Self {
            used: false,
            actor_account_id: 0,
            kind: TxKind::Mint,
            key_hash: [0; 32],
            request_digest: [0; 32],
            tx_id: 0,
            audit_seq: 0,
        }
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditOp {
    GenesisBootstrap = 1,
    CreateAccount = 2,
    RegisterAsset = 3,
    Mint = 4,
    Transfer = 5,
    Freeze = 6,
    Unfreeze = 7,
    Consume = 8,
    Burn = 9,
}

impl AuditOp {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::GenesisBootstrap),
            2 => Some(Self::CreateAccount),
            3 => Some(Self::RegisterAsset),
            4 => Some(Self::Mint),
            5 => Some(Self::Transfer),
            6 => Some(Self::Freeze),
            7 => Some(Self::Unfreeze),
            8 => Some(Self::Consume),
            9 => Some(Self::Burn),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GenesisBootstrap => "genesis",
            Self::CreateAccount => "create_account",
            Self::RegisterAsset => "register_asset",
            Self::Mint => "mint",
            Self::Transfer => "transfer",
            Self::Freeze => "freeze",
            Self::Unfreeze => "unfreeze",
            Self::Consume => "consume",
            Self::Burn => "burn",
        }
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditOutcome {
    Committed = 1,
    Denied = 2,
}

impl AuditOutcome {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Committed),
            2 => Some(Self::Denied),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Committed => "COMMITTED",
            Self::Denied => "DENIED",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct AuditRecord {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub op: AuditOp,
    pub outcome: AuditOutcome,
    pub actor_account_id: u64,
    pub from_account_id: u64,
    pub to_account_id: u64,
    pub asset_id: u32,
    pub amount: u64,
    pub tx_id: u64,
    pub idem_prefix: [u8; 16],
    pub prev_hash: [u8; 32],
    pub record_hash: [u8; 32],
}

impl AuditRecord {
    pub const fn empty() -> Self {
        Self {
            seq: 0,
            timestamp_ms: 0,
            op: AuditOp::GenesisBootstrap,
            outcome: AuditOutcome::Committed,
            actor_account_id: 0,
            from_account_id: 0,
            to_account_id: 0,
            asset_id: 0,
            amount: 0,
            tx_id: 0,
            idem_prefix: [0; 16],
            prev_hash: [0; 32],
            record_hash: [0; 32],
        }
    }

    pub fn compute_hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"VTX-AUDIT-v1\0");
        h.update(&self.seq.to_le_bytes());
        h.update(&self.timestamp_ms.to_le_bytes());
        h.update(&[self.op as u8, self.outcome as u8]);
        h.update(&self.actor_account_id.to_le_bytes());
        h.update(&self.from_account_id.to_le_bytes());
        h.update(&self.to_account_id.to_le_bytes());
        h.update(&self.asset_id.to_le_bytes());
        h.update(&self.amount.to_le_bytes());
        h.update(&self.tx_id.to_le_bytes());
        h.update(&self.idem_prefix);
        h.update(&self.prev_hash);
        h.finalize()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxReceipt {
    pub tx_id: u64,
    pub audit_seq: u64,
    pub replayed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConservationReport {
    pub assets_checked: u32,
    pub wallets_checked: u32,
    pub journal_txs_checked: u32,
    pub journal_reconciled: bool,
    pub total_circulating_all_assets: u128,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditVerifyReport {
    pub records_verified: u64,
    pub tail_hash: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LedgerStatus {
    pub bootstrapped: bool,
    pub account_count: u32,
    pub asset_count: u32,
    pub wallet_count: u32,
    pub tx_count: u64,
    pub audit_seq: u64,
    pub isolated_test_only: bool,
    pub live_market_enabled: bool,
}

pub struct VtxLedger {
    pub bootstrapped: bool,
    pub next_account_id: u64,
    pub next_asset_id: u32,
    pub next_tx_id: u64,
    pub accounts: [Account; MAX_ACCOUNTS],
    pub assets: [AssetDef; MAX_ASSETS],
    pub wallets: [Wallet; MAX_WALLETS],
    pub idempotency: [IdempotencyEntry; MAX_IDEMPOTENCY],
    pub idem_write_cursor: usize,
    pub journal: [JournalTx; MAX_JOURNAL],
    pub journal_count: usize,
    pub journal_truncated: bool,
    pub audit: [AuditRecord; MAX_AUDIT],
    pub audit_count: usize,
    pub last_audit_seq: u64,
    pub last_audit_hash: [u8; 32],
}

impl VtxLedger {
    pub const fn new_const() -> Self {
        Self {
            bootstrapped: false,
            next_account_id: 1,
            next_asset_id: 1,
            next_tx_id: 1,
            accounts: [Account::empty(); MAX_ACCOUNTS],
            assets: [AssetDef::empty(); MAX_ASSETS],
            wallets: [Wallet::empty(); MAX_WALLETS],
            idempotency: [IdempotencyEntry::empty(); MAX_IDEMPOTENCY],
            idem_write_cursor: 0,
            journal: [JournalTx::empty(); MAX_JOURNAL],
            journal_count: 0,
            journal_truncated: false,
            audit: [AuditRecord::empty(); MAX_AUDIT],
            audit_count: 0,
            last_audit_seq: 0,
            last_audit_hash: [0; 32],
        }
    }

    /// Reset all state in place without placing a large temporary on the call stack.
    pub fn reset_in_place(&mut self) {
        self.bootstrapped = false;
        self.next_account_id = 1;
        self.next_asset_id = 1;
        self.next_tx_id = 1;
        for a in self.accounts.iter_mut() {
            *a = Account::empty();
        }
        for a in self.assets.iter_mut() {
            *a = AssetDef::empty();
        }
        for w in self.wallets.iter_mut() {
            *w = Wallet::empty();
        }
        for e in self.idempotency.iter_mut() {
            *e = IdempotencyEntry::empty();
        }
        self.idem_write_cursor = 0;
        for j in self.journal.iter_mut() {
            *j = JournalTx::empty();
        }
        self.journal_count = 0;
        self.journal_truncated = false;
        for r in self.audit.iter_mut() {
            *r = AuditRecord::empty();
        }
        self.audit_count = 0;
        self.last_audit_seq = 0;
        self.last_audit_hash = [0; 32];
    }

    pub fn status(&self) -> LedgerStatus {
        let mut acct_n = 0u32;
        for a in self.accounts.iter() {
            if a.used {
                acct_n += 1;
            }
        }
        let mut asset_n = 0u32;
        for a in self.assets.iter() {
            if a.used {
                asset_n += 1;
            }
        }
        let mut wallet_n = 0u32;
        for w in self.wallets.iter() {
            if w.used {
                wallet_n += 1;
            }
        }
        LedgerStatus {
            bootstrapped: self.bootstrapped,
            account_count: acct_n,
            asset_count: asset_n,
            wallet_count: wallet_n,
            tx_count: self.next_tx_id.saturating_sub(1),
            audit_seq: self.last_audit_seq,
            isolated_test_only: true,
            live_market_enabled: VTX_LIVE_MARKET_ENABLED,
        }
    }

    /// Bootstrap the isolated genesis ledger with the root `IssuerAdmin` account.
    pub fn bootstrap_genesis(
        &mut self,
        issuer_code: &[u8],
        issuer_token: &[u8],
        now_ms: u64,
    ) -> Result<u64, VtxError> {
        if !validate_account_code(issuer_code) || !validate_auth_token(issuer_token) {
            return Err(VtxError::InvalidInput);
        }
        let verifier = derive_auth_verifier(issuer_code, issuer_token);
        self.bootstrap_genesis_with_verifier(issuer_code, verifier, now_ms)
    }

    /// Bootstrap with a pre-derived cryptographic verifier (used by WAL recovery; avoids raw tokens on disk).
    pub fn bootstrap_genesis_with_verifier(
        &mut self,
        issuer_code: &[u8],
        verifier: [u8; 32],
        now_ms: u64,
    ) -> Result<u64, VtxError> {
        if self.bootstrapped {
            return Err(VtxError::AlreadyExists);
        }
        if !validate_account_code(issuer_code) {
            return Err(VtxError::InvalidInput);
        }
        let id = self.next_account_id;
        let fp = derive_identity_fingerprint(id, issuer_code, &verifier, now_ms);
        let mut acct = Account::empty();
        acct.used = true;
        acct.account_id = id;
        acct.code_len = issuer_code.len() as u8;
        acct.code[..issuer_code.len()].copy_from_slice(issuer_code);
        acct.role = AccountRole::IssuerAdmin;
        acct.permissions = AccountRole::IssuerAdmin.default_perms();
        acct.active = true;
        acct.created_ms = now_ms;
        acct.auth_verifier = verifier;
        acct.identity_fingerprint = fp;

        self.accounts[0] = acct;
        self.next_account_id = id.checked_add(1).ok_or(VtxError::ArithmeticOverflow)?;
        self.bootstrapped = true;

        self.append_audit(
            now_ms,
            AuditOp::GenesisBootstrap,
            AuditOutcome::Committed,
            id,
            0,
            id,
            0,
            0,
            0,
            &[0u8; 16],
        )?;
        Ok(id)
    }

    pub fn authenticate(&self, code: &[u8], token: &[u8]) -> Result<Account, VtxError> {
        if !validate_account_code(code) || !validate_auth_token(token) {
            return Err(VtxError::Unauthorized);
        }
        let idx = self.find_account_idx_by_code(code).ok_or(VtxError::Unauthorized)?;
        let acct = self.accounts[idx];
        if !acct.active || acct.role == AccountRole::Suspended {
            return Err(VtxError::AccountSuspended);
        }
        let cand = derive_auth_verifier(code, token);
        if !ct_eq_32(&acct.auth_verifier, &cand) {
            return Err(VtxError::Unauthorized);
        }
        Ok(acct)
    }

    pub fn find_account_by_id(&self, id: u64) -> Option<Account> {
        for a in self.accounts.iter() {
            if a.used && a.account_id == id {
                return Some(*a);
            }
        }
        None
    }

    pub fn find_account_by_code(&self, code: &[u8]) -> Option<Account> {
        self.find_account_idx_by_code(code).map(|i| self.accounts[i])
    }

    fn find_account_idx_by_code(&self, code: &[u8]) -> Option<usize> {
        for (i, a) in self.accounts.iter().enumerate() {
            if a.used && a.code_bytes() == code {
                return Some(i);
            }
        }
        None
    }

    fn find_account_idx_by_id(&self, id: u64) -> Option<usize> {
        for (i, a) in self.accounts.iter().enumerate() {
            if a.used && a.account_id == id {
                return Some(i);
            }
        }
        None
    }

    pub fn find_asset_by_symbol(&self, sym: &[u8]) -> Option<AssetDef> {
        for a in self.assets.iter() {
            if a.used && a.symbol_bytes() == sym {
                return Some(*a);
            }
        }
        None
    }

    pub fn find_asset_by_id(&self, id: u32) -> Option<AssetDef> {
        self.find_asset_idx_by_id(id).map(|i| self.assets[i])
    }

    fn find_asset_idx_by_id(&self, id: u32) -> Option<usize> {
        for (i, a) in self.assets.iter().enumerate() {
            if a.used && a.asset_id == id {
                return Some(i);
            }
        }
        None
    }

    fn find_wallet_idx(&self, account_id: u64, asset_id: u32) -> Option<usize> {
        for (i, w) in self.wallets.iter().enumerate() {
            if w.used && w.account_id == account_id && w.asset_id == asset_id {
                return Some(i);
            }
        }
        None
    }

    fn find_free_wallet_slot(&self) -> Option<usize> {
        for (i, w) in self.wallets.iter().enumerate() {
            if !w.used {
                return Some(i);
            }
        }
        None
    }

    fn ensure_wallet_idx(&mut self, account_id: u64, asset_id: u32) -> Result<usize, VtxError> {
        if let Some(idx) = self.find_wallet_idx(account_id, asset_id) {
            return Ok(idx);
        }
        let slot = self.find_free_wallet_slot().ok_or(VtxError::CapacityExceeded)?;
        self.wallets[slot] = Wallet {
            used: true,
            account_id,
            asset_id,
            available: 0,
            frozen: 0,
        };
        Ok(slot)
    }

    /// Create an account with unique identity & role-scoped permissions.
    /// Only an `IssuerAdmin` (`PERM_CREATE_PRIV_ACCOUNT`) can create privileged roles
    /// (`IssuerAdmin` / `Auditor`). Standard accounts never receive `PERM_MINT` or
    /// `PERM_REGISTER_ASSET`.
    pub fn create_account(
        &mut self,
        actor_id: u64,
        code: &[u8],
        role: AccountRole,
        token: &[u8],
        now_ms: u64,
    ) -> Result<Account, VtxError> {
        if !validate_account_code(code) || !validate_auth_token(token) {
            return Err(VtxError::InvalidInput);
        }
        let verifier = derive_auth_verifier(code, token);
        self.create_account_with_verifier(actor_id, code, role, verifier, now_ms)
    }

    pub fn create_account_with_verifier(
        &mut self,
        actor_id: u64,
        code: &[u8],
        role: AccountRole,
        verifier: [u8; 32],
        now_ms: u64,
    ) -> Result<Account, VtxError> {
        if !self.bootstrapped {
            return Err(VtxError::InvalidInput);
        }
        if !validate_account_code(code) {
            return Err(VtxError::InvalidInput);
        }
        if role == AccountRole::Suspended {
            return Err(VtxError::InvalidInput);
        }

        let actor = self.find_account_by_id(actor_id).ok_or(VtxError::Unauthorized)?;
        if !actor.active || actor.role == AccountRole::Suspended {
            return Err(VtxError::AccountSuspended);
        }

        // Only IssuerAdmin can create accounts (prevents unauthenticated Sybil spam and privilege escalation).
        if (actor.permissions & PERM_CREATE_PRIV_ACCOUNT) == 0 {
            let _ = self.append_audit(
                now_ms,
                AuditOp::CreateAccount,
                AuditOutcome::Denied,
                actor_id,
                0,
                0,
                0,
                0,
                0,
                &[0u8; 16],
            );
            return Err(VtxError::Unauthorized);
        }

        if self.find_account_idx_by_code(code).is_some() {
            return Err(VtxError::AlreadyExists);
        }
        let slot = self
            .accounts
            .iter()
            .position(|a| !a.used)
            .ok_or(VtxError::CapacityExceeded)?;
        if self.audit_count >= MAX_AUDIT {
            return Err(VtxError::CapacityExceeded);
        }

        let id = self.next_account_id;
        let next_id = id.checked_add(1).ok_or(VtxError::ArithmeticOverflow)?;
        let fp = derive_identity_fingerprint(id, code, &verifier, now_ms);

        let mut acct = Account::empty();
        acct.used = true;
        acct.account_id = id;
        acct.code_len = code.len() as u8;
        acct.code[..code.len()].copy_from_slice(code);
        acct.role = role;
        acct.permissions = role.default_perms();
        acct.active = true;
        acct.created_ms = now_ms;
        acct.auth_verifier = verifier;
        acct.identity_fingerprint = fp;

        self.accounts[slot] = acct;
        self.next_account_id = next_id;

        self.append_audit(
            now_ms,
            AuditOp::CreateAccount,
            AuditOutcome::Committed,
            actor_id,
            0,
            id,
            0,
            0,
            0,
            &[0u8; 16],
        )?;
        Ok(acct)
    }

    /// Register an isolated test quota asset type.
    /// Strictly rejects non-admin callers, real funds, and unauthorized third-party subscription assets.
    pub fn register_asset(
        &mut self,
        actor_id: u64,
        symbol: &[u8],
        unit_name: &[u8],
        max_supply: u64,
        flags: u32,
        now_ms: u64,
    ) -> Result<AssetDef, VtxError> {
        if !self.bootstrapped {
            return Err(VtxError::InvalidInput);
        }
        let actor = self.find_account_by_id(actor_id).ok_or(VtxError::Unauthorized)?;
        if !actor.active || actor.role == AccountRole::Suspended {
            return Err(VtxError::AccountSuspended);
        }
        if (actor.permissions & PERM_REGISTER_ASSET) == 0 {
            let _ = self.append_audit(
                now_ms,
                AuditOp::RegisterAsset,
                AuditOutcome::Denied,
                actor_id,
                0,
                0,
                0,
                max_supply,
                0,
                &[0u8; 16],
            );
            return Err(VtxError::Unauthorized);
        }
        if !validate_unit_name(unit_name) {
            return Err(VtxError::InvalidInput);
        }
        if let Err(e) = validate_isolated_test_asset(symbol, flags) {
            let _ = self.append_audit(
                now_ms,
                AuditOp::RegisterAsset,
                AuditOutcome::Denied,
                actor_id,
                0,
                0,
                0,
                max_supply,
                0,
                &[0u8; 16],
            );
            return Err(e);
        }
        if self.find_asset_by_symbol(symbol).is_some() {
            return Err(VtxError::AlreadyExists);
        }
        let slot = self
            .assets
            .iter()
            .position(|a| !a.used)
            .ok_or(VtxError::CapacityExceeded)?;
        if self.audit_count >= MAX_AUDIT {
            return Err(VtxError::CapacityExceeded);
        }

        let aid = self.next_asset_id;
        let next_aid = aid.checked_add(1).ok_or(VtxError::ArithmeticOverflow)?;
        let mut asset = AssetDef::empty();
        asset.used = true;
        asset.asset_id = aid;
        asset.symbol_len = symbol.len() as u8;
        asset.symbol[..symbol.len()].copy_from_slice(symbol);
        asset.unit_len = unit_name.len() as u8;
        asset.unit[..unit_name.len()].copy_from_slice(unit_name);
        asset.flags = flags;
        asset.active = true;
        asset.max_supply = max_supply;
        asset.created_ms = now_ms;

        self.assets[slot] = asset;
        self.next_asset_id = next_aid;

        self.append_audit(
            now_ms,
            AuditOp::RegisterAsset,
            AuditOutcome::Committed,
            actor_id,
            0,
            0,
            aid,
            max_supply,
            0,
            &[0u8; 16],
        )?;
        Ok(asset)
    }

    pub fn balance(&self, account_id: u64, asset_id: u32) -> Result<WalletSnapshot, VtxError> {
        if self.find_account_idx_by_id(account_id).is_none() {
            return Err(VtxError::NotFound);
        }
        if self.find_asset_idx_by_id(asset_id).is_none() {
            return Err(VtxError::NotFound);
        }
        match self.find_wallet_idx(account_id, asset_id) {
            Some(idx) => {
                let w = self.wallets[idx];
                let total = w
                    .available
                    .checked_add(w.frozen)
                    .ok_or(VtxError::ArithmeticOverflow)?;
                Ok(WalletSnapshot {
                    account_id,
                    asset_id,
                    available: w.available,
                    frozen: w.frozen,
                    total,
                })
            }
            None => Ok(WalletSnapshot {
                account_id,
                asset_id,
                available: 0,
                frozen: 0,
                total: 0,
            }),
        }
    }

    fn compute_request_digest(
        kind: TxKind,
        actor_id: u64,
        from_id: u64,
        to_id: u64,
        asset_id: u32,
        amount: u64,
    ) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"VTX-REQ-v1\0");
        h.update(&[kind as u8]);
        h.update(&actor_id.to_le_bytes());
        h.update(&from_id.to_le_bytes());
        h.update(&to_id.to_le_bytes());
        h.update(&asset_id.to_le_bytes());
        h.update(&amount.to_le_bytes());
        h.finalize()
    }

    fn check_idempotency(
        &self,
        actor_id: u64,
        kind: TxKind,
        key_hash: &[u8; 32],
        req_digest: &[u8; 32],
    ) -> Result<Option<TxReceipt>, VtxError> {
        for e in self.idempotency.iter() {
            if e.used
                && e.actor_account_id == actor_id
                && e.kind == kind
                && ct_eq_32(&e.key_hash, key_hash)
            {
                if ct_eq_32(&e.request_digest, req_digest) {
                    return Ok(Some(TxReceipt {
                        tx_id: e.tx_id,
                        audit_seq: e.audit_seq,
                        replayed: true,
                    }));
                } else {
                    return Err(VtxError::IdempotencyConflict);
                }
            }
        }
        Ok(None)
    }

    fn record_idempotency(
        &mut self,
        actor_id: u64,
        kind: TxKind,
        key_hash: [u8; 32],
        request_digest: [u8; 32],
        tx_id: u64,
        audit_seq: u64,
    ) {
        let slot = self.idem_write_cursor % MAX_IDEMPOTENCY;
        self.idempotency[slot] = IdempotencyEntry {
            used: true,
            actor_account_id: actor_id,
            kind,
            key_hash,
            request_digest,
            tx_id,
            audit_seq,
        };
        self.idem_write_cursor = self.idem_write_cursor.wrapping_add(1);
    }

    fn append_journal(&mut self, tx: JournalTx) {
        if self.journal_count < MAX_JOURNAL {
            self.journal[self.journal_count] = tx;
            self.journal_count += 1;
        } else {
            self.journal_truncated = true;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn append_audit(
        &mut self,
        timestamp_ms: u64,
        op: AuditOp,
        outcome: AuditOutcome,
        actor_account_id: u64,
        from_account_id: u64,
        to_account_id: u64,
        asset_id: u32,
        amount: u64,
        tx_id: u64,
        idem_prefix: &[u8; 16],
    ) -> Result<u64, VtxError> {
        if self.audit_count >= MAX_AUDIT {
            return Err(VtxError::CapacityExceeded);
        }
        let seq = self
            .last_audit_seq
            .checked_add(1)
            .ok_or(VtxError::ArithmeticOverflow)?;
        let mut rec = AuditRecord {
            seq,
            timestamp_ms,
            op,
            outcome,
            actor_account_id,
            from_account_id,
            to_account_id,
            asset_id,
            amount,
            tx_id,
            idem_prefix: *idem_prefix,
            prev_hash: self.last_audit_hash,
            record_hash: [0; 32],
        };
        rec.record_hash = rec.compute_hash();
        self.audit[self.audit_count] = rec;
        self.audit_count += 1;
        self.last_audit_seq = seq;
        self.last_audit_hash = rec.record_hash;
        Ok(seq)
    }

    /// Issue (mint) integer test quotas to a target account.
    /// Strictly requires `PERM_MINT` (`IssuerAdmin`). Unauthorized attempts are denied & audited.
    pub fn mint(
        &mut self,
        actor_id: u64,
        to_account_id: u64,
        asset_id: u32,
        amount: u64,
        idem_key: &[u8],
        now_ms: u64,
    ) -> Result<TxReceipt, VtxError> {
        if amount == 0 || !validate_idem_key(idem_key) {
            return Err(VtxError::InvalidInput);
        }
        let key_hash = hash_idem_key(idem_key);
        let mut idem_prefix = [0u8; 16];
        idem_prefix.copy_from_slice(&key_hash[..16]);

        let actor = self.find_account_by_id(actor_id).ok_or(VtxError::Unauthorized)?;
        if !actor.active || actor.role == AccountRole::Suspended {
            return Err(VtxError::AccountSuspended);
        }
        if (actor.permissions & PERM_MINT) == 0 {
            let _ = self.append_audit(
                now_ms,
                AuditOp::Mint,
                AuditOutcome::Denied,
                actor_id,
                SYS_ISSUANCE_ACCOUNT_ID,
                to_account_id,
                asset_id,
                amount,
                0,
                &idem_prefix,
            );
            return Err(VtxError::Unauthorized);
        }

        let req_digest = Self::compute_request_digest(
            TxKind::Mint,
            actor_id,
            SYS_ISSUANCE_ACCOUNT_ID,
            to_account_id,
            asset_id,
            amount,
        );
        if let Some(receipt) =
            self.check_idempotency(actor_id, TxKind::Mint, &key_hash, &req_digest)?
        {
            return Ok(receipt);
        }

        let target = self.find_account_by_id(to_account_id).ok_or(VtxError::NotFound)?;
        if !target.active || target.role == AccountRole::Suspended {
            return Err(VtxError::AccountSuspended);
        }
        let asset_idx = self.find_asset_idx_by_id(asset_id).ok_or(VtxError::NotFound)?;
        let asset = self.assets[asset_idx];
        if !asset.active || (asset.flags & VTX_ASSET_FLAG_ISOLATED_TEST) == 0 {
            return Err(VtxError::ForbiddenAsset);
        }
        if self.audit_count >= MAX_AUDIT {
            return Err(VtxError::CapacityExceeded);
        }

        // Pre-validate all arithmetic BEFORE any mutation (atomic check)
        let new_minted = asset
            .total_minted
            .checked_add(amount)
            .ok_or(VtxError::ArithmeticOverflow)?;
        if asset.max_supply > 0 && new_minted > asset.max_supply {
            return Err(VtxError::SupplyCapExceeded);
        }
        let new_circ = asset
            .circulating_supply
            .checked_add(amount)
            .ok_or(VtxError::ArithmeticOverflow)?;
        let existing_w = self.find_wallet_idx(to_account_id, asset_id);
        let cur_avail = existing_w.map(|i| self.wallets[i].available).unwrap_or(0);
        let cur_frozen = existing_w.map(|i| self.wallets[i].frozen).unwrap_or(0);
        let new_avail = cur_avail
            .checked_add(amount)
            .ok_or(VtxError::ArithmeticOverflow)?;
        let _ = new_avail
            .checked_add(cur_frozen)
            .ok_or(VtxError::ArithmeticOverflow)?;
        let tx_id = self.next_tx_id;
        let next_tx = tx_id.checked_add(1).ok_or(VtxError::ArithmeticOverflow)?;

        // Commit phase (cannot fail after wallet slot check)
        let w_idx = self.ensure_wallet_idx(to_account_id, asset_id)?;
        self.wallets[w_idx].available = new_avail;
        self.assets[asset_idx].total_minted = new_minted;
        self.assets[asset_idx].circulating_supply = new_circ;
        self.next_tx_id = next_tx;

        self.append_journal(JournalTx {
            tx_id,
            kind: TxKind::Mint,
            asset_id,
            debit_account_id: SYS_ISSUANCE_ACCOUNT_ID,
            debit_bucket: BUCKET_SYSTEM_CONTRA,
            credit_account_id: to_account_id,
            credit_bucket: BUCKET_AVAILABLE,
            debit_amount: amount,
            credit_amount: amount,
            actor_account_id: actor_id,
            timestamp_ms: now_ms,
        });

        let audit_seq = self.append_audit(
            now_ms,
            AuditOp::Mint,
            AuditOutcome::Committed,
            actor_id,
            SYS_ISSUANCE_ACCOUNT_ID,
            to_account_id,
            asset_id,
            amount,
            tx_id,
            &idem_prefix,
        )?;
        self.record_idempotency(actor_id, TxKind::Mint, key_hash, req_digest, tx_id, audit_seq);
        Ok(TxReceipt {
            tx_id,
            audit_seq,
            replayed: false,
        })
    }

    /// Atomic integer transfer between two distinct accounts (available balance only).
    #[allow(clippy::too_many_arguments)]
    pub fn transfer(
        &mut self,
        actor_id: u64,
        from_account_id: u64,
        to_account_id: u64,
        asset_id: u32,
        amount: u64,
        idem_key: &[u8],
        now_ms: u64,
    ) -> Result<TxReceipt, VtxError> {
        if amount == 0 || from_account_id == to_account_id || !validate_idem_key(idem_key) {
            return Err(VtxError::InvalidInput);
        }
        let key_hash = hash_idem_key(idem_key);
        let mut idem_prefix = [0u8; 16];
        idem_prefix.copy_from_slice(&key_hash[..16]);

        let actor = self.find_account_by_id(actor_id).ok_or(VtxError::Unauthorized)?;
        if !actor.active || actor.role == AccountRole::Suspended {
            return Err(VtxError::AccountSuspended);
        }
        if actor_id != from_account_id || (actor.permissions & PERM_TRANSFER) == 0 {
            let _ = self.append_audit(
                now_ms,
                AuditOp::Transfer,
                AuditOutcome::Denied,
                actor_id,
                from_account_id,
                to_account_id,
                asset_id,
                amount,
                0,
                &idem_prefix,
            );
            return Err(VtxError::Unauthorized);
        }

        let req_digest = Self::compute_request_digest(
            TxKind::Transfer,
            actor_id,
            from_account_id,
            to_account_id,
            asset_id,
            amount,
        );
        if let Some(receipt) =
            self.check_idempotency(actor_id, TxKind::Transfer, &key_hash, &req_digest)?
        {
            return Ok(receipt);
        }

        let to_acct = self.find_account_by_id(to_account_id).ok_or(VtxError::NotFound)?;
        if !to_acct.active || to_acct.role == AccountRole::Suspended {
            return Err(VtxError::AccountSuspended);
        }
        let asset_idx = self.find_asset_idx_by_id(asset_id).ok_or(VtxError::NotFound)?;
        if !self.assets[asset_idx].active {
            return Err(VtxError::InvalidInput);
        }
        if self.audit_count >= MAX_AUDIT {
            return Err(VtxError::CapacityExceeded);
        }

        let from_w = self
            .find_wallet_idx(from_account_id, asset_id)
            .ok_or(VtxError::InsufficientBalance)?;
        let new_from_avail = self.wallets[from_w]
            .available
            .checked_sub(amount)
            .ok_or(VtxError::InsufficientBalance)?;

        let existing_to = self.find_wallet_idx(to_account_id, asset_id);
        let to_cur_avail = existing_to.map(|i| self.wallets[i].available).unwrap_or(0);
        let to_cur_frozen = existing_to.map(|i| self.wallets[i].frozen).unwrap_or(0);
        let new_to_avail = to_cur_avail
            .checked_add(amount)
            .ok_or(VtxError::ArithmeticOverflow)?;
        let _ = new_to_avail
            .checked_add(to_cur_frozen)
            .ok_or(VtxError::ArithmeticOverflow)?;
        let tx_id = self.next_tx_id;
        let next_tx = tx_id.checked_add(1).ok_or(VtxError::ArithmeticOverflow)?;

        // Ensure recipient wallet slot exists BEFORE mutating sender!
        let to_w = self.ensure_wallet_idx(to_account_id, asset_id)?;

        // Atomic commit
        self.wallets[from_w].available = new_from_avail;
        self.wallets[to_w].available = new_to_avail;
        self.next_tx_id = next_tx;

        self.append_journal(JournalTx {
            tx_id,
            kind: TxKind::Transfer,
            asset_id,
            debit_account_id: from_account_id,
            debit_bucket: BUCKET_AVAILABLE,
            credit_account_id: to_account_id,
            credit_bucket: BUCKET_AVAILABLE,
            debit_amount: amount,
            credit_amount: amount,
            actor_account_id: actor_id,
            timestamp_ms: now_ms,
        });

        let audit_seq = self.append_audit(
            now_ms,
            AuditOp::Transfer,
            AuditOutcome::Committed,
            actor_id,
            from_account_id,
            to_account_id,
            asset_id,
            amount,
            tx_id,
            &idem_prefix,
        )?;
        self.record_idempotency(
            actor_id,
            TxKind::Transfer,
            key_hash,
            req_digest,
            tx_id,
            audit_seq,
        );
        Ok(TxReceipt {
            tx_id,
            audit_seq,
            replayed: false,
        })
    }

    /// Freeze `amount` from `available` to `frozen` (owner self-freeze or `IssuerAdmin`).
    pub fn freeze(
        &mut self,
        actor_id: u64,
        account_id: u64,
        asset_id: u32,
        amount: u64,
        idem_key: &[u8],
        now_ms: u64,
    ) -> Result<TxReceipt, VtxError> {
        if amount == 0 || !validate_idem_key(idem_key) {
            return Err(VtxError::InvalidInput);
        }
        let key_hash = hash_idem_key(idem_key);
        let mut idem_prefix = [0u8; 16];
        idem_prefix.copy_from_slice(&key_hash[..16]);

        let actor = self.find_account_by_id(actor_id).ok_or(VtxError::Unauthorized)?;
        if !actor.active || actor.role == AccountRole::Suspended {
            return Err(VtxError::AccountSuspended);
        }
        let allowed = (actor_id == account_id && (actor.permissions & PERM_FREEZE_SELF) != 0)
            || (actor.permissions & PERM_FREEZE_ANY) != 0;
        if !allowed {
            let _ = self.append_audit(
                now_ms,
                AuditOp::Freeze,
                AuditOutcome::Denied,
                actor_id,
                account_id,
                account_id,
                asset_id,
                amount,
                0,
                &idem_prefix,
            );
            return Err(VtxError::Unauthorized);
        }

        let req_digest = Self::compute_request_digest(
            TxKind::Freeze,
            actor_id,
            account_id,
            account_id,
            asset_id,
            amount,
        );
        if let Some(receipt) =
            self.check_idempotency(actor_id, TxKind::Freeze, &key_hash, &req_digest)?
        {
            return Ok(receipt);
        }

        if self.find_account_idx_by_id(account_id).is_none()
            || self.find_asset_idx_by_id(asset_id).is_none()
        {
            return Err(VtxError::NotFound);
        }
        if self.audit_count >= MAX_AUDIT {
            return Err(VtxError::CapacityExceeded);
        }

        let w_idx = self
            .find_wallet_idx(account_id, asset_id)
            .ok_or(VtxError::InsufficientBalance)?;
        let new_avail = self.wallets[w_idx]
            .available
            .checked_sub(amount)
            .ok_or(VtxError::InsufficientBalance)?;
        let new_frozen = self.wallets[w_idx]
            .frozen
            .checked_add(amount)
            .ok_or(VtxError::ArithmeticOverflow)?;
        let tx_id = self.next_tx_id;
        let next_tx = tx_id.checked_add(1).ok_or(VtxError::ArithmeticOverflow)?;

        self.wallets[w_idx].available = new_avail;
        self.wallets[w_idx].frozen = new_frozen;
        self.next_tx_id = next_tx;

        self.append_journal(JournalTx {
            tx_id,
            kind: TxKind::Freeze,
            asset_id,
            debit_account_id: account_id,
            debit_bucket: BUCKET_AVAILABLE,
            credit_account_id: account_id,
            credit_bucket: BUCKET_FROZEN,
            debit_amount: amount,
            credit_amount: amount,
            actor_account_id: actor_id,
            timestamp_ms: now_ms,
        });

        let audit_seq = self.append_audit(
            now_ms,
            AuditOp::Freeze,
            AuditOutcome::Committed,
            actor_id,
            account_id,
            account_id,
            asset_id,
            amount,
            tx_id,
            &idem_prefix,
        )?;
        self.record_idempotency(
            actor_id,
            TxKind::Freeze,
            key_hash,
            req_digest,
            tx_id,
            audit_seq,
        );
        Ok(TxReceipt {
            tx_id,
            audit_seq,
            replayed: false,
        })
    }

    /// Unfreeze `amount` from `frozen` back to `available`.
    pub fn unfreeze(
        &mut self,
        actor_id: u64,
        account_id: u64,
        asset_id: u32,
        amount: u64,
        idem_key: &[u8],
        now_ms: u64,
    ) -> Result<TxReceipt, VtxError> {
        if amount == 0 || !validate_idem_key(idem_key) {
            return Err(VtxError::InvalidInput);
        }
        let key_hash = hash_idem_key(idem_key);
        let mut idem_prefix = [0u8; 16];
        idem_prefix.copy_from_slice(&key_hash[..16]);

        let actor = self.find_account_by_id(actor_id).ok_or(VtxError::Unauthorized)?;
        if !actor.active || actor.role == AccountRole::Suspended {
            return Err(VtxError::AccountSuspended);
        }
        let allowed = (actor_id == account_id && (actor.permissions & PERM_FREEZE_SELF) != 0)
            || (actor.permissions & PERM_FREEZE_ANY) != 0;
        if !allowed {
            let _ = self.append_audit(
                now_ms,
                AuditOp::Unfreeze,
                AuditOutcome::Denied,
                actor_id,
                account_id,
                account_id,
                asset_id,
                amount,
                0,
                &idem_prefix,
            );
            return Err(VtxError::Unauthorized);
        }

        let req_digest = Self::compute_request_digest(
            TxKind::Unfreeze,
            actor_id,
            account_id,
            account_id,
            asset_id,
            amount,
        );
        if let Some(receipt) =
            self.check_idempotency(actor_id, TxKind::Unfreeze, &key_hash, &req_digest)?
        {
            return Ok(receipt);
        }

        if self.find_account_idx_by_id(account_id).is_none()
            || self.find_asset_idx_by_id(asset_id).is_none()
        {
            return Err(VtxError::NotFound);
        }
        if self.audit_count >= MAX_AUDIT {
            return Err(VtxError::CapacityExceeded);
        }

        let w_idx = self
            .find_wallet_idx(account_id, asset_id)
            .ok_or(VtxError::InsufficientBalance)?;
        let new_frozen = self.wallets[w_idx]
            .frozen
            .checked_sub(amount)
            .ok_or(VtxError::InsufficientBalance)?;
        let new_avail = self.wallets[w_idx]
            .available
            .checked_add(amount)
            .ok_or(VtxError::ArithmeticOverflow)?;
        let tx_id = self.next_tx_id;
        let next_tx = tx_id.checked_add(1).ok_or(VtxError::ArithmeticOverflow)?;

        self.wallets[w_idx].frozen = new_frozen;
        self.wallets[w_idx].available = new_avail;
        self.next_tx_id = next_tx;

        self.append_journal(JournalTx {
            tx_id,
            kind: TxKind::Unfreeze,
            asset_id,
            debit_account_id: account_id,
            debit_bucket: BUCKET_FROZEN,
            credit_account_id: account_id,
            credit_bucket: BUCKET_AVAILABLE,
            debit_amount: amount,
            credit_amount: amount,
            actor_account_id: actor_id,
            timestamp_ms: now_ms,
        });

        let audit_seq = self.append_audit(
            now_ms,
            AuditOp::Unfreeze,
            AuditOutcome::Committed,
            actor_id,
            account_id,
            account_id,
            asset_id,
            amount,
            tx_id,
            &idem_prefix,
        )?;
        self.record_idempotency(
            actor_id,
            TxKind::Unfreeze,
            key_hash,
            req_digest,
            tx_id,
            audit_seq,
        );
        Ok(TxReceipt {
            tx_id,
            audit_seq,
            replayed: false,
        })
    }

    /// Settle consumption of available quotas (credits `SYS_CONSUMED_ACCOUNT_ID`).
    pub fn consume(
        &mut self,
        actor_id: u64,
        account_id: u64,
        asset_id: u32,
        amount: u64,
        idem_key: &[u8],
        now_ms: u64,
    ) -> Result<TxReceipt, VtxError> {
        self.retire_quota(
            TxKind::Consume,
            AuditOp::Consume,
            PERM_CONSUME,
            SYS_CONSUMED_ACCOUNT_ID,
            actor_id,
            account_id,
            asset_id,
            amount,
            idem_key,
            now_ms,
        )
    }

    /// Permanently burn available quotas (credits `SYS_BURNED_ACCOUNT_ID`).
    pub fn burn(
        &mut self,
        actor_id: u64,
        account_id: u64,
        asset_id: u32,
        amount: u64,
        idem_key: &[u8],
        now_ms: u64,
    ) -> Result<TxReceipt, VtxError> {
        self.retire_quota(
            TxKind::Burn,
            AuditOp::Burn,
            PERM_BURN,
            SYS_BURNED_ACCOUNT_ID,
            actor_id,
            account_id,
            asset_id,
            amount,
            idem_key,
            now_ms,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn retire_quota(
        &mut self,
        kind: TxKind,
        audit_op: AuditOp,
        required_perm: u32,
        contra_account: u64,
        actor_id: u64,
        account_id: u64,
        asset_id: u32,
        amount: u64,
        idem_key: &[u8],
        now_ms: u64,
    ) -> Result<TxReceipt, VtxError> {
        if amount == 0 || !validate_idem_key(idem_key) {
            return Err(VtxError::InvalidInput);
        }
        let key_hash = hash_idem_key(idem_key);
        let mut idem_prefix = [0u8; 16];
        idem_prefix.copy_from_slice(&key_hash[..16]);

        let actor = self.find_account_by_id(actor_id).ok_or(VtxError::Unauthorized)?;
        if !actor.active || actor.role == AccountRole::Suspended {
            return Err(VtxError::AccountSuspended);
        }
        if actor_id != account_id || (actor.permissions & required_perm) == 0 {
            let _ = self.append_audit(
                now_ms,
                audit_op,
                AuditOutcome::Denied,
                actor_id,
                account_id,
                contra_account,
                asset_id,
                amount,
                0,
                &idem_prefix,
            );
            return Err(VtxError::Unauthorized);
        }

        let req_digest = Self::compute_request_digest(
            kind,
            actor_id,
            account_id,
            contra_account,
            asset_id,
            amount,
        );
        if let Some(receipt) = self.check_idempotency(actor_id, kind, &key_hash, &req_digest)? {
            return Ok(receipt);
        }

        let asset_idx = self.find_asset_idx_by_id(asset_id).ok_or(VtxError::NotFound)?;
        if !self.assets[asset_idx].active {
            return Err(VtxError::InvalidInput);
        }
        if self.audit_count >= MAX_AUDIT {
            return Err(VtxError::CapacityExceeded);
        }

        let w_idx = self
            .find_wallet_idx(account_id, asset_id)
            .ok_or(VtxError::InsufficientBalance)?;
        let new_avail = self.wallets[w_idx]
            .available
            .checked_sub(amount)
            .ok_or(VtxError::InsufficientBalance)?;
        let new_circ = self.assets[asset_idx]
            .circulating_supply
            .checked_sub(amount)
            .ok_or(VtxError::ConservationViolation)?;
        let new_sink = match kind {
            TxKind::Consume => self.assets[asset_idx]
                .total_consumed
                .checked_add(amount)
                .ok_or(VtxError::ArithmeticOverflow)?,
            TxKind::Burn => self.assets[asset_idx]
                .total_burned
                .checked_add(amount)
                .ok_or(VtxError::ArithmeticOverflow)?,
            _ => return Err(VtxError::InvalidInput),
        };
        let tx_id = self.next_tx_id;
        let next_tx = tx_id.checked_add(1).ok_or(VtxError::ArithmeticOverflow)?;

        self.wallets[w_idx].available = new_avail;
        self.assets[asset_idx].circulating_supply = new_circ;
        match kind {
            TxKind::Consume => self.assets[asset_idx].total_consumed = new_sink,
            TxKind::Burn => self.assets[asset_idx].total_burned = new_sink,
            _ => {}
        }
        self.next_tx_id = next_tx;

        self.append_journal(JournalTx {
            tx_id,
            kind,
            asset_id,
            debit_account_id: account_id,
            debit_bucket: BUCKET_AVAILABLE,
            credit_account_id: contra_account,
            credit_bucket: BUCKET_SYSTEM_CONTRA,
            debit_amount: amount,
            credit_amount: amount,
            actor_account_id: actor_id,
            timestamp_ms: now_ms,
        });

        let audit_seq = self.append_audit(
            now_ms,
            audit_op,
            AuditOutcome::Committed,
            actor_id,
            account_id,
            contra_account,
            asset_id,
            amount,
            tx_id,
            &idem_prefix,
        )?;
        self.record_idempotency(actor_id, kind, key_hash, req_digest, tx_id, audit_seq);
        Ok(TxReceipt {
            tx_id,
            audit_seq,
            replayed: false,
        })
    }

    /// Algebraically verify integer conservation across all assets, wallets, and double-entry postings.
    pub fn verify_conservation(&self) -> Result<ConservationReport, VtxError> {
        let mut assets_checked = 0u32;
        let mut wallets_checked = 0u32;
        let mut total_circ_all = 0u128;

        for a in self.assets.iter() {
            if !a.used {
                continue;
            }
            if (a.flags & VTX_ASSET_FLAG_ISOLATED_TEST) == 0
                || (a.flags & (VTX_ASSET_FLAG_REAL_FUNDS | VTX_ASSET_FLAG_THIRD_PARTY_SUB)) != 0
            {
                return Err(VtxError::ForbiddenAsset);
            }
            if a.max_supply > 0 && a.total_minted > a.max_supply {
                return Err(VtxError::ConservationViolation);
            }
            let sum_parts = (a.circulating_supply as u128)
                .checked_add(a.total_consumed as u128)
                .and_then(|v| v.checked_add(a.total_burned as u128))
                .ok_or(VtxError::ArithmeticOverflow)?;
            if sum_parts != (a.total_minted as u128) {
                return Err(VtxError::ConservationViolation);
            }

            let mut wallet_sum = 0u128;
            for w in self.wallets.iter() {
                if w.used && w.asset_id == a.asset_id {
                    wallets_checked += 1;
                    let wt = (w.available as u128)
                        .checked_add(w.frozen as u128)
                        .ok_or(VtxError::ArithmeticOverflow)?;
                    wallet_sum = wallet_sum
                        .checked_add(wt)
                        .ok_or(VtxError::ArithmeticOverflow)?;
                }
            }
            if wallet_sum != (a.circulating_supply as u128) {
                return Err(VtxError::ConservationViolation);
            }
            total_circ_all = total_circ_all
                .checked_add(wallet_sum)
                .ok_or(VtxError::ArithmeticOverflow)?;
            assets_checked += 1;
        }

        // Verify double-entry symmetry on every recorded journal transaction
        let mut journal_txs_checked = 0u32;
        for i in 0..self.journal_count {
            let tx = self.journal[i];
            if tx.debit_amount == 0 || tx.debit_amount != tx.credit_amount {
                return Err(VtxError::ConservationViolation);
            }
            journal_txs_checked += 1;
        }

        // When journal is complete (not truncated), reconcile EVERY wallet bucket directly from postings!
        let mut reconciled = false;
        if !self.journal_truncated {
            for w in self.wallets.iter() {
                if !w.used {
                    continue;
                }
                let mut net_avail: i128 = 0;
                let mut net_frozen: i128 = 0;
                for i in 0..self.journal_count {
                    let tx = self.journal[i];
                    if tx.asset_id != w.asset_id {
                        continue;
                    }
                    let amt = tx.debit_amount as i128;
                    if tx.debit_account_id == w.account_id {
                        if tx.debit_bucket == BUCKET_AVAILABLE {
                            net_avail -= amt;
                        } else if tx.debit_bucket == BUCKET_FROZEN {
                            net_frozen -= amt;
                        }
                    }
                    if tx.credit_account_id == w.account_id {
                        if tx.credit_bucket == BUCKET_AVAILABLE {
                            net_avail += amt;
                        } else if tx.credit_bucket == BUCKET_FROZEN {
                            net_frozen += amt;
                        }
                    }
                }
                if net_avail != (w.available as i128) || net_frozen != (w.frozen as i128) {
                    return Err(VtxError::ConservationViolation);
                }
            }
            reconciled = true;
        }

        Ok(ConservationReport {
            assets_checked,
            wallets_checked,
            journal_txs_checked,
            journal_reconciled: reconciled,
            total_circulating_all_assets: total_circ_all,
        })
    }

    /// Recompute and verify the entire SHA-256 hash-chained immutable audit trail.
    pub fn verify_audit_chain(&self) -> Result<AuditVerifyReport, VtxError> {
        let mut expected_prev = [0u8; 32];
        for i in 0..self.audit_count {
            let rec = &self.audit[i];
            let expected_seq = (i as u64) + 1;
            if rec.seq != expected_seq {
                return Err(VtxError::AuditChainBroken(expected_seq));
            }
            if !ct_eq_32(&rec.prev_hash, &expected_prev) {
                return Err(VtxError::AuditChainBroken(expected_seq));
            }
            let calc = rec.compute_hash();
            if !ct_eq_32(&rec.record_hash, &calc) {
                return Err(VtxError::AuditChainBroken(expected_seq));
            }
            expected_prev = rec.record_hash;
        }
        if self.audit_count as u64 != self.last_audit_seq {
            return Err(VtxError::AuditChainBroken(self.last_audit_seq));
        }
        if !ct_eq_32(&self.last_audit_hash, &expected_prev) {
            return Err(VtxError::AuditChainBroken(self.last_audit_seq));
        }
        Ok(AuditVerifyReport {
            records_verified: self.last_audit_seq,
            tail_hash: self.last_audit_hash,
        })
    }

    pub fn get_audit_record(&self, seq: u64) -> Option<AuditRecord> {
        if seq == 0 || (seq as usize) > self.audit_count {
            return None;
        }
        Some(self.audit[(seq - 1) as usize])
    }
}
