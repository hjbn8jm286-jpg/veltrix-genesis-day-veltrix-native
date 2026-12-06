#![cfg_attr(not(feature = "std"), no_std)]

//! VTX Genesis 0.0.1 — Veltrix Token Exchange Core Settlement & Double-Entry Ledger Engine.
//!
//! Hard invariants:
//! - Strictly integer accounting (`u64` amounts, `u128` conservation verification).
//!   Floating-point arithmetic (`f32`/`f64`) is strictly forbidden anywhere in settlement logic.
//! - Double-entry bookkeeping: every balance change creates a balanced Debit/Credit `JournalTx`
//!   with system contra-accounts (`SYS_ISSUANCE`, `SYS_CONSUMED`, `SYS_BURNED`) so total
//!   value conservation holds algebraically across every state transition.
//! - Tamper-evident SHA-256 hash-chained immutable audit log recording every committed
//!   transaction and every security-denied attempt (such as unauthorized minting).
//! - Isolated test-only environment (`VTX-TEST-ISOLATED`, `LIVE_MARKET_ENABLED = false`):
//!   real-money fiat/crypto tickers and unauthorized third-party AI subscription quotas are
//!   hard-rejected at asset registration time.
//! - Pure `#![no_std]` core usable identically inside VOS ARM64 EL0 userspace (`svc_vtx`)
//!   and on host platforms with the optional `std` feature (`VtxEngine` + `vtx-cli`).

pub mod codec;
pub mod ledger;
pub mod mercatus;
pub mod mercatus_ops;
pub mod passport;
#[cfg(feature = "std")]
pub mod store;

pub use codec::{
    decode_snapshot_into, decode_wal_stream_into, encode_snapshot, encode_wal_frame,
    WalOpRecord, WalRecoveryStats, SNAP_MAGIC, WAL_MAGIC,
};
pub use mercatus_ops::dispatch_mercatus;
pub use mercatus::{
    AgentLifecycleState, BotExecEnv, FundingMode, HireMode, LicenseGrantKind, MercatusEngine,
    UsageMetrics, UsageSource, BOT_CAP_AUDIT_VERIFY, BOT_CAP_CODE_EXEC, BOT_CAP_LOCAL_MODEL,
    BOT_CAP_MEETING_PARTICIPANT, BOT_CAP_PLUGIN_BIND, BOT_CAP_REASONING, BOT_CAP_TOOL_USE,
};
pub use passport::{
    PPERM_BUDGET_DEBIT, PPERM_FORBIDDEN_AURUM_PRIVATE, PPERM_FORBIDDEN_HIRE_OTHER_BOT,
    PPERM_MEETING_JOIN, PPERM_MEETING_SPEAK, PPERM_PLUGIN_TOOLS, PPERM_TASK_EXECUTE,
};
pub use ledger::{
    Account, AccountRole, AssetDef, AuditOp, AuditOutcome, AuditRecord, AuditVerifyReport,
    ConservationReport, IdempotencyEntry, JournalTx, LedgerStatus, TxKind, TxReceipt, VtxLedger,
    Wallet, WalletSnapshot, MAX_ACCOUNTS, MAX_ASSETS, MAX_AUDIT, MAX_IDEMPOTENCY, MAX_JOURNAL,
    MAX_WALLETS,
};
#[cfg(feature = "std")]
pub use store::VtxEngine;

use veltrix_abi::vmail_crypto::{hmac_sha256, Sha256};
use veltrix_abi::{
    VTX_ASSET_FLAG_ISOLATED_TEST, VTX_ASSET_FLAG_REAL_FUNDS, VTX_ASSET_FLAG_THIRD_PARTY_SUB,
    VTX_ENV_ISOLATED_TEST, VTX_ERR_AUDIT_BROKEN, VTX_ERR_CAPACITY, VTX_ERR_CONSERVATION,
    VTX_ERR_EXISTS, VTX_ERR_FORBIDDEN_ASSET, VTX_ERR_IDEM_CONFLICT, VTX_ERR_INSUFFICIENT,
    VTX_ERR_BUDGET_EXHAUSTED, VTX_ERR_INVALID, VTX_ERR_MARKET_DISABLED, VTX_ERR_NOT_FOUND,
    VTX_ERR_OVERFLOW, VTX_ERR_PASSPORT_INVALID, VTX_ERR_PASSPORT_REVOKED, VTX_ERR_PRIV_ESCALATION,
    VTX_ERR_PROMPT_ONLY_BOT, VTX_ERR_RATE_LIMITED, VTX_ERR_STORAGE, VTX_ERR_SUPPLY_CAP,
    VTX_ERR_SUSPENDED, VTX_ERR_UNAUTH, VTX_MAX_CODE_LEN, VTX_MAX_SYMBOL_LEN, VTX_MAX_UNIT_LEN,
    VTX_VERSION_STR,
};

pub const VTX_VERSION: &str = VTX_VERSION_STR;
pub const VTX_ENVIRONMENT: &str = VTX_ENV_ISOLATED_TEST;
pub const VTX_LIVE_MARKET_ENABLED: bool = false;

/// System contra-ledger account IDs for strict double-entry conservation.
pub const SYS_ISSUANCE_ACCOUNT_ID: u64 = 0xFFFF_FFFF_FFFF_0001;
pub const SYS_CONSUMED_ACCOUNT_ID: u64 = 0xFFFF_FFFF_FFFF_0002;
pub const SYS_BURNED_ACCOUNT_ID: u64 = 0xFFFF_FFFF_FFFF_0003;

/// Wallet bucket selectors used in double-entry postings.
pub const BUCKET_AVAILABLE: u8 = 1;
pub const BUCKET_FROZEN: u8 = 2;
pub const BUCKET_SYSTEM_CONTRA: u8 = 3;

/// Account permission bitmask.
pub const PERM_REGISTER_ASSET: u32 = 1 << 0;
pub const PERM_MINT: u32 = 1 << 1;
pub const PERM_TRANSFER: u32 = 1 << 2;
pub const PERM_FREEZE_SELF: u32 = 1 << 3;
pub const PERM_FREEZE_ANY: u32 = 1 << 4;
pub const PERM_CONSUME: u32 = 1 << 5;
pub const PERM_BURN: u32 = 1 << 6;
pub const PERM_AUDIT: u32 = 1 << 7;
pub const PERM_CREATE_PRIV_ACCOUNT: u32 = 1 << 8;

pub const PERMS_ISSUER_ADMIN: u32 = PERM_REGISTER_ASSET
    | PERM_MINT
    | PERM_TRANSFER
    | PERM_FREEZE_SELF
    | PERM_FREEZE_ANY
    | PERM_CONSUME
    | PERM_BURN
    | PERM_AUDIT
    | PERM_CREATE_PRIV_ACCOUNT;

pub const PERMS_STANDARD: u32 =
    PERM_TRANSFER | PERM_FREEZE_SELF | PERM_CONSUME | PERM_BURN | PERM_AUDIT;

pub const PERMS_AUDITOR: u32 = PERM_AUDIT;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VtxError {
    Unauthorized,
    ForbiddenAsset,
    InsufficientBalance,
    IdempotencyConflict,
    ArithmeticOverflow,
    SupplyCapExceeded,
    ConservationViolation,
    AuditChainBroken(u64),
    NotFound,
    AlreadyExists,
    InvalidInput,
    CapacityExceeded,
    AccountSuspended,
    StorageCorrupt,
    RateLimited,
    MarketDisabled,
    BudgetExhausted,
    PassportInvalid,
    PassportRevoked,
    PromptOnlyBot,
    PrivilegeEscalation,
}

impl VtxError {
    pub const fn to_errno(self) -> i64 {
        match self {
            Self::Unauthorized => VTX_ERR_UNAUTH,
            Self::ForbiddenAsset => VTX_ERR_FORBIDDEN_ASSET,
            Self::InsufficientBalance => VTX_ERR_INSUFFICIENT,
            Self::IdempotencyConflict => VTX_ERR_IDEM_CONFLICT,
            Self::ArithmeticOverflow => VTX_ERR_OVERFLOW,
            Self::SupplyCapExceeded => VTX_ERR_SUPPLY_CAP,
            Self::ConservationViolation => VTX_ERR_CONSERVATION,
            Self::AuditChainBroken(_) => VTX_ERR_AUDIT_BROKEN,
            Self::NotFound => VTX_ERR_NOT_FOUND,
            Self::AlreadyExists => VTX_ERR_EXISTS,
            Self::InvalidInput => VTX_ERR_INVALID,
            Self::CapacityExceeded => VTX_ERR_CAPACITY,
            Self::AccountSuspended => VTX_ERR_SUSPENDED,
            Self::StorageCorrupt => VTX_ERR_STORAGE,
            Self::RateLimited => VTX_ERR_RATE_LIMITED,
            Self::MarketDisabled => VTX_ERR_MARKET_DISABLED,
            Self::BudgetExhausted => VTX_ERR_BUDGET_EXHAUSTED,
            Self::PassportInvalid => VTX_ERR_PASSPORT_INVALID,
            Self::PassportRevoked => VTX_ERR_PASSPORT_REVOKED,
            Self::PromptOnlyBot => VTX_ERR_PROMPT_ONLY_BOT,
            Self::PrivilegeEscalation => VTX_ERR_PRIV_ESCALATION,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unauthorized => "unauthorized",
            Self::ForbiddenAsset => "forbidden_asset_real_funds_or_third_party_blocked",
            Self::InsufficientBalance => "insufficient_available_or_frozen_balance",
            Self::IdempotencyConflict => "idempotency_key_reused_with_different_params",
            Self::ArithmeticOverflow => "integer_overflow",
            Self::SupplyCapExceeded => "asset_max_supply_exceeded",
            Self::ConservationViolation => "conservation_invariant_violated",
            Self::AuditChainBroken(_) => "audit_hash_chain_tampered_or_broken",
            Self::NotFound => "not_found",
            Self::AlreadyExists => "already_exists",
            Self::InvalidInput => "invalid_input",
            Self::CapacityExceeded => "capacity_exceeded",
            Self::AccountSuspended => "account_suspended",
            Self::StorageCorrupt => "storage_corrupt",
            Self::RateLimited => "rate_limited",
            Self::MarketDisabled => "market_disabled",
            Self::BudgetExhausted => "budget_exhausted",
            Self::PassportInvalid => "passport_invalid",
            Self::PassportRevoked => "passport_revoked",
            Self::PromptOnlyBot => "prompt_only_bot",
            Self::PrivilegeEscalation => "privilege_escalation",
        }
    }
}

/// Validate canonical account code: 3..=24 ASCII bytes in `[a-z0-9_.-]`.
pub fn validate_account_code(code: &[u8]) -> bool {
    if code.len() < 3 || code.len() > VTX_MAX_CODE_LEN {
        return false;
    }
    if !code[0].is_ascii_lowercase() && !code[0].is_ascii_digit() {
        return false;
    }
    for &b in code {
        if !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-' || b == b'.') {
            return false;
        }
    }
    true
}

/// Validate unit label: 1..=16 ASCII `[a-zA-Z0-9_-]`.
pub fn validate_unit_name(unit: &[u8]) -> bool {
    if unit.is_empty() || unit.len() > VTX_MAX_UNIT_LEN {
        return false;
    }
    for &b in unit {
        if !(b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
            return false;
        }
    }
    true
}

/// Validate auth token: 8..=48 printable ASCII bytes (no whitespace/control chars).
pub fn validate_auth_token(token: &[u8]) -> bool {
    if token.len() < 8 || token.len() > 48 {
        return false;
    }
    for &b in token {
        if !(0x21..=0x7E).contains(&b) {
            return false;
        }
    }
    true
}

/// Validate idempotency key: 1..=32 printable ASCII bytes without control characters.
pub fn validate_idem_key(key: &[u8]) -> bool {
    if key.is_empty() || key.len() > 32 {
        return false;
    }
    for &b in key {
        if !(0x21..=0x7E).contains(&b) {
            return false;
        }
    }
    true
}

fn contains_ascii_upper_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    let mut i = 0;
    while i + needle.len() <= haystack.len() {
        let mut matched = true;
        let mut j = 0;
        while j < needle.len() {
            if haystack[i + j].to_ascii_uppercase() != needle[j] {
                matched = false;
                break;
            }
            j += 1;
        }
        if matched {
            return true;
        }
        i += 1;
    }
    false
}

/// Hard policy gate for Genesis 0.0.1 isolated test quota environment:
/// - Rejects any asset without `VTX_ASSET_FLAG_ISOLATED_TEST`
/// - Rejects any asset flagged as real funds or third-party subscription
/// - Requires symbol to be 5..=16 uppercase ASCII `[A-Z0-9_]` starting with `VTX_TEST_` or `TEST_`
/// - Explicitly blocks fiat, crypto, payment rail, and unauthorized 3rd-party AI vendor names.
pub fn validate_isolated_test_asset(symbol: &[u8], flags: u32) -> Result<(), VtxError> {
    if (flags & VTX_ASSET_FLAG_REAL_FUNDS) != 0 || (flags & VTX_ASSET_FLAG_THIRD_PARTY_SUB) != 0 {
        return Err(VtxError::ForbiddenAsset);
    }
    if (flags & VTX_ASSET_FLAG_ISOLATED_TEST) == 0 {
        return Err(VtxError::ForbiddenAsset);
    }
    if symbol.len() < 5 || symbol.len() > VTX_MAX_SYMBOL_LEN {
        return Err(VtxError::InvalidInput);
    }
    for &b in symbol {
        if !(b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_') {
            return Err(VtxError::InvalidInput);
        }
    }

    // Forbidden real-money fiat/crypto & unauthorized third-party subscription tokens
    const FORBIDDEN_PATTERNS: [&[u8]; 22] = [
        b"USD",
        b"CNY",
        b"RMB",
        b"EUR",
        b"GBP",
        b"JPY",
        b"BTC",
        b"ETH",
        b"USDT",
        b"USDC",
        b"SOL",
        b"OPENAI",
        b"ANTHROPIC",
        b"CLAUDE",
        b"CURSOR",
        b"DEEPSEEK",
        b"GROK",
        b"STRIPE",
        b"PAYPAL",
        b"ALIPAY",
        b"WECHAT",
        b"REAL",
    ];
    for pat in FORBIDDEN_PATTERNS.iter() {
        if contains_ascii_upper_subslice(symbol, pat) {
            return Err(VtxError::ForbiddenAsset);
        }
    }

    let has_test_prefix = (symbol.len() > 9 && &symbol[..9] == b"VTX_TEST_")
        || (symbol.len() > 5 && &symbol[..5] == b"TEST_");
    if !has_test_prefix {
        return Err(VtxError::ForbiddenAsset);
    }

    Ok(())
}

/// Derive a domain-separated cryptographic auth verifier (never store raw tokens).
pub fn derive_auth_verifier(account_code: &[u8], token: &[u8]) -> [u8; 32] {
    let mut key_h = Sha256::new();
    key_h.update(b"VTX-AUTH-KEY-v1\0");
    key_h.update(account_code);
    let key = key_h.finalize();
    hmac_sha256(&key, token)
}

/// Derive a unique deterministic identity fingerprint compatible with future Federation binding.
pub fn derive_identity_fingerprint(
    account_id: u64,
    account_code: &[u8],
    verifier: &[u8; 32],
    created_ms: u64,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"VTX-IDENTITY-v1\0");
    h.update(VTX_ENVIRONMENT.as_bytes());
    h.update(&account_id.to_le_bytes());
    h.update(account_code);
    h.update(verifier);
    h.update(&created_ms.to_le_bytes());
    h.finalize()
}

/// Compute a 32-byte digest of a normalized idempotency key.
pub fn hash_idem_key(key: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"VTX-IDEM-KEY-v1\0");
    h.update(key);
    h.finalize()
}
