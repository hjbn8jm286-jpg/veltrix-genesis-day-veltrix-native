//! VTX Mercatus — Four-Market Resource Economy, Bot Registry, Hiring Contracts,
//! Agent Budget, Model-Level Metering, Plugin Binding & Anti-Escalation Engine (`#![no_std]`).
//!
//! Hard invariants:
//! - Strictly integer accounting (`u64` / `u128`); ZERO `f32`/`f64` anywhere.
//! - Experimental resource economy only (`VTX_LIVE_MARKET_ENABLED == false`, `live_market = 0`).
//! - Preserves existing `VtxLedger` intact; budget reservations & settlements execute directly
//!   against the existing double-entry integer ledger.
//! - Forbids registering prompt-only role templates as independent Bots.
//! - Separates Self-Funded, User-Funded, Budgeted, and Hybrid funding sources cleanly.
//! - Never auto-tops-up budgets without explicit user authorization.
//! - Enforces cross-hirer context isolation and forbids Bot privilege escalation or AURUM IV access.

use veltrix_abi::vmail_crypto::Sha256;
use veltrix_abi::{
    VTX_AGENT_STATE_ACTIVE, VTX_AGENT_STATE_AUTHORIZED, VTX_AGENT_STATE_COMPLETED,
    VTX_AGENT_STATE_HIRED, VTX_AGENT_STATE_REGISTERED, VTX_AGENT_STATE_SUSPENDED,
    VTX_AGENT_STATE_TERMINATED, VTX_FUNDING_BUDGETED, VTX_FUNDING_HYBRID, VTX_FUNDING_SELF,
    VTX_FUNDING_USER, VTX_HIRE_APP_PLUGIN, VTX_HIRE_LONG_LICENSE, VTX_HIRE_ORG_DEDICATED,
    VTX_HIRE_PRIVATE_BOT, VTX_HIRE_SINGLE_MEETING, VTX_HIRE_SINGLE_TASK, VTX_HIRE_SUBSCRIPTION,
    VTX_HIRE_TIMED,
};

use crate::passport::{
    contains_forbidden_secret_marker, PassportRegistry, VAgentPassport,
};
use crate::{VtxError, VtxLedger, VTX_LIVE_MARKET_ENABLED};

pub const MAX_BOTS: usize = 24;
pub const MAX_CONTRACTS: usize = 24;
pub const MAX_BUDGETS: usize = 24;
pub const MAX_RATE_CARDS: usize = 16;
pub const MAX_METER_IDEM: usize = 128;
pub const MAX_PLUGIN_BINDINGS: usize = 24;

/// Four interconnected Mercatus markets sharing unified identity, budget & audit.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MarketKind {
    TokenMarket = 1,
    ComputeMarket = 2,
    BotMarket = 3,
    ServiceMarket = 4,
}

/// Capability bitflags declared by registered Bots.
pub const BOT_CAP_REASONING: u64 = 1 << 0;
pub const BOT_CAP_CODE_EXEC: u64 = 1 << 1;
pub const BOT_CAP_TOOL_USE: u64 = 1 << 2;
pub const BOT_CAP_AUDIT_VERIFY: u64 = 1 << 3;
pub const BOT_CAP_MEETING_PARTICIPANT: u64 = 1 << 4;
pub const BOT_CAP_PLUGIN_BIND: u64 = 1 << 5;
pub const BOT_CAP_FEDERATED_NODE: u64 = 1 << 6;
pub const BOT_CAP_LOCAL_MODEL: u64 = 1 << 7;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BotExecEnv {
    /// Forbidden: a pure prompt template MUST NOT masquerade as an independent Bot.
    PromptOnly = 0,
    VosNativeEl0 = 1,
    LocalSubprocessSandbox = 2,
    ContainerSandbox = 3,
    FederatedVosNode = 4,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BotSecurityStatus {
    Verified = 1,
    Sandboxed = 2,
    Quarantined = 3,
    Revoked = 4,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BotOnlineStatus {
    Online = 1,
    Busy = 2,
    Offline = 3,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HireMode {
    SingleMeeting = VTX_HIRE_SINGLE_MEETING,
    SingleTask = VTX_HIRE_SINGLE_TASK,
    Timed = VTX_HIRE_TIMED,
    Subscription = VTX_HIRE_SUBSCRIPTION,
    LongLicense = VTX_HIRE_LONG_LICENSE,
    PrivateBot = VTX_HIRE_PRIVATE_BOT,
    OrgDedicated = VTX_HIRE_ORG_DEDICATED,
    AppPluginDedicated = VTX_HIRE_APP_PLUGIN,
}

impl HireMode {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            VTX_HIRE_SINGLE_MEETING => Some(Self::SingleMeeting),
            VTX_HIRE_SINGLE_TASK => Some(Self::SingleTask),
            VTX_HIRE_TIMED => Some(Self::Timed),
            VTX_HIRE_SUBSCRIPTION => Some(Self::Subscription),
            VTX_HIRE_LONG_LICENSE => Some(Self::LongLicense),
            VTX_HIRE_PRIVATE_BOT => Some(Self::PrivateBot),
            VTX_HIRE_ORG_DEDICATED => Some(Self::OrgDedicated),
            VTX_HIRE_APP_PLUGIN => Some(Self::AppPluginDedicated),
            _ => None,
        }
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LicenseGrantKind {
    SoftwareLicense = 1,
    ServiceEntitlement = 2,
    DeploymentRight = 3,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FundingMode {
    SelfFunded = VTX_FUNDING_SELF,
    UserFunded = VTX_FUNDING_USER,
    Budgeted = VTX_FUNDING_BUDGETED,
    Hybrid = VTX_FUNDING_HYBRID,
}

impl FundingMode {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            VTX_FUNDING_SELF => Some(Self::SelfFunded),
            VTX_FUNDING_USER => Some(Self::UserFunded),
            VTX_FUNDING_BUDGETED => Some(Self::Budgeted),
            VTX_FUNDING_HYBRID => Some(Self::Hybrid),
            _ => None,
        }
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentLifecycleState {
    Registered = VTX_AGENT_STATE_REGISTERED,
    Hired = VTX_AGENT_STATE_HIRED,
    Authorized = VTX_AGENT_STATE_AUTHORIZED,
    Active = VTX_AGENT_STATE_ACTIVE,
    Suspended = VTX_AGENT_STATE_SUSPENDED,
    Completed = VTX_AGENT_STATE_COMPLETED,
    Terminated = VTX_AGENT_STATE_TERMINATED,
}

impl AgentLifecycleState {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            VTX_AGENT_STATE_REGISTERED => Some(Self::Registered),
            VTX_AGENT_STATE_HIRED => Some(Self::Hired),
            VTX_AGENT_STATE_AUTHORIZED => Some(Self::Authorized),
            VTX_AGENT_STATE_ACTIVE => Some(Self::Active),
            VTX_AGENT_STATE_SUSPENDED => Some(Self::Suspended),
            VTX_AGENT_STATE_COMPLETED => Some(Self::Completed),
            VTX_AGENT_STATE_TERMINATED => Some(Self::Terminated),
            _ => None,
        }
    }

    pub const fn can_transition_to(self, next: Self) -> bool {
        match (self, next) {
            (Self::Registered, Self::Hired)
            | (Self::Hired, Self::Authorized)
            | (Self::Hired, Self::Terminated)
            | (Self::Authorized, Self::Active)
            | (Self::Authorized, Self::Suspended)
            | (Self::Authorized, Self::Terminated)
            | (Self::Active, Self::Suspended)
            | (Self::Active, Self::Completed)
            | (Self::Active, Self::Terminated)
            | (Self::Suspended, Self::Active)
            | (Self::Suspended, Self::Terminated) => true,
            _ => false,
        }
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UsageSource {
    LocalOllamaActual = 1,
    AuthorizedProviderActual = 2,
    DeterministicRuntimeActual = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BotRecord {
    pub in_use: bool,
    pub agent_id_len: u8,
    pub agent_id: [u8; 24],
    pub vendor_id_len: u8,
    pub vendor_id: [u8; 24],
    pub vendor_account_id: u64,
    pub version_len: u8,
    pub version: [u8; 16],
    pub capability_bits: u64,
    pub supported_models_len: u8,
    pub supported_models: [u8; 32],
    pub exec_env: BotExecEnv,
    pub tool_interfaces_len: u8,
    pub tool_interfaces: [u8; 32],
    pub plugin_compat_len: u8,
    pub plugin_compat: [u8; 32],
    pub data_access_scope: u32,
    pub req_cpu_ms: u64,
    pub req_mem_mb: u32,
    pub base_hire_units: u64,
    pub security_status: BotSecurityStatus,
    pub online_status: BotOnlineStatus,
    pub independent_session_capable: bool,
    pub package_signature: [u8; 32],
    pub verified_tasks_total: u64,
    pub verified_tasks_ok: u64,
    pub last_task_receipt_hash: [u8; 32],
}

impl BotRecord {
    pub const fn empty() -> Self {
        Self {
            in_use: false,
            agent_id_len: 0,
            agent_id: [0; 24],
            vendor_id_len: 0,
            vendor_id: [0; 24],
            vendor_account_id: 0,
            version_len: 0,
            version: [0; 16],
            capability_bits: 0,
            supported_models_len: 0,
            supported_models: [0; 32],
            exec_env: BotExecEnv::PromptOnly,
            tool_interfaces_len: 0,
            tool_interfaces: [0; 32],
            plugin_compat_len: 0,
            plugin_compat: [0; 32],
            data_access_scope: 0,
            req_cpu_ms: 0,
            req_mem_mb: 0,
            base_hire_units: 0,
            security_status: BotSecurityStatus::Revoked,
            online_status: BotOnlineStatus::Offline,
            independent_session_capable: false,
            package_signature: [0; 32],
            verified_tasks_total: 0,
            verified_tasks_ok: 0,
            last_task_receipt_hash: [0; 32],
        }
    }

    pub fn agent_id_bytes(&self) -> &[u8] {
        &self.agent_id[..(self.agent_id_len as usize).min(24)]
    }

    pub fn vendor_id_bytes(&self) -> &[u8] {
        &self.vendor_id[..(self.vendor_id_len as usize).min(24)]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HiringContract {
    pub in_use: bool,
    pub contract_id: u64,
    pub agent_id_len: u8,
    pub agent_id: [u8; 24],
    pub vendor_account_id: u64,
    pub hirer_account_id: u64,
    pub meeting_id_len: u8,
    pub meeting_id: [u8; 24],
    pub hire_mode: HireMode,
    pub license_grant: LicenseGrantKind,
    /// Legal/technical boundary clarifications (always false).
    pub grants_third_party_account: bool,
    pub grants_private_api_keys: bool,
    pub grants_unlimited_inference: bool,
    pub funding_mode: FundingMode,
    pub hybrid_token_source: FundingMode,
    pub hybrid_compute_source: FundingMode,
    pub state: AgentLifecycleState,
    pub budget_id: u64,
    pub asset_id: u32,
    pub created_ms: u64,
    pub expires_ms: u64,
    pub settled: bool,
}

impl HiringContract {
    pub const fn empty() -> Self {
        Self {
            in_use: false,
            contract_id: 0,
            agent_id_len: 0,
            agent_id: [0; 24],
            vendor_account_id: 0,
            hirer_account_id: 0,
            meeting_id_len: 0,
            meeting_id: [0; 24],
            hire_mode: HireMode::SingleMeeting,
            license_grant: LicenseGrantKind::ServiceEntitlement,
            grants_third_party_account: false,
            grants_private_api_keys: false,
            grants_unlimited_inference: false,
            funding_mode: FundingMode::Budgeted,
            hybrid_token_source: FundingMode::UserFunded,
            hybrid_compute_source: FundingMode::SelfFunded,
            state: AgentLifecycleState::Registered,
            budget_id: 0,
            asset_id: 0,
            created_ms: 0,
            expires_ms: 0,
            settled: false,
        }
    }

    pub fn agent_id_bytes(&self) -> &[u8] {
        &self.agent_id[..(self.agent_id_len as usize).min(24)]
    }

    pub fn meeting_id_bytes(&self) -> &[u8] {
        &self.meeting_id[..(self.meeting_id_len as usize).min(24)]
    }
}

/// Separate funding-source consumption totals (never commingled!).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FundingBreakdown {
    pub self_funded_units: u64,
    pub user_funded_units: u64,
    pub budgeted_units: u64,
}

impl FundingBreakdown {
    pub const fn zero() -> Self {
        Self {
            self_funded_units: 0,
            user_funded_units: 0,
            budgeted_units: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgentBudget {
    pub in_use: bool,
    pub budget_id: u64,
    pub contract_id: u64,
    pub owner_account_id: u64,
    pub asset_id: u32,
    pub total_cap: u64,
    pub per_meeting_cap: u64,
    pub per_task_cap: u64,
    pub daily_cap: u64,
    pub weekly_cap: u64,
    pub model_cap: u64,
    pub vendor_cap: u64,
    pub compute_cap: u64,
    pub max_concurrency: u32,
    pub active_concurrency: u32,
    pub max_exec_ms: u64,
    pub elapsed_exec_ms: u64,
    pub reserved: u64,
    pub spent: u64,
    pub compute_spent: u64,
    pub refunded: u64,
    pub approved_topups: u64,
    pub exhausted: bool,
    pub task_state_checkpointed: bool,
    pub funding_totals: FundingBreakdown,
}

impl AgentBudget {
    pub const fn empty() -> Self {
        Self {
            in_use: false,
            budget_id: 0,
            contract_id: 0,
            owner_account_id: 0,
            asset_id: 0,
            total_cap: 0,
            per_meeting_cap: 0,
            per_task_cap: 0,
            daily_cap: 0,
            weekly_cap: 0,
            model_cap: 0,
            vendor_cap: 0,
            compute_cap: 0,
            max_concurrency: 1,
            active_concurrency: 0,
            max_exec_ms: 0,
            elapsed_exec_ms: 0,
            reserved: 0,
            spent: 0,
            compute_spent: 0,
            refunded: 0,
            approved_topups: 0,
            exhausted: false,
            task_state_checkpointed: false,
            funding_totals: FundingBreakdown::zero(),
        }
    }

    pub const fn remaining(&self) -> u64 {
        self.total_cap
            .saturating_sub(self.spent)
            .saturating_sub(self.reserved)
            .saturating_sub(self.refunded)
    }
}

/// Model-specific integer cost conversion rule (Chapter 10).
/// Distinct vendors/models MUST NOT be settled at identical arbitrary 1:1 token rates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModelRateCard {
    pub in_use: bool,
    pub vendor_len: u8,
    pub vendor: [u8; 16],
    pub model_len: u8,
    pub model: [u8; 24],
    /// Integer micro-units per 1,000 tokens (rounded up so non-zero usage always meters >= 1).
    pub input_per_1k: u64,
    pub output_per_1k: u64,
    pub cached_per_1k: u64,
    pub reasoning_per_1k: u64,
    pub cpu_per_100ms: u64,
    pub gpu_per_100ms: u64,
    pub mem_per_100mb_s: u64,
    pub storage_per_kb: u64,
    pub network_per_kb: u64,
    pub tool_call_units: u64,
}

impl ModelRateCard {
    pub const fn empty() -> Self {
        Self {
            in_use: false,
            vendor_len: 0,
            vendor: [0; 16],
            model_len: 0,
            model: [0; 24],
            input_per_1k: 0,
            output_per_1k: 0,
            cached_per_1k: 0,
            reasoning_per_1k: 0,
            cpu_per_100ms: 0,
            gpu_per_100ms: 0,
            mem_per_100mb_s: 0,
            storage_per_kb: 0,
            network_per_kb: 0,
            tool_call_units: 0,
        }
    }

    pub fn vendor_bytes(&self) -> &[u8] {
        &self.vendor[..(self.vendor_len as usize).min(16)]
    }

    pub fn model_bytes(&self) -> &[u8] {
        &self.model[..(self.model_len as usize).min(24)]
    }

    /// Pure integer cost computation (returns `(token_cost, compute_and_tool_cost, total_cost)`).
    pub fn compute_cost(&self, u: &UsageMetrics) -> Result<(u64, u64, u64), VtxError> {
        let div_ceil = |qty: u64, rate: u64, denom: u64| -> Result<u128, VtxError> {
            if qty == 0 || rate == 0 {
                return Ok(0);
            }
            let prod = (qty as u128)
                .checked_mul(rate as u128)
                .ok_or(VtxError::ArithmeticOverflow)?;
            Ok(prod.saturating_add((denom as u128) - 1) / (denom as u128))
        };

        let mut tok: u128 = 0;
        tok = tok
            .checked_add(div_ceil(u.input_tokens, self.input_per_1k, 1000)?)
            .ok_or(VtxError::ArithmeticOverflow)?;
        tok = tok
            .checked_add(div_ceil(u.output_tokens, self.output_per_1k, 1000)?)
            .ok_or(VtxError::ArithmeticOverflow)?;
        tok = tok
            .checked_add(div_ceil(u.cached_tokens, self.cached_per_1k, 1000)?)
            .ok_or(VtxError::ArithmeticOverflow)?;
        tok = tok
            .checked_add(div_ceil(u.reasoning_tokens, self.reasoning_per_1k, 1000)?)
            .ok_or(VtxError::ArithmeticOverflow)?;

        let mut comp: u128 = 0;
        comp = comp
            .checked_add(div_ceil(u.cpu_ms, self.cpu_per_100ms, 100)?)
            .ok_or(VtxError::ArithmeticOverflow)?;
        comp = comp
            .checked_add(div_ceil(u.gpu_ms, self.gpu_per_100ms, 100)?)
            .ok_or(VtxError::ArithmeticOverflow)?;
        comp = comp
            .checked_add(div_ceil(u.memory_mb_s, self.mem_per_100mb_s, 100)?)
            .ok_or(VtxError::ArithmeticOverflow)?;
        comp = comp
            .checked_add(
                (u.storage_kb as u128)
                    .checked_mul(self.storage_per_kb as u128)
                    .ok_or(VtxError::ArithmeticOverflow)?,
            )
            .ok_or(VtxError::ArithmeticOverflow)?;
        comp = comp
            .checked_add(
                (u.network_kb as u128)
                    .checked_mul(self.network_per_kb as u128)
                    .ok_or(VtxError::ArithmeticOverflow)?,
            )
            .ok_or(VtxError::ArithmeticOverflow)?;
        comp = comp
            .checked_add(
                (u.tool_calls as u128)
                    .checked_mul(self.tool_call_units as u128)
                    .ok_or(VtxError::ArithmeticOverflow)?,
            )
            .ok_or(VtxError::ArithmeticOverflow)?;

        let tot = tok.checked_add(comp).ok_or(VtxError::ArithmeticOverflow)?;
        let tok64 = u64::try_from(tok).map_err(|_| VtxError::ArithmeticOverflow)?;
        let comp64 = u64::try_from(comp).map_err(|_| VtxError::ArithmeticOverflow)?;
        let tot64 = u64::try_from(tot).map_err(|_| VtxError::ArithmeticOverflow)?;
        Ok((tok64, comp64, tot64))
    }
}

/// Complete unified Token + Compute + Tool resource metering record (Chapter 10).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UsageMetrics {
    pub source: UsageSource,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_tokens: u64,
    pub reasoning_tokens: u64,
    pub cpu_ms: u64,
    pub gpu_ms: u64,
    pub memory_mb_s: u64,
    pub storage_kb: u64,
    pub network_kb: u64,
    pub tool_calls: u64,
    pub exec_ms: u64,
}

impl UsageMetrics {
    pub const fn zero(source: UsageSource) -> Self {
        Self {
            source,
            input_tokens: 0,
            output_tokens: 0,
            cached_tokens: 0,
            reasoning_tokens: 0,
            cpu_ms: 0,
            gpu_ms: 0,
            memory_mb_s: 0,
            storage_kb: 0,
            network_kb: 0,
            tool_calls: 0,
            exec_ms: 0,
        }
    }
}

/// App/Plugin-Dedicated Bot Binding (Chapter 8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PluginBotBinding {
    pub in_use: bool,
    pub binding_id: u64,
    pub plugin_id_len: u8,
    pub plugin_id: [u8; 24],
    pub agent_id_len: u8,
    pub agent_id: [u8; 24],
    pub contract_id: u64,
    pub allowed_tool_mask: u32,
    pub data_context_hash: [u8; 32],
    pub long_term: bool,
    pub active: bool,
}

impl PluginBotBinding {
    pub const fn empty() -> Self {
        Self {
            in_use: false,
            binding_id: 0,
            plugin_id_len: 0,
            plugin_id: [0; 24],
            agent_id_len: 0,
            agent_id: [0; 24],
            contract_id: 0,
            allowed_tool_mask: 0,
            data_context_hash: [0; 32],
            long_term: false,
            active: false,
        }
    }

    pub fn plugin_id_bytes(&self) -> &[u8] {
        &self.plugin_id[..(self.plugin_id_len as usize).min(24)]
    }

    pub fn agent_id_bytes(&self) -> &[u8] {
        &self.agent_id[..(self.agent_id_len as usize).min(24)]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MercatusSummary {
    pub live_market_enabled: bool,
    pub market_count: u8,
    pub bots_registered: u32,
    pub contracts_active: u32,
    pub budgets_active: u32,
    pub passports_active: u32,
    pub plugin_bindings_active: u32,
    pub total_self_funded_spent: u64,
    pub total_user_funded_spent: u64,
    pub total_budgeted_spent: u64,
    pub total_meter_events: u64,
    pub audit_tail: [u8; 32],
}

fn copy_fixed<const N: usize>(src: &[u8], dst: &mut [u8; N]) -> Result<u8, VtxError> {
    if src.is_empty() || src.len() > N || contains_forbidden_secret_marker(src) {
        return Err(VtxError::InvalidInput);
    }
    dst.fill(0);
    dst[..src.len()].copy_from_slice(src);
    Ok(src.len() as u8)
}

#[derive(Clone)]
pub struct MercatusEngine {
    pub bots: [BotRecord; MAX_BOTS],
    pub contracts: [HiringContract; MAX_CONTRACTS],
    pub budgets: [AgentBudget; MAX_BUDGETS],
    pub rate_cards: [ModelRateCard; MAX_RATE_CARDS],
    pub plugin_bindings: [PluginBotBinding; MAX_PLUGIN_BINDINGS],
    pub passports: PassportRegistry,
    pub meter_idem_hashes: [[u8; 32]; MAX_METER_IDEM],
    pub meter_idem_costs: [u64; MAX_METER_IDEM],
    pub meter_idem_cursor: usize,
    pub next_contract_id: u64,
    pub next_budget_id: u64,
    pub next_binding_id: u64,
    pub total_funding: FundingBreakdown,
    pub total_meter_events: u64,
    pub audit_seq: u64,
    pub audit_tail: [u8; 32],
}

impl MercatusEngine {
    pub const fn new(passport_signing_key: [u8; 32]) -> Self {
        Self {
            bots: [BotRecord::empty(); MAX_BOTS],
            contracts: [HiringContract::empty(); MAX_CONTRACTS],
            budgets: [AgentBudget::empty(); MAX_BUDGETS],
            rate_cards: [ModelRateCard::empty(); MAX_RATE_CARDS],
            plugin_bindings: [PluginBotBinding::empty(); MAX_PLUGIN_BINDINGS],
            passports: PassportRegistry::new(passport_signing_key),
            meter_idem_hashes: [[0; 32]; MAX_METER_IDEM],
            meter_idem_costs: [0; MAX_METER_IDEM],
            meter_idem_cursor: 0,
            next_contract_id: 1,
            next_budget_id: 1,
            next_binding_id: 1,
            total_funding: FundingBreakdown::zero(),
            total_meter_events: 0,
            audit_seq: 0,
            audit_tail: [0; 32],
        }
    }

    fn append_audit(&mut self, tag: &[u8], id: u64, amt: u64) {
        self.audit_seq = self.audit_seq.saturating_add(1);
        let mut h = Sha256::new();
        h.update(b"VTX-MERCATUS-AUDIT-v1\0");
        h.update(&self.audit_tail);
        h.update(&self.audit_seq.to_le_bytes());
        h.update(tag);
        h.update(&id.to_le_bytes());
        h.update(&amt.to_le_bytes());
        self.audit_tail = h.finalize();
    }

    /// Install default distinct model-level rate cards (Chapter 10: different vendors/models have
    /// distinct integer conversion rates; local model prioritized per ECONOMY.md).
    pub fn seed_default_rate_cards(&mut self) -> Result<(), VtxError> {
        let _ = self.register_rate_card(
            b"local-ollama",
            b"gpt-oss-20b",
            1, // local model: lowest cost per 1k input tokens
            2, // output per 1k
            1, // cached
            2, // reasoning
            1, // cpu per 100ms
            2, // gpu per 100ms
            1, // mem
            1, // storage
            0, // loopback network
            1, // tool call
        );
        let _ = self.register_rate_card(
            b"local-vos",
            b"vos-deterministic",
            1,
            1,
            1,
            1,
            1,
            0,
            1,
            1,
            1,
            2,
        );
        let _ = self.register_rate_card(
            b"auth-vendor-a",
            b"reasoning-pro-v1",
            12, // distinctly priced from local & other vendors
            36,
            4,
            48,
            2,
            8,
            2,
            1,
            2,
            5,
        );
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_rate_card(
        &mut self,
        vendor: &[u8],
        model: &[u8],
        input_per_1k: u64,
        output_per_1k: u64,
        cached_per_1k: u64,
        reasoning_per_1k: u64,
        cpu_per_100ms: u64,
        gpu_per_100ms: u64,
        mem_per_100mb_s: u64,
        storage_per_kb: u64,
        network_per_kb: u64,
        tool_call_units: u64,
    ) -> Result<(), VtxError> {
        let idx = self
            .rate_cards
            .iter()
            .position(|r| r.in_use && r.vendor_bytes() == vendor && r.model_bytes() == model)
            .or_else(|| self.rate_cards.iter().position(|r| !r.in_use))
            .ok_or(VtxError::CapacityExceeded)?;
        let mut rc = ModelRateCard::empty();
        rc.in_use = true;
        rc.vendor_len = copy_fixed(vendor, &mut rc.vendor)?;
        rc.model_len = copy_fixed(model, &mut rc.model)?;
        rc.input_per_1k = input_per_1k;
        rc.output_per_1k = output_per_1k;
        rc.cached_per_1k = cached_per_1k;
        rc.reasoning_per_1k = reasoning_per_1k;
        rc.cpu_per_100ms = cpu_per_100ms;
        rc.gpu_per_100ms = gpu_per_100ms;
        rc.mem_per_100mb_s = mem_per_100mb_s;
        rc.storage_per_kb = storage_per_kb;
        rc.network_per_kb = network_per_kb;
        rc.tool_call_units = tool_call_units;
        self.rate_cards[idx] = rc;
        Ok(())
    }

    pub fn find_rate_card(&self, vendor: &[u8], model: &[u8]) -> Option<&ModelRateCard> {
        self.rate_cards
            .iter()
            .find(|r| r.in_use && r.vendor_bytes() == vendor && r.model_bytes() == model)
    }

    /// Register an independent Bot in the Bot Market (Chapter 3).
    /// Hard-rejects prompt-only role templates and unsigned packages.
    #[allow(clippy::too_many_arguments)]
    pub fn register_bot(
        &mut self,
        agent_id: &[u8],
        vendor_id: &[u8],
        vendor_account_id: u64,
        version: &[u8],
        capability_bits: u64,
        supported_models: &[u8],
        exec_env: BotExecEnv,
        tool_interfaces: &[u8],
        plugin_compat: &[u8],
        data_access_scope: u32,
        req_cpu_ms: u64,
        req_mem_mb: u32,
        base_hire_units: u64,
        independent_session_capable: bool,
        package_signature: [u8; 32],
    ) -> Result<(), VtxError> {
        // Chapter 3 red line: forbid prompt-only role templates masquerading as independent Bots.
        if !independent_session_capable || exec_env == BotExecEnv::PromptOnly {
            self.append_audit(b"DENY_PROMPT_ONLY_BOT", vendor_account_id, 0);
            return Err(VtxError::PromptOnlyBot);
        }
        // Chapter 13: require non-zero package signature & at least one capability.
        if package_signature == [0u8; 32] || capability_bits == 0 || vendor_account_id == 0 {
            return Err(VtxError::InvalidInput);
        }
        // Reject duplicate agent_id.
        if self
            .bots
            .iter()
            .any(|b| b.in_use && b.agent_id_bytes() == agent_id)
        {
            return Err(VtxError::AlreadyExists);
        }
        let slot = self
            .bots
            .iter()
            .position(|b| !b.in_use)
            .ok_or(VtxError::CapacityExceeded)?;

        let mut b = BotRecord::empty();
        b.in_use = true;
        b.agent_id_len = copy_fixed(agent_id, &mut b.agent_id)?;
        b.vendor_id_len = copy_fixed(vendor_id, &mut b.vendor_id)?;
        b.vendor_account_id = vendor_account_id;
        b.version_len = copy_fixed(version, &mut b.version)?;
        b.capability_bits = capability_bits;
        b.supported_models_len = copy_fixed(supported_models, &mut b.supported_models)?;
        b.exec_env = exec_env;
        b.tool_interfaces_len = copy_fixed(tool_interfaces, &mut b.tool_interfaces)?;
        b.plugin_compat_len = copy_fixed(plugin_compat, &mut b.plugin_compat)?;
        b.data_access_scope = data_access_scope;
        b.req_cpu_ms = req_cpu_ms;
        b.req_mem_mb = req_mem_mb;
        b.base_hire_units = base_hire_units;
        b.security_status = BotSecurityStatus::Verified;
        b.online_status = BotOnlineStatus::Online;
        b.independent_session_capable = true;
        b.package_signature = package_signature;
        self.bots[slot] = b;
        self.append_audit(b"BOT_REGISTER", vendor_account_id, base_hire_units);
        Ok(())
    }

    pub fn find_bot(&self, agent_id: &[u8]) -> Option<&BotRecord> {
        self.bots
            .iter()
            .find(|b| b.in_use && b.agent_id_bytes() == agent_id)
    }

    pub fn find_bot_mut(&mut self, agent_id: &[u8]) -> Option<&mut BotRecord> {
        self.bots
            .iter_mut()
            .find(|b| b.in_use && b.agent_id_bytes() == agent_id)
    }

    /// Record a real verified task completion receipt for marketplace reputation (Chapter 13:
    /// ratings/success rates are strictly derived from real verifiable execution receipts).
    pub fn record_verified_task(
        &mut self,
        agent_id: &[u8],
        success: bool,
        receipt_hash: [u8; 32],
    ) -> Result<(), VtxError> {
        if receipt_hash == [0u8; 32] {
            return Err(VtxError::InvalidInput);
        }
        let b = self.find_bot_mut(agent_id).ok_or(VtxError::NotFound)?;
        b.verified_tasks_total = b.verified_tasks_total.saturating_add(1);
        if success {
            b.verified_tasks_ok = b.verified_tasks_ok.saturating_add(1);
        }
        b.last_task_receipt_hash = receipt_hash;
        let total = b.verified_tasks_total;
        self.append_audit(b"BOT_TASK_RECEIPT", total, u64::from(success));
        Ok(())
    }

    /// Create a hiring contract & allocate its associated VTX Agent Budget (Chapters 4, 5, 9).
    /// When `budget_cap > 0` and funding mode uses hirer funds (`Budgeted` / `UserFunded` / `Hybrid`),
    /// freezes the authorized cap inside `VtxLedger` so concurrent overspend is impossible!
    #[allow(clippy::too_many_arguments)]
    pub fn hire_bot(
        &mut self,
        ledger: &mut VtxLedger,
        hirer_account_id: u64,
        actor_is_bot: bool,
        agent_id: &[u8],
        meeting_id: &[u8],
        asset_id: u32,
        hire_mode: HireMode,
        license_grant: LicenseGrantKind,
        funding_mode: FundingMode,
        hybrid_token_source: FundingMode,
        hybrid_compute_source: FundingMode,
        budget_cap: u64,
        per_task_cap: u64,
        compute_cap: u64,
        max_concurrency: u32,
        max_exec_ms: u64,
        now_ms: u64,
        ttl_ms: u64,
        idem_key: &[u8],
    ) -> Result<(u64, u64), VtxError> {
        // Chapter 13: A Bot MUST NOT hire another Bot without explicit human authorization.
        if actor_is_bot {
            self.append_audit(b"DENY_BOT_SELF_HIRE", hirer_account_id, 0);
            return Err(VtxError::PrivilegeEscalation);
        }
        if ttl_ms == 0 || max_concurrency == 0 {
            return Err(VtxError::InvalidInput);
        }
        let bot = *self.find_bot(agent_id).ok_or(VtxError::NotFound)?;
        if bot.security_status == BotSecurityStatus::Revoked
            || bot.security_status == BotSecurityStatus::Quarantined
            || bot.online_status == BotOnlineStatus::Offline
        {
            return Err(VtxError::AccountSuspended);
        }

        let c_slot = self
            .contracts
            .iter()
            .position(|c| !c.in_use)
            .ok_or(VtxError::CapacityExceeded)?;
        let b_slot = self
            .budgets
            .iter()
            .position(|b| !b.in_use)
            .ok_or(VtxError::CapacityExceeded)?;

        let payer_account = match funding_mode {
            FundingMode::SelfFunded => bot.vendor_account_id,
            FundingMode::UserFunded | FundingMode::Budgeted | FundingMode::Hybrid => {
                hirer_account_id
            }
        };

        // Freeze authorized budget cap inside the real VtxLedger so funds cannot be double-spent.
        if budget_cap > 0 {
            let _ = ledger.freeze(payer_account, payer_account, asset_id, budget_cap, idem_key, now_ms)?;
        }

        let contract_id = self.next_contract_id;
        let budget_id = self.next_budget_id;
        self.next_contract_id = self
            .next_contract_id
            .checked_add(1)
            .ok_or(VtxError::ArithmeticOverflow)?;
        self.next_budget_id = self
            .next_budget_id
            .checked_add(1)
            .ok_or(VtxError::ArithmeticOverflow)?;

        let mut c = HiringContract::empty();
        c.in_use = true;
        c.contract_id = contract_id;
        c.agent_id_len = bot.agent_id_len;
        c.agent_id = bot.agent_id;
        c.vendor_account_id = bot.vendor_account_id;
        c.hirer_account_id = hirer_account_id;
        c.meeting_id_len = copy_fixed(meeting_id, &mut c.meeting_id)?;
        c.hire_mode = hire_mode;
        c.license_grant = license_grant;
        c.grants_third_party_account = false;
        c.grants_private_api_keys = false;
        c.grants_unlimited_inference = false;
        c.funding_mode = funding_mode;
        c.hybrid_token_source = hybrid_token_source;
        c.hybrid_compute_source = hybrid_compute_source;
        c.state = AgentLifecycleState::Hired;
        c.budget_id = budget_id;
        c.asset_id = asset_id;
        c.created_ms = now_ms;
        c.expires_ms = now_ms
            .checked_add(ttl_ms)
            .ok_or(VtxError::ArithmeticOverflow)?;

        let mut bg = AgentBudget::empty();
        bg.in_use = true;
        bg.budget_id = budget_id;
        bg.contract_id = contract_id;
        bg.owner_account_id = payer_account;
        bg.asset_id = asset_id;
        bg.total_cap = budget_cap;
        bg.per_meeting_cap = budget_cap;
        bg.per_task_cap = if per_task_cap == 0 {
            budget_cap
        } else {
            per_task_cap.min(budget_cap)
        };
        bg.daily_cap = budget_cap;
        bg.weekly_cap = budget_cap;
        bg.model_cap = budget_cap;
        bg.vendor_cap = budget_cap;
        bg.compute_cap = if compute_cap == 0 {
            budget_cap
        } else {
            compute_cap.min(budget_cap)
        };
        bg.max_concurrency = max_concurrency;
        bg.max_exec_ms = max_exec_ms;

        self.contracts[c_slot] = c;
        self.budgets[b_slot] = bg;
        self.append_audit(b"CONTRACT_HIRE", contract_id, budget_cap);
        Ok((contract_id, budget_id))
    }

    pub fn find_contract(&self, contract_id: u64) -> Option<&HiringContract> {
        self.contracts
            .iter()
            .find(|c| c.in_use && c.contract_id == contract_id)
    }

    pub fn find_budget(&self, budget_id: u64) -> Option<&AgentBudget> {
        self.budgets
            .iter()
            .find(|b| b.in_use && b.budget_id == budget_id)
    }

    /// Strict 7-state agent lifecycle transition (Chapter 11).
    pub fn transition_contract(
        &mut self,
        contract_id: u64,
        next: AgentLifecycleState,
    ) -> Result<AgentLifecycleState, VtxError> {
        let idx = self
            .contracts
            .iter()
            .position(|c| c.in_use && c.contract_id == contract_id)
            .ok_or(VtxError::NotFound)?;
        let cur = self.contracts[idx].state;
        if !cur.can_transition_to(next) {
            return Err(VtxError::InvalidInput);
        }
        self.contracts[idx].state = next;
        self.append_audit(b"CONTRACT_STATE", contract_id, next as u64);
        Ok(next)
    }

    /// Issue a temporary meeting/task V-Agent Passport for a hired contract and advance
    /// lifecycle `HIRED -> AUTHORIZED` automatically when in `HIRED` state.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_contract_passport(
        &mut self,
        contract_id: u64,
        hirer_label: &[u8],
        permissions: u32,
        plugin_scope: u32,
        pubkey_fingerprint: [u8; 32],
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<VAgentPassport, VtxError> {
        let c = *self.find_contract(contract_id).ok_or(VtxError::NotFound)?;
        if c.state == AgentLifecycleState::Suspended
            || c.state == AgentLifecycleState::Completed
            || c.state == AgentLifecycleState::Terminated
        {
            return Err(VtxError::AccountSuspended);
        }
        let bot = *self.find_bot(c.agent_id_bytes()).ok_or(VtxError::NotFound)?;
        let p = self.passports.issue_passport(
            c.agent_id_bytes(),
            bot.vendor_id_bytes(),
            hirer_label,
            c.meeting_id_bytes(),
            c.contract_id,
            c.budget_id,
            bot.capability_bits,
            permissions,
            plugin_scope,
            pubkey_fingerprint,
            now_ms,
            ttl_ms,
        )?;
        if c.state == AgentLifecycleState::Hired {
            let _ = self.transition_contract(contract_id, AgentLifecycleState::Authorized);
        }
        self.append_audit(b"PASSPORT_ISSUE", p.passport_id, contract_id);
        Ok(p)
    }

    /// Bind an authorized market Bot to an application/plugin with explicit scoped tools
    /// (Chapter 8: never grants all plugin permissions by default; isolates data context per session).
    #[allow(clippy::too_many_arguments)]
    pub fn bind_plugin_bot(
        &mut self,
        plugin_id: &[u8],
        contract_id: u64,
        allowed_tool_mask: u32,
        user_scope: &[u8],
        org_scope: &[u8],
        meeting_scope: &[u8],
        long_term: bool,
    ) -> Result<u64, VtxError> {
        // Never allow wildcard "all bits" default grant.
        if allowed_tool_mask == 0 || allowed_tool_mask == u32::MAX {
            return Err(VtxError::PrivilegeEscalation);
        }
        let c = *self.find_contract(contract_id).ok_or(VtxError::NotFound)?;
        let slot = self
            .plugin_bindings
            .iter()
            .position(|b| !b.in_use)
            .ok_or(VtxError::CapacityExceeded)?;
        let mut h = Sha256::new();
        h.update(b"VTX-PLUGIN-CTX-v1\0");
        h.update(plugin_id);
        h.update(b"|");
        h.update(user_scope);
        h.update(b"|");
        h.update(org_scope);
        h.update(b"|");
        h.update(meeting_scope);
        let ctx_hash = h.finalize();

        let id = self.next_binding_id;
        self.next_binding_id = self
            .next_binding_id
            .checked_add(1)
            .ok_or(VtxError::ArithmeticOverflow)?;
        let mut pb = PluginBotBinding::empty();
        pb.in_use = true;
        pb.binding_id = id;
        pb.plugin_id_len = copy_fixed(plugin_id, &mut pb.plugin_id)?;
        pb.agent_id_len = c.agent_id_len;
        pb.agent_id = c.agent_id;
        pb.contract_id = contract_id;
        pb.allowed_tool_mask = allowed_tool_mask;
        pb.data_context_hash = ctx_hash;
        pb.long_term = long_term;
        pb.active = true;
        self.plugin_bindings[slot] = pb;
        self.append_audit(b"PLUGIN_BIND", id, allowed_tool_mask as u64);
        Ok(id)
    }

    pub fn verify_plugin_tool_access(
        &self,
        binding_id: u64,
        required_tool_bit: u32,
        expected_ctx_hash: &[u8; 32],
    ) -> Result<(), VtxError> {
        let pb = self
            .plugin_bindings
            .iter()
            .find(|b| b.in_use && b.binding_id == binding_id && b.active)
            .ok_or(VtxError::Unauthorized)?;
        if pb.data_context_hash != *expected_ctx_hash {
            return Err(VtxError::PrivilegeEscalation);
        }
        if (pb.allowed_tool_mask & required_tool_bit) != required_tool_bit {
            return Err(VtxError::PrivilegeEscalation);
        }
        Ok(())
    }

    fn meter_idem_digest(contract_id: u64, idem_key: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"VTX-METER-IDEM-v1\0");
        h.update(&contract_id.to_le_bytes());
        h.update(idem_key);
        h.finalize()
    }

    /// Reserve budget prior to launching an inference/tool step (prevents concurrent overspend).
    pub fn reserve_budget(&mut self, budget_id: u64, amount: u64) -> Result<(), VtxError> {
        let bg = self
            .budgets
            .iter_mut()
            .find(|b| b.in_use && b.budget_id == budget_id)
            .ok_or(VtxError::NotFound)?;
        if bg.exhausted {
            return Err(VtxError::BudgetExhausted);
        }
        if bg.active_concurrency >= bg.max_concurrency {
            return Err(VtxError::RateLimited);
        }
        if amount > bg.per_task_cap || amount > bg.remaining() {
            bg.exhausted = true;
            bg.task_state_checkpointed = true;
            return Err(VtxError::BudgetExhausted);
        }
        bg.reserved = bg
            .reserved
            .checked_add(amount)
            .ok_or(VtxError::ArithmeticOverflow)?;
        bg.active_concurrency = bg.active_concurrency.saturating_add(1);
        Ok(())
    }

    /// Release reservation cleanly if a task fails before consuming resources.
    pub fn release_reservation_on_failure(&mut self, budget_id: u64, amount: u64) -> Result<(), VtxError> {
        let bg = self
            .budgets
            .iter_mut()
            .find(|b| b.in_use && b.budget_id == budget_id)
            .ok_or(VtxError::NotFound)?;
        bg.reserved = bg.reserved.saturating_sub(amount);
        bg.active_concurrency = bg.active_concurrency.saturating_sub(1);
        Ok(())
    }

    /// Atomically meter real Token + Compute + Tool usage against the contract's funding source
    /// and budget, settling into `VtxLedger` with idempotency deduplication (Chapters 5, 9, 10).
    #[allow(clippy::too_many_arguments)]
    pub fn meter_and_debit(
        &mut self,
        ledger: &mut VtxLedger,
        contract_id: u64,
        vendor: &[u8],
        model: &[u8],
        metrics: &UsageMetrics,
        reserved_release: u64,
        idem_key: &[u8],
        now_ms: u64,
    ) -> Result<u64, VtxError> {
        if idem_key.is_empty() {
            return Err(VtxError::InvalidInput);
        }
        // Idempotent metering check: return prior committed cost without double-debiting!
        let digest = Self::meter_idem_digest(contract_id, idem_key);
        for i in 0..MAX_METER_IDEM {
            if self.meter_idem_hashes[i] == digest {
                return Ok(self.meter_idem_costs[i]);
            }
        }

        let c = *self.find_contract(contract_id).ok_or(VtxError::NotFound)?;
        if c.state != AgentLifecycleState::Active && c.state != AgentLifecycleState::Authorized {
            return Err(VtxError::AccountSuspended);
        }
        let rc = *self
            .find_rate_card(vendor, model)
            .ok_or(VtxError::NotFound)?;
        let (tok_cost, comp_cost, total_cost) = rc.compute_cost(metrics)?;

        let b_idx = self
            .budgets
            .iter()
            .position(|b| b.in_use && b.budget_id == c.budget_id)
            .ok_or(VtxError::NotFound)?;
        let bg = &mut self.budgets[b_idx];

        // Release any pre-reserved hold first before checking actual charge.
        if reserved_release > 0 {
            bg.reserved = bg.reserved.saturating_sub(reserved_release);
            bg.active_concurrency = bg.active_concurrency.saturating_sub(1);
        }

        // Enforce execution time limit and budget caps (never auto-top-up!).
        let next_exec = bg.elapsed_exec_ms.saturating_add(metrics.exec_ms);
        if bg.max_exec_ms > 0 && next_exec > bg.max_exec_ms {
            bg.exhausted = true;
            bg.task_state_checkpointed = true;
            self.append_audit(b"BUDGET_TIME_EXHAUSTED", c.budget_id, next_exec);
            return Err(VtxError::BudgetExhausted);
        }
        let next_comp = bg
            .compute_spent
            .checked_add(comp_cost)
            .ok_or(VtxError::ArithmeticOverflow)?;
        if total_cost > bg.remaining() || total_cost > bg.per_task_cap || next_comp > bg.compute_cap {
            bg.exhausted = true;
            bg.task_state_checkpointed = true;
            self.append_audit(b"BUDGET_EXHAUSTED", c.budget_id, total_cost);
            return Err(VtxError::BudgetExhausted);
        }

        // Settle integer units in VtxLedger: unfreeze from payer -> consume into SYS_CONSUMED.
        if total_cost > 0 {
            let mut unf_idem = [0u8; 32];
            let mut con_idem = [0u8; 32];
            let klen = idem_key.len().min(28);
            unf_idem[0..4].copy_from_slice(b"unf-");
            unf_idem[4..4 + klen].copy_from_slice(&idem_key[..klen]);
            con_idem[0..4].copy_from_slice(b"con-");
            con_idem[4..4 + klen].copy_from_slice(&idem_key[..klen]);
            let payer = bg.owner_account_id;
            let asset_id = bg.asset_id;
            let _ = ledger.unfreeze(payer, payer, asset_id, total_cost, &unf_idem[..4 + klen], now_ms)?;
            let _ = ledger.consume(payer, payer, asset_id, total_cost, &con_idem[..4 + klen], now_ms)?;
        }

        bg.spent = bg
            .spent
            .checked_add(total_cost)
            .ok_or(VtxError::ArithmeticOverflow)?;
        bg.compute_spent = next_comp;
        bg.elapsed_exec_ms = next_exec;
        if bg.remaining() == 0 {
            bg.exhausted = true;
            bg.task_state_checkpointed = true;
        }

        // Record strictly separated funding-source buckets (Chapter 5).
        match c.funding_mode {
            FundingMode::SelfFunded => {
                bg.funding_totals.self_funded_units =
                    bg.funding_totals.self_funded_units.saturating_add(total_cost);
                self.total_funding.self_funded_units =
                    self.total_funding.self_funded_units.saturating_add(total_cost);
            }
            FundingMode::UserFunded => {
                bg.funding_totals.user_funded_units =
                    bg.funding_totals.user_funded_units.saturating_add(total_cost);
                self.total_funding.user_funded_units =
                    self.total_funding.user_funded_units.saturating_add(total_cost);
            }
            FundingMode::Budgeted => {
                bg.funding_totals.budgeted_units =
                    bg.funding_totals.budgeted_units.saturating_add(total_cost);
                self.total_funding.budgeted_units =
                    self.total_funding.budgeted_units.saturating_add(total_cost);
            }
            FundingMode::Hybrid => {
                // Separate token source vs compute source explicitly.
                match c.hybrid_token_source {
                    FundingMode::SelfFunded => {
                        bg.funding_totals.self_funded_units =
                            bg.funding_totals.self_funded_units.saturating_add(tok_cost);
                        self.total_funding.self_funded_units =
                            self.total_funding.self_funded_units.saturating_add(tok_cost);
                    }
                    FundingMode::UserFunded => {
                        bg.funding_totals.user_funded_units =
                            bg.funding_totals.user_funded_units.saturating_add(tok_cost);
                        self.total_funding.user_funded_units =
                            self.total_funding.user_funded_units.saturating_add(tok_cost);
                    }
                    _ => {
                        bg.funding_totals.budgeted_units =
                            bg.funding_totals.budgeted_units.saturating_add(tok_cost);
                        self.total_funding.budgeted_units =
                            self.total_funding.budgeted_units.saturating_add(tok_cost);
                    }
                }
                match c.hybrid_compute_source {
                    FundingMode::SelfFunded => {
                        bg.funding_totals.self_funded_units =
                            bg.funding_totals.self_funded_units.saturating_add(comp_cost);
                        self.total_funding.self_funded_units =
                            self.total_funding.self_funded_units.saturating_add(comp_cost);
                    }
                    FundingMode::UserFunded => {
                        bg.funding_totals.user_funded_units =
                            bg.funding_totals.user_funded_units.saturating_add(comp_cost);
                        self.total_funding.user_funded_units =
                            self.total_funding.user_funded_units.saturating_add(comp_cost);
                    }
                    _ => {
                        bg.funding_totals.budgeted_units =
                            bg.funding_totals.budgeted_units.saturating_add(comp_cost);
                        self.total_funding.budgeted_units =
                            self.total_funding.budgeted_units.saturating_add(comp_cost);
                    }
                }
            }
        }

        let slot = self.meter_idem_cursor % MAX_METER_IDEM;
        self.meter_idem_hashes[slot] = digest;
        self.meter_idem_costs[slot] = total_cost;
        self.meter_idem_cursor = self.meter_idem_cursor.wrapping_add(1);
        self.total_meter_events = self.total_meter_events.saturating_add(1);
        self.append_audit(b"METER_DEBIT", contract_id, total_cost);
        Ok(total_cost)
    }

    /// Explicit user-authorized budget top-up (Chapter 9: NEVER automatic, MUST NOT be invoked by Bot).
    pub fn approve_budget_topup(
        &mut self,
        ledger: &mut VtxLedger,
        approver_account_id: u64,
        actor_is_bot: bool,
        budget_id: u64,
        extra_units: u64,
        idem_key: &[u8],
        now_ms: u64,
    ) -> Result<u64, VtxError> {
        if actor_is_bot {
            self.append_audit(b"DENY_BOT_AUTO_TOPUP", budget_id, extra_units);
            return Err(VtxError::PrivilegeEscalation);
        }
        if extra_units == 0 {
            return Err(VtxError::InvalidInput);
        }
        let b_idx = self
            .budgets
            .iter()
            .position(|b| b.in_use && b.budget_id == budget_id)
            .ok_or(VtxError::NotFound)?;
        let owner = self.budgets[b_idx].owner_account_id;
        if approver_account_id != owner {
            return Err(VtxError::Unauthorized);
        }
        let asset_id = self.budgets[b_idx].asset_id;
        let _ = ledger.freeze(owner, owner, asset_id, extra_units, idem_key, now_ms)?;
        let bg = &mut self.budgets[b_idx];
        bg.total_cap = bg
            .total_cap
            .checked_add(extra_units)
            .ok_or(VtxError::ArithmeticOverflow)?;
        bg.per_meeting_cap = bg.per_meeting_cap.saturating_add(extra_units);
        bg.daily_cap = bg.daily_cap.saturating_add(extra_units);
        bg.weekly_cap = bg.weekly_cap.saturating_add(extra_units);
        bg.compute_cap = bg.compute_cap.saturating_add(extra_units);
        bg.approved_topups = bg.approved_topups.saturating_add(1);
        bg.exhausted = false;
        let new_cap = bg.total_cap;
        self.append_audit(b"BUDGET_TOPUP", budget_id, extra_units);
        Ok(new_cap)
    }

    /// Close contract, revoke meeting passports (preserving base Bot identity), and atomically
    /// refund all unused frozen budget back to the funding owner's available balance!
    pub fn settle_and_close_contract(
        &mut self,
        ledger: &mut VtxLedger,
        contract_id: u64,
        final_state: AgentLifecycleState,
        idem_key: &[u8],
        now_ms: u64,
    ) -> Result<u64, VtxError> {
        if final_state != AgentLifecycleState::Completed
            && final_state != AgentLifecycleState::Terminated
        {
            return Err(VtxError::InvalidInput);
        }
        let c_idx = self
            .contracts
            .iter()
            .position(|c| c.in_use && c.contract_id == contract_id)
            .ok_or(VtxError::NotFound)?;
        if self.contracts[c_idx].settled {
            return Ok(0);
        }
        let budget_id = self.contracts[c_idx].budget_id;
        let meeting_id = self.contracts[c_idx].meeting_id;
        let meeting_len = self.contracts[c_idx].meeting_id_len as usize;

        // Revoke all temporary meeting passports for this contract (keep Bot base identity intact).
        let mut to_revoke = [0u64; crate::passport::MAX_PASSPORTS];
        let mut rn = 0usize;
        for p in &self.passports.passports {
            if p.in_use && p.contract_id == contract_id {
                to_revoke[rn] = p.passport_id;
                rn += 1;
            }
        }
        for pid in &to_revoke[..rn] {
            let _ = self.passports.revoke_passport(*pid);
        }
        let _ = &meeting_id[..meeting_len.min(24)];

        // Deactivate temporary plugin bindings tied to this contract.
        for pb in &mut self.plugin_bindings {
            if pb.in_use && pb.contract_id == contract_id && !pb.long_term {
                pb.active = false;
            }
        }

        // Refund unused frozen budget back to owner's available balance in VtxLedger.
        let b_idx = self
            .budgets
            .iter()
            .position(|b| b.in_use && b.budget_id == budget_id)
            .ok_or(VtxError::NotFound)?;
        let refund = self.budgets[b_idx]
            .total_cap
            .saturating_sub(self.budgets[b_idx].spent)
            .saturating_sub(self.budgets[b_idx].refunded);
        if refund > 0 {
            let owner = self.budgets[b_idx].owner_account_id;
            let asset_id = self.budgets[b_idx].asset_id;
            let _ = ledger.unfreeze(owner, owner, asset_id, refund, idem_key, now_ms)?;
            self.budgets[b_idx].refunded = self.budgets[b_idx].refunded.saturating_add(refund);
            self.budgets[b_idx].reserved = 0;
        }
        self.contracts[c_idx].state = final_state;
        self.contracts[c_idx].settled = true;
        self.append_audit(b"CONTRACT_SETTLE", contract_id, refund);
        Ok(refund)
    }

    pub fn summary(&self, now_ms: u64) -> MercatusSummary {
        let bots_registered = self.bots.iter().filter(|b| b.in_use).count() as u32;
        let contracts_active = self
            .contracts
            .iter()
            .filter(|c| {
                c.in_use
                    && c.state != AgentLifecycleState::Completed
                    && c.state != AgentLifecycleState::Terminated
            })
            .count() as u32;
        let budgets_active = self
            .budgets
            .iter()
            .filter(|b| b.in_use && !b.exhausted && b.remaining() > 0)
            .count() as u32;
        let plugin_bindings_active = self
            .plugin_bindings
            .iter()
            .filter(|p| p.in_use && p.active)
            .count() as u32;
        MercatusSummary {
            live_market_enabled: VTX_LIVE_MARKET_ENABLED,
            market_count: 4,
            bots_registered,
            contracts_active,
            budgets_active,
            passports_active: self.passports.active_count(now_ms),
            plugin_bindings_active,
            total_self_funded_spent: self.total_funding.self_funded_units,
            total_user_funded_spent: self.total_funding.user_funded_units,
            total_budgeted_spent: self.total_funding.budgeted_units,
            total_meter_events: self.total_meter_events,
            audit_tail: self.audit_tail,
        }
    }
}
