//! Rust `#![no_std]` adapter contracts for Veltrix Federation subsystems:
//! - Identity (`/v1/identity/*`)
//! - Vault (`/v1/vault/*` + endpoint crypto custody)
//! - Pulse (`/v1/pulse/*` + `/v1/pulse/ws`)
//! - Sovereign (`/v1/sovereign/*`)
//! - Treaty (`/v1/treaty/*` + `/federation/v1/*`)

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::boundary::{
    EncryptionSuite, ExecutionLocality, GovernanceMode, SecurityBoundaryPolicy,
    SignedPeerDescriptor, TrustAnchorRegistry,
};
use crate::json::JsonValue;
use crate::vcp::{FederationEnvelope, PulseEnvelope};
use crate::SdkError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityType {
    Human,
    Agent,
    Device,
    Organization,
    Service,
}

impl IdentityType {
    pub fn as_str(self) -> &'static str {
        match self {
            IdentityType::Human => "HUMAN",
            IdentityType::Agent => "AGENT",
            IdentityType::Device => "DEVICE",
            IdentityType::Organization => "ORGANIZATION",
            IdentityType::Service => "SERVICE",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityLifecycle {
    Pending,
    Active,
    Suspended,
    Compromised,
    Revoked,
    Archived,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityRegisterReq {
    pub identity_type: IdentityType,
    pub display_name: String,
    pub controller_id: Option<String>,
    pub alias_type: Option<String>,
    pub alias_value: Option<String>,
    pub metadata: BTreeMap<String, JsonValue>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityChallenge {
    pub challenge_id: String,
    pub identity_id: String,
    pub key_id: String,
    pub challenge: String,
    pub service: String,
    pub purpose: String,
    pub expires_at: String,
}

impl IdentityChallenge {
    /// Canonical JSON bytes signed by endpoint Ed25519 key (`identity/crypto.py::challenge_payload`).
    pub fn canonical_signing_bytes(&self) -> String {
        let mut m = BTreeMap::new();
        m.insert(
            "protocol".to_string(),
            JsonValue::Str(crate::PROTOCOL_IDENTITY.to_string()),
        );
        m.insert("kind".to_string(), JsonValue::Str("challenge".to_string()));
        m.insert(
            "challenge_id".to_string(),
            JsonValue::Str(self.challenge_id.clone()),
        );
        m.insert(
            "identity_id".to_string(),
            JsonValue::Str(self.identity_id.clone()),
        );
        m.insert("key_id".to_string(), JsonValue::Str(self.key_id.clone()));
        m.insert(
            "challenge".to_string(),
            JsonValue::Str(self.challenge.clone()),
        );
        m.insert("service".to_string(), JsonValue::Str(self.service.clone()));
        m.insert("purpose".to_string(), JsonValue::Str(self.purpose.clone()));
        m.insert(
            "expires_at".to_string(),
            JsonValue::Str(self.expires_at.clone()),
        );
        JsonValue::Object(m).to_canonical_json()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentitySessionToken {
    pub token: String,
    pub identity_id: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialVerifyResult {
    pub ok: bool,
    pub credential_id: String,
    pub issuer_id: String,
    pub subject_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultKeyType {
    IdentitySigning,
    IdentityEncryption,
    DeviceEncryption,
    AgentEncryption,
    DomainSigning,
    DomainStorage,
    Session,
    Group,
    Recovery,
}

impl VaultKeyType {
    pub fn as_str(self) -> &'static str {
        match self {
            VaultKeyType::IdentitySigning => "identity_signing",
            VaultKeyType::IdentityEncryption => "identity_encryption",
            VaultKeyType::DeviceEncryption => "device_encryption",
            VaultKeyType::AgentEncryption => "agent_encryption",
            VaultKeyType::DomainSigning => "domain_signing",
            VaultKeyType::DomainStorage => "domain_storage",
            VaultKeyType::Session => "session",
            VaultKeyType::Group => "group",
            VaultKeyType::Recovery => "recovery",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultPublicKeyRegistration {
    pub owner_identity_id: String,
    pub domain_id: String,
    pub group_id: Option<String>,
    pub key_type: VaultKeyType,
    pub algorithm: String,
    pub key_purpose: String,
    pub public_key_b64: String,
    pub secure_storage_reference: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultKeyRecord {
    pub key_id: String,
    pub owner_identity_id: String,
    pub domain_id: String,
    pub algorithm: String,
    pub public_key_b64: String,
    pub status: String,
    pub version: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainVaultPolicy {
    pub domain_id: String,
    pub governance_mode: GovernanceMode,
    pub encryption_suite: EncryptionSuite,
    pub managed_crypto_allowed: bool,
    pub server_group_state_allowed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultGroupMetadata {
    pub group_id: String,
    pub domain_id: String,
    pub epoch: u64,
    pub member_identity_ids: Vec<String>,
    pub last_commit_message_id: Option<String>,
    pub state_ref: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PulsePublishResult {
    pub ok: bool,
    pub duplicate: bool,
    pub message_id: String,
    pub delivery_state: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PulseSession {
    pub session_id: String,
    pub identity_id: String,
    pub domain_id: String,
    pub node_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyEvalRequest {
    pub subject_identity_id: String,
    pub subject_type: String,
    pub requested_action: String,
    pub source_domain_id: String,
    pub target_domain_id: String,
    pub resource_id: Option<String>,
    pub policy_version: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyDecision {
    pub decision: bool,
    pub reason_code: String,
    pub decision_id: String,
    pub requires_approval: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreatyProposalSummary {
    pub proposal_id: String,
    pub treaty_id: String,
    pub from_domain_id: String,
    pub to_domain_id: String,
    pub canonical_digest: String,
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreatyHandshakeChallenge {
    pub protocol_version: String,
    pub from_domain_id: String,
    pub to_domain_id: String,
    pub nonce: String,
    pub timestamp: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreatyHandshakeResponse {
    pub from_domain_id: String,
    pub nonce: String,
    pub signature_b64url: String,
    pub public_key_b64url: String,
}

impl TreatyHandshakeChallenge {
    /// Canonical handshake signing string (`treaty/veltrix_treaty/engine.py::handshake_respond`).
    pub fn signing_string(&self) -> String {
        format!("{}:{}:{}", self.nonce, self.from_domain_id, self.to_domain_id)
    }
}

/// Abstract TLS 1.3 HTTP control-plane transport contract.
///
/// Implementations on VOS wrap `VeltrixTcpStream` + `crates/tls` (`rustls 1.3`).
pub trait FederationTransport {
    fn endpoint_base_url(&self) -> &str;
    fn request_json(
        &mut self,
        method: &str,
        path: &str,
        bearer_token: Option<&str>,
        body_json: Option<&str>,
    ) -> Result<(u16, String), SdkError>;
}

/// Identity adapter contract (`/v1/identity/*`).
/// Private Ed25519 keys remain `LocalEndpointOnly`.
pub trait IdentityAdapter {
    const AUTH_LOCALITY: ExecutionLocality = ExecutionLocality::LocalEndpointOnly;
    fn register_identity(&mut self, req: &IdentityRegisterReq) -> Result<String, SdkError>;
    fn request_challenge(
        &mut self,
        identity_id: &str,
        key_id: &str,
        service: &str,
    ) -> Result<IdentityChallenge, SdkError>;
    fn verify_challenge(
        &mut self,
        identity_id: &str,
        key_id: &str,
        challenge_id: &str,
        signature_b64url: &str,
    ) -> Result<IdentitySessionToken, SdkError>;
    fn verify_credential_json(&mut self, credential_json: &str) -> Result<CredentialVerifyResult, SdkError>;
}

/// Vault adapter contract (`/v1/vault/*`).
/// Server-side decryption is unconditionally prohibited (`ExecutionLocality::ForbiddenAlways`).
pub trait VaultAdapter {
    const CRYPTO_LOCALITY: ExecutionLocality = ExecutionLocality::LocalEndpointOnly;
    fn register_public_key(
        &mut self,
        bearer: &str,
        mode: GovernanceMode,
        reg: &VaultPublicKeyRegistration,
    ) -> Result<VaultKeyRecord, SdkError>;
    fn fetch_public_keys(
        &mut self,
        bearer: &str,
        identity_id: &str,
    ) -> Result<Vec<VaultKeyRecord>, SdkError>;
    fn get_domain_policy(
        &mut self,
        bearer: &str,
        domain_id: &str,
    ) -> Result<DomainVaultPolicy, SdkError>;
    fn store_ciphertext_envelope(
        &mut self,
        bearer: &str,
        envelope_json: &str,
    ) -> Result<String, SdkError>;
    fn upsert_group_metadata(
        &mut self,
        bearer: &str,
        mode: GovernanceMode,
        group: &VaultGroupMetadata,
    ) -> Result<VaultGroupMetadata, SdkError>;
}

/// Pulse adapter contract (`/v1/pulse/*` & WS control plane).
/// Ciphertext only; plaintext transport forbidden.
pub trait PulseAdapter {
    const ROUTING_LOCALITY: ExecutionLocality = ExecutionLocality::RemoteControlPlaneOverTls;
    fn open_session(
        &mut self,
        bearer: &str,
        domain_id: &str,
        node_id: Option<&str>,
    ) -> Result<PulseSession, SdkError>;
    fn close_session(&mut self, bearer: &str, session_id: &str) -> Result<(), SdkError>;
    fn publish_ciphertext(
        &mut self,
        bearer: &str,
        envelope: &PulseEnvelope,
    ) -> Result<PulsePublishResult, SdkError>;
    fn ack_message(
        &mut self,
        bearer: &str,
        message_id: &str,
        level: &str,
    ) -> Result<(), SdkError>;
}

/// Sovereign governance adapter contract (`/v1/sovereign/*`).
/// Fail-closed deny whenever unavailable or invariant violated.
pub trait SovereignAdapter {
    fn evaluate_policy(
        &mut self,
        bearer: &str,
        req: &PolicyEvalRequest,
    ) -> Result<PolicyDecision, SdkError>;
    fn assert_allowed(&mut self, bearer: &str, req: &PolicyEvalRequest) -> Result<(), SdkError> {
        let dec = self.evaluate_policy(bearer, req)?;
        if !dec.decision {
            return Err(SdkError::GovernanceViolation("sovereign_policy_denied"));
        }
        Ok(())
    }
}

/// Treaty cross-domain federation adapter contract (`/v1/treaty/*` & `/federation/v1/*`).
pub trait TreatyAdapter {
    const DISCOVERY_VERIFY_LOCALITY: ExecutionLocality =
        ExecutionLocality::LocalVerifyAfterRemoteFetch;
    fn fetch_peer_descriptor(&mut self, endpoint_url: &str)
        -> Result<SignedPeerDescriptor, SdkError>;
    fn send_federation_envelope(
        &mut self,
        bearer: &str,
        envelope: &FederationEnvelope,
    ) -> Result<String, SdkError>;
    fn verify_inbound_envelope(
        &self,
        local_domain_id: &str,
        anchors: &TrustAnchorRegistry,
        raw_json: &str,
        max_bytes: usize,
    ) -> Result<FederationEnvelope, SdkError>;
}

/// Security-enforcing wrapper around any `FederationTransport` implementation.
///
/// Guarantees:
/// 1. Endpoint URL passes `SecurityBoundaryPolicy` (TLS 1.3 required, SSRF blocked).
/// 2. Protocol-forbidden actions (`vault.decrypt_e2e`, `pulse.server_decrypt`, etc.) are rejected locally.
/// 3. Outbound JSON payloads contain no plaintext/private-key fields.
/// 4. Vault key enrollment obeys `GovernanceMode` custody constraints.
pub struct BoundaryCheckedClient<T: FederationTransport> {
    pub policy: SecurityBoundaryPolicy,
    pub transport: T,
}

impl<T: FederationTransport> BoundaryCheckedClient<T> {
    pub fn new(policy: SecurityBoundaryPolicy, transport: T) -> Result<Self, SdkError> {
        policy.check_remote_endpoint(transport.endpoint_base_url())?;
        Ok(Self { policy, transport })
    }

    pub fn post_checked(
        &mut self,
        path: &str,
        bearer: Option<&str>,
        json_body: &str,
    ) -> Result<(u16, String), SdkError> {
        self.policy
            .check_remote_endpoint(self.transport.endpoint_base_url())?;
        if path.contains("/decrypt") || path.contains("server_decrypt") {
            return Err(SdkError::SecurityBoundaryViolation(
                "vault_server_decrypt_endpoint_forbidden",
            ));
        }
        let parsed = JsonValue::parse(json_body)?;
        if let Some(obj) = parsed.as_object() {
            self.policy.validate_outbound_payload(obj)?;
        }
        self.transport
            .request_json("POST", path, bearer, Some(json_body))
    }

    pub fn validate_vault_registration(
        &self,
        mode: GovernanceMode,
        reg: &VaultPublicKeyRegistration,
    ) -> Result<(), SdkError> {
        self.policy
            .check_vault_custody(mode, &reg.secure_storage_reference, false)
    }

    pub fn validate_sovereign_request(&self, req: &PolicyEvalRequest) -> Result<(), SdkError> {
        self.policy.assert_action_allowed(&req.requested_action)?;
        if req.subject_type == "agent"
            && (req.requested_action == "agent.authorize"
                || req.requested_action == "agent.mandate.edit")
            && req.resource_id.as_deref() == Some(req.subject_identity_id.as_str())
        {
            return Err(SdkError::GovernanceViolation("agent_cannot_self_authorize"));
        }
        Ok(())
    }

    pub fn validate_treaty_inbound(
        &self,
        local_domain_id: &str,
        anchors: &TrustAnchorRegistry,
        raw_json: &str,
        max_bytes: usize,
    ) -> Result<FederationEnvelope, SdkError> {
        let env = FederationEnvelope::from_json_str(raw_json, max_bytes)?;
        if env.source_domain_id == local_domain_id {
            return Err(SdkError::LoopDetected);
        }
        if !anchors.is_trusted(&env.source_domain_id) {
            return Err(SdkError::UntrustedPeer);
        }
        if !env.origin_signature.is_empty() {
            anchors.verify_peer_signature(
                &env.source_domain_id,
                env.payload_digest.as_bytes(),
                &env.origin_signature,
            )?;
        }
        Ok(env)
    }
}
