//! VCP (`vf-federation/0.1`, `vf-pulse/0.1`, `vf-vault/0.1`) envelope compatibility
//! and V-Mail metadata bridge.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use veltrix_abi::{
    VmailEnvelopeHeader, VMAIL_FLAG_OFFLINE_LOCAL, VMAIL_FLAG_SEALED, VMAIL_FLAG_TLS_PEER,
    VMAIL_MAGIC, VMAIL_MODE_LOCAL_SEALED, VMAIL_MODE_TREATY_HPKE_MLS,
};

use crate::json::{forbid_sensitive_keys, obj_opt_i64, obj_opt_str, JsonValue};
use crate::{
    hex_decode_32, sha256_hex, SdkError, PROTOCOL_FEDERATION, PROTOCOL_PULSE, PROTOCOL_VAULT,
    PULSE_MAX_FAST_BYTES, PULSE_MAX_MESSAGE_BYTES,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PulseChannel {
    Fast,
    Reliable,
    Group,
    Command,
    Stream,
    Event,
}

impl PulseChannel {
    pub fn as_str(self) -> &'static str {
        match self {
            PulseChannel::Fast => "fast",
            PulseChannel::Reliable => "reliable",
            PulseChannel::Group => "group",
            PulseChannel::Command => "command",
            PulseChannel::Stream => "stream",
            PulseChannel::Event => "event",
        }
    }

    pub fn parse(s: &str) -> Result<Self, SdkError> {
        match s {
            "fast" => Ok(PulseChannel::Fast),
            "reliable" => Ok(PulseChannel::Reliable),
            "group" => Ok(PulseChannel::Group),
            "command" => Ok(PulseChannel::Command),
            "stream" => Ok(PulseChannel::Stream),
            "event" => Ok(PulseChannel::Event),
            _ => Err(SdkError::InvalidField("channel_type")),
        }
    }

    pub fn default_delivery_policy(self) -> &'static str {
        match self {
            PulseChannel::Fast => "volatile",
            _ => "at_least_once",
        }
    }

    pub fn max_bytes(self) -> usize {
        match self {
            PulseChannel::Fast => PULSE_MAX_FAST_BYTES,
            _ => PULSE_MAX_MESSAGE_BYTES,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PulseDeliveryState {
    Accepted,
    Persisted,
    Delivered,
    Acknowledged,
    Processed,
    Expired,
    Failed,
}

impl PulseDeliveryState {
    pub fn as_str(self) -> &'static str {
        match self {
            PulseDeliveryState::Accepted => "accepted",
            PulseDeliveryState::Persisted => "persisted",
            PulseDeliveryState::Delivered => "delivered",
            PulseDeliveryState::Acknowledged => "acknowledged",
            PulseDeliveryState::Processed => "processed",
            PulseDeliveryState::Expired => "expired",
            PulseDeliveryState::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FederationDeliveryStage {
    LocalAccepted,
    LocalPersisted,
    RemoteGatewayReceived,
    RemotePersisted,
    RemoteDelivered,
    RecipientAcknowledged,
    ApplicationProcessed,
    Expired,
    Rejected,
    Failed,
}

impl FederationDeliveryStage {
    pub fn as_str(self) -> &'static str {
        match self {
            FederationDeliveryStage::LocalAccepted => "local_accepted",
            FederationDeliveryStage::LocalPersisted => "local_persisted",
            FederationDeliveryStage::RemoteGatewayReceived => "remote_gateway_received",
            FederationDeliveryStage::RemotePersisted => "remote_persisted",
            FederationDeliveryStage::RemoteDelivered => "remote_delivered",
            FederationDeliveryStage::RecipientAcknowledged => "recipient_acknowledged",
            FederationDeliveryStage::ApplicationProcessed => "application_processed",
            FederationDeliveryStage::Expired => "expired",
            FederationDeliveryStage::Rejected => "rejected",
            FederationDeliveryStage::Failed => "failed",
        }
    }

    pub fn parse(s: &str) -> Result<Self, SdkError> {
        match s {
            "local_accepted" => Ok(FederationDeliveryStage::LocalAccepted),
            "local_persisted" => Ok(FederationDeliveryStage::LocalPersisted),
            "remote_gateway_received" => Ok(FederationDeliveryStage::RemoteGatewayReceived),
            "remote_persisted" => Ok(FederationDeliveryStage::RemotePersisted),
            "remote_delivered" => Ok(FederationDeliveryStage::RemoteDelivered),
            "recipient_acknowledged" => Ok(FederationDeliveryStage::RecipientAcknowledged),
            "application_processed" => Ok(FederationDeliveryStage::ApplicationProcessed),
            "expired" => Ok(FederationDeliveryStage::Expired),
            "rejected" => Ok(FederationDeliveryStage::Rejected),
            "failed" => Ok(FederationDeliveryStage::Failed),
            _ => Err(SdkError::InvalidField("delivery_stage")),
        }
    }
}

/// Canonical `vf-federation/0.1` Treaty Federation Envelope.
///
/// Mirrors `veltrix-federation/treaty/veltrix_treaty/envelope.py`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FederationEnvelope {
    pub protocol_version: String,
    pub federation_message_id: String,
    pub original_message_id: Option<String>,
    pub treaty_id: String,
    pub treaty_version: i64,
    pub source_domain_id: String,
    pub target_domain_id: String,
    pub sender_identity_id: String,
    pub recipient_identity_id: String,
    pub message_type: String,
    pub created_at: String,
    pub expires_at: String,
    pub delivery_policy: String,
    pub correlation_id: Option<String>,
    pub payload_digest: String,
    pub encrypted_payload: String,
    pub encryption_metadata: BTreeMap<String, JsonValue>,
    pub origin_signature: String,
    pub transport_metadata: BTreeMap<String, JsonValue>,
    pub hop_count: i64,
    pub hop_limit: i64,
}

impl FederationEnvelope {
    #[allow(clippy::too_many_arguments)]
    pub fn new_ciphertext(
        federation_message_id: &str,
        treaty_id: &str,
        treaty_version: i64,
        source_domain_id: &str,
        target_domain_id: &str,
        sender_identity_id: &str,
        recipient_identity_id: &str,
        encrypted_payload: &str,
        created_at: &str,
        expires_at: &str,
    ) -> Result<Self, SdkError> {
        let payload_digest = Self::compute_payload_digest(encrypted_payload);
        let env = Self {
            protocol_version: PROTOCOL_FEDERATION.to_string(),
            federation_message_id: federation_message_id.to_string(),
            original_message_id: None,
            treaty_id: treaty_id.to_string(),
            treaty_version,
            source_domain_id: source_domain_id.to_string(),
            target_domain_id: target_domain_id.to_string(),
            sender_identity_id: sender_identity_id.to_string(),
            recipient_identity_id: recipient_identity_id.to_string(),
            message_type: "vcp.federated".to_string(),
            created_at: created_at.to_string(),
            expires_at: expires_at.to_string(),
            delivery_policy: "at_least_once".to_string(),
            correlation_id: None,
            payload_digest,
            encrypted_payload: encrypted_payload.to_string(),
            encryption_metadata: BTreeMap::new(),
            origin_signature: String::new(),
            transport_metadata: BTreeMap::new(),
            hop_count: 0,
            hop_limit: 1,
        };
        env.validate(usize::MAX)?;
        Ok(env)
    }

    /// Matches `digest({"ciphertext": payload})` in `treaty/veltrix_treaty/envelope.py`.
    pub fn compute_payload_digest(encrypted_payload: &str) -> String {
        let mut map = BTreeMap::new();
        map.insert(
            "ciphertext".to_string(),
            JsonValue::Str(encrypted_payload.to_string()),
        );
        let canon = JsonValue::Object(map).to_canonical_json();
        sha256_hex(canon.as_bytes())
    }

    pub fn validate(&self, max_bytes: usize) -> Result<(), SdkError> {
        if self.protocol_version != PROTOCOL_FEDERATION {
            return Err(SdkError::ProtocolMismatch);
        }
        if self.federation_message_id.is_empty() {
            return Err(SdkError::MissingField("federation_message_id"));
        }
        if self.treaty_id.is_empty() {
            return Err(SdkError::MissingField("treaty_id"));
        }
        if self.source_domain_id.is_empty() {
            return Err(SdkError::MissingField("source_domain_id"));
        }
        if self.target_domain_id.is_empty() {
            return Err(SdkError::MissingField("target_domain_id"));
        }
        if self.sender_identity_id.is_empty() {
            return Err(SdkError::MissingField("sender_identity_id"));
        }
        if self.recipient_identity_id.is_empty() {
            return Err(SdkError::MissingField("recipient_identity_id"));
        }
        if self.encrypted_payload.is_empty() {
            return Err(SdkError::MissingField("encrypted_payload"));
        }
        if self.encrypted_payload.len() > max_bytes {
            return Err(SdkError::PayloadTooLarge);
        }
        if self.created_at.is_empty() || self.expires_at.is_empty() {
            return Err(SdkError::MissingField("created_at/expires_at"));
        }
        if self.hop_count < 0 || self.hop_limit < 0 || self.hop_count > self.hop_limit {
            return Err(SdkError::HopLimitExceeded);
        }
        forbid_sensitive_keys(&self.encryption_metadata)?;
        forbid_sensitive_keys(&self.transport_metadata)?;
        let expected = Self::compute_payload_digest(&self.encrypted_payload);
        if self.payload_digest != expected {
            return Err(SdkError::DigestMismatch);
        }
        Ok(())
    }

    pub fn verify_origin_signature(&self, peer_ed25519_pub_b64url: &str) -> Result<(), SdkError> {
        if self.origin_signature.is_empty() {
            return Err(SdkError::SignatureInvalid);
        }
        verify_ed25519_b64url(
            peer_ed25519_pub_b64url,
            self.payload_digest.as_bytes(),
            &self.origin_signature,
        )
    }

    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "protocol_version".to_string(),
            JsonValue::Str(self.protocol_version.clone()),
        );
        m.insert(
            "federation_message_id".to_string(),
            JsonValue::Str(self.federation_message_id.clone()),
        );
        m.insert(
            "original_message_id".to_string(),
            obj_opt_str(&self.original_message_id),
        );
        m.insert("treaty_id".to_string(), JsonValue::Str(self.treaty_id.clone()));
        m.insert("treaty_version".to_string(), JsonValue::Int(self.treaty_version));
        m.insert(
            "source_domain_id".to_string(),
            JsonValue::Str(self.source_domain_id.clone()),
        );
        m.insert(
            "target_domain_id".to_string(),
            JsonValue::Str(self.target_domain_id.clone()),
        );
        m.insert(
            "sender_identity_id".to_string(),
            JsonValue::Str(self.sender_identity_id.clone()),
        );
        m.insert(
            "recipient_identity_id".to_string(),
            JsonValue::Str(self.recipient_identity_id.clone()),
        );
        m.insert(
            "message_type".to_string(),
            JsonValue::Str(self.message_type.clone()),
        );
        m.insert(
            "created_at".to_string(),
            JsonValue::Str(self.created_at.clone()),
        );
        m.insert(
            "expires_at".to_string(),
            JsonValue::Str(self.expires_at.clone()),
        );
        m.insert(
            "delivery_policy".to_string(),
            JsonValue::Str(self.delivery_policy.clone()),
        );
        m.insert("correlation_id".to_string(), obj_opt_str(&self.correlation_id));
        m.insert(
            "payload_digest".to_string(),
            JsonValue::Str(self.payload_digest.clone()),
        );
        m.insert(
            "encrypted_payload".to_string(),
            JsonValue::Str(self.encrypted_payload.clone()),
        );
        m.insert(
            "encryption_metadata".to_string(),
            JsonValue::Object(self.encryption_metadata.clone()),
        );
        m.insert(
            "origin_signature".to_string(),
            JsonValue::Str(self.origin_signature.clone()),
        );
        m.insert(
            "transport_metadata".to_string(),
            JsonValue::Object(self.transport_metadata.clone()),
        );
        m.insert("hop_count".to_string(), JsonValue::Int(self.hop_count));
        m.insert("hop_limit".to_string(), JsonValue::Int(self.hop_limit));
        JsonValue::Object(m)
    }

    pub fn to_canonical_json(&self) -> Result<String, SdkError> {
        self.validate(usize::MAX)?;
        Ok(self.to_json_value().to_canonical_json())
    }

    pub fn from_json_str(raw: &str, max_bytes: usize) -> Result<Self, SdkError> {
        let val = JsonValue::parse(raw)?;
        let obj = val.as_object().ok_or(SdkError::InvalidJson("expected object"))?;
        forbid_sensitive_keys(obj)?;

        let get_req_str = |k: &'static str| -> Result<String, SdkError> {
            match obj.get(k) {
                Some(JsonValue::Str(s)) if !s.is_empty() => Ok(s.clone()),
                Some(_) | None => Err(SdkError::MissingField(k)),
            }
        };
        let get_opt_str = |k: &'static str| -> Result<Option<String>, SdkError> {
            match obj.get(k) {
                None | Some(JsonValue::Null) => Ok(None),
                Some(JsonValue::Str(s)) => Ok(Some(s.clone())),
                Some(_) => Err(SdkError::InvalidField(k)),
            }
        };
        let get_str_or = |k: &'static str, def: &str| -> Result<String, SdkError> {
            match obj.get(k) {
                None | Some(JsonValue::Null) => Ok(def.to_string()),
                Some(JsonValue::Str(s)) => Ok(s.clone()),
                Some(_) => Err(SdkError::InvalidField(k)),
            }
        };
        let get_i64_or = |k: &'static str, def: i64| -> Result<i64, SdkError> {
            match obj.get(k) {
                None | Some(JsonValue::Null) => Ok(def),
                Some(JsonValue::Int(v)) => Ok(*v),
                Some(_) => Err(SdkError::InvalidField(k)),
            }
        };
        let get_map_or = |k: &'static str| -> Result<BTreeMap<String, JsonValue>, SdkError> {
            match obj.get(k) {
                None | Some(JsonValue::Null) => Ok(BTreeMap::new()),
                Some(JsonValue::Object(m)) => Ok(m.clone()),
                Some(_) => Err(SdkError::InvalidField(k)),
            }
        };

        let env = Self {
            protocol_version: get_req_str("protocol_version")?,
            federation_message_id: get_req_str("federation_message_id")?,
            original_message_id: get_opt_str("original_message_id")?,
            treaty_id: get_req_str("treaty_id")?,
            treaty_version: get_i64_or("treaty_version", 1)?,
            source_domain_id: get_req_str("source_domain_id")?,
            target_domain_id: get_req_str("target_domain_id")?,
            sender_identity_id: get_req_str("sender_identity_id")?,
            recipient_identity_id: get_req_str("recipient_identity_id")?,
            message_type: get_str_or("message_type", "vcp.federated")?,
            created_at: get_req_str("created_at")?,
            expires_at: get_req_str("expires_at")?,
            delivery_policy: get_str_or("delivery_policy", "at_least_once")?,
            correlation_id: get_opt_str("correlation_id")?,
            payload_digest: get_req_str("payload_digest")?,
            encrypted_payload: get_req_str("encrypted_payload")?,
            encryption_metadata: get_map_or("encryption_metadata")?,
            origin_signature: get_str_or("origin_signature", "")?,
            transport_metadata: get_map_or("transport_metadata")?,
            hop_count: get_i64_or("hop_count", 0)?,
            hop_limit: get_i64_or("hop_limit", 1)?,
        };
        env.validate(max_bytes)?;
        Ok(env)
    }
}

/// Canonical `vf-pulse/0.1` Envelope matching `pulse/veltrix_pulse/envelope.py`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PulseEnvelope {
    pub protocol_version: String,
    pub message_id: String,
    pub correlation_id: Option<String>,
    pub causation_id: Option<String>,
    pub sender_identity_id: String,
    pub recipient_identity_id: Option<String>,
    pub source_domain_id: String,
    pub target_domain_id: String,
    pub group_id: Option<String>,
    pub channel_type: PulseChannel,
    pub message_type: String,
    pub priority: i64,
    pub created_at: String,
    pub expires_at: Option<String>,
    pub delivery_policy: String,
    pub sequence_number: Option<i64>,
    pub encryption_metadata: BTreeMap<String, JsonValue>,
    pub ciphertext: String,
    pub signature: String,
    pub trace_id: String,
    pub stream_id: Option<String>,
}

impl PulseEnvelope {
    #[allow(clippy::too_many_arguments)]
    pub fn new_ciphertext(
        message_id: &str,
        sender_identity_id: &str,
        recipient_identity_id: Option<&str>,
        source_domain_id: &str,
        target_domain_id: &str,
        channel_type: PulseChannel,
        message_type: &str,
        created_at: &str,
        ciphertext: &str,
        trace_id: &str,
    ) -> Result<Self, SdkError> {
        let mut env = Self {
            protocol_version: PROTOCOL_PULSE.to_string(),
            message_id: message_id.to_string(),
            correlation_id: None,
            causation_id: None,
            sender_identity_id: sender_identity_id.to_string(),
            recipient_identity_id: recipient_identity_id.map(|s| s.to_string()),
            source_domain_id: source_domain_id.to_string(),
            target_domain_id: target_domain_id.to_string(),
            group_id: None,
            channel_type,
            message_type: if message_type.is_empty() {
                "vcp.message".to_string()
            } else {
                message_type.to_string()
            },
            priority: 5,
            created_at: created_at.to_string(),
            expires_at: None,
            delivery_policy: channel_type.default_delivery_policy().to_string(),
            sequence_number: None,
            encryption_metadata: BTreeMap::new(),
            ciphertext: ciphertext.to_string(),
            signature: String::new(),
            trace_id: trace_id.to_string(),
            stream_id: None,
        };
        env.validate()?;
        env.signature = format!("sha256:{}", env.signature_digest());
        Ok(env)
    }

    pub fn validate(&self) -> Result<(), SdkError> {
        if self.protocol_version != PROTOCOL_PULSE {
            return Err(SdkError::ProtocolMismatch);
        }
        if self.sender_identity_id.is_empty()
            || self.source_domain_id.is_empty()
            || self.target_domain_id.is_empty()
        {
            return Err(SdkError::MissingField(
                "sender_identity_id/source_domain_id/target_domain_id",
            ));
        }
        if self.ciphertext.is_empty() {
            return Err(SdkError::PlaintextForbidden("empty_ciphertext"));
        }
        if self.ciphertext.len() > self.channel_type.max_bytes() {
            return Err(SdkError::PayloadTooLarge);
        }
        if self.channel_type == PulseChannel::Group
            && self.group_id.as_deref().unwrap_or("").is_empty()
        {
            return Err(SdkError::MissingField("group_id"));
        }
        let _ = self.subject_for()?;
        forbid_sensitive_keys(&self.encryption_metadata)?;
        Ok(())
    }

    /// Exact subject routing matching `pulse/veltrix_pulse/envelope.py::subject_for`.
    pub fn subject_for(&self) -> Result<String, SdkError> {
        let dom = &self.target_domain_id;
        match self.channel_type {
            PulseChannel::Group => {
                let gid = self
                    .group_id
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .ok_or(SdkError::MissingField("group_id"))?;
                Ok(format!("vf.v1.{dom}.group.{gid}"))
            }
            PulseChannel::Event => Ok(format!("vf.v1.{dom}.event.{}", self.message_type)),
            PulseChannel::Stream => {
                let sid = self
                    .stream_id
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&self.message_type);
                let sid = if sid.is_empty() { "default" } else { sid };
                Ok(format!("vf.v1.{dom}.stream.{sid}"))
            }
            PulseChannel::Command => {
                let rid = self
                    .recipient_identity_id
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("broadcast");
                Ok(format!("vf.v1.{dom}.command.{rid}"))
            }
            PulseChannel::Fast | PulseChannel::Reliable => {
                let rid = self
                    .recipient_identity_id
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .ok_or(SdkError::MissingField("recipient_identity_id"))?;
                Ok(format!("vf.v1.{dom}.direct.{rid}"))
            }
        }
    }

    /// Exact 18-field canonical signed bytes matching `pulse/veltrix_pulse/envelope.py::canonical_signed_bytes`.
    pub fn canonical_signed_bytes(&self) -> String {
        let mut m = BTreeMap::new();
        m.insert(
            "protocol_version".to_string(),
            JsonValue::Str(self.protocol_version.clone()),
        );
        m.insert(
            "message_id".to_string(),
            JsonValue::Str(self.message_id.clone()),
        );
        m.insert("correlation_id".to_string(), obj_opt_str(&self.correlation_id));
        m.insert("causation_id".to_string(), obj_opt_str(&self.causation_id));
        m.insert(
            "sender_identity_id".to_string(),
            JsonValue::Str(self.sender_identity_id.clone()),
        );
        m.insert(
            "recipient_identity_id".to_string(),
            obj_opt_str(&self.recipient_identity_id),
        );
        m.insert(
            "source_domain_id".to_string(),
            JsonValue::Str(self.source_domain_id.clone()),
        );
        m.insert(
            "target_domain_id".to_string(),
            JsonValue::Str(self.target_domain_id.clone()),
        );
        m.insert("group_id".to_string(), obj_opt_str(&self.group_id));
        m.insert(
            "channel_type".to_string(),
            JsonValue::Str(self.channel_type.as_str().to_string()),
        );
        m.insert(
            "message_type".to_string(),
            JsonValue::Str(self.message_type.clone()),
        );
        m.insert("priority".to_string(), JsonValue::Int(self.priority));
        m.insert(
            "created_at".to_string(),
            JsonValue::Str(self.created_at.clone()),
        );
        m.insert("expires_at".to_string(), obj_opt_str(&self.expires_at));
        m.insert(
            "delivery_policy".to_string(),
            JsonValue::Str(self.delivery_policy.clone()),
        );
        m.insert(
            "sequence_number".to_string(),
            obj_opt_i64(&self.sequence_number),
        );
        m.insert(
            "encryption_metadata".to_string(),
            JsonValue::Object(self.encryption_metadata.clone()),
        );
        m.insert(
            "ciphertext".to_string(),
            JsonValue::Str(self.ciphertext.clone()),
        );
        JsonValue::Object(m).to_canonical_json()
    }

    pub fn signature_digest(&self) -> String {
        sha256_hex(self.canonical_signed_bytes().as_bytes())
    }

    pub fn verify_signature(&self, sender_ed25519_pub_b64url: Option<&str>) -> Result<(), SdkError> {
        let digest = self.signature_digest();
        if let Some(hex_sig) = self.signature.strip_prefix("sha256:") {
            if hex_sig == digest {
                return Ok(());
            }
            return Err(SdkError::DigestMismatch);
        }
        if let Some(sig_b64) = self.signature.strip_prefix("ed25519:") {
            let pk = sender_ed25519_pub_b64url.ok_or(SdkError::SignatureInvalid)?;
            return verify_ed25519_b64url(pk, self.canonical_signed_bytes().as_bytes(), sig_b64);
        }
        Err(SdkError::SignatureInvalid)
    }

    pub fn to_wire_json(&self) -> Result<String, SdkError> {
        self.validate()?;
        let subject = self.subject_for()?;
        let mut m = BTreeMap::new();
        m.insert(
            "protocol_version".to_string(),
            JsonValue::Str(self.protocol_version.clone()),
        );
        m.insert(
            "message_id".to_string(),
            JsonValue::Str(self.message_id.clone()),
        );
        m.insert("correlation_id".to_string(), obj_opt_str(&self.correlation_id));
        m.insert("causation_id".to_string(), obj_opt_str(&self.causation_id));
        m.insert(
            "sender_identity_id".to_string(),
            JsonValue::Str(self.sender_identity_id.clone()),
        );
        m.insert(
            "recipient_identity_id".to_string(),
            obj_opt_str(&self.recipient_identity_id),
        );
        m.insert(
            "source_domain_id".to_string(),
            JsonValue::Str(self.source_domain_id.clone()),
        );
        m.insert(
            "target_domain_id".to_string(),
            JsonValue::Str(self.target_domain_id.clone()),
        );
        m.insert("group_id".to_string(), obj_opt_str(&self.group_id));
        m.insert(
            "channel_type".to_string(),
            JsonValue::Str(self.channel_type.as_str().to_string()),
        );
        m.insert(
            "message_type".to_string(),
            JsonValue::Str(self.message_type.clone()),
        );
        m.insert("priority".to_string(), JsonValue::Int(self.priority));
        m.insert(
            "created_at".to_string(),
            JsonValue::Str(self.created_at.clone()),
        );
        m.insert("expires_at".to_string(), obj_opt_str(&self.expires_at));
        m.insert(
            "delivery_policy".to_string(),
            JsonValue::Str(self.delivery_policy.clone()),
        );
        m.insert(
            "sequence_number".to_string(),
            obj_opt_i64(&self.sequence_number),
        );
        m.insert(
            "encryption_metadata".to_string(),
            JsonValue::Object(self.encryption_metadata.clone()),
        );
        m.insert(
            "ciphertext".to_string(),
            JsonValue::Str(self.ciphertext.clone()),
        );
        m.insert(
            "signature".to_string(),
            JsonValue::Str(self.signature.clone()),
        );
        m.insert("trace_id".to_string(), JsonValue::Str(self.trace_id.clone()));
        m.insert("subject".to_string(), JsonValue::Str(subject));
        Ok(JsonValue::Object(m).to_canonical_json())
    }
}

/// Canonical `vf-vault/0.1` AAD builder matching `vault/veltrix_vault/e2e.py::envelope_aad`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultEnvelopeAad<'a> {
    pub message_id: &'a str,
    pub sender_identity_id: &'a str,
    pub recipient_identity_id: &'a str,
    pub source_domain_id: &'a str,
    pub target_domain_id: &'a str,
    pub message_type: &'a str,
    pub created_at: &'a str,
    pub expires_at: Option<&'a str>,
    pub sender_key_id: &'a str,
    pub recipient_key_id: &'a str,
    pub key_version: i64,
    pub group_id: Option<&'a str>,
    pub group_epoch: Option<i64>,
}

impl<'a> VaultEnvelopeAad<'a> {
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        let mut m = BTreeMap::new();
        m.insert(
            "protocol_version".to_string(),
            JsonValue::Str(PROTOCOL_VAULT.to_string()),
        );
        m.insert(
            "message_id".to_string(),
            JsonValue::Str(self.message_id.to_string()),
        );
        m.insert(
            "sender_identity_id".to_string(),
            JsonValue::Str(self.sender_identity_id.to_string()),
        );
        m.insert(
            "recipient_identity_id".to_string(),
            JsonValue::Str(self.recipient_identity_id.to_string()),
        );
        m.insert(
            "source_domain_id".to_string(),
            JsonValue::Str(self.source_domain_id.to_string()),
        );
        m.insert(
            "target_domain_id".to_string(),
            JsonValue::Str(self.target_domain_id.to_string()),
        );
        m.insert(
            "message_type".to_string(),
            JsonValue::Str(self.message_type.to_string()),
        );
        m.insert(
            "created_at".to_string(),
            JsonValue::Str(self.created_at.to_string()),
        );
        m.insert(
            "expires_at".to_string(),
            match self.expires_at {
                Some(s) => JsonValue::Str(s.to_string()),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "sender_key_id".to_string(),
            JsonValue::Str(self.sender_key_id.to_string()),
        );
        m.insert(
            "recipient_key_id".to_string(),
            JsonValue::Str(self.recipient_key_id.to_string()),
        );
        m.insert("key_version".to_string(), JsonValue::Int(self.key_version));
        m.insert(
            "group_id".to_string(),
            match self.group_id {
                Some(s) => JsonValue::Str(s.to_string()),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "group_epoch".to_string(),
            match self.group_epoch {
                Some(v) => JsonValue::Int(v),
                None => JsonValue::Null,
            },
        );
        JsonValue::Object(m).to_canonical_json().into_bytes()
    }
}

/// Bridge descriptor converting a VOS `VmailEnvelopeHeader` + sealed ciphertext bytes
/// into VCP `encryption_metadata` + Base64 ciphertext without exposing passphrases or keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmailVcpBridge {
    pub sender: String,
    pub recipient: String,
    pub vmail_mode: u32,
    pub flags: u32,
    pub nonce_hex: String,
    pub tag_hex: String,
    pub ciphertext_b64: String,
}

impl VmailVcpBridge {
    /// Wrap a VOS sealed `VmailEnvelopeHeader` + ciphertext into a VCP ciphertext bridge.
    /// Rejects unsealed headers (`VMAIL_FLAG_SEALED == 0`).
    pub fn from_vmail_sealed(
        hdr: &VmailEnvelopeHeader,
        ciphertext_bytes: &[u8],
    ) -> Result<Self, SdkError> {
        if hdr.magic != VMAIL_MAGIC {
            return Err(SdkError::InvalidField("vmail_magic"));
        }
        if (hdr.flags & VMAIL_FLAG_SEALED) == 0 {
            return Err(SdkError::PlaintextForbidden("unsealed_vmail_envelope"));
        }
        if ciphertext_bytes.is_empty() || hdr.cipher_len as usize != ciphertext_bytes.len() {
            return Err(SdkError::InvalidField("vmail_cipher_len"));
        }
        let sender = cstr_to_string(&hdr.sender)?;
        let recipient = cstr_to_string(&hdr.recipient)?;
        if sender.is_empty() || recipient.is_empty() {
            return Err(SdkError::MissingField("vmail_sender_or_recipient"));
        }
        Ok(Self {
            sender,
            recipient,
            vmail_mode: hdr.security_mode,
            flags: hdr.flags,
            nonce_hex: crate::hex_lower(&hdr.nonce),
            tag_hex: crate::hex_lower(&hdr.auth_tag),
            ciphertext_b64: Base64::encode_string(ciphertext_bytes),
        })
    }

    pub fn is_treaty_hpke_mls(&self) -> bool {
        self.vmail_mode == VMAIL_MODE_TREATY_HPKE_MLS
    }

    pub fn is_local_or_tls_peer(&self) -> bool {
        self.vmail_mode == VMAIL_MODE_LOCAL_SEALED
            && ((self.flags & VMAIL_FLAG_OFFLINE_LOCAL) != 0
                || (self.flags & VMAIL_FLAG_TLS_PEER) != 0)
    }

    pub fn encryption_metadata(&self) -> BTreeMap<String, JsonValue> {
        let mut m = BTreeMap::new();
        let scheme = match self.vmail_mode {
            VMAIL_MODE_LOCAL_SEALED => "vos.vmail.pbkdf2_sha256ctr_hmac256",
            VMAIL_MODE_TREATY_HPKE_MLS => "HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305",
            _ => "vos.vmail.reserved",
        };
        m.insert("scheme".to_string(), JsonValue::Str(scheme.to_string()));
        m.insert(
            "e2e_negotiated".to_string(),
            JsonValue::Bool(self.vmail_mode == VMAIL_MODE_TREATY_HPKE_MLS),
        );
        m.insert(
            "tls_peer_transport".to_string(),
            JsonValue::Bool((self.flags & VMAIL_FLAG_TLS_PEER) != 0),
        );
        m.insert("nonce_hex".to_string(), JsonValue::Str(self.nonce_hex.clone()));
        m.insert("tag_hex".to_string(), JsonValue::Str(self.tag_hex.clone()));
        m
    }

    /// Wrap into a `FederationEnvelope` (`vf-federation/0.1`). Note: `LOCAL_SEALED` pre-shared
    /// passphrase envelopes carry `e2e_negotiated=false` in metadata and MUST NOT be misrepresented
    /// as HPKE/MLS E2EE until Phase 6.1 upgrades key agreement.
    pub fn to_federation_envelope(
        &self,
        federation_message_id: &str,
        treaty_id: &str,
        source_domain_id: &str,
        target_domain_id: &str,
        created_at: &str,
        expires_at: &str,
    ) -> Result<FederationEnvelope, SdkError> {
        let mut env = FederationEnvelope::new_ciphertext(
            federation_message_id,
            treaty_id,
            1,
            source_domain_id,
            target_domain_id,
            &self.sender,
            &self.recipient,
            &self.ciphertext_b64,
            created_at,
            expires_at,
        )?;
        env.message_type = "vmail.sealed.v1".to_string();
        env.encryption_metadata = self.encryption_metadata();
        env.validate(usize::MAX)?;
        Ok(env)
    }

    pub fn decode_ciphertext(&self) -> Result<Vec<u8>, SdkError> {
        Base64::decode_vec(&self.ciphertext_b64).map_err(|_| SdkError::InvalidField("base64"))
    }
}

fn cstr_to_string(buf: &[u8]) -> Result<String, SdkError> {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    core::str::from_utf8(&buf[..end])
        .map(|s| s.to_string())
        .map_err(|_| SdkError::InvalidField("utf8_id"))
}

pub fn decode_b64url_32(s: &str) -> Result<[u8; 32], SdkError> {
    let raw = Base64UrlUnpadded::decode_vec(s).map_err(|_| SdkError::InvalidField("b64url_32"))?;
    if raw.len() != 32 {
        return Err(SdkError::InvalidField("b64url_32_len"));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

pub fn decode_b64url_64(s: &str) -> Result<[u8; 64], SdkError> {
    let raw = Base64UrlUnpadded::decode_vec(s).map_err(|_| SdkError::InvalidField("b64url_64"))?;
    if raw.len() != 64 {
        return Err(SdkError::InvalidField("b64url_64_len"));
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(&raw);
    Ok(out)
}

pub fn ed25519_fingerprint_hex(pub_b64url: &str) -> Result<String, SdkError> {
    let pk = decode_b64url_32(pub_b64url)?;
    Ok(sha256_hex(&pk))
}

pub fn verify_ed25519_b64url(
    pub_b64url: &str,
    message: &[u8],
    sig_b64url: &str,
) -> Result<(), SdkError> {
    let pk_bytes = decode_b64url_32(pub_b64url)?;
    let sig_bytes = decode_b64url_64(sig_b64url)?;
    let vk = VerifyingKey::from_bytes(&pk_bytes).map_err(|_| SdkError::SignatureInvalid)?;
    let sig = Signature::from_bytes(&sig_bytes);
    vk.verify(message, &sig)
        .map_err(|_| SdkError::SignatureInvalid)
}

pub fn verify_digest_hex_32(expected_hex: &str, data: &[u8]) -> Result<(), SdkError> {
    let _ = hex_decode_32(expected_hex)?;
    if sha256_hex(data) == expected_hex {
        Ok(())
    } else {
        Err(SdkError::DigestMismatch)
    }
}
