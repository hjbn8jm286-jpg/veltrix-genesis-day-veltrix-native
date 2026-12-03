//! Explicit security boundaries separating VOS local endpoint custody from remote
//! Federation control-plane proxies (`Identity`, `Vault`, `Pulse`, `Sovereign`, `Treaty`).

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::json::{forbid_sensitive_keys, JsonValue};
use crate::vcp::{ed25519_fingerprint_hex, verify_ed25519_b64url};
use crate::{SdkError, TREATY_WIRE_PROTOCOL};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionLocality {
    /// MUST stay inside local VOS endpoint / enclave / hardware-protected service.
    /// Private keys, passphrases, and plaintext user bodies MUST NOT cross IPC/network.
    LocalEndpointOnly,
    /// Fetch untrusted metadata/bundle remotely over TLS 1.3, then verify cryptographic
    /// signatures & pinned trust anchors locally before accepting.
    LocalVerifyAfterRemoteFetch,
    /// Metadata/ciphertext RPC executed against remote Federation control plane over TLS 1.3.
    RemoteControlPlaneOverTls,
    /// Explicitly prohibited protocol violation (e.g., server-side decryption, plaintext transport).
    ForbiddenAlways,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GovernanceMode {
    Personal,
    Managed,
    Enterprise,
    Sovereign,
}

impl GovernanceMode {
    pub fn as_str(self) -> &'static str {
        match self {
            GovernanceMode::Personal => "personal",
            GovernanceMode::Managed => "managed",
            GovernanceMode::Enterprise => "enterprise",
            GovernanceMode::Sovereign => "sovereign",
        }
    }

    pub fn central_server_can_decrypt(self) -> bool {
        false
    }

    pub fn server_group_state_allowed(self) -> bool {
        matches!(self, GovernanceMode::Managed | GovernanceMode::Enterprise)
    }

    pub fn server_hsm_custody_allowed(self) -> bool {
        matches!(self, GovernanceMode::Managed | GovernanceMode::Enterprise)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncryptionSuite {
    HpkeX25519HkdfSha256ChaCha20Poly1305,
    HpkeX25519HkdfSha256Aes256Gcm,
    Mls128DhkemX25519ChaCha20Poly1305Sha256Ed25519,
}

impl EncryptionSuite {
    pub fn as_str(self) -> &'static str {
        match self {
            EncryptionSuite::HpkeX25519HkdfSha256ChaCha20Poly1305 => {
                "HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305"
            }
            EncryptionSuite::HpkeX25519HkdfSha256Aes256Gcm => {
                "HPKE_X25519_HKDF_SHA256_AES256GCM"
            }
            EncryptionSuite::Mls128DhkemX25519ChaCha20Poly1305Sha256Ed25519 => {
                "MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519"
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecurityBoundaryPolicy {
    pub require_tls_1_3_for_remote: bool,
    pub allow_private_endpoints: bool,
    pub require_seeded_csprng: bool,
    pub allow_insecure_loopback_http: bool,
    pub block_ssrf_metadata_hosts: bool,
}

impl Default for SecurityBoundaryPolicy {
    fn default() -> Self {
        Self::strict()
    }
}

impl SecurityBoundaryPolicy {
    pub const fn strict() -> Self {
        Self {
            require_tls_1_3_for_remote: true,
            allow_private_endpoints: false,
            require_seeded_csprng: true,
            allow_insecure_loopback_http: false,
            block_ssrf_metadata_hosts: true,
        }
    }

    pub const fn lab_two_vm_tls() -> Self {
        Self {
            require_tls_1_3_for_remote: true,
            allow_private_endpoints: true,
            require_seeded_csprng: true,
            allow_insecure_loopback_http: false,
            block_ssrf_metadata_hosts: true,
        }
    }

    /// Enforce TLS 1.3 transport, reject metadata SSRF targets, and optionally block RFC1918/loopback.
    pub fn check_remote_endpoint(&self, url: &str) -> Result<(), SdkError> {
        let lower = url.trim().to_ascii_lowercase();
        let (scheme, rest) = lower
            .split_once("://")
            .ok_or(SdkError::InvalidField("endpoint_scheme"))?;
        let authority = rest.split('/').next().unwrap_or("");
        if authority.is_empty() {
            return Err(SdkError::InvalidField("endpoint_host"));
        }
        let host = if authority.starts_with('[') {
            authority
                .split(']')
                .next()
                .map(|s| s.trim_start_matches('['))
                .unwrap_or("")
        } else {
            authority.split(':').next().unwrap_or("")
        };
        if host.is_empty() {
            return Err(SdkError::InvalidField("endpoint_host"));
        }

        if self.block_ssrf_metadata_hosts
            && (host == "169.254.169.254"
                || host == "metadata.google.internal"
                || host == "100.100.100.200")
        {
            return Err(SdkError::SecurityBoundaryViolation("ssrf_metadata_blocked"));
        }

        let is_loopback = host == "localhost" || host == "127.0.0.1" || host == "::1";
        let is_private = is_loopback
            || host.starts_with("10.")
            || host.starts_with("192.168.")
            || is_rfc1918_172(host);
        if is_private && !self.allow_private_endpoints {
            return Err(SdkError::SecurityBoundaryViolation("private_endpoint_denied"));
        }

        match scheme {
            "https" | "wss" => Ok(()),
            "http" | "ws" => {
                if !self.require_tls_1_3_for_remote
                    || (self.allow_insecure_loopback_http && is_loopback)
                {
                    Ok(())
                } else {
                    Err(SdkError::SecurityBoundaryViolation(
                        "plaintext_http_ws_forbidden_require_tls13",
                    ))
                }
            }
            _ => Err(SdkError::InvalidField("unsupported_scheme")),
        }
    }

    /// Enforce Sovereign & Vault protocol invariants before touching any transport.
    pub fn assert_action_allowed(&self, action: &str) -> Result<(), SdkError> {
        match action {
            "vault.decrypt_e2e"
            | "vault.server_decrypt"
            | "pulse.server_decrypt"
            | "control_plane.decrypt_user_message"
            | "server.open"
            | "capability.amplify"
            | "agent.self_approve"
            | "agent.self_elevate"
            | "agent.self_authorize" => Err(SdkError::SecurityBoundaryViolation(
                "protocol_invariant_forbidden",
            )),
            _ => Ok(()),
        }
    }

    pub fn check_vault_custody(
        &self,
        mode: GovernanceMode,
        storage_reference: &str,
        store_group_state_on_server: bool,
    ) -> Result<(), SdkError> {
        if storage_reference.is_empty() {
            return Err(SdkError::MissingField("secure_storage_reference"));
        }
        if storage_reference.contains("PRIVATE KEY")
            || storage_reference.starts_with("raw:")
            || storage_reference.starts_with("plaintext:")
        {
            return Err(SdkError::SecurityBoundaryViolation(
                "raw_private_key_custody_forbidden",
            ));
        }
        if storage_reference.starts_with("server-hsm:") && !mode.server_hsm_custody_allowed() {
            return Err(SdkError::GovernanceViolation(
                "server_hsm_forbidden_in_personal_or_sovereign",
            ));
        }
        if store_group_state_on_server && !mode.server_group_state_allowed() {
            return Err(SdkError::GovernanceViolation(
                "server_group_state_forbidden_in_personal_or_sovereign",
            ));
        }
        Ok(())
    }

    pub fn validate_outbound_payload(&self, obj: &BTreeMap<String, JsonValue>) -> Result<(), SdkError> {
        forbid_sensitive_keys(obj)
    }
}

fn is_rfc1918_172(host: &str) -> bool {
    let Some(rest) = host.strip_prefix("172.") else {
        return false;
    };
    let Some((oct, _)) = rest.split_once('.') else {
        return false;
    };
    matches!(oct.parse::<u8>(), Ok(16..=31))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedPeerDescriptor {
    pub domain_id: String,
    pub domain_name: String,
    pub gateway_endpoint: String,
    pub federation_public_key_b64url: String,
    pub identity_reference: String,
    pub supported_protocol_versions: Vec<String>,
    pub supported_capabilities: Vec<String>,
    pub certificate_fingerprint: String,
    pub descriptor_version: i64,
    pub issued_at: String,
    pub expires_at: Option<String>,
    pub signature_b64url: String,
}

impl SignedPeerDescriptor {
    /// Canonical unsigned payload matching `treaty/veltrix_treaty/discovery.py::build_descriptor`.
    pub fn canonical_unsigned_json(&self) -> String {
        let mut m = BTreeMap::new();
        m.insert("domain_id".to_string(), JsonValue::Str(self.domain_id.clone()));
        m.insert(
            "domain_name".to_string(),
            JsonValue::Str(self.domain_name.clone()),
        );
        m.insert(
            "gateway_endpoint".to_string(),
            JsonValue::Str(self.gateway_endpoint.clone()),
        );
        m.insert(
            "federation_public_key".to_string(),
            JsonValue::Str(self.federation_public_key_b64url.clone()),
        );
        m.insert(
            "identity_reference".to_string(),
            JsonValue::Str(self.identity_reference.clone()),
        );
        m.insert(
            "supported_protocol_versions".to_string(),
            JsonValue::Array(
                self.supported_protocol_versions
                    .iter()
                    .map(|s| JsonValue::Str(s.clone()))
                    .collect(),
            ),
        );
        m.insert(
            "supported_capabilities".to_string(),
            JsonValue::Array(
                self.supported_capabilities
                    .iter()
                    .map(|s| JsonValue::Str(s.clone()))
                    .collect(),
            ),
        );
        m.insert(
            "certificate_fingerprint".to_string(),
            JsonValue::Str(self.certificate_fingerprint.clone()),
        );
        m.insert(
            "descriptor_version".to_string(),
            JsonValue::Int(self.descriptor_version),
        );
        m.insert("issued_at".to_string(), JsonValue::Str(self.issued_at.clone()));
        m.insert(
            "expires_at".to_string(),
            match &self.expires_at {
                Some(s) => JsonValue::Str(s.clone()),
                None => JsonValue::Null,
            },
        );
        JsonValue::Object(m).to_canonical_json()
    }

    pub fn verify_locally(&self, policy: &SecurityBoundaryPolicy) -> Result<(), SdkError> {
        if self.domain_id.is_empty()
            || self.gateway_endpoint.is_empty()
            || self.federation_public_key_b64url.is_empty()
        {
            return Err(SdkError::MissingField("descriptor_core"));
        }
        if !self
            .supported_protocol_versions
            .iter()
            .any(|v| v == TREATY_WIRE_PROTOCOL)
        {
            return Err(SdkError::ProtocolMismatch);
        }
        policy.check_remote_endpoint(&self.gateway_endpoint)?;
        let fp = ed25519_fingerprint_hex(&self.federation_public_key_b64url)?;
        if !self.certificate_fingerprint.is_empty() && self.certificate_fingerprint != fp {
            return Err(SdkError::DigestMismatch);
        }
        let canon = self.canonical_unsigned_json();
        verify_ed25519_b64url(
            &self.federation_public_key_b64url,
            canon.as_bytes(),
            &self.signature_b64url,
        )
    }
}

/// Non-transitive trust anchor store (`discovery != trust != treaty`).
#[derive(Debug, Default, Clone)]
pub struct TrustAnchorRegistry {
    anchors: BTreeMap<String, TrustAnchor>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustAnchor {
    pub domain_id: String,
    pub public_key_b64url: String,
    pub fingerprint_hex: String,
    pub revoked: bool,
}

impl TrustAnchorRegistry {
    pub fn new() -> Self {
        Self {
            anchors: BTreeMap::new(),
        }
    }

    /// Pin a peer domain after explicit operator consent. Rejects silent key rotation.
    pub fn grant_trust(&mut self, domain_id: &str, pub_b64url: &str) -> Result<String, SdkError> {
        let fp = ed25519_fingerprint_hex(pub_b64url)?;
        if let Some(prev) = self.anchors.get(domain_id) {
            if !prev.revoked && prev.fingerprint_hex != fp {
                return Err(SdkError::AnomalousKeyChange);
            }
        }
        self.anchors.insert(
            domain_id.to_string(),
            TrustAnchor {
                domain_id: domain_id.to_string(),
                public_key_b64url: pub_b64url.to_string(),
                fingerprint_hex: fp.clone(),
                revoked: false,
            },
        );
        Ok(fp)
    }

    pub fn revoke_trust(&mut self, domain_id: &str) {
        if let Some(entry) = self.anchors.get_mut(domain_id) {
            entry.revoked = true;
        }
    }

    pub fn is_trusted(&self, domain_id: &str) -> bool {
        self.anchors.get(domain_id).is_some_and(|a| !a.revoked)
    }

    pub fn verify_peer_signature(
        &self,
        domain_id: &str,
        message: &[u8],
        sig_b64url: &str,
    ) -> Result<(), SdkError> {
        let anchor = self.anchors.get(domain_id).ok_or(SdkError::UntrustedPeer)?;
        if anchor.revoked {
            return Err(SdkError::UntrustedPeer);
        }
        verify_ed25519_b64url(&anchor.public_key_b64url, message, sig_b64url)
    }

    pub fn verify_descriptor_with_pin(
        &self,
        desc: &SignedPeerDescriptor,
        policy: &SecurityBoundaryPolicy,
    ) -> Result<(), SdkError> {
        desc.verify_locally(policy)?;
        if let Some(anchor) = self.anchors.get(&desc.domain_id) {
            if anchor.revoked {
                return Err(SdkError::UntrustedPeer);
            }
            let fp = ed25519_fingerprint_hex(&desc.federation_public_key_b64url)?;
            if fp != anchor.fingerprint_hex {
                return Err(SdkError::AnomalousKeyChange);
            }
        }
        Ok(())
    }
}
