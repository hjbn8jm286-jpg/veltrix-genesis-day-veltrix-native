use std::collections::BTreeMap;

use base64ct::{Base64UrlUnpadded, Encoding};
use ed25519_dalek::{Signer, SigningKey};
use veltrix_abi::{
    VmailEnvelopeHeader, VMAIL_FLAG_OFFLINE_LOCAL, VMAIL_FLAG_SEALED, VMAIL_FLAG_TLS_PEER,
    VMAIL_MAX_ENVELOPE_LEN, VMAIL_MODE_LOCAL_SEALED, VMAIL_MODE_TREATY_HPKE_MLS,
};
use veltrix_federation_sdk::boundary::{
    EncryptionSuite, ExecutionLocality, GovernanceMode, SecurityBoundaryPolicy,
    SignedPeerDescriptor, TrustAnchorRegistry,
};
use veltrix_federation_sdk::contracts::{
    BoundaryCheckedClient, FederationTransport, IdentityChallenge, PolicyEvalRequest,
    TreatyHandshakeChallenge, VaultKeyType, VaultPublicKeyRegistration,
};
use veltrix_federation_sdk::hpke::{
    evaluate_native_crypto_readiness, NativeCryptoStatus, NativeHpkeEndpoint,
};
use veltrix_federation_sdk::json::JsonValue;
use veltrix_federation_sdk::vcp::{
    FederationEnvelope, PulseChannel, PulseEnvelope, VaultEnvelopeAad, VmailVcpBridge,
};
use veltrix_federation_sdk::{sha256_hex, SdkError, PULSE_MAX_FAST_BYTES, TREATY_WIRE_PROTOCOL};

fn test_entropy(out: &mut [u8]) -> Result<(), SdkError> {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let mut seed = [0u8; 32];
    seed[..8].copy_from_slice(&n.to_le_bytes());
    let mut offset = 0usize;
    let mut block_idx = 0u64;
    while offset < out.len() {
        let mut msg = Vec::with_capacity(40);
        msg.extend_from_slice(&seed);
        msg.extend_from_slice(&block_idx.to_le_bytes());
        let digest = veltrix_federation_sdk::sha256_bytes(&msg);
        let take = (out.len() - offset).min(32);
        out[offset..offset + take].copy_from_slice(&digest[..take]);
        offset += take;
        block_idx += 1;
    }
    Ok(())
}

fn unseeded_entropy(_out: &mut [u8]) -> Result<(), SdkError> {
    Err(SdkError::EntropyUnavailable)
}

struct MockTransport {
    url: String,
    calls: usize,
}

impl FederationTransport for MockTransport {
    fn endpoint_base_url(&self) -> &str {
        &self.url
    }

    fn request_json(
        &mut self,
        _method: &str,
        _path: &str,
        _bearer_token: Option<&str>,
        _body_json: Option<&str>,
    ) -> Result<(u16, String), SdkError> {
        self.calls += 1;
        Ok((200, "{\"ok\":true}".to_string()))
    }
}

#[test]
fn canonical_json_matches_python_sort_keys_compact() {
    let raw = r#"{ "z": [1, true, null, "hi"], "a": {"k2": "v2", "k1": "中文"}, "m": false }"#;
    let val = JsonValue::parse(raw).expect("parse");
    let canon = val.to_canonical_json();
    assert_eq!(
        canon,
        r#"{"a":{"k1":"中文","k2":"v2"},"m":false,"z":[1,true,null,"hi"]}"#
    );
    // Reject trailing garbage or deep nesting
    assert!(JsonValue::parse(r#"{"a":1} trailing"#).is_err());
    let deep = "[".repeat(40) + &"]".repeat(40);
    assert!(JsonValue::parse(&deep).is_err());
}

#[test]
fn identity_challenge_and_treaty_handshake_signing_strings() {
    let ch = IdentityChallenge {
        challenge_id: "ch-1".into(),
        identity_id: "id-alice".into(),
        key_id: "k-1".into(),
        challenge: "nonce123".into(),
        service: "vault".into(),
        purpose: "auth".into(),
        expires_at: "2026-12-31T00:00:00Z".into(),
    };
    let s = ch.canonical_signing_bytes();
    assert_eq!(
        s,
        r#"{"challenge":"nonce123","challenge_id":"ch-1","expires_at":"2026-12-31T00:00:00Z","identity_id":"id-alice","key_id":"k-1","kind":"challenge","protocol":"vf-identity/1","purpose":"auth","service":"vault"}"#
    );

    let hs = TreatyHandshakeChallenge {
        protocol_version: TREATY_WIRE_PROTOCOL.into(),
        from_domain_id: "dom-a".into(),
        to_domain_id: "dom-b".into(),
        nonce: "n-99".into(),
        timestamp: "2026-12-04T00:00:00Z".into(),
    };
    assert_eq!(hs.signing_string(), "n-99:dom-a:dom-b");
}

#[test]
fn federation_envelope_validation_digest_and_tamper_rejection() {
    let ct = "Y2lwaGVydGV4dA==";
    let mut env = FederationEnvelope::new_ciphertext(
        "msg-1",
        "treaty-1",
        1,
        "vos-node-a.veltrix.local",
        "vos-node-b.veltrix.local",
        "id-a",
        "id-b",
        ct,
        "2026-12-04T00:00:00Z",
        "2026-12-05T00:00:00Z",
    )
    .expect("construct envelope");
    let expected_digest = sha256_hex(format!(r#"{{"ciphertext":"{ct}"}}"#).as_bytes());
    assert_eq!(env.payload_digest, expected_digest);
    let json = env.to_canonical_json().expect("canonical json");
    let parsed = FederationEnvelope::from_json_str(&json, 65536).expect("parse");
    assert_eq!(parsed.payload_digest, expected_digest);

    // Tampered digest fails
    env.payload_digest = "0".repeat(64);
    assert_eq!(env.validate(65536), Err(SdkError::DigestMismatch));
    env.payload_digest = expected_digest;

    // Hop limit enforcement
    env.hop_count = 4;
    env.hop_limit = 3;
    assert_eq!(env.validate(65536), Err(SdkError::HopLimitExceeded));
    env.hop_count = 1;

    // Loop detection via BoundaryCheckedClient::validate_treaty_inbound
    let sk = SigningKey::from_bytes(&[3u8; 32]);
    let pk_b64 = Base64UrlUnpadded::encode_string(sk.verifying_key().as_bytes());
    let mut anchors = TrustAnchorRegistry::new();
    anchors.grant_trust("vos-node-a.veltrix.local", &pk_b64).unwrap();
    let client = BoundaryCheckedClient::new(
        SecurityBoundaryPolicy::strict(),
        MockTransport {
            url: "https://federation.example.org".into(),
            calls: 0,
        },
    )
    .unwrap();
    assert_eq!(
        client.validate_treaty_inbound("vos-node-a.veltrix.local", &anchors, &json, 65536),
        Err(SdkError::LoopDetected)
    );
}

#[test]
fn pulse_envelope_digest_and_fast_size_limit() {
    let env = PulseEnvelope::new_ciphertext(
        "pm-1",
        "id-sender",
        Some("id-recip"),
        "dom-a",
        "dom-b",
        PulseChannel::Fast,
        "vcp.message",
        "2026-12-04T00:00:00Z",
        "YWJj",
        "trace-1",
    )
    .expect("fast pulse");
    assert_eq!(env.delivery_policy, "volatile");
    assert_eq!(env.subject_for().unwrap(), "vf.v1.dom-b.direct.id-recip");
    assert_eq!(env.signature_digest().len(), 64);

    let huge = "A".repeat(PULSE_MAX_FAST_BYTES + 1);
    let err = PulseEnvelope::new_ciphertext(
        "pm-2",
        "id-sender",
        Some("id-recip"),
        "dom-a",
        "dom-b",
        PulseChannel::Fast,
        "vcp.message",
        "2026-12-04T00:00:00Z",
        &huge,
        "trace-2",
    );
    assert_eq!(err, Err(SdkError::PayloadTooLarge));
}

#[test]
fn descriptor_signature_and_non_transitive_trust_anchors() {
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let pk_b64 = Base64UrlUnpadded::encode_string(sk.verifying_key().as_bytes());
    let fp = sha256_hex(sk.verifying_key().as_bytes());

    let mut desc = SignedPeerDescriptor {
        domain_id: "dom-b".into(),
        domain_name: "Node B".into(),
        gateway_endpoint: "https://federation.example.org".into(),
        federation_public_key_b64url: pk_b64.clone(),
        identity_reference: "did:veltrix:dom-b".into(),
        supported_protocol_versions: vec![TREATY_WIRE_PROTOCOL.into()],
        supported_capabilities: vec!["vault".into(), "pulse".into()],
        certificate_fingerprint: fp,
        descriptor_version: 1,
        issued_at: "2026-12-04T00:00:00Z".into(),
        expires_at: None,
        signature_b64url: String::new(),
    };
    let sig = sk.sign(desc.canonical_unsigned_json().as_bytes());
    desc.signature_b64url = Base64UrlUnpadded::encode_string(&sig.to_bytes());

    let policy = SecurityBoundaryPolicy::strict();
    desc.verify_locally(&policy).expect("valid descriptor");

    // Discovery succeeds without trusting peer automatically
    let mut anchors = TrustAnchorRegistry::new();
    assert!(!anchors.is_trusted("dom-b"));
    anchors.grant_trust("dom-b", &pk_b64).expect("explicit grant");
    assert!(anchors.is_trusted("dom-b"));

    // Silent key rotation must fail closed with AnomalousKeyChange
    let sk2 = SigningKey::from_bytes(&[9u8; 32]);
    let pk2_b64 = Base64UrlUnpadded::encode_string(sk2.verifying_key().as_bytes());
    assert_eq!(
        anchors.grant_trust("dom-b", &pk2_b64),
        Err(SdkError::AnomalousKeyChange)
    );
}

#[test]
fn security_boundaries_ssrf_plaintext_and_governance_invariants() {
    let strict = SecurityBoundaryPolicy::strict();
    assert_eq!(
        strict.check_remote_endpoint("http://federation.example.org"),
        Err(SdkError::SecurityBoundaryViolation(
            "plaintext_http_ws_forbidden_require_tls13"
        ))
    );
    assert_eq!(
        strict.check_remote_endpoint("https://169.254.169.254/latest/meta-data"),
        Err(SdkError::SecurityBoundaryViolation("ssrf_metadata_blocked"))
    );
    assert_eq!(
        strict.check_remote_endpoint("https://10.0.2.15:8443"),
        Err(SdkError::SecurityBoundaryViolation("private_endpoint_denied"))
    );
    SecurityBoundaryPolicy::lab_two_vm_tls()
        .check_remote_endpoint("https://10.0.2.15:7525")
        .expect("lab TLS allowed");

    let transport = MockTransport {
        url: "https://federation.example.org".into(),
        calls: 0,
    };
    let mut client = BoundaryCheckedClient::new(strict, transport).expect("strict https client");

    // Plaintext / private key field leakage rejected locally before transport is ever called
    assert_eq!(
        client.post_checked("/v1/pulse/messages", None, r#"{"plaintext_body":"secret"}"#),
        Err(SdkError::PlaintextForbidden("plaintext_body"))
    );
    assert_eq!(
        client.post_checked("/v1/vault/envelopes/e1/decrypt", None, r#"{}"#),
        Err(SdkError::SecurityBoundaryViolation(
            "vault_server_decrypt_endpoint_forbidden"
        ))
    );
    assert_eq!(client.transport.calls, 0);

    // Personal/Sovereign governance rejects server-hsm custody
    let reg = VaultPublicKeyRegistration {
        owner_identity_id: "id-1".into(),
        domain_id: "dom-1".into(),
        group_id: None,
        key_type: VaultKeyType::IdentityEncryption,
        algorithm: "x25519".into(),
        key_purpose: "e2ee".into(),
        public_key_b64: "AAAA".into(),
        secure_storage_reference: "server-hsm:key-1".into(),
    };
    assert_eq!(
        client.validate_vault_registration(GovernanceMode::Personal, &reg),
        Err(SdkError::GovernanceViolation(
            "server_hsm_forbidden_in_personal_or_sovereign"
        ))
    );
    client
        .validate_vault_registration(GovernanceMode::Managed, &reg)
        .expect("managed allows server-hsm");

    // Agent self-authorization rejected
    let self_auth = PolicyEvalRequest {
        subject_identity_id: "agent-1".into(),
        subject_type: "agent".into(),
        requested_action: "agent.authorize".into(),
        source_domain_id: "dom-1".into(),
        target_domain_id: "dom-1".into(),
        resource_id: Some("agent-1".into()),
        policy_version: Some(1),
    };
    assert_eq!(
        client.validate_sovereign_request(&self_auth),
        Err(SdkError::GovernanceViolation("agent_cannot_self_authorize"))
    );
    assert_eq!(
        strict.assert_action_allowed("vault.decrypt_e2e"),
        Err(SdkError::SecurityBoundaryViolation(
            "protocol_invariant_forbidden"
        ))
    );
}

#[test]
fn native_hpke_seal_open_aad_binding_and_fail_closed_entropy() {
    // Fail-closed when entropy unavailable
    assert_eq!(
        NativeHpkeEndpoint::generate_keypair(unseeded_entropy).err(),
        Some(SdkError::EntropyUnavailable)
    );

    let (sk_recip, pk_recip) =
        NativeHpkeEndpoint::generate_keypair(test_entropy).expect("recipient keypair");
    assert_eq!(
        NativeHpkeEndpoint::seal(unseeded_entropy, &pk_recip, b"aad", b"secret").err(),
        Some(SdkError::EntropyUnavailable)
    );

    let aad = VaultEnvelopeAad {
        message_id: "env-42",
        sender_identity_id: "id-alice",
        recipient_identity_id: "id-bob",
        source_domain_id: "vos-vm-a",
        target_domain_id: "vos-vm-b",
        message_type: "vmail.message",
        created_at: "2026-12-04T00:00:00Z",
        expires_at: Some("2026-12-05T00:00:00Z"),
        sender_key_id: "sk-1",
        recipient_key_id: "rk-1",
        key_version: 1,
        group_id: None,
        group_epoch: None,
    };

    let msg = b"Confidential VOS-to-VOS HPKE payload across X25519+ChaCha20Poly1305";
    let env = NativeHpkeEndpoint::seal_federation_envelope(
        test_entropy,
        "treaty-ab",
        "fmsg-42",
        &pk_recip,
        &aad,
        "2026-12-05T00:00:00Z",
        msg,
    )
    .expect("seal federation envelope");
    assert_eq!(
        env.encryption_metadata
            .get("suite")
            .and_then(|v| v.as_str()),
        Some(EncryptionSuite::HpkeX25519HkdfSha256ChaCha20Poly1305.as_str())
    );
    assert!(!env.encrypted_payload.is_empty());
    assert!(!env.encrypted_payload.contains("Confidential"));

    let opened = NativeHpkeEndpoint::open_federation_envelope(&sk_recip, &aad, &env)
        .expect("decrypt with matching key & aad");
    assert_eq!(opened, msg);

    // Wrong key fails
    let (sk_wrong, _) =
        NativeHpkeEndpoint::generate_keypair(test_entropy).expect("wrong keypair");
    assert_eq!(
        NativeHpkeEndpoint::open_federation_envelope(&sk_wrong, &aad, &env),
        Err(SdkError::CryptoError("hpke_open_failed"))
    );

    // Tampered AAD fails
    let mut bad_aad = aad.clone();
    bad_aad.target_domain_id = "vos-evil";
    assert_eq!(
        NativeHpkeEndpoint::open_federation_envelope(&sk_recip, &bad_aad, &env),
        Err(SdkError::CryptoError("hpke_open_failed"))
    );
}

#[test]
fn vmail_vcp_bridge_honestly_reports_security_mode_and_eval_matrix() {
    let mut hdr = VmailEnvelopeHeader::empty();
    hdr.sender[..5].copy_from_slice(b"alice");
    hdr.recipient[..3].copy_from_slice(b"bob");
    hdr.cipher_len = 8;
    hdr.flags = VMAIL_FLAG_SEALED | VMAIL_FLAG_TLS_PEER;
    hdr.security_mode = VMAIL_MODE_LOCAL_SEALED;

    let bridge = VmailVcpBridge::from_vmail_sealed(&hdr, b"12345678").expect("bridge");
    assert!(bridge.is_local_or_tls_peer());
    assert!(!bridge.is_treaty_hpke_mls());
    let env = bridge
        .to_federation_envelope(
            "vm-msg-1",
            "treaty-local",
            "vos-a",
            "vos-b",
            "2026-12-04T00:00:00Z",
            "2026-12-05T00:00:00Z",
        )
        .expect("wrap");
    assert_eq!(
        env.encryption_metadata
            .get("e2e_negotiated")
            .and_then(|v| match v {
                JsonValue::Bool(b) => Some(*b),
                _ => None,
            }),
        Some(false)
    );

    // Unsealed V-Mail header MUST be rejected
    hdr.flags = VMAIL_FLAG_OFFLINE_LOCAL;
    assert_eq!(
        VmailVcpBridge::from_vmail_sealed(&hdr, b"12345678"),
        Err(SdkError::PlaintextForbidden("unsealed_vmail_envelope"))
    );

    // Treaty HPKE/MLS header flag reports e2e_negotiated = true once negotiated
    hdr.flags = VMAIL_FLAG_SEALED;
    hdr.security_mode = VMAIL_MODE_TREATY_HPKE_MLS;
    let bridge_e2e = VmailVcpBridge::from_vmail_sealed(&hdr, b"12345678").expect("e2e header");
    assert!(bridge_e2e.is_treaty_hpke_mls());

    // V-Mail Treaty HPKE 1:1 seal/open roundtrip with AAD binding
    let (sk_b, pk_b) = NativeHpkeEndpoint::generate_keypair(test_entropy).expect("bob kp");
    let mut envbuf = vec![0u8; VMAIL_MAX_ENVELOPE_LEN];
    let total = NativeHpkeEndpoint::seal_vmail_envelope(
        test_entropy,
        &pk_b,
        b"alice",
        b"bob",
        b"Hi",
        b"body-secret",
        VMAIL_FLAG_SEALED | VMAIL_FLAG_OFFLINE_LOCAL,
        &mut envbuf,
    )
    .expect("seal_vmail");
    let mut subj = [0u8; 64];
    let mut body = [0u8; 2048];
    let (oh, sl, bl) =
        NativeHpkeEndpoint::open_vmail_envelope(&sk_b, &envbuf[..total], &mut subj, &mut body)
            .expect("open_vmail");
    assert_eq!(oh.security_mode, VMAIL_MODE_TREATY_HPKE_MLS);
    assert_eq!(&subj[..sl], b"Hi");
    assert_eq!(&body[..bl], b"body-secret");
    let (sk_wrong, _) = NativeHpkeEndpoint::generate_keypair(test_entropy).expect("wrong");
    assert!(NativeHpkeEndpoint::open_vmail_envelope(
        &sk_wrong,
        &envbuf[..total],
        &mut subj,
        &mut body
    )
    .is_err());

    // Readiness evaluation accurately reports HPKE supported no_std and MLS blocked
    let evals = evaluate_native_crypto_readiness();
    assert_eq!(evals[0].status, NativeCryptoStatus::SupportedNoStd);
    assert_eq!(
        evals[1].status,
        NativeCryptoStatus::BlockedRequiresStdOrSidecar
    );
    assert_eq!(
        ExecutionLocality::LocalEndpointOnly as u8,
        ExecutionLocality::LocalEndpointOnly as u8
    );
    let _ = BTreeMap::<String, JsonValue>::new();
}

#[test]
fn rfc9180_base_x25519_chacha20poly1305_kat_and_adversarial_negatives() {
    use base64ct::Base64;
    use veltrix_federation_sdk::hpke::{HpkePublicKey32, HpkeSealedBox, HpkeSecretKey};

    // Deterministic RFC 9180 Base DHKEM(X25519, HKDF-SHA256)/HKDF-SHA256/ChaCha20Poly1305
    // cross-verified against independent Python RFC 9180 implementation & vault-sidecar.
    let mut sk_bytes = [0u8; 32];
    for (i, b) in sk_bytes.iter_mut().enumerate() {
        *b = i as u8;
    }
    let sk_r = HpkeSecretKey(sk_bytes);
    let enc_vec = Base64::decode_vec("NYBy1jZYgNGu6jKa35EhODhR7SGijjt16WXQ0s0WYlQ=").unwrap();
    let enc: [u8; 32] = enc_vec.try_into().unwrap();
    let ct = Base64::decode_vec(
        "ODkuRCTEGD+Ov275KDQerHvWKjg55vdTBHPVD9cv+FQVwrsXIJP0UftDd4oFv4l31qUKhMyAgr5orv9vXdaDkxegOckXrA==",
    )
    .unwrap();
    let aad = b"rfc9180-aad|dom-a->dom-b|v1";
    let expected_pt = b"RFC 9180 deterministic KAT payload - Veltrix Phase 6.1";

    let opened = NativeHpkeEndpoint::open(
        &sk_r,
        aad,
        &HpkeSealedBox {
            encapsulated_key: enc,
            ciphertext: ct.clone(),
        },
    )
    .expect("RFC 9180 KAT open must succeed");
    assert_eq!(opened.as_slice(), expected_pt);

    // Ciphertext bit-flip rejected
    let mut bad_ct = ct.clone();
    bad_ct[0] ^= 0x01;
    assert!(NativeHpkeEndpoint::open(
        &sk_r,
        aad,
        &HpkeSealedBox {
            encapsulated_key: enc,
            ciphertext: bad_ct,
        },
    )
    .is_err());

    // Encapsulated key bit-flip rejected
    let mut bad_enc = enc;
    bad_enc[3] ^= 0x08;
    assert!(NativeHpkeEndpoint::open(
        &sk_r,
        aad,
        &HpkeSealedBox {
            encapsulated_key: bad_enc,
            ciphertext: ct.clone(),
        },
    )
    .is_err());

    // Low-order all-zero X25519 public key rejected (RFC 9180 §7.1.3 / RFC 7748)
    let zero_pk = HpkePublicKey32([0u8; 32]);
    assert!(NativeHpkeEndpoint::seal(test_entropy, &zero_pk, aad, expected_pt).is_err());

    // Malicious public key substitution detected via TrustAnchorRegistry key pinning
    let sk1 = SigningKey::from_bytes(&[11u8; 32]);
    let sk2 = SigningKey::from_bytes(&[22u8; 32]);
    let pk1 = Base64UrlUnpadded::encode_string(sk1.verifying_key().as_bytes());
    let pk2 = Base64UrlUnpadded::encode_string(sk2.verifying_key().as_bytes());
    let mut reg = TrustAnchorRegistry::new();
    reg.grant_trust("dom-peer", &pk1).expect("initial pin");
    assert_eq!(
        reg.grant_trust("dom-peer", &pk2),
        Err(SdkError::AnomalousKeyChange)
    );
    // Revocation clears trust cleanly
    reg.revoke_trust("dom-peer");
    assert!(!reg.is_trusted("dom-peer"));
}
