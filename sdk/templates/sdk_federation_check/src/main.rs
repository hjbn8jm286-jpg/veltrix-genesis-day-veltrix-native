#![no_std]
#![no_main]

//! Veltrix OS Federation SDK Check App (`sdk_federation_check`).
//! Exercises `#![no_std]` VCP envelopes, V-Mail VCP bridging, security boundary rejection,
//! HPKE/MLS readiness reporting, and native `SYS_GETRANDOM`-backed RFC 9180 HPKE seal/open.

extern crate alloc;

use libveltrix::heap::CoalescingHeap;
use libveltrix::*;
use libveltrix_fed::boundary::{GovernanceMode, SecurityBoundaryPolicy};
use libveltrix_fed::hpke::{
    evaluate_native_crypto_readiness, NativeCryptoStatus, NativeHpkeEndpoint,
};
use libveltrix_fed::vcp::{PulseChannel, PulseEnvelope, VaultEnvelopeAad, VmailVcpBridge};
use libveltrix_fed::{vos_fed_rng, EntropySource, SdkError, VeltrixEntropy};

#[global_allocator]
static HEAP: CoalescingHeap<{ 192 * 1024 }> = CoalescingHeap::new();

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(_a0: u64, _a1: u64) -> ! {
    print("[sdk:fed] starting VOS Federation SDK #![no_std] verification\n");
    let mut pass = 0u64;
    let mut fail = 0u64;

    {
        let evals = evaluate_native_crypto_readiness();
        if evals[0].status == NativeCryptoStatus::SupportedNoStd
            && evals[1].status == NativeCryptoStatus::BlockedRequiresStdOrSidecar
        {
            pass += 1;
            print("[sdk:fed] readiness_eval=OK (HPKE=no_std, MLS=blocked_sidecar)\n");
        } else {
            fail += 1;
        }

        let strict = SecurityBoundaryPolicy::strict();
        if strict.check_remote_endpoint("http://10.0.2.15").is_err()
            && strict
                .check_remote_endpoint("https://169.254.169.254/latest")
                .is_err()
            && strict.assert_action_allowed("vault.decrypt_e2e").is_err()
            && strict
                .check_vault_custody(GovernanceMode::Personal, "server-hsm:k1", false)
                .is_err()
        {
            pass += 1;
            print("[sdk:fed] boundary_checks=OK\n");
        } else {
            fail += 1;
        }

        let mut hdr = VmailEnvelopeHeader::empty();
        hdr.sender[..5].copy_from_slice(b"alice");
        hdr.recipient[..3].copy_from_slice(b"bob");
        hdr.cipher_len = 8;
        hdr.flags = VMAIL_FLAG_SEALED | VMAIL_FLAG_TLS_PEER;
        if let Ok(bridge) = VmailVcpBridge::from_vmail_sealed(&hdr, b"12345678") {
            if let Ok(env) = bridge.to_federation_envelope(
                "msg-sdk-1",
                "treaty-vos",
                "vos-a",
                "vos-b",
                "2026-12-04T00:00:00Z",
                "2026-12-05T00:00:00Z",
            ) {
                if env.payload_digest.len() == 64 && !bridge.is_treaty_hpke_mls() {
                    pass += 1;
                    print("[sdk:fed] vmail_vcp_bridge=OK\n");
                } else {
                    fail += 1;
                }
            } else {
                fail += 1;
            }
        } else {
            fail += 1;
        }

        if let Ok(pulse) = PulseEnvelope::new_ciphertext(
            "pm-sdk-1",
            "id-alice",
            Some("id-bob"),
            "vos-a",
            "vos-b",
            PulseChannel::Reliable,
            "vcp.message",
            "2026-12-04T00:00:00Z",
            "Y2lwaGVydGV4dA==",
            "tr-1",
        ) {
            if pulse.signature.starts_with("sha256:") {
                pass += 1;
            } else {
                fail += 1;
            }
        } else {
            fail += 1;
        }

        let ent = VeltrixEntropy;
        if ent.is_seeded() {
            let aad = VaultEnvelopeAad {
                message_id: "env-sdk-1",
                sender_identity_id: "id-alice",
                recipient_identity_id: "id-bob",
                source_domain_id: "vos-a",
                target_domain_id: "vos-b",
                message_type: "vmail.message",
                created_at: "2026-12-04T00:00:00Z",
                expires_at: None,
                sender_key_id: "sk-1",
                recipient_key_id: "rk-1",
                key_version: 1,
                group_id: None,
                group_epoch: None,
            };
            match NativeHpkeEndpoint::generate_keypair(vos_fed_rng) {
                Ok((sk, pk)) => {
                    match NativeHpkeEndpoint::seal_federation_envelope(
                        vos_fed_rng,
                        "treaty-vos",
                        "fmsg-sdk-1",
                        &pk,
                        &aad,
                        "2026-12-05T00:00:00Z",
                        b"hello-hpke-el0",
                    ) {
                        Ok(fenv) => match NativeHpkeEndpoint::open_federation_envelope(&sk, &aad, &fenv) {
                            Ok(pt) if pt == b"hello-hpke-el0" => {
                                pass += 1;
                                print("[sdk:fed] native_hpke_el0=OK\n");
                            }
                            _ => fail += 1,
                        },
                        Err(_) => fail += 1,
                    }
                }
                Err(_) => fail += 1,
            }
        } else {
            // Fail-closed requirement when CSPRNG is unseeded
            if matches!(
                NativeHpkeEndpoint::generate_keypair(vos_fed_rng),
                Err(SdkError::EntropyUnavailable)
            ) {
                pass += 1;
                print("[sdk:fed] native_hpke_unseeded_failclosed=OK\n");
            } else {
                fail += 1;
            }
        }
    }

    let (leaked, peak, allocs, frees) = HEAP.stats();
    print("[sdk:fed] pass=");
    print_u64(pass);
    print(" fail=");
    print_u64(fail);
    print(" heap_live=");
    print_u64(leaked as u64);
    print(" peak=");
    print_u64(peak as u64);
    print(" allocs=");
    print_u64(allocs as u64);
    print(" frees=");
    print_u64(frees as u64);
    print("\n");
    exit(if fail == 0 && leaked == 0 { 0 } else { 1 })
}
