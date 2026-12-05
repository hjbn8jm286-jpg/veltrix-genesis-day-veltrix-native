#[cfg(test)]
mod tests {
    use base64ct::{Base64Unpadded, Encoding};
    use vodozemac::olm::{Account as VAccount, OlmMessage as VOlmMessage, SessionConfig as VSessionConfig};
    use vodozemac::Curve25519PublicKey;
    use vos_olm::{OlmAccount, OlmError, OlmMessage, OlmSession};

    fn test_rng(seed: &mut u64) -> impl FnMut(&mut [u8]) -> Result<(), ()> + '_ {
        move |buf: &mut [u8]| {
            for b in buf.iter_mut() {
                *seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                *b = (*seed >> 33) as u8;
            }
            Ok(())
        }
    }

    #[test]
    fn interop_vos_outbound_to_vodozemac_inbound_and_ratchet() {
        let mut s = 0x1234_5678_9abc_def0u64;
        let mut rng = test_rng(&mut s);

        let vos_alice = OlmAccount::new(&mut rng).unwrap();
        let mut v_bob = VAccount::new();
        let otks = v_bob.generate_one_time_keys(2);
        let bob_otk = otks.created[0];
        let bob_ik = v_bob.identity_keys().curve25519;

        let mut alice_sess = vos_alice
            .create_outbound_session(bob_ik.to_bytes(), bob_otk.to_bytes(), &mut rng)
            .unwrap();

        // 1. Alice (vos_olm) sends PreKeyMessage -> Bob (upstream vodozemac 0.12.0) decrypts!
        let m1 = alice_sess.encrypt(b"AURUM IV native Olm PreKey test \xe4\xb8\xad\xe6\x96\x87", &mut rng).unwrap();
        let OlmMessage::PreKey(pk_m1) = &m1 else { panic!("expected prekey") };
        let v_prekey = vodozemac::olm::PreKeyMessage::from_bytes(&pk_m1.to_bytes())
            .expect("vodozemac must parse vos_olm PreKeyMessage");
        let alice_ik = Curve25519PublicKey::from_bytes(vos_alice.curve25519_public_key());
        let inbound = v_bob
            .create_inbound_session(VSessionConfig::version_1(), alice_ik, &v_prekey)
            .expect("vodozemac must decrypt vos_olm PreKeyMessage");
        assert_eq!(inbound.plaintext, b"AURUM IV native Olm PreKey test \xe4\xb8\xad\xe6\x96\x87");
        assert_eq!(inbound.session.session_id(), alice_sess.session_id());

        let mut bob_sess = inbound.session;

        // 2. Bob (vodozemac) replies -> Alice (vos_olm) advances DH ratchet and decrypts!
        let reply1 = bob_sess.encrypt("Hello from upstream vodozemac 0.12.0!").unwrap();
        let (rtype1, rbytes1) = match &reply1 {
            VOlmMessage::PreKey(p) => (0u8, p.to_bytes()),
            VOlmMessage::Normal(n) => (1u8, n.to_bytes()),
        };
        let parsed_reply1 = OlmMessage::from_bytes(rtype1, &rbytes1).unwrap();
        let dec1 = alice_sess.decrypt(&parsed_reply1, &mut rng).expect("vos_olm must decrypt vodozemac reply");
        assert_eq!(dec1, b"Hello from upstream vodozemac 0.12.0!");

        // 3. Alice sends multiple normal messages, delivered out-of-order!
        let m2 = alice_sess.encrypt(b"msg-2", &mut rng).unwrap();
        let m3 = alice_sess.encrypt(b"msg-3", &mut rng).unwrap();
        let m4 = alice_sess.encrypt(b"msg-4", &mut rng).unwrap();
        assert_eq!(m2.message_type(), 1);

        let v_m4 = VOlmMessage::from_parts(1, &m4.to_bytes()).unwrap();
        let v_m2 = VOlmMessage::from_parts(1, &m2.to_bytes()).unwrap();
        let v_m3 = VOlmMessage::from_parts(1, &m3.to_bytes()).unwrap();
        assert_eq!(bob_sess.decrypt(&v_m4).unwrap(), b"msg-4");
        assert_eq!(bob_sess.decrypt(&v_m2).unwrap(), b"msg-2");
        assert_eq!(bob_sess.decrypt(&v_m3).unwrap(), b"msg-3");
    }

    #[test]
    fn interop_vodozemac_outbound_to_vos_inbound_and_pickle_and_tamper() {
        let mut s = 0xfeed_face_cafebabeu64;
        let mut rng = test_rng(&mut s);

        let v_alice = VAccount::new();
        let mut vos_bob = OlmAccount::new(&mut rng).unwrap();
        let otks = vos_bob.generate_one_time_keys(2, &mut rng).unwrap();
        let bob_otk = Curve25519PublicKey::from_bytes(otks[0]);
        let bob_ik = Curve25519PublicKey::from_bytes(vos_bob.curve25519_public_key());

        let mut v_alice_sess = v_alice
            .create_outbound_session(VSessionConfig::version_1(), bob_ik, bob_otk)
            .unwrap();
        let m1 = v_alice_sess.encrypt("Secret PreKey from vodozemac").unwrap();
        let VOlmMessage::PreKey(pk_bytes) = m1 else { panic!("expected prekey") };

        let parsed_pk = match OlmMessage::from_bytes(0, &pk_bytes.to_bytes()).unwrap() {
            OlmMessage::PreKey(p) => p,
            _ => unreachable!(),
        };
        let (vos_bob_sess, pt1) = vos_bob
            .create_inbound_session(Some(v_alice.identity_keys().curve25519.to_bytes()), &parsed_pk)
            .expect("vos_olm must decrypt vodozemac PreKeyMessage");
        assert_eq!(pt1, b"Secret PreKey from vodozemac");

        // Replaying the same PreKeyMessage to create another session MUST fail (OTK consumed!)
        assert_eq!(
            vos_bob.create_inbound_session(None, &parsed_pk).err(),
            Some(OlmError::MissingOneTimeKey)
        );

        // Pickle roundtrip on vos_bob account & session
        let bob_acc_pickled = vos_bob.pickle_bytes();
        let bob_sess_pickled = vos_bob_sess.pickle_bytes();
        let vos_bob_restored = OlmAccount::unpickle_bytes(&bob_acc_pickled).unwrap();
        let mut vos_bob_sess_restored = OlmSession::unpickle_bytes(&bob_sess_pickled).unwrap();
        assert_eq!(vos_bob_restored.curve25519_public_key(), vos_bob.curve25519_public_key());
        assert_eq!(vos_bob_sess_restored.session_id(), vos_bob_sess.session_id());

        // Bob replies after restore -> Alice decrypts!
        let r_b64 = vos_bob_sess_restored.encrypt(b"Restored ratchet reply!", &mut rng).unwrap();
        let v_r = VOlmMessage::from_parts(r_b64.message_type().into(), &r_b64.to_bytes()).unwrap();
        assert_eq!(v_alice_sess.decrypt(&v_r).unwrap(), b"Restored ratchet reply!");

        // Tamper MAC byte -> MUST fail with InvalidMac!
        let mut tampered_raw = Base64Unpadded::decode_vec(&r_b64.to_base64()).unwrap();
        let last = tampered_raw.len() - 1;
        tampered_raw[last] ^= 0x55;
        let parsed_tampered = OlmMessage::from_bytes(r_b64.message_type(), &tampered_raw).unwrap();
        assert_eq!(
            vos_bob_sess_restored.decrypt(&parsed_tampered, &mut rng).err(),
            Some(OlmError::InvalidMac)
        );
    }
}
