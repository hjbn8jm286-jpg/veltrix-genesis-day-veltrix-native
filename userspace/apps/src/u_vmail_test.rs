#![no_std]
#![no_main]

//! V-Mail End-to-End Userspace Acceptance Program (`/bin/u_vmail_test`).
//! Verifies:
//!  1. Service status & honest local-only boundary (`LOCAL_SEALED`, `network_online=0`).
//!  2. VFS private namespace ACL isolation (`/data/vmail/*` denied to non-`svc_vmail` callers).
//!  3. Mailbox registration (verifier-only), auth rejection on bad secret, and session enforcement.
//!  4. SMTP remains `E_NOSYS`; Treaty HPKE opaque envelopes accepted for blind storage.
//!  5. Client-side Encrypt-then-MAC sealing, blind daemon storage, sender-spoof rejection.
//!  6. Cross-mailbox isolation (`carol` denied reading/deleting `bob`'s mail).
//!  7. Authenticated decryption, wrong-key & 1-bit ciphertext tamper rejection, and delete.
//!  8. Cross-reboot persistence of mailboxes & sealed envelopes on `/data/vmail/`.

use core::ptr::addr_of_mut;
use libveltrix::vmail_crypto::{
    compute_envelope_crc32, derive_auth_verifier, id_slice, open_local_envelope,
    seal_local_envelope, sha256,
};
use libveltrix::*;

static mut ENV_BUF: [u8; VMAIL_MAX_ENVELOPE_LEN] = [0; VMAIL_MAX_ENVELOPE_LEN];
static mut SUBJ_BUF: [u8; VMAIL_MAX_SUBJECT_LEN] = [0; VMAIL_MAX_SUBJECT_LEN];
static mut BODY_BUF: [u8; VMAIL_MAX_BODY_LEN] = [0; VMAIL_MAX_BODY_LEN];

fn fail(step: &str, code: i64) -> ! {
    print("[user:vmail] FAIL ");
    print(step);
    print(" code=");
    print_i64(code);
    print("\n");
    exit(1);
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    for i in 0..=(haystack.len() - needle.len()) {
        if &haystack[i..i + needle.len()] == needle {
            return true;
        }
    }
    false
}

fn make_nonce(tag: u8, seq: u32) -> [u8; 16] {
    let mut seed = [0u8; 24];
    seed[0] = tag;
    seed[1..5].copy_from_slice(&seq.to_le_bytes());
    seed[5..13].copy_from_slice(&uptime_ms().to_le_bytes());
    seed[13..17].copy_from_slice(&getpid().to_le_bytes());
    let h = sha256(&seed);
    let mut n = [0u8; 16];
    n.copy_from_slice(&h[..16]);
    n
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let Some(vfs_ep) = wait_for_service("veltrix.vfs", 3000) else {
        fail("lookup_vfs", E_NOTFOUND);
    };
    let Some(vmail_ep) = wait_for_service("veltrix.vmail", 3000) else {
        fail("lookup_vmail", E_NOTFOUND);
    };

    // Deterministic local test secrets & pre-shared local sealing key (test fixtures only).
    let alice_secret = sha256(b"vmail-test-secret-alice-005");
    let bob_secret = sha256(b"vmail-test-secret-bob-005");
    let carol_secret = sha256(b"vmail-test-secret-carol-005");
    let wrong_secret = sha256(b"vmail-test-secret-wrong-005");
    let alice_bob_key = sha256(b"vmail-test-local-seal-key-alice-bob-005");
    let carol_key = sha256(b"vmail-test-local-seal-key-carol-005");

    // 1. Status & honest local-only boundary
    let st = match vmail_status(vmail_ep) {
        Ok(s) => s,
        Err(e) => fail("status", e),
    };
    if st.security_mode != VMAIL_MODE_LOCAL_SEALED
        || st.storage_ok != 1
        || st.network_online != 0
        || st.owner_pid == 0
        || st.owner_pid == getpid()
    {
        fail("status_fields", st.security_mode as i64);
    }
    print("[user:vmail] PASS status_and_honest_boundary\n");

    // 2. VFS private namespace ACL isolation (unprivileged client cannot touch /data/vmail)
    if vfs_open(vfs_ep, "/data/vmail/boxes.bin").err() != Some(E_PERM) {
        fail("vfs_acl_open_boxes", 0);
    }
    if vfs_create(vfs_ep, "/data/vmail/evil.vml") != E_PERM {
        fail("vfs_acl_create", 0);
    }
    if vfs_unlink(vfs_ep, "/data/vmail/boxes.bin") != E_PERM {
        fail("vfs_acl_unlink", 0);
    }
    let mut name_buf = [0u8; 40];
    if vfs_listdir(vfs_ep, "/data/vmail", 0, &mut name_buf).err() != Some(E_PERM) {
        fail("vfs_acl_listdir_vmail", 0);
    }
    let mut dir_idx = 0u32;
    while let Ok((nlen, _, _)) = vfs_listdir(vfs_ep, "/data", dir_idx, &mut name_buf) {
        if nlen >= 6 && &name_buf[..6] == b"vmail/" {
            fail("vfs_acl_data_leak", dir_idx as i64);
        }
        dir_idx += 1;
    }
    print("[user:vmail] PASS vfs_namespace_acl_isolated\n");

    let env = unsafe { &mut *addr_of_mut!(ENV_BUF) };
    let subj_out = unsafe { &mut *addr_of_mut!(SUBJ_BUF) };
    let body_out = unsafe { &mut *addr_of_mut!(BODY_BUF) };

    // 3. Cross-reboot persistence check (if boxes & persistent message already exist on /data/vmail)
    let first_boot = st.box_count == 0;
    if !first_boot {
        if vmail_auth_box(vmail_ep, "bob", &bob_secret) != E_OK {
            fail("persist_auth_bob", E_PERM);
        }
        let mut found_persist = false;
        let mut lidx = 0u32;
        while let Ok((mid, _ts, _clen, mode, sender)) = vmail_list(vmail_ep, lidx) {
            if mode == VMAIL_MODE_LOCAL_SEALED && id_slice(&sender) == b"alice" {
                if let Ok(got) = vmail_read_envelope(vmail_ep, mid, env) {
                    if let Ok((_hdr, sl, bl)) =
                        open_local_envelope(&alice_bob_key, &env[..got], subj_out, body_out)
                    {
                        if &subj_out[..sl] == b"VMAIL_PERSIST_REBOOT"
                            && &body_out[..bl] == b"sealed_across_power_cycle_v005"
                        {
                            found_persist = true;
                            break;
                        }
                    }
                }
            }
            lidx += 1;
        }
        if !found_persist {
            fail("persist_survived_missing", st.msg_count as i64);
        }
        print("[user:vmail] PERSIST_SURVIVED_REBOOT ok\n");
        if vmail_logout(vmail_ep) != E_OK {
            fail("persist_logout", 0);
        }
    }

    // 4. Mailbox registration, auth verification & unauthenticated rejection
    if first_boot {
        let rc = vmail_register_box(vmail_ep, "alice", &derive_auth_verifier(&alice_secret));
        if rc != E_OK {
            fail("reg_alice", rc);
        }
        let rc = vmail_register_box(vmail_ep, "bob", &derive_auth_verifier(&bob_secret));
        if rc != E_OK {
            fail("reg_bob", rc);
        }
        let rc = vmail_register_box(vmail_ep, "carol", &derive_auth_verifier(&carol_secret));
        if rc != E_OK {
            fail("reg_carol", rc);
        }
    }
    if vmail_register_box(vmail_ep, "alice", &derive_auth_verifier(&alice_secret)) != E_EXISTS {
        fail("reg_dup_alice", 0);
    }
    if vmail_list(vmail_ep, 0).err() != Some(E_PERM) {
        fail("unauth_list", 0);
    }
    if vmail_delete(vmail_ep, 1) != E_PERM {
        fail("unauth_delete", 0);
    }
    if vmail_auth_box(vmail_ep, "alice", &wrong_secret) != E_PERM {
        fail("bad_secret_auth", 0);
    }
    if vmail_auth_box(vmail_ep, "alice", &alice_secret) != E_OK {
        fail("auth_alice", 0);
    }
    print("[user:vmail] PASS register_auth_and_session_acl\n");

    // 5. Reserved network/cross-domain modes + spoof rejection + local sealed send
    let n0 = make_nonce(1, 1);
    let len0 = match seal_local_envelope(
        &alice_bob_key,
        &n0,
        b"alice",
        b"bob",
        b"Hello Bob",
        b"Confidential V-Mail sealed in EL0",
        env,
    ) {
        Ok(l) => l,
        Err(e) => fail("seal_msg1", e),
    };

    // Verify ciphertext does NOT leak plaintext strings (blind storage proof)
    let cipher_part = &env[VmailEnvelopeHeader::SIZE..len0];
    if contains_subslice(cipher_part, b"Confidential") || contains_subslice(cipher_part, b"Hello Bob") {
        fail("plaintext_leak_in_cipher", 0);
    }

    // SMTP remains reserved (E_NOSYS). Treaty HPKE is accepted as opaque sealed storage.
    {
        let mut rbuf = [0u8; VmailEnvelopeHeader::SIZE + 16];
        let mut rhdr = VmailEnvelopeHeader::empty();
        rhdr.security_mode = VMAIL_MODE_SMTP_TRANSPORT;
        rhdr.sender[..5].copy_from_slice(b"alice");
        rhdr.recipient[..3].copy_from_slice(b"bob");
        rhdr.cipher_len = 16;
        rhdr.envelope_crc32 = compute_envelope_crc32(&rhdr, &rbuf[VmailEnvelopeHeader::SIZE..]);
        unsafe {
            core::ptr::copy_nonoverlapping(
                (&rhdr as *const VmailEnvelopeHeader) as *const u8,
                rbuf.as_mut_ptr(),
                VmailEnvelopeHeader::SIZE,
            );
        }
        if vmail_send_envelope(vmail_ep, &rbuf).err() != Some(E_NOSYS) {
            fail("smtp_mode_nosys", VMAIL_MODE_SMTP_TRANSPORT as i64);
        }
    }
    {
        let mut rbuf = [0u8; VmailEnvelopeHeader::SIZE + 16];
        let mut rhdr = VmailEnvelopeHeader::empty();
        rhdr.magic = VMAIL_MAGIC;
        rhdr.version = VMAIL_VERSION;
        rhdr.security_mode = VMAIL_MODE_TREATY_HPKE_MLS;
        rhdr.flags = VMAIL_FLAG_SEALED | VMAIL_FLAG_OFFLINE_LOCAL;
        rhdr.sender[..5].copy_from_slice(b"alice");
        rhdr.recipient[..3].copy_from_slice(b"bob");
        rhdr.cipher_len = 16;
        rhdr.envelope_crc32 = compute_envelope_crc32(&rhdr, &rbuf[VmailEnvelopeHeader::SIZE..]);
        unsafe {
            core::ptr::copy_nonoverlapping(
                (&rhdr as *const VmailEnvelopeHeader) as *const u8,
                rbuf.as_mut_ptr(),
                VmailEnvelopeHeader::SIZE,
            );
        }
        let treaty_id = match vmail_send_envelope(vmail_ep, &rbuf) {
            Ok(id) => id,
            Err(_) => fail("treaty_hpke_opaque_accept", VMAIL_MODE_TREATY_HPKE_MLS as i64),
        };
        // Do not leave the opaque probe on disk (cross-reboot persist expects msgs=1).
        if vmail_logout(vmail_ep) != E_OK {
            fail("treaty_probe_logout", 0);
        }
        if vmail_auth_box(vmail_ep, "bob", &bob_secret) != E_OK {
            fail("treaty_probe_auth_bob", 0);
        }
        if vmail_delete(vmail_ep, treaty_id) != E_OK {
            fail("treaty_probe_delete", treaty_id as i64);
        }
        if vmail_logout(vmail_ep) != E_OK {
            fail("treaty_probe_relayout", 0);
        }
        if vmail_auth_box(vmail_ep, "alice", &alice_secret) != E_OK {
            fail("treaty_probe_reauth_alice", 0);
        }
    }

    // Sender spoof check (`alice` claiming to be `bob`)
    let mut spoof_buf = [0u8; VmailEnvelopeHeader::SIZE + 32];
    let sp_len = match seal_local_envelope(
        &alice_bob_key,
        &make_nonce(2, 2),
        b"bob",
        b"carol",
        b"Spoof",
        b"Body",
        &mut spoof_buf,
    ) {
        Ok(l) => l,
        Err(e) => fail("seal_spoof", e),
    };
    if vmail_send_envelope(vmail_ep, &spoof_buf[..sp_len]).err() != Some(E_PERM) {
        fail("spoof_sender_reject", 0);
    }

    // Unknown recipient check
    let mut ghost_buf = [0u8; VmailEnvelopeHeader::SIZE + 32];
    let gh_len = match seal_local_envelope(
        &alice_bob_key,
        &make_nonce(3, 3),
        b"alice",
        b"ghost",
        b"Hi",
        b"NoBox",
        &mut ghost_buf,
    ) {
        Ok(l) => l,
        Err(e) => fail("seal_ghost", e),
    };
    if vmail_send_envelope(vmail_ep, &ghost_buf[..gh_len]).err() != Some(E_NOTFOUND) {
        fail("unknown_recip_reject", 0);
    }

    // Send real sealed message #1 (`alice` -> `bob`)
    let msg1_id = match vmail_send_envelope(vmail_ep, &env[..len0]) {
        Ok(id) => id,
        Err(e) => fail("send_msg1", e),
    };

    // On first boot, also send persistent message #2 (`alice` -> `bob`) for cross-reboot proof
    if first_boot {
        let len_p = match seal_local_envelope(
            &alice_bob_key,
            &make_nonce(4, 4),
            b"alice",
            b"bob",
            b"VMAIL_PERSIST_REBOOT",
            b"sealed_across_power_cycle_v005",
            env,
        ) {
            Ok(l) => l,
            Err(e) => fail("seal_persist", e),
        };
        if let Err(e) = vmail_send_envelope(vmail_ep, &env[..len_p]) {
            fail("send_persist", e);
        }
        print("[user:vmail] PERSIST_WRITTEN_FIRST_BOOT ok\n");
    }
    print("[user:vmail] PASS seal_send_and_reserved_modes\n");

    // 6. Cross-mailbox isolation: `carol` must NOT see, read, or delete `bob`'s mail
    if vmail_auth_box(vmail_ep, "carol", &carol_secret) != E_OK {
        fail("auth_carol", 0);
    }
    if vmail_list(vmail_ep, 0).err() != Some(E_NOTFOUND) {
        fail("carol_list_not_empty", 0);
    }
    if vmail_read_envelope(vmail_ep, msg1_id, env).err() != Some(E_PERM) {
        fail("carol_read_bob_mail", 0);
    }
    if vmail_delete(vmail_ep, msg1_id) != E_PERM {
        fail("carol_delete_bob_mail", 0);
    }

    // 7. `bob` lists, reads, verifies wrong-key & tamper rejection, decrypts, and deletes msg1
    if vmail_auth_box(vmail_ep, "bob", &bob_secret) != E_OK {
        fail("auth_bob", 0);
    }
    let mut listed_msg1 = false;
    let mut lidx = 0u32;
    while let Ok((mid, _ts, _clen, mode, sender)) = vmail_list(vmail_ep, lidx) {
        if mid == msg1_id && mode == VMAIL_MODE_LOCAL_SEALED && id_slice(&sender) == b"alice" {
            listed_msg1 = true;
            break;
        }
        lidx += 1;
    }
    if !listed_msg1 {
        fail("bob_list_msg1", msg1_id as i64);
    }

    let got = match vmail_read_envelope(vmail_ep, msg1_id, env) {
        Ok(n) => n,
        Err(e) => fail("bob_read_msg1", e),
    };

    // Wrong key must fail
    if open_local_envelope(&carol_key, &env[..got], subj_out, body_out).err() != Some(E_PERM) {
        fail("wrong_key_decrypt", 0);
    }

    // Valid authenticated decryption
    let (hdr, sl, bl) = match open_local_envelope(&alice_bob_key, &env[..got], subj_out, body_out) {
        Ok(v) => v,
        Err(e) => fail("bob_decrypt_msg1", e),
    };
    if hdr.msg_id != msg1_id
        || id_slice(&hdr.sender) != b"alice"
        || id_slice(&hdr.recipient) != b"bob"
        || &subj_out[..sl] != b"Hello Bob"
        || &body_out[..bl] != b"Confidential V-Mail sealed in EL0"
    {
        fail("bob_plaintext_mismatch", 0);
    }

    // 1-bit ciphertext tamper (with recomputed CRC32) must fail HMAC authentication
    env[VmailEnvelopeHeader::SIZE + 2] ^= 0x01;
    let mut thdr = hdr;
    thdr.envelope_crc32 = compute_envelope_crc32(&thdr, &env[VmailEnvelopeHeader::SIZE..got]);
    unsafe {
        core::ptr::copy_nonoverlapping(
            (&thdr as *const VmailEnvelopeHeader) as *const u8,
            env.as_mut_ptr(),
            VmailEnvelopeHeader::SIZE,
        );
    }
    if open_local_envelope(&alice_bob_key, &env[..got], subj_out, body_out).err() != Some(E_PERM) {
        fail("tamper_detect_hmac", 0);
    }

    // Delete msg1 & verify removal
    if vmail_delete(vmail_ep, msg1_id) != E_OK {
        fail("bob_delete_msg1", msg1_id as i64);
    }
    if vmail_read_envelope(vmail_ep, msg1_id, env).err() != Some(E_NOTFOUND) {
        fail("bob_read_deleted", msg1_id as i64);
    }
    if vmail_logout(vmail_ep) != E_OK {
        fail("bob_logout", 0);
    }
    print("[user:vmail] PASS cross_box_isolation_read_tamper_delete\n");

    let _ = cap_close(vmail_ep);
    let _ = cap_close(vfs_ep);
    print("[user:vmail] ALL_PASS\n");
    exit(0);
}
