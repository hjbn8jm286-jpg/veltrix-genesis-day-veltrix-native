#![no_std]
#![no_main]

//! V-Mail on-target security audit & fuzz client (`/bin/u_vmail_fuzz`).
//!
//! Runs as an *unprivileged* EL0 process against the live `veltrix.vmail` and `veltrix.vfs`
//! services and checks, with a deterministic PRNG (reproducible):
//!  1. Random IPC (random tags/lengths/payloads/capabilities) never crashes the service,
//!     never changes global state without authentication.
//!  2. Malformed registration/auth payloads are rejected (bad ids, short or oversized SHM).
//!  3. Online password-guessing is throttled (exponential backoff, no oracle while locked).
//!  4. Authenticated envelope fuzzing: byte-flipped (with and without repaired CRC) envelopes never
//!     bypass sender-spoof / recipient / mode / length validation.
//!  5. Per-sender quota, cross-mailbox read/delete isolation, undersized output buffers.
//!  6. V-FS private namespace ACL cannot be bypassed with path variants (incl. trailing slash).
//!  7. The service is still the same process (no crash/restart) and global counters are unchanged.

use core::ptr::addr_of_mut;
use libveltrix::vmail_crypto::{
    compute_envelope_crc32, derive_auth_verifier, id_slice, seal_local_envelope, sha256,
    VMAIL_MAX_PER_SENDER,
};
use libveltrix::*;

static mut ENV: [u8; VMAIL_MAX_ENVELOPE_LEN] = [0; VMAIL_MAX_ENVELOPE_LEN];
static mut MUT: [u8; VMAIL_MAX_ENVELOPE_LEN] = [0; VMAIL_MAX_ENVELOPE_LEN];
static mut RD: [u8; VMAIL_MAX_ENVELOPE_LEN] = [0; VMAIL_MAX_ENVELOPE_LEN];

const SEED: u64 = 0x5EED_0FF0_2200_0005;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % (n as u64)) as usize
    }
}

fn fail(step: &str, code: i64) -> ! {
    print("[user:vmailfuzz] FAIL ");
    print(step);
    print(" code=");
    print_i64(code);
    print("\n");
    exit(1);
}

/// Create an SHM object of `size` filled with `fill(i)`, return a read-only transferable cap.
fn make_ro_shm(size: usize, mut fill: impl FnMut(usize) -> u8) -> Option<u32> {
    let shm = shm_create(size.max(1));
    if shm < 0 {
        return None;
    }
    let shm_cap = shm as u32;
    let va = shm_map(shm_cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
    if va < 0 {
        let _ = cap_close(shm_cap);
        return None;
    }
    for i in 0..size {
        unsafe { *((va as usize + i) as *mut u8) = fill(i) };
    }
    let _ = shm_unmap(va as usize);
    let ro = cap_derive(shm_cap, RIGHT_SHM_READ | RIGHT_GRANT);
    let _ = cap_close(shm_cap);
    if ro < 0 {
        None
    } else {
        Some(ro as u32)
    }
}

fn raw_call(ep: u32, tag: u64, cap: u32, len: u32, data: &[u8; 48]) -> i64 {
    let mut req = IpcMsg::empty();
    req.tag = tag;
    req.cap = cap;
    req.len = len;
    req.data = *data;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(ep, &req, &mut rep);
    if rc < 0 {
        rc
    } else {
        rep.tag as i64
    }
}

/// Register/auth with fully attacker-controlled payload fields and SHM size / claimed length.
fn raw_auth(ep: u32, op: u64, mailbox: &[u8], claim_len: u32, token: &[u8; 32], shm_size: usize) -> i64 {
    let mut p = VmailAuthPayload::empty();
    let n = mailbox.len().min(VMAIL_MAX_ID_LEN);
    p.mailbox[..n].copy_from_slice(&mailbox[..n]);
    p.mailbox_len = claim_len;
    p.token = *token;
    let src = unsafe {
        core::slice::from_raw_parts(
            (&p as *const VmailAuthPayload) as *const u8,
            VmailAuthPayload::SIZE,
        )
    };
    let Some(cap) = make_ro_shm(shm_size, |i| if i < src.len() { src[i] } else { 0 }) else {
        return E_NOMEM;
    };
    let mut d = [0u8; 48];
    d[0..4].copy_from_slice(&(VmailAuthPayload::SIZE as u32).to_le_bytes());
    let rc = raw_call(ep, op, cap, 4, &d);
    let _ = cap_close(cap);
    rc
}

fn raw_send(ep: u32, bytes: &[u8], claim_len: u32, shm_size: usize) -> i64 {
    let Some(cap) = make_ro_shm(shm_size, |i| if i < bytes.len() { bytes[i] } else { 0 }) else {
        return E_NOMEM;
    };
    let mut d = [0u8; 48];
    d[0..4].copy_from_slice(&claim_len.to_le_bytes());
    let rc = raw_call(ep, VMAIL_OP_SEND_SHM, cap, 4, &d);
    let _ = cap_close(cap);
    rc
}

fn status_or_fail(ep: u32, step: &str) -> VmailStatus {
    match vmail_status(ep) {
        Ok(s) => s,
        Err(e) => fail(step, e),
    }
}

fn hdr_of(buf: &[u8]) -> VmailEnvelopeHeader {
    let mut h = VmailEnvelopeHeader::empty();
    unsafe {
        core::ptr::copy_nonoverlapping(
            buf.as_ptr(),
            (&mut h as *mut VmailEnvelopeHeader) as *mut u8,
            VmailEnvelopeHeader::SIZE,
        );
    }
    h
}

fn put_hdr(buf: &mut [u8], h: &VmailEnvelopeHeader) {
    unsafe {
        core::ptr::copy_nonoverlapping(
            (h as *const VmailEnvelopeHeader) as *const u8,
            buf.as_mut_ptr(),
            VmailEnvelopeHeader::SIZE,
        );
    }
}

/// Recompute the (public, unkeyed) CRC32 so a mutation reaches the service's deeper validation.
fn repair_crc(buf: &mut [u8], total: usize) {
    let mut h = hdr_of(buf);
    h.envelope_crc32 = compute_envelope_crc32(&h, &buf[VmailEnvelopeHeader::SIZE..total]);
    put_hdr(buf, &h);
}

fn seal(key: &[u8; 32], seq: u32, to: &[u8], out: &mut [u8]) -> usize {
    let mut seed = [0u8; 20];
    seed[0..4].copy_from_slice(&seq.to_le_bytes());
    seed[4..12].copy_from_slice(&uptime_ms().to_le_bytes());
    seed[12..16].copy_from_slice(&getpid().to_le_bytes());
    let h = sha256(&seed);
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&h[..16]);
    match seal_local_envelope(key, &nonce, b"fz_user", to, b"fuzz", b"fuzz body", out) {
        Ok(n) => n,
        Err(e) => fail("seal", e),
    }
}

/// Delete everything in the logged-in inbox; returns number deleted.
fn drain_inbox(ep: u32) -> u32 {
    let mut n = 0u32;
    loop {
        match vmail_list(ep, 0) {
            Ok((id, _, _, _, _)) => {
                if vmail_delete(ep, id) != E_OK {
                    fail("drain_delete", id as i64);
                }
                n += 1;
            }
            Err(E_NOTFOUND) => return n,
            Err(e) => fail("drain_list", e),
        }
    }
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let Some(vfs_ep) = wait_for_service("veltrix.vfs", 3000) else {
        fail("lookup_vfs", E_NOTFOUND);
    };
    let Some(ep) = wait_for_service("veltrix.vmail", 3000) else {
        fail("lookup_vmail", E_NOTFOUND);
    };
    let mut rng = Rng(SEED);
    let base = status_or_fail(ep, "status0");
    let svc_pid = base.owner_pid;
    let fz_secret = sha256(b"vmail-fuzz-secret-fz_user-006");
    let fz_wrong = sha256(b"vmail-fuzz-WRONG-secret-006");
    let fz_key = sha256(b"vmail-fuzz-seal-key-006");
    let mut requests = 0u32;

    // ---- 1. Unauthenticated random IPC fuzz (REGISTER excluded; it is fuzzed structurally below) ----
    for i in 0..600u32 {
        let mut tag = rng.below(26) as u64;
        if tag == VMAIL_OP_REGISTER_BOX || tag == VMAIL_OP_AUTH_BOX {
            tag = 25; // register/auth are fuzzed structurally (auth failures also trigger lockout)
        }
        let mut data = [0u8; 48];
        for b in data.iter_mut() {
            *b = rng.next() as u8;
        }
        let len = rng.below(49) as u32;
        let cap_kind = rng.below(4);
        let mut cap = CAP_NONE;
        let mut tmp_shm = None;
        if cap_kind == 1 || cap_kind == 2 {
            let sizes = [1usize, 8, 63, 64, 65, 136, 200, 2200, 4096];
            let sz = sizes[rng.below(sizes.len())];
            let mut r2 = Rng(rng.next() | 1);
            tmp_shm = make_ro_shm(sz, |_| r2.next() as u8);
            if let Some(c) = tmp_shm {
                cap = c;
            }
        } else if cap_kind == 3 {
            // Wrong-type capability (an endpoint cap where an SHM cap is expected).
            let d = cap_derive(ep, RIGHT_SEND);
            if d >= 0 {
                cap = d as u32;
                tmp_shm = Some(cap);
            }
        }
        let _ = raw_call(ep, tag, cap, len, &data);
        requests += 1;
        if let Some(c) = tmp_shm {
            let _ = cap_close(c);
        }
        if i % 100 == 99 {
            let s = status_or_fail(ep, "status_after_unauth_fuzz");
            if s.owner_pid != svc_pid
                || s.box_count != base.box_count
                || s.msg_count != base.msg_count
            {
                fail("unauth_fuzz_state_changed", i as i64);
            }
        }
    }
    // Oversized length field must be handled by the kernel/service without faulting this process.
    let _ = raw_call(ep, VMAIL_OP_STATUS, CAP_NONE, 0xFFFF_FFFF, &[0u8; 48]);
    let _ = raw_call(ep, 0xFFFF_FFFF_FFFF_FFFF, CAP_NONE, 48, &[0xFFu8; 48]);
    print("[user:vmailfuzz] PASS unauth_random_ipc_fuzz\n");

    // ---- 2. Malformed registration / auth payloads ----
    let zero32 = [0u8; 32];
    let bad_names: [&[u8]; 6] = [b"UPPER", b"has space", b"a\0b", b"semi;colon", b"slash/x", b"tab\tx"];
    for nm in bad_names.iter() {
        let rc = raw_auth(ep, VMAIL_OP_REGISTER_BOX, nm, nm.len() as u32, &zero32, VmailAuthPayload::SIZE);
        if rc != E_INVAL {
            fail("register_bad_name", rc);
        }
    }
    if raw_auth(ep, VMAIL_OP_REGISTER_BOX, b"x", 0, &zero32, VmailAuthPayload::SIZE) != E_INVAL {
        fail("register_len0", 0);
    }
    if raw_auth(ep, VMAIL_OP_REGISTER_BOX, b"x", 25, &zero32, VmailAuthPayload::SIZE) != E_INVAL {
        fail("register_len25", 0);
    }
    if raw_auth(ep, VMAIL_OP_REGISTER_BOX, b"x", 0xFFFF_FFFF, &zero32, VmailAuthPayload::SIZE) != E_INVAL {
        fail("register_len_huge", 0);
    }
    // SHM smaller than the claimed payload size must be rejected, not read out of bounds.
    let rc = raw_auth(ep, VMAIL_OP_REGISTER_BOX, b"shortbox", 8, &zero32, 8);
    if rc == E_OK {
        fail("register_short_shm", rc);
    }
    if raw_auth(ep, VMAIL_OP_AUTH_BOX, b"UPPER", 5, &zero32, VmailAuthPayload::SIZE) != E_PERM {
        // unknown/invalid mailbox login must look exactly like a wrong password
        fail("auth_invalid_name_oracle", 0);
    }
    let s = status_or_fail(ep, "status_after_register_fuzz");
    if s.box_count != base.box_count {
        fail("register_fuzz_created_box", s.box_count as i64);
    }
    print("[user:vmailfuzz] PASS malformed_register_auth_rejected\n");

    // ---- 3. Registration of the fuzz identity (idempotent across reboots) ----
    let rc = vmail_register_box(ep, "fz_user", &derive_auth_verifier(&fz_secret));
    if rc != E_OK && rc != E_EXISTS {
        fail("register_fz_user", rc);
    }

    // ---- 4. Login throttling ----
    // One failed probe was already made above (section 2), so backoff must start within <= 5 more
    // wrong guesses; before that every wrong guess is a plain E_PERM.
    let mut perm_count = 0u32;
    let mut locked = false;
    for _ in 0..8 {
        let rc = vmail_auth_box(ep, "fz_user", &fz_wrong);
        if rc == E_PERM {
            perm_count += 1;
        } else if rc == E_BUSY {
            locked = true;
            break;
        } else {
            fail("wrong_secret_unexpected_rc", rc);
        }
    }
    if !locked || perm_count < 3 || perm_count > 5 {
        fail("backoff_did_not_start_as_specified", perm_count as i64);
    }
    // Now locked: even the CORRECT secret and unknown mailboxes get E_BUSY (no oracle, no progress).
    if vmail_auth_box(ep, "fz_user", &fz_secret) != E_BUSY {
        fail("lockout_not_enforced", 0);
    }
    if vmail_auth_box(ep, "no_such_box", &fz_wrong) != E_BUSY {
        fail("lockout_unknown_box_oracle", 0);
    }
    sleep_ms(1300);
    if vmail_auth_box(ep, "fz_user", &fz_secret) != E_OK {
        fail("login_after_backoff", 0);
    }
    print("[user:vmailfuzz] PASS login_bruteforce_throttled\n");

    // ---- 5. Authenticated fuzz (logged in as fz_user) ----
    for i in 0..600u32 {
        let mut tag = rng.below(26) as u64;
        if tag == VMAIL_OP_REGISTER_BOX || tag == VMAIL_OP_LOGOUT || tag == VMAIL_OP_AUTH_BOX {
            tag = 25;
        }
        let mut data = [0u8; 48];
        for b in data.iter_mut() {
            *b = rng.next() as u8;
        }
        let len = rng.below(49) as u32;
        let mut cap = CAP_NONE;
        let mut tmp = None;
        if rng.below(2) == 0 {
            let sizes = [1usize, 64, 136, 137, 200, 2200, 4096];
            let sz = sizes[rng.below(sizes.len())];
            let mut r2 = Rng(rng.next() | 1);
            tmp = make_ro_shm(sz, |_| r2.next() as u8);
            if let Some(c) = tmp {
                cap = c;
            }
        }
        let _ = raw_call(ep, tag, cap, len, &data);
        requests += 1;
        if let Some(c) = tmp {
            let _ = cap_close(c);
        }
        if i % 150 == 149 {
            let s = status_or_fail(ep, "status_after_auth_fuzz");
            if s.owner_pid != svc_pid || s.msg_count != base.msg_count {
                fail("auth_fuzz_state_changed", i as i64);
            }
        }
    }
    drain_inbox(ep); // random deletes/sends can never have left anything we own (belt and braces)
    print("[user:vmailfuzz] PASS authenticated_random_ipc_fuzz\n");

    // ---- 6. Envelope mutation fuzz ----
    let env = unsafe { &mut *addr_of_mut!(ENV) };
    let mutb = unsafe { &mut *addr_of_mut!(MUT) };
    let total = seal(&fz_key, 1, b"fz_user", &mut env[..]);
    // Unmodified envelope is accepted (baseline), exactly once, and readable back.
    match vmail_send_envelope(ep, &env[..total]) {
        Ok(_) => {}
        Err(e) => fail("baseline_send", e),
    }
    if drain_inbox(ep) != 1 {
        fail("baseline_drain", 0);
    }
    let pad_off = core::mem::offset_of!(VmailEnvelopeHeader, _pad);
    let mut accepted_unrepaired = 0u32;
    let mut accepted_repaired = 0u32;
    for it in 0..400u32 {
        mutb[..total].copy_from_slice(&env[..total]);
        let flips = 1 + rng.below(3);
        for _ in 0..flips {
            let i = rng.below(total);
            mutb[i] ^= 1u8 << rng.below(8);
        }
        let changed_outside_pad = (0..total)
            .any(|i| mutb[i] != env[i] && !(pad_off..pad_off + 4).contains(&i));
        let repaired = it % 2 == 1;
        if repaired {
            repair_crc(&mut mutb[..], total);
        }
        let rc = raw_send(ep, &mutb[..total], total as u32, total);
        requests += 1;
        if rc == E_OK as i64 || rc > 0 {
            // Accepted. Validate it satisfies every service-enforced invariant.
            let h = hdr_of(&mutb[..]);
            let clen = h.cipher_len as usize;
            let sane = &h.magic == b"VML1"
                && h.version == VMAIL_VERSION
                && h.security_mode == VMAIL_MODE_LOCAL_SEALED
                && id_slice(&h.sender) == b"fz_user"
                && VmailEnvelopeHeader::SIZE + clen == total;
            if !sane {
                fail("mutated_envelope_accepted_invalid", it as i64);
            }
            if repaired {
                accepted_repaired += 1;
            } else {
                // Un-repaired byte flips can only be accepted if CRC still holds, i.e. only the `_pad` field changed.
                if changed_outside_pad {
                    fail("unrepaired_mutation_accepted", it as i64);
                }
                accepted_unrepaired += 1;
            }
            // Clean up (if it landed in another recipient's inbox the later count check catches it).
            let _ = drain_inbox(ep);
        } else if rc >= 0 {
            // E_OK == 0 never reaches here because send returns the id as data; tag 0 is success.
            let _ = drain_inbox(ep);
        }
    }
    let s = status_or_fail(ep, "status_after_mutation_fuzz");
    if s.owner_pid != svc_pid || s.msg_count != base.msg_count {
        fail("mutation_fuzz_state", s.msg_count as i64);
    }
    print("[user:vmailfuzz] PASS envelope_mutation_fuzz accepted_unrepaired_pad_only=");
    print_u64(accepted_unrepaired as u64);
    print(" accepted_repaired_sane=");
    print_u64(accepted_repaired as u64);
    print("\n");

    // ---- 7. Targeted malformed headers (CRC repaired so validation logic itself is exercised) ----
    let make = |mutate: &dyn Fn(&mut VmailEnvelopeHeader), out: &mut [u8]| {
        out[..total].copy_from_slice(&env[..total]);
        let mut h = hdr_of(&out[..]);
        mutate(&mut h);
        put_hdr(out, &h);
        repair_crc(out, total);
    };
    let mut check = |name: &str, want: i64, mutate: &dyn Fn(&mut VmailEnvelopeHeader)| {
        make(mutate, &mut mutb[..]);
        let rc = raw_send(ep, &mutb[..total], total as u32, total);
        if rc != want {
            print("[user:vmailfuzz] case ");
            print(name);
            print(" want=");
            print_i64(want);
            print(" got=");
            print_i64(rc);
            print("\n");
            fail("targeted_header_case", rc);
        }
    };
    check("spoof_sender", E_PERM, &|h| {
        h.sender = [0; VMAIL_MAX_ID_LEN];
        h.sender[..5].copy_from_slice(b"alice");
    });
    // Treaty HPKE is opaque client-sealed storage (daemon accepts after CRC); SMTP still reserved.
    check("mode_treaty", E_OK, &|h| h.security_mode = VMAIL_MODE_TREATY_HPKE_MLS);
    check("mode_smtp", E_NOSYS, &|h| h.security_mode = VMAIL_MODE_SMTP_TRANSPORT);
    check("mode_unknown", E_INVAL, &|h| h.security_mode = 99);
    check("mode_zero", E_INVAL, &|h| h.security_mode = 0);
    check("bad_magic", E_INVAL, &|h| h.magic = *b"XXXX");
    check("bad_version", E_INVAL, &|h| h.version = 2);
    check("cipher_len_plus1", E_INVAL, &|h| h.cipher_len += 1);
    check("cipher_len_max", E_INVAL, &|h| h.cipher_len = 0xFFFF_FFFF);
    check("cipher_len_zero", E_INVAL, &|h| h.cipher_len = 0);
    check("recipient_unknown", E_NOTFOUND, &|h| {
        h.recipient = [0; VMAIL_MAX_ID_LEN];
        h.recipient[..5].copy_from_slice(b"ghost");
    });
    check("recipient_invalid_chars", E_NOTFOUND, &|h| {
        h.recipient = [0; VMAIL_MAX_ID_LEN];
        h.recipient[..4].copy_from_slice(b"A/..");
    });
    check("recipient_empty", E_NOTFOUND, &|h| h.recipient = [0; VMAIL_MAX_ID_LEN]);
    // Wire-level length attacks.
    let rc = raw_send(ep, &env[..total], 0, total);
    if rc != E_INVAL {
        fail("claim_len_zero", rc);
    }
    let rc = raw_send(ep, &env[..total], (VMAIL_MAX_ENVELOPE_LEN + 1) as u32, VMAIL_MAX_ENVELOPE_LEN + 64);
    if rc != E_INVAL {
        fail("claim_len_over_max", rc);
    }
    let rc = raw_send(ep, &env[..VmailEnvelopeHeader::SIZE], total as u32, VmailEnvelopeHeader::SIZE);
    if rc == E_OK || rc > 0 {
        fail("claim_len_beyond_shm", rc);
    }
    let rc = raw_send(ep, &env[..8], VmailEnvelopeHeader::SIZE as u32, 8);
    if rc == E_OK || rc > 0 {
        fail("shm_smaller_than_header", rc);
    }
    print("[user:vmailfuzz] PASS targeted_malformed_headers\n");

    // ---- 8. Per-sender quota ----
    // Treaty HPKE opaque accepts (CRC-repaired mode flip) leave sender-owned rows; clear first.
    let _ = drain_inbox(ep);
    let mut sent = 0usize;
    let mut quota_hit = false;
    for seq in 0..(VMAIL_MAX_PER_SENDER + 4) {
        let tl = seal(&fz_key, 100 + seq as u32, b"fz_user", &mut env[..]);
        match vmail_send_envelope(ep, &env[..tl]) {
            Ok(_) => sent += 1,
            Err(E_NOSPC) => {
                quota_hit = true;
                break;
            }
            Err(e) => fail("quota_send", e),
        }
    }
    if !quota_hit || sent != VMAIL_MAX_PER_SENDER {
        fail("sender_quota", sent as i64);
    }
    if drain_inbox(ep) as usize != sent {
        fail("quota_drain", sent as i64);
    }
    print("[user:vmailfuzz] PASS per_sender_quota_enforced\n");

    // ---- 9. Cross-mailbox isolation sweep + undersized read buffers ----
    for id in 0..80u32 {
        let r = vmail_read_envelope(ep, id, unsafe { &mut *addr_of_mut!(RD) });
        if r.is_ok() {
            fail("read_foreign_message", id as i64);
        }
        let d = vmail_delete(ep, id);
        if d == E_OK {
            fail("delete_foreign_message", id as i64);
        }
    }
    let tl = seal(&fz_key, 900, b"fz_user", &mut env[..]);
    let mid = match vmail_send_envelope(ep, &env[..tl]) {
        Ok(id) => id,
        Err(e) => fail("send_for_small_buf", e),
    };
    // Output buffer smaller than the stored envelope must fail cleanly (no overflow, message intact).
    let mut small = [0u8; 8];
    if vmail_read_envelope(ep, mid, &mut small).is_ok() {
        fail("small_buffer_accepted", 0);
    }
    {
        let Some(cap) = make_ro_shm(8, |_| 0) else {
            fail("mk_small_shm", 0);
        };
        let mut d = [0u8; 48];
        d[0..4].copy_from_slice(&mid.to_le_bytes());
        d[4..8].copy_from_slice(&(VMAIL_MAX_ENVELOPE_LEN as u32).to_le_bytes()); // lie about capacity
        let rc = raw_call(ep, VMAIL_OP_READ_SHM, cap, 8, &d);
        let _ = cap_close(cap);
        if rc == E_OK {
            fail("lying_read_capacity_accepted", rc);
        }
    }
    if vmail_read_envelope(ep, mid, unsafe { &mut *addr_of_mut!(RD) }).is_err() {
        fail("read_after_failed_reads", 0);
    }
    if vmail_delete(ep, mid) != E_OK {
        fail("delete_own", 0);
    }
    if vmail_logout(ep) != E_OK {
        fail("logout", 0);
    }
    if vmail_list(ep, 0).err() != Some(E_PERM) {
        fail("list_after_logout", 0);
    }
    print("[user:vmailfuzz] PASS cross_mailbox_isolation_and_small_buffers\n");

    // ---- 10. V-FS private-namespace ACL path-variant sweep (unprivileged caller) ----
    let private_variants: [&str; 9] = [
        "/data/vmail",
        "/data/vmail/",
        "/data/vmail/boxes.bin",
        "/data/vmail//boxes.bin",
        "/data/vmail/../vmail/boxes.bin",
        "/data/vmail/./boxes.bin",
        "/data/vmail/m_0001.vml",
        "/data/vmail/m_9999.vml",
        "/data/vmail/\u{0}x",
    ];
    let mut nb = [0u8; 40];
    for p in private_variants.iter() {
        if vfs_open(vfs_ep, p).is_ok() {
            fail("acl_open_bypass", 0);
        }
        if vfs_create(vfs_ep, p) == E_OK {
            fail("acl_create_bypass", 0);
        }
        if vfs_mkdir(vfs_ep, p) == E_OK {
            fail("acl_mkdir_bypass", 0);
        }
        if vfs_unlink(vfs_ep, p) == E_OK {
            fail("acl_unlink_bypass", 0);
        }
        if vfs_listdir(vfs_ep, p, 0, &mut nb).is_ok() {
            print("[user:vmailfuzz] acl listdir leak on ");
            print(p);
            print("\n");
            fail("acl_listdir_bypass", 0);
        }
        let mut req = IpcMsg::from_bytes(VFS_OP_STAT, p.as_bytes());
        let mut rep = IpcMsg::empty();
        req.cap = CAP_NONE;
        if ipc_call(vfs_ep, &req, &mut rep) >= 0 && rep.tag == 0 {
            fail("acl_stat_bypass", 0);
        }
    }
    // The private directory must not even be listed from /data.
    let mut idx = 0u32;
    while let Ok((nlen, _, _)) = vfs_listdir(vfs_ep, "/data", idx, &mut nb) {
        if nlen >= 5 && &nb[..5] == b"vmail" {
            fail("acl_data_listing_leak", idx as i64);
        }
        idx += 1;
    }
    print("[user:vmailfuzz] PASS vfs_acl_path_variants requests=");
    print_u64(requests as u64);
    print("\n");

    // ---- 11. Final invariants: same service process, same global message/box counters ----
    let end = status_or_fail(ep, "status_final");
    if end.owner_pid != svc_pid
        || end.msg_count != base.msg_count
        || end.storage_ok != 1
        || end.network_online != 0
        || end.security_mode != VMAIL_MODE_LOCAL_SEALED
        || end.box_count > base.box_count + 1
    {
        fail("final_invariants", end.msg_count as i64);
    }
    let _ = cap_close(ep);
    let _ = cap_close(vfs_ep);
    print("[user:vmailfuzz] ALL_PASS\n");
    exit(0);
}
