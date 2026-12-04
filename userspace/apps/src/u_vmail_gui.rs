#![no_std]
#![no_main]

//! V-Mail Native Graphical Client (`u_vmail_gui`) — Genesis Day 0.2.0
//! Independent EL0 ARM64 ELF64 GUI application communicating with `"veltrix.wm"` (V-SHM surface)
//! and `"veltrix.vmail"` (blind encrypted storage + RFC 9180 HPKE E2EE).
//! Zero lowered cryptographic standards: uses full VMAIL_KDF_ROUNDS, CSPRNG fail-closed nonces,
//! and client-only AEAD/HPKE keys (server never sees plaintext or decryption keys).

extern crate alloc;

use core::cell::UnsafeCell;
use core::ptr::write_volatile;
use libveltrix::gfx::{purity, Canvas};
use libveltrix::heap::CoalescingHeap;
use libveltrix::vmail_crypto::{
    derive_account_secret, derive_auth_verifier, derive_seal_key, id_slice,
    open_local_envelope, seal_local_envelope, unwrap_hpke_secret, valid_mailbox_id,
    wrap_hpke_secret, VMAIL_KDF_ROUNDS,
};
use libveltrix::*;
use veltrix_federation_sdk::hpke::{HpkePublicKey32, HpkeSecretKey, NativeHpkeEndpoint};
use veltrix_federation_sdk::SdkError;

#[global_allocator]
static HEAP: CoalescingHeap<{ 64 * 1024 }> = CoalescingHeap::new();

const WIN_W: u32 = 620;
const WIN_H: u32 = 440;
const MAX_INBOX: usize = 8;

#[derive(Clone, Copy, PartialEq, Eq)]
enum FocusField {
    AuthUser,
    AuthPass,
    AuthPhrase,
    CompTo,
    CompSubj,
    CompBody,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ViewMode {
    Auth,
    Inbox,
    Compose,
}

#[derive(Clone, Copy)]
struct MailRow {
    id: u32,
    sender: [u8; VMAIL_MAX_ID_LEN],
    slen: usize,
    mode: u32,
    size: u32,
}

impl MailRow {
    const fn empty() -> Self {
        Self { id: 0, sender: [0; VMAIL_MAX_ID_LEN], slen: 0, mode: 0, size: 0 }
    }
    fn sender_str(&self) -> &str {
        core::str::from_utf8(&self.sender[..self.slen]).unwrap_or("?")
    }
}

struct VmailGuiState {
    vmail_ep: u32,
    view: ViewMode,
    focus: FocusField,

    // Auth inputs (kept cleanly in-memory; wiped on logout/exit)
    user_buf: [u8; 24],
    user_len: usize,
    pass_buf: [u8; 48],
    pass_len: usize,
    phrase_buf: [u8; 48],
    phrase_len: usize,

    logged_in: bool,
    hpke_ready: bool,
    hpke_sk: [u8; 32],
    hpke_pk: [u8; 32],

    // Inbox list & selected decrypted preview
    rows: [MailRow; MAX_INBOX],
    row_count: usize,
    sel_row: usize,
    open_id: u32,
    open_from: [u8; 32],
    open_from_len: usize,
    open_subj: [u8; 64],
    open_subj_len: usize,
    open_body: [u8; 256],
    open_body_len: usize,

    // Compose inputs
    to_buf: [u8; 24],
    to_len: usize,
    subj_buf: [u8; 48],
    subj_len: usize,
    body_buf: [u8; 160],
    body_len: usize,

    // Scratch envelope buffers
    env_buf: [u8; VMAIL_MAX_ENVELOPE_LEN],
    subj_scratch: [u8; VMAIL_MAX_SUBJECT_LEN],
    body_scratch: [u8; VMAIL_MAX_BODY_LEN],

    status: [u8; 72],
    status_len: usize,
    status_ok: bool,
    seq_ctr: u32,
    dirty: bool,
    running: bool,
}

impl VmailGuiState {
    const fn new() -> Self {
        Self {
            vmail_ep: 0,
            view: ViewMode::Auth,
            focus: FocusField::AuthUser,
            user_buf: [0; 24],
            user_len: 0,
            pass_buf: [0; 48],
            pass_len: 0,
            phrase_buf: [0; 48],
            phrase_len: 0,
            logged_in: false,
            hpke_ready: false,
            hpke_sk: [0; 32],
            hpke_pk: [0; 32],
            rows: [MailRow::empty(); MAX_INBOX],
            row_count: 0,
            sel_row: 0,
            open_id: 0,
            open_from: [0; 32],
            open_from_len: 0,
            open_subj: [0; 64],
            open_subj_len: 0,
            open_body: [0; 256],
            open_body_len: 0,
            to_buf: [0; 24],
            to_len: 0,
            subj_buf: [0; 48],
            subj_len: 0,
            body_buf: [0; 160],
            body_len: 0,
            env_buf: [0; VMAIL_MAX_ENVELOPE_LEN],
            subj_scratch: [0; VMAIL_MAX_SUBJECT_LEN],
            body_scratch: [0; VMAIL_MAX_BODY_LEN],
            status: [0; 72],
            status_len: 0,
            status_ok: true,
            seq_ctr: 1,
            dirty: true,
            running: true,
        }
    }

    fn set_status(&mut self, ok: bool, msg: &str) {
        let b = msg.as_bytes();
        let n = b.len().min(72);
        self.status[..n].copy_from_slice(&b[..n]);
        self.status_len = n;
        self.status_ok = ok;
        self.dirty = true;
    }

    fn wipe_secrets(&mut self) {
        for b in self.pass_buf.iter_mut() {
            unsafe { write_volatile(b, 0) };
        }
        self.pass_len = 0;
        for b in self.phrase_buf.iter_mut() {
            unsafe { write_volatile(b, 0) };
        }
        self.phrase_len = 0;
        for b in self.hpke_sk.iter_mut() {
            unsafe { write_volatile(b, 0) };
        }
        self.hpke_ready = false;
    }

    fn push_char(&mut self, ch: u8) {
        let (buf, len, max): (&mut [u8], &mut usize, usize) = match self.focus {
            FocusField::AuthUser => (&mut self.user_buf, &mut self.user_len, 24),
            FocusField::AuthPass => (&mut self.pass_buf, &mut self.pass_len, 48),
            FocusField::AuthPhrase => (&mut self.phrase_buf, &mut self.phrase_len, 48),
            FocusField::CompTo => (&mut self.to_buf, &mut self.to_len, 24),
            FocusField::CompSubj => (&mut self.subj_buf, &mut self.subj_len, 48),
            FocusField::CompBody => (&mut self.body_buf, &mut self.body_len, 160),
        };
        if ch == 0x08 || ch == 0x7f {
            if *len > 0 {
                *len -= 1;
                buf[*len] = 0;
                self.dirty = true;
            }
        } else if ch == b'\t' {
            self.focus = match self.focus {
                FocusField::AuthUser => FocusField::AuthPass,
                FocusField::AuthPass => FocusField::AuthPhrase,
                FocusField::AuthPhrase => FocusField::AuthUser,
                FocusField::CompTo => FocusField::CompSubj,
                FocusField::CompSubj => FocusField::CompBody,
                FocusField::CompBody => FocusField::CompTo,
            };
            self.dirty = true;
        } else if (0x20..=0x7e).contains(&ch) && *len < max {
            buf[*len] = ch;
            *len += 1;
            self.dirty = true;
        }
    }

    fn do_auth(&mut self, register_first: bool) {
        if self.vmail_ep == 0 {
            self.set_status(false, "veltrix.vmail service offline");
            return;
        }
        let user = &self.user_buf[..self.user_len];
        if !valid_mailbox_id(user) {
            self.set_status(false, "Invalid mailbox ID (use a-z 0-9 . _ -)");
            return;
        }
        if self.pass_len < 8 {
            self.set_status(false, "Password must be at least 8 characters");
            return;
        }
        let Ok(uname) = core::str::from_utf8(user) else {
            return;
        };
        let mut secret = derive_account_secret(&self.pass_buf[..self.pass_len], user, VMAIL_KDF_ROUNDS);
        if register_first {
            let verifier = derive_auth_verifier(&secret);
            let reg = vmail_register_box(self.vmail_ep, uname, &verifier);
            if reg != E_OK && reg != E_EXISTS {
                for b in secret.iter_mut() { unsafe { write_volatile(b, 0); } }
                self.set_status(false, "Mailbox registration failed");
                return;
            }
        }
        let rc = vmail_auth_box(self.vmail_ep, uname, &secret);
        for b in secret.iter_mut() { unsafe { write_volatile(b, 0); } }
        if rc != E_OK {
            self.set_status(false, "Authentication rejected by svc_vmail");
            return;
        }
        self.logged_in = true;
        // Restore wrapped HPKE secret if present; otherwise generate on register
        if let Ok(wrap) = vmail_get_sk_wrap(self.vmail_ep) {
            if let Ok(sk_raw) = unwrap_hpke_secret(&self.pass_buf[..self.pass_len], user, &wrap) {
                let sk = HpkeSecretKey(sk_raw);
                let pk = NativeHpkeEndpoint::public_from_secret(&sk);
                self.hpke_sk = sk_raw;
                self.hpke_pk = pk.0;
                self.hpke_ready = true;
                let _ = vmail_set_hpke_pk(self.vmail_ep, &pk.0);
            }
        }
        if !self.hpke_ready && register_first {
            self.do_keygen_quiet();
        }
        self.view = ViewMode::Inbox;
        self.refresh_inbox();
        self.set_status(true, "Logged in cleanly over native Nexus IPC");
    }

    fn do_keygen_quiet(&mut self) {
        if !self.logged_in || self.vmail_ep == 0 {
            return;
        }
        match NativeHpkeEndpoint::generate_keypair(vos_hpke_rng) {
            Ok((sk, pk)) => {
                self.hpke_sk = sk.0;
                self.hpke_pk = pk.0;
                self.hpke_ready = true;
                let _ = vmail_set_hpke_pk(self.vmail_ep, &pk.0);
                let mut nonce = [0u8; 16];
                if self.pass_len >= 8 && getrandom(&mut nonce) == 16 {
                    let user = &self.user_buf[..self.user_len];
                    let wrap = wrap_hpke_secret(&self.pass_buf[..self.pass_len], user, &sk.0, &nonce);
                    let _ = vmail_set_sk_wrap(self.vmail_ep, &wrap);
                }
                self.set_status(true, "RFC 9180 X25519 HPKE keypair published");
            }
            Err(_) => {
                self.set_status(false, "CSPRNG unavailable; HPKE keygen blocked (fail-closed)");
            }
        }
    }

    fn refresh_inbox(&mut self) {
        self.row_count = 0;
        self.open_id = 0;
        self.open_body_len = 0;
        self.open_subj_len = 0;
        if !self.logged_in || self.vmail_ep == 0 {
            return;
        }
        let mut idx = 0u32;
        while self.row_count < MAX_INBOX {
            match vmail_list_ex(self.vmail_ep, idx) {
                Ok((id, _ts, size, mode, _flags, sender)) => {
                    let mut row = MailRow::empty();
                    row.id = id;
                    row.size = size;
                    row.mode = mode;
                    let sid = id_slice(&sender);
                    let n = sid.len().min(VMAIL_MAX_ID_LEN);
                    row.sender[..n].copy_from_slice(&sid[..n]);
                    row.slen = n;
                    self.rows[self.row_count] = row;
                    self.row_count += 1;
                    idx += 1;
                }
                Err(_) => break,
            }
        }
        if self.row_count > 0 {
            self.sel_row = self.sel_row.min(self.row_count - 1);
            self.open_selected_msg();
        }
        self.dirty = true;
    }

    fn open_selected_msg(&mut self) {
        self.open_id = 0;
        self.open_subj_len = 0;
        self.open_body_len = 0;
        if self.sel_row >= self.row_count || self.vmail_ep == 0 {
            return;
        }
        let mid = self.rows[self.sel_row].id;
        let Ok(got) = vmail_read_envelope(self.vmail_ep, mid, &mut self.env_buf[..]) else {
            self.set_status(false, "Failed to read sealed envelope");
            return;
        };
        if got < VmailEnvelopeHeader::SIZE {
            return;
        }
        let mut hdr = VmailEnvelopeHeader::empty();
        unsafe {
            core::ptr::copy_nonoverlapping(
                self.env_buf.as_ptr(),
                (&mut hdr as *mut VmailEnvelopeHeader) as *mut u8,
                VmailEnvelopeHeader::SIZE,
            );
        }
        let fslice = id_slice(&hdr.sender);
        let fl = fslice.len().min(32);
        self.open_from[..fl].copy_from_slice(&fslice[..fl]);
        self.open_from_len = fl;
        self.open_id = mid;

        if hdr.security_mode == VMAIL_MODE_TREATY_HPKE_MLS {
            if !self.hpke_ready {
                self.set_status(false, "HPKE key locked; login or generate keypair");
                return;
            }
            let sk = HpkeSecretKey(self.hpke_sk);
            match NativeHpkeEndpoint::open_vmail_envelope(
                &sk,
                &self.env_buf[..got],
                &mut self.subj_scratch[..],
                &mut self.body_scratch[..],
            ) {
                Ok((_h, sl, bl)) => {
                    let sn = sl.min(64);
                    let bn = bl.min(256);
                    self.open_subj[..sn].copy_from_slice(&self.subj_scratch[..sn]);
                    self.open_subj_len = sn;
                    self.open_body[..bn].copy_from_slice(&self.body_scratch[..bn]);
                    self.open_body_len = bn;
                    self.set_status(true, "Opened RFC 9180 HPKE envelope");
                }
                Err(_) => self.set_status(false, "HPKE decrypt failed (wrong key or tampered)"),
            }
        } else {
            let phrase = if self.phrase_len > 0 {
                &self.phrase_buf[..self.phrase_len]
            } else {
                &self.pass_buf[..self.pass_len]
            };
            let mut key = derive_seal_key(
                phrase,
                id_slice(&hdr.sender),
                id_slice(&hdr.recipient),
                VMAIL_KDF_ROUNDS,
            );
            let res = open_local_envelope(
                &key,
                &self.env_buf[..got],
                &mut self.subj_scratch[..],
                &mut self.body_scratch[..],
            );
            for b in key.iter_mut() { unsafe { write_volatile(b, 0); } }
            match res {
                Ok((_h, sl, bl)) => {
                    let sn = sl.min(64);
                    let bn = bl.min(256);
                    self.open_subj[..sn].copy_from_slice(&self.subj_scratch[..sn]);
                    self.open_subj_len = sn;
                    self.open_body[..bn].copy_from_slice(&self.body_scratch[..bn]);
                    self.open_body_len = bn;
                    self.set_status(true, "Decrypted LOCAL_SEALED envelope");
                }
                Err(_) => self.set_status(false, "Cannot decrypt: set matching shared passphrase"),
            }
        }
    }

    fn delete_selected_msg(&mut self) {
        if self.open_id == 0 || self.vmail_ep == 0 {
            return;
        }
        if vmail_delete(self.vmail_ep, self.open_id) == E_OK {
            self.set_status(true, "Message deleted from /data/vmail");
            self.refresh_inbox();
        } else {
            self.set_status(false, "Delete failed");
        }
    }

    fn send_message(&mut self, use_hpke: bool) {
        if !self.logged_in || self.vmail_ep == 0 {
            return;
        }
        let me = &self.user_buf[..self.user_len];
        let to = &self.to_buf[..self.to_len];
        if !valid_mailbox_id(to) || self.subj_len == 0 || self.body_len == 0 {
            self.set_status(false, "Enter valid To, Subject, and Body");
            return;
        }
        let subj = &self.subj_buf[..self.subj_len];
        let body = &self.body_buf[..self.body_len];
        let total = if use_hpke {
            let Ok(to_str) = core::str::from_utf8(to) else { return; };
            let Ok(pk_raw) = vmail_get_hpke_pk(self.vmail_ep, to_str) else {
                self.set_status(false, "Recipient has no published HPKE public key");
                return;
            };
            let rpk = HpkePublicKey32(pk_raw);
            match NativeHpkeEndpoint::seal_vmail_envelope(
                vos_hpke_rng,
                &rpk,
                me,
                to,
                subj,
                body,
                VMAIL_FLAG_SEALED | VMAIL_FLAG_OFFLINE_LOCAL,
                &mut self.env_buf[..],
            ) {
                Ok(n) => n,
                Err(_) => {
                    self.set_status(false, "HPKE seal failed");
                    return;
                }
            }
        } else {
            let mut nonce = [0u8; 16];
            if getrandom(&mut nonce) != 16 {
                self.set_status(false, "CSPRNG unavailable (fail-closed)");
                return;
            }
            let phrase = if self.phrase_len > 0 {
                &self.phrase_buf[..self.phrase_len]
            } else {
                &self.pass_buf[..self.pass_len]
            };
            let mut key = derive_seal_key(phrase, me, to, VMAIL_KDF_ROUNDS);
            let res = seal_local_envelope(&key, &nonce, me, to, subj, body, &mut self.env_buf[..]);
            for b in key.iter_mut() { unsafe { write_volatile(b, 0); } }
            match res {
                Ok(n) => n,
                Err(_) => {
                    self.set_status(false, "Local seal failed");
                    return;
                }
            }
        };

        match vmail_send_envelope(self.vmail_ep, &self.env_buf[..total]) {
            Ok(_) => {
                self.seq_ctr += 1;
                self.subj_len = 0;
                self.body_len = 0;
                self.view = ViewMode::Inbox;
                self.refresh_inbox();
                self.set_status(true, if use_hpke { "Sent RFC 9180 HPKE message!" } else { "Sent LOCAL_SEALED message!" });
            }
            Err(_) => self.set_status(false, "vmail_send_envelope failed"),
        }
    }

    fn handle_click(&mut self, x: i32, y: i32) {
        match self.view {
            ViewMode::Auth => {
                if y >= 114 && y <= 146 && x >= 150 && x <= 570 {
                    self.focus = FocusField::AuthUser;
                } else if y >= 164 && y <= 196 && x >= 150 && x <= 570 {
                    self.focus = FocusField::AuthPass;
                } else if y >= 214 && y <= 246 && x >= 150 && x <= 570 {
                    self.focus = FocusField::AuthPhrase;
                } else if y >= 274 && y <= 312 {
                    if x >= 40 && x <= 230 {
                        self.do_auth(true);
                    } else if x >= 248 && x <= 398 {
                        self.do_auth(false);
                    } else if x >= 416 && x <= 570 {
                        self.running = false;
                    }
                }
                self.dirty = true;
            }
            ViewMode::Inbox => {
                if y >= 14 && y <= 44 {
                    if x >= 190 && x <= 278 {
                        self.refresh_inbox();
                    } else if x >= 286 && x <= 376 {
                        self.view = ViewMode::Compose;
                        self.focus = FocusField::CompTo;
                    } else if x >= 384 && x <= 466 {
                        self.do_keygen_quiet();
                    } else if x >= 474 && x <= 544 {
                        let _ = vmail_logout(self.vmail_ep);
                        self.logged_in = false;
                        self.wipe_secrets();
                        self.view = ViewMode::Auth;
                        self.focus = FocusField::AuthUser;
                        self.set_status(true, "Logged out");
                    } else if x >= 552 && x <= 608 {
                        self.running = false;
                    }
                    self.dirty = true;
                    return;
                }
                // Left inbox rows (x=14..228, y=62..370)
                if x >= 14 && x <= 228 && y >= 62 && y <= 360 {
                    let row = ((y - 62) / 34) as usize;
                    if row < self.row_count {
                        self.sel_row = row;
                        self.open_selected_msg();
                        self.dirty = true;
                    }
                }
                // Delete button
                if x >= 496 && x <= 596 && y >= 344 && y <= 372 && self.open_id > 0 {
                    self.delete_selected_msg();
                }
            }
            ViewMode::Compose => {
                if y >= 14 && y <= 44 {
                    if x >= 380 && x <= 488 {
                        self.view = ViewMode::Inbox;
                    } else if x >= 500 && x <= 604 {
                        self.running = false;
                    }
                    self.dirty = true;
                    return;
                }
                if y >= 76 && y <= 108 && x >= 120 && x <= 586 {
                    self.focus = FocusField::CompTo;
                } else if y >= 124 && y <= 156 && x >= 120 && x <= 586 {
                    self.focus = FocusField::CompSubj;
                } else if y >= 174 && y <= 294 && x >= 120 && x <= 586 {
                    self.focus = FocusField::CompBody;
                } else if y >= 316 && y <= 354 {
                    if x >= 120 && x <= 316 {
                        self.send_message(true);
                    } else if x >= 332 && x <= 528 {
                        self.send_message(false);
                    }
                }
                self.dirty = true;
            }
        }
    }

    fn render(&self, win: &mut WmWindow) {
        let fmt = win.pixel_format;
        let mut c = Canvas::new(win.pixels_mut(), WIN_W, WIN_H, WIN_W, fmt);
        c.fill_rect(0, 0, WIN_W as i32, WIN_H as i32, purity::BG2);

        match self.view {
            ViewMode::Auth => {
                c.fill_card(20, 16, 580, 366, purity::SURFACE, purity::BORDER);
                c.draw_str(38, 34, "V-MAIL NATIVE CRYPTO CLIENT", purity::ACCENT, 1);
                c.draw_str(440, 34, "[native-live]", purity::OK, 1);
                c.draw_str(38, 60, "Blind storage + RFC 9180 HPKE E2EE + KDF Auth", purity::MUTED, 1);

                self.draw_input(&mut c, 150, 114, 420, "Mailbox ID:", &self.user_buf[..self.user_len], false, self.focus == FocusField::AuthUser);
                self.draw_input(&mut c, 150, 164, 420, "Password:", &self.pass_buf[..self.pass_len], true, self.focus == FocusField::AuthPass);
                self.draw_input(&mut c, 150, 214, 420, "Passphrase:", &self.phrase_buf[..self.phrase_len], true, self.focus == FocusField::AuthPhrase);

                c.draw_button(40, 274, 190, 38, "Register + Login", purity::SURFACE2, purity::OK, purity::OK);
                c.draw_button(248, 274, 150, 38, "Login", purity::SURFACE2, purity::ACCENT, purity::FG);
                c.draw_button(416, 274, 154, 38, "Exit App", purity::SURFACE2, purity::BAD, purity::BAD);
                c.draw_str(40, 336, "Defaults blank: click a box and type with keyboard.", purity::MUTED, 1);
            }
            ViewMode::Inbox => {
                c.fill_rect(0, 0, WIN_W as i32, 52, purity::SURFACE);
                c.fill_rect(0, 51, WIN_W as i32, 1, purity::BORDER);
                let user = core::str::from_utf8(&self.user_buf[..self.user_len]).unwrap_or("?");
                c.draw_str(14, 18, user, purity::ACCENT, 1);
                c.draw_str(120, 18, if self.hpke_ready { "HPKE" } else { "SEAL" }, purity::OK, 1);
                c.draw_button(190, 14, 88, 30, "Refresh", purity::SURFACE2, purity::BORDER, purity::FG);
                c.draw_button(286, 14, 90, 30, "Compose", purity::SURFACE2, purity::ACCENT, purity::ACCENT);
                c.draw_button(384, 14, 82, 30, "Keygen", purity::SURFACE2, purity::ACCENT2, purity::FG);
                c.draw_button(474, 14, 70, 30, "Logout", purity::SURFACE2, purity::WARN, purity::WARN);
                c.draw_button(552, 14, 56, 30, "Quit", purity::SURFACE2, purity::BAD, purity::BAD);

                // Left list
                c.fill_card(12, 58, 218, 326, purity::BG, purity::BORDER);
                if self.row_count == 0 {
                    c.draw_str(26, 80, "(Inbox empty)", purity::MUTED, 1);
                }
                for i in 0..self.row_count {
                    let ry = 64 + (i as i32) * 34;
                    if i == self.sel_row {
                        c.fill_rect(14, ry, 214, 30, purity::SURFACE2);
                    }
                    c.draw_u64(20, ry + 6, self.rows[i].id as u64, purity::MUTED);
                    c.draw_str_clipped(52, ry + 6, 174, self.rows[i].sender_str(), purity::FG);
                    let m = if self.rows[i].mode == VMAIL_MODE_TREATY_HPKE_MLS { "HPKE" } else { "SEAL" };
                    c.draw_str(182, ry + 6, m, purity::ACCENT, 1);
                }

                // Right reader
                c.fill_card(240, 58, 368, 326, purity::SURFACE, purity::BORDER);
                if self.open_id > 0 {
                    c.draw_str(256, 72, "From:", purity::MUTED, 1);
                    c.draw_bytes(308, 72, &self.open_from[..self.open_from_len], purity::ACCENT, 1);
                    c.draw_str(256, 96, "Subj:", purity::MUTED, 1);
                    c.draw_bytes(308, 96, &self.open_subj[..self.open_subj_len.min(34)], purity::FG, 1);
                    c.fill_rect(252, 120, 344, 1, purity::BORDER);
                    let bslice = &self.open_body[..self.open_body_len];
                    let mut pos = 0usize;
                    let mut row = 0i32;
                    while pos < bslice.len() && row < 10 {
                        let end = bslice[pos..].iter().position(|&b| b == b'\n').map(|p| pos + p).unwrap_or(bslice.len());
                        let take = end.min(pos + 40);
                        c.draw_bytes(256, 132 + row * 19, &bslice[pos..take], purity::FG, 1);
                        pos = if take < end { take } else { end + 1 };
                        row += 1;
                    }
                    c.draw_button(496, 344, 100, 28, "Delete", purity::SURFACE2, purity::BAD, purity::BAD);
                } else {
                    c.draw_str(260, 120, "Click Compose to send an encrypted", purity::MUTED, 1);
                    c.draw_str(260, 142, "message, or select a mail on left.", purity::MUTED, 1);
                }
            }
            ViewMode::Compose => {
                c.fill_rect(0, 0, WIN_W as i32, 52, purity::SURFACE);
                c.fill_rect(0, 51, WIN_W as i32, 1, purity::BORDER);
                c.draw_str(16, 18, "COMPOSE ENCRYPTED MAIL", purity::ACCENT, 1);
                c.draw_button(380, 14, 108, 30, "Back Inbox", purity::SURFACE2, purity::BORDER, purity::FG);
                c.draw_button(500, 14, 104, 30, "Quit", purity::SURFACE2, purity::BAD, purity::BAD);

                self.draw_input(&mut c, 120, 76, 466, "To:", &self.to_buf[..self.to_len], false, self.focus == FocusField::CompTo);
                self.draw_input(&mut c, 120, 124, 466, "Subject:", &self.subj_buf[..self.subj_len], false, self.focus == FocusField::CompSubj);
                c.draw_str(28, 182, "Body:", purity::MUTED, 1);
                c.fill_card(120, 174, 466, 120, purity::BG, if self.focus == FocusField::CompBody { purity::ACCENT } else { purity::BORDER });
                let mut pos = 0usize;
                let mut r = 0i32;
                let b = &self.body_buf[..self.body_len];
                while pos < b.len() && r < 5 {
                    let take = (b.len() - pos).min(52);
                    c.draw_bytes(130, 184 + r * 20, &b[pos..pos + take], purity::FG, 1);
                    pos += take;
                    r += 1;
                }
                c.draw_button(120, 316, 196, 38, "Send HPKE E2EE", purity::SURFACE2, purity::OK, purity::OK);
                c.draw_button(332, 316, 196, 38, "Send Local Sealed", purity::SURFACE2, purity::ACCENT, purity::FG);
            }
        }

        // Bottom live status bar
        c.fill_rect(0, (WIN_H - 34) as i32, WIN_W as i32, 34, purity::BG);
        c.fill_rect(0, (WIN_H - 34) as i32, WIN_W as i32, 1, purity::BORDER);
        let st = core::str::from_utf8(&self.status[..self.status_len]).unwrap_or("Ready");
        c.draw_str_clipped(14, (WIN_H - 25) as i32, (WIN_W - 14) as i32, st, if self.status_ok { purity::OK } else { purity::BAD });
        let _ = win.present();
    }

    fn draw_input(&self, c: &mut Canvas<'_>, x: i32, y: i32, w: i32, label: &str, data: &[u8], mask: bool, focused: bool) {
        c.draw_str(32, y + 8, label, purity::MUTED, 1);
        c.fill_card(x, y, w, 32, purity::BG, if focused { purity::ACCENT } else { purity::BORDER });
        if mask {
            let mut stars = [b'*'; 48];
            let n = data.len().min(48);
            c.draw_bytes(x + 10, y + 8, &stars[..n], purity::FG, 1);
            let _ = &mut stars;
        } else {
            let n = data.len().min(48);
            c.draw_bytes(x + 10, y + 8, &data[..n], purity::FG, 1);
        }
    }
}

fn vos_hpke_rng(out: &mut [u8]) -> Result<(), SdkError> {
    let mut off = 0usize;
    while off < out.len() {
        let take = (out.len() - off).min(64);
        let got = getrandom(&mut out[off..off + take]);
        if got <= 0 {
            return Err(SdkError::EntropyUnavailable);
        }
        off += got as usize;
    }
    Ok(())
}

struct SyncState(UnsafeCell<VmailGuiState>);
unsafe impl Sync for SyncState {}
static ST: SyncState = SyncState(UnsafeCell::new(VmailGuiState::new()));

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let mut win = match WmWindow::create("V-Mail [native-live]", WIN_W, WIN_H) {
        Ok(w) => w,
        Err(_) => exit(1),
    };
    let st = unsafe { &mut *ST.0.get() };
    st.vmail_ep = wait_for_service("veltrix.vmail", 2000).unwrap_or(0);
    st.set_status(st.vmail_ep != 0, if st.vmail_ep != 0 {
        "Connected to veltrix.vmail (RFC 9180 HPKE + sealed store ready)"
    } else {
        "veltrix.vmail service unavailable"
    });

    while st.running {
        while let Some((kind, a, b, _c, _d)) = win.poll_event() {
            match kind {
                WM_EVT_CLOSE_REQ => st.running = false,
                WM_EVT_MOUSE_DOWN => st.handle_click(a, b),
                WM_EVT_KEY => {
                    if b == 1 && a > 0 {
                        st.push_char(a as u8);
                    }
                }
                _ => {}
            }
        }
        if st.dirty {
            st.render(&mut win);
            st.dirty = false;
        }
        sleep_ms(16);
    }

    st.wipe_secrets();
    if st.vmail_ep != 0 {
        let _ = cap_close(st.vmail_ep);
    }
    win.close();
    exit(0)
}
