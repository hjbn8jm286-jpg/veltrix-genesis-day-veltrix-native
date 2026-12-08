#![no_std]
#![no_main]

//! V-Mail Native Graphical Client (`u_vmail_gui`) — Horizon 0.3.0
//! Public Mail Domain (`aurum://` private letters strictly isolated).
//! Uses `NativeWindow` + `libveltrix::ui` (`ThemeTokens`, shared `VfnFont`, Pinyin IME,
//! `TextField`, `FilePicker`, `draw_tab_bar`, clipboard, resize, heartbeat)
//! + `"veltrix.vmail"` (RFC 9180 HPKE E2EE + KDF Auth + Folders + Search + Contacts + Devices).
//! Group MLS remains unimplemented and is marked honestly (`E_NOSYS`).

extern crate alloc;

mod vmail_attachment;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ptr::write_volatile;
use libveltrix::font::{draw_text_utf8, draw_u64_utf8};
use libveltrix::heap::CoalescingHeap;
use libveltrix::ui::{
    draw_badge, draw_button, draw_icon, draw_ime_popup, draw_tab_bar, FilePicker, NativeWindow,
    Rect, TextField, UiIcon,
};
use libveltrix::vmail_crypto::{
    compute_envelope_crc32, derive_account_secret, derive_auth_verifier, derive_seal_key, id_slice,
    open_local_envelope, seal_local_envelope_with_flags, unwrap_hpke_secret, valid_mailbox_id,
    wrap_hpke_secret, VMAIL_KDF_ROUNDS,
};
use libveltrix::*;
use veltrix_federation_sdk::hpke::{HpkePublicKey32, HpkeSecretKey, NativeHpkeEndpoint};
use veltrix_federation_sdk::SdkError;

#[global_allocator]
static HEAP: CoalescingHeap<{ 96 * 1024 }> = CoalescingHeap::new();

const MAX_INBOX: usize = 16;
const COMPOSE_BODY_LEN: usize = 512;
const ATTACHMENT_LIMIT: usize = vmail_attachment::capacity(VMAIL_MAX_BODY_LEN, 0, 1);

#[derive(Clone, Copy, PartialEq, Eq)]
enum FocusField {
    AuthUser,
    AuthPass,
    AuthPhrase,
    SearchQuery,
    CompTo,
    CompSubj,
    CompBody,
    ContactAlias,
    ContactFp,
    DeviceId,
    DeviceLabel,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ViewMode {
    Auth,
    Mail,
    Compose,
    Contacts,
    Devices,
    Peer,
}

#[derive(Clone, Copy)]
struct MailRow {
    id: u32,
    sender: [u8; VMAIL_MAX_ID_LEN],
    slen: usize,
    mode: u32,
    flags: u32,
    unread: bool,
    conversation_id: u32,
}

impl MailRow {
    const fn empty() -> Self {
        Self { id: 0, sender: [0; VMAIL_MAX_ID_LEN], slen: 0, mode: 0, flags: 0, unread: false, conversation_id: 0 }
    }
    fn sender_str(&self) -> &str {
        core::str::from_utf8(&self.sender[..self.slen]).unwrap_or("?")
    }
}

struct VmailGuiState {
    vmail_ep: u32,
    vfs_ep: u32,
    view: ViewMode,
    folder: u32,
    focus: FocusField,

    user_field: TextField<24>,
    pass_field: TextField<48>,
    phrase_field: TextField<48>,

    logged_in: bool,
    hpke_ready: bool,
    hpke_sk: [u8; 32],
    hpke_pk: [u8; 32],

    search_field: TextField<32>,
    rows: [MailRow; MAX_INBOX],
    row_count: usize,
    sel_row: usize,
    open_id: u32,
    open_flags: u32,
    open_nonce: [u8; 16],
    open_to: [u8; VMAIL_MAX_ID_LEN],
    open_decrypted: bool,
    editing_draft: Option<(u32, [u8; 16])>,
    open_from: [u8; 32],
    open_from_len: usize,
    open_subj: [u8; 64],
    open_subj_len: usize,
    open_body: [u8; VMAIL_MAX_BODY_LEN],
    open_body_len: usize,
    open_conversation_id: u32,

    to_field: TextField<24>,
    subj_field: TextField<64>,
    body_field: TextField<COMPOSE_BODY_LEN>,
    compose_conversation_id: u32,
    att_name: [u8; 32],
    att_name_len: usize,
    att_data: [u8; ATTACHMENT_LIMIT],
    att_data_len: usize,
    picker: FilePicker,

    contact_alias: TextField<24>,
    contact_fp: TextField<20>,
    contact_lines: Vec<String>,
    dev_id: TextField<16>,
    dev_label: TextField<24>,
    device_lines: Vec<String>,

    peer_stats: VmailPeerStats,
    svc_status: VmailStatus,

    env_buf: [u8; VMAIL_MAX_ENVELOPE_LEN],
    subj_scratch: [u8; VMAIL_MAX_SUBJECT_LEN],
    body_scratch: [u8; VMAIL_MAX_BODY_LEN],

    status: [u8; 88],
    status_len: usize,
    status_ok: bool,
    dirty: bool,
}

impl VmailGuiState {
    const fn new() -> Self {
        Self {
            vmail_ep: 0,
            vfs_ep: 0,
            view: ViewMode::Auth,
            folder: VMAIL_FOLDER_INBOX,
            focus: FocusField::AuthUser,
            user_field: TextField::new(false, false),
            pass_field: TextField::new(true, false),
            phrase_field: TextField::new(true, false),
            logged_in: false,
            hpke_ready: false,
            hpke_sk: [0; 32],
            hpke_pk: [0; 32],
            search_field: TextField::new(false, false),
            rows: [MailRow::empty(); MAX_INBOX],
            row_count: 0,
            sel_row: 0,
            open_id: 0,
            open_flags: 0,
            open_nonce: [0; 16],
            open_to: [0; VMAIL_MAX_ID_LEN],
            open_decrypted: false,
            editing_draft: None,
            open_from: [0; 32],
            open_from_len: 0,
            open_subj: [0; 64],
            open_subj_len: 0,
            open_body: [0; VMAIL_MAX_BODY_LEN],
            open_body_len: 0,
            open_conversation_id: 0,
            to_field: TextField::new(false, false),
            subj_field: TextField::new(false, false),
            body_field: TextField::new(false, true),
            compose_conversation_id: 0,
            att_name: [0; 32],
            att_name_len: 0,
            att_data: [0; ATTACHMENT_LIMIT],
            att_data_len: 0,
            picker: FilePicker::new(),
            contact_alias: TextField::new(false, false),
            contact_fp: TextField::new(false, false),
            contact_lines: Vec::new(),
            dev_id: TextField::new(false, false),
            dev_label: TextField::new(false, false),
            device_lines: Vec::new(),
            peer_stats: VmailPeerStats::empty(),
            svc_status: VmailStatus::empty(),
            env_buf: [0; VMAIL_MAX_ENVELOPE_LEN],
            subj_scratch: [0; VMAIL_MAX_SUBJECT_LEN],
            body_scratch: [0; VMAIL_MAX_BODY_LEN],
            status: [0; 88],
            status_len: 0,
            status_ok: true,
            dirty: true,
        }
    }

    fn set_status(&mut self, ok: bool, msg: &str) {
        let b = msg.as_bytes();
        let n = b.len().min(88);
        self.status[..n].copy_from_slice(&b[..n]);
        self.status_len = n;
        self.status_ok = ok;
        self.dirty = true;
    }

    fn wipe_secrets(&mut self) {
        for b in self.pass_field.buf.iter_mut() {
            unsafe { write_volatile(b, 0) };
        }
        self.pass_field.clear();
        for b in self.phrase_field.buf.iter_mut() {
            unsafe { write_volatile(b, 0) };
        }
        self.phrase_field.clear();
        for b in self.hpke_sk.iter_mut() {
            unsafe { write_volatile(b, 0) };
        }
        self.hpke_ready = false;
        self.clear_compose();
    }

    fn do_auth(&mut self, register_first: bool) {
        if self.vmail_ep == 0 {
            self.set_status(false, "veltrix.vmail service offline");
            return;
        }
        let user = &self.user_field.buf[..self.user_field.len];
        if !valid_mailbox_id(user) {
            self.set_status(false, "Invalid mailbox ID (Public domain rejects aurum://)");
            return;
        }
        if self.pass_field.len < 8 {
            self.set_status(false, "Password must be at least 8 characters");
            return;
        }
        let Ok(uname) = core::str::from_utf8(user) else {
            return;
        };
        let pass = &self.pass_field.buf[..self.pass_field.len];
        let mut secret = derive_account_secret(pass, user, VMAIL_KDF_ROUNDS);
        if register_first {
            let verifier = derive_auth_verifier(&secret);
            let reg = vmail_register_box(self.vmail_ep, uname, &verifier);
            if reg != E_OK && reg != E_EXISTS {
                for b in secret.iter_mut() { unsafe { write_volatile(b, 0) }; }
                self.set_status(false, "Mailbox registration rejected (check ID / AURUM isolation)");
                return;
            }
        }
        let rc = vmail_auth_box(self.vmail_ep, uname, &secret);
        for b in secret.iter_mut() { unsafe { write_volatile(b, 0) }; }
        if rc != E_OK {
            self.set_status(false, "Authentication rejected by svc_vmail");
            return;
        }
        self.logged_in = true;
        if let Ok(wrap) = vmail_get_sk_wrap(self.vmail_ep) {
            if let Ok(sk_raw) = unwrap_hpke_secret(pass, user, &wrap) {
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
        self.view = ViewMode::Mail;
        self.folder = VMAIL_FOLDER_INBOX;
        self.refresh_mail();
        self.set_status(true, "Logged in cleanly over native Nexus IPC (Public V-Mail)");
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
                if self.pass_field.len >= 8 && getrandom(&mut nonce) == 16 {
                    let user = &self.user_field.buf[..self.user_field.len];
                    let pass = &self.pass_field.buf[..self.pass_field.len];
                    let wrap = wrap_hpke_secret(pass, user, &sk.0, &nonce);
                    let _ = vmail_set_sk_wrap(self.vmail_ep, &wrap);
                }
                self.set_status(true, "RFC 9180 X25519 HPKE keypair published");
            }
            Err(_) => {
                self.set_status(false, "CSPRNG unavailable; HPKE keygen blocked (fail-closed)");
            }
        }
    }

    fn refresh_mail(&mut self) {
        self.row_count = 0;
        self.open_decrypted = false;
        self.open_id = 0;
        self.open_flags = 0;
        self.open_body_len = 0;
        self.open_subj_len = 0;
        if !self.logged_in || self.vmail_ep == 0 {
            return;
        }
        let q = self.search_field.as_str().trim();
        let req = format!("{}|{}", self.folder, q);
        let mut out = [0u8; 1536];
        if let Ok(n) = vmail_search(self.vmail_ep, req.as_bytes(), &mut out) {
            if let Ok(txt) = core::str::from_utf8(&out[..n]) {
                for line in txt.lines() {
                    if self.row_count >= MAX_INBOX {
                        break;
                    }
                    let mut it = line.split('|');
                    let Some(id_s) = it.next() else { continue; };
                    let Ok(id) = id_s.parse::<u32>() else { continue; };
                    let sender_s = it.next().unwrap_or("?");
                    let att_s = it.next().unwrap_or("-");
                    let read_s = it.next().unwrap_or("U");
                    let conv_s = it.next().unwrap_or("0");
                    let mut row = MailRow::empty();
                    row.id = id;
                    let sb = sender_s.as_bytes();
                    let sn = sb.len().min(VMAIL_MAX_ID_LEN);
                    row.sender[..sn].copy_from_slice(&sb[..sn]);
                    row.slen = sn;
                    row.mode = VMAIL_MODE_TREATY_HPKE_MLS;
                    if att_s == "A" {
                        row.flags |= VMAIL_FLAG_HAS_ATTACHMENT;
                    }
                    row.unread = read_s != "R";
                    row.conversation_id = conv_s.parse::<u32>().unwrap_or(id);
                    self.rows[self.row_count] = row;
                    self.row_count += 1;
                }
            }
        }
        if self.row_count > 0 {
            self.sel_row = self.sel_row.min(self.row_count - 1);
            self.open_selected_msg();
        }
        self.dirty = true;
    }

    fn refresh_contacts(&mut self) {
        self.contact_lines.clear();
        if !self.logged_in || self.vmail_ep == 0 {
            return;
        }
        let mut out = [0u8; 1536];
        if let Ok(n) = vmail_contacts(self.vmail_ep, b"list", &mut out) {
            if let Ok(txt) = core::str::from_utf8(&out[..n]) {
                for line in txt.lines() {
                    self.contact_lines.push(String::from(line));
                }
            }
        }
        self.dirty = true;
    }

    fn refresh_devices(&mut self) {
        self.device_lines.clear();
        if !self.logged_in || self.vmail_ep == 0 {
            return;
        }
        let mut out = [0u8; 1536];
        if let Ok(n) = vmail_devices(self.vmail_ep, b"list", &mut out) {
            if let Ok(txt) = core::str::from_utf8(&out[..n]) {
                for line in txt.lines() {
                    self.device_lines.push(String::from(line));
                }
            }
        }
        self.dirty = true;
    }

    fn refresh_peer_status(&mut self) {
        if self.vmail_ep == 0 {
            return;
        }
        if let Ok(st) = vmail_status(self.vmail_ep) {
            self.svc_status = st;
        }
        if let Ok(ps) = vmail_peer_outbox_stat(self.vmail_ep) {
            self.peer_stats = ps;
        }
        self.dirty = true;
    }

    fn open_selected_msg(&mut self) {
        self.open_decrypted = false;
        self.open_id = 0;
        self.open_flags = 0;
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
        self.open_flags = hdr.flags;
        self.open_conversation_id = if hdr.conversation_id == 0 { mid } else { hdr.conversation_id };
        self.open_nonce = hdr.nonce;
        self.open_to = hdr.recipient;
        self.rows[self.sel_row].mode = hdr.security_mode;
        // Optimistic UI: recipient open marks read on server; reflect locally.
        self.rows[self.sel_row].unread = false;
        self.open_flags |= VMAIL_FLAG_READ;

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
                    self.open_decrypted = true;
                    let sn = sl.min(64);
                    let bn = bl.min(self.open_body.len());
                    self.open_subj[..sn].copy_from_slice(&self.subj_scratch[..sn]);
                    self.open_subj_len = sn;
                    self.open_body[..bn].copy_from_slice(&self.body_scratch[..bn]);
                    self.open_body_len = bn;
                    self.set_status(true, "Opened RFC 9180 HPKE envelope");
                }
                Err(_) if self.folder == VMAIL_FOLDER_DRAFTS && id_slice(&hdr.recipient) != self.user_field.as_str().as_bytes() => {
                    self.set_status(false, "Legacy draft sealed to recipient key; original preserved");
                }
                Err(_) => self.set_status(false, "HPKE decrypt failed (wrong key or tampered)"),
            }
        } else {
            let phrase = if self.phrase_field.len > 0 {
                &self.phrase_field.buf[..self.phrase_field.len]
            } else {
                &self.pass_field.buf[..self.pass_field.len]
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
                    self.open_decrypted = true;
                    let sn = sl.min(64);
                    let bn = bl.min(self.open_body.len());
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

    fn resume_selected_draft(&mut self) {
        if !self.open_decrypted || self.open_id == 0 || self.folder != VMAIL_FOLDER_DRAFTS {
            self.set_status(false, "Draft must decrypt with this account before editing");
            return;
        }
        let Ok(fallback) = core::str::from_utf8(id_slice(&self.open_to)) else {
            self.set_status(false, "Cannot edit non-text address; original preserved");
            return;
        };
        let (Ok(subject), Ok(body)) = (
            core::str::from_utf8(&self.open_subj[..self.open_subj_len]),
            core::str::from_utf8(&self.open_body[..self.open_body_len]),
        ) else {
            self.set_status(false, "Cannot edit non-text draft; original preserved");
            return;
        };
        let (to, text) = if self.open_flags & VMAIL_FLAG_DRAFT_RECIPIENT != 0 {
            let Some(fields) = body.split_once('\n') else {
                self.set_status(false, "Damaged draft recipient field");
                return;
            };
            fields
        } else {
            (fallback, body)
        };
        let mut att_name = "";
        let mut att_bytes = Vec::new();
        let mut edit_text = text;
        if self.open_flags & VMAIL_FLAG_HAS_ATTACHMENT != 0 {
            let Some((plain, trailer)) = text.rsplit_once("\n[ATT:") else {
                self.set_status(false, "Cannot edit malformed attachment");
                return;
            };
            let Ok(raw) = vmail_attachment::decode(text) else {
                self.set_status(false, "Cannot edit malformed attachment");
                return;
            };
            let Some((name, _)) = trailer.rsplit_once(':') else {return;};
            if raw.len() > self.att_data.len() || !vmail_attachment::valid_name(name) {
                self.set_status(false, "Attachment exceeds editor capacity");
                return;
            }
            edit_text = plain;
            att_name = name;
            att_bytes = raw;
        }
        if edit_text.len() > self.body_field.buf.len() || to.len() > self.to_field.buf.len() {
            self.set_status(false, "Draft exceeds editor capacity; original preserved");
            return;
        }
        self.to_field.set_text(to);
        self.body_field.set_text(edit_text);
        self.subj_field.set_text(subject);
        self.att_data[..att_bytes.len()].copy_from_slice(&att_bytes);
        self.att_data_len = att_bytes.len();
        self.att_name[..att_name.len()].copy_from_slice(att_name.as_bytes());
        self.att_name_len = att_name.len();
        self.editing_draft = Some((self.open_id, self.open_nonce));
        self.view = ViewMode::Compose;
        self.focus = FocusField::CompBody;
        self.set_status(true, "Editing private draft");
    }

    fn clear_compose(&mut self) {
        self.editing_draft = None;
        self.compose_conversation_id = 0;
        self.to_field.clear();
        self.subj_field.clear();
        self.body_field.clear();
        self.att_name_len = 0;
        self.att_data_len = 0;
    }

    fn save_attachment_to_vfs(&mut self) {
        if self.vfs_ep == 0 || self.open_body_len == 0 {
            return;
        }
        let Ok(body) = core::str::from_utf8(&self.open_body[..self.open_body_len]) else {
            return;
        };
        let raw = match vmail_attachment::decode(body) {
            Ok(data) => data,
            Err(message) => {
                self.set_status(false, message);
                return;
            }
        };
        // Reserve a fresh path before writing. Never replace an earlier export.
        for attempt in 0..64 {
            let path = if attempt == 0 {
                String::from("/data/vmail_att.bin")
            } else {
                format!("/data/vmail_att_{}_{}.bin", self.open_id, attempt)
            };
            match vfs_create(self.vfs_ep, &path) {
                E_EXISTS => continue,
                E_OK => {}
                _ => {
                    self.set_status(false, "Cannot create attachment file");
                    return;
                }
            }
            let written = raw.is_empty() || vfs_write_file(self.vfs_ep, &path, &raw) == raw.len() as i64;
            if !written || vfs_sync(self.vfs_ep) < 0 {
                let _ = vfs_unlink(self.vfs_ep, &path);
                self.set_status(false, "Attachment write or sync failed");
                return;
            }
            self.set_status(true, &format!("Decrypted attachment saved to {path}"));
            return;
        }
        self.set_status(false, "Attachment export names in use");
    }

    fn load_attachment_from_picker(&mut self, path: &str) {
        if self.vfs_ep == 0 {
            return;
        }
        let name = path.rsplit('/').next().unwrap_or("");
        if !vmail_attachment::valid_name(name) {
            self.set_status(false, "Choose a file with a name of at most 32 bytes");
            return;
        }
        let Ok((fd, size, flags)) = vfs_open(self.vfs_ep, path) else {
            self.set_status(false, "Could not open attachment from V-FS");
            return;
        };
        let available = vmail_attachment::capacity(VMAIL_MAX_BODY_LEN, self.body_field.len, name.len());
        let result = if flags & VFS_FLAG_DIR != 0 {
            Err("Choose a regular file")
        } else if size as usize > available {
            Err("File exceeds attachment limit")
        } else {
            self.read_attachment(fd, size)
        };
        let _ = vfs_close(self.vfs_ep, fd);
        if let Err(reason) = result {
            self.set_status(false, &format!("{reason} (max {available} bytes)"));
            return;
        }
        self.att_data_len = size as usize;
        self.att_name[..name.len()].copy_from_slice(name.as_bytes());
        self.att_name_len = name.len();
        self.set_status(true, "Complete file queued inside encrypted envelope");
    }

    fn read_attachment(&mut self, fd: u32, size: u32) -> Result<(), &'static str> {
        if size == 0 {
            return Ok(());
        }
        let shm = shm_create(4096);
        if shm <= 0 {
            return Err("Cannot allocate attachment buffer");
        }
        let cap = shm as u32;
        let read = vfs_read_shm(self.vfs_ep, fd, size, cap);
        let result = match read {
            Ok(got) if got == size => {
                match self.att_data.get_mut(..size as usize) {
                    Some(dst) => {
                        if libveltrix::sdk::vpermission::read_buffer(cap, dst) == E_OK { Ok(()) }
                        else { Err("Cannot map attachment") }
                    }
                    None => Err("Attachment exceeds buffer"),
                }
            }
            _ => Err("Incomplete attachment read"),
        };
        let _ = cap_close(cap);
        result
    }

    fn delete_selected_msg(&mut self) {
        if self.open_id == 0 || self.vmail_ep == 0 {
            return;
        }
        if vmail_delete(self.vmail_ep, self.open_id) == E_OK {
            let msg = if self.folder == VMAIL_FOLDER_TRASH {
                "Purged from Trash (irreversible)"
            } else {
                "Moved to Trash (Delete again to purge)"
            };
            self.set_status(true, msg);
            self.refresh_mail();
        } else {
            self.set_status(false, "Delete failed");
        }
    }

    fn archive_selected_msg(&mut self) {
        if self.open_id == 0 || self.vmail_ep == 0 {
            return;
        }
        if self.folder == VMAIL_FOLDER_TRASH {
            if vmail_restore_from_trash(self.vmail_ep, self.open_id) == E_OK {
                self.set_status(true, "Restored message to Inbox");
                self.refresh_mail();
            } else {
                self.set_status(false, "Restore failed");
            }
            return;
        }
        if vmail_move_folder(self.vmail_ep, self.open_id, VMAIL_FOLDER_ARCHIVE) == E_OK {
            self.set_status(true, "Moved message to Archive folder");
            self.refresh_mail();
        } else {
            self.set_status(false, "Archive failed");
        }
    }

    fn reply_selected_msg(&mut self) {
        if !self.open_decrypted || self.open_id == 0 {
            self.set_status(false, "Open and decrypt a message before Reply");
            return;
        }
        let from = core::str::from_utf8(&self.open_from[..self.open_from_len]).unwrap_or("");
        let subj = core::str::from_utf8(&self.open_subj[..self.open_subj_len]).unwrap_or("");
        let body = core::str::from_utf8(&self.open_body[..self.open_body_len]).unwrap_or("");
        self.to_field.clear();
        self.to_field.insert_str(from);
        self.subj_field.clear();
        let re = if subj.starts_with("Re:") || subj.starts_with("RE:") { String::from(subj) } else { format!("Re: {subj}") };
        self.subj_field.insert_str(&re);
        self.body_field.clear();
        self.body_field.insert_str(&format!("\n\n> {body}"));
        self.editing_draft = None;
        self.compose_conversation_id = self.open_conversation_id;
        self.view = ViewMode::Compose;
        self.focus = FocusField::CompBody;
        self.set_status(true, "Reply draft ready (same conversation id)");
        self.dirty = true;
    }

    fn forward_selected_msg(&mut self) {
        if !self.open_decrypted || self.open_id == 0 {
            self.set_status(false, "Open and decrypt a message before Forward");
            return;
        }
        let from = core::str::from_utf8(&self.open_from[..self.open_from_len]).unwrap_or("");
        let subj = core::str::from_utf8(&self.open_subj[..self.open_subj_len]).unwrap_or("");
        let body = core::str::from_utf8(&self.open_body[..self.open_body_len]).unwrap_or("");
        self.to_field.clear();
        self.subj_field.clear();
        let fwd = if subj.starts_with("Fwd:") || subj.starts_with("FWD:") { String::from(subj) } else { format!("Fwd: {subj}") };
        self.subj_field.insert_str(&fwd);
        self.body_field.clear();
        self.body_field.insert_str(&format!("Forwarded message from {from}:\n\n{body}"));
        self.editing_draft = None;
        // Forward starts a new conversation (authorization re-check on send).
        self.compose_conversation_id = 0;
        self.view = ViewMode::Compose;
        self.focus = FocusField::CompTo;
        self.set_status(true, "Forward draft ready (new conversation)");
        self.dirty = true;
    }

    fn send_message(&mut self, use_hpke: bool, as_draft: bool) {
        if !self.logged_in || self.vmail_ep == 0 {
            return;
        }
        let me = &self.user_field.buf[..self.user_field.len];
        let intended = self.to_field.as_str();
        let to = if as_draft { me } else { intended.as_bytes() };
        if (!intended.is_empty() && !valid_mailbox_id(intended.as_bytes()))
            || (!as_draft && (intended.is_empty() || self.subj_field.len == 0 || self.body_field.len == 0)) {
            self.set_status(false, "Enter valid Public recipient, Subject, and Body (aurum:// blocked)");
            return;
        }
        let subj = &self.subj_field.buf[..self.subj_field.len];
        let mut combined = if as_draft { format!("{}\n{}", intended, self.body_field.as_str()) }
            else { String::from(self.body_field.as_str()) };
        let mut flags = VMAIL_FLAG_SEALED | VMAIL_FLAG_OFFLINE_LOCAL;
        if as_draft {
            flags |= VMAIL_FLAG_DRAFT_RECIPIENT;
            flags = vmail_folder_set(flags, VMAIL_FOLDER_DRAFTS);
        }
        if self.att_name_len > 0 {
            flags |= VMAIL_FLAG_HAS_ATTACHMENT;
            let aname = core::str::from_utf8(&self.att_name[..self.att_name_len]).unwrap_or("file.bin");
            if let Err(message) = vmail_attachment::append(
                &mut combined, aname, &self.att_data[..self.att_data_len], VMAIL_MAX_BODY_LEN,
            ) {
                self.set_status(false, message);
                return;
            }
        }
        let body = combined.as_bytes();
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
                flags,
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
            let phrase = if self.phrase_field.len > 0 {
                &self.phrase_field.buf[..self.phrase_field.len]
            } else {
                &self.pass_field.buf[..self.pass_field.len]
            };
            let mut key = derive_seal_key(phrase, me, to, VMAIL_KDF_ROUNDS);
            let res = seal_local_envelope_with_flags(&key, &nonce, me, to, subj, body, flags, &mut self.env_buf[..]);
            for b in key.iter_mut() { unsafe { write_volatile(b, 0); } }
            match res {
                Ok(n) => n,
                Err(_) => {
                    self.set_status(false, "Local seal failed");
                    return;
                }
            }
        };

        // Stamp conversation id into sealed header (layout-compatible former _pad).
        if total >= VmailEnvelopeHeader::SIZE {
            let mut hdr = VmailEnvelopeHeader::empty();
            unsafe {
                core::ptr::copy_nonoverlapping(
                    self.env_buf.as_ptr(),
                    (&mut hdr as *mut VmailEnvelopeHeader) as *mut u8,
                    VmailEnvelopeHeader::SIZE,
                );
            }
            hdr.conversation_id = self.compose_conversation_id;
            hdr.envelope_crc32 =
                compute_envelope_crc32(&hdr, &self.env_buf[VmailEnvelopeHeader::SIZE..total]);
            unsafe {
                core::ptr::copy_nonoverlapping(
                    (&hdr as *const VmailEnvelopeHeader) as *const u8,
                    self.env_buf.as_mut_ptr(),
                    VmailEnvelopeHeader::SIZE,
                );
            }
        }

        match vmail_commit_envelope(self.vmail_ep, &self.env_buf[..total], self.editing_draft) {
            Ok(_) => {
                self.editing_draft = None;
                self.compose_conversation_id = 0;
                self.to_field.clear();
                self.subj_field.clear();
                self.body_field.clear();
                self.att_data_len = 0;
                self.att_name_len = 0;
                self.view = ViewMode::Mail;
                self.folder = if as_draft { VMAIL_FOLDER_DRAFTS } else { VMAIL_FOLDER_INBOX };
                self.refresh_mail();
                self.set_status(
                    true,
                    if as_draft {
                        "Encrypted draft saved to Drafts folder"
                    } else if use_hpke {
                        "Sent RFC 9180 HPKE message!"
                    } else {
                        "Sent LOCAL_SEALED message!"
                    },
                );
            }
            Err(E_PERM) => self.set_status(false, "BLOCKED: Public V-Mail cannot access AURUM Private domain"),
            Err(E_AGAIN) => self.set_status(false, "Draft changed in another window. Reopen latest copy."),
            Err(_) => self.set_status(false, "Could not store message; your edits are still open"),
        }
    }

    fn handle_click(&mut self, nw: &mut NativeWindow, x: i32, y: i32) {
        let cw = nw.width();
        let ch = nw.height();
        let font_opt = nw.font.as_font();
        let font = font_opt.as_ref();

        if self.picker.open {
            if let Some(picked) = self.picker.handle_click(self.vfs_ep, cw, ch, x, y) {
                if picked {
                    let chosen = String::from(self.picker.chosen_str());
                    self.load_attachment_from_picker(&chosen);
                }
                self.dirty = true;
            }
            self.dirty = true;
            return;
        }

        if self.view == ViewMode::Auth {
            let r1 = Rect::new(156, 114, (cw - 196).max(200), 32);
            let r2 = Rect::new(156, 162, (cw - 196).max(200), 32);
            let r3 = Rect::new(156, 210, (cw - 196).max(200), 32);
            if r1.contains(x, y) {
                self.focus = FocusField::AuthUser;
                self.user_field.handle_click(font, r1, x);
            } else if r2.contains(x, y) {
                self.focus = FocusField::AuthPass;
                self.pass_field.handle_click(font, r2, x);
            } else if r3.contains(x, y) {
                self.focus = FocusField::AuthPhrase;
                self.phrase_field.handle_click(font, r3, x);
            } else if y >= 266 && y <= 304 {
                if x >= 40 && x <= 230 {
                    self.do_auth(true);
                } else if x >= 246 && x <= 396 {
                    self.do_auth(false);
                } else if x >= 412 && x <= 560 {
                    nw.running = false;
                }
            }
            self.dirty = true;
            return;
        }

        // Top nav bar when logged in
        if y >= 8 && y <= 36 {
            if Rect::new(cw - 78, 8, 66, 28).contains(x, y) {
                nw.running = false;
                return;
            }
            if Rect::new(cw - 156, 8, 72, 28).contains(x, y) {
                let _ = vmail_logout(self.vmail_ep);
                self.logged_in = false;
                self.wipe_secrets();
                self.view = ViewMode::Auth;
                self.focus = FocusField::AuthUser;
                self.set_status(true, "Logged out & keys wiped");
                return;
            }
            if Rect::new(cw - 238, 8, 76, 28).contains(x, y) {
                self.do_keygen_quiet();
                return;
            }
            if Rect::new(cw - 332, 8, 88, 28).contains(x, y) {
                if self.view != ViewMode::Compose { self.clear_compose(); }
                self.view = ViewMode::Compose;
                self.focus = FocusField::CompTo;
                self.dirty = true;
                return;
            }
        }

        // View tabs at y=48..76
        if y >= 48 && y <= 76 {
            let widths = [110, 110, 110, 120];
            let mut cx = 12;
            for (i, &w) in widths.iter().enumerate() {
                if x >= cx && x < cx + w {
                    match i {
                        0 => {
                            self.view = ViewMode::Mail;
                            self.refresh_mail();
                        }
                        1 => {
                            self.view = ViewMode::Contacts;
                            self.focus = FocusField::ContactAlias;
                            self.refresh_contacts();
                        }
                        2 => {
                            self.view = ViewMode::Devices;
                            self.focus = FocusField::DeviceId;
                            self.refresh_devices();
                        }
                        _ => {
                            self.view = ViewMode::Peer;
                            self.refresh_peer_status();
                        }
                    }
                    self.dirty = true;
                    return;
                }
                cx += w + 6;
            }
        }

        match self.view {
            ViewMode::Auth => {}
            ViewMode::Mail => {
                // Folder pills at y=84..108
                if y >= 84 && y <= 108 {
                    let folders = [
                        (VMAIL_FOLDER_INBOX, 12, 58),
                        (VMAIL_FOLDER_SENT, 74, 54),
                        (VMAIL_FOLDER_DRAFTS, 132, 60),
                        (VMAIL_FOLDER_ARCHIVE, 196, 66),
                        (VMAIL_FOLDER_TRASH, 266, 58),
                    ];
                    for (fid, fx, fw) in folders {
                        if x >= fx && x < fx + fw {
                            self.folder = fid;
                            self.refresh_mail();
                            return;
                        }
                    }
                    if Rect::new(330, 84, cw - 418, 24).contains(x, y) {
                        self.focus = FocusField::SearchQuery;
                    } else if Rect::new(cw - 82, 84, 70, 24).contains(x, y) {
                        self.refresh_mail();
                    }
                    self.dirty = true;
                    return;
                }
                let list_h = ch - 154;
                if x >= 12 && x <= 232 && y >= 116 && y <= 116 + list_h {
                    let row = ((y - 120) / 28) as usize;
                    if row < self.row_count {
                        self.sel_row = row;
                        self.open_selected_msg();
                        self.dirty = true;
                    }
                }
                if self.open_id > 0 && y >= ch - 78 && y <= ch - 50 {
                    if Rect::new(cw - 104, ch - 78, 92, 28).contains(x, y) {
                        self.delete_selected_msg();
                    } else if Rect::new(cw - 202, ch - 78, 92, 28).contains(x, y) {
                        if self.folder == VMAIL_FOLDER_DRAFTS { self.resume_selected_draft(); }
                        else { self.archive_selected_msg(); }
                    } else if Rect::new(cw - 300, ch - 78, 92, 28).contains(x, y) {
                        self.reply_selected_msg();
                    } else if Rect::new(cw - 398, ch - 78, 92, 28).contains(x, y) {
                        self.forward_selected_msg();
                    } else if Rect::new(cw - 506, ch - 78, 102, 28).contains(x, y) {
                        self.save_attachment_to_vfs();
                    }
                }
            }
            ViewMode::Compose => {
                let fw = (cw - 138).max(200);
                let r_to = Rect::new(118, 92, fw, 30);
                let r_sub = Rect::new(118, 130, fw, 30);
                let bh = (ch - 266).max(90);
                let r_body = Rect::new(118, 168, fw, bh);
                if r_to.contains(x, y) {
                    self.focus = FocusField::CompTo;
                    self.to_field.handle_click(font, r_to, x);
                } else if r_sub.contains(x, y) {
                    self.focus = FocusField::CompSubj;
                    self.subj_field.handle_click(font, r_sub, x);
                } else if r_body.contains(x, y) {
                    self.focus = FocusField::CompBody;
                } else if y >= ch - 86 && y <= ch - 50 {
                    if Rect::new(16, ch - 86, 118, 34).contains(x, y) {
                        self.picker.open_dir(self.vfs_ep, "/data");
                    } else if Rect::new(142, ch - 86, 118, 34).contains(x, y) {
                        self.send_message(self.hpke_ready, true);
                    } else if Rect::new(268, ch - 86, 152, 34).contains(x, y) {
                        self.send_message(true, false);
                    } else if Rect::new(428, ch - 86, 152, 34).contains(x, y) {
                        self.send_message(false, false);
                    }
                }
                self.dirty = true;
            }
            ViewMode::Contacts => {
                if Rect::new(16, 92, 180, 28).contains(x, y) {
                    self.focus = FocusField::ContactAlias;
                } else if Rect::new(204, 92, 190, 28).contains(x, y) {
                    self.focus = FocusField::ContactFp;
                } else if Rect::new(402, 92, 96, 28).contains(x, y) {
                    let al = self.contact_alias.as_str().trim();
                    let fp = if self.contact_fp.len > 0 { self.contact_fp.as_str().trim() } else { "A1B2C3D4E5F60001" };
                    let cmd = format!("add|{al}|{fp}");
                    let mut out = [0u8; 64];
                    match vmail_contacts(self.vmail_ep, cmd.as_bytes(), &mut out) {
                        Ok(_) => {
                            self.contact_alias.clear();
                            self.contact_fp.clear();
                            self.refresh_contacts();
                            self.set_status(true, "Contact saved to encrypted Public keyring");
                        }
                        Err(E_PERM) => self.set_status(false, "BLOCKED: AURUM private contact rejected by Public V-Mail"),
                        Err(_) => self.set_status(false, "Failed to add contact"),
                    }
                } else if Rect::new(506, 92, 112, 28).contains(x, y) {
                    let al = self.contact_alias.as_str().trim();
                    let cmd = format!("{al}|1");
                    let mut out = [0u8; 64];
                    if vmail_verify_contact(self.vmail_ep, cmd.as_bytes(), &mut out).is_ok() {
                        self.refresh_contacts();
                        self.set_status(true, "Contact key fingerprint VERIFIED");
                    } else {
                        self.set_status(false, "Enter existing contact alias to verify");
                    }
                }
                self.dirty = true;
            }
            ViewMode::Devices => {
                if Rect::new(16, 92, 160, 28).contains(x, y) {
                    self.focus = FocusField::DeviceId;
                } else if Rect::new(184, 92, 180, 28).contains(x, y) {
                    self.focus = FocusField::DeviceLabel;
                } else if Rect::new(372, 92, 108, 28).contains(x, y) {
                    let did = self.dev_id.as_str().trim();
                    let lbl = if self.dev_label.len > 0 { self.dev_label.as_str().trim() } else { "VOS-Horizon" };
                    let cmd = format!("auth|{did}|{lbl}");
                    let mut out = [0u8; 64];
                    if !did.is_empty() && vmail_devices(self.vmail_ep, cmd.as_bytes(), &mut out).is_ok() {
                        self.refresh_devices();
                        self.set_status(true, "Device authorized");
                    } else {
                        self.set_status(false, "Enter Device ID first");
                    }
                } else if Rect::new(488, 92, 104, 28).contains(x, y) {
                    let did = self.dev_id.as_str().trim();
                    let cmd = format!("revoke|{did}");
                    let mut out = [0u8; 64];
                    if !did.is_empty() && vmail_devices(self.vmail_ep, cmd.as_bytes(), &mut out).is_ok() {
                        self.refresh_devices();
                        self.set_status(true, "Device revoked");
                    } else {
                        self.set_status(false, "Device not found");
                    }
                }
                self.dirty = true;
            }
            ViewMode::Peer => {
                if Rect::new(16, 92, 160, 28).contains(x, y) {
                    self.refresh_peer_status();
                }
            }
        }
    }

    fn handle_key(&mut self, nw: &mut NativeWindow, key: i32, mods: u32) {
        if key == b'\t' as i32 {
            self.focus = match self.focus {
                FocusField::AuthUser => FocusField::AuthPass,
                FocusField::AuthPass => FocusField::AuthPhrase,
                FocusField::AuthPhrase => FocusField::AuthUser,
                FocusField::CompTo => FocusField::CompSubj,
                FocusField::CompSubj => FocusField::CompBody,
                FocusField::CompBody => FocusField::CompTo,
                FocusField::ContactAlias => FocusField::ContactFp,
                FocusField::ContactFp => FocusField::ContactAlias,
                FocusField::DeviceId => FocusField::DeviceLabel,
                FocusField::DeviceLabel => FocusField::DeviceId,
                FocusField::SearchQuery => FocusField::SearchQuery,
            };
            self.dirty = true;
            return;
        }
        let wm_ep = nw.wm.wm_ep;
        match self.focus {
            FocusField::AuthUser => {
                if self.user_field.handle_key(key, mods, wm_ep, None) {
                    self.focus = FocusField::AuthPass;
                }
            }
            FocusField::AuthPass => {
                if self.pass_field.handle_key(key, mods, wm_ep, None) {
                    self.do_auth(false);
                }
            }
            FocusField::AuthPhrase => {
                self.phrase_field.handle_key(key, mods, wm_ep, None);
            }
            FocusField::SearchQuery => {
                if self.search_field.handle_key(key, mods, wm_ep, Some(&mut nw.ime)) {
                    self.refresh_mail();
                }
            }
            FocusField::CompTo => {
                self.to_field.handle_key(key, mods, wm_ep, None);
            }
            FocusField::CompSubj => {
                self.subj_field.handle_key(key, mods, wm_ep, Some(&mut nw.ime));
            }
            FocusField::CompBody => {
                self.body_field.handle_key(key, mods, wm_ep, Some(&mut nw.ime));
            }
            FocusField::ContactAlias => {
                self.contact_alias.handle_key(key, mods, wm_ep, None);
            }
            FocusField::ContactFp => {
                self.contact_fp.handle_key(key, mods, wm_ep, None);
            }
            FocusField::DeviceId => {
                self.dev_id.handle_key(key, mods, wm_ep, None);
            }
            FocusField::DeviceLabel => {
                self.dev_label.handle_key(key, mods, wm_ep, None);
            }
        }
        self.dirty = true;
    }

    fn render(&mut self, nw: &mut NativeWindow) {
        let t = nw.theme;
        let cw = nw.width();
        let ch = nw.height();
        let ime_snap = nw.ime;
        let font_opt = nw.font.as_font();
        let font = font_opt.as_ref();
        let wm_w = nw.wm.width;
        let wm_h = nw.wm.height;
        let wm_fmt = nw.wm.pixel_format;
        let mut c = libveltrix::gfx::Canvas::new(nw.wm.pixels_mut(), wm_w, wm_h, wm_w, wm_fmt);

        c.fill_rect(0, 0, cw, ch, t.bg2);

        if self.view == ViewMode::Auth {
            c.fill_card(20, 16, cw - 40, ch - 68, t.surface, t.border);
            draw_icon(&mut c, UiIcon::Mail, 36, 30, t.accent);
            draw_text_utf8(&mut c, font, 58, 30, cw - 280, "V-Mail Public · Horizon", t.accent);
            draw_badge(&mut c, font, cw - 280, 28, "AURUM Isolated", t.surface2, t.warn, t.warn);
            draw_badge(&mut c, font, cw - 150, 28, "RFC 9180 HPKE", t.surface2, t.ok, t.ok);
            draw_text_utf8(&mut c, font, 36, 62, cw - 36, "Blind encrypted store · KDF auth · Group MLS: unimplemented", t.muted);

            let fw = (cw - 196).max(200);
            draw_text_utf8(&mut c, font, 36, 121, 150, "Mailbox ID:", t.muted);
            self.user_field.draw(&mut c, font, &t, Rect::new(156, 114, fw, 32), self.focus == FocusField::AuthUser, "alice", None);

            draw_text_utf8(&mut c, font, 36, 169, 150, "Password:", t.muted);
            self.pass_field.draw(&mut c, font, &t, Rect::new(156, 162, fw, 32), self.focus == FocusField::AuthPass, "min 8 chars", None);

            draw_text_utf8(&mut c, font, 36, 217, 150, "Passphrase:", t.muted);
            self.phrase_field.draw(&mut c, font, &t, Rect::new(156, 210, fw, 32), self.focus == FocusField::AuthPhrase, "optional seal phrase", None);

            draw_button(&mut c, font, Rect::new(40, 266, 190, 36), "Register + Login", t.ok, t.ok, t.on_accent);
            draw_button(&mut c, font, Rect::new(246, 266, 150, 36), "Login", t.accent, t.accent, t.on_accent);
            draw_button(&mut c, font, Rect::new(412, 266, 148, 36), "Close App", t.surface2, t.bad, t.bad);
        } else {
            // Top bar
            c.fill_rect(0, 0, cw, 44, t.surface);
            c.fill_rect(0, 43, cw, 1, t.border);
            let user = core::str::from_utf8(&self.user_field.buf[..self.user_field.len]).unwrap_or("?");
            draw_icon(&mut c, UiIcon::Mail, 12, 13, t.accent);
            draw_text_utf8(&mut c, font, 34, 12, 140, user, t.accent);
            draw_badge(&mut c, font, 140, 10, if self.hpke_ready { "HPKE" } else { "SEAL" }, t.surface2, t.ok, t.ok);
            draw_badge(&mut c, font, 200, 10, "Public", t.surface2, t.warn, t.warn);

            draw_button(&mut c, font, Rect::new(cw - 332, 8, 88, 28), "Compose", t.accent, t.accent, t.on_accent);
            draw_button(&mut c, font, Rect::new(cw - 238, 8, 76, 28), "Keygen", t.surface2, t.accent2, t.accent2);
            draw_button(&mut c, font, Rect::new(cw - 156, 8, 72, 28), "Logout", t.surface2, t.warn, t.warn);
            draw_button(&mut c, font, Rect::new(cw - 78, 8, 66, 28), "Close", t.surface2, t.bad, t.bad);

            let active_tab = match self.view {
                ViewMode::Mail | ViewMode::Compose => 0,
                ViewMode::Contacts => 1,
                ViewMode::Devices => 2,
                ViewMode::Peer => 3,
                ViewMode::Auth => 0,
            };
            let tabs = [("Mail", 110), ("Contacts", 110), ("Devices", 110), ("Peer / TLS", 120)];
            draw_tab_bar(&mut c, font, &t, 12, 48, &tabs, active_tab);

            match self.view {
                ViewMode::Mail => {
                    let folders = [
                        (VMAIL_FOLDER_INBOX, 12, 58, "Inbox"),
                        (VMAIL_FOLDER_SENT, 74, 54, "Sent"),
                        (VMAIL_FOLDER_DRAFTS, 132, 60, "Drafts"),
                        (VMAIL_FOLDER_ARCHIVE, 196, 66, "Archive"),
                        (VMAIL_FOLDER_TRASH, 266, 58, "Trash"),
                    ];
                    for (fid, fx, fw, flbl) in folders {
                        let sel = self.folder == fid;
                        draw_button(
                            &mut c,
                            font,
                            Rect::new(fx, 84, fw, 24),
                            flbl,
                            if sel { t.accent } else { t.surface2 },
                            t.border,
                            if sel { t.on_accent } else { t.fg },
                        );
                    }
                    self.search_field.draw(
                        &mut c,
                        font,
                        &t,
                        Rect::new(330, 84, cw - 418, 24),
                        self.focus == FocusField::SearchQuery,
                        "Search sender / query...",
                        Some(&ime_snap),
                    );
                    draw_button(&mut c, font, Rect::new(cw - 82, 84, 70, 24), "Find", t.surface2, t.border, t.fg);

                    let list_h = ch - 154;
                    c.fill_card(12, 116, 222, list_h, t.bg, t.border);
                    if self.row_count == 0 {
                        draw_text_utf8(&mut c, font, 24, 136, 220, "(Folder empty)", t.muted);
                    }
                    for i in 0..self.row_count {
                        let ry = 122 + (i as i32) * 28;
                        if ry + 26 > 116 + list_h {
                            break;
                        }
                        if i == self.sel_row {
                            c.fill_rect(14, ry, 218, 24, t.selection);
                        }
                        if self.rows[i].unread {
                            c.fill_rect(16, ry + 8, 6, 6, t.accent);
                        }
                        draw_u64_utf8(&mut c, font, 26, ry + 4, 48, self.rows[i].id as u64, t.muted);
                        let sender_col = if self.rows[i].unread { t.accent } else { t.fg };
                        draw_text_utf8(&mut c, font, 54, ry + 4, 150, self.rows[i].sender_str(), sender_col);
                        if (self.rows[i].flags & VMAIL_FLAG_HAS_ATTACHMENT) != 0 {
                            draw_badge(&mut c, font, 168, ry + 2, "ATT", t.surface2, t.gold, t.gold);
                        }
                        if self.rows[i].conversation_id != 0
                            && self.rows[i].conversation_id != self.rows[i].id
                        {
                            draw_badge(&mut c, font, 198, ry + 2, "TH", t.surface2, t.accent2, t.accent2);
                        }
                    }

                    let rx = 244;
                    let rw = cw - rx - 12;
                    c.fill_card(rx, 116, rw, list_h, t.surface, t.border);
                    if self.open_id > 0 {
                        draw_text_utf8(&mut c, font, rx + 14, 128, rx + 64, "From:", t.muted);
                        let fstr = core::str::from_utf8(&self.open_from[..self.open_from_len]).unwrap_or("");
                        draw_text_utf8(&mut c, font, rx + 68, 128, rx + rw - 14, fstr, t.accent);
                        draw_text_utf8(&mut c, font, rx + 14, 150, rx + 64, "Subj:", t.muted);
                        let sstr = core::str::from_utf8(&self.open_subj[..self.open_subj_len]).unwrap_or("");
                        draw_text_utf8(&mut c, font, rx + 68, 150, rx + rw - 120, sstr, t.fg);
                        if self.open_conversation_id != 0 {
                            draw_badge(
                                &mut c,
                                font,
                                rx + rw - 108,
                                148,
                                &format!("thread#{}", self.open_conversation_id),
                                t.surface2,
                                t.accent2,
                                t.accent2,
                            );
                        }
                        if (self.open_flags & VMAIL_FLAG_READ) != 0 {
                            draw_badge(&mut c, font, rx + rw - 108, 126, "READ", t.surface2, t.muted, t.muted);
                        } else {
                            draw_badge(&mut c, font, rx + rw - 108, 126, "UNREAD", t.surface2, t.accent, t.accent);
                        }
                        c.fill_rect(rx + 12, 174, rw - 24, 1, t.border);

                        let full_body = core::str::from_utf8(&self.open_body[..self.open_body_len]).unwrap_or("");
                        let bstr = if self.open_flags & VMAIL_FLAG_DRAFT_RECIPIENT != 0 {
                            full_body.split_once('\n').map(|(_, b)| b).unwrap_or("")
                        } else { full_body };
                        let mut row = 0i32;
                        let max_rows = ((list_h - 110) / 18).max(1);
                        for line in bstr.split('\n') {
                            if row >= max_rows {
                                break;
                            }
                            let (txt, col) = if let Some(h) = line.strip_prefix("# ") {
                                (h, t.accent)
                            } else if line.starts_with("> ") {
                                (line, t.accent2)
                            } else if line.starts_with("[ATT:") {
                                ("[Encrypted Attachment: click Save Att]", t.gold)
                            } else {
                                (line, t.fg)
                            };
                            draw_text_utf8(&mut c, font, rx + 14, 184 + row * 18, rx + rw - 14, txt, col);
                            row += 1;
                        }
                        if (self.open_flags & VMAIL_FLAG_HAS_ATTACHMENT) != 0 || bstr.contains("[ATT:") {
                            draw_button(&mut c, font, Rect::new(cw - 506, ch - 78, 102, 28), "Save Att", t.surface2, t.gold, t.gold);
                        }
                        if self.folder != VMAIL_FOLDER_DRAFTS {
                            draw_button(&mut c, font, Rect::new(cw - 398, ch - 78, 92, 28), "Forward", t.surface2, t.accent2, t.accent2);
                            draw_button(&mut c, font, Rect::new(cw - 300, ch - 78, 92, 28), "Reply", t.surface2, t.accent, t.accent);
                        }
                        draw_button(
                            &mut c,
                            font,
                            Rect::new(cw - 202, ch - 78, 92, 28),
                            if self.folder == VMAIL_FOLDER_DRAFTS {
                                "Edit draft"
                            } else if self.folder == VMAIL_FOLDER_TRASH {
                                "Restore"
                            } else {
                                "Archive"
                            },
                            t.surface2,
                            t.accent,
                            t.accent,
                        );
                        draw_button(
                            &mut c,
                            font,
                            Rect::new(cw - 104, ch - 78, 92, 28),
                            if self.folder == VMAIL_FOLDER_TRASH { "Purge" } else { "Trash" },
                            t.surface2,
                            t.bad,
                            t.bad,
                        );
                    } else {
                        draw_text_utf8(&mut c, font, rx + 18, 146, rx + rw - 18, "Rich-text (# heading, > quote) + HPKE encrypted attachments ready.", t.muted);
                    }
                }
                ViewMode::Compose => {
                    let fw = (cw - 138).max(200);
                    draw_text_utf8(&mut c, font, 24, 98, 112, "To:", t.muted);
                    self.to_field.draw(&mut c, font, &t, Rect::new(118, 92, fw, 30), self.focus == FocusField::CompTo, "bob (aurum:// blocked)", None);

                    draw_text_utf8(&mut c, font, 24, 136, 112, "Subject:", t.muted);
                    self.subj_field.draw(&mut c, font, &t, Rect::new(118, 130, fw, 30), self.focus == FocusField::CompSubj, "Subject...", Some(&ime_snap));

                    draw_text_utf8(&mut c, font, 24, 174, 112, "Body:", t.muted);
                    let bh = (ch - 266).max(90);
                    self.body_field.draw(&mut c, font, &t, Rect::new(118, 168, fw, bh), self.focus == FocusField::CompBody, "# Heading, > quote, or plain text...", Some(&ime_snap));

                    if self.att_name_len > 0 {
                        let an = core::str::from_utf8(&self.att_name[..self.att_name_len]).unwrap_or("att");
                        draw_badge(&mut c, font, 118, ch - 114, &format!("Attached: {an} ({}B)", self.att_data_len), t.surface2, t.gold, t.gold);
                    }
                    if ime_snap.enabled && ime_snap.preedit_len > 0 {
                        draw_ime_popup(&mut c, font, &t, &ime_snap, 124, 168 + bh - 46);
                    }
                    draw_button(&mut c, font, Rect::new(16, ch - 86, 118, 34), "Attach File", t.surface2, t.gold, t.gold);
                    draw_button(&mut c, font, Rect::new(142, ch - 86, 118, 34), "Save Draft", t.surface2, t.accent2, t.accent2);
                    draw_button(&mut c, font, Rect::new(268, ch - 86, 152, 34), "Send HPKE E2EE", t.ok, t.ok, t.on_accent);
                    draw_button(&mut c, font, Rect::new(428, ch - 86, 152, 34), "Send Sealed", t.accent, t.accent, t.on_accent);
                }
                ViewMode::Contacts => {
                    self.contact_alias.draw(&mut c, font, &t, Rect::new(16, 92, 180, 28), self.focus == FocusField::ContactAlias, "Contact alias", None);
                    self.contact_fp.draw(&mut c, font, &t, Rect::new(204, 92, 190, 28), self.focus == FocusField::ContactFp, "Key fingerprint hex", None);
                    draw_button(&mut c, font, Rect::new(402, 92, 96, 28), "Add", t.accent, t.accent, t.on_accent);
                    draw_button(&mut c, font, Rect::new(506, 92, 112, 28), "Verify Key", t.surface2, t.ok, t.ok);

                    c.fill_card(16, 130, cw - 32, ch - 176, t.surface, t.border);
                    if self.contact_lines.is_empty() {
                        draw_text_utf8(&mut c, font, 28, 148, cw - 28, "(No contacts stored yet)", t.muted);
                    } else {
                        for (i, line) in self.contact_lines.iter().take(12).enumerate() {
                            let col = if line.contains("[VERIFIED]") { t.ok } else { t.fg };
                            draw_text_utf8(&mut c, font, 28, 142 + (i as i32) * 22, cw - 28, line, col);
                        }
                    }
                }
                ViewMode::Devices => {
                    self.dev_id.draw(&mut c, font, &t, Rect::new(16, 92, 160, 28), self.focus == FocusField::DeviceId, "Device ID", None);
                    self.dev_label.draw(&mut c, font, &t, Rect::new(184, 92, 180, 28), self.focus == FocusField::DeviceLabel, "Label", None);
                    draw_button(&mut c, font, Rect::new(372, 92, 108, 28), "Authorize", t.ok, t.ok, t.on_accent);
                    draw_button(&mut c, font, Rect::new(488, 92, 104, 28), "Revoke", t.surface2, t.bad, t.bad);

                    c.fill_card(16, 130, cw - 32, ch - 176, t.surface, t.border);
                    if self.device_lines.is_empty() {
                        draw_text_utf8(&mut c, font, 28, 148, cw - 28, "(No authorized devices recorded yet)", t.muted);
                    } else {
                        for (i, line) in self.device_lines.iter().take(12).enumerate() {
                            let col = if line.contains("[AUTH]") { t.ok } else { t.warn };
                            draw_text_utf8(&mut c, font, 28, 142 + (i as i32) * 22, cw - 28, line, col);
                        }
                    }
                }
                ViewMode::Peer => {
                    draw_button(&mut c, font, Rect::new(16, 92, 160, 28), "Refresh Telemetry", t.surface2, t.accent, t.fg);
                    c.fill_card(16, 130, cw - 32, ch - 176, t.surface, t.border);
                    draw_text_utf8(&mut c, font, 28, 144, cw - 28, &format!("Peer TLS Online: {}  |  Pending Outbox: {}  |  Delivered: {}", self.peer_stats.tls_online, self.peer_stats.pending, self.peer_stats.delivered), t.fg);
                    draw_text_utf8(&mut c, font, 28, 170, cw - 28, &format!("TX Bytes: {}  |  RX Bytes: {}  |  TLS Rejects: {}", self.peer_stats.tx_bytes, self.peer_stats.rx_bytes, self.peer_stats.tls_rejects), t.accent);
                    draw_text_utf8(&mut c, font, 28, 196, cw - 28, &format!("Stored Envelopes: {}  |  Mailboxes: {}  |  Storage OK: {}", self.svc_status.msg_count, self.svc_status.box_count, self.svc_status.storage_ok), t.muted);
                    draw_text_utf8(&mut c, font, 28, 228, cw - 28, "Domain Isolation: Public V-Mail strictly blocks aurum:// private letters (E_PERM).", t.ok);
                    draw_text_utf8(&mut c, font, 28, 254, cw - 28, "Group MLS Status: UNIMPLEMENTED (returns E_NOSYS honestly until Phase MLS).", t.warn);
                }
                ViewMode::Auth => {}
            }
        }

        if self.picker.open {
            self.picker.draw(&mut c, font, &t);
        }

        c.fill_rect(0, ch - 32, cw, 32, t.bg);
        c.fill_rect(0, ch - 32, cw, 1, t.border);
        let st = core::str::from_utf8(&self.status[..self.status_len]).unwrap_or("Ready");
        draw_text_utf8(&mut c, font, 14, ch - 23, cw - 14, st, if self.status_ok { t.ok } else { t.bad });
        let _ = nw.wm.present();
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
    let mut nw = match NativeWindow::open("V-Mail [native-live]", 720, 500) {
        Ok(w) => w,
        Err(_) => exit(1),
    };
    let st = unsafe { &mut *ST.0.get() };
    st.vmail_ep = wait_for_service("veltrix.vmail", 2000).unwrap_or(0);
    st.vfs_ep = wait_for_service("veltrix.vfs", 1000).unwrap_or(0);
    st.set_status(st.vmail_ep != 0, if st.vmail_ep != 0 {
        "Connected to veltrix.vmail (Public V-Mail, RFC 9180 HPKE, AURUM isolated)"
    } else {
        "veltrix.vmail service unavailable"
    });

    while nw.running {
        while let Some((kind, a, b, _scancode, mods)) = nw.poll_event_managed() {
            match kind {
                WM_EVT_RESIZE | WM_EVT_THEME_CHANGED => st.dirty = true,
                WM_EVT_MOUSE_DOWN => st.handle_click(&mut nw, a, b),
                WM_EVT_KEY => {
                    if b == 1 {
                        st.handle_key(&mut nw, a, mods);
                    }
                }
                _ => {}
            }
        }
        if st.dirty {
            st.render(&mut nw);
            st.dirty = false;
        }
        sleep_ms(16);
    }

    st.wipe_secrets();
    for ep in [st.vmail_ep, st.vfs_ep] {
        if ep != 0 {
            let _ = cap_close(ep);
        }
    }
    nw.close();
    exit(0)
}
