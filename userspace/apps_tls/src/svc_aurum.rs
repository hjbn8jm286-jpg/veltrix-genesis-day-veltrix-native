#![no_std]
#![no_main]

//! AURUM IV Native EL0 Component Service (`"veltrix.aurum"`) — Horizon 0.3.0
//!
//! Full native EL0 implementation with ZERO host Python or simulation placeholders:
//! - Independent V-ID & cryptographic keys (Ed25519 + Curve25519 via `vos_olm`, never shared with V-Mail Public)
//! - Real Matrix Olm v3 3DH + Double Ratchet + AES-256-CBC-PKCS7 + HMAC-SHA256 (`crates/vos_olm`)
//! - Strict 1:1 unique binding + `aurum://<domain>` private address + permanent domain retirement on unbind
//! - Kernel-enforced `/data/aurum/*` V-FS ACL + V-Vault AES-256-CBC+HMAC-SHA256 encrypted persistence
//! - CSPRNG-generated persistent device vault master key (`/data/aurum/vkey.bin`, VirtIO-RNG fail-closed)
//! - Direct VirtIO-Net UDP (`NET_SEND`/`NET_RECV`) + V-Federation ciphertext relay (`FED_SEND`/`FED_POLL`)
//! - Private V-Mail letters strictly isolated from `/data/vmail/*`
//! - 1-year `LIBER MEMORIAE` physical commemorative book unlock gate + unconditional user data export
//! - Honest clearance flag: `production_clearance=false` until independent security audit completes.

extern crate alloc;

mod book_calendar;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use base64ct::{Base64UrlUnpadded, Encoding};
use ed25519_dalek::VerifyingKey;
use libveltrix::heap::CoalescingHeap;
use libveltrix::*;
use libveltrix_fed::vos_fed_rng;
use sha2::{Digest, Sha256};
use vos_olm::{vault_open, vault_seal, OlmAccount, OlmMessage, OlmSession};

#[global_allocator]
static HEAP: CoalescingHeap<{ 256 * 1024 }> = CoalescingHeap::new();

const VAULT_PATH: &str = "/data/aurum/vault.bin";
const VKEY_PATH: &str = "/data/aurum/vkey.bin";
const BOOK_CLOCK_PATH: &str = "/data/aurum/book-clock";

#[derive(Clone)]
struct StoredItem {
    seq: u32,
    dir: u8, // 0 = inbound, 1 = outbound
    kind: String, // "chat" or "letter"
    sender_vid: String,
    domain_id: String,
    body: String,
}

#[derive(Clone)]
struct MemoryItem {
    id: u32,
    created_ms: u64,
    title: String,
    body: String,
}

struct AurumDaemon {
    vfs_ep: Option<u32>,
    log_ep: Option<u32>,
    net_ep: Option<u32>,
    fed_ep: Option<u32>,

    owner_pid: u32,
    authorized_pids: [u32; 8],
    vault_key: [u8; 32],
    has_vault_key: bool,

    initialized: bool,
    v_id: String,
    display_name: String,
    account: Option<OlmAccount>,

    bound: bool,
    peer_vid: String,
    peer_name: String,
    peer_ed_pk: [u8; 32],
    peer_curve_pk: [u8; 32],
    peer_otk_pk: [u8; 32],
    peer_has_otk: bool,
    session: Option<OlmSession>,

    domain_id: String,
    domain_alias: String,
    bound_at_ms: u64,
    bound_at_epoch: u64,
    book_clock_hwm: Option<u64>,
    retired_domains: Vec<String>,

    next_seq: u32,
    next_mem_id: u32,
    inbox: Vec<StoredItem>,
    memories: Vec<MemoryItem>,

    vault_persisted: u32,
    olm_ratchet_tx: u32,
    olm_ratchet_rx: u32,
    net_tx: u32,
    net_rx: u32,
    auth_denies: u32,
}

impl AurumDaemon {
    fn new(vfs_ep: Option<u32>, log_ep: Option<u32>, net_ep: Option<u32>, fed_ep: Option<u32>) -> Self {
        Self {
            vfs_ep,
            log_ep,
            net_ep,
            fed_ep,
            owner_pid: 0,
            authorized_pids: [0; 8],
            vault_key: [0; 32],
            has_vault_key: false,
            initialized: false,
            v_id: String::new(),
            display_name: String::new(),
            account: None,
            bound: false,
            peer_vid: String::new(),
            peer_name: String::new(),
            peer_ed_pk: [0; 32],
            peer_curve_pk: [0; 32],
            peer_otk_pk: [0; 32],
            peer_has_otk: false,
            session: None,
            domain_id: String::new(),
            domain_alias: String::new(),
            bound_at_ms: 0,
            bound_at_epoch: 0,
            book_clock_hwm: None,
            retired_domains: Vec::new(),
            next_seq: 1,
            next_mem_id: 1,
            inbox: Vec::new(),
            memories: Vec::new(),
            vault_persisted: 0,
            olm_ratchet_tx: 0,
            olm_ratchet_rx: 0,
            net_tx: 0,
            net_rx: 0,
            auth_denies: 0,
        }
    }

    fn audit(&self, level: u8, line: &str) {
        if let Some(ep) = self.log_ep {
            let _ = syslog(ep, level, line);
        }
    }

    fn ensure_net(&mut self) -> Option<u32> {
        if self.net_ep.is_none() {
            let rc = svc_lookup("veltrix.net");
            if rc > 0 {
                self.net_ep = Some(rc as u32);
            }
        }
        self.net_ep
    }

    fn ensure_fed(&mut self) -> Option<u32> {
        if self.fed_ep.is_none() {
            let rc = svc_lookup(FED_SVC_NAME);
            if rc > 0 {
                self.fed_ep = Some(rc as u32);
            }
        }
        self.fed_ep
    }

    fn pid_is_alive(pid: u32) -> bool {
        if pid == 0 {
            return false;
        }
        for slot in 0..64usize {
            let mut pi = ProcInfo::empty();
            if sysinfo_proc(slot, &mut pi) == E_OK && pi.pid == pid && pi.state == 1 {
                return true;
            }
        }
        false
    }

    fn proc_name(pid: u32) -> Option<String> {
        for slot in 0..64usize {
            let mut pi = ProcInfo::empty();
            if sysinfo_proc(slot, &mut pi) == E_OK && pi.pid == pid && pi.state == 1 {
                let len = pi.name.iter().position(|&b| b == 0).unwrap_or(pi.name.len());
                if let Ok(s) = core::str::from_utf8(&pi.name[..len]) {
                    return Some(String::from(s));
                }
            }
        }
        None
    }

    fn is_trusted_aurum_caller(pid: u32) -> bool {
        matches!(
            Self::proc_name(pid).as_deref(),
            Some("v_shell" | "u_aurum_gui" | "u_aurum_test")
        )
    }

    fn is_authorized(&mut self, sender_pid: u32) -> bool {
        if self.owner_pid != 0 && !Self::pid_is_alive(self.owner_pid) {
            self.owner_pid = 0;
        }
        for p in &mut self.authorized_pids {
            if *p != 0 && !Self::pid_is_alive(*p) {
                *p = 0;
            }
        }
        if self.owner_pid == 0 && Self::is_trusted_aurum_caller(sender_pid) {
            self.owner_pid = sender_pid;
            return true;
        }
        if sender_pid == self.owner_pid || self.authorized_pids.iter().any(|&p| p == sender_pid) {
            return true;
        }
        false
    }

    fn ensure_vault_key(&mut self) -> bool {
        if self.has_vault_key {
            return true;
        }
        if let Some(vfs) = self.vfs_ep {
            if let Ok(bytes) = self.vfs_read_all(vfs, VKEY_PATH, 64) {
                if bytes.len() == 32 {
                    self.vault_key.copy_from_slice(&bytes);
                    self.has_vault_key = true;
                    return true;
                }
            }
        }
        let mut rng = |b: &mut [u8]| vos_fed_rng(b);
        if rng(&mut self.vault_key).is_err() {
            return false;
        }
        self.has_vault_key = true;
        if let Some(vfs) = self.vfs_ep {
            let _ = vfs_mkdir(vfs, "/data/aurum");
            let _ = vfs_unlink(vfs, VKEY_PATH);
            if vfs_write_file(vfs, VKEY_PATH, &self.vault_key) >= 0 {
                let _ = vfs_sync(vfs);
            }
        }
        true
    }

    fn vfs_read_all(&self, vfs: u32, path: &str, max_bytes: usize) -> Result<Vec<u8>, i64> {
        let (fd, size, _) = vfs_open(vfs, path)?;
        let to_read = (size as usize).min(max_bytes);
        if to_read == 0 {
            let _ = vfs_close(vfs, fd);
            return Ok(Vec::new());
        }
        let shm_sz = (to_read + 4095) & !4095;
        let shm = shm_create(shm_sz);
        if shm < 0 {
            let _ = vfs_close(vfs, fd);
            return Err(shm);
        }
        let shm_cap = shm as u32;
        let read_res = vfs_read_shm(vfs, fd, to_read as u32, shm_cap);
        let _ = vfs_close(vfs, fd);
        let n = match read_res {
            Ok(got) => (got as usize).min(to_read),
            Err(e) => {
                let _ = cap_close(shm_cap);
                return Err(e);
            }
        };
        let va = shm_map(shm_cap, 0, SHM_MAP_READ);
        if va < 0 {
            let _ = cap_close(shm_cap);
            return Err(va);
        }
        let mut buf = vec![0u8; n];
        unsafe {
            core::ptr::copy_nonoverlapping(va as usize as *const u8, buf.as_mut_ptr(), n);
        }
        let _ = shm_unmap(va as usize);
        let _ = cap_close(shm_cap);
        Ok(buf)
    }

    fn safety_number(&self) -> String {
        if !self.initialized || !self.bound {
            return String::from("UNBOUND");
        }
        let our_ed = self
            .account
            .as_ref()
            .map(|a| a.ed25519_public_key())
            .unwrap_or([0; 32]);
        let our_cv = self
            .account
            .as_ref()
            .map(|a| a.curve25519_public_key())
            .unwrap_or([0; 32]);
        let mut a = [0u8; 64];
        a[..32].copy_from_slice(&our_ed);
        a[32..].copy_from_slice(&our_cv);
        let mut b = [0u8; 64];
        b[..32].copy_from_slice(&self.peer_ed_pk);
        b[32..].copy_from_slice(&self.peer_curve_pk);

        let mut h = Sha256::new();
        h.update(b"AURUM-SAFETY-V2");
        if a <= b {
            h.update(a);
            h.update(b);
        } else {
            h.update(b);
            h.update(a);
        }
        h.update(self.domain_id.as_bytes());
        let d = h.finalize();
        format!(
            "{}-{}-{}-{}",
            hex_upper(&d[0..4]),
            hex_upper(&d[4..8]),
            hex_upper(&d[8..12]),
            hex_upper(&d[12..16])
        )
    }

    fn private_email(&self, who: &str) -> String {
        if !self.bound {
            return String::from("unbound@aurum.private");
        }
        let clean: String = who
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-' || *c == '.')
            .collect();
        let user = if clean.is_empty() { "user" } else { clean.as_str() };
        let short_dom = &self.domain_id[..self.domain_id.len().min(12)];
        format!("{user}@aurum-{short_dom}.private")
    }

    fn serialize_state(&self) -> Vec<u8> {
        let mut out = String::new();
        let acc_b64 = self
            .account
            .as_ref()
            .map(|a| Base64UrlUnpadded::encode_string(&a.pickle_bytes()))
            .unwrap_or_default();
        out.push_str(&format!(
            "ID|{}|{}|{}|{}\n",
            if self.initialized { 1 } else { 0 },
            esc(&self.v_id),
            esc(&self.display_name),
            acc_b64,
        ));
        let sess_b64 = self
            .session
            .as_ref()
            .map(|s| Base64UrlUnpadded::encode_string(&s.pickle_bytes()))
            .unwrap_or_default();
        out.push_str(&format!(
            "BIND|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
            if self.bound { 1 } else { 0 },
            esc(&self.peer_vid),
            esc(&self.peer_name),
            Base64UrlUnpadded::encode_string(&self.peer_ed_pk),
            Base64UrlUnpadded::encode_string(&self.peer_curve_pk),
            Base64UrlUnpadded::encode_string(&self.peer_otk_pk),
            if self.peer_has_otk { 1 } else { 0 },
            esc(&self.domain_id),
            esc(&self.domain_alias),
            self.bound_at_ms,
            self.bound_at_epoch,
            sess_b64,
        ));
        out.push_str(&format!(
            "CTR|{}|{}|{}|{}\n",
            self.next_seq, self.next_mem_id, self.olm_ratchet_tx, self.olm_ratchet_rx
        ));
        for rd in &self.retired_domains {
            out.push_str(&format!("RET|{}\n", esc(rd)));
        }
        for item in &self.inbox {
            out.push_str(&format!(
                "MSG|{}|{}|{}|{}|{}|{}\n",
                item.seq,
                item.dir,
                esc(&item.kind),
                esc(&item.sender_vid),
                esc(&item.domain_id),
                esc(&item.body),
            ));
        }
        for m in &self.memories {
            out.push_str(&format!(
                "MEM|{}|{}|{}|{}\n",
                m.id,
                m.created_ms,
                esc(&m.title),
                esc(&m.body),
            ));
        }
        out.into_bytes()
    }

    fn deserialize_state(&mut self, bytes: &[u8]) {
        let Ok(text) = core::str::from_utf8(bytes) else {
            return;
        };
        for line in text.lines() {
            let parts: Vec<&str> = line.split('|').collect();
            match parts.first().copied() {
                Some("ID") if parts.len() >= 5 => {
                    self.initialized = parts[1] == "1";
                    self.v_id = unesc(parts[2]);
                    self.display_name = unesc(parts[3]);
                    if !parts[4].is_empty() {
                        if let Ok(raw) = Base64UrlUnpadded::decode_vec(parts[4]) {
                            if let Ok(acc) = OlmAccount::unpickle_bytes(&raw) {
                                self.account = Some(acc);
                            }
                        }
                    }
                }
                Some("BIND") if parts.len() >= 13 => {
                    self.bound = parts[1] == "1";
                    self.peer_vid = unesc(parts[2]);
                    self.peer_name = unesc(parts[3]);
                    if let Ok(b) = Base64UrlUnpadded::decode_vec(parts[4]) {
                        if b.len() == 32 {
                            self.peer_ed_pk.copy_from_slice(&b);
                        }
                    }
                    if let Ok(b) = Base64UrlUnpadded::decode_vec(parts[5]) {
                        if b.len() == 32 {
                            self.peer_curve_pk.copy_from_slice(&b);
                        }
                    }
                    if let Ok(b) = Base64UrlUnpadded::decode_vec(parts[6]) {
                        if b.len() == 32 {
                            self.peer_otk_pk.copy_from_slice(&b);
                        }
                    }
                    self.peer_has_otk = parts[7] == "1";
                    self.domain_id = unesc(parts[8]);
                    self.domain_alias = unesc(parts[9]);
                    self.bound_at_ms = parts[10].parse::<u64>().unwrap_or(0);
                    self.bound_at_epoch = parts[11].parse::<u64>().unwrap_or(0);
                    if !parts[12].is_empty() {
                        if let Ok(raw) = Base64UrlUnpadded::decode_vec(parts[12]) {
                            if let Ok(sess) = OlmSession::unpickle_bytes(&raw) {
                                self.session = Some(sess);
                            }
                        }
                    }
                }
                Some("CTR") if parts.len() >= 5 => {
                    self.next_seq = parts[1].parse::<u32>().unwrap_or(1).max(self.next_seq);
                    self.next_mem_id = parts[2].parse::<u32>().unwrap_or(1).max(self.next_mem_id);
                    self.olm_ratchet_tx = parts[3].parse::<u32>().unwrap_or(0);
                    self.olm_ratchet_rx = parts[4].parse::<u32>().unwrap_or(0);
                }
                Some("RET") if parts.len() >= 2 => {
                    self.retired_domains.push(unesc(parts[1]));
                }
                Some("MSG") if parts.len() >= 7 => {
                    let seq = parts[1].parse::<u32>().unwrap_or(self.next_seq);
                    if seq >= self.next_seq {
                        self.next_seq = seq + 1;
                    }
                    self.inbox.push(StoredItem {
                        seq,
                        dir: parts[2].parse::<u8>().unwrap_or(0),
                        kind: unesc(parts[3]),
                        sender_vid: unesc(parts[4]),
                        domain_id: unesc(parts[5]),
                        body: unesc(parts[6]),
                    });
                }
                Some("MEM") if parts.len() >= 5 => {
                    let id = parts[1].parse::<u32>().unwrap_or(self.next_mem_id);
                    if id >= self.next_mem_id {
                        self.next_mem_id = id + 1;
                    }
                    self.memories.push(MemoryItem {
                        id,
                        created_ms: parts[2].parse::<u64>().unwrap_or(0),
                        title: unesc(parts[3]),
                        body: unesc(parts[4]),
                    });
                }
                _ => {}
            }
        }
    }

    fn persist_vault(&mut self) {
        if !self.ensure_vault_key() {
            return;
        }
        let Some(vfs) = self.vfs_ep else { return };
        let mut iv = [0u8; 16];
        if vos_fed_rng(&mut iv).is_err() {
            return;
        }
        let plain = self.serialize_state();
        let sealed = vault_seal(&self.vault_key, &iv, &plain);
        let _ = vfs_mkdir(vfs, "/data/aurum");
        let _ = vfs_unlink(vfs, VAULT_PATH);
        if vfs_write_file(vfs, VAULT_PATH, &sealed) >= 0 {
            let _ = vfs_sync(vfs);
            self.vault_persisted += 1;
        }
    }

    fn load_vault(&mut self) {
        let Some(vfs) = self.vfs_ep else { return };
        if !self.ensure_vault_key() {
            return;
        }
        let Ok(raw) = self.vfs_read_all(vfs, VAULT_PATH, 64 * 1024) else {
            return;
        };
        if raw.is_empty() {
            return;
        }
        if let Ok(plain) = vault_open(&self.vault_key, &raw) {
            self.deserialize_state(&plain);
            self.vault_persisted = 1;
            self.audit(LOG_LEVEL_INFO, "[aurum] olm_vault_loaded_ok");
        } else {
            self.audit(LOG_LEVEL_WARN, "[aurum] vault_mac_invalid");
        }
    }

    fn op_init_id(&mut self, req: &str) -> Result<String, i64> {
        let parts: Vec<&str> = req.split('|').collect();
        let req_vid = parts.first().copied().unwrap_or("").trim();
        let req_name = parts.get(1).copied().unwrap_or("AURUM User").trim();

        if !self.initialized || self.account.is_none() {
            let mut rng = |b: &mut [u8]| vos_fed_rng(b);
            let mut acc = OlmAccount::new(&mut rng).map_err(|_| E_IO)?;
            let _ = acc.generate_one_time_keys(8, &mut rng).map_err(|_| E_IO)?;
            self.v_id = if req_vid.is_empty() {
                let mut tag = [0u8; 6];
                vos_fed_rng(&mut tag).map_err(|_| E_IO)?;
                format!("vid:vos:{}", hex_lower(&tag))
            } else {
                req_vid.to_string()
            };
            self.display_name = if req_name.is_empty() {
                String::from("AURUM User")
            } else {
                req_name.to_string()
            };
            self.account = Some(acc);
            self.initialized = true;
            self.persist_vault();
            self.audit(LOG_LEVEL_INFO, "[aurum] olm_identity_initialized");
        }
        if self.fed_ep.is_none() {
            let rc = svc_lookup(FED_SVC_NAME);
            if rc > 0 {
                self.fed_ep = Some(rc as u32);
            }
        }
        if let Some(fep) = self.fed_ep {
            let _ = Self::fed_shm_call(fep, FED_OP_NODE_LIST, "");
        }
        let acc = self.account.as_ref().ok_or(E_IO)?;
        let otk = acc
            .unpublished_one_time_keys()
            .into_iter()
            .next()
            .unwrap_or([0u8; 32]);
        Ok(format!(
            "ID_OK|{}|{}|{}|{}|{}",
            self.v_id,
            self.display_name,
            Base64UrlUnpadded::encode_string(&acc.ed25519_public_key()),
            Base64UrlUnpadded::encode_string(&acc.curve25519_public_key()),
            Base64UrlUnpadded::encode_string(&otk),
        ))
    }

    fn op_olm_prekey(&mut self) -> Result<String, i64> {
        if !self.initialized {
            return Err(E_INVAL);
        }
        let acc = self.account.as_mut().ok_or(E_IO)?;
        let mut rng = |b: &mut [u8]| vos_fed_rng(b);
        if acc.unpublished_one_time_keys().is_empty() {
            acc.generate_one_time_keys(4, &mut rng).map_err(|_| E_IO)?;
        }
        let otks = acc.unpublished_one_time_keys();
        let otk = *otks.first().ok_or(E_IO)?;
        let ed_pk = acc.ed25519_public_key();
        let cv_pk = acc.curve25519_public_key();
        let sig_msg = format!(
            "AURUM_OTK1|{}|{}|{}",
            self.v_id,
            Base64UrlUnpadded::encode_string(&cv_pk),
            Base64UrlUnpadded::encode_string(&otk),
        );
        let sig = acc.sign(sig_msg.as_bytes());
        self.persist_vault();
        Ok(format!(
            "PREKEY_OK|{}|{}|{}|{}|{}",
            self.v_id,
            Base64UrlUnpadded::encode_string(&ed_pk),
            Base64UrlUnpadded::encode_string(&cv_pk),
            Base64UrlUnpadded::encode_string(&otk),
            Base64UrlUnpadded::encode_string(&sig),
        ))
    }

    fn op_bind(&mut self, req: &str) -> Result<String, i64> {
        if !self.initialized || self.account.is_none() {
            return Err(E_INVAL);
        }
        if self.bound {
            self.auth_denies += 1;
            return Err(E_BUSY); // Strict 1:1 unique binding!
        }
        // "peer_vid|peer_name|peer_ed_b64|peer_curve_b64|peer_otk_b64_or_dash|domain_or_dash"
        let parts: Vec<&str> = req.split('|').collect();
        if parts.len() < 4 {
            return Err(E_INVAL);
        }
        let peer_vid = parts[0].trim();
        let peer_name = parts[1].trim();
        if peer_vid.is_empty() || peer_vid == self.v_id {
            return Err(E_INVAL);
        }
        let ed_vec = Base64UrlUnpadded::decode_vec(parts[2].trim()).map_err(|_| E_INVAL)?;
        let cv_vec = Base64UrlUnpadded::decode_vec(parts[3].trim()).map_err(|_| E_INVAL)?;
        if ed_vec.len() != 32 || cv_vec.len() != 32 {
            return Err(E_INVAL);
        }
        let mut peer_ed = [0u8; 32];
        peer_ed.copy_from_slice(&ed_vec);
        VerifyingKey::from_bytes(&peer_ed).map_err(|_| E_INVAL)?;
        let mut peer_cv = [0u8; 32];
        peer_cv.copy_from_slice(&cv_vec);

        let mut peer_otk = [0u8; 32];
        let mut has_otk = false;
        let otk_str = parts.get(4).copied().unwrap_or("-").trim();
        if !otk_str.is_empty() && otk_str != "-" {
            let otk_vec = Base64UrlUnpadded::decode_vec(otk_str).map_err(|_| E_INVAL)?;
            if otk_vec.len() != 32 {
                return Err(E_INVAL);
            }
            peer_otk.copy_from_slice(&otk_vec);
            has_otk = true;
        }

        let explicit_domain = parts.get(5).copied().unwrap_or("-").trim();
        let domain_id = if !explicit_domain.is_empty() && explicit_domain != "-" {
            if self.retired_domains.iter().any(|d| d == explicit_domain) {
                self.auth_denies += 1;
                return Err(E_PERM);
            }
            explicit_domain.to_string()
        } else {
            let mut dbytes = [0u8; 16];
            vos_fed_rng(&mut dbytes).map_err(|_| E_IO)?;
            hex_lower(&dbytes)
        };

        let bound_utc = rtc_read();
        if bound_utc == 0 {
            return Err(E_AGAIN);
        }

        // Establish outbound Olm 3DH Session right now if peer's One-Time Key was supplied
        self.session = None;
        if has_otk {
            let acc = self.account.as_ref().ok_or(E_IO)?;
            let mut rng = |b: &mut [u8]| vos_fed_rng(b);
            let sess = acc
                .create_outbound_session(peer_cv, peer_otk, &mut rng)
                .map_err(|_| E_INVAL)?;
            self.session = Some(sess);
        }

        self.bound = true;
        self.peer_vid = peer_vid.to_string();
        self.peer_name = peer_name.to_string();
        self.peer_ed_pk = peer_ed;
        self.peer_curve_pk = peer_cv;
        self.peer_otk_pk = peer_otk;
        self.peer_has_otk = has_otk;
        self.domain_id = domain_id;
        self.domain_alias.clear();
        self.bound_at_ms = uptime_ms();
        self.bound_at_epoch = bound_utc;
        self.persist_vault();
        self.audit(LOG_LEVEL_INFO, "[aurum] unique_bind_olm_ready");

        Ok(format!(
            "BOUND_OK|aurum://{}|{}|{}|{}",
            self.domain_id,
            self.safety_number(),
            self.private_email(&self.display_name),
            self.private_email(&self.peer_name),
        ))
    }

    fn op_unbind(&mut self) -> Result<String, i64> {
        if !self.bound {
            return Err(E_INVAL);
        }
        let old_domain = self.domain_id.clone();
        self.retired_domains.push(old_domain.clone());
        self.bound = false;
        self.peer_vid.clear();
        self.peer_name.clear();
        self.peer_ed_pk = [0u8; 32];
        self.peer_curve_pk = [0u8; 32];
        self.peer_otk_pk = [0u8; 32];
        self.peer_has_otk = false;
        self.session = None;
        self.domain_id.clear();
        self.domain_alias.clear();
        self.bound_at_ms = 0;
        self.bound_at_epoch = 0;
        self.persist_vault();
        self.audit(LOG_LEVEL_WARN, "[aurum] unbound_domain_retired");
        Ok(format!("UNBOUND_OK|retired={}", old_domain))
    }

    fn op_verify_binding(&self) -> String {
        let sess_id = self
            .session
            .as_ref()
            .map(|s| s.session_id())
            .unwrap_or_else(|| String::from("awaiting-prekey"));
        let ed_b64 = self
            .account
            .as_ref()
            .map(|a| Base64UrlUnpadded::encode_string(&a.ed25519_public_key()))
            .unwrap_or_default();
        let cv_b64 = self
            .account
            .as_ref()
            .map(|a| Base64UrlUnpadded::encode_string(&a.curve25519_public_key()))
            .unwrap_or_default();
        format!(
            "BIND_INFO|init={}|bound={}|vid={}|name={}|peer_vid={}|peer_name={}|domain=aurum://{}|alias={}|safety={}|session_id={}|ed={}|curve={}|private_self={}|retired={}|clearance=false",
            self.initialized,
            self.bound,
            self.v_id,
            self.display_name,
            self.peer_vid,
            self.peer_name,
            if self.domain_id.is_empty() { "unbound" } else { &self.domain_id },
            if self.domain_alias.is_empty() { "-" } else { &self.domain_alias },
            self.safety_number(),
            sess_id,
            ed_b64,
            cv_b64,
            self.private_email(&self.display_name),
            self.retired_domains.len(),
        )
    }

    fn op_domain_alias(&mut self, alias: &str) -> Result<String, i64> {
        if !self.bound {
            return Err(E_PERM);
        }
        let clean = alias.trim();
        if clean.is_empty() || clean.len() > 32 {
            return Err(E_INVAL);
        }
        self.domain_alias = clean.to_string();
        self.persist_vault();
        Ok(format!("ALIAS_OK|aurum://{}|alias={}", self.domain_id, self.domain_alias))
    }

    fn seal_envelope(&mut self, kind: &str, plaintext: &str, record_local: bool) -> Result<String, i64> {
        if !self.initialized || !self.bound {
            self.auth_denies += 1;
            return Err(E_PERM);
        }
        if kind != "chat" && kind != "letter" {
            return Err(E_INVAL);
        }
        let mut rng = |b: &mut [u8]| vos_fed_rng(b);
        if self.session.is_none() {
            if !self.peer_has_otk {
                return Err(E_NOTFOUND);
            }
            let acc = self.account.as_ref().ok_or(E_IO)?;
            let sess = acc
                .create_outbound_session(self.peer_curve_pk, self.peer_otk_pk, &mut rng)
                .map_err(|_| E_IO)?;
            self.session = Some(sess);
        }
        let sess = self.session.as_mut().ok_or(E_IO)?;
        let olm_msg = sess.encrypt(plaintext.as_bytes(), &mut rng).map_err(|_| E_IO)?;
        let msg_type = olm_msg.message_type();
        let olm_b64 = olm_msg.to_base64();

        let seq = self.next_seq;
        self.next_seq += 1;
        let header = format!(
            "AURUM2|{}|{}|{}|{}|{}|{}",
            kind, self.domain_id, self.v_id, seq, msg_type, olm_b64
        );
        let acc = self.account.as_ref().ok_or(E_IO)?;
        let sig = acc.sign(header.as_bytes());
        let sig_b64 = Base64UrlUnpadded::encode_string(&sig);

        self.olm_ratchet_tx += 1;
        if record_local {
            self.inbox.push(StoredItem {
                seq,
                dir: 1,
                kind: kind.to_string(),
                sender_vid: self.v_id.clone(),
                domain_id: self.domain_id.clone(),
                body: plaintext.to_string(),
            });
        }
        self.persist_vault();
        Ok(format!("{}|{}", header, sig_b64))
    }

    fn open_envelope(&mut self, env: &str) -> Result<StoredItem, i64> {
        if !self.initialized || !self.bound {
            self.auth_denies += 1;
            return Err(E_PERM);
        }
        // AURUM2|kind|domain_id|sender_vid|seq|msg_type|olm_b64|sig_b64
        let parts: Vec<&str> = env.trim().split('|').collect();
        if parts.len() != 8 || parts[0] != "AURUM2" {
            self.auth_denies += 1;
            return Err(E_INVAL);
        }
        let kind = parts[1];
        let domain_id = parts[2];
        let sender_vid = parts[3];
        let seq = parts[4].parse::<u32>().map_err(|_| E_INVAL)?;
        let msg_type = parts[5].parse::<u8>().map_err(|_| E_INVAL)?;
        let olm_b64 = parts[6];
        let sig_b64 = parts[7];

        if domain_id != self.domain_id || sender_vid != self.peer_vid {
            self.auth_denies += 1;
            return Err(E_PERM);
        }
        if kind != "chat" && kind != "letter" {
            self.auth_denies += 1;
            return Err(E_INVAL);
        }

        let header = format!(
            "AURUM2|{}|{}|{}|{}|{}|{}",
            kind, domain_id, sender_vid, seq, msg_type, olm_b64
        );
        let sig_bytes = Base64UrlUnpadded::decode_vec(sig_b64).map_err(|_| {
            self.auth_denies += 1;
            E_PERM
        })?;
        if sig_bytes.len() != 64 {
            self.auth_denies += 1;
            return Err(E_PERM);
        }
        let mut sig_arr = [0u8; 64];
        sig_arr.copy_from_slice(&sig_bytes);
        if OlmAccount::verify_ed25519(&self.peer_ed_pk, header.as_bytes(), &sig_arr).is_err() {
            self.auth_denies += 1;
            return Err(E_PERM);
        }

        let olm_msg = OlmMessage::from_base64(msg_type, olm_b64).map_err(|_| {
            self.auth_denies += 1;
            E_INVAL
        })?;
        let mut rng = |b: &mut [u8]| vos_fed_rng(b);
        let pt_bytes = match &mut self.session {
            Some(sess) => match sess.decrypt(&olm_msg, &mut rng) {
                Ok(pt) => pt,
                Err(_) => {
                    if let OlmMessage::PreKey(pk_msg) = &olm_msg {
                        let acc = self.account.as_mut().ok_or(E_IO)?;
                        let (new_sess, pt) = acc
                            .create_inbound_session(Some(self.peer_curve_pk), pk_msg)
                            .map_err(|_| {
                                self.auth_denies += 1;
                                E_PERM
                            })?;
                        self.session = Some(new_sess);
                        pt
                    } else {
                        self.auth_denies += 1;
                        return Err(E_PERM);
                    }
                }
            },
            None => {
                let OlmMessage::PreKey(pk_msg) = &olm_msg else {
                    self.auth_denies += 1;
                    return Err(E_PERM);
                };
                let acc = self.account.as_mut().ok_or(E_IO)?;
                let (new_sess, pt) = acc
                    .create_inbound_session(Some(self.peer_curve_pk), pk_msg)
                    .map_err(|_| {
                        self.auth_denies += 1;
                        E_PERM
                    })?;
                self.session = Some(new_sess);
                pt
            }
        };

        let body = String::from_utf8(pt_bytes).map_err(|_| E_INVAL)?;
        let item = StoredItem {
            seq,
            dir: 0,
            kind: kind.to_string(),
            sender_vid: sender_vid.to_string(),
            domain_id: domain_id.to_string(),
            body,
        };
        self.inbox.push(item.clone());
        self.olm_ratchet_rx += 1;
        self.persist_vault();
        Ok(item)
    }

    fn op_net_send(&mut self, req: &str) -> Result<String, i64> {
        let parts: Vec<&str> = req.splitn(3, '|').collect();
        if parts.len() != 3 {
            return Err(E_INVAL);
        }
        let (ip, port) = parse_ip_port(parts[0]).ok_or(E_INVAL)?;
        let envelope = self.seal_envelope(parts[1], parts[2], true)?;
        let net_ep = self.ensure_net().ok_or(E_IO)?;

        let sock = net_sock_create(net_ep, NET_PROTO_UDP)?;
        if let Err(e) = net_sock_bind(net_ep, sock, [0, 0, 0, 0], 0) {
            let _ = net_sock_close(net_ep, sock);
            return Err(e);
        }
        let env_bytes = envelope.as_bytes();
        let shm_sz = (env_bytes.len() + 4095) & !4095;
        let shm = shm_create(shm_sz);
        if shm < 0 {
            let _ = net_sock_close(net_ep, sock);
            return Err(shm);
        }
        let shm_cap = shm as u32;
        let va = shm_map(shm_cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
        if va < 0 {
            let _ = cap_close(shm_cap);
            let _ = net_sock_close(net_ep, sock);
            return Err(va);
        }
        unsafe {
            core::ptr::copy_nonoverlapping(env_bytes.as_ptr(), va as usize as *mut u8, env_bytes.len());
        }
        let _ = shm_unmap(va as usize);
        let send_res = net_udp_send_shm(net_ep, sock, ip, port, shm_cap, 0, env_bytes.len() as u32);
        let _ = cap_close(shm_cap);
        let _ = net_sock_close(net_ep, sock);
        let sent = send_res?;
        self.net_tx += 1;
        Ok(format!(
            "NET_SENT|bytes={}|kind={}|crypto=Olm-v3-DoubleRatchet+Ed25519",
            sent, parts[1]
        ))
    }

    fn op_net_recv(&mut self, req: &str) -> Result<String, i64> {
        let parts: Vec<&str> = req.split('|').collect();
        let port = parts.first().and_then(|s| s.trim().parse::<u16>().ok()).ok_or(E_INVAL)?;
        let timeout = parts.get(1).and_then(|s| s.trim().parse::<u16>().ok()).unwrap_or(4000);
        let net_ep = self.ensure_net().ok_or(E_IO)?;

        let sock = net_sock_create(net_ep, NET_PROTO_UDP)?;
        if let Err(e) = net_sock_bind(net_ep, sock, [0, 0, 0, 0], port) {
            let _ = net_sock_close(net_ep, sock);
            return Err(e);
        }
        let shm = shm_create(4096);
        if shm < 0 {
            let _ = net_sock_close(net_ep, sock);
            return Err(shm);
        }
        let shm_cap = shm as u32;
        let rx_res = net_udp_recv_shm(net_ep, sock, shm_cap, 0, 1472, timeout);
        let _ = net_sock_close(net_ep, sock);
        let (src_ip, src_port, rlen, _) = match rx_res {
            Ok(v) => v,
            Err(e) => {
                let _ = cap_close(shm_cap);
                return Err(e);
            }
        };
        let va = shm_map(shm_cap, 0, SHM_MAP_READ);
        if va < 0 {
            let _ = cap_close(shm_cap);
            return Err(va);
        }
        let n = (rlen as usize).min(1472);
        let mut buf = vec![0u8; n];
        unsafe {
            core::ptr::copy_nonoverlapping(va as usize as *const u8, buf.as_mut_ptr(), n);
        }
        let _ = shm_unmap(va as usize);
        let _ = cap_close(shm_cap);

        let env_str = core::str::from_utf8(&buf).map_err(|_| E_INVAL)?;
        let item = self.open_envelope(env_str)?;
        self.net_rx += 1;
        Ok(format!(
            "NET_RECV|from={}.{}.{}.{}:{}|kind={}|seq={}|sender={}|body={}",
            src_ip[0], src_ip[1], src_ip[2], src_ip[3], src_port, item.kind, item.seq, item.sender_vid, item.body
        ))
    }

    fn fed_shm_call(fed_ep: u32, op: u64, payload: &str) -> Result<String, i64> {
        let pbytes = payload.as_bytes();
        let req_len = pbytes.len();
        let max_out = 8192usize;
        let shm = shm_create(max_out);
        if shm < 0 {
            return Err(shm);
        }
        let shm_cap = shm as u32;
        let va = shm_map(shm_cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
        if va < 0 {
            let _ = cap_close(shm_cap);
            return Err(va);
        }
        if req_len > 0 {
            unsafe {
                core::ptr::copy_nonoverlapping(pbytes.as_ptr(), va as usize as *mut u8, req_len.min(max_out));
            }
        }
        let _ = shm_unmap(va as usize);

        let mut msg = IpcMsg::empty();
        msg.tag = op;
        msg.cap = shm_cap;
        msg.data[0..4].copy_from_slice(&(req_len as u32).to_le_bytes());
        msg.data[4..8].copy_from_slice(&(max_out as u32).to_le_bytes());
        msg.len = 8;
        let mut rep = IpcMsg::empty();
        let rc = ipc_call(fed_ep, &msg, &mut rep);
        if rc != E_OK || rep.tag != 0 {
            let _ = cap_close(shm_cap);
            return Err(if rc != E_OK { rc } else { rep.tag as i64 });
        }
        let out_len = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]) as usize;
        let va2 = shm_map(shm_cap, 0, SHM_MAP_READ);
        if va2 < 0 {
            let _ = cap_close(shm_cap);
            return Err(va2);
        }
        let take = out_len.min(max_out);
        let mut out = vec![0u8; take];
        if take > 0 {
            unsafe {
                core::ptr::copy_nonoverlapping(va2 as usize as *const u8, out.as_mut_ptr(), take);
            }
        }
        let _ = shm_unmap(va2 as usize);
        let _ = cap_close(shm_cap);
        Ok(String::from_utf8_lossy(&out).into_owned())
    }

    fn op_fed_send(&mut self, req: &str) -> Result<String, i64> {
        // "target_node|kind|plaintext"
        let parts: Vec<&str> = req.splitn(3, '|').collect();
        if parts.len() != 3 {
            return Err(E_INVAL);
        }
        let envelope = self.seal_envelope(parts[1], parts[2], true)?;
        let fed_ep = self.ensure_fed().ok_or(E_NOTFOUND)?;
        let payload = format!("aurum://{}|{}|{}|{}", self.domain_id, parts[0].trim(), parts[1], envelope);
        let resp = Self::fed_shm_call(fed_ep, FED_OP_FORWARD_SEALED, &payload)?;
        Ok(format!("FED_SENT|{}|crypto=Olm-v3+Fed", resp))
    }

    fn op_fed_poll(&mut self) -> Result<String, i64> {
        let fed_ep = self.ensure_fed().ok_or(E_NOTFOUND)?;
        let raw = Self::fed_shm_call(fed_ep, FED_OP_POLL_INBOX, "aurum")?;
        let mut opened = 0u32;
        for line in raw.lines() {
            if let Some(pos) = line.find("AURUM2|") {
                if self.open_envelope(&line[pos..]).is_ok() {
                    opened += 1;
                }
            }
        }
        Ok(format!("FED_POLL_OK|opened={}|inbox={}", opened, self.inbox.len()))
    }

    fn op_memory_add(&mut self, req: &str) -> Result<String, i64> {
        if !self.initialized {
            return Err(E_INVAL);
        }
        let parts: Vec<&str> = req.splitn(2, '|').collect();
        let title = parts.first().copied().unwrap_or("Untitled").trim();
        let body = parts.get(1).copied().unwrap_or("").trim();
        if body.is_empty() {
            return Err(E_INVAL);
        }
        let id = self.next_mem_id;
        self.next_mem_id += 1;
        self.memories.push(MemoryItem {
            id,
            created_ms: uptime_ms(),
            title: title.to_string(),
            body: body.to_string(),
        });
        self.persist_vault();
        Ok(format!("MEM_OK|id={}|count={}", id, self.memories.len()))
    }

    // The GUI polls status every 1.5s. Keep reads free of disk writes and
    // checkpoint the clock when a physical book is actually authorized.
    fn book_clock(&mut self) -> Result<(u64, book_calendar::AnniversaryEval), i64> {
        let high_water = match self.book_clock_hwm {
            Some(previous) => previous,
            None => {
                let vfs = self.vfs_ep.ok_or(E_IO)?;
                match self.vfs_read_all(vfs, BOOK_CLOCK_PATH, 9) {
                    Ok(bytes) => u64::from_le_bytes(bytes.as_slice().try_into().map_err(|_| E_IO)?),
                    Err(E_NOTFOUND) => 0,
                    Err(err) => return Err(err),
                }
            }
        };
        let now = rtc_read();
        let ev = book_calendar::book_eligibility(self.bound_at_epoch, now, high_water)
            .ok_or(E_IO)?;
        self.book_clock_hwm = Some(high_water.max(now));
        Ok((now, ev))
    }

    fn op_book_status(&mut self) -> String {
        if !self.bound {
            return String::from("BOOK|status=UNBOUND|unlocked=false|rule=CALENDAR_NATURAL_YEAR|personal_export_allowed=true");
        }
        let Ok((now, ev)) = self.book_clock() else {
            return String::from("BOOK|status=LOCKED_CLOCK_UNAVAILABLE|unlocked=false|rule=CALENDAR_NATURAL_YEAR|personal_export_allowed=true");
        };
        format!(
            "BOOK|status={}|unlocked={}|elapsed_secs={}|remaining_secs={}|rule=CALENDAR_NATURAL_YEAR|unlock_utc={}|personal_export_allowed=true|memories={}|letters={}",
            if ev.rollback_detected { "LOCKED_CLOCK_ROLLBACK" } else if ev.unlocked { "UNLOCKED" } else { "LOCKED_1YR_GATE" },
            ev.unlocked,
            now.saturating_sub(self.bound_at_epoch),
            ev.remaining_secs,
            ev.unlock_at_utc_secs,
            self.memories.len(),
            self.inbox.iter().filter(|m| m.kind == "letter").count(),
        )
    }

    fn op_book_compile(&mut self) -> Result<String, i64> {
        if !self.bound {
            return Err(E_PERM);
        }
        let (now, ev) = self.book_clock()?;
        if !ev.unlocked {
            return Err(E_PERM);
        }
        let vfs = self.vfs_ep.ok_or(E_IO)?;
        if vfs_write_file(vfs, BOOK_CLOCK_PATH, &now.to_le_bytes()) != 8 || vfs_sync(vfs) < 0 {
            return Err(E_IO);
        }
        Ok(format!(
            "LIBER_MEMORIAE_READY|domain=aurum://{}|memories={}|letters={}|safety={}",
            self.domain_id,
            self.memories.len(),
            self.inbox.iter().filter(|m| m.kind == "letter").count(),
            self.safety_number()
        ))
    }

    fn op_export_data(&self, req: &str) -> Result<String, i64> {
        // User always retains unconditional personal export right (even if unbound or <1yr)
        let mut dump = String::new();
        dump.push_str("=== AURUM IV PERSONAL DATA EXPORT ===\n");
        dump.push_str(&format!(
            "v_id={}\nname={}\nbound={}\ndomain=aurum://{}\nproduction_clearance=false\n",
            self.v_id,
            self.display_name,
            self.bound,
            if self.domain_id.is_empty() { "unbound" } else { &self.domain_id }
        ));
        dump.push_str("--- CHAT & PRIVATE LETTERS ---\n");
        for it in &self.inbox {
            let tag = if it.dir == 1 { "OUT" } else { "IN" };
            dump.push_str(&format!(
                "[{}#{} {}] {}: {}\n",
                it.kind, it.seq, tag, it.sender_vid, it.body
            ));
        }
        dump.push_str("--- MEMORIES ---\n");
        for m in &self.memories {
            dump.push_str(&format!("[MEM#{}] {} :: {}\n", m.id, m.title, m.body));
        }
        if req.trim() == "save" {
            if let Some(vfs) = self.vfs_ep {
                let _ = vfs_unlink(vfs, "/data/aurum_export.txt");
                if vfs_write_file(vfs, "/data/aurum_export.txt", dump.as_bytes()) >= 0 {
                    let _ = vfs_sync(vfs);
                }
            }
        }
        Ok(dump)
    }

    fn op_diagnostics(&self) -> String {
        let sess_id = self
            .session
            .as_ref()
            .map(|s| s.session_id())
            .unwrap_or_else(|| String::from("none"));
        let otk_cnt = self
            .account
            .as_ref()
            .map(|a| a.one_time_key_count())
            .unwrap_or(0);
        format!(
            "AURUM_HORIZON_DIAG\n\
             runtime=vos-el0-native-component\n\
             service=veltrix.aurum\n\
             pid={}\n\
             initialized={}\n\
             v_id={}\n\
             bound={}\n\
             domain=aurum://{}\n\
             vmail_private_self={}\n\
             safety_number={}\n\
             crypto_el0=Matrix-Olm-v3-3DH-DoubleRatchet-AES256CBC-HMACSHA256+Ed25519\n\
             olm_crate=vos-olm-0.3.0-no_std\n\
             olm_session_id={}\n\
             olm_otk_pool={}\n\
             olm_ratchet_tx={}\n\
             olm_ratchet_rx={}\n\
             rng_source=VirtIO-RNG-failclosed\n\
             vfs_namespace=/data/aurum/vault.bin(kernel-owner-pid-acl)\n\
             vault_cipher=AES-256-CBC-PKCS7+HMAC-SHA256-EtM\n\
             vault_persisted_writes={}\n\
             net_tx={}\n\
             net_rx={}\n\
             auth_denies={}\n\
             retired_domains={}\n\
             production_clearance=false",
            getpid(),
            self.initialized,
            self.v_id,
            self.bound,
            if self.domain_id.is_empty() { "unbound" } else { &self.domain_id },
            self.private_email(&self.display_name),
            self.safety_number(),
            sess_id,
            otk_cnt,
            self.olm_ratchet_tx,
            self.olm_ratchet_rx,
            self.vault_persisted,
            self.net_tx,
            self.net_rx,
            self.auth_denies,
            self.retired_domains.len(),
        )
    }

    fn format_list(&self, kind_filter: &str) -> String {
        let mut out = String::new();
        for it in &self.inbox {
            if !kind_filter.is_empty() && it.kind != kind_filter {
                continue;
            }
            let dir_lbl = if it.dir == 1 { "YOU" } else { "PEER" };
            out.push_str(&format!("[{}#{} {}] {}\n", it.kind, it.seq, dir_lbl, it.body));
        }
        if out.is_empty() {
            out.push_str("(empty)");
        }
        out
    }

    fn handle_shm_op(&mut self, sender_pid: u32, op: u64, req: &IpcMsg) -> (i64, u32) {
        if !self.is_authorized(sender_pid) {
            self.auth_denies += 1;
            self.audit(LOG_LEVEL_WARN, "[aurum] unauthorized_ipc_denied");
            if req.cap != CAP_NONE {
                let _ = cap_close(req.cap);
            }
            return (E_PERM, 0);
        }
        if req.cap == CAP_NONE || req.len < 8 {
            if req.cap != CAP_NONE {
                let _ = cap_close(req.cap);
            }
            return (E_INVAL, 0);
        }
        let req_len = u32::from_le_bytes([req.data[0], req.data[1], req.data[2], req.data[3]]) as usize;
        let max_out = u32::from_le_bytes([req.data[4], req.data[5], req.data[6], req.data[7]]) as usize;
        if req_len > AURUM_SHM_MAX || max_out > AURUM_SHM_MAX {
            let _ = cap_close(req.cap);
            return (E_INVAL, 0);
        }
        let va = shm_map(req.cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
        if va < 0 {
            let _ = cap_close(req.cap);
            return (va, 0);
        }
        let va_u = va as usize;
        let mut req_buf = vec![0u8; req_len];
        if req_len > 0 {
            unsafe {
                core::ptr::copy_nonoverlapping(va_u as *const u8, req_buf.as_mut_ptr(), req_len);
            }
        }
        let req_str = core::str::from_utf8(&req_buf).unwrap_or("");

        let result: Result<String, i64> = match op {
            AURUM_OP_INIT_ID => self.op_init_id(req_str),
            AURUM_OP_OLM_PREKEY => self.op_olm_prekey(),
            AURUM_OP_BIND => self.op_bind(req_str),
            AURUM_OP_UNBIND => self.op_unbind(),
            AURUM_OP_VERIFY_BINDING => Ok(self.op_verify_binding()),
            AURUM_OP_DOMAIN_ALIAS => self.op_domain_alias(req_str),
            AURUM_OP_SEAL_MSG => {
                let parts: Vec<&str> = req_str.splitn(2, '|').collect();
                if parts.len() != 2 {
                    Err(E_INVAL)
                } else {
                    self.seal_envelope(parts[0], parts[1], false)
                }
            }
            AURUM_OP_CHAT_SEND => self.seal_envelope("chat", req_str.trim(), true),
            AURUM_OP_LETTER_SEND => self.seal_envelope("letter", req_str.trim(), true),
            AURUM_OP_OPEN_MSG | AURUM_OP_OLM_RECV => self.open_envelope(req_str).map(|item| {
                format!(
                    "OPEN_OK|kind={}|seq={}|sender={}|body={}",
                    item.kind, item.seq, item.sender_vid, item.body
                )
            }),
            AURUM_OP_CHAT_LIST => Ok(self.format_list("chat")),
            AURUM_OP_LETTER_LIST => Ok(self.format_list("letter")),
            AURUM_OP_MEMORY_ADD => self.op_memory_add(req_str),
            AURUM_OP_MEMORY_LIST => {
                let mut out = String::new();
                for m in &self.memories {
                    out.push_str(&format!("[MEM#{}] {} :: {}\n", m.id, m.title, m.body));
                }
                if out.is_empty() {
                    out.push_str("(empty)");
                }
                Ok(out)
            }
            AURUM_OP_BOOK_STATUS => Ok(self.op_book_status()),
            AURUM_OP_BOOK_COMPILE => self.op_book_compile(),
            AURUM_OP_EXPORT_DATA => self.op_export_data(req_str),
            AURUM_OP_NET_SEND => self.op_net_send(req_str),
            AURUM_OP_NET_RECV => self.op_net_recv(req_str),
            AURUM_OP_FED_SEND => self.op_fed_send(req_str),
            AURUM_OP_FED_POLL => self.op_fed_poll(),
            AURUM_OP_DIAGNOSTICS => Ok(self.op_diagnostics()),
            _ => Err(E_NOSYS),
        };

        let (rc, out_len) = match result {
            Ok(resp) => {
                let b = resp.as_bytes();
                let n = b.len().min(max_out).min(AURUM_SHM_MAX);
                if n > 0 {
                    unsafe {
                        core::ptr::copy_nonoverlapping(b.as_ptr(), va_u as *mut u8, n);
                    }
                }
                (E_OK, n as u32)
            }
            Err(e) => (e, 0),
        };
        let _ = shm_unmap(va_u);
        let _ = cap_close(req.cap);
        (rc, out_len)
    }

    fn status_struct(&self) -> AurumStatus {
        let mut msgs = 0u32;
        let mut letters = 0u32;
        for it in &self.inbox {
            if it.kind == "letter" {
                letters += 1;
            } else {
                msgs += 1;
            }
        }
        AurumStatus {
            initialized: self.initialized as u32,
            bound: self.bound as u32,
            msg_count: msgs,
            letter_count: letters,
            memory_count: self.memories.len() as u32,
            auth_denies: self.auth_denies,
            vault_persisted: self.vault_persisted,
            olm_ratchet_tx: self.olm_ratchet_tx,
            olm_ratchet_rx: self.olm_ratchet_rx,
            olm_otk_count: self.account.as_ref().map(|a| a.one_time_key_count() as u32).unwrap_or(0),
            retired_domains: self.retired_domains.len() as u32,
            production_clearance: 0,
        }
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

fn hex_upper(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

fn esc(s: &str) -> String {
    s.replace('%', "%25").replace('|', "%7C").replace('\n', "%0A").replace('\r', "")
}

fn unesc(s: &str) -> String {
    s.replace("%0A", "\n").replace("%7C", "|").replace("%25", "%")
}

fn parse_ip_port(s: &str) -> Option<([u8; 4], u16)> {
    let (ip_s, port_s) = s.trim().split_once(':')?;
    let mut octets = [0u8; 4];
    let mut count = 0usize;
    for part in ip_s.split('.') {
        if count >= 4 {
            return None;
        }
        octets[count] = part.parse::<u8>().ok()?;
        count += 1;
    }
    if count != 4 {
        return None;
    }
    let port = port_s.parse::<u16>().ok()?;
    Some((octets, port))
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start() -> ! {
    print("[svc_aurum] starting EL0 service pid=");
    print_u64(getpid() as u64);
    print("\n");

    let vfs_ep = wait_for_service("veltrix.vfs", 3000);
    let log_ep = wait_for_service("veltrix.log", 200);
    let net_ep = wait_for_service("veltrix.net", 200);
    let fed_ep = wait_for_service(FED_SVC_NAME, 200);

    let ep = ep_create();
    if ep < 0 || svc_register(AURUM_SVC_NAME, ep as u32) != E_OK {
        print("[svc_aurum] FATAL: register veltrix.aurum failed\n");
        exit(1);
    }
    let ep_cap = ep as u32;

    let mut daemon = AurumDaemon::new(vfs_ep, log_ep, net_ep, fed_ep);
    daemon.load_vault();
    print("[svc_aurum] online (Olm-v3 3DH+DoubleRatchet, /data/aurum ACL, clearance=false)\n");

    loop {
        let mut req = IpcMsg::empty();
        let rcap = ipc_recv(ep_cap, &mut req);
        if rcap < 0 {
            exit(2);
        }
        let sender_pid = req.sender_pid;
        let mut rep = IpcMsg::empty();

        match req.tag {
            AURUM_OP_STATUS => {
                if req.cap != CAP_NONE {
                    let _ = cap_close(req.cap);
                }
                let st = daemon.status_struct();
                rep.tag = 0;
                rep.len = AurumStatus::SIZE as u32;
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        (&st as *const AurumStatus) as *const u8,
                        rep.data.as_mut_ptr(),
                        AurumStatus::SIZE,
                    );
                }
            }
            AURUM_OP_CLAIM_OWNER => {
                if req.cap != CAP_NONE {
                    let _ = cap_close(req.cap);
                }
                if daemon.owner_pid != 0 && !AurumDaemon::pid_is_alive(daemon.owner_pid) {
                    daemon.owner_pid = 0;
                }
                if (daemon.owner_pid == 0 || daemon.owner_pid == sender_pid)
                    && AurumDaemon::is_trusted_aurum_caller(sender_pid)
                {
                    daemon.owner_pid = sender_pid;
                    rep.tag = 0;
                } else {
                    daemon.auth_denies += 1;
                    rep.tag = E_PERM as u64;
                }
            }
            AURUM_OP_AUTHORIZE_PID => {
                if req.cap != CAP_NONE {
                    let _ = cap_close(req.cap);
                }
                if sender_pid == daemon.owner_pid && req.len >= 4 {
                    let target = u32::from_le_bytes([req.data[0], req.data[1], req.data[2], req.data[3]]);
                    if let Some(slot) = daemon.authorized_pids.iter_mut().find(|p| **p == 0 || **p == target) {
                        *slot = target;
                        rep.tag = 0;
                    } else {
                        rep.tag = E_NOMEM as u64;
                    }
                } else {
                    daemon.auth_denies += 1;
                    rep.tag = E_PERM as u64;
                }
            }
            _ => {
                let (rc, out_len) = daemon.handle_shm_op(sender_pid, req.tag, &req);
                if rc == E_OK {
                    rep.tag = 0;
                    rep.len = 4;
                    rep.data[0..4].copy_from_slice(&out_len.to_le_bytes());
                } else {
                    rep.tag = rc as u64;
                }
            }
        }
        if rcap > 0 {
            let _ = ipc_reply(rcap as u32, &rep);
        }
    }
}
