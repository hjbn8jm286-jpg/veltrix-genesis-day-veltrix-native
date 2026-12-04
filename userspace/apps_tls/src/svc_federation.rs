#![no_std]
#![no_main]

//! Veltrix OS System-Level Federation Communication Service (`"veltrix.federation"`).
//!
//! Architecture (Phase 6.1):
//! - Exposed to ALL authorized VOS native apps & AI Agents (not exclusive to V-Mail) via Nexus IPC + V-SHM.
//! - Default-deny per-PID capability isolation (`FED_CAP_*`) + per-app message quota + dead-PID sweep.
//! - Private storage under `/data/fed/*` enforced by kernel-verified `svc_vfs` owner-PID ACL.
//! - Real TLS 1.3 transport via `libveltrix_fed::VeltrixFedTlsTransport` (`svc_net` + `rustls` + pinned CA + SNI).
//! - Real RFC 9180 HPKE 1:1 (`HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305`, `info = "vf-vault/0.1"`) and
//!   endpoint-owned Ed25519 identity authentication (`private_key_stored == false` on server).
//! - Honest MLS boundary: `MLS E2EE` is explicitly unavailable (`E_NOSYS`) on VOS EL0 — never faked.
//! - Sanitized metadata-only audit logging to `svc_log` (never logs keys, tokens, subjects, or bodies).

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use ed25519_dalek::{Signer, SigningKey};
use libveltrix::heap::CoalescingHeap;
use libveltrix::*;
use libveltrix_fed::contracts::{FederationTransport, IdentityChallenge};
use libveltrix_fed::hpke::{HpkePublicKey32, HpkeSealedBox, HpkeSecretKey, NativeHpkeEndpoint};
use libveltrix_fed::json::JsonValue;
use libveltrix_fed::{vos_fed_rng, EntropySource, VeltrixEntropy, VeltrixFedTlsTransport};

#[global_allocator]
static HEAP: CoalescingHeap<{ 384 * 1024 }> = CoalescingHeap::new();

static CA_ED25519: &[u8] = include_bytes!("../../../crates/tls/testdata/ca_ed25519.der");
static TRUSTED_CAS: [&[u8]; 1] = [CA_ED25519];

const MAX_GRANTS: usize = 16;
const MAX_CONTACTS: usize = 32;
const MAX_OUTBOX: usize = 32;
const MAX_INBOX: usize = 48;

#[derive(Clone, Copy)]
struct AppGrant {
    used: bool,
    pid: u32,
    caps: u32,
    quota_limit: u32, // 0 = unlimited
    quota_used: u32,
}

impl AppGrant {
    const fn empty() -> Self {
        Self {
            used: false,
            pid: 0,
            caps: 0,
            quota_limit: 0,
            quota_used: 0,
        }
    }
}

#[derive(Clone)]
struct ContactEntry {
    alias: String,
    identity_id: String,
    domain_id: String,
    hpke_pk_b64: String,
    hpke_pk: [u8; 32],
}

#[derive(Clone)]
struct OutboxEntry {
    seq: u32,
    recipient_id: String,
    enc_b64: String,
    ct_b64: String,
    aad_b64: String,
    attempts: u32,
    state: u8, // 0=pending, 1=sent, 2=rejected
    fed_msg_id: String,
}

#[derive(Clone)]
struct InboxEntry {
    local_id: u32,
    fed_msg_id: String,
    sender_id: String,
    source_domain: String,
    sec_level: u8, // FED_SEC_HPKE_E2EE
    acked: bool,
    subject: String,
    body: String,
}

struct FedDaemon {
    vfs_ep: Option<u32>,
    log_ep: Option<u32>,

    // Persisted gateway & identity state
    gw_ip: [u8; 4],
    gw_port: u16,
    gw_sni: String,
    domain_id: String,
    treaty_id: String,

    bound: bool,
    auth_ok: bool,
    online: bool,
    identity_id: String,
    identity_key_id: String,
    ed25519_sk: [u8; 32],
    hpke_sk: [u8; 32],
    hpke_pk: [u8; 32],
    session_token: String,
    mail_email: String,

    // Collections persisted to /data/fed/*
    contacts: Vec<ContactEntry>,
    outbox: Vec<OutboxEntry>,
    inbox: Vec<InboxEntry>,
    next_outbox_seq: u32,
    next_inbox_id: u32,

    // Per-PID access control table
    grants: [AppGrant; MAX_GRANTS],

    // Diagnostics & zero-leak counters
    admin_pid: u32,
    admin_name: String,
    restarts: u32,
    tls_ok: u32,
    tls_fail: u32,
    hpke_seal_ok: u32,
    hpke_open_ok: u32,
    hpke_open_fail: u32,
    shm_maps: u32,
    shm_unmaps: u32,
    auth_denies: u32,
    dedup_drops: u32,
    offline_flushed: u32,
    outbox_sent_total: u32,
}

impl FedDaemon {
    fn new(vfs_ep: Option<u32>, log_ep: Option<u32>) -> Self {
        Self {
            vfs_ep,
            log_ep,
            gw_ip: [10, 0, 2, 2],
            gw_port: 18443,
            gw_sni: String::from("vos-peer.local"),
            domain_id: String::new(),
            treaty_id: String::new(),
            bound: false,
            auth_ok: false,
            online: false,
            identity_id: String::new(),
            identity_key_id: String::new(),
            ed25519_sk: [0u8; 32],
            hpke_sk: [0u8; 32],
            hpke_pk: [0u8; 32],
            session_token: String::new(),
            mail_email: String::new(),
            contacts: Vec::new(),
            outbox: Vec::new(),
            inbox: Vec::new(),
            next_outbox_seq: 1,
            next_inbox_id: 1,
            grants: [AppGrant::empty(); MAX_GRANTS],
            admin_pid: 0,
            admin_name: String::new(),
            restarts: 0,
            tls_ok: 0,
            tls_fail: 0,
            hpke_seal_ok: 0,
            hpke_open_ok: 0,
            hpke_open_fail: 0,
            shm_maps: 0,
            shm_unmaps: 0,
            auth_denies: 0,
            dedup_drops: 0,
            offline_flushed: 0,
            outbox_sent_total: 0,
        }
    }

    fn audit(&mut self, level: u8, msg: &str) {
        if self.log_ep.is_none() {
            let cap = svc_lookup("veltrix.log");
            if cap > 0 {
                self.log_ep = Some(cap as u32);
            }
        }
        if let Some(ep) = self.log_ep {
            if syslog(ep, level, msg) < 0 {
                let _ = cap_close(ep);
                self.log_ep = None;
            }
        }
    }

    // ---- VFS persistence helpers (/data/fed/*) ----

    fn vfs_write_file(&self, path: &str, data: &[u8]) {
        let Some(vfs) = self.vfs_ep else { return };
        let _ = vfs_unlink(vfs, path);
        let _ = vfs_write_file(vfs, path, data);
        let _ = vfs_sync(vfs);
    }

    fn vfs_read_file(&self, path: &str) -> Option<Vec<u8>> {
        let vfs = self.vfs_ep?;
        let Ok((fd, size, _)) = vfs_open(vfs, path) else {
            return None;
        };
        let to_read = (size as usize).min(32 * 1024);
        if to_read == 0 {
            let _ = vfs_close(vfs, fd);
            return None;
        }
        let shm_sz = (to_read + 4095) & !4095;
        let shm = shm_create(shm_sz);
        if shm < 0 {
            let _ = vfs_close(vfs, fd);
            return None;
        }
        let shm_cap = shm as u32;
        let read_res = vfs_read_shm(vfs, fd, to_read as u32, shm_cap);
        let _ = vfs_close(vfs, fd);
        let n = match read_res {
            Ok(n) => (n as usize).min(to_read),
            Err(_) => {
                let _ = cap_close(shm_cap);
                return None;
            }
        };
        let va = shm_map(shm_cap, 0, SHM_MAP_READ);
        if va < 0 {
            let _ = cap_close(shm_cap);
            return None;
        }
        let mut out = vec![0u8; n];
        if n > 0 {
            unsafe {
                core::ptr::copy_nonoverlapping(va as usize as *const u8, out.as_mut_ptr(), n);
            }
        }
        let _ = shm_unmap(va as usize);
        let _ = cap_close(shm_cap);
        if out.is_empty() { None } else { Some(out) }
    }

    fn save_state(&self) {
        let mut m = BTreeMap::new();
        m.insert(
            "gw_ip".to_string(),
            JsonValue::Str(format!(
                "{}.{}.{}.{}",
                self.gw_ip[0], self.gw_ip[1], self.gw_ip[2], self.gw_ip[3]
            )),
        );
        m.insert("gw_port".to_string(), JsonValue::Int(self.gw_port as i64));
        m.insert("gw_sni".to_string(), JsonValue::Str(self.gw_sni.clone()));
        m.insert("domain_id".to_string(), JsonValue::Str(self.domain_id.clone()));
        m.insert("treaty_id".to_string(), JsonValue::Str(self.treaty_id.clone()));
        m.insert("bound".to_string(), JsonValue::Bool(self.bound));
        m.insert("auth_ok".to_string(), JsonValue::Bool(self.auth_ok));
        m.insert("identity_id".to_string(), JsonValue::Str(self.identity_id.clone()));
        m.insert("identity_key_id".to_string(), JsonValue::Str(self.identity_key_id.clone()));
        m.insert("ed25519_sk".to_string(), JsonValue::Str(Base64::encode_string(&self.ed25519_sk)));
        m.insert("hpke_sk".to_string(), JsonValue::Str(Base64::encode_string(&self.hpke_sk)));
        m.insert("hpke_pk".to_string(), JsonValue::Str(Base64::encode_string(&self.hpke_pk)));
        m.insert("session_token".to_string(), JsonValue::Str(self.session_token.clone()));
        m.insert("mail_email".to_string(), JsonValue::Str(self.mail_email.clone()));
        m.insert("next_outbox_seq".to_string(), JsonValue::Int(self.next_outbox_seq as i64));
        m.insert("next_inbox_id".to_string(), JsonValue::Int(self.next_inbox_id as i64));
        m.insert("restarts".to_string(), JsonValue::Int(self.restarts as i64));
        m.insert("admin_pid".to_string(), JsonValue::Int(self.admin_pid as i64));
        m.insert("admin_name".to_string(), JsonValue::Str(self.admin_name.clone()));
        m.insert("outbox_sent_total".to_string(), JsonValue::Int(self.outbox_sent_total as i64));
        let json = JsonValue::Object(m).to_canonical_json();
        self.vfs_write_file("/data/fed/state.bin", json.as_bytes());
    }

    fn save_contacts(&self) {
        let mut lines = String::new();
        for c in &self.contacts {
            lines.push_str(&format!(
                "{}|{}|{}|{}\n",
                c.alias, c.identity_id, c.domain_id, c.hpke_pk_b64
            ));
        }
        self.vfs_write_file("/data/fed/contacts.bin", lines.as_bytes());
    }

    fn save_outbox(&self) {
        let mut lines = String::new();
        for o in &self.outbox {
            if o.state == 0 {
                lines.push_str(&format!(
                    "{}|{}|{}|{}|{}|{}|{}\n",
                    o.seq, o.recipient_id, o.enc_b64, o.ct_b64, o.aad_b64, o.attempts, o.fed_msg_id
                ));
            }
        }
        self.vfs_write_file("/data/fed/outbox.bin", lines.as_bytes());
    }

    fn save_inbox(&self) {
        let mut lines = String::new();
        for m in &self.inbox {
            let subj_b64 = Base64::encode_string(m.subject.as_bytes());
            let body_b64 = Base64::encode_string(m.body.as_bytes());
            lines.push_str(&format!(
                "{}|{}|{}|{}|{}|{}|{}|{}\n",
                m.local_id,
                m.fed_msg_id,
                m.sender_id,
                m.source_domain,
                m.sec_level,
                if m.acked { 1 } else { 0 },
                subj_b64,
                body_b64
            ));
        }
        self.vfs_write_file("/data/fed/inbox.bin", lines.as_bytes());
    }

    fn load_all(&mut self) {
        if let Some(raw) = self.vfs_read_file("/data/fed/state.bin") {
            if let Ok(s) = core::str::from_utf8(&raw) {
                if let Ok(v) = JsonValue::parse(s) {
                    if let Some(ip_s) = json_str(&v, "gw_ip") {
                        if let Some(ip) = parse_ipv4(ip_s) {
                            self.gw_ip = ip;
                        }
                    }
                    if let Some(p) = json_int(&v, "gw_port") {
                        self.gw_port = p as u16;
                    }
                    if let Some(sni) = json_str(&v, "gw_sni") {
                        self.gw_sni = sni.to_string();
                    }
                    if let Some(d) = json_str(&v, "domain_id") {
                        self.domain_id = d.to_string();
                    }
                    if let Some(t) = json_str(&v, "treaty_id") {
                        self.treaty_id = t.to_string();
                    }
                    self.bound = json_bool(&v, "bound").unwrap_or(false);
                    self.auth_ok = json_bool(&v, "auth_ok").unwrap_or(false);
                    if let Some(id) = json_str(&v, "identity_id") {
                        self.identity_id = id.to_string();
                    }
                    if let Some(kid) = json_str(&v, "identity_key_id") {
                        self.identity_key_id = kid.to_string();
                    }
                    if let Some(b64) = json_str(&v, "ed25519_sk") {
                        if let Ok(vec) = Base64::decode_vec(b64) {
                            if vec.len() == 32 {
                                self.ed25519_sk.copy_from_slice(&vec);
                            }
                        }
                    }
                    if let Some(b64) = json_str(&v, "hpke_sk") {
                        if let Ok(vec) = Base64::decode_vec(b64) {
                            if vec.len() == 32 {
                                self.hpke_sk.copy_from_slice(&vec);
                            }
                        }
                    }
                    if let Some(b64) = json_str(&v, "hpke_pk") {
                        if let Ok(vec) = Base64::decode_vec(b64) {
                            if vec.len() == 32 {
                                self.hpke_pk.copy_from_slice(&vec);
                            }
                        }
                    }
                    if let Some(tok) = json_str(&v, "session_token") {
                        self.session_token = tok.to_string();
                    }
                    if let Some(em) = json_str(&v, "mail_email") {
                        self.mail_email = em.to_string();
                    }
                    if let Some(n) = json_int(&v, "next_outbox_seq") {
                        self.next_outbox_seq = (n as u32).max(1);
                    }
                    if let Some(n) = json_int(&v, "next_inbox_id") {
                        self.next_inbox_id = (n as u32).max(1);
                    }
                    if let Some(r) = json_int(&v, "restarts") {
                        self.restarts = (r as u32).saturating_add(1);
                    }
                    if let Some(apid) = json_int(&v, "admin_pid") {
                        self.admin_pid = apid.max(0) as u32;
                    }
                    if let Some(an) = json_str(&v, "admin_name") {
                        self.admin_name = an.to_string();
                    }
                    if let Some(st) = json_int(&v, "outbox_sent_total") {
                        self.outbox_sent_total = st as u32;
                    }
                    self.save_state();
                    self.audit(LOG_LEVEL_INFO, "[svc:fed] recovered_state_from_vfs");
                }
            }
        }
        if let Some(raw) = self.vfs_read_file("/data/fed/contacts.bin") {
            if let Ok(text) = core::str::from_utf8(&raw) {
                for line in text.lines() {
                    let parts: Vec<&str> = line.split('|').collect();
                    if parts.len() == 4 {
                        if let Ok(pk) = HpkePublicKey32::from_base64(parts[3]) {
                            self.contacts.push(ContactEntry {
                                alias: parts[0].to_string(),
                                identity_id: parts[1].to_string(),
                                domain_id: parts[2].to_string(),
                                hpke_pk_b64: parts[3].to_string(),
                                hpke_pk: pk.0,
                            });
                        }
                    }
                }
            }
        }
        if let Some(raw) = self.vfs_read_file("/data/fed/outbox.bin") {
            if let Ok(text) = core::str::from_utf8(&raw) {
                for line in text.lines() {
                    let parts: Vec<&str> = line.split('|').collect();
                    if parts.len() >= 6 {
                        if let (Ok(seq), Ok(att)) =
                            (parts[0].parse::<u32>(), parts[5].parse::<u32>())
                        {
                            self.outbox.push(OutboxEntry {
                                seq,
                                recipient_id: parts[1].to_string(),
                                enc_b64: parts[2].to_string(),
                                ct_b64: parts[3].to_string(),
                                aad_b64: parts[4].to_string(),
                                attempts: att,
                                state: 0,
                                fed_msg_id: parts.get(6).copied().unwrap_or("").to_string(),
                            });
                        }
                    }
                }
            }
        }
        if let Some(raw) = self.vfs_read_file("/data/fed/inbox.bin") {
            if let Ok(text) = core::str::from_utf8(&raw) {
                for line in text.lines() {
                    let parts: Vec<&str> = line.split('|').collect();
                    if parts.len() == 8 {
                        if let (Ok(lid), Ok(sec), Ok(sb), Ok(bb)) = (
                            parts[0].parse::<u32>(),
                            parts[4].parse::<u8>(),
                            Base64::decode_vec(parts[6]),
                            Base64::decode_vec(parts[7]),
                        ) {
                            let subject = String::from_utf8(sb).unwrap_or_default();
                            let body = String::from_utf8(bb).unwrap_or_default();
                            self.inbox.push(InboxEntry {
                                local_id: lid,
                                fed_msg_id: parts[1].to_string(),
                                sender_id: parts[2].to_string(),
                                source_domain: parts[3].to_string(),
                                sec_level: sec,
                                acked: parts[5] == "1",
                                subject,
                                body,
                            });
                        }
                    }
                }
            }
        }
    }

    // ---- Per-PID Capability ACL & Dead-PID Sweep ----

    fn proc_name(pid: u32) -> Option<String> {
        if pid == 0 {
            return None;
        }
        for slot in 0..32usize {
            let mut pi = ProcInfo::empty();
            if sysinfo_proc(slot, &mut pi) == E_OK && pi.state == 1 && pi.pid == pid {
                let len = pi.name.iter().position(|&b| b == 0).unwrap_or(pi.name.len());
                return core::str::from_utf8(&pi.name[..len]).ok().map(|s| s.to_string());
            }
        }
        None
    }

    fn is_pid_alive(pid: u32) -> bool {
        Self::proc_name(pid).is_some()
    }

    fn sweep_dead_grants(&mut self) {
        for g in self.grants.iter_mut() {
            if g.used && !Self::is_pid_alive(g.pid) {
                *g = AppGrant::empty();
            }
        }
    }

    fn has_live_admin(&self) -> bool {
        for g in &self.grants {
            if g.used && (g.caps & FED_CAP_ADMIN) != 0 && Self::is_pid_alive(g.pid) {
                return true;
            }
        }
        false
    }

    fn has_any_cap(&self, pid: u32, any_mask: u32) -> bool {
        for g in &self.grants {
            if g.used && g.pid == pid && (g.caps & any_mask) != 0 {
                return true;
            }
        }
        false
    }

    fn grant_pid(&mut self, pid: u32, caps: u32, quota_limit: u32) -> i64 {
        self.sweep_dead_grants();
        for g in self.grants.iter_mut() {
            if g.used && g.pid == pid {
                g.caps = caps;
                g.quota_limit = quota_limit;
                g.quota_used = 0;
                return E_OK;
            }
        }
        for g in self.grants.iter_mut() {
            if !g.used {
                *g = AppGrant {
                    used: true,
                    pid,
                    caps,
                    quota_limit,
                    quota_used: 0,
                };
                return E_OK;
            }
        }
        E_NOMEM
    }

    fn check_cap(&mut self, pid: u32, required: u32, consume_quota: bool) -> bool {
        for g in self.grants.iter_mut() {
            if g.used && g.pid == pid {
                if (g.caps & required) != required {
                    self.auth_denies = self.auth_denies.saturating_add(1);
                    return false;
                }
                if consume_quota && g.quota_limit > 0 && g.quota_used >= g.quota_limit {
                    self.auth_denies = self.auth_denies.saturating_add(1);
                    return false;
                }
                if consume_quota {
                    g.quota_used = g.quota_used.saturating_add(1);
                }
                return true;
            }
        }
        self.auth_denies = self.auth_denies.saturating_add(1);
        false
    }

    // ---- Real TLS 1.3 Transport Helper ----

    fn tls_request(
        &mut self,
        method: &str,
        path: &str,
        bearer: Option<&str>,
        body: Option<&str>,
    ) -> Result<(u16, String), i64> {
        let base_url = format!("https://{}:{}", self.gw_sni, self.gw_port);
        let mut tr = VeltrixFedTlsTransport::new(&base_url, self.gw_ip, &TRUSTED_CAS)
            .map_err(|_| E_INVAL)?;
        match tr.request_json(method, path, bearer, body) {
            Ok(pair) => {
                self.tls_ok = self.tls_ok.saturating_add(1);
                self.online = true;
                Ok(pair)
            }
            Err(_) => {
                self.tls_fail = self.tls_fail.saturating_add(1);
                self.online = false;
                Err(E_IO)
            }
        }
    }

    // ---- Operations ----

    fn op_config(&mut self, req: &str) -> Result<String, i64> {
        // Format: ip|port|sni|domain_id|treaty_id
        let parts: Vec<&str> = req.trim().split('|').collect();
        if parts.len() != 5 {
            return Err(E_INVAL);
        }
        let ip = parse_ipv4(parts[0]).ok_or(E_INVAL)?;
        let port = parts[1].parse::<u16>().map_err(|_| E_INVAL)?;
        if parts[2].is_empty() || parts[3].is_empty() || parts[4].is_empty() {
            return Err(E_INVAL);
        }
        self.gw_ip = ip;
        self.gw_port = port;
        self.gw_sni = parts[2].to_string();
        self.domain_id = parts[3].to_string();
        self.treaty_id = parts[4].to_string();
        let (st, _body) = self.tls_request("GET", "/health", None, None)?;
        if st != 200 {
            return Err(E_IO);
        }
        self.save_state();
        self.audit(LOG_LEVEL_INFO, "[svc:fed] gateway_configured_tls13");
        Ok(format!(
            "OK|TLS1.3|gw={}.{}.{}.{}:{}|domain={}|treaty={}",
            ip[0], ip[1], ip[2], ip[3], port, self.domain_id, self.treaty_id
        ))
    }

    fn op_identity_bind(&mut self, display_name: &str) -> Result<String, i64> {
        let name = display_name.trim();
        if name.is_empty() || name.len() > 64 {
            return Err(E_INVAL);
        }
        // 1. Generate endpoint-owned Ed25519 + X25519 HPKE keypairs via SYS_GETRANDOM (fail-closed)
        let mut ed_seed = [0u8; 32];
        vos_fed_rng(&mut ed_seed).map_err(|_| E_AGAIN)?;
        let ed_sk = SigningKey::from_bytes(&ed_seed);
        let ed_pk_b64url = Base64UrlUnpadded::encode_string(ed_sk.verifying_key().as_bytes());
        let (hpke_sk, hpke_pk) =
            NativeHpkeEndpoint::generate_keypair(vos_fed_rng).map_err(|_| E_AGAIN)?;
        let hpke_pk_b64 = hpke_pk.to_base64();

        // 2. Register endpoint-owned identity (ONLY public_key transmitted; private_key_stored == false!)
        let mut reg_map = BTreeMap::new();
        reg_map.insert("identity_type".to_string(), JsonValue::Str("HUMAN".to_string()));
        reg_map.insert("display_name".to_string(), JsonValue::Str(name.to_string()));
        reg_map.insert("public_key".to_string(), JsonValue::Str(ed_pk_b64url));
        let reg_body = JsonValue::Object(reg_map).to_canonical_json();
        let (st, reg_resp) =
            self.tls_request("POST", "/v1/identity/register", None, Some(&reg_body))?;
        if st != 200 {
            return Err(E_IO);
        }
        let reg_json = JsonValue::parse(&reg_resp).map_err(|_| E_IO)?;
        let ident = reg_json
            .as_object()
            .and_then(|o| o.get("identity"))
            .ok_or(E_IO)?;
        if json_bool(ident, "private_key_stored").unwrap_or(true) {
            // Security invariant: server MUST NOT hold VOS private key!
            return Err(E_PERM);
        }
        let identity_id = json_str(ident, "identity_id").ok_or(E_IO)?.to_string();
        let key_id = ident
            .as_object()
            .and_then(|o| o.get("keys"))
            .and_then(|k| match k {
                JsonValue::Array(arr) => arr.first(),
                _ => None,
            })
            .and_then(|k0| json_str(k0, "key_id"))
            .ok_or(E_IO)?
            .to_string();

        // 3. Authenticate locally via Ed25519 challenge-response
        self.ed25519_sk = ed_seed;
        self.hpke_sk = hpke_sk.0;
        self.hpke_pk = hpke_pk.0;
        self.identity_id = identity_id.clone();
        self.identity_key_id = key_id.clone();
        self.do_challenge_verify()?;

        // 4. Register VOS X25519 HPKE public key in Federation Vault (private key stays strictly in EL0)
        let mut vk_map = BTreeMap::new();
        vk_map.insert("owner_identity_id".to_string(), JsonValue::Str(identity_id.clone()));
        vk_map.insert("domain_id".to_string(), JsonValue::Str(self.domain_id.clone()));
        vk_map.insert("key_type".to_string(), JsonValue::Str("identity_encryption".to_string()));
        vk_map.insert("algorithm".to_string(), JsonValue::Str("X25519".to_string()));
        vk_map.insert("key_purpose".to_string(), JsonValue::Str("e2e".to_string()));
        vk_map.insert("public_key".to_string(), JsonValue::Str(hpke_pk_b64.clone()));
        vk_map.insert(
            "secure_storage_reference".to_string(),
            JsonValue::Str("vos://el0/svc_federation".to_string()),
        );
        let mut tb = BTreeMap::new();
        tb.insert("confirmed".to_string(), JsonValue::Bool(true));
        tb.insert("source".to_string(), JsonValue::Str("vos.native".to_string()));
        vk_map.insert("trust_binding".to_string(), JsonValue::Object(tb));
        let vk_body = JsonValue::Object(vk_map).to_canonical_json();
        let tok = self.session_token.clone();
        let (vst, _) =
            self.tls_request("POST", "/v1/vault/keys/register", Some(&tok), Some(&vk_body))?;
        if vst != 200 {
            return Err(E_IO);
        }

        self.bound = true;
        self.save_state();
        self.audit(LOG_LEVEL_INFO, "[svc:fed] identity_bound_endpoint_keys");
        Ok(format!(
            "BOUND|id={}|key={}|hpke_pk={}",
            identity_id, key_id, hpke_pk_b64
        ))
    }

    fn do_challenge_verify(&mut self) -> Result<(), i64> {
        let mut ch_map = BTreeMap::new();
        ch_map.insert("identity_id".to_string(), JsonValue::Str(self.identity_id.clone()));
        ch_map.insert("key_id".to_string(), JsonValue::Str(self.identity_key_id.clone()));
        ch_map.insert("service".to_string(), JsonValue::Str("veltrix-federation".to_string()));
        ch_map.insert("purpose".to_string(), JsonValue::Str("auth".to_string()));
        let ch_body = JsonValue::Object(ch_map).to_canonical_json();
        let (cst, ch_resp) =
            self.tls_request("POST", "/v1/identity/challenge", None, Some(&ch_body))?;
        if cst == 403 {
            self.auth_ok = false;
            return Err(E_PERM);
        }
        if cst != 200 {
            return Err(E_IO);
        }
        let ch_json = JsonValue::parse(&ch_resp).map_err(|_| E_IO)?;
        let ch_obj = ch_json
            .as_object()
            .and_then(|o| o.get("challenge"))
            .ok_or(E_IO)?;
        let challenge = IdentityChallenge {
            challenge_id: json_str(ch_obj, "challenge_id").ok_or(E_IO)?.to_string(),
            identity_id: self.identity_id.clone(),
            key_id: self.identity_key_id.clone(),
            challenge: json_str(ch_obj, "challenge").ok_or(E_IO)?.to_string(),
            service: json_str(ch_obj, "service").unwrap_or("veltrix-federation").to_string(),
            purpose: json_str(ch_obj, "purpose").unwrap_or("auth").to_string(),
            expires_at: json_str(ch_obj, "expires_at").ok_or(E_IO)?.to_string(),
        };
        let canonical = challenge.canonical_signing_bytes();
        let ed_sk = SigningKey::from_bytes(&self.ed25519_sk);
        let sig = ed_sk.sign(canonical.as_bytes());
        let sig_b64 = Base64UrlUnpadded::encode_string(&sig.to_bytes());

        let mut v_map = BTreeMap::new();
        v_map.insert("identity_id".to_string(), JsonValue::Str(self.identity_id.clone()));
        v_map.insert("key_id".to_string(), JsonValue::Str(self.identity_key_id.clone()));
        v_map.insert("challenge_id".to_string(), JsonValue::Str(challenge.challenge_id));
        v_map.insert("signature".to_string(), JsonValue::Str(sig_b64));
        let v_body = JsonValue::Object(v_map).to_canonical_json();
        let (vst, v_resp) =
            self.tls_request("POST", "/v1/identity/verify", None, Some(&v_body))?;
        if vst == 403 {
            self.auth_ok = false;
            return Err(E_PERM);
        }
        if vst != 200 {
            return Err(E_IO);
        }
        let v_json = JsonValue::parse(&v_resp).map_err(|_| E_IO)?;
        let tok = json_str(&v_json, "session_token").ok_or(E_IO)?.to_string();
        self.session_token = tok;
        self.auth_ok = true;
        Ok(())
    }

    fn op_contact_upsert(&mut self, req: &str) -> Result<String, i64> {
        // alias|identity_id|domain_id|hpke_pk_b64
        let parts: Vec<&str> = req.trim().split('|').collect();
        if parts.len() != 4 {
            return Err(E_INVAL);
        }
        let pk = HpkePublicKey32::from_base64(parts[3]).map_err(|_| E_INVAL)?;
        if pk.0 == [0u8; 32] {
            return Err(E_INVAL); // Reject low-order all-zero X25519 key
        }
        // Detect anomalous key substitution for existing pinned identity_id
        for c in &self.contacts {
            if c.identity_id == parts[1] {
                if c.hpke_pk != pk.0 {
                    self.audit(LOG_LEVEL_WARN, "[svc:fed] anomalous_contact_key_change");
                    return Err(E_PERM);
                }
                return Ok(format!("CONTACT_PINNED|{}|{}", c.alias, c.identity_id));
            }
        }
        if self.contacts.len() >= MAX_CONTACTS {
            return Err(E_NOMEM);
        }
        self.contacts.push(ContactEntry {
            alias: parts[0].to_string(),
            identity_id: parts[1].to_string(),
            domain_id: parts[2].to_string(),
            hpke_pk_b64: parts[3].to_string(),
            hpke_pk: pk.0,
        });
        self.save_contacts();
        Ok(format!("CONTACT_OK|{}|{}", parts[0], parts[1]))
    }

    fn op_contact_sync(&mut self, req: &str) -> Result<String, i64> {
        // alias|identity_id|domain_id -> queries Vault public keys over TLS 1.3
        let parts: Vec<&str> = req.trim().split('|').collect();
        if parts.len() != 3 || !self.auth_ok {
            return Err(E_INVAL);
        }
        let path = format!("/v1/vault/identities/{}/public-keys", parts[1]);
        let tok = self.session_token.clone();
        let (st, resp) = self.tls_request("GET", &path, Some(&tok), None)?;
        if st != 200 {
            return Err(E_NOTFOUND);
        }
        let v = JsonValue::parse(&resp).map_err(|_| E_IO)?;
        let keys = v
            .as_object()
            .and_then(|o| o.get("public_keys").or_else(|| o.get("keys")))
            .and_then(|k| match k {
                JsonValue::Array(a) => Some(a),
                _ => None,
            })
            .ok_or(E_NOTFOUND)?;
        for k in keys {
            let active = json_str(k, "key_status")
                .or_else(|| json_str(k, "status"))
                .unwrap_or("active")
                == "active";
            let alg = json_str(k, "algorithm").unwrap_or("");
            if active && alg == "X25519" {
                if let Some(pk_b64) = json_str(k, "public_key") {
                    let line = format!("{}|{}|{}|{}", parts[0], parts[1], parts[2], pk_b64);
                    return self.op_contact_upsert(&line);
                }
            }
        }
        Err(E_NOTFOUND)
    }

    fn resolve_contact(&self, alias_or_id: &str) -> Option<&ContactEntry> {
        self.contacts
            .iter()
            .find(|c| c.alias == alias_or_id || c.identity_id == alias_or_id)
    }

    fn send_outbox_entry(&mut self, idx: usize) -> Result<String, i64> {
        let entry = self.outbox[idx].clone();
        let mut em = BTreeMap::new();
        em.insert(
            "suite".to_string(),
            JsonValue::Str("HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305".to_string()),
        );
        em.insert("encapsulated_key".to_string(), JsonValue::Str(entry.enc_b64.clone()));
        em.insert("aad_b64".to_string(), JsonValue::Str(entry.aad_b64.clone()));
        em.insert("security_level".to_string(), JsonValue::Str("HPKE E2EE".to_string()));

        let mut body_map = BTreeMap::new();
        body_map.insert("treaty_id".to_string(), JsonValue::Str(self.treaty_id.clone()));
        body_map.insert(
            "recipient_identity_id".to_string(),
            JsonValue::Str(entry.recipient_id.clone()),
        );
        body_map.insert("encrypted_payload".to_string(), JsonValue::Str(entry.ct_b64.clone()));
        body_map.insert("message_type".to_string(), JsonValue::Str("vmail.hpke".to_string()));
        body_map.insert("encryption_metadata".to_string(), JsonValue::Object(em));
        let body_json = JsonValue::Object(body_map).to_canonical_json();
        let tok = self.session_token.clone();

        self.outbox[idx].attempts = self.outbox[idx].attempts.saturating_add(1);
        match self.tls_request("POST", "/v1/treaty/messages", Some(&tok), Some(&body_json)) {
            Ok((200, resp)) => {
                if let Ok(v) = JsonValue::parse(&resp) {
                    let del_ok = v
                        .as_object()
                        .and_then(|o| o.get("delivery"))
                        .and_then(|d| json_bool(d, "ok"))
                        .unwrap_or(false);
                    let fid = v
                        .as_object()
                        .and_then(|o| o.get("queued"))
                        .and_then(|q| q.as_object())
                        .and_then(|qo| qo.get("envelope"))
                        .and_then(|e| json_str(e, "federation_message_id"))
                        .unwrap_or("unknown")
                        .to_string();
                    if del_ok {
                        self.outbox[idx].state = 1;
                        self.outbox[idx].fed_msg_id = fid.clone();
                        self.outbox_sent_total = self.outbox_sent_total.saturating_add(1);
                        self.save_outbox();
                        self.save_state();
                        return Ok(fid);
                    }
                }
                // Remote peer unreachable -> keep pending for offline flush!
                self.save_outbox();
                Err(E_AGAIN)
            }
            Ok((401, _)) | Ok((403, _)) => {
                // Sovereign / Treaty / Revocation denial -> permanent reject
                self.outbox[idx].state = 2;
                self.save_outbox();
                Err(E_PERM)
            }
            _ => {
                // Network / gateway disconnect -> stay queued offline
                self.save_outbox();
                Err(E_AGAIN)
            }
        }
    }

    fn op_send_hpke(&mut self, req: &str) -> Result<String, i64> {
        // Format: sec_level|recipient_alias_or_id|subject|body
        let mut it = req.splitn(4, '|');
        let sec = it.next().ok_or(E_INVAL)?.trim();
        let rcpt = it.next().ok_or(E_INVAL)?.trim();
        let subj = it.next().ok_or(E_INVAL)?;
        let body = it.next().ok_or(E_INVAL)?;

        // Honest MLS boundary: NEVER fake MLS E2EE!
        if sec.eq_ignore_ascii_case("MLS") || sec == "4" {
            self.audit(LOG_LEVEL_WARN, "[svc:fed] mls_requested_enosys");
            return Err(E_NOSYS);
        }
        if !self.bound || !self.auth_ok {
            return Err(E_PERM);
        }
        let contact = self.resolve_contact(rcpt).ok_or(E_NOTFOUND)?.clone();

        // Seal locally in EL0 using RFC 9180 HPKE (X25519 / HKDF-SHA256 / ChaCha20Poly1305)
        let aad = format!(
            "vf-vault/0.1|{}|{}|{}",
            self.treaty_id, self.identity_id, contact.identity_id
        );
        let plaintext = format!("Subject: {subj}\n\n{body}");
        let pk = HpkePublicKey32(contact.hpke_pk);
        let boxed = NativeHpkeEndpoint::seal(
            vos_fed_rng,
            &pk,
            aad.as_bytes(),
            plaintext.as_bytes(),
        )
        .map_err(|_| E_IO)?;
        self.hpke_seal_ok = self.hpke_seal_ok.saturating_add(1);

        let seq = self.next_outbox_seq;
        self.next_outbox_seq = self.next_outbox_seq.saturating_add(1);
        if self.outbox.len() >= MAX_OUTBOX {
            self.outbox.retain(|o| o.state == 0);
            if self.outbox.len() >= MAX_OUTBOX {
                return Err(E_NOMEM);
            }
        }
        let idx = self.outbox.len();
        self.outbox.push(OutboxEntry {
            seq,
            recipient_id: contact.identity_id.clone(),
            enc_b64: Base64::encode_string(&boxed.encapsulated_key),
            ct_b64: Base64::encode_string(&boxed.ciphertext),
            aad_b64: Base64::encode_string(aad.as_bytes()),
            attempts: 0,
            state: 0,
            fed_msg_id: String::new(),
        });
        self.save_outbox();
        self.save_state();

        match self.send_outbox_entry(idx) {
            Ok(fid) => Ok(format!("SENT|HPKE E2EE|seq={seq}|id={fid}")),
            Err(E_PERM) => Err(E_PERM),
            Err(_) => Ok(format!("QUEUED_OFFLINE|HPKE E2EE|seq={seq}")),
        }
    }

    fn op_flush(&mut self) -> Result<String, i64> {
        if !self.bound || !self.auth_ok {
            return Err(E_PERM);
        }
        let mut sent_now = 0u32;
        let mut rejected = 0u32;
        let mut pending = 0u32;
        for idx in 0..self.outbox.len() {
            if self.outbox[idx].state != 0 {
                continue;
            }
            match self.send_outbox_entry(idx) {
                Ok(_) => {
                    sent_now += 1;
                    self.offline_flushed = self.offline_flushed.saturating_add(1);
                }
                Err(E_PERM) => rejected += 1,
                Err(_) => pending += 1,
            }
        }
        self.outbox.retain(|o| o.state == 0);
        self.save_outbox();
        Ok(format!("FLUSH|sent={sent_now}|pending={pending}|rejected={rejected}"))
    }

    fn op_poll_inbox(&mut self) -> Result<String, i64> {
        if !self.bound || !self.auth_ok {
            return Err(E_PERM);
        }
        let tok = self.session_token.clone();
        let (st, resp) = self.tls_request("GET", "/v1/pulse/inbox?limit=16", Some(&tok), None)?;
        if st == 401 || st == 403 {
            self.auth_ok = false;
            return Err(E_PERM);
        }
        if st != 200 {
            return Err(E_IO);
        }
        let v = JsonValue::parse(&resp).map_err(|_| E_IO)?;
        let msgs = v
            .as_object()
            .and_then(|o| o.get("messages"))
            .and_then(|m| match m {
                JsonValue::Array(a) => Some(a.clone()),
                _ => None,
            })
            .unwrap_or_default();

        let mut received_new = 0u32;
        let mut failed_open = 0u32;
        let sk = HpkeSecretKey(self.hpke_sk);

        for m in msgs {
            let mid = match json_str(&m, "message_id") {
                Some(s) => s.to_string(),
                None => continue,
            };
            if self.inbox.iter().any(|x| x.fed_msg_id == mid) {
                self.dedup_drops = self.dedup_drops.saturating_add(1);
                // Re-ack in case previous ack was lost before disconnect
                let ack_path = format!("/v1/pulse/messages/{mid}/ack");
                let _ = self.tls_request(
                    "POST",
                    &ack_path,
                    Some(&tok),
                    Some("{\"level\":\"acknowledged\"}"),
                );
                continue;
            }
            let sender = json_str(&m, "sender_identity_id").unwrap_or("unknown").to_string();
            let ct_b64 = match json_str(&m, "ciphertext") {
                Some(s) => s,
                None => continue,
            };
            let meta = m.as_object().and_then(|o| o.get("encryption_metadata"));
            let enc_b64 = match meta.and_then(|mm| json_str(mm, "encapsulated_key")) {
                Some(s) => s,
                None => {
                    failed_open += 1;
                    self.hpke_open_fail = self.hpke_open_fail.saturating_add(1);
                    continue;
                }
            };
            let aad_b64 = meta.and_then(|mm| json_str(mm, "aad_b64")).unwrap_or("");
            let src_dom = meta
                .and_then(|mm| json_str(mm, "source_domain_id"))
                .unwrap_or("remote")
                .to_string();

            let enc_vec = match Base64::decode_vec(enc_b64) {
                Ok(b) if b.len() == 32 => b,
                _ => {
                    failed_open += 1;
                    self.hpke_open_fail = self.hpke_open_fail.saturating_add(1);
                    continue;
                }
            };
            let mut enc = [0u8; 32];
            enc.copy_from_slice(&enc_vec);
            let ct = match Base64::decode_vec(ct_b64) {
                Ok(b) => b,
                Err(_) => {
                    failed_open += 1;
                    self.hpke_open_fail = self.hpke_open_fail.saturating_add(1);
                    continue;
                }
            };
            let aad = Base64::decode_vec(aad_b64).unwrap_or_default();

            let boxed = HpkeSealedBox {
                encapsulated_key: enc,
                ciphertext: ct,
            };
            match NativeHpkeEndpoint::open(&sk, &aad, &boxed) {
                Ok(pt_bytes) => {
                    self.hpke_open_ok = self.hpke_open_ok.saturating_add(1);
                    let pt_str = String::from_utf8(pt_bytes).unwrap_or_else(|_| String::from("<bin>"));
                    let (subj, body) = if let Some(rest) = pt_str.strip_prefix("Subject: ") {
                        if let Some((s, b)) = rest.split_once("\n\n") {
                            (s.to_string(), b.to_string())
                        } else {
                            (rest.to_string(), String::new())
                        }
                    } else {
                        (String::from("(federation)"), pt_str)
                    };

                    // Send real Pulse ACK over TLS 1.3
                    let ack_path = format!("/v1/pulse/messages/{mid}/ack");
                    let acked = matches!(
                        self.tls_request(
                            "POST",
                            &ack_path,
                            Some(&tok),
                            Some("{\"level\":\"acknowledged\"}"),
                        ),
                        Ok((200, _))
                    );

                    if self.inbox.len() >= MAX_INBOX {
                        self.inbox.remove(0);
                    }
                    let lid = self.next_inbox_id;
                    self.next_inbox_id = self.next_inbox_id.saturating_add(1);
                    self.inbox.push(InboxEntry {
                        local_id: lid,
                        fed_msg_id: mid,
                        sender_id: sender,
                        source_domain: src_dom,
                        sec_level: FED_SEC_HPKE_E2EE,
                        acked,
                        subject: subj,
                        body,
                    });
                    received_new += 1;
                }
                Err(_) => {
                    failed_open += 1;
                    self.hpke_open_fail = self.hpke_open_fail.saturating_add(1);
                }
            }
        }
        if received_new > 0 {
            self.save_inbox();
            self.save_state();
        }
        Ok(format!(
            "POLL|new={received_new}|total={}|open_fail={failed_open}|dedup={}",
            self.inbox.len(),
            self.dedup_drops
        ))
    }

    fn op_inbox_search(&self, query: &str) -> String {
        let q = query.trim();
        let mut out = String::new();
        for m in &self.inbox {
            if !q.is_empty()
                && !m.subject.contains(q)
                && !m.body.contains(q)
                && !m.sender_id.contains(q)
                && !m.fed_msg_id.contains(q)
            {
                continue;
            }
            let sec_label = match m.sec_level {
                FED_SEC_LOCAL => "LOCAL",
                FED_SEC_TLS => "TLS",
                FED_SEC_HPKE_E2EE => "HPKE E2EE",
                _ => "UNKNOWN",
            };
            let line = format!(
                "#{} [{}] ack={} from={} dom={} subj={} | {}\n",
                m.local_id,
                sec_label,
                if m.acked { "YES" } else { "NO" },
                m.sender_id,
                m.source_domain,
                m.subject,
                m.body
            );
            if out.len() + line.len() >= FED_SHM_MAX - 64 {
                break;
            }
            out.push_str(&line);
        }
        if out.is_empty() {
            out.push_str("(empty)\n");
        }
        out
    }

    fn op_contact_list(&self) -> String {
        let mut out = String::new();
        for c in &self.contacts {
            out.push_str(&format!(
                "{} | {} | {} | pk={}\n",
                c.alias, c.identity_id, c.domain_id, c.hpke_pk_b64
            ));
        }
        if out.is_empty() {
            out.push_str("(no contacts)\n");
        }
        out
    }

    fn op_stats(&self) -> String {
        let active_grants = self.grants.iter().filter(|g| g.used).count();
        let pending = self.outbox.iter().filter(|o| o.state == 0).count();
        format!(
            "online={} bound={} auth_ok={} id={} mail={} domain={} treaty={} tls_ok={} tls_fail={} hpke_seal={} hpke_open={} hpke_fail={} shm_maps={} shm_unmaps={} outbox_pending={} outbox_sent={} offline_flushed={} inbox={} dedup={} auth_denies={} grants={} restarts={} sec=[LOCAL:OK,STANDARD_CLEAR:OK,STANDARD_TLS:OK,TLS:OK,HPKE_E2EE:OK,MLS_E2EE:E_NOSYS]\n",
            self.online as u8,
            self.bound as u8,
            self.auth_ok as u8,
            if self.identity_id.is_empty() { "-" } else { &self.identity_id },
            if self.mail_email.is_empty() { "-" } else { &self.mail_email },
            if self.domain_id.is_empty() { "-" } else { &self.domain_id },
            if self.treaty_id.is_empty() { "-" } else { &self.treaty_id },
            self.tls_ok,
            self.tls_fail,
            self.hpke_seal_ok,
            self.hpke_open_ok,
            self.hpke_open_fail,
            self.shm_maps,
            self.shm_unmaps,
            pending,
            self.outbox_sent_total,
            self.offline_flushed,
            self.inbox.len(),
            self.dedup_drops,
            self.auth_denies,
            active_grants,
            self.restarts,
        )
    }

    // ---- Phase 7 V-Mail Global Mail Ops (SMTP/IMAP/JMAP + Dual-System Smart Routing) ----

    fn open_hpke_json(&mut self, env: &JsonValue) -> Option<(String, String)> {
        let enc_b64 = json_str(env, "encapsulated_key")?;
        let ct_b64 = json_str(env, "ciphertext")?;
        let aad_b64 = json_str(env, "aad_b64").unwrap_or("");
        let enc_vec = Base64::decode_vec(enc_b64).ok()?;
        if enc_vec.len() != 32 {
            self.hpke_open_fail = self.hpke_open_fail.saturating_add(1);
            return None;
        }
        let mut enc = [0u8; 32];
        enc.copy_from_slice(&enc_vec);
        let ct = Base64::decode_vec(ct_b64).ok()?;
        let aad = Base64::decode_vec(aad_b64).unwrap_or_default();
        let sk = HpkeSecretKey(self.hpke_sk);
        let boxed = HpkeSealedBox {
            encapsulated_key: enc,
            ciphertext: ct,
        };
        match NativeHpkeEndpoint::open(&sk, &aad, &boxed) {
            Ok(pt) => {
                self.hpke_open_ok = self.hpke_open_ok.saturating_add(1);
                let pt_str = String::from_utf8(pt).unwrap_or_else(|_| String::from("<bin>"));
                if let Some(rest) = pt_str.strip_prefix("Subject: ") {
                    if let Some((s, b)) = rest.split_once("\n\n") {
                        return Some((s.to_string(), b.to_string()));
                    }
                    return Some((rest.to_string(), String::new()));
                }
                Some((String::from("(hpke)"), pt_str))
            }
            Err(_) => {
                self.hpke_open_fail = self.hpke_open_fail.saturating_add(1);
                None
            }
        }
    }

    fn op_mail_bind(&mut self, req: &str) -> Result<String, i64> {
        let mut it = req.splitn(2, '|');
        let email = it.next().ok_or(E_INVAL)?.trim();
        let pw = it.next().unwrap_or("-").trim();
        if email.is_empty() || !email.contains('@') || pw.is_empty() {
            return Err(E_INVAL);
        }
        if !self.bound || !self.auth_ok {
            return Err(E_PERM);
        }
        let hpke_pk_b64 = Base64::encode_string(&self.hpke_pk);
        let mut m = BTreeMap::new();
        m.insert("account".to_string(), JsonValue::Str(email.to_string()));
        m.insert("identity_id".to_string(), JsonValue::Str(self.identity_id.clone()));
        m.insert("vault_hpke_pk".to_string(), JsonValue::Str(hpke_pk_b64));
        m.insert("routing_policy".to_string(), JsonValue::Str("auto".to_string()));
        if pw != "-" {
            m.insert("account_password".to_string(), JsonValue::Str(pw.to_string()));
        }
        let body = JsonValue::Object(m).to_canonical_json();
        let tok = self.session_token.clone();
        let (st, resp) = self.tls_request("POST", "/v1/mail/bindings", Some(&tok), Some(&body))?;
        if st == 401 || st == 403 {
            return Err(E_PERM);
        }
        if st == 404 {
            return Err(E_NOTFOUND);
        }
        if st != 200 {
            return Err(E_IO);
        }
        let v = JsonValue::parse(&resp).map_err(|_| E_IO)?;
        let acc = v.as_object().and_then(|o| o.get("account")).ok_or(E_IO)?;
        let bound_addr = json_str(acc, "email_address").unwrap_or(email).to_string();
        self.mail_email = bound_addr.clone();
        self.save_state();
        self.audit(LOG_LEVEL_INFO, "[svc:fed] vmail_global_bound");
        Ok(format!("MAIL_BOUND|email={bound_addr}|id={}", self.identity_id))
    }

    fn op_mail_route(&mut self, req: &str) -> Result<String, i64> {
        let mut parts = req.trim().split('|');
        let to = parts.next().unwrap_or("").trim();
        let policy = parts.next().unwrap_or("auto").trim();
        let sec_req = parts.next().unwrap_or("").trim();
        if to.is_empty() {
            return Err(E_INVAL);
        }
        if sec_req.eq_ignore_ascii_case("mls") || sec_req.eq_ignore_ascii_case("FEDERATION MLS E2EE") {
            return Err(E_NOSYS);
        }
        if !self.bound || !self.auth_ok {
            return Err(E_PERM);
        }
        let mut path = format!("/v1/mail/resolve-route?to={}", url_encode(to));
        if !policy.is_empty() {
            path.push_str("&policy=");
            path.push_str(&url_encode(policy));
        }
        if !sec_req.is_empty() {
            path.push_str("&security=");
            path.push_str(&url_encode(sec_req));
        }
        let tok = self.session_token.clone();
        let (st, resp) = self.tls_request("GET", &path, Some(&tok), None)?;
        if st == 401 || st == 403 {
            self.auth_ok = false;
            return Err(E_PERM);
        }
        if st != 200 {
            return Err(E_IO);
        }
        let v = JsonValue::parse(&resp).map_err(|_| E_IO)?;
        let route = v.as_object().and_then(|o| o.get("route")).ok_or(E_IO)?;
        let avail = json_bool(route, "available").unwrap_or(false);
        let chan = json_str(route, "channel").unwrap_or("unknown");
        let sec = json_str(route, "security_level").unwrap_or("UNKNOWN");
        let errno = json_str(route, "errno").unwrap_or("");
        if !avail && errno == "E_NOSYS" {
            return Err(E_NOSYS);
        }
        Ok(format!(
            "ROUTE|sec={sec}|channel={chan}|available={avail}{}",
            if errno.is_empty() {
                String::new()
            } else {
                format!("|errno={errno}")
            }
        ))
    }

    fn op_mail_send(&mut self, req: &str) -> Result<String, i64> {
        // Format: mode|to|subj|body (mode = auto | standard | hpke | mls)
        let mut it = req.splitn(4, '|');
        let mode = it.next().ok_or(E_INVAL)?.trim();
        let to = it.next().ok_or(E_INVAL)?.trim();
        let subj = it.next().ok_or(E_INVAL)?;
        let body = it.next().ok_or(E_INVAL)?;

        if mode.eq_ignore_ascii_case("mls") {
            self.audit(LOG_LEVEL_WARN, "[svc:fed] mail_mls_enosys");
            return Err(E_NOSYS);
        }
        if to.is_empty() || !self.bound || !self.auth_ok {
            return Err(if to.is_empty() { E_INVAL } else { E_PERM });
        }

        let policy = match mode {
            "standard" => "standard_only",
            "hpke" => "federation_required",
            _ => "auto",
        };
        let route_path = format!(
            "/v1/mail/resolve-route?to={}&policy={}",
            url_encode(to),
            url_encode(policy)
        );
        let tok = self.session_token.clone();
        let (rst, rresp) = self.tls_request("GET", &route_path, Some(&tok), None)?;
        if rst == 401 || rst == 403 {
            self.auth_ok = false;
            return Err(E_PERM);
        }
        if rst != 200 {
            return Err(E_IO);
        }
        let rv = JsonValue::parse(&rresp).map_err(|_| E_IO)?;
        let route = rv.as_object().and_then(|o| o.get("route")).ok_or(E_IO)?;
        if !json_bool(route, "available").unwrap_or(false) {
            return Err(if json_str(route, "errno") == Some("E_NOSYS") {
                E_NOSYS
            } else {
                E_PERM
            });
        }

        let chan = json_str(route, "channel").unwrap_or("standard_smtp");
        if chan == "federation_hpke_e2ee" {
            let peer_id = json_str(route, "peer_identity_id").ok_or(E_IO)?;
            let peer_pk_b64 = json_str(route, "peer_hpke_pk").ok_or(E_IO)?;
            let pk = HpkePublicKey32::from_base64(peer_pk_b64).map_err(|_| E_IO)?;
            let aad = format!("vf-mail/v1|{}|{}", self.identity_id, peer_id);
            let plaintext = format!("Subject: {subj}\n\n{body}");
            let boxed = NativeHpkeEndpoint::seal(
                vos_fed_rng,
                &pk,
                aad.as_bytes(),
                plaintext.as_bytes(),
            )
            .map_err(|_| E_IO)?;
            self.hpke_seal_ok = self.hpke_seal_ok.saturating_add(1);

            let mut env_m = BTreeMap::new();
            env_m.insert(
                "suite".to_string(),
                JsonValue::Str("HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305".to_string()),
            );
            env_m.insert(
                "encapsulated_key".to_string(),
                JsonValue::Str(Base64::encode_string(&boxed.encapsulated_key)),
            );
            env_m.insert(
                "ciphertext".to_string(),
                JsonValue::Str(Base64::encode_string(&boxed.ciphertext)),
            );
            env_m.insert(
                "aad_b64".to_string(),
                JsonValue::Str(Base64::encode_string(aad.as_bytes())),
            );
            let mut sm = BTreeMap::new();
            sm.insert("to".to_string(), JsonValue::Array(vec![JsonValue::Str(to.to_string())]));
            sm.insert("policy".to_string(), JsonValue::Str("federation_required".to_string()));
            sm.insert("hpke_envelope".to_string(), JsonValue::Object(env_m));
            let sbody = JsonValue::Object(sm).to_canonical_json();
            let (st, sresp) = self.tls_request("POST", "/v1/mail/send", Some(&tok), Some(&sbody))?;
            if st == 401 || st == 403 {
                return Err(E_PERM);
            }
            if st != 200 {
                return Err(E_IO);
            }
            let sv = JsonValue::parse(&sresp).map_err(|_| E_IO)?;
            let fmid = json_str(&sv, "federation_message_id").unwrap_or("ok");
            self.outbox_sent_total = self.outbox_sent_total.saturating_add(1);
            self.save_state();
            self.audit(LOG_LEVEL_INFO, "[svc:fed] mail_sent_hpke_e2ee");
            return Ok(format!("SENT|FEDERATION HPKE E2EE|federation_treaty|id={fmid}"));
        }

        // Standard Email path (SMTP/TLS or CLEAR; server handles DKIM/SPF/DMARC & MX queue)
        let mut sm = BTreeMap::new();
        sm.insert("to".to_string(), JsonValue::Array(vec![JsonValue::Str(to.to_string())]));
        sm.insert("subject".to_string(), JsonValue::Str(subj.to_string()));
        sm.insert("text_body".to_string(), JsonValue::Str(body.to_string()));
        sm.insert("policy".to_string(), JsonValue::Str("standard_only".to_string()));
        sm.insert("deliver_immediately".to_string(), JsonValue::Bool(true));
        let sbody = JsonValue::Object(sm).to_canonical_json();
        let (st, sresp) = self.tls_request("POST", "/v1/mail/send", Some(&tok), Some(&sbody))?;
        if st == 401 || st == 403 {
            return Err(E_PERM);
        }
        if st == 404 {
            return Err(E_NOTFOUND);
        }
        if st != 200 {
            return Err(E_IO);
        }
        let sv = JsonValue::parse(&sresp).map_err(|_| E_IO)?;
        let sec = json_str(&sv, "security_level").unwrap_or("STANDARD TLS");
        let ch = json_str(&sv, "channel").unwrap_or("standard_smtp");
        let sent_cnt = sv
            .as_object()
            .and_then(|o| o.get("delivery_summary"))
            .and_then(|d| json_int(d, "sent"))
            .unwrap_or(if ch == "standard_local" { 1 } else { 0 });
        let mid = sv
            .as_object()
            .and_then(|o| o.get("sent_message"))
            .and_then(|m| json_str(m, "msg_id"))
            .unwrap_or("sent");
        self.outbox_sent_total = self.outbox_sent_total.saturating_add(1);
        self.save_state();
        self.audit(LOG_LEVEL_INFO, "[svc:fed] mail_sent_standard");
        Ok(format!("SENT|{sec}|{ch}|id={mid}|delivered={sent_cnt}"))
    }

    fn op_mail_inbox(&mut self, req: &str) -> Result<String, i64> {
        if !self.bound || !self.auth_ok {
            return Err(E_PERM);
        }
        let q = req.trim();
        let path = if let Some(needle) = q.strip_prefix("q:") {
            format!("/v1/mail/search?q={}&limit=10", url_encode(needle.trim()))
        } else {
            let mbox = if q.is_empty() { "INBOX" } else { q };
            format!("/v1/mail/messages?mailbox={}&limit=10", url_encode(mbox))
        };
        let tok = self.session_token.clone();
        let (st, resp) = self.tls_request("GET", &path, Some(&tok), None)?;
        if st == 401 || st == 403 {
            self.auth_ok = false;
            return Err(E_PERM);
        }
        if st != 200 {
            return Err(E_IO);
        }
        let v = JsonValue::parse(&resp).map_err(|_| E_IO)?;
        let msgs = v
            .as_object()
            .and_then(|o| o.get("messages"))
            .and_then(|m| m.as_array())
            .map(|s| s.to_vec())
            .unwrap_or_default();
        let mut out = String::new();
        for m in msgs {
            let mid = json_str(&m, "msg_id").unwrap_or("-");
            let sec = json_str(&m, "security_level").unwrap_or("UNKNOWN");
            let tr = json_str(&m, "transport_protocol").unwrap_or("-");
            let from = json_str(&m, "from_addr").unwrap_or("-");
            let mut subj = json_str(&m, "subject").unwrap_or("").to_string();
            let mut body_prev = json_str(&m, "text_body").unwrap_or("").to_string();
            if sec == "FEDERATION HPKE E2EE" {
                if let Some(env) = m.as_object().and_then(|o| o.get("hpke_envelope")) {
                    if let Some((ds, db)) = self.open_hpke_json(env) {
                        subj = ds;
                        body_prev = db;
                    }
                }
            }
            let prev: String = body_prev.replace(['\r', '\n'], " ").chars().take(72).collect();
            let line = format!("[{sec}] {mid} ({tr}) from={from} subj={subj} | {prev}\n");
            if out.len() + line.len() >= FED_SHM_MAX - 64 {
                break;
            }
            out.push_str(&line);
        }
        if out.is_empty() {
            out.push_str("(empty)\n");
        }
        Ok(out)
    }

    fn op_mail_read(&mut self, req: &str) -> Result<String, i64> {
        let mid = req.trim();
        if mid.is_empty() {
            return Err(E_INVAL);
        }
        if !self.bound || !self.auth_ok {
            return Err(E_PERM);
        }
        let path = format!("/v1/mail/messages/{}", url_encode(mid));
        let tok = self.session_token.clone();
        let (st, resp) = self.tls_request("GET", &path, Some(&tok), None)?;
        if st == 401 || st == 403 {
            self.auth_ok = false;
            return Err(E_PERM);
        }
        if st == 404 {
            return Err(E_NOTFOUND);
        }
        if st != 200 {
            return Err(E_IO);
        }
        let v = JsonValue::parse(&resp).map_err(|_| E_IO)?;
        let m = v.as_object().and_then(|o| o.get("message")).ok_or(E_IO)?;
        let sec = json_str(m, "security_level").unwrap_or("UNKNOWN");
        let tr = json_str(m, "transport_protocol").unwrap_or("-");
        let from = json_str(m, "from_addr").unwrap_or("-");
        let mut subj = json_str(m, "subject").unwrap_or("").replace('\r', "");
        let mut body = json_str(m, "text_body").unwrap_or("").replace('\r', "");
        if sec == "FEDERATION HPKE E2EE" {
            if let Some(env) = m.as_object().and_then(|o| o.get("hpke_envelope")) {
                if let Some((ds, db)) = self.open_hpke_json(env) {
                    subj = ds;
                    body = db;
                }
            }
        }
        let spf = m
            .as_object()
            .and_then(|o| o.get("auth_results"))
            .and_then(|a| a.as_object())
            .and_then(|ao| ao.get("spf"))
            .and_then(|s| json_str(s, "result"))
            .unwrap_or("-");
        let dkim = m
            .as_object()
            .and_then(|o| o.get("auth_results"))
            .and_then(|a| a.as_object())
            .and_then(|ao| ao.get("dkim"))
            .and_then(|s| json_str(s, "result"))
            .unwrap_or("-");
        let dmarc = m
            .as_object()
            .and_then(|o| o.get("auth_results"))
            .and_then(|a| a.as_object())
            .and_then(|ao| ao.get("dmarc"))
            .and_then(|s| json_str(s, "result"))
            .unwrap_or("-");
        Ok(format!(
            "Security: [{sec}]\nTransport: {tr}\nAuth: spf={spf} dkim={dkim} dmarc={dmarc}\nFrom: {from}\nSubject: {subj}\n\n{body}\n"
        ))
    }

    fn op_revoke_self(&mut self) -> Result<String, i64> {
        if !self.bound || !self.auth_ok {
            return Err(E_PERM);
        }
        let path = format!("/v1/identity/{}/revoke", self.identity_id);
        let tok = self.session_token.clone();
        let (st, _) = self.tls_request("POST", &path, Some(&tok), Some("{}"))?;
        if st != 200 {
            return Err(E_IO);
        }
        self.auth_ok = false;
        self.session_token.clear();
        self.save_state();
        self.audit(LOG_LEVEL_WARN, "[svc:fed] identity_revoked");
        Ok(format!("REVOKED|{}", self.identity_id))
    }

    fn status_struct(&self) -> FedStatus {
        let pending = self.outbox.iter().filter(|o| o.state == 0).count() as u32;
        FedStatus {
            online: if self.online { 1 } else { 0 },
            bound: if self.bound { 1 } else { 0 },
            auth_ok: if self.auth_ok { 1 } else { 0 },
            mls_available: 0, // Honest E_NOSYS boundary on VOS EL0
            contacts: self.contacts.len() as u32,
            outbox_pending: pending,
            outbox_sent: self.outbox_sent_total,
            inbox_count: self.inbox.len() as u32,
            auth_denies: self.auth_denies,
            restarts: self.restarts,
        }
    }

    // ---- IPC Dispatch with Guaranteed SHM Cleanup ----

    fn handle_ipc(&mut self, req: &IpcMsg) -> IpcMsg {
        let mut rep = IpcMsg::empty();
        let pid = req.sender_pid;

        // Public metadata-only status
        if req.tag == FED_OP_STATUS {
            let st = self.status_struct();
            unsafe {
                core::ptr::copy_nonoverlapping(
                    (&st as *const FedStatus) as *const u8,
                    rep.data.as_mut_ptr(),
                    FedStatus::SIZE,
                );
            }
            rep.len = FedStatus::SIZE as u32;
            rep.tag = 0;
            if req.cap != CAP_NONE {
                let _ = cap_close(req.cap);
            }
            return rep;
        }

        if req.tag == FED_OP_CLAIM_ADMIN {
            if req.cap != CAP_NONE {
                let _ = cap_close(req.cap);
            }
            self.sweep_dead_grants();
            let caller_name = Self::proc_name(pid).unwrap_or_default();
            // Never allow non-admin worker apps/agents (`u_fed_agent`, etc.) to seize admin.
            let allowed_admin_name = matches!(
                caller_name.as_str(),
                "v_shell" | "svc_vmail" | "u_vmail_test" | "u_fed_admin"
            );
            // If svc_federation restarted while the original admin PID is still alive,
            // only that surviving admin PID may re-claim admin.
            let surviving_admin = self.admin_pid != 0
                && !self.admin_name.is_empty()
                && Self::proc_name(self.admin_pid).as_deref() == Some(self.admin_name.as_str());
            let can_claim = if self.has_any_cap(pid, FED_CAP_ADMIN) {
                true
            } else if !self.has_live_admin() && allowed_admin_name {
                !surviving_admin || pid == self.admin_pid
            } else {
                false
            };
            if can_claim {
                let rc = self.grant_pid(pid, FED_CAP_ALL, 0);
                if rc == E_OK && (self.admin_pid != pid || self.admin_name != caller_name) {
                    self.admin_pid = pid;
                    self.admin_name = caller_name;
                    if self.vfs_ep.is_some() {
                        self.save_state();
                    }
                }
                rep.tag = rc as u64;
            } else {
                self.auth_denies = self.auth_denies.saturating_add(1);
                self.audit(LOG_LEVEL_WARN, "[svc:fed] claim_admin_denied");
                rep.tag = E_PERM as u64;
            }
            return rep;
        }

        if req.tag == FED_OP_GRANT_APP {
            if req.cap != CAP_NONE {
                let _ = cap_close(req.cap);
            }
            if !self.check_cap(pid, FED_CAP_ADMIN, false) {
                self.audit(LOG_LEVEL_WARN, "[svc:fed] grant_denied");
                rep.tag = E_PERM as u64;
                return rep;
            }
            if req.len < 12 {
                rep.tag = E_INVAL as u64;
                return rep;
            }
            let target_pid = u32::from_le_bytes([req.data[0], req.data[1], req.data[2], req.data[3]]);
            let caps = u32::from_le_bytes([req.data[4], req.data[5], req.data[6], req.data[7]]);
            let quota = u32::from_le_bytes([req.data[8], req.data[9], req.data[10], req.data[11]]);
            if !Self::is_pid_alive(target_pid) {
                rep.tag = E_NOTFOUND as u64;
                return rep;
            }
            rep.tag = self.grant_pid(target_pid, caps, quota) as u64;
            return rep;
        }

        // All remaining ops use V-SHM transfer (always unmap + cap_close on every exit!)
        let cap = req.cap;
        if cap == CAP_NONE || req.len < 8 {
            if cap != CAP_NONE {
                let _ = cap_close(cap);
            }
            rep.tag = E_INVAL as u64;
            return rep;
        }
        let req_len = u32::from_le_bytes([req.data[0], req.data[1], req.data[2], req.data[3]]) as usize;
        let max_resp = u32::from_le_bytes([req.data[4], req.data[5], req.data[6], req.data[7]]) as usize;
        if req_len > FED_SHM_MAX {
            let _ = cap_close(cap);
            rep.tag = E_INVAL as u64;
            return rep;
        }

        // Enforce per-PID capability BEFORE doing any crypto/network work
        let allowed = match req.tag {
            FED_OP_STATS => {
                if self.has_any_cap(pid, FED_CAP_ALL) {
                    true
                } else {
                    self.auth_denies = self.auth_denies.saturating_add(1);
                    false
                }
            }
            FED_OP_CONFIG | FED_OP_IDENTITY_BIND | FED_OP_REAUTH | FED_OP_REVOKE_SELF | FED_OP_MAIL_BIND => {
                self.check_cap(pid, FED_CAP_ADMIN, false)
            }
            FED_OP_CONTACT_UPSERT | FED_OP_CONTACT_SYNC => {
                self.check_cap(pid, FED_CAP_DIR, false)
            }
            FED_OP_CONTACT_LIST => {
                if self.has_any_cap(pid, FED_CAP_DIR | FED_CAP_SEND | FED_CAP_RECV) {
                    true
                } else {
                    self.auth_denies = self.auth_denies.saturating_add(1);
                    false
                }
            }
            FED_OP_SEND_HPKE | FED_OP_MAIL_SEND => self.check_cap(pid, FED_CAP_SEND, true),
            FED_OP_FLUSH => self.check_cap(pid, FED_CAP_SEND, false),
            FED_OP_POLL_INBOX | FED_OP_INBOX_SEARCH | FED_OP_MAIL_ROUTE | FED_OP_MAIL_INBOX | FED_OP_MAIL_READ => {
                self.check_cap(pid, FED_CAP_RECV, false)
            }
            _ => false,
        };
        if !allowed {
            self.audit(LOG_LEVEL_WARN, "[svc:fed] ipc_perm_denied");
            let _ = cap_close(cap);
            rep.tag = E_PERM as u64;
            return rep;
        }

        let va = shm_map(cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
        if va < 0 {
            let _ = cap_close(cap);
            rep.tag = va as u64;
            return rep;
        }
        self.shm_maps = self.shm_maps.saturating_add(1);
        let va_u = va as usize;

        let mut req_buf = vec![0u8; req_len];
        if req_len > 0 {
            unsafe {
                core::ptr::copy_nonoverlapping(va_u as *const u8, req_buf.as_mut_ptr(), req_len);
            }
        }
        let req_str = core::str::from_utf8(&req_buf).unwrap_or("");

        let res: Result<String, i64> = match req.tag {
            FED_OP_STATS => Ok(self.op_stats()),
            FED_OP_CONFIG => self.op_config(req_str),
            FED_OP_IDENTITY_BIND => self.op_identity_bind(req_str),
            FED_OP_CONTACT_UPSERT => self.op_contact_upsert(req_str),
            FED_OP_CONTACT_SYNC => self.op_contact_sync(req_str),
            FED_OP_CONTACT_LIST => Ok(self.op_contact_list()),
            FED_OP_SEND_HPKE => self.op_send_hpke(req_str),
            FED_OP_FLUSH => self.op_flush(),
            FED_OP_POLL_INBOX => self.op_poll_inbox(),
            FED_OP_INBOX_SEARCH => Ok(self.op_inbox_search(req_str)),
            FED_OP_REAUTH => self.do_challenge_verify().map(|_| {
                self.save_state();
                String::from("REAUTH_OK")
            }),
            FED_OP_REVOKE_SELF => self.op_revoke_self(),
            FED_OP_MAIL_BIND => self.op_mail_bind(req_str),
            FED_OP_MAIL_ROUTE => self.op_mail_route(req_str),
            FED_OP_MAIL_SEND => self.op_mail_send(req_str),
            FED_OP_MAIL_INBOX => self.op_mail_inbox(req_str),
            FED_OP_MAIL_READ => self.op_mail_read(req_str),
            _ => Err(E_NOSYS),
        };

        match res {
            Ok(text) => {
                let bytes = text.as_bytes();
                let take = bytes.len().min(max_resp).min(FED_SHM_MAX);
                if take > 0 {
                    unsafe {
                        core::ptr::copy_nonoverlapping(bytes.as_ptr(), va_u as *mut u8, take);
                    }
                }
                rep.tag = 0;
                rep.len = 4;
                rep.data[0..4].copy_from_slice(&(take as u32).to_le_bytes());
            }
            Err(e) => {
                rep.tag = e as u64;
            }
        }

        let _ = shm_unmap(va_u);
        self.shm_unmaps = self.shm_unmaps.saturating_add(1);
        let _ = cap_close(cap);
        rep
    }
}

fn json_str<'a>(v: &'a JsonValue, k: &str) -> Option<&'a str> {
    v.as_object().and_then(|m| m.get(k)).and_then(|x| x.as_str())
}

fn json_int(v: &JsonValue, k: &str) -> Option<i64> {
    v.as_object().and_then(|m| m.get(k)).and_then(|x| match x {
        JsonValue::Int(i) => Some(*i),
        _ => None,
    })
}

fn json_bool(v: &JsonValue, k: &str) -> Option<bool> {
    v.as_object().and_then(|m| m.get(k)).and_then(|x| match x {
        JsonValue::Bool(b) => Some(*b),
        _ => None,
    })
}

fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut i = 0usize;
    for part in s.split('.') {
        if i >= 4 {
            return None;
        }
        out[i] = part.parse::<u8>().ok()?;
        i += 1;
    }
    if i == 4 { Some(out) } else { None }
}

fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            let hi = b >> 4;
            let lo = b & 0x0F;
            out.push('%');
            out.push(char::from_digit(hi as u32, 16).unwrap_or('0').to_ascii_uppercase());
            out.push(char::from_digit(lo as u32, 16).unwrap_or('0').to_ascii_uppercase());
        }
    }
    out
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    // Fail-closed hardware CSPRNG gate
    if !VeltrixEntropy.is_seeded() {
        print("[svc:fed] FAIL-CLOSED: CSPRNG unseeded\n");
        exit(-1);
    }

    let ep_rc = ep_create();
    if ep_rc < 0 {
        print("[svc:fed] ep_create failed\n");
        exit(-2);
    }
    let srv_ep = ep_rc as u32;
    if svc_register(FED_SVC_NAME, srv_ep) != E_OK {
        print("[svc:fed] svc_register failed\n");
        exit(-3);
    }

    let vfs_ep = wait_for_service("veltrix.vfs", 2000);
    if let Some(vfs) = vfs_ep {
        let _ = vfs_mkdir(vfs, "/data/fed");
    }
    let log_ep = wait_for_service("veltrix.log", 200);

    let mut daemon = FedDaemon::new(vfs_ep, log_ep);
    daemon.load_all();
    daemon.audit(LOG_LEVEL_INFO, "[svc:fed] started_phase61");
    print("[svc:fed] online (TLS1.3 + RFC9180 HPKE E2EE; MLS=E_NOSYS)\n");

    let mut req = IpcMsg::empty();
    let mut ticks = 0u32;
    loop {
        let rcap = ipc_recv(srv_ep, &mut req);
        if rcap < 0 {
            exit(-4);
        }
        let rep = daemon.handle_ipc(&req);
        if rcap > 0 {
            let _ = ipc_reply(rcap as u32, &rep);
        }
        ticks = ticks.wrapping_add(1);
        if ticks % 16 == 0 {
            daemon.sweep_dead_grants();
        }
    }
}
