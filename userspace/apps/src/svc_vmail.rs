#![no_std]
#![no_main]

//! V-Mail Native EL0 System Service (`"veltrix.vmail"`).
//! - Dynamically loaded from `/bin/svc_vmail` by `v_init` (never embedded in the kernel).
//! - Exclusively owns `/data/vmail/*` enforced by `svc_vfs` via kernel-verified `SYS_SYSINFO`.
//! - Blind storage & routing daemon: stores only `auth_verifier` hashes and sealed envelopes;
//!   NEVER possesses or accepts plaintext message decryption keys.
//! - Honest boundary: blind store for `VMAIL_MODE_LOCAL_SEALED` and `VMAIL_MODE_TREATY_HPKE_MLS`
//!   (CRC + routing only; never decrypts). SMTP and group MLS remain `E_NOSYS`.

use core::ptr::addr_of_mut;
use libveltrix::vmail_crypto::{
    auth_backoff_ms, compute_envelope_crc32, ct_eq_32, derive_auth_verifier, derive_receipt_mac_key,
    id_slice, msg_id_from_filename, next_free_msg_id, queue_id_from_filename, sha256,
    valid_mailbox_id, valid_sni, vmail_persist_tx_id, vmail_receipt_mac, vmail_receipt_mac_verify,
    VMAIL_MAX_MSG_ID, VMAIL_MAX_PER_SENDER, VMAIL_MAX_REG_PER_PID,
};
use libveltrix::*;
use libveltrix::vmail_crypto::{is_draft, mailbox_can_read};

const MAX_BOXES: usize = 16;
const MAX_SESSIONS: usize = 16;
const MAX_MESSAGES: usize = 64;
const MAX_GUARDS: usize = 16;
const MAX_OUTBOX: usize = 16;
const MAX_CONTACTS: usize = 24;
const MAX_DEVICES: usize = 16;
const MAX_OUTBOX_PER_SENDER: usize = 4;
const MAX_OUTBOX_ATTEMPTS: u32 = 12;
const QUEUE_MAGIC: [u8; 4] = *b"VMQ1";
const QUEUE_FILE_HDR: usize = 12;

const CONTACTS_PATH: &str = "/data/vmail/contacts.bin";
const DEVICES_PATH: &str = "/data/vmail/devices.bin";
const RECEIPT_MAC_KEY_PATH: &str = "/data/vmail/receipt_mac.key";

const BOXES_PATH: &str = "/data/vmail/boxes.bin";
const BOXES_MAGIC: [u8; 4] = *b"VMBX";
const BOX_REC_SIZE: usize = VMAIL_MAX_ID_LEN + 4 + 32; // 60 bytes
const BOXES_FILE_MAX: usize = 16 + MAX_BOXES * BOX_REC_SIZE;

/// Companion public-key directory (X25519 PK only; never stores HPKE secret keys).
const PUBKEYS_PATH: &str = "/data/vmail/pubkeys.bin";
const PUBKEYS_MAGIC: [u8; 4] = *b"VMPK";
const PK_REC_SIZE: usize = VMAIL_MAX_ID_LEN + 4 + 32;
const PUBKEYS_FILE_MAX: usize = 16 + MAX_BOXES * PK_REC_SIZE;

/// Client-wrapped HPKE secrets (opaque EtM blobs; daemon never unwraps).
const SKWRAP_PATH: &str = "/data/vmail/skwrap.bin";
const SKWRAP_MAGIC: [u8; 4] = *b"VMSK";
const SK_WRAP_LEN: usize = 80; // must match vmail_crypto::VMAIL_SK_WRAP_LEN
const SK_REC_SIZE: usize = VMAIL_MAX_ID_LEN + 4 + SK_WRAP_LEN;
const SKWRAP_FILE_MAX: usize = 16 + MAX_BOXES * SK_REC_SIZE;

#[derive(Clone, Copy)]
struct Mailbox {
    used: bool,
    name: [u8; VMAIL_MAX_ID_LEN],
    name_len: usize,
    verifier: [u8; 32],
    /// Published HPKE X25519 public key (optional; secret key stays client-side).
    hpke_pk: [u8; 32],
    hpke_pk_set: bool,
    /// Opaque client-wrapped HPKE secret (password-sealed; daemon cannot open).
    sk_wrap: [u8; SK_WRAP_LEN],
    sk_wrap_set: bool,
    /// Consecutive failed logins (in-memory only; resets when the service restarts).
    fail_count: u32,
    locked_until_ms: u64,
}

/// Per-caller-PID abuse guard: failed-login backoff (covers unknown-mailbox probing too)
/// and a cap on mailbox registrations per live process.
#[derive(Clone, Copy)]
struct PidGuard {
    used: bool,
    pid: u32,
    fails: u32,
    locked_until_ms: u64,
    regs: u8,
}

impl PidGuard {
    const fn empty() -> Self {
        Self {
            used: false,
            pid: 0,
            fails: 0,
            locked_until_ms: 0,
            regs: 0,
        }
    }
}

impl Mailbox {
    const fn empty() -> Self {
        Self {
            used: false,
            name: [0; VMAIL_MAX_ID_LEN],
            name_len: 0,
            verifier: [0; 32],
            hpke_pk: [0; 32],
            hpke_pk_set: false,
            sk_wrap: [0; SK_WRAP_LEN],
            sk_wrap_set: false,
            fail_count: 0,
            locked_until_ms: 0,
        }
    }

    fn name_bytes(&self) -> &[u8] {
        &self.name[..self.name_len]
    }
}

#[derive(Clone, Copy)]
struct Session {
    used: bool,
    pid: u32,
    box_idx: usize,
}

impl Session {
    const fn empty() -> Self {
        Self {
            used: false,
            pid: 0,
            box_idx: 0,
        }
    }
}

#[derive(Clone, Copy)]
struct MsgIndex {
    used: bool,
    msg_id: u32,
    timestamp_ms: u64,
    cipher_len: u32,
    security_mode: u32,
    flags: u32,
    conversation_id: u32,
    sender: [u8; VMAIL_MAX_ID_LEN],
    recipient: [u8; VMAIL_MAX_ID_LEN],
    nonce: [u8; 16],
    tag_prefix: [u8; 8],
}

impl MsgIndex {
    const fn empty() -> Self {
        Self {
            used: false,
            msg_id: 0,
            timestamp_ms: 0,
            cipher_len: 0,
            security_mode: 0,
            flags: 0,
            conversation_id: 0,
            sender: [0; VMAIL_MAX_ID_LEN],
            recipient: [0; VMAIL_MAX_ID_LEN],
            nonce: [0; 16],
            tag_prefix: [0; 8],
        }
    }
}

#[derive(Clone, Copy)]
struct OutboxJob {
    used: bool,
    hdr: VmailPeerJobHeader,
    sender: [u8; VMAIL_MAX_ID_LEN],
    env: [u8; VMAIL_MAX_ENVELOPE_LEN],
    /// SHA-256 over sealed envelope bytes; binds durable ack to this job.
    content_digest: [u8; 32],
    /// Last remote_msg_id from transport ACK (not proof of persistence).
    remote_msg_id: u32,
}

impl OutboxJob {
    const fn empty() -> Self {
        Self {
            used: false,
            hdr: VmailPeerJobHeader::empty(),
            sender: [0; VMAIL_MAX_ID_LEN],
            env: [0; VMAIL_MAX_ENVELOPE_LEN],
            content_digest: [0; 32],
            remote_msg_id: 0,
        }
    }
}

#[derive(Clone, Copy)]
struct ContactRec {
    used: bool,
    owner_box: [u8; VMAIL_MAX_ID_LEN],
    alias: [u8; VMAIL_MAX_ID_LEN],
    fp_hex: [u8; 16],
    verified: u8,
}

impl ContactRec {
    const fn empty() -> Self {
        Self {
            used: false,
            owner_box: [0; VMAIL_MAX_ID_LEN],
            alias: [0; VMAIL_MAX_ID_LEN],
            fp_hex: [0; 16],
            verified: 0,
        }
    }
}

#[derive(Clone, Copy)]
struct DeviceRec {
    used: bool,
    owner_box: [u8; VMAIL_MAX_ID_LEN],
    dev_id: [u8; 16],
    label: [u8; 24],
    authorized: u8,
}

impl DeviceRec {
    const fn empty() -> Self {
        Self {
            used: false,
            owner_box: [0; VMAIL_MAX_ID_LEN],
            dev_id: [0; 16],
            label: [0; 24],
            authorized: 0,
        }
    }
}

struct VmailState {
    vfs_ep: u32,
    owner_pid: u32,
    storage_ok: bool,
    next_msg_id: u32,
    next_job_id: u32,
    boxes: [Mailbox; MAX_BOXES],
    sessions: [Session; MAX_SESSIONS],
    messages: [MsgIndex; MAX_MESSAGES],
    outbox: [OutboxJob; MAX_OUTBOX],
    guards: [PidGuard; MAX_GUARDS],
    contacts: [ContactRec; MAX_CONTACTS],
    devices: [DeviceRec; MAX_DEVICES],
    aurum_isolation_denies: u32,
    /// Count of jobs that reached REMOTE_PERSISTED (validated durable ack).
    peer_delivered: u32,
    /// Count of transport/queue accepts (PEER_QUEUE_ACK). Never equals persisted.
    peer_remote_accepted: u32,
    peer_failed_perm: u32,
    peer_expired: u32,
    peer_cancelled: u32,
    peer_tx_bytes: u32,
    peer_rx_bytes: u32,
    peer_tls_rejects: u32,
    /// Count of jobs held at REMOTE_SYNCED (explicit sub-D3 receipt; outbox retained).
    peer_synced: u32,
    /// Node receipt MAC secret (never a public digest). Loaded/created at boot.
    receipt_mac_key: [u8; 32],
    receipt_mac_ready: bool,
    // ---- svc_log (Awakening syslog) integration; best-effort, metadata only ----
    log_ep: u32,
    log_next_lookup_ms: u64,
    log_window_start_ms: u64,
    log_used: u32,
    log_dropped: u32,
    log_hello_sent: bool,
}

/// Max audit lines per 1 s window (stops a hostile client flooding the shared 32-entry syslog ring).
const LOG_BUDGET_PER_SEC: u32 = 6;

/// Fixed-capacity ASCII line builder (syslog text is at most 47 bytes).
struct Line {
    buf: [u8; 47],
    len: usize,
}

impl Line {
    fn new(prefix: &str) -> Self {
        let mut l = Line { buf: [0; 47], len: 0 };
        l.s(prefix);
        l
    }
    fn s(&mut self, t: &str) -> &mut Self {
        for &b in t.as_bytes() {
            if self.len < self.buf.len() {
                self.buf[self.len] = b;
                self.len += 1;
            }
        }
        self
    }
    fn n(&mut self, mut v: u64) -> &mut Self {
        let mut tmp = [0u8; 20];
        let mut i = 0usize;
        if v == 0 {
            tmp[0] = b'0';
            i = 1;
        }
        while v > 0 {
            tmp[i] = b'0' + (v % 10) as u8;
            v /= 10;
            i += 1;
        }
        while i > 0 {
            i -= 1;
            if self.len < self.buf.len() {
                self.buf[self.len] = tmp[i];
                self.len += 1;
            }
        }
        self
    }
    fn i(&mut self, v: i64) -> &mut Self {
        if v < 0 {
            self.s("-");
            self.n(v.unsigned_abs())
        } else {
            self.n(v as u64)
        }
    }
    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

static mut STATE: VmailState = VmailState {
    vfs_ep: 0,
    owner_pid: 0,
    storage_ok: false,
    next_msg_id: 1,
    next_job_id: 1,
    boxes: [Mailbox::empty(); MAX_BOXES],
    sessions: [Session::empty(); MAX_SESSIONS],
    messages: [MsgIndex::empty(); MAX_MESSAGES],
    outbox: [OutboxJob::empty(); MAX_OUTBOX],
    guards: [PidGuard::empty(); MAX_GUARDS],
    contacts: [ContactRec::empty(); MAX_CONTACTS],
    devices: [DeviceRec::empty(); MAX_DEVICES],
    aurum_isolation_denies: 0,
    peer_delivered: 0,
    peer_synced: 0,
    receipt_mac_key: [0; 32],
    receipt_mac_ready: false,
    peer_remote_accepted: 0,
    peer_failed_perm: 0,
    peer_expired: 0,
    peer_cancelled: 0,
    peer_tx_bytes: 0,
    peer_rx_bytes: 0,
    peer_tls_rejects: 0,
    log_ep: CAP_NONE,
    log_next_lookup_ms: 0,
    log_window_start_ms: 0,
    log_used: 0,
    log_dropped: 0,
    log_hello_sent: false,
};

// Single-threaded service scratch buffers (keep EL0 stack usage minimal).
static mut WORK_BUF: [u8; VMAIL_MAX_ENVELOPE_LEN] = [0; VMAIL_MAX_ENVELOPE_LEN];
static mut WORK_PEER_BUF: [u8; QUEUE_FILE_HDR + VMAIL_MAX_PEER_JOB_LEN] =
    [0; QUEUE_FILE_HDR + VMAIL_MAX_PEER_JOB_LEN];

fn wipe_slice(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { core::ptr::write_volatile(b, 0) };
    }
}

fn rd_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn wr_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn wr_u64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

/// Format `/data/vmail/m_XXXX.vml` (22 bytes).
fn format_msg_path(msg_id: u32, out: &mut [u8; 24]) -> &str {
    out[0..14].copy_from_slice(b"/data/vmail/m_");
    let id = msg_id % 10_000;
    out[14] = b'0' + ((id / 1000) % 10) as u8;
    out[15] = b'0' + ((id / 100) % 10) as u8;
    out[16] = b'0' + ((id / 10) % 10) as u8;
    out[17] = b'0' + (id % 10) as u8;
    out[18..22].copy_from_slice(b".vml");
    core::str::from_utf8(&out[0..22]).unwrap_or("")
}

/// Format `/data/vmail/q_XXXX.vmq` (22 bytes).
fn format_queue_path(job_id: u32, out: &mut [u8; 24]) -> &str {
    out[0..14].copy_from_slice(b"/data/vmail/q_");
    let id = job_id % 10_000;
    out[14] = b'0' + ((id / 1000) % 10) as u8;
    out[15] = b'0' + ((id / 100) % 10) as u8;
    out[16] = b'0' + ((id / 10) % 10) as u8;
    out[17] = b'0' + (id % 10) as u8;
    out[18..22].copy_from_slice(b".vmq");
    core::str::from_utf8(&out[0..22]).unwrap_or("")
}

fn is_vmail_net_pid(sender_pid: u32) -> bool {
    for slot in 0..48usize {
        let mut si = SvcInfo::empty();
        if sysinfo_service(slot, &mut si) == E_OK && si.used != 0 {
            let nlen = (si.name_len as usize).min(si.name.len());
            if &si.name[..nlen] == b"veltrix.vmail.net" {
                return si.owner_pid == sender_pid;
            }
        }
    }
    false
}

fn vmail_net_is_online() -> bool {
    for slot in 0..48usize {
        let mut si = SvcInfo::empty();
        if sysinfo_service(slot, &mut si) == E_OK && si.used != 0 {
            let nlen = (si.name_len as usize).min(si.name.len());
            if &si.name[..nlen] == b"veltrix.vmail.net" && pid_is_alive(si.owner_pid) {
                return true;
            }
        }
    }
    false
}

fn pid_is_alive(pid: u32) -> bool {
    for slot in 0..64usize {
        let mut pi = ProcInfo::empty();
        if sysinfo_proc(slot, &mut pi) == E_OK && pi.pid == pid && pi.state == 1 {
            return true;
        }
    }
    false
}

impl VmailState {
    fn vfs_read_file_to_buf(&self, path: &str, out: &mut [u8]) -> Result<usize, i64> {
        let (fd, size, _flags) = vfs_open(self.vfs_ep, path)?;
        let sz = size as usize;
        if sz == 0 {
            let _ = vfs_close(self.vfs_ep, fd);
            return Ok(0);
        }
        if sz > out.len() {
            let _ = vfs_close(self.vfs_ep, fd);
            return Err(E_INVAL);
        }
        let shm = shm_create(sz);
        if shm < 0 {
            let _ = vfs_close(self.vfs_ep, fd);
            return Err(shm);
        }
        let shm_cap = shm as u32;
        let read_res = vfs_read_shm(self.vfs_ep, fd, size, shm_cap);
        let _ = vfs_close(self.vfs_ep, fd);
        let got = match read_res {
            Ok(n) if (n as usize) <= sz => n as usize,
            Ok(_) => {
                let _ = cap_close(shm_cap);
                return Err(E_IO);
            }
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
        unsafe {
            core::ptr::copy_nonoverlapping(va as *const u8, out.as_mut_ptr(), got);
        }
        let _ = shm_unmap(va as usize);
        let _ = cap_close(shm_cap);
        Ok(got)
    }

    fn vfs_write_file_from_buf(&self, path: &str, data: &[u8]) -> Result<(), i64> {
        let cr = vfs_create(self.vfs_ep, path);
        if cr != E_OK && cr != E_EXISTS {
            return Err(cr);
        }
        let (fd, _, _) = vfs_open(self.vfs_ep, path)?;
        let shm = shm_create(data.len().max(1));
        if shm < 0 {
            let _ = vfs_close(self.vfs_ep, fd);
            return Err(shm);
        }
        let shm_cap = shm as u32;
        let va = shm_map(shm_cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
        if va < 0 {
            let _ = cap_close(shm_cap);
            let _ = vfs_close(self.vfs_ep, fd);
            return Err(va);
        }
        unsafe {
            core::ptr::copy_nonoverlapping(data.as_ptr(), va as *mut u8, data.len());
        }
        let _ = shm_unmap(va as usize);

        let wr = vfs_write_shm(self.vfs_ep, fd, data.len() as u32, shm_cap);
        let _ = cap_close(shm_cap);
        let _ = vfs_close(self.vfs_ep, fd);
        match wr {
            Ok(n) if (n as usize) == data.len() => {
                let _ = vfs_sync(self.vfs_ep);
                Ok(())
            }
            Ok(_) => Err(E_IO),
            Err(e) => Err(e),
        }
    }

    fn persist_boxes(&self) -> Result<(), i64> {
        let mut buf = [0u8; BOXES_FILE_MAX];
        let mut count = 0u32;
        for i in 0..MAX_BOXES {
            if self.boxes[i].used {
                let off = 16 + (count as usize) * BOX_REC_SIZE;
                buf[off..off + VMAIL_MAX_ID_LEN].copy_from_slice(&self.boxes[i].name);
                wr_u32(&mut buf, off + VMAIL_MAX_ID_LEN, self.boxes[i].name_len as u32);
                buf[off + VMAIL_MAX_ID_LEN + 4..off + BOX_REC_SIZE]
                    .copy_from_slice(&self.boxes[i].verifier);
                count += 1;
            }
        }
        let total_len = 16 + (count as usize) * BOX_REC_SIZE;
        buf[0..4].copy_from_slice(&BOXES_MAGIC);
        wr_u32(&mut buf, 4, count);
        let c = crc32(&buf[16..total_len]);
        wr_u32(&mut buf, 8, c);
        wr_u32(&mut buf, 12, 0);
        self.vfs_write_file_from_buf(BOXES_PATH, &buf[..total_len])
    }

    fn load_boxes(&mut self) {
        let mut buf = [0u8; BOXES_FILE_MAX];
        let Ok(got) = self.vfs_read_file_to_buf(BOXES_PATH, &mut buf) else {
            return;
        };
        if got < 16 || &buf[0..4] != &BOXES_MAGIC {
            return;
        }
        let count = rd_u32(&buf, 4) as usize;
        if count > MAX_BOXES || 16 + count * BOX_REC_SIZE != got {
            return;
        }
        let stored_crc = rd_u32(&buf, 8);
        if crc32(&buf[16..got]) != stored_crc {
            return;
        }
        for i in 0..count {
            let off = 16 + i * BOX_REC_SIZE;
            let nlen = rd_u32(&buf, off + VMAIL_MAX_ID_LEN) as usize;
            if nlen == 0 || nlen > VMAIL_MAX_ID_LEN {
                continue;
            }
            let mut b = Mailbox::empty();
            b.used = true;
            b.name.copy_from_slice(&buf[off..off + VMAIL_MAX_ID_LEN]);
            b.name_len = nlen;
            b.verifier
                .copy_from_slice(&buf[off + VMAIL_MAX_ID_LEN + 4..off + BOX_REC_SIZE]);
            if valid_mailbox_id(b.name_bytes()) {
                self.boxes[i] = b;
            }
        }
    }

    fn persist_pubkeys(&self) -> Result<(), i64> {
        let mut buf = [0u8; PUBKEYS_FILE_MAX];
        let mut count = 0u32;
        for i in 0..MAX_BOXES {
            if self.boxes[i].used && self.boxes[i].hpke_pk_set {
                let off = 16 + (count as usize) * PK_REC_SIZE;
                buf[off..off + VMAIL_MAX_ID_LEN].copy_from_slice(&self.boxes[i].name);
                wr_u32(&mut buf, off + VMAIL_MAX_ID_LEN, self.boxes[i].name_len as u32);
                buf[off + VMAIL_MAX_ID_LEN + 4..off + PK_REC_SIZE]
                    .copy_from_slice(&self.boxes[i].hpke_pk);
                count += 1;
            }
        }
        let total_len = 16 + (count as usize) * PK_REC_SIZE;
        buf[0..4].copy_from_slice(&PUBKEYS_MAGIC);
        wr_u32(&mut buf, 4, count);
        let c = crc32(&buf[16..total_len]);
        wr_u32(&mut buf, 8, c);
        wr_u32(&mut buf, 12, 0);
        self.vfs_write_file_from_buf(PUBKEYS_PATH, &buf[..total_len])
    }

    fn load_pubkeys(&mut self) {
        let mut buf = [0u8; PUBKEYS_FILE_MAX];
        let Ok(got) = self.vfs_read_file_to_buf(PUBKEYS_PATH, &mut buf) else {
            return;
        };
        if got < 16 || &buf[0..4] != &PUBKEYS_MAGIC {
            return;
        }
        let count = rd_u32(&buf, 4) as usize;
        if count > MAX_BOXES || 16 + count * PK_REC_SIZE != got {
            return;
        }
        let stored_crc = rd_u32(&buf, 8);
        if crc32(&buf[16..got]) != stored_crc {
            return;
        }
        for i in 0..count {
            let off = 16 + i * PK_REC_SIZE;
            let nlen = rd_u32(&buf, off + VMAIL_MAX_ID_LEN) as usize;
            if nlen == 0 || nlen > VMAIL_MAX_ID_LEN {
                continue;
            }
            let name = &buf[off..off + nlen];
            let Some(bi) = self.find_box(name) else {
                continue;
            };
            self.boxes[bi].hpke_pk
                .copy_from_slice(&buf[off + VMAIL_MAX_ID_LEN + 4..off + PK_REC_SIZE]);
            self.boxes[bi].hpke_pk_set = true;
        }
    }

    fn handle_set_hpke_pk(&mut self, sender_pid: u32, pk: &[u8; 32]) -> i64 {
        let Some(bi) = self.find_session_box(sender_pid) else {
            return E_PERM;
        };
        if pk.iter().all(|&b| b == 0) {
            return E_INVAL;
        }
        self.boxes[bi].hpke_pk = *pk;
        self.boxes[bi].hpke_pk_set = true;
        if self.persist_pubkeys().is_err() {
            return E_IO;
        }
        E_OK
    }

    fn handle_get_hpke_pk(&self, name: &[u8], out: &mut IpcMsg) -> i64 {
        if !valid_mailbox_id(name) {
            return E_INVAL;
        }
        let Some(bi) = self.find_box(name) else {
            return E_NOTFOUND;
        };
        if !self.boxes[bi].hpke_pk_set {
            return E_NOTFOUND;
        }
        out.tag = 0;
        out.len = 32;
        out.data[..32].copy_from_slice(&self.boxes[bi].hpke_pk);
        E_OK
    }

    fn persist_skwrap(&self) -> Result<(), i64> {
        let mut buf = [0u8; SKWRAP_FILE_MAX];
        let mut count = 0u32;
        for i in 0..MAX_BOXES {
            if self.boxes[i].used && self.boxes[i].sk_wrap_set {
                let off = 16 + (count as usize) * SK_REC_SIZE;
                buf[off..off + VMAIL_MAX_ID_LEN].copy_from_slice(&self.boxes[i].name);
                wr_u32(&mut buf, off + VMAIL_MAX_ID_LEN, self.boxes[i].name_len as u32);
                buf[off + VMAIL_MAX_ID_LEN + 4..off + SK_REC_SIZE]
                    .copy_from_slice(&self.boxes[i].sk_wrap);
                count += 1;
            }
        }
        let total_len = 16 + (count as usize) * SK_REC_SIZE;
        buf[0..4].copy_from_slice(&SKWRAP_MAGIC);
        wr_u32(&mut buf, 4, count);
        let c = crc32(&buf[16..total_len]);
        wr_u32(&mut buf, 8, c);
        wr_u32(&mut buf, 12, 0);
        self.vfs_write_file_from_buf(SKWRAP_PATH, &buf[..total_len])
    }

    fn load_skwrap(&mut self) {
        let mut buf = [0u8; SKWRAP_FILE_MAX];
        let Ok(got) = self.vfs_read_file_to_buf(SKWRAP_PATH, &mut buf) else {
            return;
        };
        if got < 16 || &buf[0..4] != &SKWRAP_MAGIC {
            return;
        }
        let count = rd_u32(&buf, 4) as usize;
        if count > MAX_BOXES || 16 + count * SK_REC_SIZE != got {
            return;
        }
        let stored_crc = rd_u32(&buf, 8);
        if crc32(&buf[16..got]) != stored_crc {
            return;
        }
        for i in 0..count {
            let off = 16 + i * SK_REC_SIZE;
            let nlen = rd_u32(&buf, off + VMAIL_MAX_ID_LEN) as usize;
            if nlen == 0 || nlen > VMAIL_MAX_ID_LEN {
                continue;
            }
            let name = &buf[off..off + nlen];
            let Some(bi) = self.find_box(name) else {
                continue;
            };
            self.boxes[bi]
                .sk_wrap
                .copy_from_slice(&buf[off + VMAIL_MAX_ID_LEN + 4..off + SK_REC_SIZE]);
            self.boxes[bi].sk_wrap_set = true;
        }
    }

    fn handle_set_sk_wrap(&mut self, sender_pid: u32, shm_cap: u32, len: u32) -> i64 {
        let Some(bi) = self.find_session_box(sender_pid) else {
            if shm_cap != CAP_NONE {
                let _ = cap_close(shm_cap);
            }
            return E_PERM;
        };
        if len as usize != SK_WRAP_LEN || shm_cap == CAP_NONE {
            if shm_cap != CAP_NONE {
                let _ = cap_close(shm_cap);
            }
            return E_INVAL;
        }
        let mut sinfo = ShmInfo::empty();
        if shm_info(shm_cap, &mut sinfo) != E_OK || (sinfo.size_bytes as usize) < SK_WRAP_LEN {
            let _ = cap_close(shm_cap);
            return E_BADCAP;
        }
        let va = shm_map(shm_cap, 0, SHM_MAP_READ);
        if va < 0 {
            let _ = cap_close(shm_cap);
            return va;
        }
        let mut wrap = [0u8; SK_WRAP_LEN];
        unsafe {
            core::ptr::copy_nonoverlapping(va as *const u8, wrap.as_mut_ptr(), SK_WRAP_LEN);
        }
        let _ = shm_unmap(va as usize);
        let _ = cap_close(shm_cap);
        if wrap.iter().all(|&b| b == 0) {
            return E_INVAL;
        }
        self.boxes[bi].sk_wrap = wrap;
        self.boxes[bi].sk_wrap_set = true;
        if self.persist_skwrap().is_err() {
            return E_IO;
        }
        E_OK
    }

    fn handle_get_sk_wrap(&mut self, sender_pid: u32, shm_cap: u32, max_len: u32) -> Result<u32, i64> {
        let Some(bi) = self.find_session_box(sender_pid) else {
            if shm_cap != CAP_NONE {
                let _ = cap_close(shm_cap);
            }
            return Err(E_PERM);
        };
        if !self.boxes[bi].sk_wrap_set {
            if shm_cap != CAP_NONE {
                let _ = cap_close(shm_cap);
            }
            return Err(E_NOTFOUND);
        }
        if (max_len as usize) < SK_WRAP_LEN || shm_cap == CAP_NONE {
            if shm_cap != CAP_NONE {
                let _ = cap_close(shm_cap);
            }
            return Err(E_INVAL);
        }
        let mut sinfo = ShmInfo::empty();
        if shm_info(shm_cap, &mut sinfo) != E_OK || (sinfo.size_bytes as usize) < SK_WRAP_LEN {
            let _ = cap_close(shm_cap);
            return Err(E_BADCAP);
        }
        let va = shm_map(shm_cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
        if va < 0 {
            let _ = cap_close(shm_cap);
            return Err(va);
        }
        unsafe {
            core::ptr::copy_nonoverlapping(
                self.boxes[bi].sk_wrap.as_ptr(),
                va as *mut u8,
                SK_WRAP_LEN,
            );
        }
        let _ = shm_unmap(va as usize);
        let _ = cap_close(shm_cap);
        Ok(SK_WRAP_LEN as u32)
    }

    fn scan_messages(&mut self) {
        let mut idx = 0u32;
        let mut name_buf = [0u8; 40];
        let mut msg_slot = 0usize;
        while let Ok((nlen, _sz, _flags)) =
            vfs_listdir(self.vfs_ep, "/data/vmail", idx, &mut name_buf)
        {
            idx += 1;
            let short = &name_buf[..nlen];
            let Some(file_id) = msg_id_from_filename(short) else {
                continue;
            };
            if msg_slot >= MAX_MESSAGES {
                continue;
            }
            let mut path_buf = [0u8; 24];
            path_buf[0..12].copy_from_slice(b"/data/vmail/");
            path_buf[12..22].copy_from_slice(short);
            let Ok(path) = core::str::from_utf8(&path_buf[0..22]) else {
                continue;
            };

            let work = unsafe { &mut *addr_of_mut!(WORK_BUF) };
            let Ok(got) = self.vfs_read_file_to_buf(path, work) else {
                continue;
            };
            if got < VmailEnvelopeHeader::SIZE {
                continue;
            }
            let mut hdr = VmailEnvelopeHeader::empty();
            unsafe {
                core::ptr::copy_nonoverlapping(
                    work.as_ptr(),
                    (&mut hdr as *mut VmailEnvelopeHeader) as *mut u8,
                    VmailEnvelopeHeader::SIZE,
                );
            }
            let clen = hdr.cipher_len as usize;
            if hdr.magic != VMAIL_MAGIC
                || hdr.version != VMAIL_VERSION
                || !vmail_mode_is_opaque_sealed(hdr.security_mode)
                || clen < 2
                || clen > VMAIL_MAX_CIPHER_LEN
                || VmailEnvelopeHeader::SIZE + clen != got
                // File name and embedded id must agree and be unique (no aliasing / replay-by-rename).
                || hdr.msg_id != file_id
                || !valid_mailbox_id(id_slice(&hdr.sender))
                || !valid_mailbox_id(id_slice(&hdr.recipient))
            {
                continue;
            }
            let mut dup = false;
            for j in 0..msg_slot {
                if self.messages[j].used && self.messages[j].msg_id == file_id {
                    dup = true;
                }
            }
            if dup {
                continue;
            }
            let cipher = &work[VmailEnvelopeHeader::SIZE..got];
            if compute_envelope_crc32(&hdr, cipher) != hdr.envelope_crc32 {
                continue;
            }
            let mut tag_prefix = [0u8; 8];
            tag_prefix.copy_from_slice(&hdr.auth_tag[..8]);
            let conv = if hdr.conversation_id == 0 {
                hdr.msg_id
            } else {
                hdr.conversation_id
            };
            self.messages[msg_slot] = MsgIndex {
                used: true,
                msg_id: hdr.msg_id,
                timestamp_ms: hdr.timestamp_ms,
                cipher_len: hdr.cipher_len,
                security_mode: hdr.security_mode,
                flags: hdr.flags,
                conversation_id: conv,
                sender: hdr.sender,
                recipient: hdr.recipient,
                nonce: hdr.nonce,
                tag_prefix,
            };
            msg_slot += 1;
            if hdr.msg_id >= self.next_msg_id {
                self.next_msg_id = hdr.msg_id.saturating_add(1);
            }
        }
        if self.next_msg_id == 0 || self.next_msg_id > VMAIL_MAX_MSG_ID {
            self.next_msg_id = 1;
        }
    }

    fn scan_outbox(&mut self) {
        let mut idx = 0u32;
        let mut name_buf = [0u8; 40];
        let mut qslot = 0usize;
        while let Ok((nlen, _sz, _flags)) =
            vfs_listdir(self.vfs_ep, "/data/vmail", idx, &mut name_buf)
        {
            idx += 1;
            let short = &name_buf[..nlen];
            let Some(file_jid) = queue_id_from_filename(short) else {
                continue;
            };
            if qslot >= MAX_OUTBOX {
                continue;
            }
            let mut path_buf = [0u8; 24];
            path_buf[0..12].copy_from_slice(b"/data/vmail/");
            path_buf[12..22].copy_from_slice(short);
            let Ok(path) = core::str::from_utf8(&path_buf[0..22]) else {
                continue;
            };
            let wbuf = unsafe { &mut *addr_of_mut!(WORK_PEER_BUF) };
            let Ok(got) = self.vfs_read_file_to_buf(path, wbuf) else {
                continue;
            };
            if got < QUEUE_FILE_HDR + VmailPeerJobHeader::SIZE + VmailEnvelopeHeader::SIZE {
                continue;
            }
            if &wbuf[0..4] != &QUEUE_MAGIC {
                continue;
            }
            let stored_crc = rd_u32(wbuf, 4);
            let total_len = rd_u32(wbuf, 8) as usize;
            if total_len != got || crc32(&wbuf[QUEUE_FILE_HDR..got]) != stored_crc {
                continue;
            }
            let mut jhdr = VmailPeerJobHeader::empty();
            unsafe {
                core::ptr::copy_nonoverlapping(
                    wbuf[QUEUE_FILE_HDR..].as_ptr(),
                    (&mut jhdr as *mut VmailPeerJobHeader) as *mut u8,
                    VmailPeerJobHeader::SIZE,
                );
            }
            let elen = jhdr.env_len as usize;
            if jhdr.job_id != file_jid
                || jhdr.attempts >= MAX_OUTBOX_ATTEMPTS
                || jhdr.peer_ip == [0; 4]
                || jhdr.peer_port == 0
                || jhdr.sni_len == 0
                || (jhdr.sni_len as usize) > VMAIL_MAX_SNI_LEN
                || !valid_sni(&jhdr.sni[..jhdr.sni_len as usize])
                || QUEUE_FILE_HDR + VmailPeerJobHeader::SIZE + elen != got
                || elen < VmailEnvelopeHeader::SIZE
                || elen > VMAIL_MAX_ENVELOPE_LEN
            {
                continue;
            }
            let env_slice = &wbuf[QUEUE_FILE_HDR + VmailPeerJobHeader::SIZE..got];
            let mut ehdr = VmailEnvelopeHeader::empty();
            unsafe {
                core::ptr::copy_nonoverlapping(
                    env_slice.as_ptr(),
                    (&mut ehdr as *mut VmailEnvelopeHeader) as *mut u8,
                    VmailEnvelopeHeader::SIZE,
                );
            }
            let clen = ehdr.cipher_len as usize;
            if ehdr.magic != VMAIL_MAGIC
                || ehdr.version != VMAIL_VERSION
                || !vmail_mode_is_opaque_sealed(ehdr.security_mode)
                || clen < 2
                || clen > VMAIL_MAX_CIPHER_LEN
                || VmailEnvelopeHeader::SIZE + clen != elen
                || !valid_mailbox_id(id_slice(&ehdr.sender))
                || !valid_mailbox_id(id_slice(&ehdr.recipient))
                || compute_envelope_crc32(&ehdr, &env_slice[VmailEnvelopeHeader::SIZE..])
                    != ehdr.envelope_crc32
            {
                continue;
            }
            // After crash recovery, jobs that were mid-transmit become retryable.
            let prior = vmail_delivery_state_get(jhdr.flags);
            let recovered = if prior == VMAIL_DELIVERY_REMOTE_PERSISTED {
                // Should not remain on disk; treat as stale and skip.
                continue;
            } else if prior == VMAIL_DELIVERY_REMOTE_SYNCED {
                // D2 confirmed; retain until D3 — do not force retransmit on recovery.
                VMAIL_DELIVERY_REMOTE_SYNCED
            } else if prior == VMAIL_DELIVERY_TRANSMITTING
                || prior == VMAIL_DELIVERY_REMOTE_ACCEPTED
            {
                // Accepted-but-unacked-persist or in-flight: keep durable, retry carefully.
                VMAIL_DELIVERY_RETRY_WAIT
            } else if prior == 0 {
                VMAIL_DELIVERY_QUEUED
            } else {
                prior
            };
            jhdr.flags = vmail_delivery_state_set(jhdr.flags, recovered);
            jhdr.next_retry_ms = 0; // Ready immediately after reboot/recovery
            self.outbox[qslot].used = true;
            self.outbox[qslot].hdr = jhdr;
            self.outbox[qslot].sender = ehdr.sender;
            self.outbox[qslot].env[..elen].copy_from_slice(env_slice);
            self.outbox[qslot].content_digest = sha256(env_slice);
            self.outbox[qslot].remote_msg_id = 0;
            qslot += 1;
            if file_jid >= self.next_job_id {
                self.next_job_id = file_jid.saturating_add(1);
            }
        }
        if self.next_job_id == 0 || self.next_job_id > VMAIL_MAX_MSG_ID {
            self.next_job_id = 1;
        }
    }

    fn persist_outbox_slot(&self, slot: usize) -> Result<(), i64> {
        let job = &self.outbox[slot];
        let elen = job.hdr.env_len as usize;
        let total = QUEUE_FILE_HDR + VmailPeerJobHeader::SIZE + elen;
        let wbuf = unsafe { &mut *addr_of_mut!(WORK_PEER_BUF) };
        wbuf[0..4].copy_from_slice(&QUEUE_MAGIC);
        wr_u32(wbuf, 8, total as u32);
        unsafe {
            core::ptr::copy_nonoverlapping(
                (&job.hdr as *const VmailPeerJobHeader) as *const u8,
                wbuf[QUEUE_FILE_HDR..].as_mut_ptr(),
                VmailPeerJobHeader::SIZE,
            );
        }
        wbuf[QUEUE_FILE_HDR + VmailPeerJobHeader::SIZE..total].copy_from_slice(&job.env[..elen]);
        let c = crc32(&wbuf[QUEUE_FILE_HDR..total]);
        wr_u32(wbuf, 4, c);
        let mut pbuf = [0u8; 24];
        let path = format_queue_path(job.hdr.job_id, &mut pbuf);
        let res = self.vfs_write_file_from_buf(path, &wbuf[..total]);
        wipe_slice(&mut wbuf[..total]);
        res
    }

    fn wipe_and_unlink_queue(&mut self, slot: usize) {
        let jid = self.outbox[slot].hdr.job_id;
        let elen = self.outbox[slot].hdr.env_len as usize;
        let wipe_len = (QUEUE_FILE_HDR + VmailPeerJobHeader::SIZE + elen)
            .min(QUEUE_FILE_HDR + VMAIL_MAX_PEER_JOB_LEN);
        let mut pbuf = [0u8; 24];
        let path = format_queue_path(jid, &mut pbuf);
        let wbuf = unsafe { &mut *addr_of_mut!(WORK_PEER_BUF) };
        wipe_slice(&mut wbuf[..wipe_len]);
        let _ = self.vfs_write_file_from_buf(path, &wbuf[..wipe_len]);
        let _ = vfs_unlink(self.vfs_ep, path);
        let _ = vfs_sync(self.vfs_ep);
        wipe_slice(&mut self.outbox[slot].env);
        self.outbox[slot] = OutboxJob::empty();
    }

    /// Find (or allocate) the abuse-guard slot for a live caller PID.
    fn guard_idx(&mut self, pid: u32) -> Option<usize> {
        for i in 0..MAX_GUARDS {
            if self.guards[i].used && !pid_is_alive(self.guards[i].pid) {
                self.guards[i] = PidGuard::empty();
            }
        }
        for i in 0..MAX_GUARDS {
            if self.guards[i].used && self.guards[i].pid == pid {
                return Some(i);
            }
        }
        for i in 0..MAX_GUARDS {
            if !self.guards[i].used {
                self.guards[i] = PidGuard {
                    used: true,
                    pid,
                    ..PidGuard::empty()
                };
                return Some(i);
            }
        }
        None
    }

    fn gc_dead_sessions(&mut self) {
        for i in 0..MAX_SESSIONS {
            if self.sessions[i].used && !pid_is_alive(self.sessions[i].pid) {
                self.sessions[i] = Session::empty();
            }
        }
    }

    /// Connect to `veltrix.log` if not connected (retry at most every 2 s: svc_log may start after
    /// us). The first successful connection announces the service state once.
    fn log_connect(&mut self, now: u64) -> bool {
        if self.log_ep == CAP_NONE {
            if now < self.log_next_lookup_ms {
                return false;
            }
            self.log_next_lookup_ms = now + 2000;
            let c = svc_lookup("veltrix.log");
            if c <= 0 {
                return false;
            }
            self.log_ep = c as u32;
        }
        if !self.log_hello_sent {
            self.log_hello_sent = true;
            let mut l = Line::new("vmail: online boxes=");
            l.n(self.box_count() as u64).s(" msgs=").n(self.msg_count() as u64).s(" net=off");
            if syslog(self.log_ep, LOG_LEVEL_INFO, l.as_str()) < 0 {
                let _ = cap_close(self.log_ep);
                self.log_ep = CAP_NONE;
                self.log_hello_sent = false;
                return false;
            }
        }
        true
    }

    /// Best-effort audit line to `veltrix.log`. Privacy rule: NEVER pass mailbox names, subjects,
    /// bodies, passwords, secrets or keys here — only counters, ids, caller PIDs and error codes.
    /// (The service is blind and never sees plaintext or keys; this keeps names out of the
    /// world-readable syslog too.)
    fn vlog(&mut self, level: u8, line: &Line) {
        let now = uptime_ms();
        if now.saturating_sub(self.log_window_start_ms) >= 1000 {
            self.log_window_start_ms = now;
            self.log_used = 0;
        }
        if self.log_used >= LOG_BUDGET_PER_SEC {
            self.log_dropped = self.log_dropped.saturating_add(1);
            return;
        }
        if !self.log_connect(now) {
            return;
        }
        self.log_used += 1;
        if syslog(self.log_ep, level, line.as_str()) < 0 {
            let _ = cap_close(self.log_ep);
            self.log_ep = CAP_NONE;
        }
        if self.log_dropped > 0 && self.log_used < LOG_BUDGET_PER_SEC {
            let mut l = Line::new("vmail: audit lines dropped=");
            l.n(self.log_dropped as u64);
            self.log_dropped = 0;
            self.log_used += 1;
            if syslog(self.log_ep, LOG_LEVEL_WARN, l.as_str()) < 0 {
                let _ = cap_close(self.log_ep);
                self.log_ep = CAP_NONE;
            }
        }
    }

    fn find_box(&self, name: &[u8]) -> Option<usize> {
        for i in 0..MAX_BOXES {
            if self.boxes[i].used && self.boxes[i].name_bytes() == name {
                return Some(i);
            }
        }
        None
    }

    fn find_session_box(&mut self, pid: u32) -> Option<usize> {
        self.gc_dead_sessions();
        for i in 0..MAX_SESSIONS {
            if self.sessions[i].used && self.sessions[i].pid == pid {
                let bi = self.sessions[i].box_idx;
                if bi < MAX_BOXES && self.boxes[bi].used {
                    return Some(bi);
                }
            }
        }
        None
    }

    fn clear_session(&mut self, pid: u32) {
        for i in 0..MAX_SESSIONS {
            if self.sessions[i].used && self.sessions[i].pid == pid {
                self.sessions[i] = Session::empty();
            }
        }
    }

    fn set_session(&mut self, pid: u32, box_idx: usize) -> Result<(), i64> {
        self.gc_dead_sessions();
        for i in 0..MAX_SESSIONS {
            if self.sessions[i].used && self.sessions[i].pid == pid {
                self.sessions[i].box_idx = box_idx;
                return Ok(());
            }
        }
        for i in 0..MAX_SESSIONS {
            if !self.sessions[i].used {
                self.sessions[i] = Session {
                    used: true,
                    pid,
                    box_idx,
                };
                return Ok(());
            }
        }
        Err(E_NOSPC)
    }

    fn box_count(&self) -> u32 {
        let mut n = 0u32;
        for i in 0..MAX_BOXES {
            if self.boxes[i].used {
                n += 1;
            }
        }
        n
    }

    fn msg_count(&self) -> u32 {
        let mut n = 0u32;
        for i in 0..MAX_MESSAGES {
            if self.messages[i].used {
                n += 1;
            }
        }
        n
    }

    fn read_auth_payload_shm(&self, shm_cap: u32, len: u32) -> Result<VmailAuthPayload, i64> {
        if shm_cap == CAP_NONE {
            return Err(E_BADCAP);
        }
        if (len as usize) < VmailAuthPayload::SIZE {
            let _ = cap_close(shm_cap);
            return Err(E_INVAL);
        }
        let mut sinfo = ShmInfo::empty();
        if shm_info(shm_cap, &mut sinfo) != E_OK || (sinfo.size_bytes as usize) < VmailAuthPayload::SIZE {
            let _ = cap_close(shm_cap);
            return Err(E_BADCAP);
        }
        let va = shm_map(shm_cap, 0, SHM_MAP_READ);
        if va < 0 {
            let _ = cap_close(shm_cap);
            return Err(va);
        }
        let mut payload = VmailAuthPayload::empty();
        unsafe {
            core::ptr::copy_nonoverlapping(
                va as *const u8,
                (&mut payload as *mut VmailAuthPayload) as *mut u8,
                VmailAuthPayload::SIZE,
            );
        }
        let _ = shm_unmap(va as usize);
        let _ = cap_close(shm_cap);
        Ok(payload)
    }

    fn handle_status(&self, out: &mut IpcMsg) {
        let st = VmailStatus {
            msg_count: self.msg_count(),
            box_count: self.box_count(),
            next_msg_id: self.next_msg_id,
            security_mode: VMAIL_MODE_LOCAL_SEALED,
            storage_ok: if self.storage_ok { 1 } else { 0 },
            network_online: if vmail_net_is_online() { 1 } else { 0 },
            owner_pid: self.owner_pid,
            _pad: 0,
        };
        out.tag = 0;
        out.len = VmailStatus::SIZE as u32;
        unsafe {
            core::ptr::copy_nonoverlapping(
                (&st as *const VmailStatus) as *const u8,
                out.data.as_mut_ptr(),
                VmailStatus::SIZE,
            );
        }
    }

    fn handle_register_box(&mut self, sender_pid: u32, shm_cap: u32, len: u32) -> i64 {
        let payload = match self.read_auth_payload_shm(shm_cap, len) {
            Ok(p) => p,
            Err(e) => return e,
        };
        if !self.storage_ok {
            return E_IO;
        }
        let nlen = payload.mailbox_len as usize;
        if nlen == 0 || nlen > VMAIL_MAX_ID_LEN {
            return E_INVAL;
        }
        let name = &payload.mailbox[..nlen];
        if contains_aurum_private(name) {
            self.aurum_isolation_denies += 1;
            return E_PERM;
        }
        if !valid_mailbox_id(name) {
            return E_INVAL;
        }
        if self.find_box(name).is_some() {
            return E_EXISTS;
        }
        let Some(gi) = self.guard_idx(sender_pid) else {
            return E_NOSPC;
        };
        if self.guards[gi].regs >= VMAIL_MAX_REG_PER_PID {
            return E_NOSPC; // per-process registration quota (anti table-exhaustion)
        }
        let mut free_slot = None;
        for i in 0..MAX_BOXES {
            if !self.boxes[i].used {
                free_slot = Some(i);
                break;
            }
        }
        let Some(slot) = free_slot else {
            return E_NOSPC;
        };
        let mut mb = Mailbox::empty();
        mb.used = true;
        mb.name[..nlen].copy_from_slice(name);
        mb.name_len = nlen;
        mb.verifier = payload.token;
        self.boxes[slot] = mb;
        if let Err(e) = self.persist_boxes() {
            self.boxes[slot] = Mailbox::empty();
            return e;
        }
        self.guards[gi].regs += 1;
        E_OK
    }

    fn handle_auth_box(&mut self, sender_pid: u32, shm_cap: u32, len: u32) -> i64 {
        let payload = match self.read_auth_payload_shm(shm_cap, len) {
            Ok(p) => p,
            Err(e) => return e,
        };
        let now = uptime_ms();
        let Some(gi) = self.guard_idx(sender_pid) else {
            return E_BUSY;
        };
        // Backoff applies BEFORE any secret comparison so a locked caller learns nothing.
        if now < self.guards[gi].locked_until_ms {
            return E_BUSY;
        }
        let nlen = payload.mailbox_len as usize;
        if nlen == 0 || nlen > VMAIL_MAX_ID_LEN {
            self.clear_session(sender_pid);
            return E_INVAL;
        }
        let name = &payload.mailbox[..nlen];
        let found = self.find_box(name);
        if let Some(bi) = found {
            if now < self.boxes[bi].locked_until_ms {
                return E_BUSY;
            }
        }
        let ok = match found {
            Some(bi) => {
                let computed = derive_auth_verifier(&payload.token);
                ct_eq_32(&computed, &self.boxes[bi].verifier)
            }
            None => false,
        };
        if !ok {
            self.clear_session(sender_pid);
            self.guards[gi].fails = self.guards[gi].fails.saturating_add(1);
            self.guards[gi].locked_until_ms = now + auth_backoff_ms(self.guards[gi].fails);
            if let Some(bi) = found {
                self.boxes[bi].fail_count = self.boxes[bi].fail_count.saturating_add(1);
                self.boxes[bi].locked_until_ms = now + auth_backoff_ms(self.boxes[bi].fail_count);
            }
            return E_PERM;
        }
        let bi = found.unwrap_or(0);
        self.guards[gi].fails = 0;
        self.guards[gi].locked_until_ms = 0;
        self.boxes[bi].fail_count = 0;
        self.boxes[bi].locked_until_ms = 0;
        match self.set_session(sender_pid, bi) {
            Ok(()) => E_OK,
            Err(e) => e,
        }
    }

    fn handle_send_shm(&mut self, sender_pid: u32, shm_cap: u32, len: u32, draft: Option<(u32, [u8; 16])>) -> Result<u32, i64> {
        if shm_cap == CAP_NONE {
            return Err(E_BADCAP);
        }
        let total = len as usize;
        if total < VmailEnvelopeHeader::SIZE || total > VMAIL_MAX_ENVELOPE_LEN {
            let _ = cap_close(shm_cap);
            return Err(E_INVAL);
        }
        let Some(caller_bi) = self.find_session_box(sender_pid) else {
            let _ = cap_close(shm_cap);
            return Err(E_PERM);
        };
        if !self.storage_ok {
            let _ = cap_close(shm_cap);
            return Err(E_IO);
        }
        let mut sinfo = ShmInfo::empty();
        if shm_info(shm_cap, &mut sinfo) != E_OK || (sinfo.size_bytes as usize) < total {
            let _ = cap_close(shm_cap);
            return Err(E_BADCAP);
        }
        let va = shm_map(shm_cap, 0, SHM_MAP_READ);
        if va < 0 {
            let _ = cap_close(shm_cap);
            return Err(va);
        }
        let work = unsafe { &mut *addr_of_mut!(WORK_BUF) };
        unsafe {
            core::ptr::copy_nonoverlapping(va as *const u8, work.as_mut_ptr(), total);
        }
        let _ = shm_unmap(va as usize);
        let _ = cap_close(shm_cap);

        let mut hdr = VmailEnvelopeHeader::empty();
        unsafe {
            core::ptr::copy_nonoverlapping(
                work.as_ptr(),
                (&mut hdr as *mut VmailEnvelopeHeader) as *mut u8,
                VmailEnvelopeHeader::SIZE,
            );
        }
        if hdr.magic != VMAIL_MAGIC || hdr.version != VMAIL_VERSION {
            return Err(E_INVAL);
        }
        // SMTP still reserved. Treaty HPKE is opaque client-sealed storage (daemon never opens).
        if hdr.security_mode == VMAIL_MODE_SMTP_TRANSPORT {
            return Err(E_NOSYS);
        }
        if !vmail_mode_is_opaque_sealed(hdr.security_mode) {
            return Err(E_INVAL);
        }
        let clen = hdr.cipher_len as usize;
        if clen < 2 || clen > VMAIL_MAX_CIPHER_LEN || VmailEnvelopeHeader::SIZE + clen != total {
            return Err(E_INVAL);
        }
        let cipher = &work[VmailEnvelopeHeader::SIZE..total];
        if compute_envelope_crc32(&hdr, cipher) != hdr.envelope_crc32 {
            return Err(E_INVAL);
        }

        // Enforce sender identity strictly from kernel-verified PID session.
        let sender_id = id_slice(&hdr.sender);
        if sender_id != self.boxes[caller_bi].name_bytes() {
            return Err(E_PERM);
        }
        let recip_id = id_slice(&hdr.recipient);
        if contains_aurum_private(recip_id) {
            self.aurum_isolation_denies += 1;
            return Err(E_PERM);
        }
        if !valid_mailbox_id(recip_id) || self.find_box(recip_id).is_none() {
            return Err(E_NOTFOUND);
        }

        if is_draft(hdr.flags) && sender_id != recip_id {
            return Err(E_PERM);
        }
        if !is_draft(hdr.flags) && hdr.flags & VMAIL_FLAG_DRAFT_RECIPIENT != 0 {
            return Err(E_INVAL);
        }
        let (slot, msg_id) = if let Some((id, nonce)) = draft {
            let slot = self.messages.iter().position(|m| m.used && m.msg_id == id).ok_or(E_NOTFOUND)?;
            let old = &self.messages[slot];
            if !is_draft(old.flags) || id_slice(&old.sender) != sender_id {
                return Err(E_PERM);
            }
            if old.nonce != nonce {
                return Err(E_AGAIN);
            }
            (slot, id)
        } else {
            let count = self.messages.iter().filter(|m| m.used && id_slice(&m.sender) == sender_id).count();
            if count >= VMAIL_MAX_PER_SENDER {
                return Err(E_NOSPC);
            }
            let slot = self.messages.iter().position(|m| !m.used).ok_or(E_NOSPC)?;
            let id = next_free_msg_id(self.next_msg_id, |id| {
                self.messages.iter().any(|m| m.used && m.msg_id == id)
            }).ok_or(E_NOSPC)?;
            (slot, id)
        };
        let ts = uptime_ms();
        hdr.msg_id = msg_id;
        hdr.timestamp_ms = ts;
        if hdr.conversation_id == 0 {
            hdr.conversation_id = msg_id;
        }
        hdr.envelope_crc32 = compute_envelope_crc32(&hdr, cipher);
        unsafe {
            core::ptr::copy_nonoverlapping(
                (&hdr as *const VmailEnvelopeHeader) as *const u8,
                work.as_mut_ptr(),
                VmailEnvelopeHeader::SIZE,
            );
        }

        let mut pbuf = [0u8; 24];
        let path = format_msg_path(msg_id, &mut pbuf);
        self.vfs_write_file_from_buf(path, &work[..total])?;

        if draft.is_none() {
            self.next_msg_id = if msg_id >= VMAIL_MAX_MSG_ID { 1 } else { msg_id + 1 };
        }
        let mut tag_prefix = [0u8; 8];
        tag_prefix.copy_from_slice(&hdr.auth_tag[..8]);
        let conv = hdr.conversation_id;
        self.messages[slot] = MsgIndex {
            used: true,
            msg_id,
            timestamp_ms: ts,
            cipher_len: hdr.cipher_len,
            security_mode: hdr.security_mode,
            flags: hdr.flags,
            conversation_id: conv,
            sender: hdr.sender,
            recipient: hdr.recipient,
            nonce: hdr.nonce,
            tag_prefix,
        };
        wipe_slice(&mut work[..total]);
        Ok(msg_id)
    }

    fn handle_list(&mut self, sender_pid: u32, req_idx: u32, out: &mut IpcMsg) -> i64 {
        let Some(caller_bi) = self.find_session_box(sender_pid) else {
            return E_PERM;
        };
        let caller_name = self.boxes[caller_bi].name_bytes();
        let mut seen = 0u32;
        for i in 0..MAX_MESSAGES {
            if self.messages[i].used && mailbox_can_read(self.messages[i].flags, id_slice(&self.messages[i].sender), id_slice(&self.messages[i].recipient), caller_name) {
                if seen == req_idx {
                    out.tag = 0;
                    wr_u32(&mut out.data, 0, self.messages[i].msg_id);
                    wr_u64(&mut out.data, 4, self.messages[i].timestamp_ms);
                    wr_u32(&mut out.data, 12, self.messages[i].cipher_len);
                    wr_u32(&mut out.data, 16, self.messages[i].security_mode);
                    out.data[20..44].copy_from_slice(&self.messages[i].sender);
                    wr_u32(&mut out.data, 44, self.messages[i].flags);
                    out.len = 48;
                    return E_OK;
                }
                seen += 1;
            }
        }
        E_NOTFOUND
    }

    fn handle_read_shm(
        &mut self,
        sender_pid: u32,
        msg_id: u32,
        max_len: u32,
        shm_cap: u32,
    ) -> Result<u32, i64> {
        if shm_cap == CAP_NONE {
            return Err(E_BADCAP);
        }
        let Some(caller_bi) = self.find_session_box(sender_pid) else {
            let _ = cap_close(shm_cap);
            return Err(E_PERM);
        };
        let caller_name = self.boxes[caller_bi].name_bytes();

        let mut found = None;
        for i in 0..MAX_MESSAGES {
            if self.messages[i].used && self.messages[i].msg_id == msg_id {
                found = Some(i);
                break;
            }
        }
        let Some(mi) = found else {
            let _ = cap_close(shm_cap);
            return Err(E_NOTFOUND);
        };
        if !mailbox_can_read(self.messages[mi].flags, id_slice(&self.messages[mi].sender), id_slice(&self.messages[mi].recipient), caller_name) {
            let _ = cap_close(shm_cap);
            return Err(E_PERM);
        }

        let mut pbuf = [0u8; 24];
        let path = format_msg_path(msg_id, &mut pbuf);
        let work = unsafe { &mut *addr_of_mut!(WORK_BUF) };
        let got = match self.vfs_read_file_to_buf(path, work) {
            Ok(n) => n,
            Err(e) => {
                let _ = cap_close(shm_cap);
                return Err(e);
            }
        };
        if got > max_len as usize {
            let _ = cap_close(shm_cap);
            return Err(E_INVAL);
        }

        let mut sinfo = ShmInfo::empty();
        if shm_info(shm_cap, &mut sinfo) != E_OK || (sinfo.size_bytes as usize) < got {
            let _ = cap_close(shm_cap);
            return Err(E_BADCAP);
        }
        let va = shm_map(shm_cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
        if va < 0 {
            let _ = cap_close(shm_cap);
            return Err(va);
        }
        unsafe {
            core::ptr::copy_nonoverlapping(work.as_ptr(), va as *mut u8, got);
        }
        let _ = shm_unmap(va as usize);
        let _ = cap_close(shm_cap);
        // Mark read for recipient (independent of delivery state).
        if id_slice(&self.messages[mi].recipient) == caller_name
            && (self.messages[mi].flags & VMAIL_FLAG_READ) == 0
        {
            let nf = self.messages[mi].flags | VMAIL_FLAG_READ;
            let _ = self.persist_msg_meta(mi, nf, self.messages[mi].conversation_id);
        }
        Ok(got as u32)
    }

    fn handle_delete(&mut self, sender_pid: u32, msg_id: u32) -> i64 {
        let Some(caller_bi) = self.find_session_box(sender_pid) else {
            return E_PERM;
        };
        let caller_name = self.boxes[caller_bi].name_bytes();

        let mut found = None;
        for i in 0..MAX_MESSAGES {
            if self.messages[i].used && self.messages[i].msg_id == msg_id {
                found = Some(i);
                break;
            }
        }
        let Some(mi) = found else {
            return E_NOTFOUND;
        };
        if !mailbox_can_read(self.messages[mi].flags, id_slice(&self.messages[mi].sender), id_slice(&self.messages[mi].recipient), caller_name) {
            return E_PERM;
        }
        // Soft-delete: first Delete moves to Trash; Delete while in Trash purges.
        let folder = vmail_folder_get(self.messages[mi].flags);
        if folder != VMAIL_FOLDER_TRASH {
            return self.handle_move_folder(sender_pid, msg_id, VMAIL_FOLDER_TRASH);
        }
        let mut pbuf = [0u8; 24];
        let path = format_msg_path(msg_id, &mut pbuf);
        // Overwrite the stored envelope with zeros, then unlink. This is not a
        // physical secure erase: free sectors and older copies can still hold ciphertext.
        let wipe_len = (self.messages[mi].cipher_len as usize)
            .saturating_add(256)
            .min(VMAIL_MAX_ENVELOPE_LEN);
        if wipe_len > 0 {
            let work = unsafe { &mut *addr_of_mut!(WORK_BUF) };
            for b in work.iter_mut().take(wipe_len) {
                *b = 0;
            }
            let _ = vfs_write_file(self.vfs_ep, path, &work[..wipe_len]);
        }
        let rc = vfs_unlink(self.vfs_ep, path);
        if rc != E_OK && rc != E_NOTFOUND {
            return rc;
        }
        let _ = vfs_sync(self.vfs_ep);
        self.messages[mi] = MsgIndex::empty();
        E_OK
    }

    fn persist_msg_meta(&mut self, mi: usize, new_flags: u32, conversation_id: u32) -> i64 {
        let msg_id = self.messages[mi].msg_id;
        self.messages[mi].flags = new_flags;
        self.messages[mi].conversation_id = conversation_id;
        if !self.storage_ok {
            return E_OK;
        }
        let mut pbuf = [0u8; 24];
        let path = format_msg_path(msg_id, &mut pbuf);
        let work = unsafe { &mut *addr_of_mut!(WORK_BUF) };
        let Ok(n) = self.vfs_read_file_to_buf(path, work) else {
            return E_IO;
        };
        if n < VmailEnvelopeHeader::SIZE {
            return E_IO;
        }
        let mut hdr = VmailEnvelopeHeader::empty();
        unsafe {
            core::ptr::copy_nonoverlapping(
                work.as_ptr(),
                (&mut hdr as *mut VmailEnvelopeHeader) as *mut u8,
                VmailEnvelopeHeader::SIZE,
            );
        }
        hdr.flags = new_flags;
        hdr.conversation_id = conversation_id;
        hdr.envelope_crc32 = compute_envelope_crc32(&hdr, &work[VmailEnvelopeHeader::SIZE..n]);
        unsafe {
            core::ptr::copy_nonoverlapping(
                (&hdr as *const VmailEnvelopeHeader) as *const u8,
                work.as_mut_ptr(),
                VmailEnvelopeHeader::SIZE,
            );
        }
        match self.vfs_write_file_from_buf(path, &work[..n]) {
            Ok(()) => E_OK,
            Err(e) => e,
        }
    }

    fn synth_magic_ok(buf: &[u8]) -> bool {
        buf.len() >= 8 && buf[..8] == VMAIL_SYNTH_MAGIC
    }

    fn synth_send(&mut self, req: &IpcMsg) -> i64 {
        if req.len < 1 {
            if req.cap != CAP_NONE {
                let _ = cap_close(req.cap);
            }
            return E_INVAL;
        }
        let transport = req.data[0];
        if transport == VMAIL_TRANSPORT_TLS || transport == VMAIL_TRANSPORT_FEDERATION {
            if req.cap != CAP_NONE {
                let _ = cap_close(req.cap);
            }
            return E_NOSYS;
        }
        if req.len < 11 || req.cap == CAP_NONE {
            if req.cap != CAP_NONE {
                let _ = cap_close(req.cap);
            }
            return E_INVAL;
        }
        if transport != VMAIL_TRANSPORT_EXP_UDP && transport != VMAIL_TRANSPORT_EXP_TCP {
            let _ = cap_close(req.cap);
            return E_NOSYS;
        }
        let ip = [req.data[1], req.data[2], req.data[3], req.data[4]];
        let port = u16::from_be_bytes([req.data[5], req.data[6]]);
        let len = u32::from_le_bytes([req.data[7], req.data[8], req.data[9], req.data[10]]);
        if len < 8 || (len as usize) > 256 {
            let _ = cap_close(req.cap);
            return E_INVAL;
        }
        let va = shm_map(req.cap, 0, SHM_MAP_READ);
        if va <= 0 {
            let _ = cap_close(req.cap);
            return if va == 0 { E_PERM } else { va };
        }
        let mut tmp = [0u8; 8];
        unsafe {
            core::ptr::copy_nonoverlapping(va as *const u8, tmp.as_mut_ptr(), 8);
        }
        let _ = shm_unmap(va as usize);
        if !Self::synth_magic_ok(&tmp) {
            let _ = cap_close(req.cap);
            return E_PERM;
        }
        let Some(net) = wait_for_service("veltrix.net", 1000) else {
            let _ = cap_close(req.cap);
            return E_NOTFOUND;
        };
        let proto = if transport == VMAIL_TRANSPORT_EXP_TCP { NET_PROTO_TCP } else { NET_PROTO_UDP };
        let Ok(sock) = net_sock_create(net, proto) else {
            let _ = cap_close(req.cap);
            return E_IO;
        };
        if net_sock_bind(net, sock, [0, 0, 0, 0], 0).is_err() {
            let _ = net_sock_close(net, sock);
            let _ = cap_close(req.cap);
            return E_IO;
        }
        let rc = if transport == VMAIL_TRANSPORT_EXP_UDP {
            net_udp_send_shm(net, sock, ip, port, req.cap, 0, len).map(|_| ())
        } else if net_tcp_connect(net, sock, ip, port, 2000) != E_OK {
            Err(E_IO)
        } else {
            net_tcp_send_shm(net, sock, req.cap, 0, len, 2000).map(|_| ())
        };
        let _ = net_sock_close(net, sock);
        let _ = cap_close(req.cap);
        match rc {
            Ok(()) => E_OK,
            Err(e) => e,
        }
    }

    fn synth_recv(&mut self, req: &IpcMsg) -> Result<u32, i64> {
        if req.len < 5 || req.cap == CAP_NONE {
            if req.cap != CAP_NONE {
                let _ = cap_close(req.cap);
            }
            return Err(E_INVAL);
        }
        let transport = req.data[0];
        if transport == VMAIL_TRANSPORT_TLS || transport == VMAIL_TRANSPORT_FEDERATION {
            let _ = cap_close(req.cap);
            return Err(E_NOSYS);
        }
        if transport != VMAIL_TRANSPORT_EXP_UDP {
            let _ = cap_close(req.cap);
            return Err(E_NOSYS);
        }
        let port = u16::from_be_bytes([req.data[1], req.data[2]]);
        let tmo = u16::from_le_bytes([req.data[3], req.data[4]]);
        let Some(net) = wait_for_service("veltrix.net", 1000) else {
            let _ = cap_close(req.cap);
            return Err(E_NOTFOUND);
        };
        let sock = match net_sock_create(net, NET_PROTO_UDP) {
            Ok(h) => h,
            Err(e) => {
                let _ = cap_close(req.cap);
                return Err(e);
            }
        };
        if let Err(e) = net_sock_bind(net, sock, [0, 0, 0, 0], port) {
            let _ = net_sock_close(net, sock);
            let _ = cap_close(req.cap);
            return Err(e);
        }
        let got = net_udp_recv_shm(net, sock, req.cap, 0, 256, tmo);
        let _ = net_sock_close(net, sock);
        let (_ip, _port, n, _orig) = match got {
            Ok(v) => v,
            Err(e) => {
                let _ = cap_close(req.cap);
                return Err(e);
            }
        };
        let va = shm_map(req.cap, 0, SHM_MAP_READ);
        let mut tmp = [0u8; 8];
        if va > 0 && n >= 8 {
            unsafe { core::ptr::copy_nonoverlapping(va as *const u8, tmp.as_mut_ptr(), 8); }
            let _ = shm_unmap(va as usize);
        }
        let _ = cap_close(req.cap);
        if !Self::synth_magic_ok(&tmp) {
            return Err(E_PERM);
        }
        Ok(n)
    }

    fn outbox_pending_count(&self) -> u32 {
        let mut n = 0u32;
        for j in self.outbox.iter() {
            if j.used {
                n += 1;
            }
        }
        n
    }

    fn handle_peer_send_shm(
        &mut self,
        sender_pid: u32,
        shm_cap: u32,
        len: u32,
    ) -> Result<u32, i64> {
        if shm_cap == CAP_NONE {
            return Err(E_BADCAP);
        }
        let total = len as usize;
        if total < VmailPeerJobHeader::SIZE + VmailEnvelopeHeader::SIZE
            || total > VMAIL_MAX_PEER_JOB_LEN
        {
            let _ = cap_close(shm_cap);
            return Err(E_INVAL);
        }
        let Some(caller_bi) = self.find_session_box(sender_pid) else {
            let _ = cap_close(shm_cap);
            return Err(E_PERM);
        };
        if !self.storage_ok {
            let _ = cap_close(shm_cap);
            return Err(E_IO);
        }
        let mut sinfo = ShmInfo::empty();
        if shm_info(shm_cap, &mut sinfo) != E_OK || (sinfo.size_bytes as usize) < total {
            let _ = cap_close(shm_cap);
            return Err(E_BADCAP);
        }
        let va = shm_map(shm_cap, 0, SHM_MAP_READ);
        if va < 0 {
            let _ = cap_close(shm_cap);
            return Err(va);
        }
        let wbuf = unsafe { &mut *addr_of_mut!(WORK_PEER_BUF) };
        unsafe {
            core::ptr::copy_nonoverlapping(va as *const u8, wbuf.as_mut_ptr(), total);
        }
        let _ = shm_unmap(va as usize);
        let _ = cap_close(shm_cap);

        let mut jhdr = VmailPeerJobHeader::empty();
        unsafe {
            core::ptr::copy_nonoverlapping(
                wbuf.as_ptr(),
                (&mut jhdr as *mut VmailPeerJobHeader) as *mut u8,
                VmailPeerJobHeader::SIZE,
            );
        }
        let elen = jhdr.env_len as usize;
        let slen = jhdr.sni_len as usize;
        if jhdr.peer_ip == [0; 4]
            || jhdr.peer_port == 0
            || slen == 0
            || slen > VMAIL_MAX_SNI_LEN
            || !valid_sni(&jhdr.sni[..slen])
            || VmailPeerJobHeader::SIZE + elen != total
            || elen < VmailEnvelopeHeader::SIZE
            || elen > VMAIL_MAX_ENVELOPE_LEN
        {
            wipe_slice(&mut wbuf[..total]);
            return Err(E_INVAL);
        }

        let env_slice = &mut wbuf[VmailPeerJobHeader::SIZE..total];
        let mut ehdr = VmailEnvelopeHeader::empty();
        unsafe {
            core::ptr::copy_nonoverlapping(
                env_slice.as_ptr(),
                (&mut ehdr as *mut VmailEnvelopeHeader) as *mut u8,
                VmailEnvelopeHeader::SIZE,
            );
        }
        if ehdr.magic != VMAIL_MAGIC
            || ehdr.version != VMAIL_VERSION
            || !vmail_mode_is_opaque_sealed(ehdr.security_mode)
        {
            wipe_slice(&mut wbuf[..total]);
            return Err(E_INVAL);
        }
        let clen = ehdr.cipher_len as usize;
        if clen < 2
            || clen > VMAIL_MAX_CIPHER_LEN
            || VmailEnvelopeHeader::SIZE + clen != elen
            || compute_envelope_crc32(&ehdr, &env_slice[VmailEnvelopeHeader::SIZE..])
                != ehdr.envelope_crc32
        {
            wipe_slice(&mut wbuf[..total]);
            return Err(E_INVAL);
        }
        let sender_id = id_slice(&ehdr.sender);
        if sender_id != self.boxes[caller_bi].name_bytes() {
            wipe_slice(&mut wbuf[..total]);
            return Err(E_PERM);
        }
        if is_draft(ehdr.flags) || ehdr.flags & VMAIL_FLAG_DRAFT_RECIPIENT != 0 {
            return Err(E_PERM);
        }
        if !valid_mailbox_id(id_slice(&ehdr.recipient)) || contains_aurum_private(id_slice(&ehdr.recipient)) {
            wipe_slice(&mut wbuf[..total]);
            self.aurum_isolation_denies += 1;
            return Err(E_PERM);
        }

        let mut sender_q = 0usize;
        for q in self.outbox.iter() {
            if q.used && id_slice(&q.sender) == sender_id {
                sender_q += 1;
            }
        }
        if sender_q >= MAX_OUTBOX_PER_SENDER {
            wipe_slice(&mut wbuf[..total]);
            return Err(E_NOSPC);
        }
        let mut qslot = None;
        for i in 0..MAX_OUTBOX {
            if !self.outbox[i].used {
                qslot = Some(i);
                break;
            }
        }
        let Some(slot) = qslot else {
            wipe_slice(&mut wbuf[..total]);
            return Err(E_NOSPC);
        };
        let q_ref = &self.outbox;
        let Some(job_id) = next_free_msg_id(self.next_job_id, |id| {
            q_ref.iter().any(|q| q.used && q.hdr.job_id == id)
        }) else {
            wipe_slice(&mut wbuf[..total]);
            return Err(E_NOSPC);
        };

        if (ehdr.flags & VMAIL_FLAG_SEALED) == 0 || (ehdr.flags & VMAIL_FLAG_TLS_PEER) == 0 {
            wipe_slice(&mut wbuf[..total]);
            return Err(E_INVAL);
        }
        ehdr.timestamp_ms = uptime_ms();
        ehdr.envelope_crc32 =
            compute_envelope_crc32(&ehdr, &env_slice[VmailEnvelopeHeader::SIZE..]);
        unsafe {
            core::ptr::copy_nonoverlapping(
                (&ehdr as *const VmailEnvelopeHeader) as *const u8,
                env_slice.as_mut_ptr(),
                VmailEnvelopeHeader::SIZE,
            );
        }

        jhdr.job_id = job_id;
        jhdr.attempts = 0;
        jhdr.next_retry_ms = 0;
        jhdr.flags = vmail_delivery_state_set(VMAIL_FLAG_TLS_PEER, VMAIL_DELIVERY_QUEUED);
        self.outbox[slot].used = true;
        self.outbox[slot].hdr = jhdr;
        self.outbox[slot].sender = ehdr.sender;
        self.outbox[slot].env[..elen].copy_from_slice(env_slice);
        self.outbox[slot].content_digest = sha256(env_slice);
        self.outbox[slot].remote_msg_id = 0;
        wipe_slice(&mut wbuf[..total]);

        if let Err(e) = self.persist_outbox_slot(slot) {
            wipe_slice(&mut self.outbox[slot].env);
            self.outbox[slot] = OutboxJob::empty();
            return Err(e);
        }
        self.next_job_id = if job_id >= VMAIL_MAX_MSG_ID {
            1
        } else {
            job_id + 1
        };
        Ok(job_id)
    }

    fn handle_peer_outbox_stat(&self, out: &mut IpcMsg) {
        let st = VmailPeerStats {
            pending: self.outbox_pending_count(),
            delivered: self.peer_delivered,
            failed_perm: self.peer_failed_perm,
            tls_online: if vmail_net_is_online() { 1 } else { 0 },
            tx_bytes: self.peer_tx_bytes,
            rx_bytes: self.peer_rx_bytes,
            tls_rejects: self.peer_tls_rejects,
        };
        out.tag = 0;
        out.len = VmailPeerStats::SIZE as u32;
        unsafe {
            core::ptr::copy_nonoverlapping(
                (&st as *const VmailPeerStats) as *const u8,
                out.data.as_mut_ptr(),
                VmailPeerStats::SIZE,
            );
        }
    }

    fn handle_peer_outbox_list(
        &mut self,
        sender_pid: u32,
        req_idx: u32,
        out: &mut IpcMsg,
    ) -> i64 {
        let Some(caller_bi) = self.find_session_box(sender_pid) else {
            return E_PERM;
        };
        let caller_name = self.boxes[caller_bi].name_bytes();
        let mut seen = 0u32;
        for q in self.outbox.iter() {
            if q.used && id_slice(&q.sender) == caller_name {
                if seen == req_idx {
                    out.tag = 0;
                    wr_u32(&mut out.data, 0, q.hdr.job_id);
                    wr_u32(&mut out.data, 4, q.hdr.attempts);
                    out.data[8..12].copy_from_slice(&q.hdr.peer_ip);
                    out.data[12..14].copy_from_slice(&q.hdr.peer_port.to_le_bytes());
                    out.data[14..16].copy_from_slice(&q.hdr.sni_len.to_le_bytes());
                    let sl = (q.hdr.sni_len as usize).min(24);
                    out.data[16..16 + sl].copy_from_slice(&q.hdr.sni[..sl]);
                    out.len = 40;
                    return E_OK;
                }
                seen += 1;
            }
        }
        E_NOTFOUND
    }

    fn outbox_job_expired(&self, slot: usize, now: u64) -> bool {
        let elen = self.outbox[slot].hdr.env_len as usize;
        if elen < VmailEnvelopeHeader::SIZE {
            return true;
        }
        let mut ehdr = VmailEnvelopeHeader::empty();
        unsafe {
            core::ptr::copy_nonoverlapping(
                self.outbox[slot].env.as_ptr(),
                (&mut ehdr as *mut VmailEnvelopeHeader) as *mut u8,
                VmailEnvelopeHeader::SIZE,
            );
        }
        ehdr.timestamp_ms > 0 && now.saturating_sub(ehdr.timestamp_ms) > VMAIL_OUTBOX_TTL_MS
    }

    fn isolate_outbox_job(&mut self, slot: usize, state: u32) {
        self.outbox[slot].hdr.flags =
            vmail_delivery_state_set(self.outbox[slot].hdr.flags, state);
        // Persist terminal state briefly then remove from active queue storage.
        let _ = self.persist_outbox_slot(slot);
        self.wipe_and_unlink_queue(slot);
        match state {
            VMAIL_DELIVERY_EXPIRED => {
                self.peer_expired = self.peer_expired.saturating_add(1);
                self.peer_failed_perm = self.peer_failed_perm.saturating_add(1);
            }
            VMAIL_DELIVERY_CANCELLED => {
                self.peer_cancelled = self.peer_cancelled.saturating_add(1);
            }
            _ => {
                self.peer_failed_perm = self.peer_failed_perm.saturating_add(1);
            }
        }
    }

    fn handle_peer_queue_pull(
        &mut self,
        sender_pid: u32,
        max_len: u32,
        shm_cap: u32,
    ) -> Result<u32, i64> {
        if !is_vmail_net_pid(sender_pid) {
            if shm_cap != CAP_NONE {
                let _ = cap_close(shm_cap);
            }
            return Err(E_PERM);
        }
        if shm_cap == CAP_NONE {
            return Err(E_BADCAP);
        }
        let now = uptime_ms();
        // Expire before pick.
        for i in 0..MAX_OUTBOX {
            if self.outbox[i].used && self.outbox_job_expired(i, now) {
                let st = vmail_delivery_state_get(self.outbox[i].hdr.flags);
                // D2/D1 held (REMOTE_SYNCED) must not TTL into failed_perm — await D3/CONVERGENTIA.
                if st != VMAIL_DELIVERY_REMOTE_PERSISTED && st != VMAIL_DELIVERY_REMOTE_SYNCED {
                    self.isolate_outbox_job(i, VMAIL_DELIVERY_EXPIRED);
                }
            }
        }
        let mut pick: Option<usize> = None;
        for i in 0..MAX_OUTBOX {
            let q = &self.outbox[i];
            if !q.used || q.hdr.attempts >= MAX_OUTBOX_ATTEMPTS || now < q.hdr.next_retry_ms {
                continue;
            }
            let st = vmail_delivery_state_get(q.hdr.flags);
            // REMOTE_ACCEPTED stays held until grace `next_retry_ms`; then retransmit.
            if st == VMAIL_DELIVERY_FAILED
                || st == VMAIL_DELIVERY_EXPIRED
                || st == VMAIL_DELIVERY_CANCELLED
                || st == VMAIL_DELIVERY_REMOTE_PERSISTED
                || st == VMAIL_DELIVERY_REMOTE_SYNCED
            {
                // SYNCED = D2 confirmed; hold for D3 — do not retransmit.
                continue;
            }
            let better = match pick {
                None => true,
                Some(pi) => q.hdr.next_retry_ms < self.outbox[pi].hdr.next_retry_ms,
            };
            if better {
                pick = Some(i);
            }
        }
        let Some(slot) = pick else {
            let _ = cap_close(shm_cap);
            return Err(E_NOTFOUND);
        };
        self.outbox[slot].hdr.flags = vmail_delivery_state_set(
            self.outbox[slot].hdr.flags,
            VMAIL_DELIVERY_TRANSMITTING,
        );
        let _ = self.persist_outbox_slot(slot);
        let q = &self.outbox[slot];
        let elen = q.hdr.env_len as usize;
        let total = VmailPeerJobHeader::SIZE + elen;
        if total > max_len as usize {
            let _ = cap_close(shm_cap);
            return Err(E_INVAL);
        }
        let mut sinfo = ShmInfo::empty();
        if shm_info(shm_cap, &mut sinfo) != E_OK || (sinfo.size_bytes as usize) < total {
            let _ = cap_close(shm_cap);
            return Err(E_BADCAP);
        }
        let va = shm_map(shm_cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
        if va < 0 {
            let _ = cap_close(shm_cap);
            return Err(va);
        }
        unsafe {
            core::ptr::copy_nonoverlapping(
                (&q.hdr as *const VmailPeerJobHeader) as *const u8,
                va as *mut u8,
                VmailPeerJobHeader::SIZE,
            );
            core::ptr::copy_nonoverlapping(
                q.env.as_ptr(),
                (va as usize + VmailPeerJobHeader::SIZE) as *mut u8,
                elen,
            );
        }
        let _ = shm_unmap(va as usize);
        let _ = cap_close(shm_cap);
        Ok(total as u32)
    }

    /// Transport / peer-accept only. MUST NOT retire the durable outbox job.
    fn handle_peer_queue_ack(
        &mut self,
        sender_pid: u32,
        job_id: u32,
        remote_msg_id: u32,
        bytes_tx: u32,
    ) -> i64 {
        if !is_vmail_net_pid(sender_pid) {
            return E_PERM;
        }
        for i in 0..MAX_OUTBOX {
            if self.outbox[i].used && self.outbox[i].hdr.job_id == job_id {
                let prev = vmail_delivery_state_get(self.outbox[i].hdr.flags);
                if prev == VMAIL_DELIVERY_REMOTE_PERSISTED
                    || prev == VMAIL_DELIVERY_REMOTE_SYNCED
                {
                    return E_OK; // D3 retired or D2 held — transport ACK must not regress
                }
                // Unique-job accept metric (MAXIMA): grace retransmit must not double-count.
                // Prior logic counted every TRANSMITTING→ACCEPTED transition.
                let first_accept = self.outbox[i].remote_msg_id == 0;
                self.outbox[i].remote_msg_id = remote_msg_id;
                self.outbox[i].hdr.flags = vmail_delivery_state_set(
                    self.outbox[i].hdr.flags,
                    VMAIL_DELIVERY_REMOTE_ACCEPTED,
                );
                // Grace window for durable persist ack; after this, job may retransmit.
                self.outbox[i].hdr.next_retry_ms = uptime_ms().saturating_add(5_000);
                let _ = self.persist_outbox_slot(i);
                if first_accept {
                    self.peer_remote_accepted = self.peer_remote_accepted.saturating_add(1);
                } else if prev == VMAIL_DELIVERY_REMOTE_ACCEPTED {
                    // duplicate ACK while already accepted: metric unchanged
                }
                self.peer_tx_bytes = self.peer_tx_bytes.saturating_add(bytes_tx);
                return E_OK;
            }
        }
        E_NOTFOUND
    }

    fn ensure_receipt_mac_key(&mut self) -> bool {
        if self.receipt_mac_ready {
            return true;
        }
        if !self.storage_ok {
            return false;
        }
        let mut buf = [0u8; 32];
        if let Ok(n) = self.vfs_read_file_to_buf(RECEIPT_MAC_KEY_PATH, &mut buf) {
            if n == 32 {
                self.receipt_mac_key = buf;
                self.receipt_mac_ready = true;
                return true;
            }
        }
        if getrandom(&mut buf) < 32 {
            return false;
        }
        if self.vfs_write_file_from_buf(RECEIPT_MAC_KEY_PATH, &buf).is_err() {
            return false;
        }
        self.receipt_mac_key = buf;
        self.receipt_mac_ready = true;
        true
    }

    fn receipt_mac_key_derived(&self) -> [u8; 32] {
        derive_receipt_mac_key(&self.receipt_mac_key)
    }

    /// Compute receipt MAC with node secret; caller receives 32B tag via IPC reply data.
    fn handle_peer_seal_receipt(
        &mut self,
        sender_pid: u32,
        shm_cap: u32,
        len: u32,
        out: &mut IpcMsg,
    ) -> i64 {
        if !is_vmail_net_pid(sender_pid) {
            if shm_cap != CAP_NONE {
                let _ = cap_close(shm_cap);
            }
            return E_PERM;
        }
        if !self.ensure_receipt_mac_key() {
            if shm_cap != CAP_NONE {
                let _ = cap_close(shm_cap);
            }
            return E_IO;
        }
        if shm_cap == CAP_NONE || (len as usize) < VmailDurableAck::SIZE {
            if shm_cap != CAP_NONE {
                let _ = cap_close(shm_cap);
            }
            return E_INVAL;
        }
        let mut sinfo = ShmInfo::empty();
        if shm_info(shm_cap, &mut sinfo) != E_OK
            || (sinfo.size_bytes as usize) < VmailDurableAck::SIZE
        {
            let _ = cap_close(shm_cap);
            return E_BADCAP;
        }
        let va = shm_map(shm_cap, 0, SHM_MAP_READ);
        if va < 0 {
            let _ = cap_close(shm_cap);
            return va;
        }
        let mut ack = VmailDurableAck::empty();
        unsafe {
            core::ptr::copy_nonoverlapping(
                va as *const u8,
                (&mut ack as *mut VmailDurableAck) as *mut u8,
                VmailDurableAck::SIZE,
            );
        }
        let _ = shm_unmap(va as usize);
        let _ = cap_close(shm_cap);
        if ack.magic != VmailDurableAck::MAGIC || ack.proto_ver != VMAIL_DELIVERY_PROTO_V2 {
            return E_INVAL;
        }
        if ack.durability_grade == VMAIL_DURABILITY_UNSPECIFIED
            || ack.durability_grade > VMAIL_NATIVE_CLAIMABLE_DURABILITY
        {
            return E_PERM;
        }
        let rkey = self.receipt_mac_key_derived();
        let tag = vmail_receipt_mac(
            &rkey,
            ack.proto_ver,
            ack.job_id,
            ack.remote_msg_id,
            ack.persist_tx_id,
            &ack.content_digest,
            &ack.sender,
            &ack.recipient,
            ack.durability_grade,
        );
        out.data[..32].copy_from_slice(&tag);
        out.len = 32;
        E_OK
    }

    /// Validated persistence receipt. Outbox wipe only when grade ≥ D3 (DEPENDENTIA gate).
    /// Sub-D3 → REMOTE_SYNCED + VMAIL_RC_REMOTE_SYNCED, retain job. No silent D3.
    fn handle_peer_persist_ack(
        &mut self,
        sender_pid: u32,
        shm_cap: u32,
        len: u32,
    ) -> i64 {
        if !is_vmail_net_pid(sender_pid) {
            if shm_cap != CAP_NONE {
                let _ = cap_close(shm_cap);
            }
            return E_PERM;
        }
        if shm_cap == CAP_NONE || (len as usize) < VmailDurableAck::SIZE {
            if shm_cap != CAP_NONE {
                let _ = cap_close(shm_cap);
            }
            return E_INVAL;
        }
        let mut sinfo = ShmInfo::empty();
        if shm_info(shm_cap, &mut sinfo) != E_OK
            || (sinfo.size_bytes as usize) < VmailDurableAck::SIZE
        {
            let _ = cap_close(shm_cap);
            return E_BADCAP;
        }
        let va = shm_map(shm_cap, 0, SHM_MAP_READ);
        if va < 0 {
            let _ = cap_close(shm_cap);
            return va;
        }
        let mut ack = VmailDurableAck::empty();
        unsafe {
            core::ptr::copy_nonoverlapping(
                va as *const u8,
                (&mut ack as *mut VmailDurableAck) as *mut u8,
                VmailDurableAck::SIZE,
            );
        }
        let _ = shm_unmap(va as usize);
        let _ = cap_close(shm_cap);

        if ack.magic != VmailDurableAck::MAGIC
            || (ack.proto_ver != VMAIL_DELIVERY_PROTO_V1 && ack.proto_ver != VMAIL_DELIVERY_PROTO_V2)
        {
            return E_INVAL;
        }
        for i in 0..MAX_OUTBOX {
            if !(self.outbox[i].used && self.outbox[i].hdr.job_id == ack.job_id) {
                continue;
            }
            let elen = self.outbox[i].hdr.env_len as usize;
            let mut ehdr = VmailEnvelopeHeader::empty();
            unsafe {
                core::ptr::copy_nonoverlapping(
                    self.outbox[i].env.as_ptr(),
                    (&mut ehdr as *mut VmailEnvelopeHeader) as *mut u8,
                    VmailEnvelopeHeader::SIZE,
                );
            }
            // Reject forged / cross-mail / digest mismatch receipts.
            if ack.content_digest != self.outbox[i].content_digest
                || id_slice(&ack.sender) != id_slice(&ehdr.sender)
                || id_slice(&ack.recipient) != id_slice(&ehdr.recipient)
                || id_slice(&ack.sender) != id_slice(&self.outbox[i].sender)
            {
                return E_PERM;
            }
            // FIDES/DURABILITAS: persist_tx must match store+envelope-bound identity (never uptime).
            if ack.proto_ver == VMAIL_DELIVERY_PROTO_V2 {
                if !self.ensure_receipt_mac_key() {
                    return E_IO;
                }
                // DEPENDENTIA: grade required; cannot claim above Native claimable (no silent D3).
                if ack.durability_grade == VMAIL_DURABILITY_UNSPECIFIED
                    || ack.durability_grade > VMAIL_NATIVE_CLAIMABLE_DURABILITY
                {
                    return E_PERM;
                }
                let expect_tx = vmail_persist_tx_id(
                    VMAIL_DELIVERY_PROTO_V2,
                    ack.remote_msg_id,
                    ehdr.msg_id,
                    &ehdr.nonce,
                    &ack.content_digest,
                    id_slice(&ack.sender),
                    id_slice(&ack.recipient),
                    0,
                );
                if ack.persist_tx_id == 0 || ack.persist_tx_id != expect_tx {
                    return E_PERM;
                }
                let rkey = self.receipt_mac_key_derived();
                if !vmail_receipt_mac_verify(
                    &rkey,
                    ack.proto_ver,
                    ack.job_id,
                    ack.remote_msg_id,
                    ack.persist_tx_id,
                    &ack.content_digest,
                    &ack.sender,
                    &ack.recipient,
                    ack.durability_grade,
                    &ack.auth_mac,
                ) {
                    return E_PERM;
                }
            } else {
                // v1 lacks explicit grade → cannot satisfy D3 outbox clear; safe reject wipe path.
                return E_PERM;
            }
            let prev = vmail_delivery_state_get(self.outbox[i].hdr.flags);
            if prev == VMAIL_DELIVERY_REMOTE_PERSISTED {
                self.wipe_and_unlink_queue(i);
                return E_OK;
            }
            if self.outbox[i].remote_msg_id != 0 && ack.remote_msg_id != self.outbox[i].remote_msg_id
            {
                return E_PERM;
            }
            self.outbox[i].remote_msg_id = ack.remote_msg_id;

            if ack.durability_grade >= VMAIL_OUTBOX_CLEAR_MIN_DURABILITY {
                // D3+ path — unreachable until CONVERGENTIA flush; kept for future honesty.
                self.outbox[i].hdr.flags = vmail_delivery_state_set(
                    self.outbox[i].hdr.flags,
                    VMAIL_DELIVERY_REMOTE_PERSISTED,
                );
                let _ = self.persist_outbox_slot(i);
                self.wipe_and_unlink_queue(i);
                self.peer_delivered = self.peer_delivered.saturating_add(1);
                let _ = elen;
                return E_OK;
            }

            // Explicit sub-D3: REMOTE_SYNCED — retain outbox, stop retransmit.
            if prev == VMAIL_DELIVERY_REMOTE_SYNCED {
                return VMAIL_RC_REMOTE_SYNCED;
            }
            self.peer_synced = self.peer_synced.saturating_add(1);
            self.outbox[i].hdr.flags = vmail_delivery_state_set(
                self.outbox[i].hdr.flags,
                VMAIL_DELIVERY_REMOTE_SYNCED,
            );
            // Hold indefinitely for D3 upgrade; do not schedule grace retransmit.
            self.outbox[i].hdr.next_retry_ms = u64::MAX / 4;
            let _ = self.persist_outbox_slot(i);
            let _ = elen;
            return VMAIL_RC_REMOTE_SYNCED;
        }
        E_NOTFOUND
    }

    fn handle_peer_delivery_stat(&self, out: &mut IpcMsg) {
        let mut st = VmailDeliveryStats::empty();
        for q in self.outbox.iter() {
            if !q.used {
                continue;
            }
            match vmail_delivery_state_get(q.hdr.flags) {
                VMAIL_DELIVERY_QUEUED | VMAIL_DELIVERY_LOCAL_PERSISTED => {
                    st.queued = st.queued.saturating_add(1)
                }
                VMAIL_DELIVERY_TRANSMITTING => st.transmitting = st.transmitting.saturating_add(1),
                VMAIL_DELIVERY_REMOTE_ACCEPTED => {
                    st.remote_accepted = st.remote_accepted.saturating_add(1)
                }
                VMAIL_DELIVERY_REMOTE_SYNCED => {
                    // Held for D3 — visible as accepted-not-retired for ops.
                    st.remote_accepted = st.remote_accepted.saturating_add(1)
                }
                VMAIL_DELIVERY_RETRY_WAIT => st.retry_wait = st.retry_wait.saturating_add(1),
                VMAIL_DELIVERY_FAILED => st.failed = st.failed.saturating_add(1),
                VMAIL_DELIVERY_EXPIRED => st.expired = st.expired.saturating_add(1),
                VMAIL_DELIVERY_CANCELLED => st.cancelled = st.cancelled.saturating_add(1),
                _ => {}
            }
        }
        st.remote_persisted = self.peer_delivered;
        st.remote_accepted = st.remote_accepted.saturating_add(0); // live queue only
        // Include cumulative transport accepts for ops visibility via unused packing:
        // remote_accepted field shows live; cumulative is peer_remote_accepted (logged separately).
        let _ = self.peer_remote_accepted;
        out.tag = 0;
        out.len = VmailDeliveryStats::SIZE as u32;
        unsafe {
            core::ptr::copy_nonoverlapping(
                (&st as *const VmailDeliveryStats) as *const u8,
                out.data.as_mut_ptr(),
                VmailDeliveryStats::SIZE,
            );
        }
    }

    fn handle_peer_cancel(&mut self, sender_pid: u32, job_id: u32) -> i64 {
        let Some(caller_bi) = self.find_session_box(sender_pid) else {
            return E_PERM;
        };
        let caller_name = self.boxes[caller_bi].name_bytes();
        for i in 0..MAX_OUTBOX {
            if self.outbox[i].used
                && self.outbox[i].hdr.job_id == job_id
                && id_slice(&self.outbox[i].sender) == caller_name
            {
                let st = vmail_delivery_state_get(self.outbox[i].hdr.flags);
                if st == VMAIL_DELIVERY_REMOTE_PERSISTED {
                    return E_OK;
                }
                self.isolate_outbox_job(i, VMAIL_DELIVERY_CANCELLED);
                return E_OK;
            }
        }
        E_NOTFOUND
    }

    fn handle_peer_queue_nack(
        &mut self,
        sender_pid: u32,
        job_id: u32,
        is_tls_reject: u32,
    ) -> Result<u32, i64> {
        if !is_vmail_net_pid(sender_pid) {
            return Err(E_PERM);
        }
        if is_tls_reject != 0 {
            self.peer_tls_rejects = self.peer_tls_rejects.saturating_add(1);
            for i in 0..MAX_OUTBOX {
                if self.outbox[i].used && self.outbox[i].hdr.job_id == job_id {
                    self.isolate_outbox_job(i, VMAIL_DELIVERY_FAILED);
                    return Ok(1);
                }
            }
            return Err(E_NOTFOUND);
        }
        let now = uptime_ms();
        for i in 0..MAX_OUTBOX {
            if self.outbox[i].used && self.outbox[i].hdr.job_id == job_id {
                self.outbox[i].hdr.attempts = self.outbox[i].hdr.attempts.saturating_add(1);
                let att = self.outbox[i].hdr.attempts;
                if att >= MAX_OUTBOX_ATTEMPTS {
                    self.isolate_outbox_job(i, VMAIL_DELIVERY_FAILED);
                    return Ok(att);
                }
                // Bounded exponential backoff: 800ms * 2^min(att-1,3) => 0.8s..6.4s
                let backoff = 800u64 << (att.saturating_sub(1)).min(3);
                self.outbox[i].hdr.next_retry_ms = now.saturating_add(backoff);
                self.outbox[i].hdr.flags = vmail_delivery_state_set(
                    self.outbox[i].hdr.flags,
                    VMAIL_DELIVERY_RETRY_WAIT,
                );
                let _ = self.persist_outbox_slot(i);
                return Ok(att);
            }
        }
        Err(E_NOTFOUND)
    }

    fn handle_peer_deliver_inbound(
        &mut self,
        sender_pid: u32,
        shm_cap: u32,
        len: u32,
        bytes_rx: u32,
    ) -> Result<u32, i64> {
        if !is_vmail_net_pid(sender_pid) {
            if shm_cap != CAP_NONE {
                let _ = cap_close(shm_cap);
            }
            return Err(E_PERM);
        }
        if shm_cap == CAP_NONE {
            return Err(E_BADCAP);
        }
        let total = len as usize;
        if total < VmailEnvelopeHeader::SIZE || total > VMAIL_MAX_ENVELOPE_LEN {
            let _ = cap_close(shm_cap);
            return Err(E_INVAL);
        }
        if !self.storage_ok {
            let _ = cap_close(shm_cap);
            return Err(E_IO);
        }
        let mut sinfo = ShmInfo::empty();
        if shm_info(shm_cap, &mut sinfo) != E_OK || (sinfo.size_bytes as usize) < total {
            let _ = cap_close(shm_cap);
            return Err(E_BADCAP);
        }
        let va = shm_map(shm_cap, 0, SHM_MAP_READ);
        if va < 0 {
            let _ = cap_close(shm_cap);
            return Err(va);
        }
        let work = unsafe { &mut *addr_of_mut!(WORK_BUF) };
        unsafe {
            core::ptr::copy_nonoverlapping(va as *const u8, work.as_mut_ptr(), total);
        }
        let _ = shm_unmap(va as usize);
        let _ = cap_close(shm_cap);

        let mut hdr = VmailEnvelopeHeader::empty();
        unsafe {
            core::ptr::copy_nonoverlapping(
                work.as_ptr(),
                (&mut hdr as *mut VmailEnvelopeHeader) as *mut u8,
                VmailEnvelopeHeader::SIZE,
            );
        }
        if hdr.magic != VMAIL_MAGIC
            || hdr.version != VMAIL_VERSION
            || !vmail_mode_is_opaque_sealed(hdr.security_mode)
            || (hdr.flags & VMAIL_FLAG_SEALED) == 0
        {
            wipe_slice(&mut work[..total]);
            return Err(E_INVAL);
        }
        let clen = hdr.cipher_len as usize;
        if clen < 2
            || clen > VMAIL_MAX_CIPHER_LEN
            || VmailEnvelopeHeader::SIZE + clen != total
            || compute_envelope_crc32(&hdr, &work[VmailEnvelopeHeader::SIZE..total])
                != hdr.envelope_crc32
        {
            wipe_slice(&mut work[..total]);
            return Err(E_INVAL);
        }
        let sender_id = id_slice(&hdr.sender);
        if is_draft(hdr.flags) || hdr.flags & VMAIL_FLAG_DRAFT_RECIPIENT != 0 {
            return Err(E_PERM);
        }
        let recip_id = id_slice(&hdr.recipient);
        if !valid_mailbox_id(sender_id)
            || !valid_mailbox_id(recip_id)
            || self.find_box(recip_id).is_none()
        {
            wipe_slice(&mut work[..total]);
            return Err(E_NOTFOUND);
        }

        // Idempotent deduplication by content identity (sender+recipient+nonce+tag).
        // Same identity + same content → return existing msg_id (valid confirm, no side effects).
        // Same msg_id with conflicting content is rejected as a security anomaly.
        let mut tag_prefix = [0u8; 8];
        tag_prefix.copy_from_slice(&hdr.auth_tag[..8]);
        let inbound_digest = sha256(&work[..total]);
        for m in self.messages.iter() {
            if !m.used {
                continue;
            }
            let same_party =
                id_slice(&m.sender) == sender_id && id_slice(&m.recipient) == recip_id;
            if same_party && m.nonce == hdr.nonce && m.tag_prefix == tag_prefix {
                // Reload stored envelope to compare full content digest when possible.
                let mut pbuf = [0u8; 24];
                let path = format_msg_path(m.msg_id, &mut pbuf);
                let rbuf = unsafe { &mut *addr_of_mut!(WORK_PEER_BUF) };
                if let Ok(got) = self.vfs_read_file_to_buf(path, rbuf) {
                    if got >= VmailEnvelopeHeader::SIZE {
                        let existing = sha256(&rbuf[..got]);
                        wipe_slice(&mut rbuf[..got]);
                        if existing != inbound_digest {
                            wipe_slice(&mut work[..total]);
                            return Err(E_PERM); // msg identity collision with different content
                        }
                    }
                }
                wipe_slice(&mut work[..total]);
                return Ok(m.msg_id);
            }
            // Explicit msg_id reuse with different content (if sender stamped id).
            if m.msg_id == hdr.msg_id && hdr.msg_id != 0 && (!same_party || m.nonce != hdr.nonce) {
                wipe_slice(&mut work[..total]);
                return Err(E_PERM);
            }
        }

        let mut msg_slot = None;
        for i in 0..MAX_MESSAGES {
            if !self.messages[i].used {
                msg_slot = Some(i);
                break;
            }
        }
        let Some(slot) = msg_slot else {
            wipe_slice(&mut work[..total]);
            return Err(E_NOSPC);
        };
        let msgs_ref = &self.messages;
        let Some(msg_id) = next_free_msg_id(self.next_msg_id, |id| {
            msgs_ref.iter().any(|m| m.used && m.msg_id == id)
        }) else {
            wipe_slice(&mut work[..total]);
            return Err(E_NOSPC);
        };
        let ts = uptime_ms();
        hdr.msg_id = msg_id;
        hdr.timestamp_ms = ts;
        hdr.flags = VMAIL_FLAG_SEALED | VMAIL_FLAG_TLS_PEER;
        if hdr.conversation_id == 0 {
            hdr.conversation_id = msg_id;
        }
        hdr.envelope_crc32 =
            compute_envelope_crc32(&hdr, &work[VmailEnvelopeHeader::SIZE..total]);
        unsafe {
            core::ptr::copy_nonoverlapping(
                (&hdr as *const VmailEnvelopeHeader) as *const u8,
                work.as_mut_ptr(),
                VmailEnvelopeHeader::SIZE,
            );
        }
        let mut pbuf = [0u8; 24];
        let path = format_msg_path(msg_id, &mut pbuf);
        let wres = self.vfs_write_file_from_buf(path, &work[..total]);
        wipe_slice(&mut work[..total]);
        wres?;

        self.next_msg_id = if msg_id >= VMAIL_MAX_MSG_ID {
            1
        } else {
            msg_id + 1
        };
        let conv = hdr.conversation_id;
        self.messages[slot] = MsgIndex {
            used: true,
            msg_id,
            timestamp_ms: ts,
            cipher_len: hdr.cipher_len,
            security_mode: hdr.security_mode,
            flags: hdr.flags,
            conversation_id: conv,
            sender: hdr.sender,
            recipient: hdr.recipient,
            nonce: hdr.nonce,
            tag_prefix,
        };
        self.peer_rx_bytes = self.peer_rx_bytes.saturating_add(bytes_rx);
        Ok(msg_id)
    }
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let my_pid = getpid();
    let Some(vfs_ep) = wait_for_service("veltrix.vfs", 3000) else {
        print("[svc:vmail] FATAL: veltrix.vfs unavailable\n");
        exit(1);
    };

    let ep = ep_create();
    if ep < 0 || svc_register("veltrix.vmail", ep as u32) != E_OK {
        print("[svc:vmail] FATAL: failed to register veltrix.vmail\n");
        exit(2);
    }
    let ep_cap = ep as u32;

    let st = unsafe { &mut *addr_of_mut!(STATE) };
    st.vfs_ep = vfs_ep;
    st.owner_pid = my_pid;

    // Ensure private `/data/vmail` directory exists (accessible ONLY to `"veltrix.vmail"` owner PID).
    let mk = vfs_mkdir(vfs_ep, "/data/vmail");
    st.storage_ok = mk == E_OK || mk == E_EXISTS;
    if st.storage_ok {
        st.load_boxes();
        st.load_pubkeys();
        st.load_skwrap();
        st.load_contacts_devices();
        st.scan_messages();
        st.scan_outbox();
        if !st.ensure_receipt_mac_key() {
            print("[svc:vmail] WARN: receipt_mac key unavailable\n");
        }
    }

    print("[svc:vmail] online pid=");
    print_u64(my_pid as u64);
    print(" boxes=");
    print_u64(st.box_count() as u64);
    print(" msgs=");
    print_u64(st.msg_count() as u64);
    print(" mode=LOCAL_SEALED+TREATY_HPKE net=tls_peer\n");
    let _ = st.log_connect(uptime_ms());

    loop {
        let mut req = IpcMsg::empty();
        let rcap = ipc_recv(ep_cap, &mut req);
        if rcap < 0 {
            exit(3);
        }
        let mut rep = IpcMsg::empty();
        match req.tag {
            VMAIL_OP_STATUS => {
                if req.cap != CAP_NONE {
                    let _ = cap_close(req.cap);
                }
                st.handle_status(&mut rep);
            }
            VMAIL_OP_REGISTER_BOX => {
                let len = rd_u32(&req.data, 0);
                let rc = st.handle_register_box(req.sender_pid, req.cap, len);
                rep.tag = rc as u64;
                let mut l = Line::new(if rc == E_OK { "vmail: register ok by=" } else { "vmail: register deny by=" });
                l.n(req.sender_pid as u64);
                if rc != E_OK {
                    l.s(" rc=").i(rc);
                }
                st.vlog(if rc == E_OK { LOG_LEVEL_INFO } else { LOG_LEVEL_WARN }, &l);
            }
            VMAIL_OP_AUTH_BOX => {
                let len = rd_u32(&req.data, 0);
                let rc = st.handle_auth_box(req.sender_pid, req.cap, len);
                rep.tag = rc as u64;
                let mut l = Line::new(match rc {
                    E_OK => "vmail: login ok by=",
                    E_BUSY => "vmail: login LOCKED by=",
                    _ => "vmail: login fail by=",
                });
                l.n(req.sender_pid as u64);
                if rc != E_OK && rc != E_BUSY && rc != E_PERM {
                    l.s(" rc=").i(rc);
                }
                st.vlog(if rc == E_OK { LOG_LEVEL_INFO } else { LOG_LEVEL_WARN }, &l);
            }
            VMAIL_OP_LOGOUT => {
                if req.cap != CAP_NONE {
                    let _ = cap_close(req.cap);
                }
                st.clear_session(req.sender_pid);
                rep.tag = E_OK as u64;
            }
            VMAIL_OP_SEND_SHM | VMAIL_OP_COMMIT_DRAFT => {
                let len = rd_u32(&req.data, 0);
                let draft = if req.tag == VMAIL_OP_COMMIT_DRAFT {
                    let mut nonce = [0; 16];
                    nonce.copy_from_slice(&req.data[8..24]);
                    Some((rd_u32(&req.data, 4), nonce))
                } else { None };
                let result = if draft.is_some() && req.len != 24 {
                    if req.cap != CAP_NONE { let _ = cap_close(req.cap); }
                    Err(E_INVAL)
                } else {
                    st.handle_send_shm(req.sender_pid, req.cap, len, draft)
                };
                match result {
                    Ok(msg_id) => {
                        rep.tag = 0;
                        wr_u32(&mut rep.data, 0, msg_id);
                        rep.len = 4;
                        let mut l = Line::new("vmail: send ok id=");
                        l.n(msg_id as u64).s(" by=").n(req.sender_pid as u64);
                        st.vlog(LOG_LEVEL_INFO, &l);
                    }
                    Err(e) => {
                        rep.tag = e as u64;
                        let mut l = Line::new("vmail: send deny by=");
                        l.n(req.sender_pid as u64).s(" rc=").i(e);
                        st.vlog(LOG_LEVEL_WARN, &l);
                    }
                }
            }
            VMAIL_OP_LIST => {
                if req.cap != CAP_NONE {
                    let _ = cap_close(req.cap);
                }
                let idx = rd_u32(&req.data, 0);
                let rc = st.handle_list(req.sender_pid, idx, &mut rep);
                if rc != E_OK {
                    rep.tag = rc as u64;
                }
            }
            VMAIL_OP_READ_SHM => {
                let msg_id = rd_u32(&req.data, 0);
                let max_len = rd_u32(&req.data, 4);
                match st.handle_read_shm(req.sender_pid, msg_id, max_len, req.cap) {
                    Ok(n) => {
                        rep.tag = 0;
                        wr_u32(&mut rep.data, 0, n);
                        rep.len = 4;
                    }
                    Err(e) => {
                        rep.tag = e as u64;
                    }
                }
            }
            VMAIL_OP_NET_INFO => {
                if req.cap != CAP_NONE {
                    let _ = cap_close(req.cap);
                }
                // local, experimental udp, experimental tcp, tls (unavailable), federation (unavailable)
                let words = [1u32, 1, 1, 0, 0, VMAIL_MODE_LOCAL_SEALED];
                rep.tag = 0;
                rep.len = 24;
                for (i, w) in words.iter().enumerate() {
                    rep.data[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
                }
            }
            VMAIL_OP_NET_SYNTH_SEND => {
                let rc = st.synth_send(&req);
                rep.tag = rc as u64;
            }
            VMAIL_OP_NET_SYNTH_RECV => {
                match st.synth_recv(&req) {
                    Ok(n) => {
                        rep.tag = 0;
                        rep.data[..4].copy_from_slice(&n.to_le_bytes());
                        rep.len = 4;
                    }
                    Err(e) => rep.tag = e as u64,
                }
            }
            VMAIL_OP_DELETE => {
                if req.cap != CAP_NONE {
                    let _ = cap_close(req.cap);
                }
                let msg_id = rd_u32(&req.data, 0);
                let rc = st.handle_delete(req.sender_pid, msg_id);
                rep.tag = rc as u64;
                if rc == E_OK {
                    let mut l = Line::new("vmail: delete ok id=");
                    l.n(msg_id as u64).s(" by=").n(req.sender_pid as u64);
                    st.vlog(LOG_LEVEL_INFO, &l);
                }
            }
            VMAIL_OP_PEER_SEND_SHM => {
                let len = rd_u32(&req.data, 0);
                match st.handle_peer_send_shm(req.sender_pid, req.cap, len) {
                    Ok(job_id) => {
                        rep.tag = 0;
                        wr_u32(&mut rep.data, 0, job_id);
                        rep.len = 4;
                        let mut l = Line::new("vmail: peer q job=");
                        l.n(job_id as u64).s(" by=").n(req.sender_pid as u64);
                        st.vlog(LOG_LEVEL_INFO, &l);
                    }
                    Err(e) => {
                        rep.tag = e as u64;
                        let mut l = Line::new("vmail: peer deny by=");
                        l.n(req.sender_pid as u64).s(" rc=").i(e);
                        st.vlog(LOG_LEVEL_WARN, &l);
                    }
                }
            }
            VMAIL_OP_PEER_OUTBOX_STAT => {
                if req.cap != CAP_NONE {
                    let _ = cap_close(req.cap);
                }
                st.handle_peer_outbox_stat(&mut rep);
            }
            VMAIL_OP_PEER_OUTBOX_LIST => {
                if req.cap != CAP_NONE {
                    let _ = cap_close(req.cap);
                }
                let idx = rd_u32(&req.data, 0);
                let rc = st.handle_peer_outbox_list(req.sender_pid, idx, &mut rep);
                if rc != E_OK {
                    rep.tag = rc as u64;
                }
            }
            VMAIL_OP_PEER_QUEUE_PULL => {
                let max_len = rd_u32(&req.data, 0);
                match st.handle_peer_queue_pull(req.sender_pid, max_len, req.cap) {
                    Ok(n) => {
                        rep.tag = 0;
                        wr_u32(&mut rep.data, 0, n);
                        rep.len = 4;
                    }
                    Err(e) => {
                        rep.tag = e as u64;
                    }
                }
            }
            VMAIL_OP_PEER_QUEUE_ACK => {
                if req.cap != CAP_NONE {
                    let _ = cap_close(req.cap);
                }
                let job_id = rd_u32(&req.data, 0);
                let remote_id = rd_u32(&req.data, 4);
                let bytes_tx = rd_u32(&req.data, 8);
                let rc = st.handle_peer_queue_ack(req.sender_pid, job_id, remote_id, bytes_tx);
                rep.tag = rc as u64;
                if rc == E_OK {
                    let mut l = Line::new("vmail: tx_accept job=");
                    l.n(job_id as u64).s(" rid=").n(remote_id as u64);
                    st.vlog(LOG_LEVEL_INFO, &l);
                }
            }
            VMAIL_OP_PEER_SEAL_RECEIPT => {
                let len = rd_u32(&req.data, 0);
                let rc = st.handle_peer_seal_receipt(req.sender_pid, req.cap, len, &mut rep);
                rep.tag = rc as u64;
            }
            VMAIL_OP_PEER_PERSIST_ACK => {
                let len = rd_u32(&req.data, 0);
                let rc = st.handle_peer_persist_ack(req.sender_pid, req.cap, len);
                rep.tag = rc as u64;
                if rc == E_OK {
                    let l = Line::new("vmail: tx_persist ok");
                    st.vlog(LOG_LEVEL_INFO, &l);
                } else if rc == VMAIL_RC_REMOTE_SYNCED {
                    let l = Line::new("vmail: tx_synced hold");
                    st.vlog(LOG_LEVEL_INFO, &l);
                } else {
                    let mut l = Line::new("vmail: tx_persist deny rc=");
                    l.i(rc);
                    st.vlog(LOG_LEVEL_WARN, &l);
                }
            }
            VMAIL_OP_PEER_DELIVERY_STAT => {
                if req.cap != CAP_NONE {
                    let _ = cap_close(req.cap);
                }
                st.handle_peer_delivery_stat(&mut rep);
            }
            VMAIL_OP_PEER_CANCEL => {
                if req.cap != CAP_NONE {
                    let _ = cap_close(req.cap);
                }
                let job_id = rd_u32(&req.data, 0);
                let rc = st.handle_peer_cancel(req.sender_pid, job_id);
                rep.tag = rc as u64;
            }
            VMAIL_OP_PEER_QUEUE_NACK => {
                if req.cap != CAP_NONE {
                    let _ = cap_close(req.cap);
                }
                let job_id = rd_u32(&req.data, 0);
                let err_i = rd_u32(&req.data, 4) as i32 as i64;
                let is_tls_rej = rd_u32(&req.data, 8);
                match st.handle_peer_queue_nack(req.sender_pid, job_id, is_tls_rej) {
                    Ok(att) => {
                        rep.tag = 0;
                        let mut l = Line::new(if is_tls_rej != 0 {
                            "vmail: tls_tx rej job="
                        } else {
                            "vmail: tx_tls retry job="
                        });
                        l.n(job_id as u64).s(" n=").n(att as u64).s(" e=").i(err_i);
                        st.vlog(LOG_LEVEL_WARN, &l);
                    }
                    Err(e) => {
                        rep.tag = e as u64;
                    }
                }
            }
            VMAIL_OP_PEER_DELIVER_INBOUND => {
                let len = rd_u32(&req.data, 0);
                let bytes_rx = rd_u32(&req.data, 4);
                match st.handle_peer_deliver_inbound(req.sender_pid, req.cap, len, bytes_rx) {
                    Ok(msg_id) => {
                        rep.tag = 0;
                        wr_u32(&mut rep.data, 0, msg_id);
                        rep.len = 4;
                        let mut l = Line::new("vmail: rx_tls ok id=");
                        l.n(msg_id as u64).s(" sz=").n(len as u64);
                        st.vlog(LOG_LEVEL_INFO, &l);
                    }
                    Err(e) => {
                        rep.tag = e as u64;
                        let mut l = Line::new("vmail: rx_tls deny rc=");
                        l.i(e);
                        st.vlog(LOG_LEVEL_WARN, &l);
                    }
                }
            }
            VMAIL_OP_PEER_TLS_REJECT => {
                if req.cap != CAP_NONE {
                    let _ = cap_close(req.cap);
                }
                if !is_vmail_net_pid(req.sender_pid) {
                    rep.tag = E_PERM as u64;
                } else {
                    let dir_in = rd_u32(&req.data, 0) != 0;
                    let err_i = rd_u32(&req.data, 4) as i32 as i64;
                    st.peer_tls_rejects = st.peer_tls_rejects.saturating_add(1);
                    let mut l = Line::new(if dir_in {
                        "vmail: tls_rx rej rc="
                    } else {
                        "vmail: tls_tx rej rc="
                    });
                    l.i(err_i);
                    st.vlog(LOG_LEVEL_WARN, &l);
                    rep.tag = E_OK as u64;
                }
            }
            VMAIL_OP_SET_HPKE_PK => {
                if req.cap != CAP_NONE {
                    let _ = cap_close(req.cap);
                }
                if req.len < 32 {
                    rep.tag = E_INVAL as u64;
                } else {
                    let mut pk = [0u8; 32];
                    pk.copy_from_slice(&req.data[..32]);
                    rep.tag = st.handle_set_hpke_pk(req.sender_pid, &pk) as u64;
                }
            }
            VMAIL_OP_GET_HPKE_PK => {
                if req.cap != CAP_NONE {
                    let _ = cap_close(req.cap);
                }
                let nlen = rd_u32(&req.data, 0) as usize;
                if nlen == 0 || nlen > VMAIL_MAX_ID_LEN || (req.len as usize) < 4 + nlen {
                    rep.tag = E_INVAL as u64;
                } else {
                    let name = &req.data[4..4 + nlen];
                    let rc = st.handle_get_hpke_pk(name, &mut rep);
                    if rc != E_OK {
                        rep.tag = rc as u64;
                        rep.len = 0;
                    }
                }
            }
            VMAIL_OP_SET_SK_WRAP => {
                let len = rd_u32(&req.data, 0);
                rep.tag = st.handle_set_sk_wrap(req.sender_pid, req.cap, len) as u64;
            }
            VMAIL_OP_GET_SK_WRAP => {
                let max_len = rd_u32(&req.data, 0);
                match st.handle_get_sk_wrap(req.sender_pid, req.cap, max_len) {
                    Ok(n) => {
                        rep.tag = 0;
                        wr_u32(&mut rep.data, 0, n);
                        rep.len = 4;
                    }
                    Err(e) => {
                        rep.tag = e as u64;
                    }
                }
            }
            VMAIL_OP_CONTACTS => {
                let rlen = rd_u32(&req.data, 0);
                let mlen = rd_u32(&req.data, 4);
                match st.handle_contacts_shm(req.sender_pid, req.cap, rlen, mlen) {
                    Ok(n) => {
                        rep.tag = 0;
                        wr_u32(&mut rep.data, 0, n);
                        rep.len = 4;
                    }
                    Err(e) => rep.tag = e as u64,
                }
            }
            VMAIL_OP_VERIFY_CONTACT => {
                let rlen = rd_u32(&req.data, 0);
                let mlen = rd_u32(&req.data, 4);
                match st.handle_verify_contact_shm(req.sender_pid, req.cap, rlen, mlen) {
                    Ok(n) => {
                        rep.tag = 0;
                        wr_u32(&mut rep.data, 0, n);
                        rep.len = 4;
                    }
                    Err(e) => rep.tag = e as u64,
                }
            }
            VMAIL_OP_DEVICES => {
                let rlen = rd_u32(&req.data, 0);
                let mlen = rd_u32(&req.data, 4);
                match st.handle_devices_shm(req.sender_pid, req.cap, rlen, mlen) {
                    Ok(n) => {
                        rep.tag = 0;
                        wr_u32(&mut rep.data, 0, n);
                        rep.len = 4;
                    }
                    Err(e) => rep.tag = e as u64,
                }
            }
            VMAIL_OP_SEARCH => {
                let rlen = rd_u32(&req.data, 0);
                let mlen = rd_u32(&req.data, 4);
                match st.handle_search_shm(req.sender_pid, req.cap, rlen, mlen) {
                    Ok(n) => {
                        rep.tag = 0;
                        wr_u32(&mut rep.data, 0, n);
                        rep.len = 4;
                    }
                    Err(e) => rep.tag = e as u64,
                }
            }
            VMAIL_OP_MOVE_FOLDER => {
                if req.cap != CAP_NONE {
                    let _ = cap_close(req.cap);
                }
                let mid = rd_u32(&req.data, 0);
                let folder = rd_u32(&req.data, 4);
                rep.tag = st.handle_move_folder(req.sender_pid, mid, folder) as u64;
            }
            VMAIL_OP_MARK_READ => {
                if req.cap != CAP_NONE {
                    let _ = cap_close(req.cap);
                }
                let mid = rd_u32(&req.data, 0);
                let read_flag = rd_u32(&req.data, 4);
                rep.tag = st.handle_mark_read(req.sender_pid, mid, read_flag) as u64;
            }
            VMAIL_OP_SET_CONVERSATION => {
                if req.cap != CAP_NONE {
                    let _ = cap_close(req.cap);
                }
                let mid = rd_u32(&req.data, 0);
                let cid = rd_u32(&req.data, 4);
                rep.tag = st.handle_set_conversation(req.sender_pid, mid, cid) as u64;
            }
            _ => {
                if req.cap != CAP_NONE {
                    let _ = cap_close(req.cap);
                }
                rep.tag = E_NOSYS as u64;
            }
        }
        if rcap > 0 {
            let _ = ipc_reply(rcap as u32, &rep);
        }
    }
}

fn contains_aurum_private(b: &[u8]) -> bool {
    b.windows(5).any(|w| w.eq_ignore_ascii_case(b"aurum"))
        || b.windows(8).any(|w| w.eq_ignore_ascii_case(b".private"))
}

impl VmailState {
    fn persist_contacts(&self) {
        let mut buf = [0u8; MAX_CONTACTS * 72];
        let mut off = 0usize;
        for c in &self.contacts {
            if !c.used { continue; }
            let ob = id_slice(&c.owner_box);
            let al = id_slice(&c.alias);
            let line_len = ob.len() + 1 + al.len() + 1 + 16 + 3;
            if off + line_len > buf.len() { break; }
            buf[off..off + ob.len()].copy_from_slice(ob);
            off += ob.len();
            buf[off] = b'|'; off += 1;
            buf[off..off + al.len()].copy_from_slice(al);
            off += al.len();
            buf[off] = b'|'; off += 1;
            buf[off..off + 16].copy_from_slice(&c.fp_hex);
            off += 16;
            buf[off] = b'|'; off += 1;
            buf[off] = if c.verified != 0 { b'1' } else { b'0' }; off += 1;
            buf[off] = b'\n'; off += 1;
        }
        let _ = self.vfs_write_file_from_buf(CONTACTS_PATH, &buf[..off]);
    }

    fn persist_devices(&self) {
        fn slice_cstr(b: &[u8]) -> &[u8] {
            let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
            &b[..n]
        }
        let mut buf = [0u8; MAX_DEVICES * 72];
        let mut off = 0usize;
        for d in &self.devices {
            if !d.used { continue; }
            let ob = id_slice(&d.owner_box);
            let did = slice_cstr(&d.dev_id);
            let lbl = slice_cstr(&d.label);
            let line_len = ob.len() + 1 + did.len() + 1 + lbl.len() + 3;
            if off + line_len > buf.len() { break; }
            buf[off..off + ob.len()].copy_from_slice(ob);
            off += ob.len();
            buf[off] = b'|'; off += 1;
            buf[off..off + did.len()].copy_from_slice(did);
            off += did.len();
            buf[off] = b'|'; off += 1;
            buf[off..off + lbl.len()].copy_from_slice(lbl);
            off += lbl.len();
            buf[off] = b'|'; off += 1;
            buf[off] = if d.authorized != 0 { b'1' } else { b'0' }; off += 1;
            buf[off] = b'\n'; off += 1;
        }
        let _ = self.vfs_write_file_from_buf(DEVICES_PATH, &buf[..off]);
    }

    fn load_contacts_devices(&mut self) {
        let mut buf = [0u8; MAX_CONTACTS * 72];
        if let Ok(n) = self.vfs_read_file_to_buf(CONTACTS_PATH, &mut buf) {
            if let Ok(s) = core::str::from_utf8(&buf[..n]) {
                let mut idx = 0usize;
                for line in s.lines() {
                    if idx >= MAX_CONTACTS { break; }
                    let mut p = line.split('|');
                    if let (Some(ob), Some(al), Some(fp), Some(vf)) = (p.next(), p.next(), p.next(), p.next()) {
                        let mut c = ContactRec::empty();
                        c.used = true;
                        let obb = ob.as_bytes();
                        c.owner_box[..obb.len().min(VMAIL_MAX_ID_LEN)].copy_from_slice(&obb[..obb.len().min(VMAIL_MAX_ID_LEN)]);
                        let alb = al.as_bytes();
                        c.alias[..alb.len().min(VMAIL_MAX_ID_LEN)].copy_from_slice(&alb[..alb.len().min(VMAIL_MAX_ID_LEN)]);
                        let fpb = fp.as_bytes();
                        c.fp_hex[..fpb.len().min(16)].copy_from_slice(&fpb[..fpb.len().min(16)]);
                        c.verified = if vf == "1" { 1 } else { 0 };
                        self.contacts[idx] = c;
                        idx += 1;
                    }
                }
            }
        }
        let mut dbuf = [0u8; MAX_DEVICES * 72];
        if let Ok(n) = self.vfs_read_file_to_buf(DEVICES_PATH, &mut dbuf) {
            if let Ok(s) = core::str::from_utf8(&dbuf[..n]) {
                let mut idx = 0usize;
                for line in s.lines() {
                    if idx >= MAX_DEVICES { break; }
                    let mut p = line.split('|');
                    if let (Some(ob), Some(did), Some(lbl), Some(au)) = (p.next(), p.next(), p.next(), p.next()) {
                        let mut d = DeviceRec::empty();
                        d.used = true;
                        let obb = ob.as_bytes();
                        d.owner_box[..obb.len().min(VMAIL_MAX_ID_LEN)].copy_from_slice(&obb[..obb.len().min(VMAIL_MAX_ID_LEN)]);
                        let db = did.as_bytes();
                        d.dev_id[..db.len().min(16)].copy_from_slice(&db[..db.len().min(16)]);
                        let lb = lbl.as_bytes();
                        d.label[..lb.len().min(24)].copy_from_slice(&lb[..lb.len().min(24)]);
                        d.authorized = if au == "1" { 1 } else { 0 };
                        self.devices[idx] = d;
                        idx += 1;
                    }
                }
            }
        }
    }

    fn shm_rw_helper<F: FnOnce(&mut Self, &[u8], &mut [u8]) -> Result<usize, i64>>(
        &mut self,
        shm_cap: u32,
        req_len: u32,
        max_out: u32,
        f: F,
    ) -> Result<u32, i64> {
        if shm_cap == CAP_NONE {
            return Err(E_BADCAP);
        }
        let rl = (req_len as usize).min(4096);
        let mo = (max_out as usize).min(8192);
        let va = shm_map(shm_cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
        if va < 0 {
            let _ = cap_close(shm_cap);
            return Err(va);
        }
        let mut rbuf = [0u8; 512];
        let take_r = rl.min(rbuf.len());
        if take_r > 0 {
            unsafe { core::ptr::copy_nonoverlapping(va as *const u8, rbuf.as_mut_ptr(), take_r); }
        }
        let mut obuf = [0u8; 2048];
        let res = f(self, &rbuf[..take_r], &mut obuf[..mo.min(2048)]);
        if let Ok(n) = res {
            if n > 0 {
                unsafe { core::ptr::copy_nonoverlapping(obuf.as_ptr(), va as *mut u8, n); }
            }
        }
        let _ = shm_unmap(va as usize);
        let _ = cap_close(shm_cap);
        res.map(|n| n as u32)
    }

    fn handle_contacts_shm(&mut self, sender_pid: u32, shm_cap: u32, rlen: u32, mlen: u32) -> Result<u32, i64> {
        let Some(bi) = self.find_session_box(sender_pid) else {
            if shm_cap != CAP_NONE { let _ = cap_close(shm_cap); }
            return Err(E_PERM);
        };
        let mut owner = [0u8; VMAIL_MAX_ID_LEN];
        let oname = self.boxes[bi].name_bytes();
        owner[..oname.len()].copy_from_slice(oname);
        let olen = oname.len();
        self.shm_rw_helper(shm_cap, rlen, mlen, |st, req, out| {
            let cmd = core::str::from_utf8(req).unwrap_or("").trim();
            if cmd == "list" || cmd.is_empty() {
                let mut w = 0usize;
                for c in &st.contacts {
                    if c.used && id_slice(&c.owner_box) == &owner[..olen] {
                        let al = id_slice(&c.alias);
                        let tag = if c.verified != 0 { b" [VERIFIED] " } else { b" [UNVER]    " };
                        let need = al.len() + tag.len() + 17;
                        if w + need > out.len() { break; }
                        out[w..w + al.len()].copy_from_slice(al); w += al.len();
                        out[w..w + tag.len()].copy_from_slice(tag); w += tag.len();
                        out[w..w + 16].copy_from_slice(&c.fp_hex); w += 16;
                        out[w] = b'\n'; w += 1;
                    }
                }
                return Ok(w);
            }
            if let Some(rest) = cmd.strip_prefix("add|") {
                let mut p = rest.split('|');
                let al = p.next().unwrap_or("").trim();
                let fp = p.next().unwrap_or("0000000000000000").trim();
                if al.is_empty() || contains_aurum_private(al.as_bytes()) {
                    st.aurum_isolation_denies += 1;
                    return Err(E_PERM);
                }
                for c in st.contacts.iter_mut() {
                    if c.used && id_slice(&c.owner_box) == &owner[..olen] && id_slice(&c.alias) == al.as_bytes() {
                        c.fp_hex = [b'0'; 16];
                        let fb = fp.as_bytes();
                        c.fp_hex[..fb.len().min(16)].copy_from_slice(&fb[..fb.len().min(16)]);
                        st.persist_contacts();
                        return Ok(0);
                    }
                }
                let Some(slot) = st.contacts.iter_mut().find(|c| !c.used) else { return Err(E_NOSPC); };
                *slot = ContactRec::empty();
                slot.used = true;
                slot.owner_box[..olen].copy_from_slice(&owner[..olen]);
                let ab = al.as_bytes();
                slot.alias[..ab.len().min(VMAIL_MAX_ID_LEN)].copy_from_slice(&ab[..ab.len().min(VMAIL_MAX_ID_LEN)]);
                slot.fp_hex = [b'0'; 16];
                let fb = fp.as_bytes();
                slot.fp_hex[..fb.len().min(16)].copy_from_slice(&fb[..fb.len().min(16)]);
                st.persist_contacts();
                return Ok(0);
            }
            Err(E_INVAL)
        })
    }

    fn handle_verify_contact_shm(&mut self, sender_pid: u32, shm_cap: u32, rlen: u32, mlen: u32) -> Result<u32, i64> {
        let Some(bi) = self.find_session_box(sender_pid) else {
            if shm_cap != CAP_NONE { let _ = cap_close(shm_cap); }
            return Err(E_PERM);
        };
        let mut owner = [0u8; VMAIL_MAX_ID_LEN];
        let oname = self.boxes[bi].name_bytes();
        owner[..oname.len()].copy_from_slice(oname);
        let olen = oname.len();
        self.shm_rw_helper(shm_cap, rlen, mlen, |st, req, _| {
            let cmd = core::str::from_utf8(req).unwrap_or("").trim();
            let (al, flag) = cmd.split_once('|').ok_or(E_INVAL)?;
            for c in st.contacts.iter_mut() {
                if c.used && id_slice(&c.owner_box) == &owner[..olen] && id_slice(&c.alias) == al.trim().as_bytes() {
                    c.verified = if flag.trim() == "1" { 1 } else { 0 };
                    st.persist_contacts();
                    return Ok(0);
                }
            }
            Err(E_NOTFOUND)
        })
    }

    fn handle_devices_shm(&mut self, sender_pid: u32, shm_cap: u32, rlen: u32, mlen: u32) -> Result<u32, i64> {
        let Some(bi) = self.find_session_box(sender_pid) else {
            if shm_cap != CAP_NONE { let _ = cap_close(shm_cap); }
            return Err(E_PERM);
        };
        let mut owner = [0u8; VMAIL_MAX_ID_LEN];
        let oname = self.boxes[bi].name_bytes();
        owner[..oname.len()].copy_from_slice(oname);
        let olen = oname.len();
        self.shm_rw_helper(shm_cap, rlen, mlen, |st, req, out| {
            fn slice_cstr(b: &[u8]) -> &[u8] {
                let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
                &b[..n]
            }
            let cmd = core::str::from_utf8(req).unwrap_or("").trim();
            if cmd == "list" || cmd.is_empty() {
                let mut w = 0usize;
                for d in &st.devices {
                    if d.used && id_slice(&d.owner_box) == &owner[..olen] {
                        let idb = slice_cstr(&d.dev_id);
                        let lbl = slice_cstr(&d.label);
                        let tag: &[u8] = if d.authorized != 0 { b" [AUTH] " } else { b" [REVOKED] " };
                        let need = idb.len() + tag.len() + lbl.len() + 1;
                        if w + need > out.len() { break; }
                        out[w..w + idb.len()].copy_from_slice(idb); w += idb.len();
                        out[w..w + tag.len()].copy_from_slice(tag); w += tag.len();
                        out[w..w + lbl.len()].copy_from_slice(lbl); w += lbl.len();
                        out[w] = b'\n'; w += 1;
                    }
                }
                return Ok(w);
            }
            if let Some(rest) = cmd.strip_prefix("auth|") {
                let (did, lbl) = rest.split_once('|').unwrap_or((rest, "VOS-Device"));
                for d in st.devices.iter_mut() {
                    if d.used && id_slice(&d.owner_box) == &owner[..olen] && slice_cstr(&d.dev_id) == did.trim().as_bytes() {
                        d.authorized = 1;
                        st.persist_devices();
                        return Ok(0);
                    }
                }
                let Some(slot) = st.devices.iter_mut().find(|d| !d.used) else { return Err(E_NOSPC); };
                *slot = DeviceRec::empty();
                slot.used = true;
                slot.owner_box[..olen].copy_from_slice(&owner[..olen]);
                let db = did.trim().as_bytes();
                slot.dev_id[..db.len().min(16)].copy_from_slice(&db[..db.len().min(16)]);
                let lb = lbl.trim().as_bytes();
                slot.label[..lb.len().min(24)].copy_from_slice(&lb[..lb.len().min(24)]);
                slot.authorized = 1;
                st.persist_devices();
                return Ok(0);
            }
            if let Some(did) = cmd.strip_prefix("revoke|") {
                for d in st.devices.iter_mut() {
                    if d.used && id_slice(&d.owner_box) == &owner[..olen] && slice_cstr(&d.dev_id) == did.trim().as_bytes() {
                        d.authorized = 0;
                        st.persist_devices();
                        return Ok(0);
                    }
                }
                return Err(E_NOTFOUND);
            }
            Err(E_INVAL)
        })
    }

    fn handle_search_shm(&mut self, sender_pid: u32, shm_cap: u32, rlen: u32, mlen: u32) -> Result<u32, i64> {
        let Some(bi) = self.find_session_box(sender_pid) else {
            if shm_cap != CAP_NONE { let _ = cap_close(shm_cap); }
            return Err(E_PERM);
        };
        let mut owner = [0u8; VMAIL_MAX_ID_LEN];
        let oname = self.boxes[bi].name_bytes();
        owner[..oname.len()].copy_from_slice(oname);
        let olen = oname.len();
        self.shm_rw_helper(shm_cap, rlen, mlen, |st, req, out| {
            let qraw = core::str::from_utf8(req).unwrap_or("").trim();
            let (folder_filter, q) = if let Some((f, r)) = qraw.split_once('|') {
                (f.parse::<u32>().ok(), r.trim())
            } else {
                (None, qraw)
            };
            let mut w = 0usize;
            for m in &st.messages {
                if !m.used { continue; }
                let is_rcpt = id_slice(&m.recipient) == &owner[..olen];
                let is_send = id_slice(&m.sender) == &owner[..olen];
                if is_draft(m.flags) && !is_send { continue; }
                let folder = vmail_folder_get(m.flags);
                if let Some(want_f) = folder_filter {
                    if folder != want_f { continue; }
                    if want_f == VMAIL_FOLDER_SENT || want_f == VMAIL_FOLDER_DRAFTS {
                        if !is_send { continue; }
                    } else if !is_rcpt {
                        continue;
                    }
                } else if !is_rcpt && !is_send {
                    continue;
                }
                let s_str = core::str::from_utf8(id_slice(&m.sender)).unwrap_or("");
                let r_str = core::str::from_utf8(id_slice(&m.recipient)).unwrap_or("");
                if !q.is_empty() && !s_str.contains(q) && !r_str.contains(q) {
                    continue;
                }
                let line_b = s_str.as_bytes();
                if w + line_b.len() + 48 > out.len() { break; }
                // Format: "<msg_id>|<sender>|<A|->|<R|U>|<conversation_id>\n"
                let mut tmp = [0u8; 16];
                let mut mid = m.msg_id;
                let mut dl = 0usize;
                if mid == 0 { tmp[0] = b'0'; dl = 1; } else {
                    while mid > 0 { tmp[dl] = b'0' + (mid % 10) as u8; mid /= 10; dl += 1; }
                    tmp[..dl].reverse();
                }
                out[w..w + dl].copy_from_slice(&tmp[..dl]); w += dl;
                out[w] = b'|'; w += 1;
                out[w..w + line_b.len()].copy_from_slice(line_b); w += line_b.len();
                out[w] = b'|'; w += 1;
                let att = if (m.flags & VMAIL_FLAG_HAS_ATTACHMENT) != 0 { b'A' } else { b'-' };
                out[w] = att; w += 1;
                out[w] = b'|'; w += 1;
                out[w] = if (m.flags & VMAIL_FLAG_READ) != 0 { b'R' } else { b'U' }; w += 1;
                out[w] = b'|'; w += 1;
                let mut cid = m.conversation_id;
                let mut cl = 0usize;
                let mut ctmp = [0u8; 16];
                if cid == 0 { ctmp[0] = b'0'; cl = 1; } else {
                    while cid > 0 { ctmp[cl] = b'0' + (cid % 10) as u8; cid /= 10; cl += 1; }
                    ctmp[..cl].reverse();
                }
                out[w..w + cl].copy_from_slice(&ctmp[..cl]); w += cl;
                out[w] = b'\n'; w += 1;
            }
            Ok(w)
        })
    }

    fn handle_move_folder(&mut self, sender_pid: u32, msg_id: u32, folder: u32) -> i64 {
        let Some(bi) = self.find_session_box(sender_pid) else {
            return E_PERM;
        };
        let caller = self.boxes[bi].name_bytes();
        for i in 0..MAX_MESSAGES {
            if self.messages[i].used && self.messages[i].msg_id == msg_id {
                if id_slice(&self.messages[i].recipient) != caller && id_slice(&self.messages[i].sender) != caller {
                    return E_PERM;
                }
                // Changing a folder must never publish a draft or turn a delivered letter into one.
                if folder > VMAIL_FOLDER_MAX || folder == VMAIL_FOLDER_DRAFTS || is_draft(self.messages[i].flags) {
                    return E_PERM;
                }
                let new_flags = vmail_folder_set(self.messages[i].flags, folder);
                return self.persist_msg_meta(i, new_flags, self.messages[i].conversation_id);
            }
        }
        E_NOTFOUND
    }

    fn handle_mark_read(&mut self, sender_pid: u32, msg_id: u32, read_flag: u32) -> i64 {
        let Some(bi) = self.find_session_box(sender_pid) else {
            return E_PERM;
        };
        let caller = self.boxes[bi].name_bytes();
        for i in 0..MAX_MESSAGES {
            if self.messages[i].used && self.messages[i].msg_id == msg_id {
                if id_slice(&self.messages[i].recipient) != caller && id_slice(&self.messages[i].sender) != caller {
                    return E_PERM;
                }
                let new_flags = if read_flag != 0 {
                    self.messages[i].flags | VMAIL_FLAG_READ
                } else {
                    self.messages[i].flags & !VMAIL_FLAG_READ
                };
                return self.persist_msg_meta(i, new_flags, self.messages[i].conversation_id);
            }
        }
        E_NOTFOUND
    }

    fn handle_set_conversation(&mut self, sender_pid: u32, msg_id: u32, conversation_id: u32) -> i64 {
        let Some(bi) = self.find_session_box(sender_pid) else {
            return E_PERM;
        };
        let caller = self.boxes[bi].name_bytes();
        if conversation_id == 0 {
            return E_INVAL;
        }
        for i in 0..MAX_MESSAGES {
            if self.messages[i].used && self.messages[i].msg_id == msg_id {
                if id_slice(&self.messages[i].sender) != caller {
                    return E_PERM;
                }
                return self.persist_msg_meta(i, self.messages[i].flags, conversation_id);
            }
        }
        E_NOTFOUND
    }
}
