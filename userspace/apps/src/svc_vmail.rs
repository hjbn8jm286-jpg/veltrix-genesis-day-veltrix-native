#![no_std]
#![no_main]

//! V-Mail Native EL0 System Service (`"veltrix.vmail"`).
//! - Dynamically loaded from `/bin/svc_vmail` by `v_init` (never embedded in the kernel).
//! - Exclusively owns `/data/vmail/*` enforced by `svc_vfs` via kernel-verified `SYS_SYSINFO`.
//! - Blind storage & routing daemon: stores only `auth_verifier` hashes and sealed envelopes;
//!   NEVER possesses or accepts plaintext message decryption keys.
//! - Honest boundary: `VMAIL_MODE_LOCAL_SEALED` only (`network_online = 0`);
//!   `VMAIL_MODE_TREATY_HPKE_MLS` and `VMAIL_MODE_SMTP_TRANSPORT` return `E_NOSYS`.

use core::ptr::addr_of_mut;
use libveltrix::vmail_crypto::{
    auth_backoff_ms, compute_envelope_crc32, ct_eq_32, derive_auth_verifier, id_slice,
    msg_id_from_filename, next_free_msg_id, valid_mailbox_id, VMAIL_MAX_MSG_ID,
    VMAIL_MAX_PER_SENDER, VMAIL_MAX_REG_PER_PID,
};
use libveltrix::*;

const MAX_BOXES: usize = 8;
const MAX_SESSIONS: usize = 16;
const MAX_MESSAGES: usize = 32;
const MAX_GUARDS: usize = 16;

const BOXES_PATH: &str = "/data/vmail/boxes.bin";
const BOXES_MAGIC: [u8; 4] = *b"VMBX";
const BOX_REC_SIZE: usize = VMAIL_MAX_ID_LEN + 4 + 32; // 60 bytes
const BOXES_FILE_MAX: usize = 16 + MAX_BOXES * BOX_REC_SIZE;

#[derive(Clone, Copy)]
struct Mailbox {
    used: bool,
    name: [u8; VMAIL_MAX_ID_LEN],
    name_len: usize,
    verifier: [u8; 32],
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
    sender: [u8; VMAIL_MAX_ID_LEN],
    recipient: [u8; VMAIL_MAX_ID_LEN],
}

impl MsgIndex {
    const fn empty() -> Self {
        Self {
            used: false,
            msg_id: 0,
            timestamp_ms: 0,
            cipher_len: 0,
            security_mode: 0,
            sender: [0; VMAIL_MAX_ID_LEN],
            recipient: [0; VMAIL_MAX_ID_LEN],
        }
    }
}

struct VmailState {
    vfs_ep: u32,
    owner_pid: u32,
    storage_ok: bool,
    next_msg_id: u32,
    boxes: [Mailbox; MAX_BOXES],
    sessions: [Session; MAX_SESSIONS],
    messages: [MsgIndex; MAX_MESSAGES],
    guards: [PidGuard; MAX_GUARDS],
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
    boxes: [Mailbox::empty(); MAX_BOXES],
    sessions: [Session::empty(); MAX_SESSIONS],
    messages: [MsgIndex::empty(); MAX_MESSAGES],
    guards: [PidGuard::empty(); MAX_GUARDS],
    log_ep: CAP_NONE,
    log_next_lookup_ms: 0,
    log_window_start_ms: 0,
    log_used: 0,
    log_dropped: 0,
    log_hello_sent: false,
};

// Single-threaded service scratch buffer (keeps stack usage minimal).
static mut WORK_BUF: [u8; VMAIL_MAX_ENVELOPE_LEN] = [0; VMAIL_MAX_ENVELOPE_LEN];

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

fn pid_is_alive(pid: u32) -> bool {
    for slot in 0..32usize {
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
                || hdr.security_mode != VMAIL_MODE_LOCAL_SEALED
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
            self.messages[msg_slot] = MsgIndex {
                used: true,
                msg_id: hdr.msg_id,
                timestamp_ms: hdr.timestamp_ms,
                cipher_len: hdr.cipher_len,
                security_mode: hdr.security_mode,
                sender: hdr.sender,
                recipient: hdr.recipient,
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
            network_online: 0, // Honest Foundation 0.0.5 local-only boundary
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

    fn handle_send_shm(&mut self, sender_pid: u32, shm_cap: u32, len: u32) -> Result<u32, i64> {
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
        // Reserved network / cross-domain modes must honestly return E_NOSYS.
        if hdr.security_mode == VMAIL_MODE_TREATY_HPKE_MLS
            || hdr.security_mode == VMAIL_MODE_SMTP_TRANSPORT
        {
            return Err(E_NOSYS);
        }
        if hdr.security_mode != VMAIL_MODE_LOCAL_SEALED {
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
        if !valid_mailbox_id(recip_id) || self.find_box(recip_id).is_none() {
            return Err(E_NOTFOUND);
        }

        // Per-sender outstanding-message quota (a single sender cannot starve the shared table).
        let mut sender_outstanding = 0usize;
        for i in 0..MAX_MESSAGES {
            if self.messages[i].used && id_slice(&self.messages[i].sender) == sender_id {
                sender_outstanding += 1;
            }
        }
        if sender_outstanding >= VMAIL_MAX_PER_SENDER {
            return Err(E_NOSPC);
        }

        let mut msg_slot = None;
        for i in 0..MAX_MESSAGES {
            if !self.messages[i].used {
                msg_slot = Some(i);
                break;
            }
        }
        let Some(slot) = msg_slot else {
            return Err(E_NOSPC);
        };

        // Collision-free id in 1..=9999 (file names are `m_NNNN.vml`; never alias an existing file).
        let msgs_ref = &self.messages;
        let Some(msg_id) = next_free_msg_id(self.next_msg_id, |id| {
            msgs_ref.iter().any(|m| m.used && m.msg_id == id)
        }) else {
            return Err(E_NOSPC);
        };
        let ts = uptime_ms();
        hdr.msg_id = msg_id;
        hdr.timestamp_ms = ts;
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

        self.next_msg_id = if msg_id >= VMAIL_MAX_MSG_ID { 1 } else { msg_id + 1 };
        self.messages[slot] = MsgIndex {
            used: true,
            msg_id,
            timestamp_ms: ts,
            cipher_len: hdr.cipher_len,
            security_mode: hdr.security_mode,
            sender: hdr.sender,
            recipient: hdr.recipient,
        };
        Ok(msg_id)
    }

    fn handle_list(&mut self, sender_pid: u32, req_idx: u32, out: &mut IpcMsg) -> i64 {
        let Some(caller_bi) = self.find_session_box(sender_pid) else {
            return E_PERM;
        };
        let caller_name = self.boxes[caller_bi].name_bytes();
        let mut seen = 0u32;
        for i in 0..MAX_MESSAGES {
            if self.messages[i].used && id_slice(&self.messages[i].recipient) == caller_name {
                if seen == req_idx {
                    out.tag = 0;
                    wr_u32(&mut out.data, 0, self.messages[i].msg_id);
                    wr_u64(&mut out.data, 4, self.messages[i].timestamp_ms);
                    wr_u32(&mut out.data, 12, self.messages[i].cipher_len);
                    wr_u32(&mut out.data, 16, self.messages[i].security_mode);
                    out.data[20..44].copy_from_slice(&self.messages[i].sender);
                    out.len = 44;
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
        if id_slice(&self.messages[mi].recipient) != caller_name {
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
        if id_slice(&self.messages[mi].recipient) != caller_name {
            return E_PERM;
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
        st.scan_messages();
    }

    print("[svc:vmail] online pid=");
    print_u64(my_pid as u64);
    print(" boxes=");
    print_u64(st.box_count() as u64);
    print(" msgs=");
    print_u64(st.msg_count() as u64);
    print(" mode=LOCAL_SEALED net=offline\n");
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
            VMAIL_OP_SEND_SHM => {
                let len = rd_u32(&req.data, 0);
                match st.handle_send_shm(req.sender_pid, req.cap, len) {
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
