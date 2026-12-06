#![no_std]
#![no_main]

//! VTX Genesis 0.0.1 — Native VOS EL0 Token Exchange & Double-Entry Ledger Service (`"veltrix.vtx"`).
//! - Dynamically loaded from `/bin/svc_vtx` by `v_init` (never embedded in the kernel).
//! - Exclusively owns `/data/vtx/*` enforced by `svc_vfs` via kernel-verified `SYS_SYSINFO`.
//! - Uses the shared pure-integer `veltrix-vtx` double-entry settlement engine (zero floats).
//! - Persists alternating dual-slot A/B CRC32+SHA-256 verified snapshots (`/data/vtx/snap_a.bin`
//!   and `/data/vtx/snap_b.bin`) with `vfs_sync()` for cold-reboot and corruption recovery.
//! - Strictly isolated test environment (`VTX-TEST-ISOLATED`, `live_market_enabled = false`).

use core::ptr::addr_of_mut;
use libveltrix::*;
use veltrix_vtx::codec::validate_snapshot_header;
use veltrix_vtx::{
    decode_snapshot_into, dispatch_mercatus, encode_snapshot, AccountRole, MercatusEngine, VtxError,
    VtxLedger, VTX_ENVIRONMENT, VTX_LIVE_MARKET_ENABLED,
};

const SNAP_A_PATH: &str = "/data/vtx/snap_a.bin";
const SNAP_B_PATH: &str = "/data/vtx/snap_b.bin";
const RESOURCES_PATH: &str = "/data/vtx/resources.bin";
const SNAP_BUF_CAP: usize = 65536; // 64 KiB compact encoded snapshot buffer in .bss
const MAX_SESSIONS: usize = 24;

/// Isolated test-only Genesis root account bootstrap credential (never for real-money production).
const GENESIS_ISSUER_CODE: &[u8] = b"treasury";
const GENESIS_ISSUER_TOKEN: &[u8] = b"Vtx-Test-Root-001";

static mut MERC: MercatusEngine = MercatusEngine::new([0x4D; 32]);

#[derive(Clone, Copy)]
struct PidSession {
    used: bool,
    pid: u32,
    account_id: u64,
}

impl PidSession {
    const fn empty() -> Self {
        Self {
            used: false,
            pid: 0,
            account_id: 0,
        }
    }
}

#[derive(Clone, Copy)]
struct BudgetSlot {
    used: bool,
    code: [u8; VTX_MAX_CODE_LEN],
    code_len: usize,
    limit: u64,
    spent: u64,
}

impl BudgetSlot {
    const fn empty() -> Self {
        Self {
            used: false,
            code: [0; VTX_MAX_CODE_LEN],
            code_len: 0,
            limit: 0,
            spent: 0,
        }
    }
}

struct SvcVtxState {
    vfs_ep: u32,
    log_ep: u32,
    owner_pid: u32,
    storage_ok: bool,
    snap_gen: u64,
    sessions: [PidSession; MAX_SESSIONS],
    budgets: [BudgetSlot; 16],
    last_cpu_units: u64,
    last_mem_kib: u64,
    last_disk_kib: u64,
    last_net_kib: u64,
    last_ai_units: u64,
    last_task_units: u64,
    log_window_ms: u64,
    log_used: u32,
}

static mut LEDGER: VtxLedger = VtxLedger::new_const();
static mut SNAP_BUF_A: [u8; SNAP_BUF_CAP] = [0; SNAP_BUF_CAP];
static mut SNAP_BUF_B: [u8; SNAP_BUF_CAP] = [0; SNAP_BUF_CAP];
static mut STATE: SvcVtxState = SvcVtxState {
    vfs_ep: CAP_NONE,
    log_ep: CAP_NONE,
    owner_pid: 0,
    storage_ok: false,
    snap_gen: 0,
    sessions: [PidSession::empty(); MAX_SESSIONS],
    budgets: [BudgetSlot::empty(); 16],
    last_cpu_units: 0,
    last_mem_kib: 0,
    last_disk_kib: 0,
    last_net_kib: 0,
    last_ai_units: 0,
    last_task_units: 0,
    log_window_ms: 0,
    log_used: 0,
};

fn pid_is_alive(pid: u32) -> bool {
    for slot in 0..64usize {
        let mut pi = ProcInfo::empty();
        if sysinfo_proc(slot, &mut pi) == E_OK && pi.pid == pid && pi.state == 1 {
            return true;
        }
    }
    false
}

fn vfs_read_file_to_buf(vfs_ep: u32, path: &str, out: &mut [u8]) -> Result<usize, i64> {
    let (fd, size, _flags) = vfs_open(vfs_ep, path)?;
    let sz = size as usize;
    if sz == 0 {
        let _ = vfs_close(vfs_ep, fd);
        return Ok(0);
    }
    if sz > out.len() {
        let _ = vfs_close(vfs_ep, fd);
        return Err(E_OVERFLOW);
    }
    let shm_sz = (sz + 4095) & !4095;
    let shm = shm_create(shm_sz);
    if shm <= 0 {
        let _ = vfs_close(vfs_ep, fd);
        return Err(E_NOMEM);
    }
    let shm_cap = shm as u32;
    let res = vfs_read_shm(vfs_ep, fd, sz as u32, shm_cap);
    let _ = vfs_close(vfs_ep, fd);
    let got = match res {
        Ok(n) => n as usize,
        Err(e) => {
            let _ = cap_close(shm_cap);
            return Err(e);
        }
    };
    let va = shm_map(shm_cap, 0, SHM_MAP_READ);
    if va <= 0 {
        let _ = cap_close(shm_cap);
        return Err(E_FAULT);
    }
    let take = got.min(out.len());
    unsafe {
        core::ptr::copy_nonoverlapping(va as usize as *const u8, out.as_mut_ptr(), take);
    }
    let _ = shm_unmap(va as usize);
    let _ = cap_close(shm_cap);
    Ok(take)
}

fn emit_syslog(st: &mut SvcVtxState, level: u8, text: &str) {
    let now = uptime_ms();
    if now.saturating_sub(st.log_window_ms) >= 1000 {
        st.log_window_ms = now;
        st.log_used = 0;
    }
    if st.log_used >= 8 {
        return;
    }
    if st.log_ep == CAP_NONE {
        let c = svc_lookup("veltrix.log");
        if c > 0 {
            st.log_ep = c as u32;
        } else {
            return;
        }
    }
    if syslog(st.log_ep, level, text) == E_OK {
        st.log_used += 1;
    }
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut c: u32 = 0xFFFF_FFFF;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if (c & 1) != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
        }
    }
    !c
}

fn persist_resources(st: &SvcVtxState) {
    // 8 byte header + 48 byte last_* + 16 * (2 + VTX_MAX_CODE_LEN + 16) + 4 byte CRC32
    const SLOT_SZ: usize = 2 + VTX_MAX_CODE_LEN + 16;
    const BODY_SZ: usize = 8 + 48 + 16 * SLOT_SZ;
    let mut buf = [0u8; BODY_SZ + 4];
    buf[0..4].copy_from_slice(b"VTXR");
    buf[4..8].copy_from_slice(&1u32.to_le_bytes());
    let mut off = 8usize;
    for v in [
        st.last_cpu_units,
        st.last_mem_kib,
        st.last_disk_kib,
        st.last_net_kib,
        st.last_ai_units,
        st.last_task_units,
    ] {
        buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
        off += 8;
    }
    for b in st.budgets.iter() {
        buf[off] = if b.used { 1 } else { 0 };
        buf[off + 1] = (b.code_len.min(VTX_MAX_CODE_LEN)) as u8;
        off += 2;
        buf[off..off + VTX_MAX_CODE_LEN].copy_from_slice(&b.code);
        off += VTX_MAX_CODE_LEN;
        buf[off..off + 8].copy_from_slice(&b.limit.to_le_bytes());
        buf[off + 8..off + 16].copy_from_slice(&b.spent.to_le_bytes());
        off += 16;
    }
    let crc = crc32_ieee(&buf[..BODY_SZ]);
    buf[BODY_SZ..BODY_SZ + 4].copy_from_slice(&crc.to_le_bytes());
    let wr = vfs_write_file(st.vfs_ep, RESOURCES_PATH, &buf);
    if wr == buf.len() as i64 {
        let _ = vfs_sync(st.vfs_ep);
    }
}

fn load_resources(st: &mut SvcVtxState) {
    const SLOT_SZ: usize = 2 + VTX_MAX_CODE_LEN + 16;
    const BODY_SZ: usize = 8 + 48 + 16 * SLOT_SZ;
    let mut buf = [0u8; BODY_SZ + 4];
    let Ok(n) = vfs_read_file_to_buf(st.vfs_ep, RESOURCES_PATH, &mut buf) else {
        return;
    };
    if n != BODY_SZ + 4 || &buf[0..4] != b"VTXR" {
        return;
    }
    let ver = u32::from_le_bytes(buf[4..8].try_into().unwrap());
    let expect_crc = u32::from_le_bytes(buf[BODY_SZ..BODY_SZ + 4].try_into().unwrap());
    if ver != 1 || crc32_ieee(&buf[..BODY_SZ]) != expect_crc {
        return;
    }
    let mut off = 8usize;
    let mut vals = [0u64; 6];
    for v in vals.iter_mut() {
        *v = u64::from_le_bytes(buf[off..off + 8].try_into().unwrap());
        off += 8;
    }
    st.last_cpu_units = vals[0];
    st.last_mem_kib = vals[1];
    st.last_disk_kib = vals[2];
    st.last_net_kib = vals[3];
    st.last_ai_units = vals[4];
    st.last_task_units = vals[5];
    for b in st.budgets.iter_mut() {
        b.used = buf[off] != 0;
        b.code_len = (buf[off + 1] as usize).min(VTX_MAX_CODE_LEN);
        off += 2;
        b.code.copy_from_slice(&buf[off..off + VTX_MAX_CODE_LEN]);
        off += VTX_MAX_CODE_LEN;
        b.limit = u64::from_le_bytes(buf[off..off + 8].try_into().unwrap());
        b.spent = u64::from_le_bytes(buf[off + 8..off + 16].try_into().unwrap());
        off += 16;
    }
}

fn persist_snapshot(st: &mut SvcVtxState, ledger: &VtxLedger) -> Result<(), i64> {
    let next_gen = st.snap_gen.checked_add(1).ok_or(VTX_ERR_OVERFLOW)?;
    let buf = unsafe { &mut *addr_of_mut!(SNAP_BUF_A) };
    let n = encode_snapshot(ledger, next_gen, buf).map_err(|e| e.to_errno())?;
    let path = if next_gen % 2 == 1 {
        SNAP_A_PATH
    } else {
        SNAP_B_PATH
    };
    let wr = vfs_write_file(st.vfs_ep, path, &buf[..n]);
    if wr < 0 || (wr as usize) != n {
        return Err(E_IO);
    }
    if vfs_sync(st.vfs_ep) != E_OK {
        return Err(E_IO);
    }
    st.snap_gen = next_gen;
    Ok(())
}

fn load_or_bootstrap(st: &mut SvcVtxState, ledger: &mut VtxLedger) -> bool {
    let _ = vfs_mkdir(st.vfs_ep, "/data/vtx");
    let buf_a = unsafe { &mut *addr_of_mut!(SNAP_BUF_A) };
    let buf_b = unsafe { &mut *addr_of_mut!(SNAP_BUF_B) };

    let len_a = vfs_read_file_to_buf(st.vfs_ep, SNAP_A_PATH, buf_a).ok();
    let len_b = vfs_read_file_to_buf(st.vfs_ep, SNAP_B_PATH, buf_b).ok();

    let gen_a = len_a.and_then(|n| validate_snapshot_header(&buf_a[..n]).ok().map(|(g, _)| g));
    let gen_b = len_b.and_then(|n| validate_snapshot_header(&buf_b[..n]).ok().map(|(g, _)| g));

    // Prefer highest valid generation, automatically falling back to the alternate slot on corruption.
    let order: [(bool, Option<u64>); 2] = match (gen_a, gen_b) {
        (Some(ga), Some(gb)) if gb > ga => [(false, Some(gb)), (true, Some(ga))],
        _ => [(true, gen_a), (false, gen_b)],
    };

    for (is_a, g_opt) in order {
        if g_opt.is_some() {
            let slice = if is_a {
                &buf_a[..len_a.unwrap_or(0)]
            } else {
                &buf_b[..len_b.unwrap_or(0)]
            };
            if let Ok(decoded_gen) = decode_snapshot_into(slice, ledger) {
                st.snap_gen = decoded_gen;
                st.storage_ok = true;
                load_resources(st);
                return true; // recovered
            }
        }
    }

    // Fresh isolated Genesis bootstrap
    ledger.reset_in_place();
    if ledger
        .bootstrap_genesis(GENESIS_ISSUER_CODE, GENESIS_ISSUER_TOKEN, uptime_ms())
        .is_err()
    {
        st.storage_ok = false;
        return false;
    }
    st.snap_gen = 0;
    st.storage_ok = persist_snapshot(st, ledger).is_ok();
    false
}

fn find_session(st: &SvcVtxState, pid: u32) -> Option<u64> {
    for s in st.sessions.iter() {
        if s.used && s.pid == pid {
            return Some(s.account_id);
        }
    }
    None
}

fn set_session(st: &mut SvcVtxState, pid: u32, account_id: u64) -> Result<(), i64> {
    // Reap dead PIDs first
    for s in st.sessions.iter_mut() {
        if s.used && !pid_is_alive(s.pid) {
            *s = PidSession::empty();
        }
    }
    for s in st.sessions.iter_mut() {
        if s.used && s.pid == pid {
            s.account_id = account_id;
            return Ok(());
        }
    }
    for s in st.sessions.iter_mut() {
        if !s.used {
            *s = PidSession {
                used: true,
                pid,
                account_id,
            };
            return Ok(());
        }
    }
    Err(E_NOSPC)
}

fn role_byte(role: AccountRole) -> u8 {
    match role {
        AccountRole::IssuerAdmin => VTX_ROLE_ISSUER_ADMIN,
        AccountRole::Standard => VTX_ROLE_STANDARD,
        AccountRole::Auditor => VTX_ROLE_AUDITOR,
        AccountRole::Suspended => VTX_ROLE_SUSPENDED,
    }
}

fn mercatus_reply(
    st: &mut SvcVtxState,
    ledger: &mut VtxLedger,
    sender: u32,
    tag: u64,
    cap: u32,
) -> IpcMsg {
    let mut rep = IpcMsg::empty();
    if cap == CAP_NONE {
        rep.tag = E_BADCAP as u64;
        return rep;
    }
    let mut sinfo = ShmInfo::empty();
    if shm_info(cap, &mut sinfo) != E_OK || sinfo.size_bytes < 4096 {
        let _ = cap_close(cap);
        rep.tag = E_BADCAP as u64;
        return rep;
    }
    let va = shm_map(cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
    if va <= 0 {
        let _ = cap_close(cap);
        rep.tag = E_FAULT as u64;
        return rep;
    }
    let mut req = MercatusIpcReq::empty();
    unsafe {
        core::ptr::copy_nonoverlapping(
            va as usize as *const u8,
            &mut req as *mut MercatusIpcReq as *mut u8,
            MercatusIpcReq::SIZE,
        );
    }
    let resp = if req.op as u64 != tag || MercatusIpcReq::SIZE > 512 {
        let mut bad = VtxIpcResp::empty();
        bad.status = VTX_ERR_INVALID;
        bad
    } else if let Some(account) = find_session(st, sender) {
        let role = ledger
            .find_account_by_id(account)
            .map(|a| role_byte(a.role))
            .unwrap_or(0);
        let merc = unsafe { &mut *addr_of_mut!(MERC) };
        dispatch_mercatus(merc, ledger, account, role, &req, uptime_ms())
    } else {
        let mut denied = VtxIpcResp::empty();
        denied.status = VTX_ERR_UNAUTH;
        denied
    };
    unsafe {
        core::ptr::copy_nonoverlapping(
            &resp as *const VtxIpcResp as *const u8,
            (va as usize + 512) as *mut u8,
            VtxIpcResp::SIZE,
        );
    }
    let _ = shm_unmap(va as usize);
    let _ = cap_close(cap);
    rep.tag = 0;
    rep
}

fn clear_session(st: &mut SvcVtxState, pid: u32) {
    for s in st.sessions.iter_mut() {
        if s.used && s.pid == pid {
            *s = PidSession::empty();
        }
    }
}

fn req_slice(buf: &[u8], len: u32) -> &[u8] {
    let n = (len as usize).min(buf.len());
    &buf[..n]
}

fn handle_rpc(
    st: &mut SvcVtxState,
    ledger: &mut VtxLedger,
    sender_pid: u32,
    req: &VtxIpcReq,
) -> VtxIpcResp {
    let mut resp = VtxIpcResp::empty();
    let now = uptime_ms();

    match req.op as u64 {
        VTX_OP_AUTH => {
            let code = req_slice(&req.code, req.code_len);
            let token = req_slice(&req.token, req.token_len);
            match ledger.authenticate(code, token) {
                Ok(acct) => {
                    if let Err(e) = set_session(st, sender_pid, acct.account_id) {
                        resp.status = e;
                    } else {
                        resp.account_id = acct.account_id;
                        resp.role = acct.role as u8;
                        resp.code_len = acct.code_len as u32;
                        resp.code = acct.code;
                        emit_syslog(st, LOG_LEVEL_INFO, "vtx: auth ok");
                    }
                }
                Err(e) => {
                    resp.status = e.to_errno();
                    emit_syslog(st, LOG_LEVEL_WARN, "vtx: auth denied");
                }
            }
        }
        VTX_OP_LOGOUT => {
            clear_session(st, sender_pid);
        }
        VTX_OP_WHOAMI => {
            let Some(aid) = find_session(st, sender_pid) else {
                resp.status = VTX_ERR_UNAUTH;
                return resp;
            };
            let Some(acct) = ledger.find_account_by_id(aid) else {
                resp.status = VTX_ERR_NOT_FOUND;
                return resp;
            };
            resp.account_id = acct.account_id;
            resp.role = acct.role as u8;
            resp.code_len = acct.code_len as u32;
            resp.code = acct.code;
        }
        VTX_OP_CREATE_ACCOUNT => {
            let Some(actor_id) = find_session(st, sender_pid) else {
                resp.status = VTX_ERR_UNAUTH;
                return resp;
            };
            let Some(role) = AccountRole::from_u8(req.role) else {
                resp.status = VTX_ERR_INVALID;
                return resp;
            };
            let code = req_slice(&req.code, req.code_len);
            let token = req_slice(&req.token, req.token_len);
            match ledger.create_account(actor_id, code, role, token, now) {
                Ok(acct) => {
                    if persist_snapshot(st, ledger).is_err() {
                        resp.status = VTX_ERR_STORAGE;
                    } else {
                        resp.account_id = acct.account_id;
                        resp.role = acct.role as u8;
                        resp.audit_seq = ledger.last_audit_seq;
                        emit_syslog(st, LOG_LEVEL_INFO, "vtx: account created");
                    }
                }
                Err(e) => {
                    let _ = persist_snapshot(st, ledger);
                    resp.status = e.to_errno();
                }
            }
        }
        VTX_OP_REGISTER_ASSET => {
            let Some(actor_id) = find_session(st, sender_pid) else {
                resp.status = VTX_ERR_UNAUTH;
                return resp;
            };
            let sym = req_slice(&req.symbol, req.symbol_len);
            let unit = req_slice(&req.unit, req.unit_len);
            match ledger.register_asset(actor_id, sym, unit, req.amount, req.flags, now) {
                Ok(asset) => {
                    if persist_snapshot(st, ledger).is_err() {
                        resp.status = VTX_ERR_STORAGE;
                    } else {
                        resp.asset_id = asset.asset_id;
                        resp.max_supply = asset.max_supply;
                        resp.audit_seq = ledger.last_audit_seq;
                        emit_syslog(st, LOG_LEVEL_INFO, "vtx: asset registered");
                    }
                }
                Err(e) => {
                    let _ = persist_snapshot(st, ledger);
                    resp.status = e.to_errno();
                    emit_syslog(st, LOG_LEVEL_WARN, "vtx: asset register denied");
                }
            }
        }
        VTX_OP_MINT => {
            let Some(actor_id) = find_session(st, sender_pid) else {
                resp.status = VTX_ERR_UNAUTH;
                return resp;
            };
            let target_code = req_slice(&req.target, req.target_len);
            let sym = req_slice(&req.symbol, req.symbol_len);
            let idem = req_slice(&req.idem, req.idem_len);
            let Some(target) = ledger.find_account_by_code(target_code) else {
                resp.status = VTX_ERR_NOT_FOUND;
                return resp;
            };
            let Some(asset) = ledger.find_asset_by_symbol(sym) else {
                resp.status = VTX_ERR_NOT_FOUND;
                return resp;
            };
            match ledger.mint(actor_id, target.account_id, asset.asset_id, req.amount, idem, now) {
                Ok(r) => {
                    if !r.replayed && persist_snapshot(st, ledger).is_err() {
                        resp.status = VTX_ERR_STORAGE;
                    } else {
                        resp.tx_id = r.tx_id;
                        resp.audit_seq = r.audit_seq;
                        resp.replayed = if r.replayed { 1 } else { 0 };
                        emit_syslog(st, LOG_LEVEL_INFO, "vtx: mint ok");
                    }
                }
                Err(e) => {
                    if e == VtxError::Unauthorized {
                        let _ = persist_snapshot(st, ledger);
                        emit_syslog(st, LOG_LEVEL_WARN, "vtx: mint unauthorized");
                    }
                    resp.status = e.to_errno();
                }
            }
        }
        VTX_OP_BALANCE => {
            let code = req_slice(&req.code, req.code_len);
            let sym = req_slice(&req.symbol, req.symbol_len);
            let Some(acct) = ledger.find_account_by_code(code) else {
                resp.status = VTX_ERR_NOT_FOUND;
                return resp;
            };
            let Some(asset) = ledger.find_asset_by_symbol(sym) else {
                resp.status = VTX_ERR_NOT_FOUND;
                return resp;
            };
            match ledger.balance(acct.account_id, asset.asset_id) {
                Ok(b) => {
                    resp.account_id = b.account_id;
                    resp.asset_id = b.asset_id;
                    resp.available = b.available;
                    resp.frozen = b.frozen;
                    resp.total = b.total;
                }
                Err(e) => resp.status = e.to_errno(),
            }
        }
        VTX_OP_TRANSFER => {
            let Some(actor_id) = find_session(st, sender_pid) else {
                resp.status = VTX_ERR_UNAUTH;
                return resp;
            };
            let target_code = req_slice(&req.target, req.target_len);
            let sym = req_slice(&req.symbol, req.symbol_len);
            let idem = req_slice(&req.idem, req.idem_len);
            let Some(target) = ledger.find_account_by_code(target_code) else {
                resp.status = VTX_ERR_NOT_FOUND;
                return resp;
            };
            let Some(asset) = ledger.find_asset_by_symbol(sym) else {
                resp.status = VTX_ERR_NOT_FOUND;
                return resp;
            };
            match ledger.transfer(
                actor_id,
                actor_id,
                target.account_id,
                asset.asset_id,
                req.amount,
                idem,
                now,
            ) {
                Ok(r) => {
                    if !r.replayed && persist_snapshot(st, ledger).is_err() {
                        resp.status = VTX_ERR_STORAGE;
                    } else {
                        resp.tx_id = r.tx_id;
                        resp.audit_seq = r.audit_seq;
                        resp.replayed = if r.replayed { 1 } else { 0 };
                    }
                }
                Err(e) => {
                    if e == VtxError::Unauthorized {
                        let _ = persist_snapshot(st, ledger);
                    }
                    resp.status = e.to_errno();
                }
            }
        }
        VTX_OP_FREEZE | VTX_OP_UNFREEZE => {
            let Some(actor_id) = find_session(st, sender_pid) else {
                resp.status = VTX_ERR_UNAUTH;
                return resp;
            };
            let target_code = req_slice(&req.target, req.target_len);
            let sym = req_slice(&req.symbol, req.symbol_len);
            let idem = req_slice(&req.idem, req.idem_len);
            let Some(target) = ledger.find_account_by_code(target_code) else {
                resp.status = VTX_ERR_NOT_FOUND;
                return resp;
            };
            let Some(asset) = ledger.find_asset_by_symbol(sym) else {
                resp.status = VTX_ERR_NOT_FOUND;
                return resp;
            };
            let res = if req.op as u64 == VTX_OP_FREEZE {
                ledger.freeze(actor_id, target.account_id, asset.asset_id, req.amount, idem, now)
            } else {
                ledger.unfreeze(actor_id, target.account_id, asset.asset_id, req.amount, idem, now)
            };
            match res {
                Ok(r) => {
                    if !r.replayed && persist_snapshot(st, ledger).is_err() {
                        resp.status = VTX_ERR_STORAGE;
                    } else {
                        resp.tx_id = r.tx_id;
                        resp.audit_seq = r.audit_seq;
                        resp.replayed = if r.replayed { 1 } else { 0 };
                    }
                }
                Err(e) => {
                    if e == VtxError::Unauthorized {
                        let _ = persist_snapshot(st, ledger);
                    }
                    resp.status = e.to_errno();
                }
            }
        }
        VTX_OP_CONSUME | VTX_OP_BURN => {
            let Some(actor_id) = find_session(st, sender_pid) else {
                resp.status = VTX_ERR_UNAUTH;
                return resp;
            };
            let sym = req_slice(&req.symbol, req.symbol_len);
            let idem = req_slice(&req.idem, req.idem_len);
            let Some(asset) = ledger.find_asset_by_symbol(sym) else {
                resp.status = VTX_ERR_NOT_FOUND;
                return resp;
            };
            let res = if req.op as u64 == VTX_OP_CONSUME {
                ledger.consume(actor_id, actor_id, asset.asset_id, req.amount, idem, now)
            } else {
                ledger.burn(actor_id, actor_id, asset.asset_id, req.amount, idem, now)
            };
            match res {
                Ok(r) => {
                    if !r.replayed && persist_snapshot(st, ledger).is_err() {
                        resp.status = VTX_ERR_STORAGE;
                    } else {
                        resp.tx_id = r.tx_id;
                        resp.audit_seq = r.audit_seq;
                        resp.replayed = if r.replayed { 1 } else { 0 };
                    }
                }
                Err(e) => {
                    if e == VtxError::Unauthorized {
                        let _ = persist_snapshot(st, ledger);
                    }
                    resp.status = e.to_errno();
                }
            }
        }
        VTX_OP_VERIFY => {
            match (ledger.verify_conservation(), ledger.verify_audit_chain()) {
                (Ok(c), Ok(a)) => {
                    resp.tx_id = c.journal_txs_checked as u64;
                    resp.audit_seq = a.records_verified;
                    resp.circulating = c.total_circulating_all_assets as u64;
                    resp.replayed = if c.journal_reconciled { 1 } else { 0 };
                    resp.hash_prefix.copy_from_slice(&a.tail_hash[..16]);
                }
                (Err(e), _) | (_, Err(e)) => {
                    resp.status = e.to_errno();
                }
            }
        }
        VTX_OP_AUDIT_GET => {
            let seq = req.aux_u64;
            match ledger.get_audit_record(seq) {
                Some(rec) => {
                    resp.audit_seq = rec.seq;
                    resp.timestamp_ms = rec.timestamp_ms;
                    resp.op_code = rec.op as u32;
                    resp.outcome = rec.outcome as u32;
                    resp.actor_id = rec.actor_account_id;
                    resp.from_id = rec.from_account_id;
                    resp.to_id = rec.to_account_id;
                    resp.asset_id = rec.asset_id;
                    resp.amount = rec.amount;
                    resp.tx_id = rec.tx_id;
                    resp.hash_prefix.copy_from_slice(&rec.record_hash[..16]);
                }
                None => resp.status = VTX_ERR_NOT_FOUND,
            }
        }
        VTX_OP_ASSET_INFO => {
            let sym = req_slice(&req.symbol, req.symbol_len);
            match ledger.find_asset_by_symbol(sym) {
                Some(a) => {
                    resp.asset_id = a.asset_id;
                    resp.minted = a.total_minted;
                    resp.burned = a.total_burned;
                    resp.consumed = a.total_consumed;
                    resp.circulating = a.circulating_supply;
                    resp.max_supply = a.max_supply;
                }
                None => resp.status = VTX_ERR_NOT_FOUND,
            }
        }
        VTX_OP_BUDGET_SET => {
            let code = req_slice(&req.code, req.code_len);
            if code.is_empty() {
                resp.status = VTX_ERR_INVALID;
            } else {
                let mut found = None;
                for i in 0..16 {
                    if st.budgets[i].used && &st.budgets[i].code[..st.budgets[i].code_len] == code {
                        found = Some(i);
                        break;
                    }
                }
                let slot = found.or_else(|| (0..16).find(|&i| !st.budgets[i].used));
                if let Some(idx) = slot {
                    st.budgets[idx].used = true;
                    let n = code.len().min(VTX_MAX_CODE_LEN);
                    st.budgets[idx].code[..n].copy_from_slice(&code[..n]);
                    st.budgets[idx].code_len = n;
                    st.budgets[idx].limit = req.amount;
                    resp.available = req.amount.saturating_sub(st.budgets[idx].spent);
                    resp.total = st.budgets[idx].spent;
                    persist_resources(st);
                } else {
                    resp.status = VTX_ERR_CAPACITY;
                }
            }
        }
        VTX_OP_METER_SYNC => {
            let code = req_slice(&req.code, req.code_len);
            let cpu = req.amount;
            let mem_kib = req.aux_u64 & 0xFFFF_FFFF;
            let disk_kib = (req.aux_u64 >> 32) & 0xFFFF;
            let net_kib = (req.aux_u64 >> 48) & 0xFFFF;
            let ai_units = (req.flags & 0xFFFF) as u64;
            let task_units = ((req.flags >> 16) & 0xFFFF) as u64;
            let cost = (cpu / 50 + mem_kib / 128 + disk_kib / 16 + net_kib / 8 + ai_units / 10 + task_units).max(1);
            st.last_cpu_units = cpu;
            st.last_mem_kib = mem_kib;
            st.last_disk_kib = disk_kib;
            st.last_net_kib = net_kib;
            st.last_ai_units = ai_units;
            st.last_task_units = task_units;

            if let Some(b) = st.budgets.iter_mut().find(|b| b.used && &b.code[..b.code_len] == code) {
                if b.limit > 0 && b.spent.saturating_add(cost) > b.limit {
                    resp.status = VTX_ERR_INSUFFICIENT;
                    resp.available = b.limit.saturating_sub(b.spent);
                    resp.total = b.spent;
                    return resp;
                }
                b.spent = b.spent.saturating_add(cost);
                resp.available = b.limit.saturating_sub(b.spent);
                resp.total = b.spent;
            } else {
                resp.total = cost;
            }
            resp.amount = cost;
            resp.minted = cpu;
            resp.consumed = mem_kib;
            resp.circulating = disk_kib;
            resp.max_supply = net_kib;
            resp.tx_id = ai_units;
            resp.audit_seq = task_units;
            persist_resources(st);
            emit_syslog(st, LOG_LEVEL_INFO, "vtx: resource meter synced");
        }
        VTX_OP_RESOURCE_LOG => {
            let code = req_slice(&req.code, req.code_len);
            if let Some(b) = st.budgets.iter().find(|b| b.used && &b.code[..b.code_len] == code) {
                resp.available = b.limit.saturating_sub(b.spent);
                resp.frozen = b.limit;
                resp.total = b.spent;
            }
            resp.minted = st.last_cpu_units;
            resp.consumed = st.last_mem_kib;
            resp.circulating = st.last_disk_kib;
            resp.max_supply = st.last_net_kib;
            resp.tx_id = st.last_ai_units;
            resp.audit_seq = st.last_task_units;
        }
        _ => {
            resp.status = E_NOSYS;
        }
    }

    resp
}

// Only the IPC sender can request its live scheduler counters. The read has no
// side effects on budgets, balances or the manual resource log.
fn caller_cpu(sender_pid: u32) -> Result<IpcMsg, i64> {
    let mut process = ProcInfo::empty();
    for slot in 0..64 {
        let rc = sysinfo_proc(slot, &mut process);
        if rc == E_NOTFOUND {
            continue;
        }
        if rc != E_OK {
            return Err(rc);
        }
        if process.pid == sender_pid && process.state == 1 {
            let mut kernel = KernelStatsInfo::empty();
            let rc = sysinfo_kernel_stats(&mut kernel);
            if rc != E_OK {
                return Err(rc);
            }
            let mut data = [0u8; 20];
            data[..4].copy_from_slice(&sender_pid.to_le_bytes());
            data[4..8].copy_from_slice(&kernel.active_cores.to_le_bytes());
            data[8..12].copy_from_slice(&kernel.smp_enabled.to_le_bytes());
            data[12..].copy_from_slice(&process.run_ticks.to_le_bytes());
            return Ok(IpcMsg::from_bytes(0, &data));
        }
    }
    Err(E_NOTFOUND)
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(_a0: u64, _a1: u64) -> ! {
    let ep = ep_create();
    if ep <= 0 || svc_register(VTX_SERVICE_NAME, ep as u32) != E_OK {
        print("[svc:vtx] FATAL register veltrix.vtx\n");
        exit(1);
    }
    let ep_cap = ep as u32;
    let Some(vfs_ep) = wait_for_service("veltrix.vfs", 3000) else {
        print("[svc:vtx] FATAL veltrix.vfs unavailable\n");
        exit(2);
    };

    let st = unsafe { &mut *addr_of_mut!(STATE) };
    let ledger = unsafe { &mut *addr_of_mut!(LEDGER) };
    st.vfs_ep = vfs_ep;
    st.owner_pid = getpid();

    let recovered = load_or_bootstrap(st, ledger);
    {
        let merc = unsafe { &mut *addr_of_mut!(MERC) };
        let _ = merc.seed_default_rate_cards();
    }
    let lst = ledger.status();

    print("[svc:vtx] online env=");
    print(VTX_ENVIRONMENT);
    print(" live_market=");
    print(if VTX_LIVE_MARKET_ENABLED { "true" } else { "false" });
    print(" mode=");
    print(if recovered { "RECOVERED" } else { "FRESH_GENESIS" });
    print(" gen=");
    print_u64(st.snap_gen);
    print(" accounts=");
    print_u64(lst.account_count as u64);
    print(" txs=");
    print_u64(lst.tx_count);
    print(" audit=");
    print_u64(lst.audit_seq);
    print(" pid=");
    print_u64(st.owner_pid as u64);
    print("\n");
    emit_syslog(st, LOG_LEVEL_INFO, "vtx: online isolated_test=1");

    let mut req_msg = IpcMsg::empty();
    loop {
        let rcap = ipc_recv(ep_cap, &mut req_msg);
        if rcap < 0 {
            continue;
        }
        let mut rep_msg = IpcMsg::empty();

        if req_msg.tag == VTX_OP_STATUS {
            let lst = ledger.status();
            let svc_st = VtxServiceStatus {
                account_count: lst.account_count,
                asset_count: lst.asset_count,
                wallet_count: lst.wallet_count,
                tx_count: lst.tx_count as u32,
                audit_seq: lst.audit_seq,
                snapshot_gen: st.snap_gen,
                owner_pid: st.owner_pid,
                storage_ok: if st.storage_ok { 1 } else { 0 },
                isolated_test_only: 1,
                live_market_enabled: 0,
            };
            rep_msg.tag = 0;
            rep_msg.len = VtxServiceStatus::SIZE as u32;
            unsafe {
                core::ptr::copy_nonoverlapping(
                    &svc_st as *const VtxServiceStatus as *const u8,
                    rep_msg.data.as_mut_ptr(),
                    VtxServiceStatus::SIZE,
                );
            }
            if req_msg.cap != CAP_NONE {
                let _ = cap_close(req_msg.cap);
            }
        } else if (VTX_OP_BOT_REGISTER..=VTX_OP_PLUGIN_BIND).contains(&req_msg.tag) {
            rep_msg = mercatus_reply(st, ledger, req_msg.sender_pid, req_msg.tag, req_msg.cap);
        } else if req_msg.tag == VTX_OP_CALLER_CPU {
            if req_msg.cap != CAP_NONE {
                let _ = cap_close(req_msg.cap);
                rep_msg.tag = E_INVAL as u64;
            } else if req_msg.len != 0 {
                rep_msg.tag = E_INVAL as u64;
            } else {
                match caller_cpu(req_msg.sender_pid) {
                    Ok(sample) => rep_msg = sample,
                    Err(e) => rep_msg.tag = e as u64,
                }
            }
        } else if req_msg.cap == CAP_NONE {
            rep_msg.tag = E_BADCAP as u64;
        } else {
            let shm_cap = req_msg.cap;
            let mut sinfo = ShmInfo::empty();
            if shm_info(shm_cap, &mut sinfo) != E_OK || sinfo.size_bytes < 4096 {
                let _ = cap_close(shm_cap);
                rep_msg.tag = E_BADCAP as u64;
            } else {
                let va = shm_map(shm_cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
                if va <= 0 {
                    let _ = cap_close(shm_cap);
                    rep_msg.tag = E_FAULT as u64;
                } else {
                    let mut rpc_req = VtxIpcReq::empty();
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            va as usize as *const u8,
                            &mut rpc_req as *mut VtxIpcReq as *mut u8,
                            VtxIpcReq::SIZE,
                        );
                    }
                    let rpc_resp = handle_rpc(st, ledger, req_msg.sender_pid, &rpc_req);
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            &rpc_resp as *const VtxIpcResp as *const u8,
                            (va as usize + 512) as *mut u8,
                            VtxIpcResp::SIZE,
                        );
                    }
                    let _ = shm_unmap(va as usize);
                    let _ = cap_close(shm_cap);
                    rep_msg.tag = 0;
                }
            }
        }

        if rcap > 0 {
            let _ = ipc_reply(rcap as u32, &rep_msg);
        }
    }
}
