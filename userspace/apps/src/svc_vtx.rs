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
    decode_snapshot_into, encode_snapshot, AccountRole, VtxError, VtxLedger, VTX_ENVIRONMENT,
    VTX_LIVE_MARKET_ENABLED,
};

const SNAP_A_PATH: &str = "/data/vtx/snap_a.bin";
const SNAP_B_PATH: &str = "/data/vtx/snap_b.bin";
const SNAP_BUF_CAP: usize = 65536; // 64 KiB compact encoded snapshot buffer in .bss
const MAX_SESSIONS: usize = 24;

/// Isolated test-only Genesis root account bootstrap credential (never for real-money production).
const GENESIS_ISSUER_CODE: &[u8] = b"treasury";
const GENESIS_ISSUER_TOKEN: &[u8] = b"Vtx-Test-Root-001";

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

struct SvcVtxState {
    vfs_ep: u32,
    log_ep: u32,
    owner_pid: u32,
    storage_ok: bool,
    snap_gen: u64,
    sessions: [PidSession; MAX_SESSIONS],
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
    log_window_ms: 0,
    log_used: 0,
};

fn pid_is_alive(pid: u32) -> bool {
    for slot in 0..32usize {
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
        _ => {
            resp.status = E_NOSYS;
        }
    }

    resp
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
