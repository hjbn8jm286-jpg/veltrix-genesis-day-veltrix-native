#![no_std]
#![no_main]

//! CONVERGENTIA — Native Persona system service (`veltrix.persona`).
//!
//! IPC tags (abi_rev=5):
//!   1  PING          -> "PERSONA" + abi_rev
//!   2  RUN_LOOP      -> SHM path
//!   3  RESUME        -> SHM path
//!   4  GRANT_CHECK   -> ephemeral single-grant blob ALLOW/DENY
//!   5  GRANT_PUT     -> path + grant → append into VFS grant store
//!   6  GRANT_QUERY   -> path + query → ALLOW/DENY against store
//!   7  GRANT_REVOKE  -> path + subject/target/action → mark matching revoked
//!  10  STAT          -> "online"
//!
//! Path SHM: [0..4]PERS [4]=5 [6..8]path_len [8..]path
//!
//! GRANT_PUT / GRANT_QUERY / GRANT_REVOKE: path header + payload at offset 128
//!   PUT:  subject16 target16 part action gen8 not_after8 revoked
//!   QUERY: subject16 target16 part action now8
//!   REVOKE: subject16 target16 part action (partition optional; core matches s/t/a)
//!
//! Grant store file magic `PGRANT1`: count u32 LE + N×51-byte records (max 32).
//! REVOKE never deletes entity/process — only marks grant.revoked and persists.

extern crate alloc;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use libveltrix::heap::CoalescingHeap;
use libveltrix::*;
use persona_core::entity::{allows, revoke_matching, Grant};
use persona_core::scenario::{resume_denies_revoked_grant, run_loop, SavedLoop};
use prisma_core::{Error, Result};

static SMALL: CoalescingHeap<{ 256 * 1024 }> = CoalescingHeap::new();

struct HybridAlloc;

unsafe impl GlobalAlloc for HybridAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() > 64 * 1024 {
            if layout.align() > 4096 {
                return core::ptr::null_mut();
            }
            let len = (layout.size() + 4095) & !4095;
            let va = anon_map(len);
            if va <= 0 {
                return core::ptr::null_mut();
            }
            return va as *mut u8;
        }
        SMALL.alloc(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if layout.size() > 64 * 1024 {
            let len = (layout.size() + 4095) & !4095;
            core::ptr::write_bytes(ptr, 0, layout.size());
            let _ = anon_unmap(ptr as usize, len);
            return;
        }
        SMALL.dealloc(ptr, layout)
    }
}

#[global_allocator]
static ALLOC: HybridAlloc = HybridAlloc;

const OP_PING: u64 = 1;
const OP_RUN_LOOP: u64 = 2;
const OP_RESUME: u64 = 3;
const OP_GRANT_CHECK: u64 = 4;
const OP_GRANT_PUT: u64 = 5;
const OP_GRANT_QUERY: u64 = 6;
const OP_GRANT_REVOKE: u64 = 7;
const OP_STAT: u64 = 10;

const ABI_REV: u8 = 5;
const SVC_NAME: &str = "veltrix.persona";
const MAGIC: &[u8; 4] = b"PERS";
const STORE_MAGIC: &[u8; 7] = b"PGRANT1";
const HDR: usize = 8;
const GRANT_OFF: usize = 128;
const GRANT_REC: usize = 51;
const GRANT_EPHEMERAL_MIN: usize = 107;
const QUERY_TAIL: usize = 42; // 16+16+1+1+8
const REVOKE_TAIL: usize = 34; // 16+16+1+1
const PUT_TAIL: usize = 51;
const MAX_GRANTS: usize = 32;
const SHM_MIN: usize = 4096;

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(_arg0: u64, _arg1: u64) -> ! {
    let Some(vfs) = wait_for_service("veltrix.vfs", 8000) else {
        print("[svc:persona] FAIL vfs\n");
        exit(-1);
    };

    let ep = ep_create();
    if ep <= 0 {
        print("[svc:persona] FAIL ep_create\n");
        exit(-2);
    }
    let ep_cap = ep as u32;
    if svc_register(SVC_NAME, ep_cap) != E_OK {
        print("[svc:persona] FAIL svc_register\n");
        exit(-3);
    }
    print("[svc:persona] online abi=");
    print_u64(ABI_REV as u64);
    print(" pid=");
    print_u64(getpid() as u64);
    print("\n");

    let mut req = IpcMsg::empty();
    loop {
        let r = ipc_recv(ep_cap, &mut req);
        if r < 0 {
            exit(0);
        }
        let reply_cap = r as u32;
        if reply_cap == 0 {
            continue;
        }
        let reply = dispatch(vfs, &req);
        if req.cap != CAP_NONE {
            let _ = cap_close(req.cap);
        }
        let _ = ipc_reply(reply_cap, &reply);
    }
}

fn dispatch(vfs: u32, req: &IpcMsg) -> IpcMsg {
    match req.tag {
        OP_PING => {
            let mut buf = [0u8; 8];
            buf[..7].copy_from_slice(b"PERSONA");
            buf[7] = ABI_REV;
            IpcMsg::from_bytes(OP_PING, &buf)
        }
        OP_STAT => IpcMsg::from_bytes(OP_STAT, b"online"),
        OP_RUN_LOOP | OP_RESUME | OP_GRANT_CHECK | OP_GRANT_PUT | OP_GRANT_QUERY | OP_GRANT_REVOKE => {
            if req.cap == CAP_NONE {
                return IpcMsg::from_bytes(req.tag, b"E_BADCAP");
            }
            match with_shm(req.cap, |va, size| match req.tag {
                OP_RUN_LOOP => {
                    let path = parse_path(va, size)?;
                    op_run_loop(vfs, &path).map(|_| IpcMsg::from_bytes(OP_RUN_LOOP, b"OK"))
                }
                OP_RESUME => {
                    let path = parse_path(va, size)?;
                    op_resume(vfs, &path).map(|_| IpcMsg::from_bytes(OP_RESUME, b"OK"))
                }
                OP_GRANT_CHECK => op_grant_check(va, size),
                OP_GRANT_PUT => op_grant_put(vfs, va, size),
                OP_GRANT_QUERY => op_grant_query(vfs, va, size),
                OP_GRANT_REVOKE => op_grant_revoke(vfs, va, size),
                _ => unreachable!(),
            }) {
                Ok(msg) => msg,
                Err(code) => IpcMsg::from_bytes(req.tag, code),
            }
        }
        _ => IpcMsg::from_bytes(req.tag, b"E_NOSYS"),
    }
}

fn with_shm<F>(shm_cap: u32, f: F) -> core::result::Result<IpcMsg, &'static [u8]>
where
    F: FnOnce(usize, usize) -> core::result::Result<IpcMsg, &'static [u8]>,
{
    let mut info = ShmInfo::empty();
    if shm_info(shm_cap, &mut info) != E_OK || (info.size_bytes as usize) < SHM_MIN {
        return Err(b"E_BADCAP");
    }
    let va = shm_map(shm_cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
    if va <= 0 {
        return Err(b"E_FAULT");
    }
    let out = f(va as usize, info.size_bytes as usize);
    let _ = shm_unmap(va as usize);
    out
}

fn parse_path(va: usize, size: usize) -> core::result::Result<String, &'static [u8]> {
    if size < HDR {
        return Err(&b"E_INVAL"[..]);
    }
    let hdr = unsafe { core::slice::from_raw_parts(va as *const u8, HDR) };
    if &hdr[0..4] != MAGIC || hdr[4] != ABI_REV {
        return Err(&b"E_ABI"[..]);
    }
    let path_len = u16::from_le_bytes([hdr[6], hdr[7]]) as usize;
    if path_len == 0 || path_len > 96 || HDR + path_len > size.min(GRANT_OFF) {
        return Err(&b"E_INVAL"[..]);
    }
    let path_bytes = unsafe { core::slice::from_raw_parts((va + HDR) as *const u8, path_len) };
    let path = core::str::from_utf8(path_bytes).map_err(|_| &b"E_INVAL"[..])?;
    if !valid_data_path(path) {
        return Err(&b"E_PATH"[..]);
    }
    Ok(String::from(path))
}

fn valid_data_path(path: &str) -> bool {
    if !path.starts_with("/data/") || path.contains("..") || path.len() < 7 {
        return false;
    }
    path.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(&b))
}

fn read_u64(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap_or([0; 8]))
}

fn copy16(bytes: &[u8], at: usize) -> [u8; 16] {
    let mut out = [0u8; 16];
    out.copy_from_slice(&bytes[at..at + 16]);
    out
}

fn decode_grant(bytes: &[u8], at: usize) -> Grant {
    Grant {
        subject: copy16(bytes, at),
        target: copy16(bytes, at + 16),
        partition: bytes[at + 32],
        action: bytes[at + 33],
        generation: read_u64(bytes, at + 34),
        not_after: read_u64(bytes, at + 42),
        revoked: bytes[at + 50] != 0,
    }
}

fn encode_grant(g: &Grant) -> [u8; GRANT_REC] {
    let mut out = [0u8; GRANT_REC];
    out[..16].copy_from_slice(&g.subject);
    out[16..32].copy_from_slice(&g.target);
    out[32] = g.partition;
    out[33] = g.action;
    out[34..42].copy_from_slice(&g.generation.to_le_bytes());
    out[42..50].copy_from_slice(&g.not_after.to_le_bytes());
    out[50] = if g.revoked { 1 } else { 0 };
    out
}

fn load_grants(vfs: u32, path: &str) -> core::result::Result<Vec<Grant>, &'static [u8]> {
    let Some(bytes) = read_file(vfs, path) else {
        return Ok(Vec::new());
    };
    if bytes.len() < 7 + 4 || &bytes[..7] != STORE_MAGIC {
        return Err(&b"E_STORE"[..]);
    }
    let count = u32::from_le_bytes(bytes[7..11].try_into().unwrap_or([0; 4])) as usize;
    if count > MAX_GRANTS || 11 + count * GRANT_REC != bytes.len() {
        return Err(&b"E_STORE"[..]);
    }
    let mut out = Vec::new();
    for i in 0..count {
        out.push(decode_grant(&bytes, 11 + i * GRANT_REC));
    }
    Ok(out)
}

fn save_grants(vfs: u32, path: &str, grants: &[Grant]) -> core::result::Result<(), &'static [u8]> {
    if grants.len() > MAX_GRANTS {
        return Err(b"E_FULL");
    }
    let mut out = Vec::new();
    out.extend_from_slice(STORE_MAGIC);
    out.extend_from_slice(&(grants.len() as u32).to_le_bytes());
    for g in grants {
        out.extend_from_slice(&encode_grant(g));
    }
    if vfs_write_file(vfs, path, &out) < 0 {
        return Err(b"E_IO");
    }
    let _ = vfs_sync(vfs);
    Ok(())
}

fn op_grant_check(va: usize, size: usize) -> core::result::Result<IpcMsg, &'static [u8]> {
    if size < GRANT_EPHEMERAL_MIN {
        return Err(&b"E_INVAL"[..]);
    }
    let buf = unsafe { core::slice::from_raw_parts(va as *const u8, GRANT_EPHEMERAL_MIN) };
    if &buf[0..4] != MAGIC || buf[4] != ABI_REV {
        return Err(&b"E_ABI"[..]);
    }
    let subject = copy16(buf, 8);
    let target = copy16(buf, 24);
    let partition = buf[40];
    let action = buf[41];
    let now = read_u64(buf, 48);
    let grant = decode_grant(buf, 56);
    let ok = allows(&[grant], &subject, &target, partition, action, now);
    Ok(IpcMsg::from_bytes(
        OP_GRANT_CHECK,
        if ok { b"ALLOW" } else { b"DENY" },
    ))
}

fn op_grant_put(vfs: u32, va: usize, size: usize) -> core::result::Result<IpcMsg, &'static [u8]> {
    if size < GRANT_OFF + PUT_TAIL {
        return Err(&b"E_INVAL"[..]);
    }
    let path = parse_path(va, size)?;
    let buf = unsafe { core::slice::from_raw_parts(va as *const u8, GRANT_OFF + PUT_TAIL) };
    let grant = decode_grant(buf, GRANT_OFF);
    let mut grants = load_grants(vfs, &path)?;
    grants.push(grant);
    save_grants(vfs, &path, &grants)?;
    Ok(IpcMsg::from_bytes(OP_GRANT_PUT, b"OK"))
}

fn op_grant_query(vfs: u32, va: usize, size: usize) -> core::result::Result<IpcMsg, &'static [u8]> {
    if size < GRANT_OFF + QUERY_TAIL {
        return Err(&b"E_INVAL"[..]);
    }
    let path = parse_path(va, size)?;
    let buf = unsafe { core::slice::from_raw_parts(va as *const u8, GRANT_OFF + QUERY_TAIL) };
    let subject = copy16(buf, GRANT_OFF);
    let target = copy16(buf, GRANT_OFF + 16);
    let partition = buf[GRANT_OFF + 32];
    let action = buf[GRANT_OFF + 33];
    let now = read_u64(buf, GRANT_OFF + 34);
    let grants = load_grants(vfs, &path)?;
    let ok = allows(&grants, &subject, &target, partition, action, now);
    Ok(IpcMsg::from_bytes(
        OP_GRANT_QUERY,
        if ok { b"ALLOW" } else { b"DENY" },
    ))
}

fn op_grant_revoke(vfs: u32, va: usize, size: usize) -> core::result::Result<IpcMsg, &'static [u8]> {
    if size < GRANT_OFF + REVOKE_TAIL {
        return Err(&b"E_INVAL"[..]);
    }
    let path = parse_path(va, size)?;
    let buf = unsafe { core::slice::from_raw_parts(va as *const u8, GRANT_OFF + REVOKE_TAIL) };
    let subject = copy16(buf, GRANT_OFF);
    let target = copy16(buf, GRANT_OFF + 16);
    let action = buf[GRANT_OFF + 33];
    let mut grants = load_grants(vfs, &path)?;
    let n = revoke_matching(&mut grants, &subject, &target, action);
    if n == 0 {
        return Ok(IpcMsg::from_bytes(OP_GRANT_REVOKE, b"E_NONE"));
    }
    save_grants(vfs, &path, &grants)?;
    Ok(IpcMsg::from_bytes(OP_GRANT_REVOKE, b"OK"))
}

fn fill_random(buf: &mut [u8]) -> Result<()> {
    if getrandom(buf) == buf.len() as i64 {
        Ok(())
    } else {
        Err(Error::Random)
    }
}

fn op_run_loop(vfs: u32, path: &str) -> core::result::Result<(), &'static [u8]> {
    let saved = run_loop(getpid(), &mut fill_random).map_err(|_| &b"E_LOOP"[..])?;
    if vfs_write_file(vfs, path, &encode(&saved)) < 0 {
        return Err(b"E_IO");
    }
    let _ = vfs_sync(vfs);
    Ok(())
}

fn op_resume(vfs: u32, path: &str) -> core::result::Result<(), &'static [u8]> {
    let Some(saved) = read_state(vfs, path) else {
        return Err(b"E_MISSING");
    };
    resume_denies_revoked_grant(&saved).map_err(|_| &b"E_RESUME"[..])?;
    Ok(())
}

fn encode(saved: &SavedLoop) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"PSTATE1");
    out.extend_from_slice(&saved.report.engineering);
    out.extend_from_slice(&saved.report.file_entity);
    out.extend_from_slice(&saved.report.service);
    out.extend_from_slice(&saved.report.contract);
    out.extend_from_slice(&saved.revoked_generation.to_le_bytes());
    out.extend_from_slice(&(saved.report.evidence.len() as u32).to_le_bytes());
    out.extend_from_slice(&saved.report.evidence);
    out
}

fn read_state(vfs: u32, path: &str) -> Option<SavedLoop> {
    let bytes = read_file(vfs, path)?;
    if bytes.len() < 7 + 64 + 8 + 4 || &bytes[..7] != b"PSTATE1" {
        return None;
    }
    let mut at = 7;
    let engineering = take16(&bytes, &mut at)?;
    let file_entity = take16(&bytes, &mut at)?;
    let service = take16(&bytes, &mut at)?;
    let contract = take16(&bytes, &mut at)?;
    if at + 12 > bytes.len() {
        return None;
    }
    let revoked_generation = u64::from_le_bytes(bytes[at..at + 8].try_into().ok()?);
    at += 8;
    let len = u32::from_le_bytes(bytes[at..at + 4].try_into().ok()?) as usize;
    at += 4;
    if at + len != bytes.len() {
        return None;
    }
    Some(SavedLoop {
        report: persona_core::scenario::LoopReport {
            engineering,
            file_entity,
            service,
            contract,
            evidence: bytes[at..].to_vec(),
            revoked: true,
            slept: true,
        },
        revoked_generation,
    })
}

fn take16(bytes: &[u8], at: &mut usize) -> Option<[u8; 16]> {
    if *at + 16 > bytes.len() {
        return None;
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&bytes[*at..*at + 16]);
    *at += 16;
    Some(out)
}

fn read_file(vfs: u32, path: &str) -> Option<Vec<u8>> {
    let (size, _, _) = vfs_stat(vfs, path).ok()?;
    if size == 0 || size > 64 * 1024 {
        return None;
    }
    let (fd, _, _) = vfs_open(vfs, path).ok()?;
    let shm_sz = (size as usize + 4095) & !4095;
    let shm = shm_create(shm_sz);
    if shm <= 0 {
        let _ = vfs_close(vfs, fd);
        return None;
    }
    let shm_cap = shm as u32;
    let read = vfs_read_shm(vfs, fd, size, shm_cap);
    let _ = vfs_close(vfs, fd);
    let Ok(n) = read else {
        let _ = cap_close(shm_cap);
        return None;
    };
    let va = shm_map(shm_cap, 0, SHM_MAP_READ);
    if va <= 0 {
        let _ = cap_close(shm_cap);
        return None;
    }
    let mut out = vec![0u8; n as usize];
    unsafe {
        core::ptr::copy_nonoverlapping(va as *const u8, out.as_mut_ptr(), out.len());
    }
    let _ = shm_unmap(va as usize);
    let _ = cap_close(shm_cap);
    Some(out)
}
