#![no_std]
#![no_main]

//! CONVERGENTIA — Native Prisma system service (`veltrix.prisma`).
//!
//! Thin EL0 wrapper around `prisma_core`. Not an AURUM-specific fork.
//!
//! IPC tags (service-local, abi_rev=4):
//!   1  PING       -> "PRISMA" + abi_rev (inline)
//!   2  CREATE     -> SHM; KDF2 create/overwrite (TEST_ONLY refused)
//!   3  OPEN_READ  -> SHM in; object bytes at [2048..]; reply len
//!   4  REPLACE    -> SHM; like CREATE but path must already exist
//!   5  APPEND     -> SHM; portable append_named (needs APPEND rights)
//!   6  GRANT      -> SHM; portable grant (name=grantee; payload=rights u32 LE)
//!   7  REVOKE     -> SHM; portable revoke (name=target; payload=rights u32 LE)
//!   8  VERIFY     -> SHM in; integrity + wrong-password reject
//!   9  RECOVER    -> SHM; recover from path or path.bak + .auth witness
//!  10  STAT       -> "online"
//!
//! SHM request (abi_rev=4), page-sized object recommended:
//!   [0..4]   magic = b"PRSM"
//!   [4]      abi_rev = 4
//!   [5]      flags (unused=0)
//!   [6..8]   path_len u16 LE
//!   [8..10]  password_len u16 LE
//!   [10..12] partition_len u16 LE
//!   [12..14] name_len u16 LE
//!   [14..16] payload_len u16 LE (CREATE/REPLACE/APPEND; GRANT/REVOKE rights)
//!   [16..18] subject_len u16 LE (OPEN_READ/VERIFY/APPEND/GRANT/REVOKE; 0 = "owner")
//!   [18..]   path || password || partition || name || payload || subject
//!   [2048..] OPEN_READ response bytes (service writes; max 1024)
//!
//! Crash mid-write limitation: container + `.auth` are dual files; best-effort
//! `.bak` kept beside container for RECOVER. Not a single atomic dual-write.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use libveltrix::heap::CoalescingHeap;
use libveltrix::*;
use prisma_core::portable::{self, Input};
use prisma_core::seal::{OpenPolicy, KDF_DEPLOY_CANDIDATE, KDF_TEST_ONLY};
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
const OP_CREATE: u64 = 2;
const OP_OPEN_READ: u64 = 3;
const OP_REPLACE: u64 = 4;
const OP_APPEND: u64 = 5;
const OP_GRANT: u64 = 6;
const OP_REVOKE: u64 = 7;
const OP_VERIFY: u64 = 8;
const OP_RECOVER: u64 = 9;
const OP_STAT: u64 = 10;

const ABI_REV: u8 = 4;
const SVC_NAME: &str = "veltrix.prisma";
const MAGIC: &[u8; 4] = b"PRSM";
const HDR: usize = 18;
const OUT_OFF: usize = 2048;
const OUT_MAX: usize = 1024;
const SHM_MIN: usize = 4096;

struct ShmReq {
    path: String,
    password: Vec<u8>,
    partition: String,
    name: String,
    /// CREATE/REPLACE: optional private-partition body (empty → default probe secret).
    payload: Vec<u8>,
    /// OPEN_READ/VERIFY subject (empty → "owner").
    subject: String,
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(_arg0: u64, _arg1: u64) -> ! {
    let Some(vfs) = wait_for_service("veltrix.vfs", 8000) else {
        print("[svc:prisma] FAIL vfs\n");
        exit(-1);
    };

    let ep = ep_create();
    if ep <= 0 {
        print("[svc:prisma] FAIL ep_create\n");
        exit(-2);
    }
    let ep_cap = ep as u32;
    if svc_register(SVC_NAME, ep_cap) != E_OK {
        print("[svc:prisma] FAIL svc_register\n");
        exit(-3);
    }
    print("[svc:prisma] online abi=");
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
            let mut buf = [0u8; 7];
            buf[..6].copy_from_slice(b"PRISMA");
            buf[6] = ABI_REV;
            IpcMsg::from_bytes(OP_PING, &buf)
        }
        OP_STAT => IpcMsg::from_bytes(OP_STAT, b"online"),
        OP_CREATE | OP_OPEN_READ | OP_REPLACE | OP_APPEND | OP_GRANT | OP_REVOKE | OP_VERIFY
        | OP_RECOVER => {
            if req.cap == CAP_NONE {
                return IpcMsg::from_bytes(req.tag, b"E_BADCAP");
            }
            match with_shm(req.cap, |va, size| match req.tag {
                OP_CREATE => op_create(vfs, va, size, false).map(|_| IpcMsg::from_bytes(OP_CREATE, b"OK")),
                OP_REPLACE => op_create(vfs, va, size, true).map(|_| IpcMsg::from_bytes(OP_REPLACE, b"OK")),
                OP_OPEN_READ => op_open_read(vfs, va, size),
                OP_APPEND => op_append(vfs, va, size).map(|_| IpcMsg::from_bytes(OP_APPEND, b"OK")),
                OP_GRANT => op_grant_revoke(vfs, va, size, true).map(|_| IpcMsg::from_bytes(OP_GRANT, b"OK")),
                OP_REVOKE => {
                    op_grant_revoke(vfs, va, size, false).map(|_| IpcMsg::from_bytes(OP_REVOKE, b"OK"))
                }
                OP_VERIFY => op_verify(vfs, va, size).map(|_| IpcMsg::from_bytes(OP_VERIFY, b"OK")),
                OP_RECOVER => op_recover(vfs, va, size).map(|_| IpcMsg::from_bytes(OP_RECOVER, b"OK")),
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

fn parse_req(va: usize, size: usize) -> core::result::Result<ShmReq, &'static [u8]> {
    if size < HDR {
        return Err(&b"E_INVAL"[..]);
    }
    let hdr = unsafe { core::slice::from_raw_parts(va as *const u8, HDR) };
    if &hdr[0..4] != MAGIC || hdr[4] != ABI_REV {
        return Err(&b"E_ABI"[..]);
    }
    let path_len = u16::from_le_bytes([hdr[6], hdr[7]]) as usize;
    let pw_len = u16::from_le_bytes([hdr[8], hdr[9]]) as usize;
    let part_len = u16::from_le_bytes([hdr[10], hdr[11]]) as usize;
    let name_len = u16::from_le_bytes([hdr[12], hdr[13]]) as usize;
    let payload_len = u16::from_le_bytes([hdr[14], hdr[15]]) as usize;
    let subject_len = u16::from_le_bytes([hdr[16], hdr[17]]) as usize;
    let total = HDR
        .checked_add(path_len)
        .and_then(|n| n.checked_add(pw_len))
        .and_then(|n| n.checked_add(part_len))
        .and_then(|n| n.checked_add(name_len))
        .and_then(|n| n.checked_add(payload_len))
        .and_then(|n| n.checked_add(subject_len))
        .ok_or(&b"E_INVAL"[..])?;
    if total > size.min(OUT_OFF) || path_len == 0 || path_len > 96 || pw_len == 0 || pw_len > 64 {
        return Err(&b"E_INVAL"[..]);
    }
    if part_len > 32 || name_len > 32 || payload_len > OUT_MAX || subject_len > 32 {
        return Err(&b"E_INVAL"[..]);
    }
    let body = unsafe { core::slice::from_raw_parts((va + HDR) as *const u8, total - HDR) };
    let mut off = 0usize;
    let path = core::str::from_utf8(&body[off..off + path_len]).map_err(|_| &b"E_INVAL"[..])?;
    off += path_len;
    let password = body[off..off + pw_len].to_vec();
    off += pw_len;
    let partition = if part_len == 0 {
        String::from("private")
    } else {
        String::from(core::str::from_utf8(&body[off..off + part_len]).map_err(|_| &b"E_INVAL"[..])?)
    };
    off += part_len;
    let name = if name_len == 0 {
        String::from("private.txt")
    } else {
        String::from(core::str::from_utf8(&body[off..off + name_len]).map_err(|_| &b"E_INVAL"[..])?)
    };
    off += name_len;
    let payload = if payload_len == 0 {
        Vec::new()
    } else {
        body[off..off + payload_len].to_vec()
    };
    off += payload_len;
    let subject = if subject_len == 0 {
        String::from("owner")
    } else {
        String::from(core::str::from_utf8(&body[off..off + subject_len]).map_err(|_| &b"E_INVAL"[..])?)
    };
    if !valid_data_path(path) {
        return Err(&b"E_PATH"[..]);
    }
    Ok(ShmReq {
        path: String::from(path),
        password,
        partition,
        name,
        payload,
        subject,
    })
}

fn valid_data_path(path: &str) -> bool {
    if !path.starts_with("/data/") || path.contains("..") || path.len() < 7 {
        return false;
    }
    path.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(&b))
}

fn auth_path(path: &str) -> String {
    let mut a = String::from(path);
    a.push_str(".auth");
    a
}

fn bak_path(path: &str) -> String {
    let mut a = String::from(path);
    a.push_str(".bak");
    a
}

fn persist_built(vfs: u32, path: &str, built: &portable::Built) -> core::result::Result<(), &'static [u8]> {
    // Best-effort backup of previous container for RECOVER (dual-file limitation).
    if let Some(prev) = read_file(vfs, path) {
        let _ = vfs_write_file(vfs, &bak_path(path), &prev);
    }
    let auth = auth_path(path);
    if vfs_write_file(vfs, path, &built.container) < 0 || vfs_write_file(vfs, &auth, &built.auth) < 0 {
        return Err(b"E_IO");
    }
    let _ = vfs_sync(vfs);
    Ok(())
}

fn rights_from_payload(payload: &[u8]) -> core::result::Result<u32, &'static [u8]> {
    if payload.len() < 4 {
        return Err(&b"E_INVAL"[..]);
    }
    Ok(u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]))
}

fn fill_random(buf: &mut [u8]) -> Result<()> {
    if getrandom(buf) == buf.len() as i64 {
        Ok(())
    } else {
        Err(Error::Random)
    }
}

fn path_exists(vfs: u32, path: &str) -> bool {
    vfs_stat(vfs, path).is_ok()
}

fn op_create(vfs: u32, va: usize, size: usize, require_existing: bool) -> core::result::Result<(), &'static [u8]> {
    let _ = KDF_TEST_ONLY;
    let req = parse_req(va, size)?;
    if require_existing && !path_exists(vfs, &req.path) {
        return Err(b"E_MISSING");
    }
    let private_name = if req.name.is_empty() {
        "private.txt"
    } else {
        req.name.as_str()
    };
    let private_bytes: &[u8] = if req.payload.is_empty() {
        b"svc-private-secret"
    } else {
        req.payload.as_slice()
    };
    let made = portable::create(
        &req.password,
        &[
            Input {
                partition: "public",
                name: "public.txt",
                bytes: b"svc-public",
            },
            Input {
                partition: "private",
                name: private_name,
                bytes: private_bytes,
            },
            Input {
                partition: "restricted",
                name: "team.txt",
                bytes: b"svc-restricted",
            },
        ],
        KDF_DEPLOY_CANDIDATE,
        OpenPolicy::DEPLOY,
        &mut fill_random,
    )
    .map_err(|e| match e {
        Error::Unsupported(_) => &b"E_TEST_ONLY"[..],
        _ => &b"E_CREATE"[..],
    })?;
    let auth = auth_path(&req.path);
    if vfs_write_file(vfs, &req.path, &made.container) < 0 || vfs_write_file(vfs, &auth, &made.auth) < 0
    {
        return Err(b"E_IO");
    }
    let _ = vfs_sync(vfs);
    // scrub password + payload material in SHM header body region best-effort
    unsafe {
        let scrub = core::slice::from_raw_parts_mut((va + HDR) as *mut u8, (size - HDR).min(OUT_OFF - HDR));
        for b in scrub.iter_mut() {
            core::ptr::write_volatile(b, 0);
        }
    }
    Ok(())
}

fn load_container(vfs: u32, path: &str) -> core::result::Result<(Vec<u8>, Vec<u8>), &'static [u8]> {
    let auth = auth_path(path);
    let bytes = read_file(vfs, path).ok_or(&b"E_MISSING"[..])?;
    let authb = read_file(vfs, &auth).ok_or(&b"E_MISSING"[..])?;
    Ok((bytes, authb))
}

fn op_open_read(vfs: u32, va: usize, size: usize) -> core::result::Result<IpcMsg, &'static [u8]> {
    let req = parse_req(va, size)?;
    let (bytes, auth) = load_container(vfs, &req.path)?;
    let got = portable::read_named(
        &bytes,
        &req.password,
        &req.subject,
        &req.partition,
        &req.name,
        OpenPolicy::DEPLOY,
        &auth,
    )
    .map_err(|_| &b"E_READ"[..])?;
    let n = got.len().min(OUT_MAX).min(size.saturating_sub(OUT_OFF));
    if size < OUT_OFF + n {
        return Err(b"E_NOSPC");
    }
    unsafe {
        core::ptr::copy_nonoverlapping(got.as_ptr(), (va + OUT_OFF) as *mut u8, n);
    }
    let mut rep = [0u8; 8];
    rep[..2].copy_from_slice(b"OK");
    rep[4..8].copy_from_slice(&(n as u32).to_le_bytes());
    Ok(IpcMsg::from_bytes(OP_OPEN_READ, &rep[..8]))
}

fn op_append(vfs: u32, va: usize, size: usize) -> core::result::Result<(), &'static [u8]> {
    let req = parse_req(va, size)?;
    if req.payload.is_empty() {
        return Err(&b"E_INVAL"[..]);
    }
    let (bytes, auth) = load_container(vfs, &req.path)?;
    let built = portable::append_named(
        &bytes,
        &req.password,
        &req.subject,
        &req.partition,
        &req.name,
        &req.payload,
        OpenPolicy::DEPLOY,
        &auth,
        &mut fill_random,
    )
    .map_err(|e| match e {
        Error::Denied => &b"E_DENIED"[..],
        Error::NotFound => &b"E_MISSING"[..],
        _ => &b"E_APPEND"[..],
    })?;
    persist_built(vfs, &req.path, &built)
}

fn op_grant_revoke(
    vfs: u32,
    va: usize,
    size: usize,
    is_grant: bool,
) -> core::result::Result<(), &'static [u8]> {
    let req = parse_req(va, size)?;
    if req.name.is_empty() {
        return Err(&b"E_INVAL"[..]);
    }
    let rights = rights_from_payload(&req.payload)?;
    let (bytes, auth) = load_container(vfs, &req.path)?;
    let built = if is_grant {
        portable::grant(
            &bytes,
            &req.password,
            &req.subject,
            &req.name,
            &req.partition,
            rights,
            OpenPolicy::DEPLOY,
            &auth,
            &mut fill_random,
        )
    } else {
        portable::revoke(
            &bytes,
            &req.password,
            &req.subject,
            &req.name,
            &req.partition,
            rights,
            OpenPolicy::DEPLOY,
            &auth,
            &mut fill_random,
        )
    }
    .map_err(|e| match e {
        Error::Denied => &b"E_DENIED"[..],
        Error::NotFound => &b"E_MISSING"[..],
        Error::Identity => &b"E_INVAL"[..],
        _ => {
            if is_grant {
                &b"E_GRANT"[..]
            } else {
                &b"E_REVOKE"[..]
            }
        }
    })?;
    persist_built(vfs, &req.path, &built)
}

fn op_recover(vfs: u32, va: usize, size: usize) -> core::result::Result<(), &'static [u8]> {
    let req = parse_req(va, size)?;
    let auth = auth_path(&req.path);
    let authb = read_file(vfs, &auth).ok_or(&b"E_MISSING"[..])?;
    let primary = read_file(vfs, &req.path).unwrap_or_default();
    let bak = read_file(vfs, &bak_path(&req.path));
    let built = portable::recover(
        &primary,
        bak.as_deref(),
        &req.password,
        OpenPolicy::DEPLOY,
        &authb,
        &mut fill_random,
    )
    .map_err(|e| match e {
        Error::Denied => &b"E_DENIED"[..],
        Error::NotFound => &b"E_MISSING"[..],
        Error::Integrity => &b"E_INTEGRITY"[..],
        _ => &b"E_RECOVER"[..],
    })?;
    // RECOVER rewrites primary + auth; keep bak untouched for forensics.
    if vfs_write_file(vfs, &req.path, &built.container) < 0
        || vfs_write_file(vfs, &auth, &built.auth) < 0
    {
        return Err(b"E_IO");
    }
    let _ = vfs_sync(vfs);
    Ok(())
}

fn op_verify(vfs: u32, va: usize, size: usize) -> core::result::Result<(), &'static [u8]> {
    let req = parse_req(va, size)?;
    let (bytes, auth) = load_container(vfs, &req.path)?;
    let _got = portable::read_named(
        &bytes,
        &req.password,
        &req.subject,
        &req.partition,
        &req.name,
        OpenPolicy::DEPLOY,
        &auth,
    )
    .map_err(|_| &b"E_VERIFY"[..])?;
    match portable::read_named(
        &bytes,
        b"wrong-password-!!",
        &req.subject,
        &req.partition,
        &req.name,
        OpenPolicy::DEPLOY,
        &auth,
    ) {
        Err(_) => Ok(()),
        Ok(_) => Err(b"E_VERIFY"),
    }
}

fn read_file(vfs: u32, path: &str) -> Option<Vec<u8>> {
    let (size, _, _) = vfs_stat(vfs, path).ok()?;
    if size == 0 || size > 1024 * 1024 {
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
    if n == 0 {
        let _ = cap_close(shm_cap);
        return None;
    }
    let va = shm_map(shm_cap, 0, SHM_MAP_READ);
    if va <= 0 {
        let _ = cap_close(shm_cap);
        return None;
    }
    let mut out = Vec::new();
    unsafe {
        let src = core::slice::from_raw_parts(va as usize as *const u8, n as usize);
        out.extend_from_slice(src);
    }
    let _ = shm_unmap(va as usize);
    let _ = cap_close(shm_cap);
    Some(out)
}
