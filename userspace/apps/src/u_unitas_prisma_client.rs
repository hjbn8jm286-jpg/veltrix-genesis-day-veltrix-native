#![no_std]
#![no_main]

//! UNITAS reference client for Native `veltrix.prisma` (abi_rev=3 SHM + subject).
//!
//! OPERA-style CREATE → REPLACE → OPEN_READ → VERIFY against the OS service.

use libveltrix as ux;

const OP_PING: u64 = 1;
const OP_CREATE: u64 = 2;
const OP_OPEN_READ: u64 = 3;
const OP_REPLACE: u64 = 4;
const OP_VERIFY: u64 = 8;
const ABI_REV: u8 = 4;
const OUT_OFF: usize = 2048;

const PATH: &[u8] = b"/data/unitas-opera.prsm";
const PASSWORD: &[u8] = b"unitas-opera-kdf2-pw";
const PARTITION: &[u8] = b"private";
const NAME: &[u8] = b"opera-doc.txt";
const SUBJECT: &[u8] = b"owner";
const DOC_BODY: &[u8] = b"opera-doc-body-v1|author=file-subject";
const DOC_BODY2: &[u8] = b"opera-doc-body-v2|edited";

fn fill_req(
    va: usize,
    path: &[u8],
    password: &[u8],
    partition: &[u8],
    name: &[u8],
    payload: &[u8],
    subject: &[u8],
) {
    unsafe {
        let p = va as *mut u8;
        core::ptr::write_bytes(p, 0, 4096);
        core::ptr::copy_nonoverlapping(b"PRSM".as_ptr(), p, 4);
        *p.add(4) = ABI_REV;
        *p.add(5) = 0;
        let lens = [
            path.len() as u16,
            password.len() as u16,
            partition.len() as u16,
            name.len() as u16,
            payload.len() as u16,
            subject.len() as u16,
        ];
        for (i, len) in lens.iter().enumerate() {
            let b = len.to_le_bytes();
            *p.add(6 + i * 2) = b[0];
            *p.add(7 + i * 2) = b[1];
        }
        let mut off = 18usize;
        for part in [path, password, partition, name, payload, subject] {
            core::ptr::copy_nonoverlapping(part.as_ptr(), p.add(off), part.len());
            off += part.len();
        }
    }
}

fn call_shm(ep: u32, tag: u64, payload: &[u8], expect: Option<&[u8]>) -> Result<ux::IpcMsg, i64> {
    let shm = ux::shm_create(4096);
    if shm <= 0 {
        return Err(shm);
    }
    let shm_cap = shm as u32;
    let va = ux::shm_map(shm_cap, 0, ux::SHM_MAP_READ | ux::SHM_MAP_WRITE);
    if va <= 0 {
        let _ = ux::cap_close(shm_cap);
        return Err(va);
    }
    fill_req(va as usize, PATH, PASSWORD, PARTITION, NAME, payload, SUBJECT);
    let xfer = ux::cap_derive(shm_cap, ux::RIGHT_SHM_READ | ux::RIGHT_SHM_WRITE | ux::RIGHT_GRANT);
    if xfer <= 0 {
        let _ = ux::shm_unmap(va as usize);
        let _ = ux::cap_close(shm_cap);
        return Err(xfer);
    }
    let mut req = ux::IpcMsg::from_bytes(tag, &[]);
    req.cap = xfer as u32;
    let mut rep = ux::IpcMsg::empty();
    let rc = ux::ipc_call(ep, &req, &mut rep);
    let body = if rc >= 0 && tag == OP_OPEN_READ && rep.as_bytes().starts_with(b"OK") {
        let b = rep.as_bytes();
        if b.len() < 8 {
            let _ = ux::shm_unmap(va as usize);
            let _ = ux::cap_close(shm_cap);
            return Err(-100);
        }
        let n = u32::from_le_bytes([b[4], b[5], b[6], b[7]]) as usize;
        let n = n.min(128);
        let mut got = [0u8; 128];
        unsafe {
            core::ptr::copy_nonoverlapping((va as usize + OUT_OFF) as *const u8, got.as_mut_ptr(), n);
        }
        if let Some(exp) = expect {
            if &got[..n] != exp {
                let _ = ux::shm_unmap(va as usize);
                let _ = ux::cap_close(shm_cap);
                return Err(-101);
            }
        }
        Ok(rep)
    } else if rc >= 0 {
        Ok(rep)
    } else {
        Err(rc)
    };
    let _ = ux::shm_unmap(va as usize);
    let _ = ux::cap_close(shm_cap);
    body
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(_arg0: u64, _arg1: u64) -> ! {
    let Some(ep) = ux::wait_for_service("veltrix.prisma", 5000) else {
        ux::print("[unitas-prisma] FAIL lookup\n");
        ux::exit(1);
    };

    let ping = {
        let req = ux::IpcMsg::from_bytes(OP_PING, &[]);
        let mut rep = ux::IpcMsg::empty();
        if ux::ipc_call(ep, &req, &mut rep) < 0 {
            ux::print("[unitas-prisma] FAIL ping\n");
            ux::exit(2);
        }
        rep
    };
    let pb = ping.as_bytes();
    if pb.len() < 7 || &pb[..6] != b"PRISMA" || pb[6] != ABI_REV {
        ux::print("[unitas-prisma] FAIL ping-body\n");
        ux::exit(2);
    }
    ux::print("[unitas-prisma] ping-ok abi=4\n");

    match call_shm(ep, OP_CREATE, DOC_BODY, None) {
        Ok(m) if m.as_bytes() == b"OK" => ux::print("[unitas-prisma] create-ok payload\n"),
        _ => {
            ux::print("[unitas-prisma] FAIL create\n");
            ux::exit(3);
        }
    }

    match call_shm(ep, OP_OPEN_READ, &[], Some(DOC_BODY)) {
        Ok(_) => ux::print("[unitas-prisma] doc-read-ok prisma=1 backend=veltrix.prisma\n"),
        Err(_) => {
            ux::print("[unitas-prisma] FAIL read\n");
            ux::exit(4);
        }
    }

    match call_shm(ep, OP_REPLACE, DOC_BODY2, None) {
        Ok(m) if m.as_bytes() == b"OK" => ux::print("[unitas-prisma] replace-ok\n"),
        _ => {
            ux::print("[unitas-prisma] FAIL replace\n");
            ux::exit(5);
        }
    }

    match call_shm(ep, OP_OPEN_READ, &[], Some(DOC_BODY2)) {
        Ok(_) => ux::print("[unitas-prisma] doc-read-v2-ok\n"),
        Err(_) => {
            ux::print("[unitas-prisma] FAIL read-v2\n");
            ux::exit(6);
        }
    }

    match call_shm(ep, OP_VERIFY, &[], None) {
        Ok(m) if m.as_bytes() == b"OK" => ux::print("[unitas-prisma] verify-ok\n"),
        _ => {
            ux::print("[unitas-prisma] FAIL verify\n");
            ux::exit(7);
        }
    }

    ux::print("[unitas-prisma] OK\n");
    ux::exit(0);
}
