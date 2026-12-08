#![no_std]
#![no_main]

//! Adversarial guest probe for prisma portable APPEND/GRANT/REVOKE/RECOVER (abi4).

use libveltrix as ux;

const OP_PING: u64 = 1;
const OP_CREATE: u64 = 2;
const OP_OPEN_READ: u64 = 3;
const OP_APPEND: u64 = 5;
const OP_GRANT: u64 = 6;
const OP_REVOKE: u64 = 7;
const OP_RECOVER: u64 = 9;
const ABI_REV: u8 = 4;
const OUT_OFF: usize = 2048;
const PATH: &[u8] = b"/data/prisma-portable.prsm";
const PW: &[u8] = b"port-pw-42";
const READ: u32 = 1;
const APPEND: u32 = 2;
const WRITE: u32 = 4;
const GRANT: u32 = 8;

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

fn call(
    ep: u32,
    tag: u64,
    partition: &[u8],
    name: &[u8],
    payload: &[u8],
    subject: &[u8],
    expect: Option<&[u8]>,
) -> Result<ux::IpcMsg, i64> {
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
    fill_req(va as usize, PATH, PW, partition, name, payload, subject);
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
    let body_ok = if rc >= 0 && tag == OP_OPEN_READ && rep.as_bytes().starts_with(b"OK") {
        if let Some(exp) = expect {
            let n = u32::from_le_bytes([
                rep.as_bytes().get(4).copied().unwrap_or(0),
                rep.as_bytes().get(5).copied().unwrap_or(0),
                rep.as_bytes().get(6).copied().unwrap_or(0),
                rep.as_bytes().get(7).copied().unwrap_or(0),
            ]) as usize;
            let got = unsafe { core::slice::from_raw_parts((va as usize + OUT_OFF) as *const u8, n) };
            got == exp
        } else {
            true
        }
    } else {
        true
    };
    let _ = ux::shm_unmap(va as usize);
    let _ = ux::cap_close(shm_cap);
    if rc < 0 {
        Err(rc)
    } else if !body_ok {
        Err(-99)
    } else {
        Ok(rep)
    }
}

fn rights_payload(r: u32) -> [u8; 4] {
    r.to_le_bytes()
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(_arg0: u64, _arg1: u64) -> ! {
    let Some(ep) = ux::wait_for_service("veltrix.prisma", 5000) else {
        ux::print("[prisma-portable] FAIL lookup\n");
        ux::exit(1);
    };

    let ping = {
        let req = ux::IpcMsg::from_bytes(OP_PING, &[]);
        let mut rep = ux::IpcMsg::empty();
        if ux::ipc_call(ep, &req, &mut rep) < 0 {
            ux::print("[prisma-portable] FAIL ping\n");
            ux::exit(2);
        }
        rep
    };
    let pb = ping.as_bytes();
    if pb.len() < 7 || &pb[..6] != b"PRISMA" || pb[6] != ABI_REV {
        ux::print("[prisma-portable] FAIL ping-body\n");
        ux::exit(2);
    }
    ux::print("[prisma-portable] ping-ok\n");

    match call(ep, OP_CREATE, b"private", b"private.txt", b"seed-priv", b"owner", None) {
        Ok(m) if m.as_bytes() == b"OK" => ux::print("[prisma-portable] create-ok\n"),
        _ => {
            ux::print("[prisma-portable] FAIL create\n");
            ux::exit(3);
        }
    }

    // unauthorized append denied
    match call(ep, OP_APPEND, b"public", b"public.txt", b"x", b"outsider", None) {
        Ok(m) if m.as_bytes() == b"E_DENIED" => ux::print("[prisma-portable] append-denied-ok\n"),
        _ => {
            ux::print("[prisma-portable] FAIL append-denied\n");
            ux::exit(4);
        }
    }

    // limited cannot grant WRITE
    let rg = rights_payload(READ | GRANT);
    match call(ep, OP_GRANT, b"public", b"limited", &rg, b"owner", None) {
        Ok(m) if m.as_bytes() == b"OK" => ux::print("[prisma-portable] grant-limited-ok\n"),
        _ => {
            ux::print("[prisma-portable] FAIL grant-limited\n");
            ux::exit(5);
        }
    }
    let rw = rights_payload(WRITE);
    match call(ep, OP_GRANT, b"public", b"victim", &rw, b"limited", None) {
        Ok(m) if m.as_bytes() == b"E_DENIED" => ux::print("[prisma-portable] grant-exceed-denied-ok\n"),
        _ => {
            ux::print("[prisma-portable] FAIL grant-exceed\n");
            ux::exit(6);
        }
    }

    let rr = rights_payload(READ);
    match call(ep, OP_GRANT, b"public", b"reader", &rr, b"owner", None) {
        Ok(m) if m.as_bytes() == b"OK" => ux::print("[prisma-portable] grant-reader-ok\n"),
        _ => {
            ux::print("[prisma-portable] FAIL grant-reader\n");
            ux::exit(7);
        }
    }
    let ra = rights_payload(APPEND);
    match call(ep, OP_GRANT, b"public", b"adder", &ra, b"owner", None) {
        Ok(m) if m.as_bytes() == b"OK" => ux::print("[prisma-portable] grant-adder-ok\n"),
        _ => {
            ux::print("[prisma-portable] FAIL grant-adder\n");
            ux::exit(8);
        }
    }

    // append ≠ read
    match call(ep, OP_APPEND, b"public", b"public.txt", b"v2", b"reader", None) {
        Ok(m) if m.as_bytes() == b"E_DENIED" => ux::print("[prisma-portable] reader-append-denied-ok\n"),
        _ => {
            ux::print("[prisma-portable] FAIL reader-append\n");
            ux::exit(9);
        }
    }
    match call(ep, OP_APPEND, b"public", b"public.txt", b"v2", b"adder", None) {
        Ok(m) if m.as_bytes() == b"OK" => ux::print("[prisma-portable] append-ok\n"),
        _ => {
            ux::print("[prisma-portable] FAIL append\n");
            ux::exit(10);
        }
    }
    match call(
        ep,
        OP_OPEN_READ,
        b"public",
        b"public.txt",
        &[],
        b"reader",
        Some(b"v2"),
    ) {
        Ok(_) => ux::print("[prisma-portable] reader-read-v2-ok\n"),
        _ => {
            ux::print("[prisma-portable] FAIL reader-read\n");
            ux::exit(11);
        }
    }

    match call(ep, OP_REVOKE, b"public", b"reader", &rr, b"owner", None) {
        Ok(m) if m.as_bytes() == b"OK" => ux::print("[prisma-portable] revoke-ok\n"),
        _ => {
            ux::print("[prisma-portable] FAIL revoke\n");
            ux::exit(12);
        }
    }
    match call(ep, OP_OPEN_READ, b"public", b"public.txt", &[], b"reader", None) {
        Ok(m) if m.as_bytes() == b"E_READ" || m.as_bytes().starts_with(b"E_") => {
            ux::print("[prisma-portable] revoked-read-denied-ok\n")
        }
        _ => {
            ux::print("[prisma-portable] FAIL revoked-read\n");
            ux::exit(13);
        }
    }

    match call(ep, OP_RECOVER, b"private", b"private.txt", &[], b"owner", None) {
        Ok(m) if m.as_bytes() == b"OK" => ux::print("[prisma-portable] recover-ok\n"),
        _ => {
            ux::print("[prisma-portable] FAIL recover\n");
            ux::exit(14);
        }
    }
    // recover must not resurrect revoked rights
    match call(ep, OP_OPEN_READ, b"public", b"public.txt", &[], b"reader", None) {
        Ok(m) if m.as_bytes() == b"E_READ" || m.as_bytes().starts_with(b"E_") => {
            ux::print("[prisma-portable] recover-no-resurrect-ok\n")
        }
        _ => {
            ux::print("[prisma-portable] FAIL recover-resurrect\n");
            ux::exit(15);
        }
    }

    ux::print("[prisma-portable] OK\n");
    ux::exit(0);
}
