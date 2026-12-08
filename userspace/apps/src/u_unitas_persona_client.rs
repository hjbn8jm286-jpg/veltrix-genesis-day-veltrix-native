#![no_std]
#![no_main]

//! UNITAS reference client for `veltrix.persona` abi_rev=5 (store PUT/QUERY/REVOKE).

use libveltrix as ux;

const OP_PING: u64 = 1;
const OP_RUN_LOOP: u64 = 2;
const OP_RESUME: u64 = 3;
const OP_GRANT_PUT: u64 = 5;
const OP_GRANT_QUERY: u64 = 6;
const OP_GRANT_REVOKE: u64 = 7;
const ABI_REV: u8 = 5;
const STATE_PATH: &[u8] = b"/data/unitas-persona.state";
const GRANT_PATH: &[u8] = b"/data/unitas-grants.bin";
const GRANT_OFF: usize = 128;

fn fill_path(va: usize, path: &[u8]) {
    unsafe {
        let p = va as *mut u8;
        core::ptr::write_bytes(p, 0, 4096);
        core::ptr::copy_nonoverlapping(b"PERS".as_ptr(), p, 4);
        *p.add(4) = ABI_REV;
        let len = (path.len() as u16).to_le_bytes();
        *p.add(6) = len[0];
        *p.add(7) = len[1];
        core::ptr::copy_nonoverlapping(path.as_ptr(), p.add(8), path.len());
    }
}

fn call_path(ep: u32, tag: u64, path: &[u8]) -> Result<ux::IpcMsg, i64> {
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
    fill_path(va as usize, path);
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
    let _ = ux::shm_unmap(va as usize);
    let _ = ux::cap_close(shm_cap);
    if rc < 0 {
        Err(rc)
    } else {
        Ok(rep)
    }
}

fn call_put_query(ep: u32) -> Result<(), i64> {
    // PUT
    {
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
        fill_path(va as usize, GRANT_PATH);
        unsafe {
            let p = (va as usize + GRANT_OFF) as *mut u8;
            *p.add(0) = 0xA1;
            *p.add(16) = 0xB2;
            *p.add(32) = 1;
            *p.add(33) = 4;
            let gen = 1u64.to_le_bytes();
            core::ptr::copy_nonoverlapping(gen.as_ptr(), p.add(34), 8);
            let na = 100u64.to_le_bytes();
            core::ptr::copy_nonoverlapping(na.as_ptr(), p.add(42), 8);
            *p.add(50) = 0;
        }
        let xfer = ux::cap_derive(shm_cap, ux::RIGHT_SHM_READ | ux::RIGHT_SHM_WRITE | ux::RIGHT_GRANT);
        if xfer <= 0 {
            let _ = ux::shm_unmap(va as usize);
            let _ = ux::cap_close(shm_cap);
            return Err(xfer);
        }
        let mut req = ux::IpcMsg::from_bytes(OP_GRANT_PUT, &[]);
        req.cap = xfer as u32;
        let mut rep = ux::IpcMsg::empty();
        let rc = ux::ipc_call(ep, &req, &mut rep);
        let _ = ux::shm_unmap(va as usize);
        let _ = ux::cap_close(shm_cap);
        if rc < 0 || rep.as_bytes() != b"OK" {
            return Err(-1);
        }
    }
    // QUERY ALLOW
    {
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
        fill_path(va as usize, GRANT_PATH);
        unsafe {
            let p = (va as usize + GRANT_OFF) as *mut u8;
            *p.add(0) = 0xA1;
            *p.add(16) = 0xB2;
            *p.add(32) = 1;
            *p.add(33) = 4;
            let now = 10u64.to_le_bytes();
            core::ptr::copy_nonoverlapping(now.as_ptr(), p.add(34), 8);
        }
        let xfer = ux::cap_derive(shm_cap, ux::RIGHT_SHM_READ | ux::RIGHT_SHM_WRITE | ux::RIGHT_GRANT);
        if xfer <= 0 {
            let _ = ux::shm_unmap(va as usize);
            let _ = ux::cap_close(shm_cap);
            return Err(xfer);
        }
        let mut req = ux::IpcMsg::from_bytes(OP_GRANT_QUERY, &[]);
        req.cap = xfer as u32;
        let mut rep = ux::IpcMsg::empty();
        let rc = ux::ipc_call(ep, &req, &mut rep);
        let _ = ux::shm_unmap(va as usize);
        let _ = ux::cap_close(shm_cap);
        if rc < 0 || rep.as_bytes() != b"ALLOW" {
            return Err(-2);
        }
    }
    // REVOKE → QUERY DENY
    {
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
        fill_path(va as usize, GRANT_PATH);
        unsafe {
            let p = (va as usize + GRANT_OFF) as *mut u8;
            *p.add(0) = 0xA1;
            *p.add(16) = 0xB2;
            *p.add(32) = 1;
            *p.add(33) = 4;
        }
        let xfer = ux::cap_derive(shm_cap, ux::RIGHT_SHM_READ | ux::RIGHT_SHM_WRITE | ux::RIGHT_GRANT);
        if xfer <= 0 {
            let _ = ux::shm_unmap(va as usize);
            let _ = ux::cap_close(shm_cap);
            return Err(xfer);
        }
        let mut req = ux::IpcMsg::from_bytes(OP_GRANT_REVOKE, &[]);
        req.cap = xfer as u32;
        let mut rep = ux::IpcMsg::empty();
        let rc = ux::ipc_call(ep, &req, &mut rep);
        let _ = ux::shm_unmap(va as usize);
        let _ = ux::cap_close(shm_cap);
        if rc < 0 || rep.as_bytes() != b"OK" {
            return Err(-3);
        }
    }
    {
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
        fill_path(va as usize, GRANT_PATH);
        unsafe {
            let p = (va as usize + GRANT_OFF) as *mut u8;
            *p.add(0) = 0xA1;
            *p.add(16) = 0xB2;
            *p.add(32) = 1;
            *p.add(33) = 4;
            let now = 10u64.to_le_bytes();
            core::ptr::copy_nonoverlapping(now.as_ptr(), p.add(34), 8);
        }
        let xfer = ux::cap_derive(shm_cap, ux::RIGHT_SHM_READ | ux::RIGHT_SHM_WRITE | ux::RIGHT_GRANT);
        if xfer <= 0 {
            let _ = ux::shm_unmap(va as usize);
            let _ = ux::cap_close(shm_cap);
            return Err(xfer);
        }
        let mut req = ux::IpcMsg::from_bytes(OP_GRANT_QUERY, &[]);
        req.cap = xfer as u32;
        let mut rep = ux::IpcMsg::empty();
        let rc = ux::ipc_call(ep, &req, &mut rep);
        let _ = ux::shm_unmap(va as usize);
        let _ = ux::cap_close(shm_cap);
        if rc < 0 || rep.as_bytes() != b"DENY" {
            return Err(-4);
        }
    }
    Ok(())
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(_arg0: u64, _arg1: u64) -> ! {
    let Some(ep) = ux::wait_for_service("veltrix.persona", 5000) else {
        ux::print("[unitas-persona] FAIL lookup\n");
        ux::exit(1);
    };

    let ping = {
        let req = ux::IpcMsg::from_bytes(OP_PING, &[]);
        let mut rep = ux::IpcMsg::empty();
        if ux::ipc_call(ep, &req, &mut rep) < 0 {
            ux::print("[unitas-persona] FAIL ping\n");
            ux::exit(2);
        }
        rep
    };
    let pb = ping.as_bytes();
    if pb.len() < 8 || &pb[..7] != b"PERSONA" || pb[7] != ABI_REV {
        ux::print("[unitas-persona] FAIL ping-body\n");
        ux::exit(2);
    }
    ux::print("[unitas-persona] ping-ok abi=5\n");

    match call_path(ep, OP_RUN_LOOP, STATE_PATH) {
        Ok(m) if m.as_bytes() == b"OK" => {
            ux::print("[unitas-persona] loop-ok path=/data/unitas-persona.state\n")
        }
        _ => {
            ux::print("[unitas-persona] FAIL loop\n");
            ux::exit(3);
        }
    }

    match call_path(ep, OP_RESUME, STATE_PATH) {
        Ok(m) if m.as_bytes() == b"OK" => {
            ux::print("[unitas-persona] resume-ok runtime=veltrix.persona\n")
        }
        _ => {
            ux::print("[unitas-persona] FAIL resume\n");
            ux::exit(4);
        }
    }

    match call_put_query(ep) {
        Ok(()) => ux::print("[unitas-persona] grant-store-ok\n"),
        Err(_) => {
            ux::print("[unitas-persona] FAIL grant-store\n");
            ux::exit(5);
        }
    }

    ux::print("[unitas-persona] OK\n");
    ux::exit(0);
}
