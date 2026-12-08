#![no_std]
#![no_main]

//! Probe for `veltrix.persona` abi_rev=5 (store PUT/QUERY/REVOKE).

use libveltrix as ux;

const OP_PING: u64 = 1;
const OP_RUN_LOOP: u64 = 2;
const OP_RESUME: u64 = 3;
const OP_GRANT_CHECK: u64 = 4;
const OP_GRANT_PUT: u64 = 5;
const OP_GRANT_QUERY: u64 = 6;
const OP_GRANT_REVOKE: u64 = 7;
const OP_STAT: u64 = 10;
const ABI_REV: u8 = 5;
const STATE_PATH: &[u8] = b"/data/persona-shm.state";
const GRANT_PATH: &[u8] = b"/data/persona-grants.bin";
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

fn call_ephemeral(ep: u32, revoked: bool, not_after: u64, now: u64) -> Result<ux::IpcMsg, i64> {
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
    unsafe {
        let p = va as *mut u8;
        core::ptr::write_bytes(p, 0, 4096);
        core::ptr::copy_nonoverlapping(b"PERS".as_ptr(), p, 4);
        *p.add(4) = ABI_REV;
        *p.add(8) = 1;
        *p.add(24) = 2;
        *p.add(40) = 1;
        *p.add(41) = 4;
        let nowb = now.to_le_bytes();
        core::ptr::copy_nonoverlapping(nowb.as_ptr(), p.add(48), 8);
        *p.add(56) = 1;
        *p.add(72) = 2;
        *p.add(88) = 1;
        *p.add(89) = 4;
        let gen = 1u64.to_le_bytes();
        core::ptr::copy_nonoverlapping(gen.as_ptr(), p.add(90), 8);
        let na = not_after.to_le_bytes();
        core::ptr::copy_nonoverlapping(na.as_ptr(), p.add(98), 8);
        *p.add(106) = if revoked { 1 } else { 0 };
    }
    let xfer = ux::cap_derive(shm_cap, ux::RIGHT_SHM_READ | ux::RIGHT_SHM_WRITE | ux::RIGHT_GRANT);
    if xfer <= 0 {
        let _ = ux::shm_unmap(va as usize);
        let _ = ux::cap_close(shm_cap);
        return Err(xfer);
    }
    let mut req = ux::IpcMsg::from_bytes(OP_GRANT_CHECK, &[]);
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

fn call_put(ep: u32, revoked: bool, not_after: u64) -> Result<ux::IpcMsg, i64> {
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
        *p.add(0) = 0x11;
        *p.add(16) = 0x22;
        *p.add(32) = 3;
        *p.add(33) = 7;
        let gen = 1u64.to_le_bytes();
        core::ptr::copy_nonoverlapping(gen.as_ptr(), p.add(34), 8);
        let na = not_after.to_le_bytes();
        core::ptr::copy_nonoverlapping(na.as_ptr(), p.add(42), 8);
        *p.add(50) = if revoked { 1 } else { 0 };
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
    if rc < 0 {
        Err(rc)
    } else {
        Ok(rep)
    }
}

fn call_query(ep: u32, now: u64) -> Result<ux::IpcMsg, i64> {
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
        *p.add(0) = 0x11;
        *p.add(16) = 0x22;
        *p.add(32) = 3;
        *p.add(33) = 7;
        let nowb = now.to_le_bytes();
        core::ptr::copy_nonoverlapping(nowb.as_ptr(), p.add(34), 8);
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
    if rc < 0 {
        Err(rc)
    } else {
        Ok(rep)
    }
}

fn call_revoke(ep: u32) -> Result<ux::IpcMsg, i64> {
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
        *p.add(0) = 0x11;
        *p.add(16) = 0x22;
        *p.add(32) = 3;
        *p.add(33) = 7;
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
    if rc < 0 {
        Err(rc)
    } else {
        Ok(rep)
    }
}

fn call(ep: u32, tag: u64) -> Result<ux::IpcMsg, i64> {
    let req = ux::IpcMsg::from_bytes(tag, &[]);
    let mut rep = ux::IpcMsg::empty();
    let rc = ux::ipc_call(ep, &req, &mut rep);
    if rc < 0 {
        Err(rc)
    } else {
        Ok(rep)
    }
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(_arg0: u64, _arg1: u64) -> ! {
    let Some(ep) = ux::wait_for_service("veltrix.persona", 5000) else {
        ux::print("[persona-svc-probe] FAIL lookup\n");
        ux::exit(1);
    };

    match call(ep, OP_PING) {
        Ok(m) => {
            let b = m.as_bytes();
            if b.len() < 8 || &b[..7] != b"PERSONA" || b[7] != ABI_REV {
                ux::print("[persona-svc-probe] FAIL ping-body\n");
                ux::exit(2);
            }
            ux::print("[persona-svc-probe] ping-ok\n");
        }
        Err(_) => {
            ux::print("[persona-svc-probe] FAIL ping\n");
            ux::exit(2);
        }
    }

    match call(ep, OP_STAT) {
        Ok(m) if m.as_bytes() == b"online" => ux::print("[persona-svc-probe] stat-ok\n"),
        _ => {
            ux::print("[persona-svc-probe] FAIL stat\n");
            ux::exit(3);
        }
    }

    match call_path(ep, OP_RUN_LOOP, STATE_PATH) {
        Ok(m) if m.as_bytes() == b"OK" => ux::print("[persona-svc-probe] loop-ok\n"),
        _ => {
            ux::print("[persona-svc-probe] FAIL loop\n");
            ux::exit(4);
        }
    }

    match call_path(ep, OP_RESUME, STATE_PATH) {
        Ok(m) if m.as_bytes() == b"OK" => ux::print("[persona-svc-probe] resume-ok\n"),
        _ => {
            ux::print("[persona-svc-probe] FAIL resume\n");
            ux::exit(5);
        }
    }

    match call_ephemeral(ep, false, 100, 50) {
        Ok(m) if m.as_bytes() == b"ALLOW" => ux::print("[persona-svc-probe] grant-allow-ok\n"),
        _ => {
            ux::print("[persona-svc-probe] FAIL grant-allow\n");
            ux::exit(6);
        }
    }

    // empty store → DENY
    match call_query(ep, 50) {
        Ok(m) if m.as_bytes() == b"DENY" => ux::print("[persona-svc-probe] store-empty-deny-ok\n"),
        _ => {
            ux::print("[persona-svc-probe] FAIL store-empty\n");
            ux::exit(7);
        }
    }

    match call_put(ep, false, 100) {
        Ok(m) if m.as_bytes() == b"OK" => ux::print("[persona-svc-probe] grant-put-ok\n"),
        _ => {
            ux::print("[persona-svc-probe] FAIL grant-put\n");
            ux::exit(8);
        }
    }

    match call_query(ep, 50) {
        Ok(m) if m.as_bytes() == b"ALLOW" => ux::print("[persona-svc-probe] store-query-allow-ok\n"),
        _ => {
            ux::print("[persona-svc-probe] FAIL store-query-allow\n");
            ux::exit(9);
        }
    }

    match call_query(ep, 200) {
        Ok(m) if m.as_bytes() == b"DENY" => ux::print("[persona-svc-probe] store-query-expired-ok\n"),
        _ => {
            ux::print("[persona-svc-probe] FAIL store-query-expired\n");
            ux::exit(10);
        }
    }

    match call_revoke(ep) {
        Ok(m) if m.as_bytes() == b"OK" => ux::print("[persona-svc-probe] grant-revoke-ok\n"),
        _ => {
            ux::print("[persona-svc-probe] FAIL grant-revoke\n");
            ux::exit(11);
        }
    }

    match call_query(ep, 50) {
        Ok(m) if m.as_bytes() == b"DENY" => ux::print("[persona-svc-probe] store-query-revoked-ok\n"),
        _ => {
            ux::print("[persona-svc-probe] FAIL store-query-revoked\n");
            ux::exit(12);
        }
    }

    // Replay ALLOW path after revoke must still DENY (revoked bit persists).
    match call_query(ep, 50) {
        Ok(m) if m.as_bytes() == b"DENY" => ux::print("[persona-svc-probe] replay-allow-denied-ok\n"),
        _ => {
            ux::print("[persona-svc-probe] FAIL replay-allow\n");
            ux::exit(13);
        }
    }

    match call_revoke(ep) {
        Ok(m) if m.as_bytes() == b"E_NONE" => ux::print("[persona-svc-probe] revoke-none-ok\n"),
        _ => {
            ux::print("[persona-svc-probe] FAIL revoke-none\n");
            ux::exit(14);
        }
    }

    match call(ep, OP_RUN_LOOP) {
        Ok(m) if m.as_bytes() == b"E_BADCAP" => ux::print("[persona-svc-probe] neg-badcap-ok\n"),
        _ => {
            ux::print("[persona-svc-probe] FAIL neg-badcap\n");
            ux::exit(15);
        }
    }

    ux::print("[persona-svc-probe] OK\n");
    ux::exit(0);
}
