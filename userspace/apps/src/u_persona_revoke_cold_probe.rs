#![no_std]
#![no_main]

//! Cold-boot probe: after GRANT_REVOKE persisted to disk, QUERY must remain DENY.

use libveltrix as ux;

const OP_PING: u64 = 1;
const OP_GRANT_QUERY: u64 = 6;
const ABI_REV: u8 = 5;
const GRANT_PATH: &[u8] = b"/data/persona-grants.bin";
const GRANT_OFF: usize = 128;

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
    unsafe {
        let p = va as *mut u8;
        core::ptr::write_bytes(p, 0, 4096);
        core::ptr::copy_nonoverlapping(b"PERS".as_ptr(), p, 4);
        *p.add(4) = ABI_REV;
        let len = (GRANT_PATH.len() as u16).to_le_bytes();
        *p.add(6) = len[0];
        *p.add(7) = len[1];
        core::ptr::copy_nonoverlapping(GRANT_PATH.as_ptr(), p.add(8), GRANT_PATH.len());
        let q = p.add(GRANT_OFF);
        *q.add(0) = 0x11;
        *q.add(16) = 0x22;
        *q.add(32) = 3;
        *q.add(33) = 7;
        let nowb = now.to_le_bytes();
        core::ptr::copy_nonoverlapping(nowb.as_ptr(), q.add(34), 8);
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

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(_arg0: u64, _arg1: u64) -> ! {
    let Some(ep) = ux::wait_for_service("veltrix.persona", 5000) else {
        ux::print("[persona-revoke-cold] FAIL lookup\n");
        ux::exit(1);
    };

    let req = ux::IpcMsg::from_bytes(OP_PING, &[]);
    let mut rep = ux::IpcMsg::empty();
    if ux::ipc_call(ep, &req, &mut rep) < 0 {
        ux::print("[persona-revoke-cold] FAIL ping\n");
        ux::exit(2);
    }
    let b = rep.as_bytes();
    if b.len() < 8 || &b[..7] != b"PERSONA" || b[7] != ABI_REV {
        ux::print("[persona-revoke-cold] FAIL ping-body\n");
        ux::exit(2);
    }

    match call_query(ep, 50) {
        Ok(m) if m.as_bytes() == b"DENY" => ux::print("[persona-revoke-cold] cold-deny-ok\n"),
        _ => {
            ux::print("[persona-revoke-cold] FAIL cold-deny\n");
            ux::exit(3);
        }
    }

    ux::print("[persona-revoke-cold] OK\n");
    ux::exit(0);
}
