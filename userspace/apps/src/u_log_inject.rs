#![no_std]
#![no_main]

//! Confirms svc_log turns C0/DEL/C1 control sequences into '?' and redacts secret markers.

use libveltrix::*;

fn has_sub(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || hay.len() < needle.len() {
        return false;
    }
    for i in 0..=hay.len() - needle.len() {
        if &hay[i..i + needle.len()] == needle {
            return true;
        }
    }
    false
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let Some(ep) = wait_for_service("veltrix.log", 2000) else {
        print("[log:inject] FAIL lookup\n");
        exit(1);
    };
    let raw = b"ok\nINJECT\x1b[2J\x9b";
    let mut req = IpcMsg::empty();
    req.tag = LOG_OP_WRITE;
    req.data[0] = LOG_LEVEL_INFO;
    req.data[1..1 + raw.len()].copy_from_slice(raw);
    req.len = (1 + raw.len()) as u32;
    let mut rep = IpcMsg::empty();
    if ipc_call(ep, &req, &mut rep) != E_OK || rep.tag != 0 {
        print("[log:inject] FAIL write\n");
        exit(1);
    }

    let sec_raw = b"probe password=leakXYZ99 token=tokABC11 ok";
    let mut req2 = IpcMsg::empty();
    req2.tag = LOG_OP_WRITE;
    req2.data[0] = LOG_LEVEL_WARN;
    req2.data[1..1 + sec_raw.len()].copy_from_slice(sec_raw);
    req2.len = (1 + sec_raw.len()) as u32;
    if ipc_call(ep, &req2, &mut rep) != E_OK || rep.tag != 0 {
        print("[log:inject] FAIL write2\n");
        exit(1);
    }

    let shm = shm_create(4096);
    if shm <= 0 {
        print("[log:inject] FAIL shm\n");
        exit(1);
    }
    let cap = shm as u32;
    let mut dump = IpcMsg::empty();
    dump.tag = LOG_OP_DUMP_SHM;
    dump.cap = cap;
    let mut drep = IpcMsg::empty();
    if ipc_call(ep, &dump, &mut drep) != E_OK || drep.tag != 0 || drep.len < 4 {
        print("[log:inject] FAIL dump\n");
        exit(1);
    }
    let n = u32::from_le_bytes([drep.data[0], drep.data[1], drep.data[2], drep.data[3]]) as usize;
    let va = shm_map(cap, 0, SHM_MAP_READ);
    if va <= 0 {
        print("[log:inject] FAIL map\n");
        exit(1);
    }
    let view = unsafe { core::slice::from_raw_parts(va as *const u8, n.min(4096)) };
    let mut ctrl = false;
    for &b in view {
        if b != b'\n' && (b < 0x20 || b >= 0x7f) {
            ctrl = true;
        }
    }
    let saw_ctrl = has_sub(view, b"ok?INJECT?[2J?");
    let saw_redact = has_sub(view, b"password=[REDACTED]");
    let leaked = has_sub(view, b"leakXYZ99") || has_sub(view, b"tokABC11");
    let _ = shm_unmap(va as usize);
    let _ = cap_close(cap);
    if ctrl || !saw_ctrl || !saw_redact || leaked {
        print("[log:inject] FAIL sanitize\n");
        exit(1);
    }
    print("[log:inject] PASS sanitize\n");
    exit(0);
}
