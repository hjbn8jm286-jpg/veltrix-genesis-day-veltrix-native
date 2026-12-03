#![no_std]
#![no_main]

//! Blocks inside svc_vmail's experimental UDP recv until a synthetic datagram arrives.

use libveltrix::*;

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let Some(vm) = wait_for_service("veltrix.vmail", 2000) else {
        print("[vmail:rx] FAIL lookup\n");
        exit(1);
    };
    let shm = shm_create(4096);
    if shm <= 0 {
        print("[vmail:rx] FAIL shm\n");
        exit(1);
    }
    let mut req = IpcMsg::empty();
    req.tag = VMAIL_OP_NET_SYNTH_RECV;
    req.cap = shm as u32;
    req.data[0] = VMAIL_TRANSPORT_EXP_UDP;
    req.data[1..3].copy_from_slice(&7611u16.to_be_bytes());
    req.data[3..5].copy_from_slice(&8000u16.to_le_bytes());
    req.len = 5;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vm, &req, &mut rep);
    if rc < 0 || rep.tag != 0 {
        print("[vmail:rx] FAIL recv\n");
        exit(1);
    }
    print("[vmail:rx] PASS synth_recv\n");
    let _ = cap_close(shm as u32);
    exit(0);
}
