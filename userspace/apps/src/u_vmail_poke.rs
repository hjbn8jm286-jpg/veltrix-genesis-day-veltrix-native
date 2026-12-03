#![no_std]
#![no_main]

//! Delivers one synthetic UDP datagram to the port svc_vmail is receiving on.
//! Uses svc_net directly so the single-threaded vmail daemon can stay inside recv.

use libveltrix::*;

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let Some(net) = wait_for_service("veltrix.net", 2000) else {
        print("[vmail:poke] FAIL lookup\n");
        exit(1);
    };
    let Ok(sock) = net_sock_create(net, NET_PROTO_UDP) else {
        print("[vmail:poke] FAIL sock\n");
        exit(1);
    };
    if net_sock_bind(net, sock, [0, 0, 0, 0], 0).is_err() {
        print("[vmail:poke] FAIL bind\n");
        exit(1);
    }
    let shm = shm_create(4096);
    if shm <= 0 {
        print("[vmail:poke] FAIL shm\n");
        exit(1);
    }
    let cap = shm as u32;
    let va = shm_map(cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
    if va <= 0 {
        print("[vmail:poke] FAIL map\n");
        exit(1);
    }
    let msg = b"VMSYNTH1poke";
    unsafe { core::ptr::copy_nonoverlapping(msg.as_ptr(), va as *mut u8, msg.len()); }
    let _ = shm_unmap(va as usize);
    if net_udp_send_shm(net, sock, [127, 0, 0, 1], 7611, cap, 0, msg.len() as u32).is_err() {
        print("[vmail:poke] FAIL send\n");
        exit(1);
    }
    let _ = net_sock_close(net, sock);
    let _ = cap_close(cap);
    print("[vmail:poke] PASS\n");
    exit(0);
}
