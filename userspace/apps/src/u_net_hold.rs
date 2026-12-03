#![no_std]
#![no_main]

//! Holds UDP port 7100 and a pending SHM recv waiter so a second process proves
//! isolation and killing this process tests socket + waiter + SHM reclamation.

use libveltrix::*;

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let Some(ep) = wait_for_service("veltrix.net", 2000) else {
        print("[net:hold] FAIL lookup\n");
        exit(1);
    };
    let Ok(sock) = net_sock_create(ep, NET_PROTO_UDP) else {
        print("[net:hold] FAIL create\n");
        exit(1);
    };
    if net_sock_bind(ep, sock, [0, 0, 0, 0], 7100).is_err() {
        print("[net:hold] FAIL bind\n");
        exit(1);
    }
    let shm = shm_create(4096);
    if shm <= 0 {
        print("[net:hold] FAIL shm\n");
        exit(1);
    }
    print("[net:hold] PASS bound\n");
    // Park an active W_UDP_SHM waiter holding an SHM cap until kernel kills us.
    let _ = net_udp_recv_shm(ep, sock, shm as u32, 0, 128, 10_000);
    let _ = cap_close(shm as u32);
    let _ = net_sock_close(ep, sock);
    exit(0);
}
