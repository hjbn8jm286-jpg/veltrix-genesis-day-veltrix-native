#![no_std]
#![no_main]

//! Listens for the experimental TCP synthetic frame sent by svc_vmail.
//! Runs as its own process so svc_vmail is not blocked inside the listener.

use libveltrix::*;

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let Some(net) = wait_for_service("veltrix.net", 2000) else {
        print("[vmail:tl] FAIL lookup\n");
        exit(1);
    };
    let Ok(listener) = net_sock_create(net, NET_PROTO_TCP) else {
        print("[vmail:tl] FAIL sock\n");
        exit(1);
    };
    if net_sock_bind(net, listener, [0, 0, 0, 0], 7622).is_err() || net_tcp_listen(net, listener, 1) != E_OK {
        print("[vmail:tl] FAIL listen\n");
        exit(1);
    }
    print("[vmail:tl] PASS listening\n");
    let Ok((child, _, _)) = net_tcp_accept(net, listener, 8000) else {
        print("[vmail:tl] FAIL accept\n");
        exit(1);
    };
    let shm = shm_create(4096);
    if shm <= 0 {
        print("[vmail:tl] FAIL shm\n");
        exit(1);
    }
    match net_tcp_recv_shm(net, child, shm as u32, 0, 64, 2000) {
        Ok(14) => print("[vmail:tl] PASS tcp_recv\n"),
        Ok(n) => {
            print("[vmail:tl] FAIL len ");
            print_u64(n as u64);
            print("\n");
            exit(1);
        }
        Err(_) => {
            print("[vmail:tl] FAIL recv\n");
            exit(1);
        }
    }
    let _ = net_sock_close(net, child);
    let _ = net_sock_close(net, listener);
    let _ = cap_close(shm as u32);
    exit(0);
}
