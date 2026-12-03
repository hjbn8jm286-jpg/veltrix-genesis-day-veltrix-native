#![no_std]
#![no_main]

//! Holds UDP port 7100 so a second process can prove the port and the handle are not shared.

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
    print("[net:hold] PASS bound\n");
    sleep_ms(20_000);
    let _ = net_sock_close(ep, sock);
    exit(0);
}
