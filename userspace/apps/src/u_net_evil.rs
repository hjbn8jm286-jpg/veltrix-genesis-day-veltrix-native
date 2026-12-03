#![no_std]
#![no_main]

//! A second EL0 process must not bind a taken port or close another process's socket.

use libveltrix::*;

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let Some(ep) = wait_for_service("veltrix.net", 2000) else {
        print("[net:evil] FAIL lookup\n");
        exit(1);
    };
    let Ok(sock) = net_sock_create(ep, NET_PROTO_UDP) else {
        print("[net:evil] FAIL create\n");
        exit(1);
    };
    match net_sock_bind(ep, sock, [0, 0, 0, 0], 7100) {
        Err(E_BUSY) => {}
        Ok(p) => {
            print("[net:evil] FAIL bind stole port ");
            print_u64(p as u64);
            print("\n");
            exit(1);
        }
        Err(e) => {
            print("[net:evil] FAIL bind code=");
            print_i64(e);
            print("\n");
            exit(1);
        }
    }
    for gen in 1u64..8 {
        let forged = (gen << 8) | 0;
        let rc = net_sock_close(ep, forged);
        if rc == E_OK {
            print("[net:evil] FAIL closed foreign socket\n");
            exit(1);
        }
        if rc != E_PERM && rc != E_BADCAP {
            print("[net:evil] FAIL close code=");
            print_i64(rc);
            print("\n");
            exit(1);
        }
    }
    let _ = net_sock_close(ep, sock);
    print("[net:evil] PASS cross_pid\n");
    exit(0);
}
