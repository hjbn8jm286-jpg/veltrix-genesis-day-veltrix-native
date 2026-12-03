#![no_std]
#![no_main]

//! Issues a slow/unreachable ping (ARP miss -> 1500ms timeout) so concurrent
//! EL0 clients can prove `svc_net` never blocks other clients on a pending operation.

use libveltrix::*;

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let Some(ep) = wait_for_service("veltrix.net", 2000) else {
        print("[net:blk] FAIL lookup\n");
        exit(1);
    };
    match net_ping_ip(ep, [10, 9, 0, 250], 42) {
        Err(E_TIMEOUT) => {
            print("[net:blk] PASS timeout_nonblocking\n");
            exit(0);
        }
        Ok(rtt) => {
            print("[net:blk] FAIL unexpected_ok ");
            print_u64(rtt);
            print("\n");
            exit(1);
        }
        Err(e) => {
            print("[net:blk] FAIL code=");
            print_i64(e);
            print("\n");
            exit(1);
        }
    }
}
