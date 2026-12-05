#![no_std]
#![no_main]

//! Runs under a recycled pid and must not keep the previous process's grant.

use libveltrix::*;

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start() -> ! {
    print("[pid] PID_NOW=");
    print_u64(getpid() as u64);
    print("\n");
    let Some(fed_ep) = wait_for_service(FED_SVC_NAME, 3000) else {
        print("[pid] PID_REUSED_FAIL no federation\n");
        exit(1);
    };
    let mut resp = [0u8; 80];
    match fed_call_shm(
        fed_ep,
        FED_OP_DOMAIN_CREATE,
        b"stolen|public|temporary|1|-|stolen-secret",
        &mut resp,
    ) {
        Ok(_) => {
            print("[pid] PID_REUSED_LEAK\n");
            exit(2);
        }
        Err(_) => {
            print("[pid] PID_REUSED_DENIED\n");
            exit(0);
        }
    }
}
