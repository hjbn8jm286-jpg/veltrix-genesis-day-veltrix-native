#![no_std]
#![no_main]

//! Security hardening helper peer (`"veltrix.secpeer"`):
//! Tests ReplyCap double-use rejection (`E_BADCAP`) and multi-caller crash cleanup (`E_PIPE`).

use libveltrix::*;

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let ep = ep_create();
    if ep < 0 || svc_register("veltrix.secpeer", ep as u32) != E_OK {
        print("[sec:peer] FAIL register\n");
        exit(1);
    }
    let ep_cap = ep as u32;
    print("[sec:peer] online\n");

    loop {
        let mut req = IpcMsg::empty();
        let rcap = ipc_recv(ep_cap, &mut req);
        if rcap < 0 {
            exit(2);
        }
        match req.tag {
            1 => {
                // Reply once (OK), then attempt 2nd reply on SAME reply_cap -> MUST return E_BADCAP!
                let rep = IpcMsg::from_bytes(0, b"ONCE");
                let r1 = ipc_reply(rcap as u32, &rep);
                let r2 = ipc_reply(rcap as u32, &rep);
                if r1 == E_OK && r2 == E_BADCAP {
                    print("[sec:peer] PASS reply_cap_double_use_rejected\n");
                } else {
                    print("[sec:peer] FAIL reply_cap_double_use r1=");
                    print_i64(r1);
                    print(" r2=");
                    print_i64(r2);
                    print("\n");
                }
            }
            2 => {
                // Intentionally crash without replying -> blocked caller MUST get E_PIPE!
                print("[sec:peer] crashing mid-call\n");
                unsafe {
                    core::ptr::write_volatile(0usize as *mut u64, 1);
                }
            }
            _ => {
                let rep = IpcMsg::from_bytes(0, b"OK");
                let _ = ipc_reply(rcap as u32, &rep);
            }
        }
    }
}
