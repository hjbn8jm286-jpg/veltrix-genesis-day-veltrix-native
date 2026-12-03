#![no_std]
#![no_main]

//! Nexus 0.0.4 — Faulty EL0 Userspace Service ("veltrix.faulty") to verify fault isolation.
//! tag=1 -> replies "FAULTY_ALIVE"
//! tag=2 -> deliberately crashes with NULL dereference while holding a pending client reply!
//! tag=3 -> deliberately attempts kernel memory write while holding a pending client reply!

use core::ptr::{read_volatile, write_volatile};
use libveltrix as ux;

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(_arg0: u64, _arg1: u64) -> ! {
    let ep = ux::ep_create();
    if ep <= 0 {
        ux::exit(-1);
    }
    let ep_cap = ep as u32;
    if ux::svc_register("veltrix.faulty", ep_cap) != ux::E_OK {
        ux::exit(-2);
    }
    ux::print("[svc:faulty] online pid=");
    ux::print_u64(ux::getpid() as u64);
    ux::print("\n");

    let mut req = ux::IpcMsg::empty();
    loop {
        let r = ux::ipc_recv(ep_cap, &mut req);
        if r < 0 {
            ux::exit(0);
        }
        let reply_cap = r as u32;
        match req.tag {
            1 => {
                let rep = ux::IpcMsg::from_bytes(1, b"FAULTY_ALIVE");
                let _ = ux::ipc_reply(reply_cap, &rep);
            }
            2 => {
                ux::print("[svc:faulty] simulating service NULL crash mid-request...\n");
                let _ = unsafe { read_volatile(core::ptr::null::<u64>()) };
                ux::exit(99);
            }
            3 => {
                ux::print("[svc:faulty] simulating illegal kernel write mid-request...\n");
                unsafe {
                    write_volatile(0x4000_0000usize as *mut u64, 0xbad);
                }
                ux::exit(99);
            }
            _ => {
                let rep = ux::IpcMsg::from_bytes(0, b"ERR");
                let _ = ux::ipc_reply(reply_cap, &rep);
            }
        }
    }
}
