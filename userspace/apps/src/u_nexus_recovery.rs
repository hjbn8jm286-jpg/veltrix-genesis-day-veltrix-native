#![no_std]
#![no_main]

//! Nexus 0.0.4 — Verifies service restart/recovery after crash + kernel-write service fault isolation.

use libveltrix as ux;

fn wait_lookup(name: &str) -> i64 {
    for _ in 0..50 {
        let h = ux::svc_lookup(name);
        if h > 0 {
            return h;
        }
        ux::sleep_ms(10);
    }
    ux::E_NOTFOUND
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(_arg0: u64, _arg1: u64) -> ! {
    let faulty_h = wait_lookup("veltrix.faulty");
    let kv_h = wait_lookup("veltrix.kv");
    if faulty_h <= 0 || kv_h <= 0 {
        ux::print("[user:nexus_recovery] FAIL lookup\n");
        ux::exit(-1);
    }
    let faulty = faulty_h as u32;
    let kv = kv_h as u32;
    let mut rep = ux::IpcMsg::empty();

    // Restarted faulty service answers PING again
    let ping = ux::IpcMsg::from_bytes(1, b"");
    if ux::ipc_call(faulty, &ping, &mut rep) != ux::E_OK || rep.as_bytes() != b"FAULTY_ALIVE" {
        ux::print("[user:nexus_recovery] FAIL ping\n");
        ux::exit(-2);
    }

    // Trigger kernel-write crash (tag=3) inside restarted faulty service -> E_PIPE!
    let kcrash = ux::IpcMsg::from_bytes(3, b"kcrash");
    if ux::ipc_call(faulty, &kcrash, &mut rep) != ux::E_PIPE {
        ux::print("[user:nexus_recovery] FAIL kcrash_epipe\n");
        ux::exit(-3);
    }

    // Verify "veltrix.kv" still retains previously stored state ("os"="veltrix-0.0.4")
    let get = ux::IpcMsg::from_bytes(3, b"os");
    if ux::ipc_call(kv, &get, &mut rep) != ux::E_OK || rep.as_bytes() != b"veltrix-0.0.4" {
        ux::print("[user:nexus_recovery] FAIL kv_state\n");
        ux::exit(-4);
    }

    ux::print("[user:nexus_recovery] ALL_PASS\n");
    ux::exit(0)
}
