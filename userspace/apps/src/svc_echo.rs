#![no_std]
#![no_main]

//! Nexus 0.0.4 — Real EL0 Userspace Echo System Service ("veltrix.echo").

use libveltrix as ux;

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(_arg0: u64, _arg1: u64) -> ! {
    let ep = ux::ep_create();
    if ep <= 0 {
        ux::exit(-1);
    }
    let ep_cap = ep as u32;
    if ux::svc_register("veltrix.echo", ep_cap) != ux::E_OK {
        ux::exit(-2);
    }
    ux::print("[svc:echo] online pid=");
    ux::print_u64(ux::getpid() as u64);
    ux::print("\n");

    let mut req = ux::IpcMsg::empty();
    loop {
        let r = ux::ipc_recv(ep_cap, &mut req);
        if r < 0 {
            ux::exit(0);
        }
        let reply_cap = r as u32;
        if reply_cap == 0 {
            continue;
        }
        let mut out = [0u8; 48];
        let prefix = b"echo:";
        out[..5].copy_from_slice(prefix);
        let src = req.as_bytes();
        let copy_len = src.len().min(43);
        out[5..5 + copy_len].copy_from_slice(&src[..copy_len]);
        let reply = ux::IpcMsg::from_bytes(req.tag, &out[..5 + copy_len]);
        let _ = ux::ipc_reply(reply_cap, &reply);
    }
}
