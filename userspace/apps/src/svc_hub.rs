#![no_std]
#![no_main]

//! CONVERGENTIA — Minimal Native VHub surface (`veltrix.hub`).
//!
//! Not a second task authority. Host MCP remains the temporary authority path;
//! this service only exposes discovery/health + an honest authority pointer so
//! guests do not invent a parallel Hub.
//!
//! IPC tags (abi_rev=2):
//!   1  PING       -> "VHUB" + abi_rev
//!   2  AUTHORITY  -> "host-mcp"
//!   3  CATALOG    -> compact Convergentia service ABI directory (static)
//!  10  STAT       -> "online"

use libveltrix as ux;

const OP_PING: u64 = 1;
const OP_AUTHORITY: u64 = 2;
const OP_CATALOG: u64 = 3;
const OP_STAT: u64 = 10;
const ABI_REV: u8 = 2;
const SVC_NAME: &str = "veltrix.hub";

/// Static directory — not a live probe of other services (honest cache).
/// Format: prisma=<abi>,persona=<abi>,hub=<abi>
const CATALOG: &[u8] = b"prisma=4,persona=5,hub=2";

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(_arg0: u64, _arg1: u64) -> ! {
    let ep = ux::ep_create();
    if ep <= 0 {
        ux::print("[svc:hub] FAIL ep_create\n");
        ux::exit(-1);
    }
    let ep_cap = ep as u32;
    if ux::svc_register(SVC_NAME, ep_cap) != ux::E_OK {
        ux::print("[svc:hub] FAIL svc_register\n");
        ux::exit(-2);
    }
    ux::print("[svc:hub] online abi=");
    ux::print_u64(ABI_REV as u64);
    ux::print(" authority=host-mcp pid=");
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
        let reply = match req.tag {
            OP_PING => {
                let mut buf = [0u8; 5];
                buf[..4].copy_from_slice(b"VHUB");
                buf[4] = ABI_REV;
                ux::IpcMsg::from_bytes(OP_PING, &buf)
            }
            OP_AUTHORITY => ux::IpcMsg::from_bytes(OP_AUTHORITY, b"host-mcp"),
            OP_CATALOG => ux::IpcMsg::from_bytes(OP_CATALOG, CATALOG),
            OP_STAT => ux::IpcMsg::from_bytes(OP_STAT, b"online"),
            _ => ux::IpcMsg::from_bytes(req.tag, b"E_NOSYS"),
        };
        if req.cap != ux::CAP_NONE {
            let _ = ux::cap_close(req.cap);
        }
        let _ = ux::ipc_reply(reply_cap, &reply);
    }
}
