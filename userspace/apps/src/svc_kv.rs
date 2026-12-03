#![no_std]
#![no_main]

//! Nexus 0.0.4 — Real EL0 Userspace Key-Value System Service ("veltrix.kv").
//! Protocol:
//!   tag=1 (PING) -> reply "KV_PONG"
//!   tag=2 (PUT)  -> payload "key=val" -> stores in private EL0 memory, replies "OK"
//!   tag=3 (GET)  -> payload "key" -> replies stored val or "NOT_FOUND"

use libveltrix as ux;

const OP_PING: u64 = 1;
const OP_PUT: u64 = 2;
const OP_GET: u64 = 3;

#[derive(Clone, Copy)]
struct Entry {
    used: bool,
    klen: usize,
    vlen: usize,
    key: [u8; 16],
    val: [u8; 32],
}

impl Entry {
    const fn empty() -> Self {
        Self {
            used: false,
            klen: 0,
            vlen: 0,
            key: [0; 16],
            val: [0; 32],
        }
    }
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(_arg0: u64, _arg1: u64) -> ! {
    let ep = ux::ep_create();
    if ep <= 0 {
        ux::print("[svc:kv] FAIL ep_create\n");
        ux::exit(-1);
    }
    let ep_cap = ep as u32;
    let reg = ux::svc_register("veltrix.kv", ep_cap);
    if reg != ux::E_OK {
        ux::print("[svc:kv] FAIL svc_register rc=");
        ux::print_i64(reg);
        ux::print("\n");
        ux::exit(-2);
    }
    ux::print("[svc:kv] online pid=");
    ux::print_u64(ux::getpid() as u64);
    ux::print("\n");

    let mut store = [Entry::empty(); 8];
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
            OP_PING => ux::IpcMsg::from_bytes(OP_PING, b"KV_PONG"),
            OP_PUT => {
                let bytes = req.as_bytes();
                let mut eq = None;
                for i in 0..bytes.len() {
                    if bytes[i] == b'=' {
                        eq = Some(i);
                        break;
                    }
                }
                if let Some(pos) = eq {
                    let k = &bytes[..pos];
                    let v = &bytes[pos + 1..];
                    if !k.is_empty() && k.len() <= 16 && v.len() <= 32 {
                        let mut slot = None;
                        for i in 0..store.len() {
                            if store[i].used && store[i].klen == k.len() && &store[i].key[..k.len()] == k {
                                slot = Some(i);
                                break;
                            }
                        }
                        if slot.is_none() {
                            for i in 0..store.len() {
                                if !store[i].used {
                                    slot = Some(i);
                                    break;
                                }
                            }
                        }
                        if let Some(idx) = slot {
                            store[idx].used = true;
                            store[idx].klen = k.len();
                            store[idx].vlen = v.len();
                            store[idx].key[..k.len()].copy_from_slice(k);
                            store[idx].val[..v.len()].copy_from_slice(v);
                            ux::IpcMsg::from_bytes(OP_PUT, b"OK")
                        } else {
                            ux::IpcMsg::from_bytes(OP_PUT, b"FULL")
                        }
                    } else {
                        ux::IpcMsg::from_bytes(OP_PUT, b"BAD_KV")
                    }
                } else {
                    ux::IpcMsg::from_bytes(OP_PUT, b"BAD_FMT")
                }
            }
            OP_GET => {
                let k = req.as_bytes();
                let mut found = None;
                for i in 0..store.len() {
                    if store[i].used && store[i].klen == k.len() && &store[i].key[..k.len()] == k {
                        found = Some(i);
                        break;
                    }
                }
                if let Some(idx) = found {
                    ux::IpcMsg::from_bytes(OP_GET, &store[idx].val[..store[idx].vlen])
                } else {
                    ux::IpcMsg::from_bytes(OP_GET, b"NOT_FOUND")
                }
            }
            _ => ux::IpcMsg::from_bytes(0, b"UNKNOWN"),
        };
        let _ = ux::ipc_reply(reply_cap, &reply);
    }
}
