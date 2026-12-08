#![no_std]
#![no_main]

//! Probe for minimal `veltrix.hub` (abi_rev=2 + CATALOG + task-queue honesty).

use libveltrix as ux;

const OP_PING: u64 = 1;
const OP_AUTHORITY: u64 = 2;
const OP_CATALOG: u64 = 3;
const OP_STAT: u64 = 10;
/// Host-MCP task ops — Native hub must NOT implement these (no second governance).
const OP_TASK_CANCEL: u64 = 20;
const OP_TASK_RESUME: u64 = 21;
const ABI_REV: u8 = 2;

fn call(ep: u32, tag: u64) -> Result<ux::IpcMsg, i64> {
    let req = ux::IpcMsg::from_bytes(tag, &[]);
    let mut rep = ux::IpcMsg::empty();
    let rc = ux::ipc_call(ep, &req, &mut rep);
    if rc < 0 {
        Err(rc)
    } else {
        Ok(rep)
    }
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(_arg0: u64, _arg1: u64) -> ! {
    let Some(ep) = ux::wait_for_service("veltrix.hub", 5000) else {
        ux::print("[hub-svc-probe] FAIL lookup\n");
        ux::exit(1);
    };

    match call(ep, OP_PING) {
        Ok(m) => {
            let b = m.as_bytes();
            if b.len() < 5 || &b[..4] != b"VHUB" || b[4] != ABI_REV {
                ux::print("[hub-svc-probe] FAIL ping-body\n");
                ux::exit(2);
            }
            ux::print("[hub-svc-probe] ping-ok\n");
        }
        Err(_) => {
            ux::print("[hub-svc-probe] FAIL ping\n");
            ux::exit(2);
        }
    }

    match call(ep, OP_STAT) {
        Ok(m) if m.as_bytes() == b"online" => ux::print("[hub-svc-probe] stat-ok\n"),
        _ => {
            ux::print("[hub-svc-probe] FAIL stat\n");
            ux::exit(3);
        }
    }

    match call(ep, OP_AUTHORITY) {
        Ok(m) if m.as_bytes() == b"host-mcp" => {
            ux::print("[hub-svc-probe] authority-ok host-mcp\n")
        }
        _ => {
            ux::print("[hub-svc-probe] FAIL authority\n");
            ux::exit(4);
        }
    }

    match call(ep, OP_CATALOG) {
        Ok(m) if m.as_bytes() == b"prisma=4,persona=5,hub=2" => {
            ux::print("[hub-svc-probe] catalog-ok\n")
        }
        _ => {
            ux::print("[hub-svc-probe] FAIL catalog\n");
            ux::exit(5);
        }
    }

    match call(ep, 99) {
        Ok(m) if m.as_bytes() == b"E_NOSYS" => ux::print("[hub-svc-probe] neg-nosys-ok\n"),
        _ => {
            ux::print("[hub-svc-probe] FAIL neg-nosys\n");
            ux::exit(6);
        }
    }

    // Honesty: Native hub does not own the task queue — cancel/resume stay on Host MCP.
    match call(ep, OP_TASK_CANCEL) {
        Ok(m) if m.as_bytes() == b"E_NOSYS" => {
            ux::print("[hub-svc-probe] task-cancel-nosys-ok\n")
        }
        _ => {
            ux::print("[hub-svc-probe] FAIL task-cancel-owned\n");
            ux::exit(7);
        }
    }
    match call(ep, OP_TASK_RESUME) {
        Ok(m) if m.as_bytes() == b"E_NOSYS" => {
            ux::print("[hub-svc-probe] task-resume-nosys-ok\n")
        }
        _ => {
            ux::print("[hub-svc-probe] FAIL task-resume-owned\n");
            ux::exit(8);
        }
    }

    ux::print("[hub-svc-probe] OK\n");
    ux::exit(0);
}
