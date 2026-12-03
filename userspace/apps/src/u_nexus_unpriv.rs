#![no_std]
#![no_main]

//! Nexus 0.0.4 — Unprivileged EL0 Process testing strict capability enforcement.
//! Spawned WITHOUT ServiceAuthority rights:
//!   - svc_register must fail with E_PERM
//!   - svc_lookup must fail with E_PERM
//!   - cap_derive escalation must fail with E_PERM
//!   - ipc_recv on SEND-only cap must fail with E_PERM
//!   - transferring cap without RIGHT_GRANT must fail with E_PERM

use libveltrix as ux;

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(_arg0: u64, _arg1: u64) -> ! {
    let ep_h = ux::ep_create();
    if ep_h <= 0 {
        ux::exit(-1);
    }
    let ep = ep_h as u32;

    // Must NOT be able to register or look up services without ServiceAuthority capability
    let r_reg = ux::svc_register("veltrix.kv", ep);
    let r_lkp = ux::svc_lookup("veltrix.kv");
    if r_reg != ux::E_PERM || r_lkp != ux::E_PERM {
        ux::print("[user:nexus_unpriv] FAIL svc_auth\n");
        ux::exit(-2);
    }

    // Derive SEND-only cap (no RECV, no GRANT)
    let send_only = ux::cap_derive(ep, ux::RIGHT_SEND);
    if send_only <= 0 {
        ux::exit(-3);
    }
    let send_only = send_only as u32;

    // Cannot recv with SEND-only cap
    let mut msg = ux::IpcMsg::empty();
    if ux::ipc_recv(send_only, &mut msg) != ux::E_PERM {
        ux::print("[user:nexus_unpriv] FAIL recv_on_send_only\n");
        ux::exit(-4);
    }

    // Cannot escalate rights via cap_derive
    if ux::cap_derive(send_only, ux::RIGHT_SEND | ux::RIGHT_RECV) != ux::E_PERM {
        ux::print("[user:nexus_unpriv] FAIL escalate\n");
        ux::exit(-5);
    }

    // Cannot transfer a capability that lacks RIGHT_GRANT
    let mut bad_xfer = ux::IpcMsg::from_bytes(1, b"nope");
    bad_xfer.cap = send_only;
    if ux::ipc_send(ep, &bad_xfer) != ux::E_PERM {
        ux::print("[user:nexus_unpriv] FAIL grant_check\n");
        ux::exit(-6);
    }

    ux::print("[user:nexus_unpriv] ALL_PASS\n");
    ux::exit(0)
}
