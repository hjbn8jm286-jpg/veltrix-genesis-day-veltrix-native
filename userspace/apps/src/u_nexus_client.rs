#![no_std]
#![no_main]

//! Nexus 0.0.4 — Real EL0 Client verifying:
//! 1. Service discovery ("veltrix.kv", "veltrix.echo", "veltrix.faulty")
//! 2. Capability enforcement on discovered caps (SEND-only; RECV & escalation denied)
//! 3. IPC capability transfer (passing attenuated capability over native IPC)
//! 4. Real synchronous IPC calls to userspace system services
//! 5. Service crash isolation: faulty service crashes mid-call -> client receives E_PIPE
//!    and other system services + kernel continue serving normally!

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
    ux::print("[user:nexus_client] start pid=");
    ux::print_u64(ux::getpid() as u64);
    ux::print("\n");

    // 1. Discover userspace system services
    let kv_h = wait_lookup("veltrix.kv");
    let echo_h = wait_lookup("veltrix.echo");
    let faulty_h = wait_lookup("veltrix.faulty");
    if kv_h <= 0 || echo_h <= 0 || faulty_h <= 0 {
        ux::print("[user:nexus_client] FAIL discovery\n");
        ux::exit(-1);
    }
    let kv = kv_h as u32;
    let echo = echo_h as u32;
    let faulty = faulty_h as u32;

    // 2. Verify discovered cap is strictly SEND-only (cannot RECV or amplify rights!)
    let mut dummy = ux::IpcMsg::empty();
    let recv_denied = ux::ipc_recv(kv, &mut dummy);
    let esc_denied = ux::cap_derive(kv, ux::RIGHT_SEND | ux::RIGHT_RECV);
    if recv_denied != ux::E_PERM || esc_denied != ux::E_PERM {
        ux::print("[user:nexus_client] FAIL cap_attenuation\n");
        ux::exit(-2);
    }

    // 3. Test real IPC capability transfer over native kernel IPC endpoint
    let my_ep = ux::ep_create();
    if my_ep <= 0 {
        ux::exit(-3);
    }
    let my_ep = my_ep as u32;
    let attenuated = ux::cap_derive(my_ep, ux::RIGHT_SEND | ux::RIGHT_GRANT);
    if attenuated <= 0 {
        ux::exit(-3);
    }
    let mut tmsg = ux::IpcMsg::from_bytes(99, b"cap-xfer");
    tmsg.cap = attenuated as u32;
    if ux::ipc_send(my_ep, &tmsg) != ux::E_OK {
        ux::exit(-3);
    }
    let mut rmsg = ux::IpcMsg::empty();
    if ux::ipc_recv(my_ep, &mut rmsg) != 0 || rmsg.cap == ux::CAP_NONE || rmsg.as_bytes() != b"cap-xfer" {
        ux::print("[user:nexus_client] FAIL cap_xfer\n");
        ux::exit(-3);
    }
    // Transferred cap has RIGHT_SEND (works for send) and NOT RIGHT_RECV (E_PERM on recv)
    let xfer_cap = rmsg.cap;
    if ux::ipc_recv(xfer_cap, &mut dummy) != ux::E_PERM {
        ux::print("[user:nexus_client] FAIL cap_xfer_rights\n");
        ux::exit(-3);
    }
    let _ = ux::cap_close(xfer_cap);
    let _ = ux::cap_close(attenuated as u32);
    let _ = ux::cap_close(my_ep);

    // 4. Real IPC calls to "veltrix.kv"
    let mut rep = ux::IpcMsg::empty();
    let req_ping = ux::IpcMsg::from_bytes(1, b"");
    if ux::ipc_call(kv, &req_ping, &mut rep) != ux::E_OK || rep.as_bytes() != b"KV_PONG" {
        ux::print("[user:nexus_client] FAIL kv_ping\n");
        ux::exit(-4);
    }
    let req_put = ux::IpcMsg::from_bytes(2, b"os=veltrix-0.0.4");
    if ux::ipc_call(kv, &req_put, &mut rep) != ux::E_OK || rep.as_bytes() != b"OK" {
        ux::print("[user:nexus_client] FAIL kv_put\n");
        ux::exit(-4);
    }
    let req_get = ux::IpcMsg::from_bytes(3, b"os");
    if ux::ipc_call(kv, &req_get, &mut rep) != ux::E_OK || rep.as_bytes() != b"veltrix-0.0.4" {
        ux::print("[user:nexus_client] FAIL kv_get\n");
        ux::exit(-4);
    }

    // 5. Real IPC call to "veltrix.echo"
    let req_echo = ux::IpcMsg::from_bytes(1, b"native-ipc");
    if ux::ipc_call(echo, &req_echo, &mut rep) != ux::E_OK || rep.as_bytes() != b"echo:native-ipc" {
        ux::print("[user:nexus_client] FAIL echo\n");
        ux::exit(-5);
    }

    // 6. Call "veltrix.faulty" normal request -> ALIVE
    let req_fping = ux::IpcMsg::from_bytes(1, b"");
    if ux::ipc_call(faulty, &req_fping, &mut rep) != ux::E_OK || rep.as_bytes() != b"FAULTY_ALIVE" {
        ux::print("[user:nexus_client] FAIL faulty_ping\n");
        ux::exit(-6);
    }

    // 7. Trigger crash inside "veltrix.faulty" mid-call -> MUST unblock cleanly with E_PIPE!
    let req_crash = ux::IpcMsg::from_bytes(2, b"crash");
    let crash_rc = ux::ipc_call(faulty, &req_crash, &mut rep);
    if crash_rc != ux::E_PIPE {
        ux::print("[user:nexus_client] FAIL expected E_PIPE got=");
        ux::print_i64(crash_rc);
        ux::print("\n");
        ux::exit(-7);
    }
    // Stale dead service must be automatically unregistered
    if ux::svc_lookup("veltrix.faulty") != ux::E_NOTFOUND {
        ux::print("[user:nexus_client] FAIL stale_service_still_present\n");
        ux::exit(-7);
    }

    // 8. Post-crash continuity: kv and echo MUST still operate cleanly!
    if ux::ipc_call(kv, &req_get, &mut rep) != ux::E_OK || rep.as_bytes() != b"veltrix-0.0.4" {
        ux::print("[user:nexus_client] FAIL kv_post_crash\n");
        ux::exit(-8);
    }
    let req_echo2 = ux::IpcMsg::from_bytes(2, b"still-alive");
    if ux::ipc_call(echo, &req_echo2, &mut rep) != ux::E_OK || rep.as_bytes() != b"echo:still-alive" {
        ux::print("[user:nexus_client] FAIL echo_post_crash\n");
        ux::exit(-8);
    }

    ux::print("[user:nexus_client] ALL_PASS\n");
    ux::exit(0)
}
