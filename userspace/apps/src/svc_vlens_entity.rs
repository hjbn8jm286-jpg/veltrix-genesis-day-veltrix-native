#![no_std]
#![no_main]

//! V-Lens Entity 0.0.3 EL0 service (`veltrix.vlens.entity`).
//!
//! Kernel-populated `req.sender_pid` binds callers. Started by `v_init` slot 4;
//! probe `/bin/u_vlens_entity_probe` asserts hello/caps/register + fail-closed
//! unimplemented ops. Voice/Federation/admin/native-dev remain UNSUPPORTED.

use libveltrix as ux;
use vlens_vos_entity_protocol as proto;

const _: () = assert!(proto::INVALID as i64 == ux::E_INVAL);
const _: () = assert!(proto::DENIED as i64 == ux::E_PERM);
const _: () = assert!(proto::UNSUPPORTED as i64 == ux::E_NOSYS);

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(_arg0: u64, _arg1: u64) -> ! {
    let ep = ux::ep_create();
    if ep < 0 {
        ux::exit(-1);
    }
    let endpoint = ep as u32;
    if ux::svc_register("veltrix.vlens.entity", endpoint) != ux::E_OK {
        let _ = ux::cap_close(endpoint);
        ux::exit(-2);
    }
    let mut state = proto::ServiceState::new();
    loop {
        let mut req = ux::IpcMsg::empty();
        let rc = ux::ipc_recv(endpoint, &mut req);
        if rc < 0 {
            let _ = ux::cap_close(endpoint);
            ux::exit(-3);
        }
        if rc == 0 {
            if req.cap != ux::CAP_NONE {
                let _ = ux::cap_close(req.cap);
            }
            continue;
        }
        let reply_cap = rc as u32;
        let has_cap = req.cap != ux::CAP_NONE;
        if has_cap {
            let _ = ux::cap_close(req.cap);
        }
        let parsed = if req.tag == proto::TAG && req.len == proto::SIZE as u32 && !has_cap {
            proto::parse_request(&req.data)
        } else {
            Err(proto::INVALID)
        };
        let out = match parsed {
            Ok(frame) => {
                let reply_bytes = state.handle(frame, req.sender_pid, ux::uptime_ms());
                ux::IpcMsg::from_bytes(proto::TAG, &reply_bytes)
            }
            Err(_) => ux::IpcMsg::from_bytes(ux::E_INVAL as u64, &[]),
        };
        let _ = ux::ipc_reply(reply_cap, &out);
    }
}
