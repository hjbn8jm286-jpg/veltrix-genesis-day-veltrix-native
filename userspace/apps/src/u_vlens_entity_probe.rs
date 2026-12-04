#![no_std]
#![no_main]

//! VOS-only Entity IPC probe. Must print PASS and exit 0 inside QEMU.
use libveltrix as ux;
use vlens_vos_entity_protocol as proto;

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(_arg0: u64, _arg1: u64) -> ! {
    let Some(endpoint) = ux::wait_for_service("veltrix.vlens.entity", 3000) else {
        ux::print("[vlens-entity-probe] FAIL service missing\n");
        ux::exit(1);
    };

    // HELLO
    let req = ux::IpcMsg::from_bytes(proto::TAG, &proto::encode_request(1, proto::OP_HELLO, 0, 0, 0));
    let mut rep = ux::IpcMsg::empty();
    if ux::ipc_call(endpoint, &req, &mut rep) != ux::E_OK || rep.tag != proto::TAG || rep.len != proto::SIZE as u32 {
        ux::exit(2);
    }
    let (_f, st) = match proto::parse_reply(&rep.data) { Ok(v) => v, Err(_) => ux::exit(3) };
    if st != proto::OK { ux::exit(4); }

    // CAPS
    let req = ux::IpcMsg::from_bytes(proto::TAG, &proto::encode_request(2, proto::OP_CAPS, 0, 0, 0));
    let mut rep = ux::IpcMsg::empty();
    if ux::ipc_call(endpoint, &req, &mut rep) != ux::E_OK { ux::exit(5); }
    let (frame, st) = match proto::parse_reply(&rep.data) { Ok(v) => v, Err(_) => ux::exit(6) };
    if st != proto::OK || frame.arg0 != proto::CAPABILITIES { ux::exit(7); }

    // ENTITY_REGISTER bound to kernel sender_pid
    let req = ux::IpcMsg::from_bytes(proto::TAG, &proto::encode_request(3, proto::OP_ENTITY_REGISTER, 0xE117, 0, 0));
    let mut rep = ux::IpcMsg::empty();
    if ux::ipc_call(endpoint, &req, &mut rep) != ux::E_OK { ux::exit(8); }
    let (_f, st) = match proto::parse_reply(&rep.data) { Ok(v) => v, Err(_) => ux::exit(9) };
    if st != proto::OK { ux::exit(10); }

    // UNIMPLEMENTED must fail closed
    for (id, op) in [(4u64, proto::OP_VOICE_OPEN), (5, proto::OP_FED_RELAY), (6, proto::OP_ADMIN_BIND), (7, proto::OP_NATIVE_DEV)] {
        let req = ux::IpcMsg::from_bytes(proto::TAG, &proto::encode_request(id, op, 0, 0, 0));
        let mut rep = ux::IpcMsg::empty();
        if ux::ipc_call(endpoint, &req, &mut rep) != ux::E_OK { ux::exit(11); }
        let (_f, st) = match proto::parse_reply(&rep.data) { Ok(v) => v, Err(_) => ux::exit(12) };
        if st != proto::UNSUPPORTED { ux::exit(13); }
    }

    // STOP denied
    let req = ux::IpcMsg::from_bytes(proto::TAG, &proto::encode_request(8, proto::OP_STOP, 0, 0, 0));
    let mut rep = ux::IpcMsg::empty();
    if ux::ipc_call(endpoint, &req, &mut rep) != ux::E_OK { ux::exit(14); }
    let (_f, st) = match proto::parse_reply(&rep.data) { Ok(v) => v, Err(_) => ux::exit(15) };
    if st != proto::DENIED { ux::exit(16); }

    let _ = ux::cap_close(endpoint);
    ux::print("[vlens-entity-probe] PASS hello/caps/register/unimplemented-fail-closed/stop-denied\n");
    ux::exit(0)
}
