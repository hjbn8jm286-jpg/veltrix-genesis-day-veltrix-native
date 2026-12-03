#![no_std]
#![no_main]

//! Synthetic V-Mail transport only. Refuses anything that is not VMSYNTH1.
//! TLS and Federation stay E_NOSYS. This is not secure mail.

use libveltrix::*;

fn fail(step: &str, code: i64) -> ! {
    print("[vmail:net] FAIL ");
    print(step);
    print(" code=");
    print_i64(code);
    print("\n");
    exit(1);
}

fn vmail_call(ep: u32, req: &IpcMsg) -> Result<IpcMsg, i64> {
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(ep, req, &mut rep);
    if rc < 0 {
        Err(rc)
    } else if rep.tag != 0 {
        Err(rep.tag as i64)
    } else {
        Ok(rep)
    }
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let Some(vm) = wait_for_service("veltrix.vmail", 2000) else {
        fail("lookup_vmail", E_NOTFOUND);
    };
    let Some(net) = wait_for_service("veltrix.net", 2000) else {
        fail("lookup_net", E_NOTFOUND);
    };
    let mut info = IpcMsg::empty();
    info.tag = VMAIL_OP_NET_INFO;
    let rep = match vmail_call(vm, &info) {
        Ok(r) => r,
        Err(e) => fail("net_info", e),
    };
    if rep.len < 24 {
        fail("net_info_len", rep.len as i64);
    }
    let tls = u32::from_le_bytes([rep.data[12], rep.data[13], rep.data[14], rep.data[15]]);
    let fed = u32::from_le_bytes([rep.data[16], rep.data[17], rep.data[18], rep.data[19]]);
    if tls != 0 || fed != 0 {
        fail("net_info_flags", tls as i64);
    }
    print("[vmail:net] PASS info\n");

    let shm = shm_create(4096);
    if shm <= 0 {
        fail("shm", shm);
    }
    let cap = shm as u32;
    let va = shm_map(cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
    if va <= 0 {
        fail("map", va);
    }
    let payload = b"VMSYNTH1udp-ok";
    unsafe { core::ptr::copy_nonoverlapping(payload.as_ptr(), va as *mut u8, payload.len()); }

    let udp = match net_sock_create(net, NET_PROTO_UDP) {
        Ok(h) => h,
        Err(e) => fail("udp_sock", e),
    };
    if let Err(e) = net_sock_bind(net, udp, [0, 0, 0, 0], 7621) {
        fail("udp_bind", e);
    }
    let mut send = IpcMsg::empty();
    send.tag = VMAIL_OP_NET_SYNTH_SEND;
    send.cap = cap;
    send.data[0] = VMAIL_TRANSPORT_EXP_UDP;
    send.data[1..5].copy_from_slice(&[127, 0, 0, 1]);
    send.data[5..7].copy_from_slice(&7621u16.to_be_bytes());
    send.data[7..11].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    send.len = 11;
    if let Err(e) = vmail_call(vm, &send) {
        fail("udp_synth_send", e);
    }
    let recv_shm = shm_create(4096);
    if recv_shm <= 0 {
        fail("recv_shm", recv_shm);
    }
    match net_udp_recv_shm(net, udp, recv_shm as u32, 0, 64, 2000) {
        Ok((_, port, n, _)) if port != 0 && n == payload.len() as u32 => {}
        Ok((_, _, n, _)) => fail("udp_recv_len", n as i64),
        Err(e) => fail("udp_recv", e),
    }
    let _ = net_sock_close(net, udp);
    print("[vmail:net] PASS udp_synth\n");

    unsafe { core::ptr::copy_nonoverlapping(b"NOTSYNTH!".as_ptr(), va as *mut u8, 9); }
    let mut bad = IpcMsg::empty();
    bad.tag = VMAIL_OP_NET_SYNTH_SEND;
    bad.cap = cap;
    bad.data[0] = VMAIL_TRANSPORT_EXP_UDP;
    bad.data[1..5].copy_from_slice(&[127, 0, 0, 1]);
    bad.data[5..7].copy_from_slice(&9u16.to_be_bytes());
    bad.data[7..11].copy_from_slice(&9u32.to_le_bytes());
    bad.len = 11;
    let mut brep = IpcMsg::empty();
    let brc = ipc_call(vm, &bad, &mut brep);
    if brc < 0 || brep.tag != E_PERM as u64 {
        fail("reject_real", if brc < 0 { brc } else { brep.tag as i64 });
    }
    print("[vmail:net] PASS reject_nonsynth\n");

    let mut nosys = IpcMsg::empty();
    nosys.tag = VMAIL_OP_NET_SYNTH_SEND;
    nosys.data[0] = VMAIL_TRANSPORT_TLS;
    nosys.len = 11;
    let mut nrep = IpcMsg::empty();
    let nrc = ipc_call(vm, &nosys, &mut nrep);
    if nrc < 0 || nrep.tag != E_NOSYS as u64 {
        fail("tls_nosys", if nrc < 0 { nrc } else { nrep.tag as i64 });
    }
    nosys.data[0] = VMAIL_TRANSPORT_FEDERATION;
    let nrc = ipc_call(vm, &nosys, &mut nrep);
    if nrc < 0 || nrep.tag != E_NOSYS as u64 {
        fail("fed_nosys", if nrc < 0 { nrc } else { nrep.tag as i64 });
    }
    print("[vmail:net] PASS nosys\n");

    unsafe { core::ptr::copy_nonoverlapping(b"VMSYNTH1tcp-ok".as_ptr(), va as *mut u8, 14); }
    let mut ts = IpcMsg::empty();
    ts.tag = VMAIL_OP_NET_SYNTH_SEND;
    ts.cap = cap;
    ts.data[0] = VMAIL_TRANSPORT_EXP_TCP;
    ts.data[1..5].copy_from_slice(&[127, 0, 0, 1]);
    ts.data[5..7].copy_from_slice(&7622u16.to_be_bytes());
    ts.data[7..11].copy_from_slice(&14u32.to_le_bytes());
    ts.len = 11;
    if let Err(e) = vmail_call(vm, &ts) {
        fail("tcp_synth_send", e);
    }
    print("[vmail:net] PASS tcp_synth\n");
    let _ = shm_unmap(va as usize);
    let _ = cap_close(cap);
    let _ = cap_close(recv_shm as u32);
    print("[vmail:net] PASS\n");
    exit(0);
}
