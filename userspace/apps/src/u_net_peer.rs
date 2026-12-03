#![no_std]
#![no_main]

//! Multi-client concurrent peer: serves UDP port 7401 and multi-segment V-SHM TCP
//! port 7402 while a separate slow ping client is pending in `svc_net`.

use libveltrix::*;

fn fail(step: &str, code: i64) -> ! {
    print("[net:peer] FAIL ");
    print(step);
    print(" code=");
    print_i64(code);
    print("\n");
    exit(1);
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let Some(ep) = wait_for_service("veltrix.net", 2000) else {
        fail("lookup", E_NOTFOUND);
    };
    let shm = shm_create(8192);
    if shm <= 0 {
        fail("shm", shm);
    }
    let shm = shm as u32;
    let va = shm_map(shm, 0, SHM_MAP_READ | SHM_MAP_WRITE);
    if va <= 0 {
        fail("map", va);
    }
    let va = va as usize;

    let usock = match net_sock_create(ep, NET_PROTO_UDP) {
        Ok(h) => h,
        Err(e) => fail("udp_create", e),
    };
    if let Err(e) = net_sock_bind(ep, usock, [0, 0, 0, 0], 7401) {
        fail("udp_bind", e);
    }
    let lsock = match net_sock_create(ep, NET_PROTO_TCP) {
        Ok(h) => h,
        Err(e) => fail("tcp_create", e),
    };
    if let Err(e) = net_sock_bind(ep, lsock, [0, 0, 0, 0], 7402) {
        fail("tcp_bind", e);
    }
    if net_tcp_listen(ep, lsock, 2) != E_OK {
        fail("tcp_listen", E_IO);
    }
    print("[net:peer] READY\n");

    let (src_ip, src_port, n, _) = match net_udp_recv_shm(ep, usock, shm, 0, 256, 4000) {
        Ok(v) => v,
        Err(e) => fail("udp_recv", e),
    };
    let pfx = b"echo:";
    let n = (n as usize).min(200);
    let mut reply = [0u8; 256];
    reply[..pfx.len()].copy_from_slice(pfx);
    unsafe {
        core::ptr::copy_nonoverlapping(va as *const u8, reply[pfx.len()..].as_mut_ptr(), n);
        core::ptr::copy_nonoverlapping(reply.as_ptr(), va as *mut u8, pfx.len() + n);
    }
    if let Err(e) = net_udp_send_shm(ep, usock, src_ip, src_port, shm, 0, (pfx.len() + n) as u32) {
        fail("udp_send", e);
    }

    let (conn, _, _) = match net_tcp_accept(ep, lsock, 4000) {
        Ok(v) => v,
        Err(e) => fail("tcp_accept", e),
    };
    // Receive 2048B (>1440 MSS) V-SHM payload across multiple TCP segments and echo back
    let mut got = 0usize;
    while got < 2048 {
        let rn = match net_tcp_recv_shm(ep, conn, shm, got as u32, (2048 - got) as u32, 3000) {
            Ok(v) if v > 0 => v as usize,
            Ok(_) => fail("tcp_eof", E_IO),
            Err(e) => fail("tcp_recv", e),
        };
        got += rn;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(va as *const u8, (va + 4096) as *mut u8, 2048);
        for i in 0..2048 {
            *((va + 4096 + i) as *mut u8) ^= 0x55;
        }
    }
    let mut sent = 0usize;
    while sent < 2048 {
        match net_tcp_send_shm(ep, conn, shm, (4096 + sent) as u32, (2048 - sent) as u32, 2000) {
            Ok(s) if s > 0 => sent += s as usize,
            Ok(_) | Err(E_AGAIN) => sleep_ms(2),
            Err(e) => fail("tcp_send", e),
        }
    }
    // Wait briefly for client EOF so peer doesn't close before client reads reply.
    let _ = net_tcp_recv_shm(ep, conn, shm, 0, 64, 1500);

    let _ = net_sock_close(ep, conn);
    let _ = net_sock_close(ep, lsock);
    let _ = net_sock_close(ep, usock);
    let _ = shm_unmap(va);
    let _ = cap_close(shm);
    print("[net:peer] PASS\n");
    exit(0);
}
