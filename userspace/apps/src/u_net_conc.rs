#![no_std]
#![no_main]

//! Concurrent client running in parallel with `u_net_blk` (which waits 1500ms on an
//! unreachable ARP/ping) and `u_net_peer`. Must finish ICMP + UDP + 2048B TCP V-SHM in <1000ms.

use libveltrix::*;

fn fail(step: &str, code: i64) -> ! {
    print("[net:conc] FAIL ");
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
    let t0 = uptime_ms();

    if let Err(e) = net_ping_ip(ep, [10, 0, 2, 2], 55) {
        fail("ping_gw", e);
    }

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
    if let Err(e) = net_sock_bind(ep, usock, [0, 0, 0, 0], 0) {
        fail("udp_bind", e);
    }
    let umsg = b"conc-udp-ok";
    unsafe {
        core::ptr::copy_nonoverlapping(umsg.as_ptr(), va as *mut u8, umsg.len());
    }
    if let Err(e) = net_udp_send_shm(ep, usock, [127, 0, 0, 1], 7401, shm, 0, umsg.len() as u32) {
        fail("udp_send", e);
    }
    let un = match net_udp_recv_shm(ep, usock, shm, 0, 256, 2000) {
        Ok((_, port, n, _)) if port == 7401 => n as usize,
        Ok((_, port, _, _)) => fail("udp_port", port as i64),
        Err(e) => fail("udp_recv", e),
    };
    let mut ubuf = [0u8; 32];
    if un != 16 {
        fail("udp_len", un as i64);
    }
    unsafe {
        core::ptr::copy_nonoverlapping(va as *const u8, ubuf.as_mut_ptr(), 16);
    }
    if &ubuf[..16] != b"echo:conc-udp-ok" {
        fail("udp_bytes", E_IO);
    }
    let _ = net_sock_close(ep, usock);

    let tsock = match net_sock_create(ep, NET_PROTO_TCP) {
        Ok(h) => h,
        Err(e) => fail("tcp_create", e),
    };
    if net_tcp_connect(ep, tsock, [127, 0, 0, 1], 7402, 2000) != E_OK {
        fail("tcp_connect", E_IO);
    }
    unsafe {
        for i in 0..2048usize {
            *((va + i) as *mut u8) = (i.wrapping_mul(13).wrapping_add(7)) as u8;
        }
    }
    let mut sent = 0usize;
    while sent < 2048 {
        match net_tcp_send_shm(ep, tsock, shm, sent as u32, (2048 - sent) as u32, 2000) {
            Ok(n) if n > 0 => sent += n as usize,
            Ok(_) | Err(E_AGAIN) => sleep_ms(2),
            Err(e) => fail("tcp_send", e),
        }
    }
    let mut recvd = 0usize;
    while recvd < 2048 {
        match net_tcp_recv_shm(ep, tsock, shm, (4096 + recvd) as u32, (2048 - recvd) as u32, 2000) {
            Ok(n) if n > 0 => recvd += n as usize,
            Ok(_) => fail("tcp_eof", E_IO),
            Err(e) => fail("tcp_recv", e),
        }
    }
    unsafe {
        for i in 0..2048usize {
            let want = ((i.wrapping_mul(13).wrapping_add(7)) as u8) ^ 0x55;
            let got = *((va + 4096 + i) as *const u8);
            if got != want {
                fail("tcp_bytes", i as i64);
            }
        }
    }
    let _ = net_sock_close(ep, tsock);
    let _ = shm_unmap(va);
    let _ = cap_close(shm);

    let elapsed = uptime_ms().saturating_sub(t0);
    if elapsed >= 1000 {
        fail("blocked_by_slow_peer", elapsed as i64);
    }
    print("[net:conc] PASS concurrent_nonblocking elapsed_ms=");
    print_u64(elapsed);
    print("\n");
    exit(0);
}
