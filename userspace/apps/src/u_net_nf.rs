#![no_std]
#![no_main]

//! Network Foundation checks that run inside one EL0 process:
//! CSPRNG, UDP datagram sizes up to the real 1472-byte limit, stale handles,
//! TCP loopback, per-process socket quota, and dead-pid reclaim.

use libveltrix::*;

static mut BUF: [u8; 1600] = [0; 1600];

fn fail(step: &str, code: i64) -> ! {
    print("[net:nf] FAIL ");
    print(step);
    print(" code=");
    print_i64(code);
    print("\n");
    exit(1);
}

fn fill(len: usize) {
    unsafe {
        for i in 0..len {
            BUF[i] = (i as u8).wrapping_mul(17).wrapping_add(3);
        }
    }
}

fn buf_ptr() -> *mut u8 {
    unsafe { BUF.as_mut_ptr() }
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let Some(ep) = wait_for_service("veltrix.net", 2000) else {
        fail("lookup", E_NOTFOUND);
    };

    let mut a = [0u8; 8];
    let mut b = [0u8; 8];
    if getrandom(&mut a) != 8 || getrandom(&mut b) != 8 {
        fail("rng", E_NOTFOUND);
    }
    if a == [0; 8] || a == b {
        fail("rng_distinct", E_IO);
    }
    print("[net:nf] PASS rng\n");

    let caps = match net_caps(ep) {
        Ok(c) => c,
        Err(e) => fail("caps", e),
    };
    if caps.udp_max_dgram != 1472 || caps.tcp_mss != 1440 {
        fail("caps_mtu", caps.udp_max_dgram as i64);
    }
    print("[net:nf] PASS caps\n");

    let shm = shm_create(4096);
    if shm <= 0 {
        fail("shm_create", shm);
    }
    let shm = shm as u32;
    let va = shm_map(shm, 0, SHM_MAP_READ | SHM_MAP_WRITE);
    if va <= 0 {
        fail("shm_map", va);
    }
    let va = va as usize;

    let sock = match net_sock_create(ep, NET_PROTO_UDP) {
        Ok(h) => h,
        Err(e) => fail("udp_create", e),
    };
    if let Err(e) = net_sock_bind(ep, sock, [0, 0, 0, 0], 7201) {
        fail("udp_bind", e);
    }
    for len in [128usize, 512, 1024, 1472] {
        fill(len);
        unsafe {
            core::ptr::copy_nonoverlapping(buf_ptr(), va as *mut u8, len);
        }
        match net_udp_send_shm(ep, sock, [127, 0, 0, 1], 7201, shm, 0, len as u32) {
            Ok(n) if n == len as u32 => {}
            Ok(n) => fail("udp_send_len", n as i64),
            Err(e) => fail("udp_send", e),
        }
        unsafe {
            core::ptr::write_bytes(va as *mut u8, 0, len);
        }
        match net_udp_recv_shm(ep, sock, shm, 0, len as u32, 1000) {
            Ok((ip, port, n, orig)) if ip == [127, 0, 0, 1] && port == 7201 && n == len as u32 && orig == len as u32 => {}
            Ok((_, _, n, _)) => fail("udp_recv_len", n as i64),
            Err(e) => fail("udp_recv", e),
        }
        let mut ok = true;
        unsafe {
            for i in 0..len {
                if *((va as *const u8).add(i)) != (i as u8).wrapping_mul(17).wrapping_add(3) {
                    ok = false;
                    break;
                }
            }
        }
        if !ok {
            fail("udp_bytes", len as i64);
        }
    }
    match net_udp_send_shm(ep, sock, [127, 0, 0, 1], 7201, shm, 0, 1473) {
        Err(E_OVERFLOW) => {}
        Ok(n) => fail("udp_over_mtu", n as i64),
        Err(e) => fail("udp_over_mtu", e),
    }
    print("[net:nf] PASS udp_mtu\n");

    if net_sock_close(ep, sock) != E_OK {
        fail("udp_close", E_IO);
    }
    match net_sock_bind(ep, sock, [0, 0, 0, 0], 7202) {
        Err(E_BADCAP) => {}
        Ok(_) => fail("stale_handle", E_OK),
        Err(e) => fail("stale_handle", e),
    }
    print("[net:nf] PASS stale_handle\n");

    let listener = match net_sock_create(ep, NET_PROTO_TCP) {
        Ok(h) => h,
        Err(e) => fail("tcp_listen_create", e),
    };
    if let Err(e) = net_sock_bind(ep, listener, [0, 0, 0, 0], 7301) {
        fail("tcp_bind", e);
    }
    if net_tcp_listen(ep, listener, 1) != E_OK {
        fail("tcp_listen", E_IO);
    }
    let client = match net_sock_create(ep, NET_PROTO_TCP) {
        Ok(h) => h,
        Err(e) => fail("tcp_conn_create", e),
    };
    if net_tcp_connect(ep, client, [127, 0, 0, 1], 7301, 2000) != E_OK {
        fail("tcp_connect", E_IO);
    }
    let (accepted, ip, port) = match net_tcp_accept(ep, listener, 2000) {
        Ok(v) => v,
        Err(e) => fail("tcp_accept", e),
    };
    if ip != [127, 0, 0, 1] || port == 0 {
        fail("tcp_peer", port as i64);
    }
    let msg = b"tcp-loop-ok";
    unsafe {
        core::ptr::copy_nonoverlapping(msg.as_ptr(), va as *mut u8, msg.len());
    }
    match net_tcp_send_shm(ep, client, shm, 0, msg.len() as u32, 1000) {
        Ok(n) if n == msg.len() as u32 => {}
        Ok(n) => fail("tcp_send", n as i64),
        Err(e) => fail("tcp_send", e),
    }
    unsafe {
        core::ptr::write_bytes(va as *mut u8, 0, msg.len());
    }
    match net_tcp_recv_shm(ep, accepted, shm, 0, 64, 1000) {
        Ok(n) if n == msg.len() as u32 => {}
        Ok(n) => fail("tcp_recv", n as i64),
        Err(e) => fail("tcp_recv", e),
    }
    let mut got = [0u8; 11];
    unsafe {
        core::ptr::copy_nonoverlapping(va as *const u8, got.as_mut_ptr(), 11);
    }
    if &got != msg {
        fail("tcp_bytes", E_IO);
    }
    let _ = net_sock_close(ep, client);
    let _ = net_sock_close(ep, accepted);
    let _ = net_sock_close(ep, listener);
    if net_tcp_listen(ep, listener, 1) != E_BADCAP {
        fail("tcp_stale_handle", E_IO);
    }
    print("[net:nf] PASS tcp_loopback\n");

    let mut handles = [0u64; 4];
    for i in 0..4 {
        match net_sock_create(ep, NET_PROTO_UDP) {
            Ok(h) => handles[i] = h,
            Err(e) => fail("quota_create", e),
        }
    }
    match net_sock_create(ep, NET_PROTO_UDP) {
        Err(E_NOSPC) => {}
        Ok(_) => fail("quota", E_OK),
        Err(e) => fail("quota", e),
    }
    for h in handles {
        let _ = net_sock_close(ep, h);
    }
    print("[net:nf] PASS quota\n");

    match net_daemon_stats(ep) {
        Ok(st) if st.dead_pid_reclaims >= 2 && st.active_waiters == 0 => {}
        Ok(st) => fail("reclaim", st.dead_pid_reclaims as i64),
        Err(e) => fail("reclaim", e),
    }
    print("[net:nf] PASS reclaim\n");
    match net_nic_reset(ep) {
        Ok((_, link)) if link == 1 => print("[net:nf] PASS nic_reset\n"),
        Ok((_, link)) => fail("nic_reset", link as i64),
        Err(e) => fail("nic_reset", e),
    }
    if let Err(e) = net_ping_ip(ep, [10, 0, 2, 2], 77) {
        fail("nic_reset_ping", e);
    }
    let rsock = match net_sock_create(ep, NET_PROTO_UDP) {
        Ok(h) => h,
        Err(e) => fail("reset_udp_create", e),
    };
    if let Err(e) = net_sock_bind(ep, rsock, [0, 0, 0, 0], 7205) {
        fail("reset_udp_bind", e);
    }
    let rmsg = b"after-nic-reset";
    unsafe {
        core::ptr::copy_nonoverlapping(rmsg.as_ptr(), va as *mut u8, rmsg.len());
    }
    match net_udp_send_shm(ep, rsock, [127, 0, 0, 1], 7205, shm, 0, rmsg.len() as u32) {
        Ok(n) if n == rmsg.len() as u32 => {}
        Ok(n) => fail("reset_udp_send", n as i64),
        Err(e) => fail("reset_udp_send", e),
    }
    match net_udp_recv_shm(ep, rsock, shm, 0, 64, 1000) {
        Ok((_, _, n, _)) if n == rmsg.len() as u32 => {}
        Ok((_, _, n, _)) => fail("reset_udp_recv", n as i64),
        Err(e) => fail("reset_udp_recv", e),
    }
    let _ = net_sock_close(ep, rsock);
    print("[net:nf] PASS nic_reset_recovery\n");

    let _ = shm_unmap(va);
    let _ = cap_close(shm);
    print("[net:nf] PASS\n");
    exit(0);
}
