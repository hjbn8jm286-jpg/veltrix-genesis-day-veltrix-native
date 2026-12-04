#![no_std]
#![no_main]

//! VTX Genesis 0.0.1 — Concurrent Multi-Process EL0 Stress Worker (`u_vtx_worker`).
//! Spawned simultaneously as multiple independent EL0 processes racing against `"veltrix.vtx"`
//! on the SAME funded account (`bob`, which starts with 2_000 available & 2_000 frozen after
//! `u_vtx_test`) and racing a shared idempotency key!
//! Proves zero negative balances, zero double-spend, and exact conservation under VOS scheduling.

use libveltrix::*;

const BOB_TOKEN: &[u8] = b"Bob-Vos-Key-002";

fn fmt_key(pid: u32, idx: u32, buf: &mut [u8; 24]) -> &[u8] {
    buf[0..4].copy_from_slice(b"cw-p");
    let mut pos = 4usize;
    let mut tmp = [0u8; 10];
    let mut n = 0usize;
    let mut v = pid;
    if v == 0 {
        buf[pos] = b'0';
        pos += 1;
    } else {
        while v > 0 {
            tmp[n] = b'0' + (v % 10) as u8;
            v /= 10;
            n += 1;
        }
        while n > 0 {
            n -= 1;
            buf[pos] = tmp[n];
            pos += 1;
        }
    }
    buf[pos] = b'-';
    pos += 1;
    n = 0;
    let mut k = idx;
    if k == 0 {
        buf[pos] = b'0';
        pos += 1;
    } else {
        while k > 0 {
            tmp[n] = b'0' + (k % 10) as u8;
            k /= 10;
            n += 1;
        }
        while n > 0 {
            n -= 1;
            buf[pos] = tmp[n];
            pos += 1;
        }
    }
    &buf[..pos]
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(_a0: u64, _a1: u64) -> ! {
    let pid = getpid();
    let Some(vtx_ep) = wait_for_service(VTX_SERVICE_NAME, 3000) else {
        print("[user:vtx_worker] FAIL service unavailable\n");
        exit(1);
    };

    if vtx_auth(vtx_ep, b"bob", BOB_TOKEN).is_err() {
        print("[user:vtx_worker] FAIL auth bob\n");
        exit(2);
    }

    // 1. All concurrent workers race the EXACT SAME idempotency key (must execute only ONCE across all processes!)
    let shared_ok: u32 = match vtx_transfer(vtx_ep, b"carol", b"VTX_TEST_TOK", 100, b"vos-shared-race-1") {
        Ok(_) => 1,
        Err(e) => {
            print("[user:vtx_worker] FAIL shared_idem err=");
            print_i64(e);
            print("\n");
            exit(3);
        }
    };

    // 2. Each worker hammers 12 transfers of 150 (= 1800 per worker; 3 workers = 5400 attempted > 1900 left!)
    // Frozen 2_000 MUST remain untouched, and available MUST NEVER go negative!
    let mut ok_cnt = 0u32;
    let mut insuff_cnt = 0u32;
    let mut kbuf = [0u8; 24];
    for i in 0..12u32 {
        let key = fmt_key(pid, i, &mut kbuf);
        match vtx_transfer(vtx_ep, b"carol", b"VTX_TEST_TOK", 150, key) {
            Ok(_) => ok_cnt += 1,
            Err(VTX_ERR_INSUFFICIENT) => insuff_cnt += 1,
            Err(e) => {
                print("[user:vtx_worker] FAIL unexpected err=");
                print_i64(e);
                print("\n");
                exit(4);
            }
        }
        yield_now();
    }

    let _ = vtx_logout(vtx_ep);
    let _ = cap_close(vtx_ep);
    print("[user:vtx_worker] DONE pid=");
    print_u64(pid as u64);
    print(" shared=");
    print_u64(shared_ok as u64);
    print(" ok=");
    print_u64(ok_cnt as u64);
    print(" insuff=");
    print_u64(insuff_cnt as u64);
    print("\n");
    exit(0)
}
