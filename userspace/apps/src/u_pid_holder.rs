#![no_std]
#![no_main]

//! Uses a domain-create grant once, then exits so the pid can be reused.

use libveltrix::*;

fn put_u32(dst: &mut [u8], value: u32) -> usize {
    let mut tmp = [0u8; 10];
    let mut n = value;
    let mut i = 0;
    if n == 0 {
        dst[0] = b'0';
        return 1;
    }
    while n > 0 && i < tmp.len() {
        tmp[i] = b'0' + (n % 10) as u8;
        i += 1;
        n /= 10;
    }
    for j in 0..i {
        dst[j] = tmp[i - 1 - j];
    }
    i
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start() -> ! {
    let Some(fed_ep) = wait_for_service(FED_SVC_NAME, 3000) else {
        print("[pid] HOLDER_FAIL no federation\n");
        exit(1);
    };
    let pid = getpid();
    let mut name = [0u8; 16];
    name[0] = b'h';
    let nlen = 1 + put_u32(&mut name[1..], pid);
    let name = &name[..nlen];
    let mut req = [0u8; 96];
    req[..nlen].copy_from_slice(name);
    let tail = b"|public|temporary|1|-|held-secret";
    req[nlen..nlen + tail.len()].copy_from_slice(tail);
    let req = &req[..nlen + tail.len()];
    let mut resp = [0u8; 80];
    for _ in 0..50 {
        match fed_call_shm(fed_ep, FED_OP_DOMAIN_CREATE, req, &mut resp) {
            Ok(_) => {
                print("[pid] HOLDER_OK pid=");
                print_u64(pid as u64);
                print("\n");
                exit(0);
            }
            Err(E_PERM) => sleep_ms(30),
            Err(_) => {
                print("[pid] HOLDER_FAIL create\n");
                exit(2);
            }
        }
    }
    print("[pid] HOLDER_FAIL timed out\n");
    exit(3);
}
