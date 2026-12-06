#![no_std]
#![no_main]

//! Runtime anonymous memory checks. The fixed heap stays small.

use libveltrix::*;

#[no_mangle]
pub extern "C" fn _start() -> ! {
    if run() {
        print("[memoria] OK\n");
        exit(0);
    }
    print("[memoria] FAIL\n");
    exit(1);
}

fn run() -> bool {
    if !roundtrip(4096) {
        print("[memoria] fail 4k\n");
        return false;
    }
    if anon_unmap(0x7F0000, 4096) >= 0 {
        print("[memoria] fail stack\n");
        return false;
    }
    if anon_unmap(0x4000_0000, 4096) >= 0 {
        print("[memoria] fail kernel\n");
        return false;
    }
    if !roundtrip(1024 * 1024) {
        print("[memoria] fail 1m\n");
        return false;
    }
    if !roundtrip(19 * 1024 * 1024) {
        print("[memoria] fail 19m\n");
        return false;
    }
    for _ in 0..8 {
        if !roundtrip(4096) {
            print("[memoria] fail repeat\n");
            return false;
        }
    }
    let mut held = [0usize; 40];
    let mut n = 0;
    loop {
        let va = anon_map(1024 * 1024);
        if va < 0 {
            break;
        }
        if n == held.len() {
            if anon_unmap(va as usize, 1024 * 1024) < 0 {
                return false;
            }
            break;
        }
        held[n] = va as usize;
        n += 1;
    }
    if n < 8 {
        print("[memoria] fail quota\n");
        return false;
    }
    let again = anon_unmap(held[0], 1024 * 1024);
    if again < 0 {
        return false;
    }
    if anon_unmap(held[0], 1024 * 1024) >= 0 {
        print("[memoria] fail double\n");
        return false;
    }
    for i in 1..n {
        if anon_unmap(held[i], 1024 * 1024) < 0 {
            print("[memoria] fail release\n");
            return false;
        }
    }
    // Leave one page mapped so process exit has to reclaim it.
    if anon_map(4096) <= 0 {
        return false;
    }
    true
}

fn roundtrip(len: usize) -> bool {
    let va = anon_map(len);
    if va <= 0 {
        return false;
    }
    let addr = va as usize;
    unsafe {
        let first = addr as *mut u8;
        let last = (addr + len - 1) as *mut u8;
        *first = 0xA5;
        *last = 0x5A;
        if *first != 0xA5 || *last != 0x5A {
            return false;
        }
    }
    if anon_unmap(addr, (len + 4095) & !4095) < 0 {
        return false;
    }
    anon_unmap(addr, (len + 4095) & !4095) < 0
}
