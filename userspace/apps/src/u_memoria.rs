#![no_std]
#![no_main]

//! Runtime anonymous memory checks. The fixed heap stays small.

use core::ptr::read_volatile;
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
    if anon_map(0) >= 0 || anon_map(33 * 1024 * 1024) >= 0 {
        print("[memoria] fail length\n");
        return false;
    }
    if anon_unmap(0x1000_0000, 100) >= 0 || anon_unmap(0x1000_0000, usize::MAX & !4095) >= 0 {
        print("[memoria] fail overflow\n");
        return false;
    }
    if !roundtrip(4096) {
        print("[memoria] fail 4k\n");
        return false;
    }
    if !zeroed_and_rewritten() {
        print("[memoria] fail zero\n");
        return false;
    }
    if !disjoint_maps() {
        print("[memoria] fail overlap\n");
        return false;
    }
    if !partial_unmap() {
        print("[memoria] fail partial\n");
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
    for _ in 0..64 {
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

fn zeroed_and_rewritten() -> bool {
    let first = anon_map(4096);
    if first <= 0 {
        return false;
    }
    let addr = first as usize;
    let b0 = unsafe { read_volatile(addr as *const u8) };
    let b1 = unsafe { read_volatile((addr + 4095) as *const u8) };
    if b0 != 0 || b1 != 0 {
        print("[memoria] fresh va=");
        print_u64(addr as u64);
        print(" b0=");
        print_u64(b0 as u64);
        print(" b1=");
        print_u64(b1 as u64);
        print("\n");
        return false;
    }
    unsafe {
        *(addr as *mut u8) = 0xA5;
    }
    if anon_unmap(addr, 4096) < 0 {
        return false;
    }
    let second = anon_map(4096);
    if second <= 0 {
        return false;
    }
    let again = second as usize;
    let c0 = unsafe { read_volatile(again as *const u8) };
    let c1 = unsafe { read_volatile((again + 4095) as *const u8) };
    if c0 != 0 || c1 != 0 {
        print("[memoria] reuse va=");
        print_u64(again as u64);
        print(" b0=");
        print_u64(c0 as u64);
        print(" b1=");
        print_u64(c1 as u64);
        print("\n");
        let _ = anon_unmap(again, 4096);
        return false;
    }
    anon_unmap(again, 4096) >= 0
}

fn disjoint_maps() -> bool {
    let a = anon_map(1024 * 1024);
    let b = anon_map(1024 * 1024);
    if a <= 0 || b <= 0 {
        return false;
    }
    let aa = a as usize;
    let bb = b as usize;
    let overlap = aa < bb + 1024 * 1024 && bb < aa + 1024 * 1024;
    let released = anon_unmap(aa, 1024 * 1024) >= 0 && anon_unmap(bb, 1024 * 1024) >= 0;
    !overlap && released
}

fn partial_unmap() -> bool {
    let va = anon_map(8192);
    if va <= 0 {
        return false;
    }
    let addr = va as usize;
    if anon_unmap(addr, 4096) < 0 {
        return false;
    }
    if anon_unmap(addr, 4096) >= 0 {
        return false;
    }
    anon_unmap(addr + 4096, 4096) >= 0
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
