#![no_std]
#![no_main]

//! Map a page, write it, unmap it, then read it. The read must fault.

use core::ptr::{read_volatile, write_volatile};
use libveltrix as ux;

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start() -> ! {
    let va = ux::anon_map(4096);
    if va <= 0 {
        ux::print("[memoria] stale-map-failed\n");
        ux::exit(2);
    }
    let p = va as usize as *mut u8;
    unsafe { write_volatile(p, 0xA5) };
    if ux::anon_unmap(va as usize, 4096) < 0 {
        ux::print("[memoria] stale-unmap-failed\n");
        ux::exit(3);
    }
    ux::print("[memoria] stale-read\n");
    let v = unsafe { read_volatile(p) };
    ux::print("[memoria] BREACH stale v=");
    ux::print_u64(v as u64);
    ux::print("\n");
    ux::exit(99);
}
