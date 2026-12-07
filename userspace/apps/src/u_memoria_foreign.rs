#![no_std]
#![no_main]

//! Read the anonymous window without mapping it. Another process's pages must not be visible.

use core::ptr::read_volatile;
use libveltrix as ux;

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start() -> ! {
    ux::print("[memoria] foreign-read\n");
    let p = 0x1000_0000 as *const u8;
    let v = unsafe { read_volatile(p) };
    ux::print("[memoria] BREACH foreign v=");
    ux::print_u64(v as u64);
    ux::print("\n");
    ux::exit(99);
}
