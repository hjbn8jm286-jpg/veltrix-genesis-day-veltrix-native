#![no_std]
#![no_main]

//! Malicious EL0 test: attempt to overwrite read-only .text page (W^X enforcement test).

use core::ptr::write_volatile;
use libveltrix as ux;

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(_arg0: u64, _arg1: u64) -> ! {
    ux::print("[user:fault_wx] attempting write to RO .text...\n");
    unsafe {
        write_volatile(0x0040_0000usize as *mut u32, 0xd503_201f);
    }
    ux::print("[user:fault_wx] BREACH\n");
    ux::exit(99)
}
