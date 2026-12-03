#![no_std]
#![no_main]

//! Malicious EL0 test: attempt direct read of EL1 kernel RAM (must trap & terminate process).

use core::ptr::read_volatile;
use libveltrix as ux;

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(kernel_addr: u64, _arg1: u64) -> ! {
    let target = if kernel_addr != 0 {
        kernel_addr as usize
    } else {
        0x4000_0000usize
    };
    ux::print("[user:fault_kread] attempting illegal kernel read...\n");
    let leaked = unsafe { read_volatile(target as *const u64) };
    // Must NEVER reach here!
    ux::print("[user:fault_kread] BREACH leaked=");
    ux::print_hex(leaked);
    ux::print("\n");
    ux::exit(99)
}
