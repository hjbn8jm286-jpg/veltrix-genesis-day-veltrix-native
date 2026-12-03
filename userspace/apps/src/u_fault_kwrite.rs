#![no_std]
#![no_main]

//! Malicious EL0 test: attempt direct MMIO write to PL011 UART (must trap & terminate process).

use core::ptr::write_volatile;
use libveltrix as ux;

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(_arg0: u64, _arg1: u64) -> ! {
    ux::print("[user:fault_kwrite] attempting illegal MMIO write...\n");
    unsafe {
        write_volatile(0x0900_0000usize as *mut u32, b'!' as u32);
    }
    // Must NEVER reach here!
    ux::print("[user:fault_kwrite] BREACH\n");
    ux::exit(99)
}
