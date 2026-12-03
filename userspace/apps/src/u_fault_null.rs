#![no_std]
#![no_main]

//! Faulting EL0 test: NULL pointer dereference (must trap & terminate process cleanly).

use core::ptr::read_volatile;
use libveltrix as ux;

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(_arg0: u64, _arg1: u64) -> ! {
    ux::print("[user:fault_null] attempting null dereference...\n");
    let v = unsafe { read_volatile(core::ptr::null::<u64>()) };
    ux::print("[user:fault_null] BREACH v=");
    ux::print_u64(v);
    ux::print("\n");
    ux::exit(99)
}
