#![no_std]
#![no_main]

//! Malicious EL0 test: execute privileged EL1 register instruction (must trap & terminate process).

use core::arch::asm;
use libveltrix as ux;

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(_arg0: u64, _arg1: u64) -> ! {
    ux::print("[user:fault_priv] attempting privileged mrs sctlr_el1...\n");
    let val: u64;
    unsafe {
        asm!("mrs {0}, sctlr_el1", out(reg) val, options(nostack));
    }
    ux::print("[user:fault_priv] BREACH val=");
    ux::print_hex(val);
    ux::print("\n");
    ux::exit(99)
}
