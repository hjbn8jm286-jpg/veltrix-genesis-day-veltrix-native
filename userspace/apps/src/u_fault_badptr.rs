#![no_std]
#![no_main]

//! Confused-deputy EL0 test: pass kernel RAM pointer to SYS_WRITE (kernel must return E_FAULT).

use libveltrix as ux;

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(kernel_addr: u64, _arg1: u64) -> ! {
    let target = if kernel_addr != 0 {
        kernel_addr as usize
    } else {
        0x4000_0000usize
    };
    let r1 = ux::write_raw(target, 16);
    let r2 = ux::write_raw(0x0900_0000usize, 4);
    let r3 = ux::write_raw(0usize, 8);
    if r1 == ux::E_FAULT && r2 == ux::E_FAULT && r3 == ux::E_FAULT {
        ux::print("[user:fault_badptr] PASS syscall rejected kernel/mmio/null ptrs\n");
        ux::exit(0)
    } else {
        ux::print("[user:fault_badptr] FAIL r1=");
        ux::print_i64(r1);
        ux::print(" r2=");
        ux::print_i64(r2);
        ux::print(" r3=");
        ux::print_i64(r3);
        ux::print("\n");
        ux::exit(1)
    }
}
