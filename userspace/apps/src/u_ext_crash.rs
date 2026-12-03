#![no_std]
#![no_main]

//! Foundation F04 — External ELF64 crash target (`/bin/u_ext_crash`) used to verify
//! `v_init` controlled restart and bounded `MAX_RESTARTS` cap without kernel harm.

use libveltrix::*;

#[no_mangle]
pub extern "C" fn _start() -> ! {
    print("[ext:crash] intentional fault pid=");
    print_u64(getpid() as u64);
    print("\n");
    unsafe {
        let p = 0x0usize as *mut u64;
        core::ptr::write_volatile(p, 0xDEAD_C0DE);
    }
    exit(0)
}
