#![no_std]
#![no_main]

use core::ptr::{addr_of, addr_of_mut, read_volatile, write_volatile};
use libveltrix as ux;

#[used]
#[link_section = ".data"]
static mut PRIVATE_SLOT: u64 = 0xAAAA_BBBB_CCCC_DDDD;

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(_arg0: u64, _arg1: u64) -> ! {
    let pid = ux::getpid();
    let tid = ux::gettid();
    let slot_va = addr_of!(PRIVATE_SLOT) as usize as u64;

    unsafe {
        write_volatile(addr_of_mut!(PRIVATE_SLOT), 0xAAAA_BBBB_CCCC_DDDD);
    }

    ux::print("[user:worker_b] start pid=");
    ux::print_u64(pid as u64);
    ux::print(" tid=");
    ux::print_u64(tid as u64);
    ux::print(" va=");
    ux::print_hex(slot_va);
    ux::print("\n");

    // Pure CPU busy-loop concurrently with worker_a WITHOUT calling yield!
    let t0 = ux::uptime_ms();
    let mut iters = 0u64;
    let mut milestones = 0u64;
    while ux::uptime_ms().saturating_sub(t0) < 60 {
        iters = iters.wrapping_add(1);
        if iters % 1_500_000 == 0 && milestones < 3 {
            milestones += 1;
            ux::print("[user:worker_b] spin step=");
            ux::print_u64(milestones);
            ux::print("\n");
        }
        core::hint::spin_loop();
    }

    let val = unsafe { read_volatile(addr_of!(PRIVATE_SLOT)) };
    if val != 0xAAAA_BBBB_CCCC_DDDD {
        ux::print("[user:worker_b] FAIL_ISOLATION got=");
        ux::print_hex(val);
        ux::print("\n");
        ux::exit(-1);
    }

    ux::print("[user:worker_b] PASS iters=");
    ux::print_u64(iters);
    ux::print(" slot=");
    ux::print_hex(val);
    ux::print("\n");
    ux::exit(77)
}
