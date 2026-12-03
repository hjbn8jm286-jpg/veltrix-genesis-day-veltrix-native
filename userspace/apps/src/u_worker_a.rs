#![no_std]
#![no_main]

use core::ptr::{addr_of, addr_of_mut, read_volatile, write_volatile};
use libveltrix as ux;

#[used]
#[link_section = ".data"]
static mut PRIVATE_SLOT: u64 = 0x1111_2222_3333_4444;

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(_arg0: u64, _arg1: u64) -> ! {
    let pid = ux::getpid();
    let tid = ux::gettid();
    let slot_va = addr_of!(PRIVATE_SLOT) as usize as u64;

    unsafe {
        write_volatile(addr_of_mut!(PRIVATE_SLOT), 0x1111_2222_3333_4444);
    }

    ux::print("[user:worker_a] start pid=");
    ux::print_u64(pid as u64);
    ux::print(" tid=");
    ux::print_u64(tid as u64);
    ux::print(" va=");
    ux::print_hex(slot_va);
    ux::print("\n");

    // Pure CPU busy-loop across ~60ms WITHOUT calling yield — proves EL0 timer preemption!
    let t0 = ux::uptime_ms();
    let mut iters = 0u64;
    let mut milestones = 0u64;
    while ux::uptime_ms().saturating_sub(t0) < 60 {
        iters = iters.wrapping_add(1);
        if iters % 1_500_000 == 0 && milestones < 3 {
            milestones += 1;
            ux::print("[user:worker_a] spin step=");
            ux::print_u64(milestones);
            ux::print("\n");
        }
        core::hint::spin_loop();
    }

    // Verify address space isolation: PRIVATE_SLOT at same VA must still hold A's magic!
    let val = unsafe { read_volatile(addr_of!(PRIVATE_SLOT)) };
    if val != 0x1111_2222_3333_4444 {
        ux::print("[user:worker_a] FAIL_ISOLATION got=");
        ux::print_hex(val);
        ux::print("\n");
        ux::exit(-1);
    }

    // Test EL0 SYS_SLEEP_MS
    let s0 = ux::uptime_ms();
    ux::sleep_ms(40);
    let s1 = ux::uptime_ms();
    let slept = s1.saturating_sub(s0);

    let val2 = unsafe { read_volatile(addr_of!(PRIVATE_SLOT)) };
    if val2 != 0x1111_2222_3333_4444 || slept < 25 {
        ux::print("[user:worker_a] FAIL_SLEEP slept=");
        ux::print_u64(slept);
        ux::print("\n");
        ux::exit(-2);
    }

    ux::print("[user:worker_a] PASS iters=");
    ux::print_u64(iters);
    ux::print(" slept_ms=");
    ux::print_u64(slept);
    ux::print(" slot=");
    ux::print_hex(val2);
    ux::print("\n");
    ux::exit(42)
}
