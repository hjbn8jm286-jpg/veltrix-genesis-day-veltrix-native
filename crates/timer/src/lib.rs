#![no_std]

//! ARM Generic Timer (virtual timer).

use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};
use veltrix_uart;

pub static TICKS: AtomicU64 = AtomicU64::new(0);
pub static IRQ_FIRES: AtomicU64 = AtomicU64::new(0);

static mut PERIOD_TICKS: u64 = 0;
static mut FREQ_HZ: u64 = 0;

pub fn freq_hz() -> u64 {
    unsafe { FREQ_HZ }
}

pub fn ticks() -> u64 {
    TICKS.load(Ordering::Relaxed)
}

pub fn irq_fires() -> u64 {
    IRQ_FIRES.load(Ordering::Relaxed)
}

/// Monotonic nanoseconds since timer init (overflow-free for >584 years via sec+rem split).
pub fn monotonic_ns() -> u64 {
    let f = freq_hz();
    if f == 0 {
        return 0;
    }
    let cnt = read_cntvct();
    let sec = cnt / f;
    let rem = cnt % f;
    sec.saturating_mul(1_000_000_000)
        .saturating_add(rem.saturating_mul(1_000_000_000) / f)
}

pub fn uptime_ms() -> u64 {
    monotonic_ns() / 1_000_000
}

fn read_cntfrq() -> u64 {
    let v: u64;
    unsafe {
        asm!("mrs {0}, cntfrq_el0", out(reg) v, options(nostack, preserves_flags));
    }
    v
}

fn read_cntvct() -> u64 {
    let v: u64;
    unsafe {
        asm!("mrs {0}, cntvct_el0", out(reg) v, options(nostack, preserves_flags));
    }
    v
}

unsafe fn write_cntv_tval(v: u64) {
    asm!("msr cntv_tval_el0, {0}", in(reg) v, options(nostack, preserves_flags));
}

unsafe fn write_cntv_ctl(v: u64) {
    asm!("msr cntv_ctl_el0, {0}", in(reg) v, options(nostack, preserves_flags));
}

fn read_cntv_ctl() -> u64 {
    let v: u64;
    unsafe {
        asm!("mrs {0}, cntv_ctl_el0", out(reg) v, options(nostack, preserves_flags));
    }
    v
}

/// CNTV_CTL: bit0 ENABLE, bit1 IMASK, bit2 ISTATUS.
pub fn ctl() -> u64 {
    read_cntv_ctl()
}

pub fn istatus() -> bool {
    read_cntv_ctl() & (1 << 2) != 0
}

/// Initialize virtual timer to fire `hz` times per second.
pub unsafe fn init(hz: u64) {
    let freq = read_cntfrq();
    FREQ_HZ = if freq == 0 { 62_500_000 } else { freq };
    PERIOD_TICKS = FREQ_HZ / hz.max(1);
    if PERIOD_TICKS == 0 {
        PERIOD_TICKS = FREQ_HZ / 100;
    }
    // Disable, program, enable (IMASK clear).
    write_cntv_ctl(0);
    write_cntv_tval(PERIOD_TICKS);
    write_cntv_ctl(1); // ENABLE=1, IMASK=0
    asm!("isb", options(nostack, preserves_flags));
    veltrix_uart::print("[timer] CNTFRQ=");
    print_u64(FREQ_HZ);
    veltrix_uart::print(" hz period=");
    print_u64(PERIOD_TICKS);
    veltrix_uart::print("\r\n");
}

/// Re-arm after IRQs unmasked (clears stale ISTATUS).
pub unsafe fn rearm() {
    write_cntv_ctl(0);
    write_cntv_tval(PERIOD_TICKS);
    write_cntv_ctl(1);
    asm!("isb", options(nostack, preserves_flags));
}

/// IRQ bottom-half for PPI 27.
pub fn on_interrupt() {
    IRQ_FIRES.fetch_add(1, Ordering::Relaxed);
    TICKS.fetch_add(1, Ordering::Relaxed);
    unsafe {
        write_cntv_tval(PERIOD_TICKS);
        write_cntv_ctl(1);
        asm!("isb", options(nostack, preserves_flags));
    }
}

/// Hook for future scheduler (Pulse: stub).
pub trait SchedulerTick {
    fn on_tick(&mut self, tick: u64);
}

pub struct NullScheduler;
impl SchedulerTick for NullScheduler {
    fn on_tick(&mut self, _tick: u64) {}
}

fn print_u64(v: u64) {
    if v == 0 {
        veltrix_uart::print("0");
        return;
    }
    let mut buf = [0u8; 20];
    let mut n = v;
    let mut i = 20;
    while n > 0 {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    if let Ok(s) = core::str::from_utf8(&buf[i..]) {
        veltrix_uart::print(s);
    }
}
