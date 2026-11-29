#![no_std]

//! Unified kernel diagnostics (real counters).

use veltrix_exception;
use veltrix_heap;
use veltrix_pmm::PhysAllocator;
use veltrix_timer;
use veltrix_uart;

pub fn report(tag: &str) {
    veltrix_uart::print("[diag] ");
    veltrix_uart::print(tag);
    veltrix_uart::print(" uptime_ms=");
    print_u64(veltrix_timer::uptime_ms());
    veltrix_uart::print(" ticks=");
    print_u64(veltrix_timer::ticks());
    veltrix_uart::print(" timer_irq=");
    print_u64(veltrix_timer::irq_fires());
    veltrix_uart::print(" irq_total=");
    print_u64(veltrix_exception::IRQ_COUNT.load(core::sync::atomic::Ordering::Relaxed));
    veltrix_uart::print(" pmm_free=");
    print_u64(PhysAllocator::free_pages() as u64);
    veltrix_uart::print("/");
    print_u64(PhysAllocator::total_pages() as u64);
    veltrix_uart::print(" heap_alloc=");
    print_u64(veltrix_heap::HEAP_ALLOC.load(core::sync::atomic::Ordering::Relaxed));
    veltrix_uart::print(" heap_free=");
    print_u64(veltrix_heap::HEAP_FREE.load(core::sync::atomic::Ordering::Relaxed));
    veltrix_uart::print("\r\n");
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
