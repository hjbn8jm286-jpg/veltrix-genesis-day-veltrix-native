#![no_std]

//! PL011 UART MMIO driver for QEMU `virt` machine.
//! Base address: 0x0900_0000 (QEMU aarch64 virt).

use core::fmt::{self, Write};

/// QEMU virt PL011 base (documented QEMU machine address).
pub const PL011_BASE: usize = 0x0900_0000;

const UARTDR: usize = 0x00;
const UARTFR: usize = 0x18;
const UARTFR_TXFF: u32 = 1 << 5;

/// Minimal PL011 transmitter (no IRQ, no RX for Genesis 0.0.1).
pub struct Pl011 {
    base: usize,
}

impl Pl011 {
    /// # Safety
    /// `base` must point to a mapped PL011 UART.
    pub const unsafe fn new(base: usize) -> Self {
        Self { base }
    }

    pub fn write_byte(&self, b: u8) {
        unsafe {
            let fr = (self.base + UARTFR) as *const u32;
            let dr = (self.base + UARTDR) as *mut u32;
            // Spin while TX FIFO full.
            while (core::ptr::read_volatile(fr) & UARTFR_TXFF) != 0 {}
            core::ptr::write_volatile(dr, b as u32);
        }
    }

    pub fn write_str_raw(&self, s: &str) {
        for b in s.bytes() {
            if b == b'\n' {
                self.write_byte(b'\r');
            }
            self.write_byte(b);
        }
    }
}

impl Write for Pl011 {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.write_str_raw(s);
        Ok(())
    }
}

/// Global UART for early boot / panic (initialized once from kernel).
static mut UART: Option<Pl011> = None;

/// # Safety
/// Call once from single-threaded boot context.
pub unsafe fn init_default() {
    UART = Some(Pl011::new(PL011_BASE));
}

pub fn with_uart<F: FnOnce(&mut Pl011)>(f: F) {
    unsafe {
        if let Some(ref mut u) = UART {
            f(u);
        }
    }
}

pub fn print(s: &str) {
    with_uart(|u| u.write_str_raw(s));
}

#[macro_export]
macro_rules! uart_print {
    ($($arg:tt)*) => {{
        use core::fmt::Write as _;
        $crate::with_uart(|u| {
            let _ = write!(u, $($arg)*);
        });
    }};
}
