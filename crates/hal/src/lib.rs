#![no_std]

//! Hardware abstraction layer — Genesis 0.0.1 stubs.
//! Microkernel direction: isolate platform I/O behind traits; expand later
//! for IPC, scheduling, and capability gates — not Linux drivers.

use veltrix_uart::{self, Pl011, PL011_BASE};

/// Console output abstraction.
pub trait Console {
    fn write_str(&mut self, s: &str);
}

/// Platform early-init contract.
pub trait Platform {
    fn early_init(&mut self);
    fn console(&mut self) -> &mut dyn Console;
}

pub struct VirtAarch64 {
    uart: Pl011,
}

impl VirtAarch64 {
    /// # Safety
    /// Must only be used on QEMU aarch64 `virt` (or compatible PL011 map).
    pub unsafe fn new() -> Self {
        veltrix_uart::init_default();
        Self {
            uart: Pl011::new(PL011_BASE),
        }
    }
}

impl Console for VirtAarch64 {
    fn write_str(&mut self, s: &str) {
        self.uart.write_str_raw(s);
    }
}

impl Platform for VirtAarch64 {
    fn early_init(&mut self) {
        // Genesis: UART already usable; future: GIC, timer, MMU policy.
    }

    fn console(&mut self) -> &mut dyn Console {
        self
    }
}

/// Exception / fault frame placeholder (filled as CPU exception paths grow).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ExceptionFrame {
    pub esr: u64,
    pub far: u64,
    pub elr: u64,
    pub spsr: u64,
}

impl ExceptionFrame {
    pub const fn empty() -> Self {
        Self {
            esr: 0,
            far: 0,
            elr: 0,
            spsr: 0,
        }
    }
}
