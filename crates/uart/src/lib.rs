#![no_std]

//! PL011 UART MMIO driver for QEMU `virt` machine (TX + interrupt-driven RX ring buffer).
//! Base address: 0x0900_0000 (QEMU aarch64 virt), SPI IRQ 33.

use core::arch::asm;
use core::fmt::{self, Write};
use core::ptr::{addr_of, addr_of_mut};
use core::sync::atomic::{AtomicBool, Ordering};

/// QEMU virt PL011 base (documented QEMU machine address).
pub const PL011_BASE: usize = 0x0900_0000;
pub const PL011_IRQ: u32 = 33;

const UARTDR: usize = 0x00;
const UARTFR: usize = 0x18;
const UARTCR: usize = 0x30;
const UARTIMSC: usize = 0x38;
const UARTICR: usize = 0x44;

const UARTFR_RXFE: u32 = 1 << 4;
const UARTFR_TXFF: u32 = 1 << 5;
const UARTIMSC_RXIM: u32 = 1 << 4;
const UARTIMSC_RTIM: u32 = 1 << 6;
const UARTCR_UARTEN: u32 = 1 << 0;
const UARTCR_TXE: u32 = 1 << 8;
const UARTCR_RXE: u32 = 1 << 9;

const RX_BUF_CAP: usize = 4096;

struct RxRing {
    buf: [u8; RX_BUF_CAP],
    head: usize,
    tail: usize,
    count: usize,
}

impl RxRing {
    const fn new() -> Self {
        Self {
            buf: [0; RX_BUF_CAP],
            head: 0,
            tail: 0,
            count: 0,
        }
    }

    fn push(&mut self, b: u8) {
        if self.count >= RX_BUF_CAP {
            return;
        }
        self.buf[self.tail] = b;
        self.tail = (self.tail + 1) % RX_BUF_CAP;
        self.count += 1;
    }

    fn pop(&mut self) -> Option<u8> {
        if self.count == 0 {
            return None;
        }
        let b = self.buf[self.head];
        self.head = (self.head + 1) % RX_BUF_CAP;
        self.count -= 1;
        Some(b)
    }
}

static mut RX_RING: RxRing = RxRing::new();
static mut RX_WAKE_HOOK: Option<fn()> = None;

const TTY_TEE_CAP: usize = 16384;
struct TtyOutRing {
    buf: [u8; TTY_TEE_CAP],
    head: usize,
    tail: usize,
    count: usize,
}
impl TtyOutRing {
    const fn new() -> Self {
        Self {
            buf: [0; TTY_TEE_CAP],
            head: 0,
            tail: 0,
            count: 0,
        }
    }
    fn push(&mut self, b: u8) {
        if self.count >= TTY_TEE_CAP {
            self.head = (self.head + 1) % TTY_TEE_CAP;
            self.count -= 1;
        }
        self.buf[self.tail] = b;
        self.tail = (self.tail + 1) % TTY_TEE_CAP;
        self.count += 1;
    }
    fn pop(&mut self) -> Option<u8> {
        if self.count == 0 {
            return None;
        }
        let b = self.buf[self.head];
        self.head = (self.head + 1) % TTY_TEE_CAP;
        self.count -= 1;
        Some(b)
    }
    fn clear(&mut self) {
        self.head = 0;
        self.tail = 0;
        self.count = 0;
    }
}
static TTY_TEE_ENABLED: AtomicBool = AtomicBool::new(false);
static mut TTY_OUT_RING: TtyOutRing = TtyOutRing::new();

pub fn tty_set_enabled(enable: bool) {
    let daif = irq_save();
    TTY_TEE_ENABLED.store(enable, Ordering::Release);
    if !enable {
        unsafe { (*addr_of_mut!(TTY_OUT_RING)).clear(); }
    }
    irq_restore(daif);
}

pub fn tty_is_enabled() -> bool {
    TTY_TEE_ENABLED.load(Ordering::Acquire)
}

pub fn tty_drain_out(dst: &mut [u8]) -> usize {
    let daif = irq_save();
    let mut n = 0usize;
    unsafe {
        let ring = &mut *addr_of_mut!(TTY_OUT_RING);
        while n < dst.len() {
            if let Some(b) = ring.pop() {
                dst[n] = b;
                n += 1;
            } else {
                break;
            }
        }
    }
    irq_restore(daif);
    n
}

#[inline(always)]
fn irq_save() -> u64 {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let daif: u64;
        asm!("mrs {0}, daif", out(reg) daif, options(nostack, preserves_flags));
        asm!("msr daifset, #2", options(nostack, preserves_flags));
        daif
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        0
    }
}

#[inline(always)]
fn irq_restore(daif: u64) {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        if daif & (1 << 7) == 0 {
            asm!("msr daifclr, #2", options(nostack, preserves_flags));
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let _ = daif;
    }
}

/// Minimal PL011 transceiver.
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
            while (core::ptr::read_volatile(fr) & UARTFR_TXFF) != 0 {}
            core::ptr::write_volatile(dr, b as u32);
        }
    }

    pub fn try_read_hw(&self) -> Option<u8> {
        unsafe {
            let fr = (self.base + UARTFR) as *const u32;
            if (core::ptr::read_volatile(fr) & UARTFR_RXFE) != 0 {
                return None;
            }
            let dr = (self.base + UARTDR) as *const u32;
            Some((core::ptr::read_volatile(dr) & 0xff) as u8)
        }
    }

    pub fn enable_rx_irq(&self) {
        unsafe {
            let cr = (self.base + UARTCR) as *mut u32;
            let cur = core::ptr::read_volatile(cr);
            core::ptr::write_volatile(cr, cur | UARTCR_UARTEN | UARTCR_TXE | UARTCR_RXE);
            let icr = (self.base + UARTICR) as *mut u32;
            core::ptr::write_volatile(icr, 0x7ff);
            let imsc = (self.base + UARTIMSC) as *mut u32;
            core::ptr::write_volatile(imsc, UARTIMSC_RXIM | UARTIMSC_RTIM);
        }
    }

    pub fn clear_rx_irq(&self) {
        unsafe {
            let icr = (self.base + UARTICR) as *mut u32;
            core::ptr::write_volatile(icr, UARTIMSC_RXIM | UARTIMSC_RTIM);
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

static mut UART: Option<Pl011> = None;

/// # Safety
/// Call once from single-threaded boot context.
pub unsafe fn init_default() {
    *addr_of_mut!(UART) = Some(Pl011::new(PL011_BASE));
}

pub fn enable_rx_interrupts() {
    let daif = irq_save();
    unsafe {
        if let Some(ref u) = *addr_of!(UART) {
            u.enable_rx_irq();
        }
    }
    irq_restore(daif);
}

pub fn set_rx_wake_hook(f: fn()) {
    unsafe {
        *addr_of_mut!(RX_WAKE_HOOK) = Some(f);
    }
}

/// Called from GIC IRQ dispatcher on PL011 SPI 33.
pub fn on_irq() {
    let mut got = false;
    unsafe {
        if let Some(ref u) = *addr_of!(UART) {
            while let Some(b) = u.try_read_hw() {
                (*addr_of_mut!(RX_RING)).push(b);
                got = true;
            }
            u.clear_rx_irq();
        }
    }
    if got {
        if let Some(hook) = unsafe { *addr_of!(RX_WAKE_HOOK) } {
            hook();
        }
    }
}

/// Non-blocking read of one byte from RX ring (also drains hardware FIFO if pending).
pub fn try_read_byte() -> Option<u8> {
    let daif = irq_save();
    let res = unsafe {
        if let Some(ref u) = *addr_of!(UART) {
            while let Some(b) = u.try_read_hw() {
                (*addr_of_mut!(RX_RING)).push(b);
            }
        }
        (*addr_of_mut!(RX_RING)).pop()
    };
    irq_restore(daif);
    res
}

/// Inject bytes into RX ring (for scripted console input / testing).
pub fn inject_rx(bytes: &[u8]) {
    let daif = irq_save();
    unsafe {
        for &b in bytes {
            (*addr_of_mut!(RX_RING)).push(b);
        }
    }
    irq_restore(daif);
}

pub fn with_uart<F: FnOnce(&mut Pl011)>(f: F) {
    let daif = irq_save();
    unsafe {
        if let Some(ref mut u) = *addr_of_mut!(UART) {
            f(u);
        }
    }
    irq_restore(daif);
}

pub fn print(s: &str) {
    with_uart(|u| u.write_str_raw(s));
}

pub fn write_bytes(bytes: &[u8]) {
    with_uart(|u| {
        for &b in bytes {
            if b == b'\n' {
                u.write_byte(b'\r');
            }
            u.write_byte(b);
        }
    });
    if TTY_TEE_ENABLED.load(Ordering::Relaxed) {
        let daif = irq_save();
        unsafe {
            let ring = &mut *addr_of_mut!(TTY_OUT_RING);
            for &b in bytes {
                ring.push(b);
            }
        }
        irq_restore(daif);
    }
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
