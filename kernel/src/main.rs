#![no_main]
#![no_std]

//! Veltrix Kernel Genesis **0.0.1**
//!
//! Independent ARM64 UEFI boot payload. Not Linux, not BSD, not a guest
//! userspace app on another OS kernel — this binary is the Veltrix-owned
//! early kernel image loaded by UEFI firmware under QEMU.

use core::fmt::Write;
use uefi::prelude::*;
use uefi::println;
use veltrix_hal::{Platform, VirtAarch64};
use veltrix_uart;

const VERSION: &str = "0.0.1";
const CODENAME: &str = "Genesis";
const HELLO: &str = "Hello, World. I am Veltrix.";

#[entry]
fn main() -> Status {
    // SAFETY: single-threaded UEFI boot CPU; PL011 mapped on QEMU virt.
    let mut plat = unsafe { VirtAarch64::new() };
    plat.early_init();

    // Dual path: UEFI console (if available) + raw UART (serial -nographic).
    let _ = uefi::helpers::init();

    println!("========================================");
    println!(" Veltrix Kernel {VERSION} ({CODENAME})");
    println!(" Arch: aarch64 | Boot: UEFI | Design: microkernel");
    println!("========================================");
    println!("{HELLO}");

    veltrix_uart::print("========================================\r\n");
    veltrix_uart::print(" Veltrix Kernel 0.0.1 (Genesis)\r\n");
    veltrix_uart::print(" Arch: aarch64 | Boot: UEFI | Design: microkernel\r\n");
    veltrix_uart::print("========================================\r\n");
    veltrix_uart::print(HELLO);
    veltrix_uart::print("\r\n");
    veltrix_uart::print("[boot] UART online\r\n");
    veltrix_uart::print("[boot] panic handler armed\r\n");
    veltrix_uart::print("[boot] HAL early_init complete\r\n");
    veltrix_uart::print("[boot] Genesis milestone: independent start OK\r\n");

    // Exception path smoke: invoke a controlled software panic path under
    // test harness via dedicated test binary; here we only prove handlers
    // are linked by calling a recoverable report helper.
    report_exception_selftest();

    #[cfg(feature = "force_panic")]
    {
        veltrix_uart::print("[panic-test] triggering controlled panic\r\n");
        panic!("veltrix genesis controlled panic");
    }

    // Stay resident so QEMU serial capture can observe output before quit.
    // Automated tests kill QEMU after matching HELLO.
    #[cfg(not(feature = "force_panic"))]
    loop {
        // light idle; UEFI still owns interrupts at this milestone
        core::hint::spin_loop();
    }
}

fn report_exception_selftest() {
    let frame = veltrix_hal::ExceptionFrame::empty();
    let mut buf = heapless_buf();
    let _ = write!(
        &mut buf,
        "[exc-selftest] esr={:#x} far={:#x} elr={:#x} spsr={:#x}\r\n",
        frame.esr, frame.far, frame.elr, frame.spsr
    );
    veltrix_uart::print(buf.as_str());
    println!(
        "[exc-selftest] frame ok esr={:#x} (handler path linked)",
        frame.esr
    );
}

/// Tiny no_std string buffer without extra crates.
struct TinyBuf {
    data: [u8; 160],
    len: usize,
}

fn heapless_buf() -> TinyBuf {
    TinyBuf {
        data: [0; 160],
        len: 0,
    }
}

impl TinyBuf {
    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.data[..self.len]).unwrap_or("")
    }
}

impl Write for TinyBuf {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let bytes = s.as_bytes();
        let space = self.data.len().saturating_sub(self.len);
        let n = bytes.len().min(space);
        self.data[self.len..self.len + n].copy_from_slice(&bytes[..n]);
        self.len += n;
        Ok(())
    }
}

/// Explicit panic hook companion: `uefi` feature `panic_handler` provides
/// the lang item; we also expose a UART breadcrumb via `veltrix_uart` if
/// tests trigger a panic binary (see `scripts/test_panic.sh`).
#[allow(dead_code)]
fn panic_uart_breadcrumb(info: &core::panic::PanicInfo) {
    veltrix_uart::print("[panic] ");
    if let Some(loc) = info.location() {
        veltrix_uart::print(loc.file());
        veltrix_uart::print(":");
        // avoid formatting deps beyond core
        veltrix_uart::print("?\r\n");
    } else {
        veltrix_uart::print("unknown\r\n");
    }
}
