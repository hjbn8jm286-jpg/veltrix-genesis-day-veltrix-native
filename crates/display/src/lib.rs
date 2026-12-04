#![no_std]

//! Veltrix OS — Hardware Framebuffer descriptor, PL031 RTC reader, and ARM64 PSCI power control.

use core::arch::asm;
use core::ptr::{addr_of, addr_of_mut, read_volatile};
use core::sync::atomic::{AtomicBool, Ordering};
use veltrix_uart;

pub const PL031_RTC_BASE: usize = 0x0901_0000;
const PL031_RTCDR: usize = 0x000;

const PSCI_SYSTEM_OFF: u64 = 0x8400_0008;
const PSCI_SYSTEM_RESET: u64 = 0x8400_0009;

#[derive(Clone, Copy, Debug)]
pub struct FbDescriptor {
    pub phys_base: usize,
    pub size_bytes: usize,
    pub width: u32,
    pub height: u32,
    pub stride_pixels: u32,
    pub pixel_format: u32, // 0=none, 1=RGBX8888, 2=BGRX8888
    pub in_ram: bool,
}

impl FbDescriptor {
    pub const fn empty() -> Self {
        Self {
            phys_base: 0,
            size_bytes: 0,
            width: 0,
            height: 0,
            stride_pixels: 0,
            pixel_format: 0,
            in_ram: false,
        }
    }
}

static FB_PRESENT: AtomicBool = AtomicBool::new(false);
static mut FB_DESC: FbDescriptor = FbDescriptor::empty();

/// Register the boot-discovered linear framebuffer (called once in single-threaded early boot).
pub unsafe fn set_framebuffer(desc: FbDescriptor) {
    if desc.phys_base != 0 && desc.size_bytes != 0 && desc.width > 0 && desc.height > 0 {
        *addr_of_mut!(FB_DESC) = desc;
        FB_PRESENT.store(true, Ordering::Release);
    }
}

pub fn framebuffer() -> Option<FbDescriptor> {
    if !FB_PRESENT.load(Ordering::Acquire) {
        return None;
    }
    Some(unsafe { *addr_of!(FB_DESC) })
}

/// Read wall-clock Unix epoch seconds directly from QEMU `virt` PL031 RTC MMIO (`0x0901_0000`).
pub fn rtc_unix_secs() -> u64 {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        read_volatile((PL031_RTC_BASE + PL031_RTCDR) as *const u32) as u64
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        0
    }
}

/// Issue ARM64 PSCI SYSTEM_OFF (`0x8400_0008`) via HVC #0 (QEMU virt default conduit).
pub fn psci_shutdown() -> ! {
    veltrix_uart::print("[power] PSCI SYSTEM_OFF (hvc #0)\r\n");
    #[cfg(target_arch = "aarch64")]
    unsafe {
        asm!("dsb sy", options(nostack, preserves_flags));
        asm!(
            "hvc #0",
            in("x0") PSCI_SYSTEM_OFF,
            in("x1") 0u64,
            in("x2") 0u64,
            in("x3") 0u64,
            options(noreturn)
        );
    }
    #[cfg(not(target_arch = "aarch64"))]
    loop {
        core::hint::spin_loop();
    }
}

/// Issue ARM64 PSCI SYSTEM_RESET (`0x8400_0009`) via HVC #0 (QEMU virt default conduit).
pub fn psci_reboot() -> ! {
    veltrix_uart::print("[power] PSCI SYSTEM_RESET (hvc #0)\r\n");
    #[cfg(target_arch = "aarch64")]
    unsafe {
        asm!("dsb sy", options(nostack, preserves_flags));
        asm!(
            "hvc #0",
            in("x0") PSCI_SYSTEM_RESET,
            in("x1") 0u64,
            in("x2") 0u64,
            in("x3") 0u64,
            options(noreturn)
        );
    }
    #[cfg(not(target_arch = "aarch64"))]
    loop {
        core::hint::spin_loop();
    }
}
