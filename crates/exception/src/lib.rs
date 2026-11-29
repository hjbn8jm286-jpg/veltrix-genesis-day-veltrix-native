#![no_std]

//! ARM64 exception vectors (Pulse 0.0.2).

use core::arch::{asm, global_asm};
use core::sync::atomic::{AtomicU64, Ordering};
use veltrix_uart;

pub static SYNC_COUNT: AtomicU64 = AtomicU64::new(0);
pub static IRQ_COUNT: AtomicU64 = AtomicU64::new(0);
pub static FIQ_COUNT: AtomicU64 = AtomicU64::new(0);
pub static SERROR_COUNT: AtomicU64 = AtomicU64::new(0);
pub static LAST_ESR: AtomicU64 = AtomicU64::new(0);
pub static LAST_FAR: AtomicU64 = AtomicU64::new(0);
pub static LAST_ELR: AtomicU64 = AtomicU64::new(0);

static mut IRQ_HANDLER: Option<fn(u32)> = None;

pub fn set_irq_handler(f: fn(u32)) {
    unsafe { IRQ_HANDLER = Some(f) };
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct TrapFrame {
    pub x: [u64; 30],
    pub lr: u64,
    pub spsr: u64,
    pub elr: u64,
    pub esr: u64,
    pub far: u64,
    pub kind: u64,
}

// Vector table: 16 × 0x80-byte slots with short branches only.
global_asm!(
    r#"
    .align 11
    .global veltrix_vectors
    veltrix_vectors:
        .align 7
        b veltrix_sync_entry
        .align 7
        b veltrix_irq_entry
        .align 7
        b veltrix_fiq_entry
        .align 7
        b veltrix_serror_entry

        .align 7
        b veltrix_sync_entry
        .align 7
        b veltrix_irq_entry
        .align 7
        b veltrix_fiq_entry
        .align 7
        b veltrix_serror_entry

        .align 7
        b veltrix_sync_entry
        .align 7
        b veltrix_irq_entry
        .align 7
        b veltrix_fiq_entry
        .align 7
        b veltrix_serror_entry

        .align 7
        b veltrix_sync_entry
        .align 7
        b veltrix_irq_entry
        .align 7
        b veltrix_fiq_entry
        .align 7
        b veltrix_serror_entry

    .macro veltrix_save_and_dispatch kind
        sub sp, sp, #288
        stp x0, x1, [sp, #0]
        stp x2, x3, [sp, #16]
        stp x4, x5, [sp, #32]
        stp x6, x7, [sp, #48]
        stp x8, x9, [sp, #64]
        stp x10, x11, [sp, #80]
        stp x12, x13, [sp, #96]
        stp x14, x15, [sp, #112]
        stp x16, x17, [sp, #128]
        stp x18, x19, [sp, #144]
        stp x20, x21, [sp, #160]
        stp x22, x23, [sp, #176]
        stp x24, x25, [sp, #192]
        stp x26, x27, [sp, #208]
        stp x28, x29, [sp, #224]
        str x30, [sp, #240]
        mrs x9, spsr_el1
        mrs x10, elr_el1
        mrs x11, esr_el1
        mrs x12, far_el1
        stp x9, x10, [sp, #248]
        stp x11, x12, [sp, #264]
        mov x9, #\kind
        str x9, [sp, #280]
        mov x0, sp
        bl exception_dispatch
        ldp x9, x10, [sp, #248]
        msr spsr_el1, x9
        msr elr_el1, x10
        ldr x30, [sp, #240]
        ldp x28, x29, [sp, #224]
        ldp x26, x27, [sp, #208]
        ldp x24, x25, [sp, #192]
        ldp x22, x23, [sp, #176]
        ldp x20, x21, [sp, #160]
        ldp x18, x19, [sp, #144]
        ldp x16, x17, [sp, #128]
        ldp x14, x15, [sp, #112]
        ldp x12, x13, [sp, #96]
        ldp x10, x11, [sp, #80]
        ldp x8, x9, [sp, #64]
        ldp x6, x7, [sp, #48]
        ldp x4, x5, [sp, #32]
        ldp x2, x3, [sp, #16]
        ldp x0, x1, [sp, #0]
        add sp, sp, #288
        eret
    .endm

    .global veltrix_sync_entry
    veltrix_sync_entry:
        veltrix_save_and_dispatch 0
    .global veltrix_irq_entry
    veltrix_irq_entry:
        veltrix_save_and_dispatch 1
    .global veltrix_fiq_entry
    veltrix_fiq_entry:
        veltrix_save_and_dispatch 2
    .global veltrix_serror_entry
    veltrix_serror_entry:
        veltrix_save_and_dispatch 3
    "#
);

extern "C" {
    static veltrix_vectors: u8;
}

pub fn current_el() -> u64 {
    let v: u64;
    unsafe {
        asm!("mrs {0}, CurrentEL", out(reg) v, options(nostack, preserves_flags));
    }
    (v >> 2) & 3
}

pub unsafe fn init() -> Result<(), ()> {
    let el = current_el();
    if el != 1 {
        veltrix_uart::print("[exc] ERROR: need EL1, CurrentEL=");
        print_u64(el);
        veltrix_uart::print("\r\n");
        return Err(());
    }
    let vbar = &veltrix_vectors as *const u8 as usize;
    asm!("msr vbar_el1, {0}", in(reg) vbar, options(nostack, preserves_flags));
    asm!("isb", options(nostack, preserves_flags));
    veltrix_uart::print("[exc] VBAR_EL1 installed\r\n");
    Ok(())
}

pub unsafe fn enable_irq() {
    asm!("msr daifclr, #2", options(nostack, preserves_flags));
    asm!("isb", options(nostack, preserves_flags));
}

pub unsafe fn disable_irq() {
    asm!("msr daifset, #2", options(nostack, preserves_flags));
}

pub fn read_daif() -> u64 {
    let v: u64;
    unsafe {
        asm!("mrs {0}, daif", out(reg) v, options(nostack, preserves_flags));
    }
    v
}

/// ISR_EL1 bit7 = IRQ pending to PE.
pub fn read_isr() -> u64 {
    let v: u64;
    unsafe {
        asm!("mrs {0}, isr_el1", out(reg) v, options(nostack, preserves_flags));
    }
    v
}

#[no_mangle]
pub extern "C" fn exception_dispatch(frame: *mut TrapFrame) {
    let f = unsafe { &*frame };
    LAST_ESR.store(f.esr, Ordering::Relaxed);
    LAST_FAR.store(f.far, Ordering::Relaxed);
    LAST_ELR.store(f.elr, Ordering::Relaxed);
    match f.kind {
        0 => {
            SYNC_COUNT.fetch_add(1, Ordering::Relaxed);
            let ec = (f.esr >> 26) & 0x3f;
            veltrix_uart::print("[exc] SYNC ec=");
            print_u64(ec);
            veltrix_uart::print(" far=");
            print_hex(f.far);
            veltrix_uart::print("\r\n");
            // Recoverable: data abort / insn abort / BRK — skip 4 bytes.
            if ec == 0x24 || ec == 0x25 || ec == 0x20 || ec == 0x21 || ec == 0x3c {
                unsafe {
                    (*frame).elr = f.elr.wrapping_add(4);
                }
            }
        }
        1 => {
            IRQ_COUNT.fetch_add(1, Ordering::Relaxed);
            let iar = read_icc_iar1();
            let id = iar & 0x3ff;
            if id < 1020 {
                if let Some(h) = unsafe { IRQ_HANDLER } {
                    h(id);
                }
                write_icc_eoir1(iar);
            }
        }
        2 => {
            FIQ_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        _ => {
            SERROR_COUNT.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn read_icc_iar1() -> u32 {
    let v: u64;
    unsafe {
        asm!("mrs {0}, S3_0_C12_C12_0", out(reg) v, options(nostack, preserves_flags));
    }
    // ICC_IAR1_EL1 encoding — prefer named if rustc supports:
    v as u32
}

fn write_icc_eoir1(v: u32) {
    unsafe {
        asm!("msr S3_0_C12_C12_1, {0}", in(reg) v as u64, options(nostack, preserves_flags));
    }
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

fn print_hex(v: u64) {
    const HEX: &[u8] = b"0123456789abcdef";
    veltrix_uart::print("0x");
    for shift in (0..64).step_by(4).rev() {
        let nibble = ((v >> shift) & 0xf) as usize;
        let s = [HEX[nibble]];
        if let Ok(t) = core::str::from_utf8(&s) {
            veltrix_uart::print(t);
        }
    }
}

pub fn trigger_brk() {
    unsafe {
        asm!("brk #0", options(nostack));
    }
}
