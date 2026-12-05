#![no_std]

//! ARM64 exception vectors (Pulse 0.0.2 + Life 0.0.3 full GPR+SIMD TrapFrame, EL0/EL1 & hooks).

use core::arch::{asm, global_asm};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use veltrix_uart;

pub static SYNC_COUNT: AtomicU64 = AtomicU64::new(0);
pub static IRQ_COUNT: AtomicU64 = AtomicU64::new(0);
pub static FIQ_COUNT: AtomicU64 = AtomicU64::new(0);
pub static SERROR_COUNT: AtomicU64 = AtomicU64::new(0);
pub static SYSCALL_COUNT: AtomicU64 = AtomicU64::new(0);
pub static USER_FAULT_COUNT: AtomicU64 = AtomicU64::new(0);
pub static LAST_ESR: AtomicU64 = AtomicU64::new(0);
pub static LAST_FAR: AtomicU64 = AtomicU64::new(0);
pub static LAST_ELR: AtomicU64 = AtomicU64::new(0);
pub static PREEMPT_DISABLE: AtomicU32 = AtomicU32::new(0);

#[inline(always)]
pub fn preempt_disable() {
    PREEMPT_DISABLE.fetch_add(1, Ordering::AcqRel);
}

#[inline(always)]
pub fn preempt_enable() {
    let prev = PREEMPT_DISABLE.fetch_sub(1, Ordering::AcqRel);
    debug_assert!(prev > 0);
}

#[inline(always)]
pub fn preempt_disabled() -> bool {
    PREEMPT_DISABLE.load(Ordering::Acquire) > 0
}

static mut IRQ_HANDLER: Option<fn(u32)> = None;
static mut POST_IRQ_HOOK: Option<fn()> = None;
static mut SYSCALL_HANDLER: Option<fn(&mut TrapFrame)> = None;
static mut USER_FAULT_HANDLER: Option<fn(&mut TrapFrame)> = None;

pub fn set_irq_handler(f: fn(u32)) {
    unsafe { IRQ_HANDLER = Some(f) };
}

pub fn set_post_irq_hook(f: fn()) {
    unsafe { POST_IRQ_HOOK = Some(f) };
}

pub fn set_syscall_handler(f: fn(&mut TrapFrame)) {
    unsafe { SYSCALL_HANDLER = Some(f) };
}

pub fn set_user_fault_handler(f: fn(&mut TrapFrame)) {
    unsafe { USER_FAULT_HANDLER = Some(f) };
}

/// Full ARM64 TrapFrame saved on kernel stack on exception entry (816 bytes, 16-byte aligned).
#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct TrapFrame {
    pub x: [u64; 30],      // offset 0..240
    pub lr: u64,           // offset 240
    pub sp_el0: u64,       // offset 248
    pub spsr: u64,         // offset 256
    pub elr: u64,          // offset 264
    pub esr: u64,          // offset 272
    pub far: u64,          // offset 280
    pub kind: u64,         // offset 288
    pub _pad: u64,         // offset 296 -> 304
    pub q: [[u64; 2]; 32], // offset 304..816 (q0..q31 SIMD/FP state)
}

impl TrapFrame {
    pub const fn empty() -> Self {
        Self {
            x: [0; 30],
            lr: 0,
            sp_el0: 0,
            spsr: 0,
            elr: 0,
            esr: 0,
            far: 0,
            kind: 0,
            _pad: 0,
            q: [[0; 2]; 32],
        }
    }
}

// Vector table: 16 × 0x80-byte slots.
// Kinds 0..3 = Current EL (EL1); Kinds 4..7 = Lower EL (EL0).
global_asm!(
    r#"
    .align 11
    .global veltrix_vectors
    veltrix_vectors:
        // Group 0: Current EL with SP0
        .align 7
        b veltrix_sync_el1
        .align 7
        b veltrix_irq_el1
        .align 7
        b veltrix_fiq_el1
        .align 7
        b veltrix_serror_el1

        // Group 1: Current EL with SPx (EL1)
        .align 7
        b veltrix_sync_el1
        .align 7
        b veltrix_irq_el1
        .align 7
        b veltrix_fiq_el1
        .align 7
        b veltrix_serror_el1

        // Group 2: Lower EL using AArch64 (EL0)
        .align 7
        b veltrix_sync_el0
        .align 7
        b veltrix_irq_el0
        .align 7
        b veltrix_fiq_el0
        .align 7
        b veltrix_serror_el0

        // Group 3: Lower EL using AArch32
        .align 7
        b veltrix_sync_el0
        .align 7
        b veltrix_irq_el0
        .align 7
        b veltrix_fiq_el0
        .align 7
        b veltrix_serror_el0

    .macro veltrix_save_and_dispatch kind
        sub sp, sp, #816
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
        mrs x9, sp_el0
        stp x30, x9, [sp, #240]
        mrs x9, spsr_el1
        mrs x10, elr_el1
        mrs x11, esr_el1
        mrs x12, far_el1
        stp x9, x10, [sp, #256]
        stp x11, x12, [sp, #272]
        mov x9, #\kind
        str x9, [sp, #288]

        // Save full SIMD/FP q0..q31 at [sp + 304 .. sp + 816]
        add x9, sp, #304
        stp q0, q1, [x9, #0]
        stp q2, q3, [x9, #32]
        stp q4, q5, [x9, #64]
        stp q6, q7, [x9, #96]
        stp q8, q9, [x9, #128]
        stp q10, q11, [x9, #160]
        stp q12, q13, [x9, #192]
        stp q14, q15, [x9, #224]
        stp q16, q17, [x9, #256]
        stp q18, q19, [x9, #288]
        stp q20, q21, [x9, #320]
        stp q22, q23, [x9, #352]
        stp q24, q25, [x9, #384]
        stp q26, q27, [x9, #416]
        stp q28, q29, [x9, #448]
        stp q30, q31, [x9, #480]

        mov x0, sp
        bl exception_dispatch
        b veltrix_trap_return
    .endm

    .global veltrix_trap_return
    .global veltrix_user_enter
    veltrix_user_enter:
    veltrix_trap_return:
        add x9, sp, #304
        ldp q0, q1, [x9, #0]
        ldp q2, q3, [x9, #32]
        ldp q4, q5, [x9, #64]
        ldp q6, q7, [x9, #96]
        ldp q8, q9, [x9, #128]
        ldp q10, q11, [x9, #160]
        ldp q12, q13, [x9, #192]
        ldp q14, q15, [x9, #224]
        ldp q16, q17, [x9, #256]
        ldp q18, q19, [x9, #288]
        ldp q20, q21, [x9, #320]
        ldp q22, q23, [x9, #352]
        ldp q24, q25, [x9, #384]
        ldp q26, q27, [x9, #416]
        ldp q28, q29, [x9, #448]
        ldp q30, q31, [x9, #480]

        ldp x9, x10, [sp, #256]
        msr spsr_el1, x9
        msr elr_el1, x10
        ldp x30, x9, [sp, #240]
        msr sp_el0, x9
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
        add sp, sp, #816
        eret

    .global veltrix_sync_el1
    veltrix_sync_el1:
        veltrix_save_and_dispatch 0
    .global veltrix_irq_el1
    veltrix_irq_el1:
        veltrix_save_and_dispatch 1
    .global veltrix_fiq_el1
    veltrix_fiq_el1:
        veltrix_save_and_dispatch 2
    .global veltrix_serror_el1
    veltrix_serror_el1:
        veltrix_save_and_dispatch 3

    .global veltrix_sync_el0
    veltrix_sync_el0:
        veltrix_save_and_dispatch 4
    .global veltrix_irq_el0
    veltrix_irq_el0:
        veltrix_save_and_dispatch 5
    .global veltrix_fiq_el0
    veltrix_fiq_el0:
        veltrix_save_and_dispatch 6
    .global veltrix_serror_el0
    veltrix_serror_el0:
        veltrix_save_and_dispatch 7
    "#
);

extern "C" {
    static veltrix_vectors: u8;
    pub fn veltrix_user_enter();
}

pub fn user_enter_addr() -> u64 {
    veltrix_user_enter as *const () as usize as u64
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
    // Ensure FP/SIMD (CPACR_EL1.FPEN = 0b11) is enabled for both EL1 and EL0.
    let mut cpacr: u64;
    asm!("mrs {0}, cpacr_el1", out(reg) cpacr, options(nostack, preserves_flags));
    cpacr |= 0b11 << 20;
    asm!("msr cpacr_el1, {0}", in(reg) cpacr, options(nostack, preserves_flags));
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

#[inline(always)]
pub fn irq_save() -> u64 {
    let daif: u64;
    unsafe {
        asm!("mrs {0}, daif", out(reg) daif, options(nostack, preserves_flags));
        asm!("msr daifset, #2", options(nostack, preserves_flags));
    }
    daif
}

#[inline(always)]
pub fn irq_restore(daif: u64) {
    unsafe {
        if daif & (1 << 7) == 0 {
            asm!("msr daifclr, #2", options(nostack, preserves_flags));
        }
    }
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
    let f = unsafe { &mut *frame };
    LAST_ESR.store(f.esr, Ordering::Relaxed);
    LAST_FAR.store(f.far, Ordering::Relaxed);
    LAST_ELR.store(f.elr, Ordering::Relaxed);
    match f.kind {
        0 => {
            // EL1 synchronous exception
            SYNC_COUNT.fetch_add(1, Ordering::Relaxed);
            let ec = (f.esr >> 26) & 0x3f;
            veltrix_uart::print("[exc] SYNC ec=");
            print_u64(ec);
            veltrix_uart::print(" far=");
            print_hex(f.far);
            veltrix_uart::print("\r\n");
            // Recoverable Pulse selftests: data abort / insn abort / BRK — skip 4 bytes.
            if ec == 0x24 || ec == 0x25 || ec == 0x20 || ec == 0x21 || ec == 0x3c {
                f.elr = f.elr.wrapping_add(4);
            }
        }
        4 => {
            // EL0 synchronous exception (SVC syscall OR user fault)
            SYNC_COUNT.fetch_add(1, Ordering::Relaxed);
            let ec = (f.esr >> 26) & 0x3f;
            if ec == 0x15 {
                SYSCALL_COUNT.fetch_add(1, Ordering::Relaxed);
                if let Some(h) = unsafe { SYSCALL_HANDLER } {
                    // Unmask IRQs during EL1 syscall execution so long syscalls (block I/O,
                    // ELF load, RNG) remain preemptible and never deadlock on driver locks;
                    // mask again before returning to veltrix_trap_return/eret.
                    unsafe { enable_irq(); }
                    h(f);
                    unsafe { disable_irq(); }
                } else {
                    f.x[0] = (-1i64) as u64;
                }
            } else {
                USER_FAULT_COUNT.fetch_add(1, Ordering::Relaxed);
                veltrix_uart::print("[exc] EL0_FAULT ec=");
                print_u64(ec);
                veltrix_uart::print(" far=");
                print_hex(f.far);
                veltrix_uart::print(" elr=");
                print_hex(f.elr);
                veltrix_uart::print("\r\n");
                if let Some(h) = unsafe { USER_FAULT_HANDLER } {
                    h(f);
                } else {
                    loop {
                        core::hint::spin_loop();
                    }
                }
            }
        }
        1 | 5 => {
            // IRQ (from EL1 or EL0)
            IRQ_COUNT.fetch_add(1, Ordering::Relaxed);
            let iar = read_icc_iar1();
            let id = iar & 0x3ff;
            if id < 1020 {
                if let Some(h) = unsafe { IRQ_HANDLER } {
                    h(id);
                }
                // EOI MUST happen before preemptive context switch!
                write_icc_eoir1(iar);
                if let Some(post) = unsafe { POST_IRQ_HOOK } {
                    post();
                }
            }
        }
        2 | 6 => {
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
