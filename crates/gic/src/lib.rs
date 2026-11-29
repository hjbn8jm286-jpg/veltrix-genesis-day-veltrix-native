#![no_std]

//! GICv3 for QEMU virt (distributor + redistributor + ICC).

use core::arch::asm;
use core::ptr::{read_volatile, write_volatile};
use veltrix_uart;

pub const GICD_BASE: usize = 0x0800_0000;
pub const GICR_BASE: usize = 0x080A_0000;
pub const GICR_STRIDE: usize = 0x2_0000; // 128 KiB per CPU on virt

const GICD_CTLR: usize = 0x000;
const GICD_IGROUPR: usize = 0x080;
const GICD_ISENABLER: usize = 0x100;
const GICD_ICENABLER: usize = 0x180;
const GICD_IPRIORITYR: usize = 0x400;

const GICR_WAKER: usize = 0x0014;
const GICR_IGROUPR0: usize = 0x10000 + 0x080;
const GICR_ISENABLER0: usize = 0x10000 + 0x100;
const GICR_ICENABLER0: usize = 0x10000 + 0x180;
const GICR_ISPENDR0: usize = 0x10000 + 0x200;
const GICR_IPRIORITYR: usize = 0x10000 + 0x400;
const GICR_ICFGR1: usize = 0x10000 + 0xc04;

pub const IRQ_VIRT_TIMER: u32 = 27;

unsafe fn gicd_write(off: usize, val: u32) {
    write_volatile((GICD_BASE + off) as *mut u32, val);
}
unsafe fn gicd_read(off: usize) -> u32 {
    read_volatile((GICD_BASE + off) as *const u32)
}
unsafe fn gicr_write(cpu: usize, off: usize, val: u32) {
    write_volatile((GICR_BASE + cpu * GICR_STRIDE + off) as *mut u32, val);
}
unsafe fn gicr_read(cpu: usize, off: usize) -> u32 {
    read_volatile((GICR_BASE + cpu * GICR_STRIDE + off) as *const u32)
}

fn dsb() {
    unsafe {
        asm!("dsb sy", options(nostack, preserves_flags));
    }
}

fn isb() {
    unsafe {
        asm!("isb", options(nostack, preserves_flags));
    }
}

pub unsafe fn init() {
    // Wake redistributor CPU0
    let mut waker = gicr_read(0, GICR_WAKER);
    waker &= !(1 << 1); // clear ProcessorSleep
    gicr_write(0, GICR_WAKER, waker);
    let mut spins = 0u32;
    while gicr_read(0, GICR_WAKER) & (1 << 2) != 0 {
        core::hint::spin_loop();
        spins = spins.wrapping_add(1);
        if spins > 10_000_000 {
            veltrix_uart::print("[gic] WARN: GICR_WAKER ChildrenAsleep stuck\r\n");
            break;
        }
    }

    // Disable all PPI/SGI then configure as Group1 NS
    gicr_write(0, GICR_ICENABLER0, 0xffff_ffff);
    dsb();
    gicr_write(0, GICR_IGROUPR0, 0xffff_ffff);
    for i in 0..32 {
        write_volatile((GICR_BASE + GICR_IPRIORITYR + i) as *mut u8, 0xa0);
    }
    // Timer PPI 27: level-sensitive (clear config bits)
    let mut icfgr = gicr_read(0, GICR_ICFGR1);
    icfgr &= !(0b11 << ((27 - 16) * 2));
    gicr_write(0, GICR_ICFGR1, icfgr);

    // Distributor: ARE_NS + EnableGrp1NS + EnableGrp0
    gicd_write(GICD_CTLR, 0);
    dsb();
    for i in (32..1024).step_by(32) {
        gicd_write(GICD_IGROUPR + (i / 8), 0xffff_ffff);
    }
    gicd_write(GICD_CTLR, (1 << 4) | (1 << 1) | (1 << 0));
    dsb();

    // Enable ICC system register interface
    let mut sre: u64;
    asm!("mrs {0}, S3_0_C12_C12_5", out(reg) sre); // ICC_SRE_EL1
    sre |= 0b111; // SRE | DFB | DIB
    asm!("msr S3_0_C12_C12_5, {0}", in(reg) sre);
    isb();

    // Priority mask accepts all; binary point default
    asm!("msr S3_0_C4_C6_0, {0}", in(reg) 0xffu64); // ICC_PMR_EL1
    asm!("msr S3_0_C12_C12_6, {0}", in(reg) 1u64); // ICC_IGRPEN0_EL1
    asm!("msr S3_0_C12_C12_7, {0}", in(reg) 1u64); // ICC_IGRPEN1_EL1
    isb();

    enable(IRQ_VIRT_TIMER);
    dsb();
    isb();

    veltrix_uart::print("[gic] GICv3 init CPU0, timer PPI 27 enabled\r\n");
}

pub unsafe fn enable(irq: u32) {
    if irq < 32 {
        gicr_write(0, GICR_ISENABLER0, 1 << irq);
    } else {
        let reg = (irq / 32) as usize;
        let bit = irq % 32;
        let off = GICD_ISENABLER + reg * 4;
        let cur = gicd_read(off);
        gicd_write(off, cur | (1 << bit));
        let prio_off = GICD_IPRIORITYR + irq as usize;
        write_volatile((GICD_BASE + prio_off) as *mut u8, 0xa0);
    }
}

pub unsafe fn disable(irq: u32) {
    if irq < 32 {
        gicr_write(0, GICR_ICENABLER0, 1 << irq);
    } else {
        let reg = (irq / 32) as usize;
        let bit = irq % 32;
        gicd_write(GICD_ICENABLER + reg * 4, 1 << bit);
    }
}

pub fn timer_pending() -> bool {
    unsafe { gicr_read(0, GICR_ISPENDR0) & (1 << IRQ_VIRT_TIMER) != 0 }
}

pub fn timer_enabled() -> bool {
    unsafe { gicr_read(0, GICR_ISENABLER0) & (1 << IRQ_VIRT_TIMER) != 0 }
}

pub fn mask_all() {
    unsafe {
        asm!("msr daifset, #2");
    }
}

pub fn unmask_irq() {
    unsafe {
        asm!("msr daifclr, #2");
        asm!("isb");
    }
}
