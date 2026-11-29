#![no_std]

//! ARM64 4K translation (TTBR0_EL1). Identity map devices + RAM via 2MiB blocks.

use core::arch::asm;
use core::ptr::{read_volatile, write_volatile};
use veltrix_pmm::{PhysAllocator, PAGE_SIZE};
use veltrix_uart;

const PTE_VALID: u64 = 1;
const PTE_TABLE: u64 = 1 << 1;
const PTE_BLOCK: u64 = 0; // with VALID → block when bit1=0 at L1/L2
const PTE_AF: u64 = 1 << 10;
const PTE_UXN: u64 = 1 << 54;
const PTE_PXN: u64 = 1 << 53;
const PTE_AP_RO: u64 = 0b10 << 6;
const PTE_ATTR_DEV: u64 = 0 << 2;
const PTE_ATTR_MEM: u64 = 1 << 2;
const BLOCK_2M: usize = 2 * 1024 * 1024;

static mut ROOT_TABLE: usize = 0;
static mut NOACCESS_VA: usize = 0;

pub unsafe fn init_identity(ram_start: usize, ram_end: usize) -> Result<(), ()> {
    veltrix_uart::print("[vmm] building tables\r\n");
    let l0 = PhysAllocator::alloc().ok_or(())?;
    zero_page(l0);
    ROOT_TABLE = l0;

    // Devices: UART + GIC window as 2MiB device blocks (faster than page walks).
    veltrix_uart::print("[vmm] map devices\r\n");
    let mut da = 0x0800_0000usize;
    let dend = 0x0A00_0000usize; // covers GIC + PL011
    while da < dend {
        map_block_2m(l0, da, da, true)?;
        da += BLOCK_2M;
    }

    // RAM: 2MiB blocks — must cover UEFI loader image (often near top of DRAM).
    veltrix_uart::print("[vmm] map ram blocks\r\n");
    let mut a = ram_start & !(BLOCK_2M - 1);
    let end = (ram_end + BLOCK_2M - 1) & !(BLOCK_2M - 1);
    while a < end {
        map_block_2m(l0, a, a, false)?;
        a += BLOCK_2M;
    }

    // Unmapped VA for fault selftest (not covered by identity maps).
    NOACCESS_VA = 0x0000_0001_0000_0000;

    veltrix_uart::print("[vmm] enabling MMU\r\n");
    let mair: u64 = 0x00 | (0xff << 8); // Attr0 Device-nGnRnE, Attr1 Normal WB
    asm!("msr mair_el1, {0}", in(reg) mair);
    // T0SZ=16 → 48-bit VA with 4-level walk (L0 root in TTBR0). TG0=4K; WB; InnerSH; IPS=40; EPD1=1.
    let tcr = 16u64
        | (1 << 8)
        | (1 << 10)
        | (3 << 12)
        | (0 << 14)
        | (1 << 23)
        | (2u64 << 32);
    asm!("msr tcr_el1, {0}", in(reg) tcr);
    asm!("dsb sy");
    asm!("msr ttbr0_el1, {0}", in(reg) l0 as u64);
    asm!("msr ttbr1_el1, {0}", in(reg) 0u64);
    asm!("isb");
    // Invalidate TLB before enabling MMU translation.
    asm!("tlbi vmalle1");
    asm!("dsb sy");
    asm!("isb");

    let mut sctlr: u64;
    asm!("mrs {0}, sctlr_el1", out(reg) sctlr);
    sctlr |= (1 << 0) | (1 << 2) | (1 << 12); // M, C, I
    sctlr &= !((1 << 1) | (1 << 19)); // clear A, WXN
    asm!("msr sctlr_el1, {0}", in(reg) sctlr);
    asm!("isb");
    asm!("tlbi vmalle1");
    asm!("dsb sy");
    asm!("isb");

    veltrix_uart::print("[vmm] MMU on\r\n");
    Ok(())
}

unsafe fn map_pages(l0: usize, start: usize, end: usize, device: bool, ro: bool) -> Result<(), ()> {
    let mut a = start & !(PAGE_SIZE - 1);
    let end = (end + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
    while a < end {
        map_page(l0, a, a, device, ro)?;
        a += PAGE_SIZE;
    }
    Ok(())
}

unsafe fn map_block_2m(l0: usize, va: usize, pa: usize, device: bool) -> Result<(), ()> {
    let i0 = (va >> 39) & 0x1ff;
    let i1 = (va >> 30) & 0x1ff;
    let i2 = (va >> 21) & 0x1ff;
    let l1 = walk_or_alloc_table(l0, i0)?;
    let l2 = walk_or_alloc_table(l1, i1)?;
    // SH=Inner Shareable (0b11 << 8) for Normal; Device ignores SH.
    let mut attr = PTE_VALID | PTE_BLOCK | PTE_AF | (0b11 << 8) | ((pa as u64) & !0x1fffff);
    attr |= if device { PTE_ATTR_DEV } else { PTE_ATTR_MEM };
    if device {
        attr |= PTE_UXN | PTE_PXN;
    }
    write_volatile((l2 as *mut u64).add(i2), attr);
    Ok(())
}

unsafe fn map_page(l0: usize, va: usize, pa: usize, device: bool, ro: bool) -> Result<(), ()> {
    let i0 = (va >> 39) & 0x1ff;
    let i1 = (va >> 30) & 0x1ff;
    let i2 = (va >> 21) & 0x1ff;
    let i3 = (va >> 12) & 0x1ff;
    let l1 = walk_or_alloc_table(l0, i0)?;
    let l2 = walk_or_alloc_table(l1, i1)?;
    // If L2 is a block, split not implemented — for device ranges use empty L2
    let ent = read_volatile((l2 as *const u64).add(i2));
    let l3 = if ent & PTE_VALID != 0 && ent & PTE_TABLE != 0 {
        (ent & !0xfff) as usize
    } else if ent & PTE_VALID != 0 {
        // occupied by 2M block — skip page map
        return Ok(());
    } else {
        walk_or_alloc_table(l2, i2)?
    };
    let mut attr = PTE_VALID | PTE_TABLE | PTE_AF | ((pa as u64) & !0xfff);
    attr |= if device { PTE_ATTR_DEV } else { PTE_ATTR_MEM };
    if device || ro {
        attr |= PTE_UXN | PTE_PXN;
    }
    if ro {
        attr |= PTE_AP_RO;
    }
    write_volatile((l3 as *mut u64).add(i3), attr);
    Ok(())
}

unsafe fn walk_or_alloc_table(table: usize, index: usize) -> Result<usize, ()> {
    let ent = read_volatile((table as *const u64).add(index));
    if ent & PTE_VALID != 0 && ent & PTE_TABLE != 0 {
        return Ok((ent & !0xfff) as usize);
    }
    let page = PhysAllocator::alloc().ok_or(())?;
    zero_page(page);
    write_volatile(
        (table as *mut u64).add(index),
        (page as u64) | PTE_VALID | PTE_TABLE,
    );
    Ok(page)
}

unsafe fn zero_page(addr: usize) {
    let p = addr as *mut u64;
    for i in 0..(PAGE_SIZE / 8) {
        write_volatile(p.add(i), 0);
    }
}

pub fn noaccess_vaddr() -> usize {
    unsafe { NOACCESS_VA }
}

pub fn provoke_data_abort() {
    let p = noaccess_vaddr() as *mut u64;
    unsafe {
        let _ = read_volatile(p);
    }
}

fn print_hex(v: u64) {
    const HEX: &[u8] = b"0123456789abcdef";
    veltrix_uart::print("0x");
    for shift in (0..64).rev().step_by(4) {
        let s = [HEX[((v >> shift) & 0xf) as usize]];
        if let Ok(t) = core::str::from_utf8(&s) {
            veltrix_uart::print(t);
        }
    }
}
