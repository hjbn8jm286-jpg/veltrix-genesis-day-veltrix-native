#![no_std]

//! ARM64 4K translation (TTBR0_EL1) with EL1 kernel identity map + per-process EL0 AddressSpace,
//! dynamic L3 page-table allocation & empty-L3 reclamation on unmap, PTE_SW_OWNED ownership bit,
//! VirtIO-MMIO EL1-only device mapping, shared-memory page mapping/unmapping, and ASID wrap TLB flush.

use core::arch::asm;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use veltrix_pmm::{PhysAllocator, PAGE_SIZE};
use veltrix_uart;

const PTE_VALID: u64 = 1;
const PTE_TABLE: u64 = 1 << 1; // Table at L0-L2; Page at L3
const PTE_BLOCK: u64 = 0; // Block at L1-L2 when VALID=1, bit1=0
const PTE_ATTR_DEV: u64 = 0 << 2;
const PTE_ATTR_MEM: u64 = 1 << 2;
const PTE_ATTR_MEM_NC: u64 = 2 << 2;
const PTE_AP_EL1_RW: u64 = 0b00 << 6; // EL1 RW, EL0 no access
const PTE_AP_EL0_RW: u64 = 0b01 << 6; // EL1 RW, EL0 RW
const PTE_AP_EL0_RO: u64 = 0b11 << 6; // EL1 RO, EL0 RO
const PTE_SH_INNER: u64 = 0b11 << 8;
const PTE_AF: u64 = 1 << 10;
const PTE_NG: u64 = 1 << 11; // Non-global (ASID-tagged)
const PTE_PXN: u64 = 1 << 53; // Privileged Execute Never
const PTE_UXN: u64 = 1 << 54; // Unprivileged (EL0) Execute Never
/// ARMv8-A Stage-1 software-reserved descriptor bit (ignored by MMU hardware when TCR PBHA=0).
/// Marks private user pages owned by this AddressSpace so `destroy()` and `unmap_user_page()`
/// reclaim physical pages accurately without fixed-size static tracking arrays.
const PTE_SW_OWNED: u64 = 1 << 55;
const BLOCK_2M: usize = 2 * 1024 * 1024;
const ADDR_MASK_4K: u64 = 0x0000_FFFF_FFFF_F000;

/// User virtual address windows (strictly disjoint from MMIO 0x0800_0000..0x0A20_0000 and DRAM >= 0x4000_0000).
pub const USER_VA_MIN: usize = 0x0000_0000_0001_0000;
pub const USER_VA_LOW_MAX: usize = 0x0000_0000_07FF_0000;
pub const USER_VA_HIGH_MIN: usize = 0x0000_0000_1000_0000;
pub const USER_VA_HIGH_MAX: usize = 0x0000_0000_3FFF_0000;

/// Dedicated capability-gated framebuffer VA window inside USER_VA_HIGH (disjoint from V-SHM).
pub const USER_FB_BASE: usize = 0x0000_0000_1800_0000;
pub const USER_FB_END: usize = 0x0000_0000_1C00_0000;

/// Anonymous runtime mappings. This window sits above the fixed user stack and below the framebuffer.
pub const USER_ANON_BASE: usize = 0x0000_0000_1000_0000;
pub const USER_ANON_END: usize = 0x0000_0000_1800_0000;

/// Auto-allocation window for V-SHM mappings inside each user AddressSpace.
pub const USER_SHM_BASE: usize = 0x0000_0000_2000_0000;
pub const USER_SHM_END: usize = 0x0000_0000_3C00_0000;

/// Default per-process accounting ceilings (prevents single runaway process from starving kernel PMM).
/// Unlike static arrays, unused capacity costs 0 bytes of `.bss` and freed L3 tables are reclaimed immediately.
pub const DEFAULT_MAX_PT_PAGES: usize = 512;
pub const DEFAULT_MAX_USER_PAGES: usize = 8192;

static mut ROOT_TABLE: usize = 0;
static mut KERNEL_L1: usize = 0;
static mut KERNEL_DEV_L2: usize = 0;
static mut NOACCESS_VA: usize = 0;
static NEXT_ASID: AtomicU16 = AtomicU16::new(1);
pub static ASID_WRAPS: AtomicU64 = AtomicU64::new(0);
pub static PT_PAGES_ALLOCATED: AtomicU64 = AtomicU64::new(0);
pub static PT_PAGES_RECLAIMED: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageFlags {
    pub read: bool,
    pub write: bool,
    pub exec: bool,
}

impl PageFlags {
    pub const USER_RX: Self = Self {
        read: true,
        write: false,
        exec: true,
    };
    pub const USER_RO: Self = Self {
        read: true,
        write: false,
        exec: false,
    };
    pub const USER_RW: Self = Self {
        read: true,
        write: true,
        exec: false,
    };
}

pub fn is_user_va(va: usize) -> bool {
    (va >= USER_VA_MIN && va < USER_VA_LOW_MAX)
        || (va >= USER_VA_HIGH_MIN && va < USER_VA_HIGH_MAX)
}

pub fn is_user_range(va: usize, len: usize) -> bool {
    if len == 0 {
        return is_user_va(va);
    }
    let Some(end) = va.checked_add(len) else {
        return false;
    };
    let in_low = va >= USER_VA_MIN && end <= USER_VA_LOW_MAX;
    let in_high = va >= USER_VA_HIGH_MIN && end <= USER_VA_HIGH_MAX;
    in_low || in_high
}

pub unsafe fn init_identity(ram_start: usize, ram_end: usize) -> Result<(), ()> {
    veltrix_uart::print("[vmm] building tables\r\n");
    let l0 = PhysAllocator::alloc().ok_or(())?;
    zero_page(l0);
    ROOT_TABLE = l0;

    // Devices: GIC + PL011 UART + VirtIO-MMIO (0x0800_0000..0x0A20_0000) as EL1-only 2MiB device blocks.
    veltrix_uart::print("[vmm] map devices (GIC+UART+VirtIO-MMIO)\r\n");
    let mut da = 0x0800_0000usize;
    let dend = 0x0A20_0000usize;
    while da < dend {
        map_block_2m(l0, da, da, true)?;
        da += BLOCK_2M;
    }

    // Kernel RAM: EL1-only 2MiB blocks (AP=00, UXN=1 so EL0 cannot read/write/execute kernel RAM).
    veltrix_uart::print("[vmm] map ram blocks\r\n");
    let mut a = ram_start & !(BLOCK_2M - 1);
    let end = (ram_end + BLOCK_2M - 1) & !(BLOCK_2M - 1);
    while a < end {
        map_block_2m(l0, a, a, false)?;
        a += BLOCK_2M;
    }

    // Remember kernel L1 and low device L2 so per-process AddressSpaces can clone kernel entries.
    let l1_ent = read_volatile((l0 as *const u64).add(0));
    KERNEL_L1 = (l1_ent & ADDR_MASK_4K) as usize;
    let dev_l2_ent = read_volatile((KERNEL_L1 as *const u64).add(0));
    KERNEL_DEV_L2 = (dev_l2_ent & ADDR_MASK_4K) as usize;

    // Unmapped VA for Pulse 0.0.2 data abort selftest.
    NOACCESS_VA = 0x0000_0001_0000_0000;

    veltrix_uart::print("[vmm] enabling MMU\r\n");
    // Attr0=Device-nGnRnE (0x00), Attr1=Normal-WB (0xff), Attr2=Normal-NC (0x44)
    let mair: u64 = 0x00 | (0xff << 8) | (0x44 << 16);
    asm!("msr mair_el1, {0}", in(reg) mair);
    // T0SZ=16 -> 48-bit VA (4-level walk); TG0=4K; WB; InnerSH; IPS=40; EPD1=1.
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
    asm!("tlbi vmalle1is");
    asm!("dsb sy");
    asm!("isb");

    let mut sctlr: u64;
    asm!("mrs {0}, sctlr_el1", out(reg) sctlr);
    sctlr |= (1 << 0) | (1 << 2) | (1 << 12); // M, C, I
    sctlr &= !((1 << 1) | (1 << 19)); // clear A, WXN
    asm!("msr sctlr_el1, {0}", in(reg) sctlr);
    asm!("isb");
    asm!("tlbi vmalle1is");
    asm!("dsb sy");
    asm!("isb");

    veltrix_uart::print("[vmm] MMU on\r\n");
    Ok(())
}

pub fn kernel_ttbr0() -> u64 {
    unsafe { ROOT_TABLE as u64 }
}

/// Ensure a physical RAM/framebuffer range >= 0x4000_0000 is identity-mapped (2 MiB blocks) in EL1.
pub unsafe fn ensure_kernel_mapped_2m(pa_start: usize, size_bytes: usize, device: bool) -> Result<(), ()> {
    if ROOT_TABLE == 0 || size_bytes == 0 || pa_start < 0x4000_0000 {
        return Ok(());
    }
    let mut a = pa_start & !(BLOCK_2M - 1);
    let end = (pa_start.saturating_add(size_bytes).saturating_add(BLOCK_2M - 1)) & !(BLOCK_2M - 1);
    while a < end {
        map_block_2m(ROOT_TABLE, a, a, device)?;
        a += BLOCK_2M;
    }
    flush_tlb_all();
    Ok(())
}

/// Full inner-shareable TLB flush (safe for both UP and SMP).
#[inline]
pub fn flush_tlb_all() {
    unsafe {
        asm!("dsb ishst", options(nostack, preserves_flags));
        asm!("tlbi vmalle1is", options(nostack, preserves_flags));
        asm!("dsb ish", options(nostack, preserves_flags));
        asm!("isb", options(nostack, preserves_flags));
    }
}

/// Flush TLB entries for a specific ASID across the inner-shareable domain.
#[inline]
pub fn flush_tlb_asid(asid: u16) {
    let val = (asid as u64) << 48;
    unsafe {
        asm!("dsb ishst", options(nostack, preserves_flags));
        asm!("tlbi aside1is, {0}", in(reg) val, options(nostack, preserves_flags));
        asm!("dsb ish", options(nostack, preserves_flags));
        asm!("isb", options(nostack, preserves_flags));
    }
}

/// Switch active TTBR0_EL1 (ASID + L0 PA) with full TLB synchronization.
pub fn activate_ttbr0(ttbr0: u64) {
    unsafe {
        let cur: u64;
        asm!("mrs {0}, ttbr0_el1", out(reg) cur, options(nostack, preserves_flags));
        if cur == ttbr0 {
            return;
        }
        asm!("dsb ish", options(nostack, preserves_flags));
        asm!("msr ttbr0_el1, {0}", in(reg) ttbr0, options(nostack, preserves_flags));
        asm!("isb", options(nostack, preserves_flags));
        asm!("tlbi vmalle1is", options(nostack, preserves_flags));
        asm!("dsb sy", options(nostack, preserves_flags));
        asm!("isb", options(nostack, preserves_flags));
    }
}

/// Clean D-cache to PoU and invalidate I-cache after writing executable user code.
pub fn sync_icache_range(pa: usize, len: usize) {
    let mut a = pa & !63;
    let end = (pa + len + 63) & !63;
    unsafe {
        while a < end {
            asm!("dc cvau, {0}", in(reg) a, options(nostack, preserves_flags));
            a += 64;
        }
        asm!("dsb ish", options(nostack, preserves_flags));
        asm!("ic iallu", options(nostack, preserves_flags));
        asm!("dsb ish", options(nostack, preserves_flags));
        asm!("isb", options(nostack, preserves_flags));
    }
}

/// Clean D-cache to PoC across `[va .. va + len)` so non-coherent/display scanout sees latest pixels.
pub fn clean_dcache_range(va: usize, len: usize) {
    if len == 0 {
        return;
    }
    let mut a = va & !63;
    let end = va.saturating_add(len).saturating_add(63) & !63;
    unsafe {
        while a < end {
            asm!("dc cvac, {0}", in(reg) a, options(nostack, preserves_flags));
            a += 64;
        }
        asm!("dsb sy", options(nostack, preserves_flags));
    }
}

/// Independent per-process virtual address space (own L0/L1/L2/L3 + ASID).
/// Uses structural L2->L3 page-table traversal + `PTE_SW_OWNED` instead of fixed static arrays.
pub struct AddressSpace {
    pub l0_pa: usize,
    pub asid: u16,
    pub pt_pages_used: usize,
    pub user_pages_used: usize,
    pub max_pt_pages: usize,
    pub max_user_pages: usize,
}

impl AddressSpace {
    pub const fn empty() -> Self {
        Self {
            l0_pa: 0,
            asid: 0,
            pt_pages_used: 0,
            user_pages_used: 0,
            max_pt_pages: DEFAULT_MAX_PT_PAGES,
            max_user_pages: DEFAULT_MAX_USER_PAGES,
        }
    }

    pub fn ttbr0(&self) -> u64 {
        ((self.asid as u64) << 48) | ((self.l0_pa as u64) & ADDR_MASK_4K)
    }

    pub fn set_limits(&mut self, max_pt_pages: usize, max_user_pages: usize) {
        self.max_pt_pages = max_pt_pages.max(3);
        self.max_user_pages = max_user_pages;
    }

    pub fn new_user() -> Result<Self, ()> {
        let mut space = Self::empty();
        let l0 = PhysAllocator::alloc().ok_or(())?;
        let l1 = match PhysAllocator::alloc() {
            Some(p) => p,
            None => {
                let _ = PhysAllocator::free(l0);
                return Err(());
            }
        };
        let l2_low = match PhysAllocator::alloc() {
            Some(p) => p,
            None => {
                let _ = PhysAllocator::free(l0);
                let _ = PhysAllocator::free(l1);
                return Err(());
            }
        };

        unsafe {
            zero_page(l0);
            zero_page(l1);
            zero_page(l2_low);

            // L0[0] -> private L1
            write_volatile((l0 as *mut u64).add(0), (l1 as u64) | PTE_VALID | PTE_TABLE);
            // Share kernel L1[1..512] (kernel RAM >= 0x4000_0000, EL1-only AP=00 + UXN=1)
            for i in 1..512 {
                let ent = read_volatile((KERNEL_L1 as *const u64).add(i));
                if ent != 0 {
                    write_volatile((l1 as *mut u64).add(i), ent);
                }
            }
            // L1[0] -> private L2 for 0x0000_0000..0x3FFF_FFFF
            write_volatile(
                (l1 as *mut u64).add(0),
                (l2_low as u64) | PTE_VALID | PTE_TABLE,
            );
            // Copy EL1-only device block entries (0x0800_0000..0x0A20_0000 => L2 indices 0x40..0x51)
            for i in 0x40..0x51 {
                let ent = read_volatile((KERNEL_DEV_L2 as *const u64).add(i));
                if ent != 0 {
                    write_volatile((l2_low as *mut u64).add(i), ent);
                }
            }
        }

        let mut asid = NEXT_ASID.fetch_add(1, Ordering::AcqRel);
        if asid == 0 || asid >= 255 {
            NEXT_ASID.store(1, Ordering::Release);
            asid = 1;
            ASID_WRAPS.fetch_add(1, Ordering::Relaxed);
            flush_tlb_all();
        }
        flush_tlb_asid(asid);

        space.l0_pa = l0;
        space.asid = asid;
        space.pt_pages_used = 3; // l0, l1, l2_low
        PT_PAGES_ALLOCATED.fetch_add(3, Ordering::Relaxed);
        Ok(space)
    }

    #[inline]
    fn is_kernel_device_l2_idx(i2: usize) -> bool {
        (0x40..0x51).contains(&i2)
    }

    unsafe fn get_or_alloc_l3(&mut self, l2: usize, i2: usize) -> Result<(usize, bool), ()> {
        let l3_ent = read_volatile((l2 as *const u64).add(i2));
        if (l3_ent & PTE_VALID) != 0 && (l3_ent & PTE_TABLE) != 0 {
            return Ok(((l3_ent & ADDR_MASK_4K) as usize, false));
        }
        if (l3_ent & PTE_VALID) != 0 {
            return Err(());
        }
        if self.pt_pages_used >= self.max_pt_pages {
            return Err(());
        }
        let page = PhysAllocator::alloc().ok_or(())?;
        zero_page(page);
        write_volatile((l2 as *mut u64).add(i2), (page as u64) | PTE_VALID | PTE_TABLE);
        self.pt_pages_used += 1;
        PT_PAGES_ALLOCATED.fetch_add(1, Ordering::Relaxed);
        Ok((page, true))
    }

    unsafe fn free_l3_if_empty(&mut self, l2: usize, i2: usize, l3: usize) {
        let mut empty = true;
        for k in 0..512usize {
            if (read_volatile((l3 as *const u64).add(k)) & PTE_VALID) != 0 {
                empty = false;
                break;
            }
        }
        if empty {
            write_volatile((l2 as *mut u64).add(i2), 0);
            flush_tlb_asid(self.asid);
            let _ = PhysAllocator::free(l3);
            self.pt_pages_used = self.pt_pages_used.saturating_sub(1);
            PT_PAGES_RECLAIMED.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Allocate a fresh zeroed 4 KiB page and map it at `va` with `flags` (W^X enforced).
    pub fn alloc_and_map_user_page(&mut self, va: usize, flags: PageFlags) -> Result<usize, ()> {
        if self.user_pages_used >= self.max_user_pages {
            return Err(());
        }
        let pa = PhysAllocator::alloc().ok_or(())?;
        unsafe {
            // Drop stale cache lines from the previous owner, then publish zeros.
            // A plain store is not enough when that owner's lines can write back later.
            discard_and_zero_page(pa);
        }
        if self.map_user_page(va, pa, flags, true).is_err() {
            let _ = PhysAllocator::free(pa);
            return Err(());
        }
        Ok(pa)
    }

    /// Map an existing 4 KiB physical page `pa` at `va` in this user address space.
    /// Fails if `va` is already mapped or quotas/PMM are exhausted (with clean L3 rollback).
    pub fn map_user_page(
        &mut self,
        va: usize,
        pa: usize,
        flags: PageFlags,
        owned: bool,
    ) -> Result<(), ()> {
        if va % PAGE_SIZE != 0 || pa % PAGE_SIZE != 0 || !is_user_va(va) {
            return Err(());
        }
        if flags.write && flags.exec {
            return Err(());
        }
        if owned && self.user_pages_used >= self.max_user_pages {
            return Err(());
        }

        let i0 = (va >> 39) & 0x1ff;
        let i1 = (va >> 30) & 0x1ff;
        let i2 = (va >> 21) & 0x1ff;
        let i3 = (va >> 12) & 0x1ff;
        if i0 != 0 || i1 != 0 || Self::is_kernel_device_l2_idx(i2) {
            return Err(());
        }

        unsafe {
            let l1_ent = read_volatile((self.l0_pa as *const u64).add(0));
            let l1 = (l1_ent & ADDR_MASK_4K) as usize;
            let l2_ent = read_volatile((l1 as *const u64).add(0));
            let l2 = (l2_ent & ADDR_MASK_4K) as usize;

            let (l3, fresh_l3) = self.get_or_alloc_l3(l2, i2)?;
            let existing = read_volatile((l3 as *const u64).add(i3));
            if (existing & PTE_VALID) != 0 {
                if fresh_l3 {
                    self.free_l3_if_empty(l2, i2, l3);
                }
                return Err(());
            }

            let mut attr = PTE_VALID
                | PTE_TABLE
                | PTE_AF
                | PTE_SH_INNER
                | PTE_NG
                | PTE_ATTR_MEM
                | PTE_PXN
                | ((pa as u64) & ADDR_MASK_4K);
            if owned {
                attr |= PTE_SW_OWNED;
            }
            if flags.write {
                attr |= PTE_AP_EL0_RW | PTE_UXN;
            } else {
                attr |= PTE_AP_EL0_RO;
                if !flags.exec {
                    attr |= PTE_UXN;
                }
            }
            write_volatile((l3 as *mut u64).add(i3), attr);
            asm!("dsb ishst", options(nostack, preserves_flags));
        }
        if owned {
            self.user_pages_used += 1;
        }
        Ok(())
    }

    /// Map a 4 KiB physical page of the linear framebuffer into EL0 (`USER_FB_BASE..USER_FB_END`),
    /// never marked `PTE_SW_OWNED` (unowned physical device/reserved buffer).
    pub fn map_user_fb_page(&mut self, va: usize, pa: usize, cacheable: bool) -> Result<(), ()> {
        if va % PAGE_SIZE != 0 || pa % PAGE_SIZE != 0 {
            return Err(());
        }
        if va < USER_FB_BASE || va >= USER_FB_END {
            return Err(());
        }
        let i0 = (va >> 39) & 0x1ff;
        let i1 = (va >> 30) & 0x1ff;
        let i2 = (va >> 21) & 0x1ff;
        let i3 = (va >> 12) & 0x1ff;
        if i0 != 0 || i1 != 0 || Self::is_kernel_device_l2_idx(i2) {
            return Err(());
        }
        unsafe {
            let l1_ent = read_volatile((self.l0_pa as *const u64).add(0));
            let l1 = (l1_ent & ADDR_MASK_4K) as usize;
            let l2_ent = read_volatile((l1 as *const u64).add(0));
            let l2 = (l2_ent & ADDR_MASK_4K) as usize;

            let (l3, fresh_l3) = self.get_or_alloc_l3(l2, i2)?;
            let existing = read_volatile((l3 as *const u64).add(i3));
            if (existing & PTE_VALID) != 0 {
                if fresh_l3 {
                    self.free_l3_if_empty(l2, i2, l3);
                }
                return Err(());
            }
            let mem_attr = if cacheable { PTE_ATTR_MEM } else { PTE_ATTR_MEM_NC };
            let attr = PTE_VALID
                | PTE_TABLE
                | PTE_AF
                | PTE_SH_INNER
                | PTE_NG
                | mem_attr
                | PTE_PXN
                | PTE_UXN
                | PTE_AP_EL0_RW
                | ((pa as u64) & ADDR_MASK_4K);
            write_volatile((l3 as *mut u64).add(i3), attr);
            asm!("dsb ishst", options(nostack, preserves_flags));
        }
        Ok(())
    }

    /// Unmap a 4 KiB user page at `va`.
    /// Immediately reclaims empty L3 page tables back to `PhysAllocator`.
    /// Does NOT free unowned SHM/FB physical pages; if `PTE_SW_OWNED` was set, frees the owned page too.
    pub fn unmap_user_page(&mut self, va: usize) -> Option<usize> {
        if self.l0_pa == 0 || va % PAGE_SIZE != 0 || !is_user_va(va) {
            return None;
        }
        let i0 = (va >> 39) & 0x1ff;
        let i1 = (va >> 30) & 0x1ff;
        let i2 = (va >> 21) & 0x1ff;
        let i3 = (va >> 12) & 0x1ff;
        if i0 != 0 || i1 != 0 || Self::is_kernel_device_l2_idx(i2) {
            return None;
        }
        unsafe {
            let l1_ent = read_volatile((self.l0_pa as *const u64).add(0));
            if (l1_ent & (PTE_VALID | PTE_TABLE)) != (PTE_VALID | PTE_TABLE) {
                return None;
            }
            let l1 = (l1_ent & ADDR_MASK_4K) as usize;
            let l2_ent = read_volatile((l1 as *const u64).add(0));
            if (l2_ent & (PTE_VALID | PTE_TABLE)) != (PTE_VALID | PTE_TABLE) {
                return None;
            }
            let l2 = (l2_ent & ADDR_MASK_4K) as usize;
            let l3_ent = read_volatile((l2 as *const u64).add(i2));
            if (l3_ent & (PTE_VALID | PTE_TABLE)) != (PTE_VALID | PTE_TABLE) {
                return None;
            }
            let l3 = (l3_ent & ADDR_MASK_4K) as usize;
            let pte = read_volatile((l3 as *const u64).add(i3));
            if (pte & PTE_VALID) == 0 {
                return None;
            }
            write_volatile((l3 as *mut u64).add(i3), 0);
            flush_tlb_asid(self.asid);

            let pa = (pte & ADDR_MASK_4K) as usize;
            if (pte & PTE_SW_OWNED) != 0 {
                let _ = PhysAllocator::free(pa);
                self.user_pages_used = self.user_pages_used.saturating_sub(1);
            }
            self.free_l3_if_empty(l2, i2, l3);
            Some(pa)
        }
    }

    /// Map `num_pages` of fresh physical pages at a free virtual range in the anonymous window.
    /// Pages are not executable. A failed page in the middle is unmapped before returning.
    pub fn map_anon(&mut self, num_pages: usize) -> Result<usize, ()> {
        let base = self.find_free_va(USER_ANON_BASE, USER_ANON_END, num_pages).ok_or(())?;
        for i in 0..num_pages {
            if self
                .alloc_and_map_user_page(base + i * PAGE_SIZE, PageFlags::USER_RW)
                .is_err()
            {
                for j in 0..i {
                    let _ = self.unmap_user_page(base + j * PAGE_SIZE);
                }
                return Err(());
            }
        }
        Ok(base)
    }

    /// Unmap an anonymous range. Every page must already be mapped; otherwise nothing is released.
    pub fn unmap_anon(&mut self, va: usize, num_pages: usize) -> Result<(), ()> {
        if num_pages == 0 || va % PAGE_SIZE != 0 {
            return Err(());
        }
        let bytes = num_pages.checked_mul(PAGE_SIZE).ok_or(())?;
        let end = va.checked_add(bytes).ok_or(())?;
        if va < USER_ANON_BASE || end > USER_ANON_END {
            return Err(());
        }
        for i in 0..num_pages {
            if self.translate_user(va + i * PAGE_SIZE).is_none() {
                return Err(());
            }
        }
        for i in 0..num_pages {
            if self.unmap_user_page(va + i * PAGE_SIZE).is_none() {
                return Err(());
            }
        }
        Ok(())
    }

    fn find_free_va(&self, window_base: usize, window_end: usize, num_pages: usize) -> Option<usize> {
        if num_pages == 0 {
            return None;
        }
        let need_bytes = num_pages.checked_mul(PAGE_SIZE)?;
        let mut base = window_base;
        while base.checked_add(need_bytes)? <= window_end {
            let mut ok = true;
            for i in 0..num_pages {
                if self.translate_user(base + i * PAGE_SIZE).is_some() {
                    ok = false;
                    base = base + (i + 1) * PAGE_SIZE;
                    break;
                }
            }
            if ok {
                return Some(base);
            }
        }
        None
    }

    /// Find a contiguous unmapped VA range of `num_pages` inside `USER_SHM_BASE..USER_SHM_END`.
    pub fn find_free_shm_va(&self, num_pages: usize) -> Option<usize> {
        if num_pages == 0 {
            return None;
        }
        let need_bytes = num_pages.checked_mul(PAGE_SIZE)?;
        let mut base = USER_SHM_BASE;
        while base + need_bytes <= USER_SHM_END {
            let mut ok = true;
            for i in 0..num_pages {
                if self.translate_user(base + i * PAGE_SIZE).is_some() {
                    ok = false;
                    base = base + (i + 2) * PAGE_SIZE;
                    break;
                }
            }
            if ok {
                return Some(base);
            }
        }
        None
    }

    /// Translate a user virtual address and return `(physical_addr, PageFlags)`.
    /// Returns `None` if unmapped or not EL0-accessible.
    pub fn translate_user(&self, va: usize) -> Option<(usize, PageFlags)> {
        if self.l0_pa == 0 || !is_user_va(va) {
            return None;
        }
        let i0 = (va >> 39) & 0x1ff;
        let i1 = (va >> 30) & 0x1ff;
        let i2 = (va >> 21) & 0x1ff;
        let i3 = (va >> 12) & 0x1ff;
        if i0 != 0 || i1 != 0 || Self::is_kernel_device_l2_idx(i2) {
            return None;
        }
        unsafe {
            let l1_ent = read_volatile((self.l0_pa as *const u64).add(0));
            if (l1_ent & (PTE_VALID | PTE_TABLE)) != (PTE_VALID | PTE_TABLE) {
                return None;
            }
            let l1 = (l1_ent & ADDR_MASK_4K) as usize;
            let l2_ent = read_volatile((l1 as *const u64).add(0));
            if (l2_ent & (PTE_VALID | PTE_TABLE)) != (PTE_VALID | PTE_TABLE) {
                return None;
            }
            let l2 = (l2_ent & ADDR_MASK_4K) as usize;
            let l3_ent = read_volatile((l2 as *const u64).add(i2));
            if (l3_ent & (PTE_VALID | PTE_TABLE)) != (PTE_VALID | PTE_TABLE) {
                return None;
            }
            let l3 = (l3_ent & ADDR_MASK_4K) as usize;
            let pte = read_volatile((l3 as *const u64).add(i3));
            if (pte & (PTE_VALID | PTE_TABLE)) != (PTE_VALID | PTE_TABLE) {
                return None;
            }
            let ap = (pte >> 6) & 0b11;
            if (ap & 1) == 0 {
                return None;
            }
            let pa_page = (pte & ADDR_MASK_4K) as usize;
            let flags = PageFlags {
                read: true,
                write: ap == 0b01,
                exec: (pte & PTE_UXN) == 0,
            };
            Some((pa_page + (va & (PAGE_SIZE - 1)), flags))
        }
    }

    pub fn copy_from_user(&self, user_va: usize, dst: &mut [u8]) -> Result<(), ()> {
        if !is_user_range(user_va, dst.len()) {
            return Err(());
        }
        let mut copied = 0usize;
        while copied < dst.len() {
            let cur_va = user_va + copied;
            let (pa, flags) = self.translate_user(cur_va).ok_or(())?;
            if !flags.read {
                return Err(());
            }
            let page_rem = PAGE_SIZE - (cur_va & (PAGE_SIZE - 1));
            let chunk = (dst.len() - copied).min(page_rem);
            unsafe {
                core::ptr::copy_nonoverlapping(pa as *const u8, dst.as_mut_ptr().add(copied), chunk);
            }
            copied += chunk;
        }
        Ok(())
    }

    pub fn is_user_range_readable(&self, user_va: usize, len: usize) -> bool {
        if !is_user_range(user_va, len) {
            return false;
        }
        let mut checked = 0usize;
        while checked < len {
            let cur_va = user_va + checked;
            let Some((_pa, flags)) = self.translate_user(cur_va) else {
                return false;
            };
            if !flags.read {
                return false;
            }
            let page_rem = PAGE_SIZE - (cur_va & (PAGE_SIZE - 1));
            checked += (len - checked).min(page_rem);
        }
        true
    }

    pub fn is_user_range_writable(&self, user_va: usize, len: usize) -> bool {
        if !is_user_range(user_va, len) {
            return false;
        }
        let mut checked = 0usize;
        while checked < len {
            let cur_va = user_va + checked;
            let Some((_pa, flags)) = self.translate_user(cur_va) else {
                return false;
            };
            if !flags.write {
                return false;
            }
            let page_rem = PAGE_SIZE - (cur_va & (PAGE_SIZE - 1));
            checked += (len - checked).min(page_rem);
        }
        true
    }

    pub fn copy_to_user(&self, user_va: usize, src: &[u8]) -> Result<(), ()> {
        if !is_user_range(user_va, src.len()) {
            return Err(());
        }
        let mut copied = 0usize;
        while copied < src.len() {
            let cur_va = user_va + copied;
            let (pa, flags) = self.translate_user(cur_va).ok_or(())?;
            if !flags.write {
                return Err(());
            }
            let page_rem = PAGE_SIZE - (cur_va & (PAGE_SIZE - 1));
            let chunk = (src.len() - copied).min(page_rem);
            unsafe {
                core::ptr::copy_nonoverlapping(src.as_ptr().add(copied), pa as *mut u8, chunk);
            }
            copied += chunk;
        }
        Ok(())
    }

    /// Walk private L2->L3 page tables and free all `PTE_SW_OWNED` user pages and all private PT pages.
    /// Switches TTBR0 back to `kernel_ttbr0()` ONLY if this address space is currently active.
    pub fn destroy(&mut self) {
        if self.l0_pa == 0 {
            return;
        }
        let old_asid = self.asid;
        let my_ttbr0 = self.ttbr0();
        let cur_ttbr0: u64;
        unsafe {
            asm!("mrs {0}, ttbr0_el1", out(reg) cur_ttbr0, options(nostack, preserves_flags));
        }
        if cur_ttbr0 == my_ttbr0 {
            activate_ttbr0(kernel_ttbr0());
        }
        flush_tlb_asid(old_asid);

        unsafe {
            let l0 = self.l0_pa;
            let l1_ent = read_volatile((l0 as *const u64).add(0));
            if (l1_ent & (PTE_VALID | PTE_TABLE)) == (PTE_VALID | PTE_TABLE) {
                let l1 = (l1_ent & ADDR_MASK_4K) as usize;
                let l2_ent = read_volatile((l1 as *const u64).add(0));
                if (l2_ent & (PTE_VALID | PTE_TABLE)) == (PTE_VALID | PTE_TABLE) {
                    let l2 = (l2_ent & ADDR_MASK_4K) as usize;
                    for i2 in 0..512usize {
                        if Self::is_kernel_device_l2_idx(i2) {
                            continue;
                        }
                        let l3_ent = read_volatile((l2 as *const u64).add(i2));
                        if (l3_ent & (PTE_VALID | PTE_TABLE)) == (PTE_VALID | PTE_TABLE) {
                            let l3 = (l3_ent & ADDR_MASK_4K) as usize;
                            for i3 in 0..512usize {
                                let pte = read_volatile((l3 as *const u64).add(i3));
                                if (pte & PTE_VALID) != 0 && (pte & PTE_SW_OWNED) != 0 {
                                    let _ = PhysAllocator::free((pte & ADDR_MASK_4K) as usize);
                                }
                            }
                            let _ = PhysAllocator::free(l3);
                            PT_PAGES_RECLAIMED.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    let _ = PhysAllocator::free(l2);
                    PT_PAGES_RECLAIMED.fetch_add(1, Ordering::Relaxed);
                }
                let _ = PhysAllocator::free(l1);
                PT_PAGES_RECLAIMED.fetch_add(1, Ordering::Relaxed);
            }
            let _ = PhysAllocator::free(l0);
            PT_PAGES_RECLAIMED.fetch_add(1, Ordering::Relaxed);
        }

        self.pt_pages_used = 0;
        self.user_pages_used = 0;
        self.l0_pa = 0;
        self.asid = 0;
    }
}

unsafe fn map_block_2m(l0: usize, va: usize, pa: usize, device: bool) -> Result<(), ()> {
    let i0 = (va >> 39) & 0x1ff;
    let i1 = (va >> 30) & 0x1ff;
    let i2 = (va >> 21) & 0x1ff;
    let l1 = walk_or_alloc_table(l0, i0)?;
    let l2 = walk_or_alloc_table(l1, i1)?;
    let mut attr = PTE_VALID
        | PTE_BLOCK
        | PTE_AF
        | PTE_AP_EL1_RW
        | PTE_SH_INNER
        | PTE_UXN
        | ((pa as u64) & !0x1fffff);
    attr |= if device { PTE_ATTR_DEV } else { PTE_ATTR_MEM };
    if device {
        attr |= PTE_PXN;
    }
    write_volatile((l2 as *mut u64).add(i2), attr);
    Ok(())
}

unsafe fn walk_or_alloc_table(table: usize, index: usize) -> Result<usize, ()> {
    let ent = read_volatile((table as *const u64).add(index));
    if ent & PTE_VALID != 0 && ent & PTE_TABLE != 0 {
        return Ok((ent & ADDR_MASK_4K) as usize);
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

unsafe fn discard_and_zero_page(addr: usize) {
    let end = addr + PAGE_SIZE;
    let mut a = addr;
    while a < end {
        asm!("dc civac, {0}", in(reg) a, options(nostack, preserves_flags));
        a += 64;
    }
    asm!("dsb sy", options(nostack, preserves_flags));
    zero_page(addr);
    a = addr;
    while a < end {
        asm!("dc civac, {0}", in(reg) a, options(nostack, preserves_flags));
        a += 64;
    }
    asm!("dsb sy", options(nostack, preserves_flags));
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
