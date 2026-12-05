#![no_std]

//! Kernel Coalescing Slab Heap + `core::alloc::GlobalAlloc` over PMM pages.
//! - IRQ-safe via DAIF masking (zero races with timer/VirtIO IRQs).
//! - Block splitting and bidirectional physical coalescing within slabs.
//! - Automatic reclamation of empty non-pinned slabs back to `PhysAllocator`.
//! - Scrubs freed allocations to zero before coalescing.
//! - Backwards-compatible `init()`, `alloc()`, `free()` helpers preserved.

use core::alloc::{GlobalAlloc, Layout};
use core::arch::asm;
use core::mem::size_of;
use core::ptr::{self, addr_of_mut, null_mut};
use core::sync::atomic::{AtomicU64, Ordering};
use veltrix_pmm::{PhysAllocator, PAGE_SIZE};
use veltrix_uart;

pub static HEAP_ALLOC: AtomicU64 = AtomicU64::new(0);
pub static HEAP_FREE: AtomicU64 = AtomicU64::new(0);
pub static HEAP_OOM: AtomicU64 = AtomicU64::new(0);
pub static HEAP_COALESCES: AtomicU64 = AtomicU64::new(0);
pub static HEAP_PAGES_HELD: AtomicU64 = AtomicU64::new(0);
pub static HEAP_PAGES_RECLAIMED: AtomicU64 = AtomicU64::new(0);
pub static HEAP_LIVE_BYTES: AtomicU64 = AtomicU64::new(0);
pub static HEAP_PEAK_BYTES: AtomicU64 = AtomicU64::new(0);

const SLAB_MAGIC: u64 = 0x5648_534C_4142_3031; // "VHSLAB01"
const BLK_MAGIC: u32 = 0x5642_4C4B;           // "VBLK"

#[repr(C, align(16))]
struct SlabHdr {
    magic: u64,
    num_pages: usize,
    total_bytes: usize,
    used_blocks: usize,
    pinned: usize,
    _pad: usize,
    prev: *mut SlabHdr,
    next: *mut SlabHdr,
}
const _: () = assert!(size_of::<SlabHdr>() == 64);

#[repr(C, align(16))]
struct BlockHdr {
    magic: u32,
    free: u32,
    size: usize,
    slab: *mut SlabHdr,
    prev_blk: *mut BlockHdr,
}
const _: () = assert!(size_of::<BlockHdr>() == 32);

#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct AllocMeta {
    blk: *mut BlockHdr,
    user_bytes: usize,
}
const _: () = assert!(size_of::<AllocMeta>() == 16);

#[derive(Clone, Copy, Debug)]
pub struct HeapStats {
    pub live_bytes: u64,
    pub peak_bytes: u64,
    pub pages_held: u64,
    pub pages_reclaimed: u64,
    pub alloc_ops: u64,
    pub free_ops: u64,
    pub coalesces: u64,
    pub ooms: u64,
}

static mut SLABS_HEAD: *mut SlabHdr = null_mut();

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

unsafe fn add_slab(num_pages: usize, pinned: bool) -> *mut SlabHdr {
    let pa = if num_pages == 1 {
        match PhysAllocator::alloc() {
            Some(p) => p,
            None => return null_mut(),
        }
    } else {
        match PhysAllocator::alloc_contiguous(num_pages) {
            Some(p) => p,
            None => return null_mut(),
        }
    };

    let total_bytes = num_pages * PAGE_SIZE;
    let slab = pa as *mut SlabHdr;
    *slab = SlabHdr {
        magic: SLAB_MAGIC,
        num_pages,
        total_bytes,
        used_blocks: 0,
        pinned: if pinned { 1 } else { 0 },
        _pad: 0,
        prev: null_mut(),
        next: *addr_of_mut!(SLABS_HEAD),
    };

    let old_head = *addr_of_mut!(SLABS_HEAD);
    if !old_head.is_null() {
        (*old_head).prev = slab;
    }
    *addr_of_mut!(SLABS_HEAD) = slab;

    let first_blk = (pa + size_of::<SlabHdr>()) as *mut BlockHdr;
    *first_blk = BlockHdr {
        magic: BLK_MAGIC,
        free: 1,
        size: total_bytes - size_of::<SlabHdr>(),
        slab,
        prev_blk: null_mut(),
    };

    HEAP_PAGES_HELD.fetch_add(num_pages as u64, Ordering::Relaxed);
    slab
}

unsafe fn try_alloc_in_slab(slab: *mut SlabHdr, size: usize, align: usize) -> *mut u8 {
    let slab_start = slab as usize;
    let slab_end = slab_start + (*slab).total_bytes;
    let mut cur = (slab_start + size_of::<SlabHdr>()) as *mut BlockHdr;

    while (cur as usize) < slab_end {
        let blk_start = cur as usize;
        let blk_size = (*cur).size;
        if (*cur).magic != BLK_MAGIC || blk_size < size_of::<BlockHdr>() {
            break;
        }
        let blk_end = blk_start + blk_size;
        if (*cur).free != 0 {
            let min_user_raw = match blk_start.checked_add(size_of::<BlockHdr>() + size_of::<AllocMeta>()) {
                Some(v) => v,
                None => break,
            };
            let user_addr = (min_user_raw + align - 1) & !(align - 1);
            let req_end = match user_addr.checked_add(size) {
                Some(v) => (v + 15) & !15,
                None => break,
            };
            if req_end <= blk_end {
                let rem = blk_end - req_end;
                let taken_size = if rem >= size_of::<BlockHdr>() + 16 {
                    let rem_blk = req_end as *mut BlockHdr;
                    *rem_blk = BlockHdr {
                        magic: BLK_MAGIC,
                        free: 1,
                        size: rem,
                        slab,
                        prev_blk: cur,
                    };
                    if blk_end < slab_end {
                        let after = blk_end as *mut BlockHdr;
                        if (*after).magic == BLK_MAGIC {
                            (*after).prev_blk = rem_blk;
                        }
                    }
                    req_end - blk_start
                } else {
                    blk_end - blk_start
                };

                (*cur).free = 0;
                (*cur).size = taken_size;
                (*slab).used_blocks += 1;

                let meta = (user_addr - size_of::<AllocMeta>()) as *mut AllocMeta;
                *meta = AllocMeta {
                    blk: cur,
                    user_bytes: taken_size,
                };

                let live = HEAP_LIVE_BYTES.fetch_add(taken_size as u64, Ordering::Relaxed)
                    + (taken_size as u64);
                let mut peak = HEAP_PEAK_BYTES.load(Ordering::Relaxed);
                while live > peak {
                    match HEAP_PEAK_BYTES.compare_exchange_weak(
                        peak,
                        live,
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    ) {
                        Ok(_) => break,
                        Err(actual) => peak = actual,
                    }
                }
                HEAP_ALLOC.fetch_add(1, Ordering::Relaxed);
                return user_addr as *mut u8;
            }
        }
        cur = blk_end as *mut BlockHdr;
    }
    null_mut()
}

unsafe fn reclaim_slab_if_empty(slab: *mut SlabHdr) {
    if slab.is_null()
        || (*slab).magic != SLAB_MAGIC
        || (*slab).used_blocks != 0
        || (*slab).pinned != 0
    {
        return;
    }
    let prev = (*slab).prev;
    let next = (*slab).next;
    if !prev.is_null() {
        (*prev).next = next;
    } else {
        *addr_of_mut!(SLABS_HEAD) = next;
    }
    if !next.is_null() {
        (*next).prev = prev;
    }
    let npages = (*slab).num_pages;
    let pa = slab as usize;
    ptr::write_bytes(pa as *mut u8, 0, size_of::<SlabHdr>());
    if PhysAllocator::free_contiguous(pa, npages).is_ok() {
        HEAP_PAGES_HELD.fetch_sub(npages as u64, Ordering::Relaxed);
        HEAP_PAGES_RECLAIMED.fetch_add(npages as u64, Ordering::Relaxed);
    }
}

pub struct KernelHeap;

unsafe impl GlobalAlloc for KernelHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() == 0 {
            return layout.align().max(16) as *mut u8;
        }
        let align = layout.align().max(16);
        let size = (layout.size().max(16) + 15) & !15;
        let daif = irq_save();

        // Fast path: search existing slabs
        let mut cur_slab = *addr_of_mut!(SLABS_HEAD);
        while !cur_slab.is_null() {
            if (*cur_slab).magic == SLAB_MAGIC {
                let p = try_alloc_in_slab(cur_slab, size, align);
                if !p.is_null() {
                    irq_restore(daif);
                    return p;
                }
            }
            cur_slab = (*cur_slab).next;
        }

        // Grow: allocate enough contiguous pages for this allocation + headers/alignment
        let worst_overhead = size_of::<SlabHdr>() + size_of::<BlockHdr>() + size_of::<AllocMeta>() + align;
        let total_need = size.saturating_add(worst_overhead);
        let need_pages = ((total_need + PAGE_SIZE - 1) / PAGE_SIZE).max(1);
        let new_slab = add_slab(need_pages, false);
        let out = if !new_slab.is_null() {
            try_alloc_in_slab(new_slab, size, align)
        } else {
            null_mut()
        };
        if out.is_null() {
            HEAP_OOM.fetch_add(1, Ordering::Relaxed);
        }
        irq_restore(daif);
        out
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ptr.is_null() || layout.size() == 0 {
            return;
        }
        let daif = irq_save();
        let meta_addr = (ptr as usize).saturating_sub(size_of::<AllocMeta>());
        if meta_addr < 0x4000_0000 {
            irq_restore(daif);
            return;
        }
        let meta = *(meta_addr as *const AllocMeta);
        let mut blk = meta.blk;
        if blk.is_null() || (*blk).magic != BLK_MAGIC {
            irq_restore(daif);
            return;
        }
        if (*blk).free != 0 {
            veltrix_uart::print("[heap] double-free detected\r\n");
            irq_restore(daif);
            return;
        }
        let slab = (*blk).slab;
        if slab.is_null() || (*slab).magic != SLAB_MAGIC {
            irq_restore(daif);
            return;
        }

        let payload_ptr = (blk as usize + size_of::<BlockHdr>()) as *mut u8;
        let payload_len = (*blk).size.saturating_sub(size_of::<BlockHdr>());
        ptr::write_bytes(payload_ptr, 0, payload_len);

        (*blk).free = 1;
        (*slab).used_blocks = (*slab).used_blocks.saturating_sub(1);
        HEAP_LIVE_BYTES.fetch_sub(meta.user_bytes as u64, Ordering::Relaxed);
        HEAP_FREE.fetch_add(1, Ordering::Relaxed);

        let slab_end = (slab as usize) + (*slab).total_bytes;

        // Coalesce forward with physically adjacent free block
        loop {
            let next_addr = (blk as usize) + (*blk).size;
            if next_addr >= slab_end {
                break;
            }
            let next_blk = next_addr as *mut BlockHdr;
            if (*next_blk).magic != BLK_MAGIC || (*next_blk).free == 0 {
                break;
            }
            (*blk).size += (*next_blk).size;
            ptr::write_bytes(next_blk as *mut u8, 0, size_of::<BlockHdr>());
            let after_addr = (blk as usize) + (*blk).size;
            if after_addr < slab_end {
                let after = after_addr as *mut BlockHdr;
                if (*after).magic == BLK_MAGIC {
                    (*after).prev_blk = blk;
                }
            }
            HEAP_COALESCES.fetch_add(1, Ordering::Relaxed);
        }

        // Coalesce backward with physically adjacent free block
        while !(*blk).prev_blk.is_null() {
            let prev = (*blk).prev_blk;
            if (*prev).magic != BLK_MAGIC || (*prev).free == 0 {
                break;
            }
            (*prev).size += (*blk).size;
            ptr::write_bytes(blk as *mut u8, 0, size_of::<BlockHdr>());
            let after_addr = (prev as usize) + (*prev).size;
            if after_addr < slab_end {
                let after = after_addr as *mut BlockHdr;
                if (*after).magic == BLK_MAGIC {
                    (*after).prev_blk = prev;
                }
            }
            blk = prev;
            HEAP_COALESCES.fetch_add(1, Ordering::Relaxed);
        }

        reclaim_slab_if_empty(slab);
        irq_restore(daif);
    }
}

pub unsafe fn init(pages: usize) -> Result<(), ()> {
    let daif = irq_save();
    // Create pinned initial contiguous slab(s) if `pages > 0`.
    // Keep in bounded chunks so large initial pages don't require huge contiguous span,
    // and mark initial pages pinned so PMM exhaustion selftest preserves exact free_pages baseline.
    let mut rem = pages;
    while rem > 0 {
        let take = rem.min(8);
        if add_slab(take, true).is_null() {
            irq_restore(daif);
            return Err(());
        }
        rem -= take;
    }
    irq_restore(daif);
    veltrix_uart::print("[heap] coalescing slabs initialized pages=");
    print_u64(pages as u64);
    veltrix_uart::print("\r\n");
    Ok(())
}

/// Legacy helper preserving Pulse selftest compatibility (`alloc`/`free`).
pub unsafe fn alloc(size: usize) -> *mut u8 {
    let Ok(layout) = Layout::from_size_align(size.max(16), 16) else {
        return null_mut();
    };
    KernelHeap.alloc(layout)
}

pub unsafe fn free(ptr: *mut u8) {
    if ptr.is_null() {
        return;
    }
    let Ok(layout) = Layout::from_size_align(16, 16) else {
        return;
    };
    KernelHeap.dealloc(ptr, layout);
}

pub fn stats() -> HeapStats {
    HeapStats {
        live_bytes: HEAP_LIVE_BYTES.load(Ordering::Relaxed),
        peak_bytes: HEAP_PEAK_BYTES.load(Ordering::Relaxed),
        pages_held: HEAP_PAGES_HELD.load(Ordering::Relaxed),
        pages_reclaimed: HEAP_PAGES_RECLAIMED.load(Ordering::Relaxed),
        alloc_ops: HEAP_ALLOC.load(Ordering::Relaxed),
        free_ops: HEAP_FREE.load(Ordering::Relaxed),
        coalesces: HEAP_COALESCES.load(Ordering::Relaxed),
        ooms: HEAP_OOM.load(Ordering::Relaxed),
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
