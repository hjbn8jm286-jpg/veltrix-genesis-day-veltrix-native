#![no_std]

//! Physical page frame allocator (4 KiB pages).

use core::sync::atomic::{AtomicU64, Ordering};
use veltrix_uart;

pub const PAGE_SIZE: usize = 4096;

pub static ALLOC_COUNT: AtomicU64 = AtomicU64::new(0);
pub static FREE_COUNT: AtomicU64 = AtomicU64::new(0);
pub static DOUBLE_FREE_COUNT: AtomicU64 = AtomicU64::new(0);
pub static OOM_COUNT: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy)]
pub struct Region {
    pub start: usize,
    pub end: usize,
}

pub struct PhysAllocator {
    /// Bitmap: 1 = free, 0 = used/reserved
    bits: *mut u64,
    bit_words: usize,
    base: usize,
    pages: usize,
    free_pages: usize,
}

unsafe impl Send for PhysAllocator {}
unsafe impl Sync for PhysAllocator {}

static mut PMM: Option<PhysAllocator> = None;

impl PhysAllocator {
    /// `bitmap_storage` must be page-aligned usable memory of enough bytes.
    pub unsafe fn init(usable: &[Region], bitmap_storage: *mut u8, bitmap_bytes: usize) -> Result<(), ()> {
        if usable.is_empty() {
            return Err(());
        }
        let base = usable.iter().map(|r| r.start).min().unwrap() & !(PAGE_SIZE - 1);
        let end = usable.iter().map(|r| r.end).max().unwrap();
        let pages = (end - base) / PAGE_SIZE;
        let need_bits = (pages + 63) / 64 * 8;
        if bitmap_bytes < need_bits {
            return Err(());
        }
        let bits = bitmap_storage as *mut u64;
        let bit_words = need_bits / 8;
        // mark all used
        for i in 0..bit_words {
            *bits.add(i) = 0;
        }
        let mut free_pages = 0usize;
        for r in usable {
            let mut a = (r.start + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
            let b = r.end & !(PAGE_SIZE - 1);
            while a + PAGE_SIZE <= b {
                let idx = (a - base) / PAGE_SIZE;
                if idx < pages {
                    let w = idx / 64;
                    let bix = idx % 64;
                    let ptr = bits.add(w);
                    if *ptr & (1u64 << bix) == 0 {
                        *ptr |= 1u64 << bix;
                        free_pages += 1;
                    }
                }
                a += PAGE_SIZE;
            }
        }
        // reserve bitmap pages themselves
        let bm_start = bitmap_storage as usize & !(PAGE_SIZE - 1);
        let bm_end = (bitmap_storage as usize + bitmap_bytes + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
        let mut a = bm_start;
        while a < bm_end {
            Self::mark_used_raw(bits, base, pages, a, &mut free_pages);
            a += PAGE_SIZE;
        }

        PMM = Some(PhysAllocator {
            bits,
            bit_words,
            base,
            pages,
            free_pages,
        });
        veltrix_uart::print("[pmm] pages=");
        print_u64(pages as u64);
        veltrix_uart::print(" free=");
        print_u64(free_pages as u64);
        veltrix_uart::print("\r\n");
        Ok(())
    }

    unsafe fn mark_used_raw(bits: *mut u64, base: usize, pages: usize, addr: usize, free_pages: &mut usize) {
        if addr < base {
            return;
        }
        let idx = (addr - base) / PAGE_SIZE;
        if idx >= pages {
            return;
        }
        let w = idx / 64;
        let bix = idx % 64;
        let ptr = bits.add(w);
        if *ptr & (1u64 << bix) != 0 {
            *ptr &= !(1u64 << bix);
            *free_pages = free_pages.saturating_sub(1);
        }
    }

    pub fn alloc() -> Option<usize> {
        unsafe {
            let pmm = PMM.as_mut()?;
            for w in 0..pmm.bit_words {
                let mut word = *pmm.bits.add(w);
                if word == 0 {
                    continue;
                }
                let bix = word.trailing_zeros() as usize;
                word &= !(1u64 << bix);
                *pmm.bits.add(w) = word;
                pmm.free_pages = pmm.free_pages.saturating_sub(1);
                let idx = w * 64 + bix;
                if idx >= pmm.pages {
                    continue;
                }
                ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
                return Some(pmm.base + idx * PAGE_SIZE);
            }
            OOM_COUNT.fetch_add(1, Ordering::Relaxed);
            None
        }
    }

    pub fn free(addr: usize) -> Result<(), ()> {
        if addr % PAGE_SIZE != 0 {
            return Err(());
        }
        unsafe {
            let pmm = PMM.as_mut().ok_or(())?;
            if addr < pmm.base {
                return Err(());
            }
            let idx = (addr - pmm.base) / PAGE_SIZE;
            if idx >= pmm.pages {
                return Err(());
            }
            let w = idx / 64;
            let bix = idx % 64;
            let ptr = pmm.bits.add(w);
            if *ptr & (1u64 << bix) != 0 {
                DOUBLE_FREE_COUNT.fetch_add(1, Ordering::Relaxed);
                return Err(());
            }
            *ptr |= 1u64 << bix;
            pmm.free_pages += 1;
            FREE_COUNT.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    pub fn free_pages() -> usize {
        unsafe { PMM.as_ref().map(|p| p.free_pages).unwrap_or(0) }
    }

    pub fn total_pages() -> usize {
        unsafe { PMM.as_ref().map(|p| p.pages).unwrap_or(0) }
    }

    pub fn reserve(addr: usize, len: usize) {
        unsafe {
            let Some(pmm) = PMM.as_mut() else { return };
            let mut a = addr & !(PAGE_SIZE - 1);
            let end = (addr + len + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
            while a < end {
                Self::mark_used_raw(pmm.bits, pmm.base, pmm.pages, a, &mut pmm.free_pages);
                a += PAGE_SIZE;
            }
        }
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
