#![no_std]

//! Simple kernel heap (linked free list over PMM pages).

use core::mem::size_of;
use core::ptr;
use core::sync::atomic::{AtomicU64, Ordering};
use veltrix_pmm::{PhysAllocator, PAGE_SIZE};
use veltrix_uart;

pub static HEAP_ALLOC: AtomicU64 = AtomicU64::new(0);
pub static HEAP_FREE: AtomicU64 = AtomicU64::new(0);
pub static HEAP_OOM: AtomicU64 = AtomicU64::new(0);

#[repr(C)]
struct Hdr {
    size: usize,
    free: bool,
    next: *mut Hdr,
}

static mut HEAP_HEAD: *mut Hdr = ptr::null_mut();

pub unsafe fn init(pages: usize) -> Result<(), ()> {
    let mut prev: *mut Hdr = ptr::null_mut();
    for _ in 0..pages {
        let p = PhysAllocator::alloc().ok_or(())?;
        let h = p as *mut Hdr;
        (*h).size = PAGE_SIZE - size_of::<Hdr>();
        (*h).free = true;
        (*h).next = ptr::null_mut();
        if HEAP_HEAD.is_null() {
            HEAP_HEAD = h;
        } else {
            (*prev).next = h;
        }
        prev = h;
    }
    veltrix_uart::print("[heap] pages=");
    print_u64(pages as u64);
    veltrix_uart::print("\r\n");
    Ok(())
}

pub unsafe fn alloc(size: usize) -> *mut u8 {
    let need = (size + 7) & !7;
    let mut cur = HEAP_HEAD;
    while !cur.is_null() {
        if (*cur).free && (*cur).size >= need {
            (*cur).free = false;
            HEAP_ALLOC.fetch_add(1, Ordering::Relaxed);
            return (cur as *mut u8).add(size_of::<Hdr>());
        }
        cur = (*cur).next;
    }
    // grow one page
    if let Some(p) = PhysAllocator::alloc() {
        let h = p as *mut Hdr;
        (*h).size = PAGE_SIZE - size_of::<Hdr>();
        (*h).free = false;
        (*h).next = HEAP_HEAD;
        HEAP_HEAD = h;
        HEAP_ALLOC.fetch_add(1, Ordering::Relaxed);
        return (h as *mut u8).add(size_of::<Hdr>());
    }
    HEAP_OOM.fetch_add(1, Ordering::Relaxed);
    ptr::null_mut()
}

pub unsafe fn free(ptr: *mut u8) {
    if ptr.is_null() {
        return;
    }
    let h = (ptr as usize - size_of::<Hdr>()) as *mut Hdr;
    if (*h).free {
        veltrix_uart::print("[heap] double-free detected\r\n");
        return;
    }
    (*h).free = true;
    HEAP_FREE.fetch_add(1, Ordering::Relaxed);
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
