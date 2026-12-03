//! Compact `#[no_std]` coalescing freelist allocator over a fixed `.bss` arena.
//! - Zero external dependencies; safe for single/multi-threaded EL0 processes.
//! - Supports arbitrary power-of-two alignments.
//! - Zeroizes every freed block immediately on `dealloc` so TLS keys & secrets
//!   cannot linger in freed heap memory.
//! - Tracks `live_bytes` and `peak_bytes` for strict zero-leak verification.

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ptr::{self, null_mut};
use core::sync::atomic::{AtomicBool, Ordering};

#[repr(C, align(16))]
struct FreeNode {
    size: usize,
    next: *mut FreeNode,
}

#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct AllocMeta {
    blk_start: usize,
    blk_size: usize,
}

#[repr(C, align(16))]
pub struct AlignedArena<const N: usize>(pub UnsafeCell<[u8; N]>);
unsafe impl<const N: usize> Sync for AlignedArena<N> {}

struct HeapInner {
    init: bool,
    head: *mut FreeNode,
    live_bytes: usize,
    peak_bytes: usize,
    alloc_ops: usize,
    free_ops: usize,
}

pub struct CoalescingHeap<const N: usize> {
    lock: AtomicBool,
    inner: UnsafeCell<HeapInner>,
    arena: AlignedArena<N>,
}

unsafe impl<const N: usize> Sync for CoalescingHeap<N> {}

impl<const N: usize> CoalescingHeap<N> {
    pub const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            inner: UnsafeCell::new(HeapInner {
                init: false,
                head: null_mut(),
                live_bytes: 0,
                peak_bytes: 0,
                alloc_ops: 0,
                free_ops: 0,
            }),
            arena: AlignedArena(UnsafeCell::new([0u8; N])),
        }
    }

    #[inline(always)]
    fn acquire(&self) {
        while self
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
    }

    #[inline(always)]
    fn release(&self) {
        self.lock.store(false, Ordering::Release);
    }

    unsafe fn ensure_init(&self, inner: &mut HeapInner) {
        if inner.init || N < 32 {
            return;
        }
        let base = self.arena.0.get() as usize;
        let aligned = (base + 15) & !15;
        let pad = aligned - base;
        let usable = (N.saturating_sub(pad)) & !15;
        if usable >= 32 {
            let node = aligned as *mut FreeNode;
            (*node).size = usable;
            (*node).next = null_mut();
            inner.head = node;
        }
        inner.init = true;
    }

    pub fn stats(&self) -> (usize, usize, usize, usize) {
        self.acquire();
        let res = unsafe {
            let inner = &*self.inner.get();
            (
                inner.live_bytes,
                inner.peak_bytes,
                inner.alloc_ops,
                inner.free_ops,
            )
        };
        self.release();
        res
    }
}

unsafe impl<const N: usize> GlobalAlloc for CoalescingHeap<N> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() == 0 {
            return layout.align() as *mut u8;
        }
        self.acquire();
        let inner = &mut *self.inner.get();
        self.ensure_init(inner);

        let align = layout.align().max(16);
        let size = layout.size();

        let mut prev: *mut FreeNode = null_mut();
        let mut cur = inner.head;
        let mut out = null_mut();

        while !cur.is_null() {
            let blk_start = cur as usize;
            let blk_size = (*cur).size;
            let blk_end = blk_start + blk_size;

            // Leave 16 bytes right before `user_addr` for `AllocMeta`.
            let min_user = match blk_start.checked_add(16) {
                Some(v) => (v + align - 1) & !(align - 1),
                None => break,
            };
            let req_end = match min_user.checked_add(size) {
                Some(v) => (v + 15) & !15,
                None => break,
            };

            if req_end <= blk_end {
                let rem = blk_end - req_end;
                let (taken_size, next_after) = if rem >= 32 {
                    let rem_node = req_end as *mut FreeNode;
                    (*rem_node).size = rem;
                    (*rem_node).next = (*cur).next;
                    (req_end - blk_start, rem_node)
                } else {
                    (blk_end - blk_start, (*cur).next)
                };

                if prev.is_null() {
                    inner.head = next_after;
                } else {
                    (*prev).next = next_after;
                }

                let meta = (min_user - 16) as *mut AllocMeta;
                *meta = AllocMeta {
                    blk_start,
                    blk_size: taken_size,
                };
                inner.live_bytes += taken_size;
                if inner.live_bytes > inner.peak_bytes {
                    inner.peak_bytes = inner.live_bytes;
                }
                inner.alloc_ops += 1;
                out = min_user as *mut u8;
                break;
            }
            prev = cur;
            cur = (*cur).next;
        }

        self.release();
        out
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ptr.is_null() || layout.size() == 0 {
            return;
        }
        self.acquire();
        let inner = &mut *self.inner.get();
        let meta = *((ptr as usize - 16) as *const AllocMeta);
        let blk_start = meta.blk_start;
        let blk_size = meta.blk_size;

        // Scrub freed memory (e.g. TLS key material) before returning block to freelist.
        ptr::write_bytes(blk_start as *mut u8, 0, blk_size);
        inner.live_bytes = inner.live_bytes.saturating_sub(blk_size);
        inner.free_ops += 1;

        let node = blk_start as *mut FreeNode;
        (*node).size = blk_size;

        let mut prev: *mut FreeNode = null_mut();
        let mut cur = inner.head;
        while !cur.is_null() && (cur as usize) < blk_start {
            prev = cur;
            cur = (*cur).next;
        }
        (*node).next = cur;
        if prev.is_null() {
            inner.head = node;
        } else {
            (*prev).next = node;
        }

        // Coalesce with next block
        if !cur.is_null() && (node as usize) + (*node).size == (cur as usize) {
            (*node).size += (*cur).size;
            (*node).next = (*cur).next;
        }
        // Coalesce with previous block
        if !prev.is_null() && (prev as usize) + (*prev).size == (node as usize) {
            (*prev).size += (*node).size;
            (*prev).next = (*node).next;
        }

        self.release();
    }
}
