#![no_std]

//! Veltrix Native — Life 0.0.3
//! - Kernel thread management (TCB)
//! - Independent Process Control Block (PCB) with isolated AddressSpace
//! - ARM64 CPU context switch (callee-saved GPRs + FP/SIMD d8..d15 + sp/lr + TTBR0/ASID)
//! - Preemptive round-robin + priority scheduler driven by ARM Generic Timer IRQs
//! - Thread creation, exit, sleep, wake, block/unblock
//! - ELF64 AArch64 user program loader with EL0/EL1 hardware isolation & W^X
//! - User fault isolation (faulting user processes terminated without harming kernel)

use core::arch::global_asm;
use core::mem::size_of;
use core::ptr::{addr_of, addr_of_mut};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use veltrix_elf::{parse_elf64_source, ElfError, ElfSource, PageListSource};
use veltrix_exception::{
    irq_restore, irq_save, preempt_disable, preempt_disabled, preempt_enable, user_enter_addr,
    TrapFrame,
};
use veltrix_pmm::{PhysAllocator, PAGE_SIZE};
use veltrix_timer;
use veltrix_uart;
use veltrix_vmm::{activate_ttbr0, kernel_ttbr0, sync_icache_range, AddressSpace, PageFlags};

pub const MAX_PROCS: usize = 64;
pub const MAX_THREADS: usize = 128;
pub const KSTACK_PAGES: usize = 8; // 32 KiB per thread
pub const USER_STACK_PAGES: usize = 16; // 64 KiB per user process (supports TLS 1.3 stacks safely)
pub const USER_STACK_TOP: usize = 0x0080_0000;
pub const DEFAULT_TIME_SLICE: u8 = 2; // 2 timer ticks (20ms at 100Hz)

pub static CONTEXT_SWITCHES: AtomicU64 = AtomicU64::new(0);
pub static PREEMPTIONS: AtomicU64 = AtomicU64::new(0);
pub static THREADS_CREATED: AtomicU64 = AtomicU64::new(0);
pub static THREADS_EXITED: AtomicU64 = AtomicU64::new(0);
pub static PROCS_CREATED: AtomicU64 = AtomicU64::new(0);
pub static PROCS_FAULTED: AtomicU64 = AtomicU64::new(0);

static INITIALIZED: AtomicBool = AtomicBool::new(false);

static mut ON_PROC_TERMINATE: Option<fn(u32, bool)> = None;

pub fn set_on_process_terminate(f: fn(u32, bool)) {
    unsafe {
        *addr_of_mut!(ON_PROC_TERMINATE) = Some(f);
    }
}

/// ARM64 callee-saved CPU context switched by `veltrix_context_switch`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CpuContext {
    pub x19: u64, // 0
    pub x20: u64, // 8
    pub x21: u64, // 16
    pub x22: u64, // 24
    pub x23: u64, // 32
    pub x24: u64, // 40
    pub x25: u64, // 48
    pub x26: u64, // 56
    pub x27: u64, // 64
    pub x28: u64, // 72
    pub x29: u64, // 80 (fp)
    pub lr: u64,  // 88 (x30)
    pub sp: u64,  // 96
    pub d8: u64,  // 104
    pub d9: u64,  // 112
    pub d10: u64, // 120
    pub d11: u64, // 128
    pub d12: u64, // 136
    pub d13: u64, // 144
    pub d14: u64, // 152
    pub d15: u64, // 160
}

impl CpuContext {
    pub const fn empty() -> Self {
        Self {
            x19: 0,
            x20: 0,
            x21: 0,
            x22: 0,
            x23: 0,
            x24: 0,
            x25: 0,
            x26: 0,
            x27: 0,
            x28: 0,
            x29: 0,
            lr: 0,
            sp: 0,
            d8: 0,
            d9: 0,
            d10: 0,
            d11: 0,
            d12: 0,
            d13: 0,
            d14: 0,
            d15: 0,
        }
    }
}

global_asm!(
    r#"
    // extern "C" fn veltrix_context_switch(old: *mut CpuContext, new: *const CpuContext);
    .global veltrix_context_switch
    veltrix_context_switch:
        stp x19, x20, [x0, #0]
        stp x21, x22, [x0, #16]
        stp x23, x24, [x0, #32]
        stp x25, x26, [x0, #48]
        stp x27, x28, [x0, #64]
        stp x29, x30, [x0, #80]
        mov x9, sp
        str x9, [x0, #96]
        stp d8, d9, [x0, #104]
        stp d10, d11, [x0, #120]
        stp d12, d13, [x0, #136]
        stp d14, d15, [x0, #152]

        ldp x19, x20, [x1, #0]
        ldp x21, x22, [x1, #16]
        ldp x23, x24, [x1, #32]
        ldp x25, x26, [x1, #48]
        ldp x27, x28, [x1, #64]
        ldp x29, x30, [x1, #80]
        ldr x9, [x1, #96]
        mov sp, x9
        ldp d8, d9, [x1, #104]
        ldp d10, d11, [x1, #120]
        ldp d12, d13, [x1, #136]
        ldp d14, d15, [x1, #152]
        ret

    // Entry trampoline for brand-new EL1 kernel threads.
    // x19 = entry fn(usize), x20 = arg: usize.
    .global veltrix_kthread_trampoline
    veltrix_kthread_trampoline:
        msr daifclr, #2
        isb
        mov x0, x20
        blr x19
        mov x0, #0
        bl veltrix_kthread_exit
    1:
        wfi
        b 1b
    "#
);

extern "C" {
    fn veltrix_context_switch(old: *mut CpuContext, new: *const CpuContext);
    fn veltrix_kthread_trampoline();
}

#[no_mangle]
pub extern "C" fn veltrix_kthread_exit(code: i32) -> ! {
    exit_current(code)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ThreadState {
    Empty,
    Ready,
    Running,
    Sleeping(u64),
    Blocked,
    Exited(i32),
    Faulted,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FaultInfo {
    pub ec: u64,
    pub far: u64,
    pub elr: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ProcessState {
    Empty,
    Alive,
    Exited(i32),
    Faulted(FaultInfo),
}

#[derive(Clone, Copy, Debug)]
pub struct ProcessExit {
    pub pid: u32,
    pub exit_code: i32,
    pub faulted: bool,
    pub fault: Option<FaultInfo>,
}

#[derive(Clone, Copy, Debug)]
pub enum SpawnError {
    NotInitialized,
    NoSlot,
    NoMemory,
    Elf(ElfError),
    VmmMapFailed,
}

pub struct Process {
    pub pid: u32,
    pub name: [u8; 32],
    pub state: ProcessState,
    pub is_kernel: bool,
    pub space: AddressSpace,
    pub main_tid: u32,
    pub resources_freed: bool,
}

impl Process {
    pub const fn empty() -> Self {
        Self {
            pid: 0,
            name: [0; 32],
            state: ProcessState::Empty,
            is_kernel: false,
            space: AddressSpace::empty(),
            main_tid: 0,
            resources_freed: true,
        }
    }

    pub fn name_str(&self) -> &str {
        let len = self.name.iter().position(|&b| b == 0).unwrap_or(self.name.len());
        core::str::from_utf8(&self.name[..len]).unwrap_or("?")
    }

    pub fn ttbr0(&self) -> u64 {
        if self.is_kernel || self.space.l0_pa == 0 {
            kernel_ttbr0()
        } else {
            self.space.ttbr0()
        }
    }
}

pub struct Thread {
    pub tid: u32,
    pub pid: u32,
    pub proc_slot: usize,
    pub name: [u8; 32],
    pub state: ThreadState,
    pub is_user: bool,
    pub priority: u8,
    pub slice_left: u8,
    pub kstack_base: usize,
    pub kstack_pages: usize,
    pub ctx: CpuContext,
    pub run_ticks: u64,
    pub switches: u64,
    pub wake_result: i64,
}

impl Thread {
    pub const fn empty() -> Self {
        Self {
            tid: 0,
            pid: 0,
            proc_slot: 0,
            name: [0; 32],
            state: ThreadState::Empty,
            is_user: false,
            priority: 1,
            slice_left: DEFAULT_TIME_SLICE,
            kstack_base: 0,
            kstack_pages: 0,
            ctx: CpuContext::empty(),
            run_ticks: 0,
            switches: 0,
            wake_result: 0,
        }
    }
}

struct Scheduler {
    procs: [Process; MAX_PROCS],
    threads: [Thread; MAX_THREADS],
    current_slot: usize,
    next_pid: u32,
    next_tid: u32,
    reuse_pid: u32,
}

impl Scheduler {
    const fn new() -> Self {
        const EMPTY_PROC: Process = Process::empty();
        const EMPTY_THREAD: Thread = Thread::empty();
        Self {
            procs: [EMPTY_PROC; MAX_PROCS],
            threads: [EMPTY_THREAD; MAX_THREADS],
            current_slot: 0,
            next_pid: 1,
            next_tid: 1,
            reuse_pid: 0,
        }
    }

    /// Allocate a non-zero PID that does not collide with any currently live/occupied process slot.
    fn alloc_pid(&mut self) -> u32 {
        if self.reuse_pid != 0 {
            let want = self.reuse_pid;
            self.reuse_pid = 0;
            let alive = self.procs.iter().any(|p| p.state == ProcessState::Alive && p.pid == want);
            if !alive && want != 0 {
                for p in &mut self.procs {
                    if p.pid == want && p.state != ProcessState::Alive && p.state != ProcessState::Empty {
                        if !p.resources_freed {
                            p.space.destroy();
                        }
                        *p = Process::empty();
                    }
                }
                return want;
            }
        }
        loop {
            let cand = self.next_pid;
            self.next_pid = self.next_pid.wrapping_add(1);
            if self.next_pid == 0 {
                self.next_pid = 1;
            }
            if cand == 0 {
                continue;
            }
            let mut in_use = false;
            for i in 0..MAX_PROCS {
                if self.procs[i].state != ProcessState::Empty && self.procs[i].pid == cand {
                    in_use = true;
                    break;
                }
            }
            if !in_use {
                return cand;
            }
        }
    }

    /// Allocate a non-zero TID that does not collide with any currently occupied thread slot.
    fn alloc_tid(&mut self) -> u32 {
        loop {
            let cand = self.next_tid;
            self.next_tid = self.next_tid.wrapping_add(1);
            if self.next_tid == 0 {
                self.next_tid = 1;
            }
            if cand == 0 {
                continue;
            }
            let mut in_use = false;
            for i in 0..MAX_THREADS {
                if self.threads[i].state != ThreadState::Empty && self.threads[i].tid == cand {
                    in_use = true;
                    break;
                }
            }
            if !in_use {
                return cand;
            }
        }
    }
}

/// The next spawned process receives `pid` when no live process still holds it.
pub fn arm_pid_reuse(pid: u32) -> i64 {
    if pid == 0 {
        return veltrix_abi::E_INVAL;
    }
    reap_dead();
    let daif = irq_save();
    let res = unsafe {
        let s = &mut *addr_of_mut!(SCHED);
        if !INITIALIZED.load(Ordering::Acquire) {
            veltrix_abi::E_NOSYS
        } else if s.procs.iter().any(|p| p.state == ProcessState::Alive && p.pid == pid) {
            veltrix_abi::E_BUSY
        } else {
            s.reuse_pid = pid;
            veltrix_abi::E_OK
        }
    };
    irq_restore(daif);
    res
}

static mut SCHED: Scheduler = Scheduler::new();

fn copy_name(dst: &mut [u8; 32], src: &str) {
    *dst = [0; 32];
    let bytes = src.as_bytes();
    let n = bytes.len().min(31);
    dst[..n].copy_from_slice(&bytes[..n]);
}

/// Initialize the scheduler: binds the current boot context to kernel PCB (pid=0) and TCB (tid=0).
pub fn init() {
    let daif = irq_save();
    unsafe {
        let s = &mut *addr_of_mut!(SCHED);
        s.procs[0] = Process::empty();
        s.procs[0].pid = 0;
        copy_name(&mut s.procs[0].name, "kernel");
        s.procs[0].state = ProcessState::Alive;
        s.procs[0].is_kernel = true;
        s.procs[0].main_tid = 0;
        s.procs[0].resources_freed = false;

        s.threads[0] = Thread::empty();
        s.threads[0].tid = 0;
        s.threads[0].pid = 0;
        s.threads[0].proc_slot = 0;
        copy_name(&mut s.threads[0].name, "kboot");
        s.threads[0].state = ThreadState::Running;
        s.threads[0].is_user = false;
        s.threads[0].priority = 1;
        s.threads[0].slice_left = DEFAULT_TIME_SLICE;

        s.current_slot = 0;
        s.next_pid = 1;
        s.next_tid = 1;
    }
    INITIALIZED.store(true, Ordering::Release);
    veltrix_uart::print("[sched] initialized (pid=0 kernel, tid=0 kboot)\r\n");
    irq_restore(daif);
}

pub fn current_tid() -> u32 {
    if !INITIALIZED.load(Ordering::Acquire) {
        return 0;
    }
    let daif = irq_save();
    let tid = unsafe {
        let s = &*addr_of!(SCHED);
        s.threads[s.current_slot].tid
    };
    irq_restore(daif);
    tid
}

pub fn current_pid() -> u32 {
    if !INITIALIZED.load(Ordering::Acquire) {
        return 0;
    }
    let daif = irq_save();
    let pid = unsafe {
        let s = &*addr_of!(SCHED);
        s.threads[s.current_slot].pid
    };
    irq_restore(daif);
    pid
}

pub fn is_current_user() -> bool {
    if !INITIALIZED.load(Ordering::Acquire) {
        return false;
    }
    let daif = irq_save();
    let u = unsafe {
        let s = &*addr_of!(SCHED);
        s.threads[s.current_slot].is_user
    };
    irq_restore(daif);
    u
}

/// Safely run a closure with read access to the current process's AddressSpace.
pub fn with_current_address_space<R, F: FnOnce(&AddressSpace) -> R>(f: F) -> Option<R> {
    let daif = irq_save();
    let res = unsafe {
        let s = &*addr_of!(SCHED);
        let pslot = s.threads[s.current_slot].proc_slot;
        let proc = &s.procs[pslot];
        if proc.is_kernel || proc.space.l0_pa == 0 {
            None
        } else {
            Some(f(&proc.space))
        }
    };
    irq_restore(daif);
    res
}

/// Safely run a closure with mutable access to the current process's AddressSpace.
pub fn with_current_address_space_mut<R, F: FnOnce(&mut AddressSpace) -> R>(f: F) -> Option<R> {
    let daif = irq_save();
    let res = unsafe {
        let s = &mut *addr_of_mut!(SCHED);
        let pslot = s.threads[s.current_slot].proc_slot;
        let proc = &mut s.procs[pslot];
        if proc.is_kernel || proc.space.l0_pa == 0 {
            None
        } else {
            Some(f(&mut proc.space))
        }
    };
    irq_restore(daif);
    res
}

/// Safely run a closure with mutable access to a specific process's AddressSpace by PID.
pub fn with_process_address_space_mut<R, F: FnOnce(&mut AddressSpace) -> R>(
    pid: u32,
    f: F,
) -> Option<R> {
    let daif = irq_save();
    let res = unsafe {
        let s = &mut *addr_of_mut!(SCHED);
        let mut out = None;
        for i in 1..MAX_PROCS {
            if s.procs[i].pid == pid
                && s.procs[i].state != ProcessState::Empty
                && !s.procs[i].resources_freed
                && s.procs[i].space.l0_pa != 0
            {
                out = Some(f(&mut s.procs[i].space));
                break;
            }
        }
        out
    };
    irq_restore(daif);
    res
}

/// Non-blocking poll for a process exit/fault state. Reaps dead resources if terminated.
pub fn poll_process_exit(pid: u32) -> Option<ProcessExit> {
    let st = process_state(pid)?;
    match st {
        ProcessState::Exited(code) => {
            reap_dead();
            Some(ProcessExit {
                pid,
                exit_code: code,
                faulted: false,
                fault: None,
            })
        }
        ProcessState::Faulted(info) => {
            reap_dead();
            Some(ProcessExit {
                pid,
                exit_code: -1,
                faulted: true,
                fault: Some(info),
            })
        }
        ProcessState::Alive | ProcessState::Empty => None,
    }
}

/// Snapshot live PCB metadata at table slot `slot` (0..MAX_PROCS) for `SYS_SYSINFO`.
pub fn proc_info(slot: usize) -> Option<veltrix_abi::ProcInfo> {
    if slot >= MAX_PROCS {
        return None;
    }
    let daif = irq_save();
    let res = unsafe {
        let s = &*addr_of!(SCHED);
        let p = &s.procs[slot];
        if p.state == ProcessState::Empty {
            None
        } else {
            let (st_code, exit_code) = match p.state {
                ProcessState::Empty => (0u32, 0i32),
                ProcessState::Alive => (1u32, 0i32),
                ProcessState::Exited(c) => (2u32, c),
                ProcessState::Faulted(_) => (3u32, -1i32),
            };
            let mut ticks = 0u64;
            for t in 0..MAX_THREADS {
                if s.threads[t].proc_slot == slot && s.threads[t].state != ThreadState::Empty {
                    ticks = ticks.saturating_add(s.threads[t].run_ticks);
                }
            }
            Some(veltrix_abi::ProcInfo {
                pid: p.pid,
                state: st_code,
                is_kernel: p.is_kernel as u32,
                exit_code,
                run_ticks: ticks,
                name: p.name,
            })
        }
    };
    irq_restore(daif);
    res
}

/// Return `(alive_procs, alive_threads)` from real scheduler state.
pub fn active_counts() -> (u32, u32) {
    let daif = irq_save();
    let res = unsafe {
        let s = &*addr_of!(SCHED);
        let mut procs = 0u32;
        let mut threads = 0u32;
        for i in 0..MAX_PROCS {
            if s.procs[i].state == ProcessState::Alive {
                procs += 1;
            }
        }
        for i in 0..MAX_THREADS {
            if matches!(
                s.threads[i].state,
                ThreadState::Ready
                    | ThreadState::Running
                    | ThreadState::Sleeping(_)
                    | ThreadState::Blocked
            ) {
                threads += 1;
            }
        }
        (procs, threads)
    };
    irq_restore(daif);
    res
}

fn find_free_thread_slot(s: &Scheduler) -> Option<usize> {
    for i in 1..MAX_THREADS {
        if s.threads[i].state == ThreadState::Empty {
            return Some(i);
        }
    }
    // Reclaim already-freed dead slots if needed
    for i in 1..MAX_THREADS {
        if i != s.current_slot
            && matches!(s.threads[i].state, ThreadState::Exited(_) | ThreadState::Faulted)
            && s.threads[i].kstack_base == 0
        {
            return Some(i);
        }
    }
    None
}

fn find_free_proc_slot(s: &Scheduler) -> Option<usize> {
    for i in 1..MAX_PROCS {
        if s.procs[i].state == ProcessState::Empty {
            return Some(i);
        }
    }
    for i in 1..MAX_PROCS {
        if matches!(s.procs[i].state, ProcessState::Exited(_) | ProcessState::Faulted(_))
            && s.procs[i].resources_freed
        {
            return Some(i);
        }
    }
    None
}

/// Reap dead threads' kernel stacks and dead processes' address spaces (safe: never touches current).
pub fn reap_dead() {
    if !INITIALIZED.load(Ordering::Acquire) {
        return;
    }
    let daif = irq_save();
    unsafe {
        let s = &mut *addr_of_mut!(SCHED);
        let cur_t = s.current_slot;
        let cur_p = s.threads[cur_t].proc_slot;
        for i in 1..MAX_THREADS {
            if i == cur_t {
                continue;
            }
            if matches!(s.threads[i].state, ThreadState::Exited(_) | ThreadState::Faulted)
                && s.threads[i].kstack_base != 0
            {
                let base = s.threads[i].kstack_base;
                let pages = s.threads[i].kstack_pages;
                s.threads[i].kstack_base = 0;
                s.threads[i].kstack_pages = 0;
                let _ = PhysAllocator::free_contiguous(base, pages);
            }
        }
        for i in 1..MAX_PROCS {
            if i == cur_p {
                continue;
            }
            if matches!(s.procs[i].state, ProcessState::Exited(_) | ProcessState::Faulted(_))
                && !s.procs[i].resources_freed
            {
                // Make sure no thread still belongs to this process and hasn't had its stack freed
                let mut any_live = false;
                for t in 1..MAX_THREADS {
                    if s.threads[t].proc_slot == i
                        && !matches!(
                            s.threads[t].state,
                            ThreadState::Empty | ThreadState::Exited(_) | ThreadState::Faulted
                        )
                    {
                        any_live = true;
                        break;
                    }
                }
                if !any_live {
                    s.procs[i].space.destroy();
                    s.procs[i].resources_freed = true;
                }
            }
        }
    }
    irq_restore(daif);
}

/// Spawn a new EL1 kernel thread in kernel process (pid=0).
pub fn spawn_kernel_thread(
    name: &str,
    entry: fn(usize),
    arg: usize,
) -> Result<u32, SpawnError> {
    if !INITIALIZED.load(Ordering::Acquire) {
        return Err(SpawnError::NotInitialized);
    }
    reap_dead();
    let kstack = PhysAllocator::alloc_contiguous(KSTACK_PAGES).ok_or(SpawnError::NoMemory)?;
    let kstack_top = kstack + KSTACK_PAGES * PAGE_SIZE;

    let daif = irq_save();
    let res = unsafe {
        let s = &mut *addr_of_mut!(SCHED);
        let Some(slot) = find_free_thread_slot(s) else {
            let _ = PhysAllocator::free_contiguous(kstack, KSTACK_PAGES);
            irq_restore(daif);
            return Err(SpawnError::NoSlot);
        };
        let tid = s.alloc_tid();

        let t = &mut s.threads[slot];
        *t = Thread::empty();
        t.tid = tid;
        t.pid = 0;
        t.proc_slot = 0;
        copy_name(&mut t.name, name);
        t.state = ThreadState::Ready;
        t.is_user = false;
        t.priority = 1;
        t.slice_left = DEFAULT_TIME_SLICE;
        t.kstack_base = kstack;
        t.kstack_pages = KSTACK_PAGES;
        t.ctx.x19 = entry as usize as u64;
        t.ctx.x20 = arg as u64;
        t.ctx.lr = veltrix_kthread_trampoline as *const () as usize as u64;
        t.ctx.sp = (kstack_top & !0xf) as u64;

        THREADS_CREATED.fetch_add(1, Ordering::Relaxed);
        Ok(tid)
    };
    irq_restore(daif);
    res
}

/// Load an ELF64 AArch64 executable from a contiguous slice into a fresh independent PCB + AddressSpace.
pub fn spawn_user_elf(
    name: &str,
    elf_bytes: &[u8],
    arg0: u64,
    arg1: u64,
) -> Result<(u32, u32), SpawnError> {
    spawn_user_elf_source(name, elf_bytes, arg0, arg1)
}

/// Load an ELF64 AArch64 executable directly from scattered 4 KiB physical pages (e.g. V-SHM)
/// without needing any large contiguous PMM allocation.
pub fn spawn_user_elf_pages(
    name: &str,
    pages: &[usize],
    elf_len: usize,
    arg0: u64,
    arg1: u64,
) -> Result<(u32, u32), SpawnError> {
    let src = PageListSource { pages, len: elf_len };
    spawn_user_elf_source(name, &src, arg0, arg1)
}

/// Generic ELF64 AArch64 user loader over any `ElfSource` (`&[u8]` or scattered V-SHM pages).
/// Returns `(pid, tid)`.
pub fn spawn_user_elf_source<S: ElfSource + ?Sized>(
    name: &str,
    elf_src: &S,
    arg0: u64,
    arg1: u64,
) -> Result<(u32, u32), SpawnError> {
    if !INITIALIZED.load(Ordering::Acquire) {
        return Err(SpawnError::NotInitialized);
    }
    reap_dead();

    let parsed = parse_elf64_source(elf_src).map_err(SpawnError::Elf)?;
    let mut space = AddressSpace::new_user().map_err(|_| SpawnError::NoMemory)?;

    // Load all PT_LOAD segments into fresh physical pages with strict W^X permissions.
    for seg in parsed.segments() {
        let flags = if seg.is_writable() {
            PageFlags::USER_RW
        } else if seg.is_executable() {
            PageFlags::USER_RX
        } else {
            PageFlags::USER_RO
        };

        let seg_va_start = (seg.vaddr as usize) & !(PAGE_SIZE - 1);
        let seg_va_end = ((seg.vaddr + seg.memsz) as usize + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
        let mut va = seg_va_start;
        while va < seg_va_end {
            let pa = match space.alloc_and_map_user_page(va, flags) {
                Ok(p) => p,
                Err(_) => {
                    space.destroy();
                    return Err(SpawnError::VmmMapFailed);
                }
            };
            // Copy overlapping portion of segment file bytes into this page.
            let page_start = va as u64;
            let page_end = page_start + PAGE_SIZE as u64;
            let file_va_start = seg.vaddr;
            let file_va_end = seg.vaddr + seg.filesz;

            let copy_start = page_start.max(file_va_start);
            let copy_end = page_end.min(file_va_end);
            if copy_start < copy_end {
                let page_off = (copy_start - page_start) as usize;
                let file_off = (seg.offset + (copy_start - file_va_start)) as usize;
                let len = (copy_end - copy_start) as usize;
                let dst = unsafe { core::slice::from_raw_parts_mut((pa + page_off) as *mut u8, len) };
                if !elf_src.read_bytes(file_off, dst) {
                    space.destroy();
                    return Err(SpawnError::VmmMapFailed);
                }
            }
            if flags.exec {
                sync_icache_range(pa, PAGE_SIZE);
            }
            va += PAGE_SIZE;
        }
    }

    // Allocate & map independent user stack (guard page below USER_STACK_TOP - USER_STACK_PAGES*PAGE_SIZE).
    let ustack_bottom = USER_STACK_TOP - USER_STACK_PAGES * PAGE_SIZE;
    for i in 0..USER_STACK_PAGES {
        if space
            .alloc_and_map_user_page(ustack_bottom + i * PAGE_SIZE, PageFlags::USER_RW)
            .is_err()
        {
            space.destroy();
            return Err(SpawnError::NoMemory);
        }
    }

    // Allocate EL1 kernel stack for this user thread.
    let Some(kstack) = PhysAllocator::alloc_contiguous(KSTACK_PAGES) else {
        space.destroy();
        return Err(SpawnError::NoMemory);
    };
    let kstack_top = kstack + KSTACK_PAGES * PAGE_SIZE;

    // Build initial EL0 TrapFrame at top of kernel stack.
    let tf_addr = (kstack_top - size_of::<TrapFrame>()) & !0xf;
    let mut tf = TrapFrame::empty();
    tf.elr = parsed.entry;
    tf.sp_el0 = (USER_STACK_TOP - 16) as u64;
    // SPSR_EL1 = 0: M[3:0] = 0b0000 (EL0t), DAIF = 0 (IRQs enabled in EL0!).
    tf.spsr = 0;
    tf.x[0] = arg0;
    tf.x[1] = arg1;
    unsafe {
        core::ptr::write(tf_addr as *mut TrapFrame, tf);
    }

    let daif = irq_save();
    let res = unsafe {
        let s = &mut *addr_of_mut!(SCHED);
        let pslot = match find_free_proc_slot(s) {
            Some(p) => p,
            None => {
                space.destroy();
                let _ = PhysAllocator::free_contiguous(kstack, KSTACK_PAGES);
                irq_restore(daif);
                return Err(SpawnError::NoSlot);
            }
        };
        let tslot = match find_free_thread_slot(s) {
            Some(t) => t,
            None => {
                space.destroy();
                let _ = PhysAllocator::free_contiguous(kstack, KSTACK_PAGES);
                irq_restore(daif);
                return Err(SpawnError::NoSlot);
            }
        };

        let pid = s.alloc_pid();
        let tid = s.alloc_tid();

        let p = &mut s.procs[pslot];
        *p = Process::empty();
        p.pid = pid;
        copy_name(&mut p.name, name);
        p.state = ProcessState::Alive;
        p.is_kernel = false;
        p.space = space;
        p.main_tid = tid;
        p.resources_freed = false;

        let t = &mut s.threads[tslot];
        *t = Thread::empty();
        t.tid = tid;
        t.pid = pid;
        t.proc_slot = pslot;
        copy_name(&mut t.name, name);
        t.state = ThreadState::Ready;
        t.is_user = true;
        t.priority = 1;
        t.slice_left = DEFAULT_TIME_SLICE;
        t.kstack_base = kstack;
        t.kstack_pages = KSTACK_PAGES;
        t.ctx.sp = tf_addr as u64;
        t.ctx.lr = user_enter_addr();

        PROCS_CREATED.fetch_add(1, Ordering::Relaxed);
        THREADS_CREATED.fetch_add(1, Ordering::Relaxed);
        Ok((pid, tid))
    };
    irq_restore(daif);
    res
}

fn wake_sleepers_locked(s: &mut Scheduler, now_tick: u64) {
    for i in 0..MAX_THREADS {
        if let ThreadState::Sleeping(wake_tick) = s.threads[i].state {
            if now_tick >= wake_tick {
                s.threads[i].state = ThreadState::Ready;
            }
        }
    }
}

fn pick_next_ready_locked(s: &Scheduler) -> Option<usize> {
    let cur = s.current_slot;
    let mut best: Option<usize> = None;
    let mut best_prio: u8 = 0;
    for step in 1..=MAX_THREADS {
        let idx = (cur + step) % MAX_THREADS;
        if s.threads[idx].state == ThreadState::Ready {
            let pr = s.threads[idx].priority;
            if best.is_none() || pr > best_prio {
                best = Some(idx);
                best_prio = pr;
            }
        }
    }
    best
}

/// Core context switch helper — MUST be called with IRQs masked (`DAIF.I = 1`).
unsafe fn schedule_locked(from_irq: bool) {
    let s = &mut *addr_of_mut!(SCHED);
    let now = veltrix_timer::ticks();
    wake_sleepers_locked(s, now);

    let old_slot = s.current_slot;
    let old_running = s.threads[old_slot].state == ThreadState::Running;

    // Wait loop if current thread is no longer runnable and nobody else is ready yet (all sleeping).
    let next_slot = loop {
        if let Some(n) = pick_next_ready_locked(s) {
            break n;
        }
        if old_running {
            // Current thread is still the only runnable thread: keep running!
            s.threads[old_slot].slice_left = DEFAULT_TIME_SLICE;
            return;
        }
        // Nobody is Ready and current is Sleeping/Blocked/Exited/Faulted:
        // Wait for next timer IRQ safely with preemption locked.
        activate_ttbr0(kernel_ttbr0());
        preempt_disable();
        core::arch::asm!("msr daifclr, #2", options(nostack, preserves_flags));
        core::arch::asm!("wfi", options(nostack, preserves_flags));
        core::arch::asm!("msr daifset, #2", options(nostack, preserves_flags));
        preempt_enable();
        let now2 = veltrix_timer::ticks();
        wake_sleepers_locked(s, now2);
    };

    if next_slot == old_slot {
        s.threads[old_slot].state = ThreadState::Running;
        s.threads[old_slot].slice_left = DEFAULT_TIME_SLICE;
        let pslot = s.threads[old_slot].proc_slot;
        activate_ttbr0(s.procs[pslot].ttbr0());
        return;
    }

    if old_running {
        s.threads[old_slot].state = ThreadState::Ready;
    }
    s.threads[next_slot].state = ThreadState::Running;
    s.threads[next_slot].slice_left = DEFAULT_TIME_SLICE;
    s.threads[next_slot].switches += 1;
    s.current_slot = next_slot;

    CONTEXT_SWITCHES.fetch_add(1, Ordering::Relaxed);
    if from_irq {
        PREEMPTIONS.fetch_add(1, Ordering::Relaxed);
    }

    let next_pslot = s.threads[next_slot].proc_slot;
    let next_ttbr0 = s.procs[next_pslot].ttbr0();
    activate_ttbr0(next_ttbr0);

    let old_ctx = &mut s.threads[old_slot].ctx as *mut CpuContext;
    let new_ctx = &s.threads[next_slot].ctx as *const CpuContext;
    veltrix_context_switch(old_ctx, new_ctx);
}

/// Called from POST_IRQ_HOOK after GIC EOI on every timer interrupt.
pub fn on_timer_tick() {
    if !INITIALIZED.load(Ordering::Acquire) {
        return;
    }
    if preempt_disabled() {
        // Still wake sleepers so WFI idle loop sees them immediately!
        unsafe {
            let s = &mut *addr_of_mut!(SCHED);
            wake_sleepers_locked(s, veltrix_timer::ticks());
        }
        return;
    }
    unsafe {
        let s = &mut *addr_of_mut!(SCHED);
        let now = veltrix_timer::ticks();
        wake_sleepers_locked(s, now);
        let cur = s.current_slot;
        s.threads[cur].run_ticks += 1;
        if s.threads[cur].slice_left > 0 {
            s.threads[cur].slice_left -= 1;
        }
        if s.threads[cur].slice_left == 0 {
            schedule_locked(true);
        }
    }
}

/// Voluntarily yield CPU to another ready thread.
pub fn yield_now() {
    if !INITIALIZED.load(Ordering::Acquire) {
        return;
    }
    let daif = irq_save();
    unsafe {
        schedule_locked(false);
    }
    irq_restore(daif);
}

/// Put current thread to sleep for at least `ticks` timer ticks.
pub fn sleep_ticks(ticks: u64) {
    if !INITIALIZED.load(Ordering::Acquire) {
        return;
    }
    let daif = irq_save();
    let wake = veltrix_timer::ticks().saturating_add(ticks.max(1));
    unsafe {
        let s = &mut *addr_of_mut!(SCHED);
        let cur = s.current_slot;
        s.threads[cur].state = ThreadState::Sleeping(wake);
        schedule_locked(false);
    }
    irq_restore(daif);
}

/// Put current thread to sleep for approximately `ms` milliseconds (timer runs at 100 Hz = 10ms/tick).
pub fn sleep_ms(ms: u64) {
    let ticks = (ms + 9) / 10;
    sleep_ticks(ticks.max(1));
}

/// Block current thread atomically when caller has already masked IRQs via `irq_save()`.
/// Eliminates any lost-wakeup window between condition check and blocking.
pub fn block_current_locked(saved_daif: u64) -> i64 {
    let res = unsafe {
        let s = &mut *addr_of_mut!(SCHED);
        let cur = s.current_slot;
        s.threads[cur].state = ThreadState::Blocked;
        s.threads[cur].wake_result = 0;
        schedule_locked(false);
        s.threads[cur].wake_result
    };
    irq_restore(saved_daif);
    res
}

/// Block current thread until woken by `wake_thread(tid, result)`. Returns `wake_result`.
pub fn block_current() -> i64 {
    let daif = irq_save();
    block_current_locked(daif)
}

/// Wake a blocked or sleeping thread by TID, passing a wake result code.
pub fn wake_thread(tid: u32, result: i64) -> bool {
    let daif = irq_save();
    let woke = unsafe {
        let s = &mut *addr_of_mut!(SCHED);
        let mut ok = false;
        for i in 0..MAX_THREADS {
            if s.threads[i].tid == tid
                && matches!(s.threads[i].state, ThreadState::Blocked | ThreadState::Sleeping(_))
            {
                s.threads[i].wake_result = result;
                s.threads[i].state = ThreadState::Ready;
                ok = true;
                break;
            }
        }
        ok
    };
    irq_restore(daif);
    woke
}

/// Terminate the current thread (and its user process if it is a user process). Never returns.
pub fn exit_current(code: i32) -> ! {
    let _daif = irq_save();
    let (pid, is_user) = unsafe {
        let s = &mut *addr_of_mut!(SCHED);
        let cur = s.current_slot;
        let pid = s.threads[cur].pid;
        let pslot = s.threads[cur].proc_slot;
        let is_user = s.threads[cur].is_user;
        s.threads[cur].state = ThreadState::Exited(code);
        if is_user && pslot != 0 {
            s.procs[pslot].state = ProcessState::Exited(code);
        }
        THREADS_EXITED.fetch_add(1, Ordering::Relaxed);
        (pid, is_user)
    };
    if is_user {
        if let Some(cb) = unsafe { *addr_of!(ON_PROC_TERMINATE) } {
            cb(pid, false);
        }
    }
    unsafe {
        schedule_locked(false);
    }
    loop {
        core::hint::spin_loop();
    }
}

/// Isolate and kill the current faulting EL0 user process without harming the kernel. Never returns.
pub fn fault_current_user(frame: &mut TrapFrame) {
    let _daif = irq_save();
    let ec = (frame.esr >> 26) & 0x3f;
    let info = FaultInfo {
        ec,
        far: frame.far,
        elr: frame.elr,
    };
    let pid = unsafe {
        let s = &mut *addr_of_mut!(SCHED);
        let cur = s.current_slot;
        let pid = s.threads[cur].pid;
        let pslot = s.threads[cur].proc_slot;
        s.threads[cur].state = ThreadState::Faulted;
        if pslot != 0 {
            s.procs[pslot].state = ProcessState::Faulted(info);
        }
        PROCS_FAULTED.fetch_add(1, Ordering::Relaxed);
        THREADS_EXITED.fetch_add(1, Ordering::Relaxed);
        veltrix_uart::print("[sched] FAULT_ISOLATED pid=");
        print_u64(pid as u64);
        veltrix_uart::print(" proc=");
        veltrix_uart::print(s.procs[pslot].name_str());
        veltrix_uart::print(" ec=");
        print_u64(ec);
        veltrix_uart::print("\r\n");
        pid
    };
    if let Some(cb) = unsafe { *addr_of!(ON_PROC_TERMINATE) } {
        cb(pid, true);
    }
    unsafe {
        schedule_locked(false);
    }
    loop {
        core::hint::spin_loop();
    }
}

/// Query thread state by TID.
pub fn thread_state(tid: u32) -> Option<ThreadState> {
    let daif = irq_save();
    let res = unsafe {
        let s = &*addr_of!(SCHED);
        let mut found = None;
        for i in 0..MAX_THREADS {
            if s.threads[i].tid == tid && s.threads[i].state != ThreadState::Empty {
                found = Some(s.threads[i].state);
                break;
            }
        }
        found
    };
    irq_restore(daif);
    res
}

/// Query process state by PID.
pub fn process_state(pid: u32) -> Option<ProcessState> {
    let daif = irq_save();
    let res = unsafe {
        let s = &*addr_of!(SCHED);
        let mut found = None;
        for i in 0..MAX_PROCS {
            if s.procs[i].pid == pid && s.procs[i].state != ProcessState::Empty {
                found = Some(s.procs[i].state);
                break;
            }
        }
        found
    };
    irq_restore(daif);
    res
}

/// Wait for a user process `pid` to exit or fault (with timeout in ms). Reaps its resources when done.
pub fn wait_process(pid: u32, timeout_ms: u64) -> Option<ProcessExit> {
    let deadline_ticks = veltrix_timer::ticks().saturating_add((timeout_ms + 9) / 10);
    loop {
        if let Some(st) = process_state(pid) {
            match st {
                ProcessState::Exited(code) => {
                    reap_dead();
                    return Some(ProcessExit {
                        pid,
                        exit_code: code,
                        faulted: false,
                        fault: None,
                    });
                }
                ProcessState::Faulted(info) => {
                    reap_dead();
                    return Some(ProcessExit {
                        pid,
                        exit_code: -1,
                        faulted: true,
                        fault: Some(info),
                    });
                }
                ProcessState::Alive => {}
                ProcessState::Empty => return None,
            }
        } else {
            return None;
        }
        if veltrix_timer::ticks() >= deadline_ticks {
            return None;
        }
        sleep_ticks(1);
    }
}

/// Wait for a kernel thread `tid` to exit (with timeout in ms).
pub fn wait_thread(tid: u32, timeout_ms: u64) -> Option<i32> {
    let deadline_ticks = veltrix_timer::ticks().saturating_add((timeout_ms + 9) / 10);
    loop {
        match thread_state(tid) {
            Some(ThreadState::Exited(code)) => {
                reap_dead();
                return Some(code);
            }
            Some(ThreadState::Faulted) => {
                reap_dead();
                return Some(-1);
            }
            None => return None,
            _ => {}
        }
        if veltrix_timer::ticks() >= deadline_ticks {
            return None;
        }
        sleep_ticks(1);
    }
}

/// Force-terminate a user process (e.g. cleanup of long-running services at test end).
pub fn kill_process(pid: u32) -> bool {
    let daif = irq_save();
    let killed = unsafe {
        let s = &mut *addr_of_mut!(SCHED);
        let mut ok = false;
        for i in 1..MAX_PROCS {
            if s.procs[i].pid == pid && s.procs[i].state == ProcessState::Alive {
                s.procs[i].state = ProcessState::Exited(-9);
                for t in 1..MAX_THREADS {
                    if s.threads[t].pid == pid
                        && !matches!(
                            s.threads[t].state,
                            ThreadState::Empty | ThreadState::Exited(_) | ThreadState::Faulted
                        )
                    {
                        s.threads[t].state = ThreadState::Exited(-9);
                    }
                }
                ok = true;
                break;
            }
        }
        ok
    };
    irq_restore(daif);
    if killed {
        if let Some(cb) = unsafe { *addr_of!(ON_PROC_TERMINATE) } {
            cb(pid, false);
        }
        reap_dead();
    }
    killed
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
