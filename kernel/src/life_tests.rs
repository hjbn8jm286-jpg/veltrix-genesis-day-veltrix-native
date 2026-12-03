//! Life 0.0.3 comprehensive on-target verification suite (real EL1 & EL0 execution, zero mocks).

use core::ptr::addr_of;
use core::sync::atomic::{AtomicU64, Ordering};
use veltrix_elf::ElfError;
use veltrix_exception;
use veltrix_pmm::PhysAllocator;
use veltrix_sched::{
    self as sched, SpawnError, ThreadState, CONTEXT_SWITCHES, PREEMPTIONS, PROCS_FAULTED,
};
use veltrix_timer;
use veltrix_uart;

// Real AArch64 ELF64 executables built by `userspace/` via rustc + rust-lld.
static ELF_WORKER_A: &[u8] = include_bytes!("../../userspace/target/aarch64-unknown-none/release/u_worker_a");
static ELF_WORKER_B: &[u8] = include_bytes!("../../userspace/target/aarch64-unknown-none/release/u_worker_b");
static ELF_FAULT_KREAD: &[u8] = include_bytes!("../../userspace/target/aarch64-unknown-none/release/u_fault_kread");
static ELF_FAULT_KWRITE: &[u8] = include_bytes!("../../userspace/target/aarch64-unknown-none/release/u_fault_kwrite");
static ELF_FAULT_PRIV: &[u8] = include_bytes!("../../userspace/target/aarch64-unknown-none/release/u_fault_priv");
static ELF_FAULT_NULL: &[u8] = include_bytes!("../../userspace/target/aarch64-unknown-none/release/u_fault_null");
static ELF_FAULT_WX: &[u8] = include_bytes!("../../userspace/target/aarch64-unknown-none/release/u_fault_wx");
static ELF_FAULT_BADPTR: &[u8] = include_bytes!("../../userspace/target/aarch64-unknown-none/release/u_fault_badptr");

static KERNEL_CANARY: AtomicU64 = AtomicU64::new(0xDEAD_BEEF_CAFE_BABE);
static KT_COUNT_A: AtomicU64 = AtomicU64::new(0);
static KT_COUNT_B: AtomicU64 = AtomicU64::new(0);
static KT_INTERLEAVE: AtomicU64 = AtomicU64::new(0);
static KT_LAST_WHO: AtomicU64 = AtomicU64::new(0);
static KT_WAKE_VAL: AtomicU64 = AtomicU64::new(0);
static KT_SLEPT_MS: AtomicU64 = AtomicU64::new(0);

fn kthread_spin(who: usize) {
    let t0 = veltrix_timer::uptime_ms();
    // Pure CPU loop WITHOUT calling yield_now() — relies strictly on hardware timer preemption!
    while veltrix_timer::uptime_ms().saturating_sub(t0) < 60 {
        if who == 1 {
            KT_COUNT_A.fetch_add(1, Ordering::Relaxed);
        } else {
            KT_COUNT_B.fetch_add(1, Ordering::Relaxed);
        }
        let prev = KT_LAST_WHO.swap(who as u64, Ordering::Relaxed);
        if prev != 0 && prev != who as u64 {
            KT_INTERLEAVE.fetch_add(1, Ordering::Relaxed);
        }
        core::hint::spin_loop();
    }
    sched::exit_current(if who == 1 { 11 } else { 22 });
}

fn kthread_sleep_wake(_arg: usize) {
    let t0 = veltrix_timer::uptime_ms();
    sched::sleep_ms(50);
    let dt = veltrix_timer::uptime_ms().saturating_sub(t0);
    KT_SLEPT_MS.store(dt, Ordering::Release);

    let wake = sched::block_current();
    KT_WAKE_VAL.store(wake as u64, Ordering::Release);
    sched::exit_current(33);
}

pub fn run_life_suite() -> bool {
    veltrix_uart::print("[life] === Life 0.0.3 verification suite ===\r\n");
    let mut pass = 0u32;
    let mut fail = 0u32;

    macro_rules! check {
        ($name:expr, $cond:expr) => {{
            if $cond {
                veltrix_uart::print("[life] PASS ");
                veltrix_uart::print($name);
                veltrix_uart::print("\r\n");
                pass += 1;
            } else {
                veltrix_uart::print("[life] FAIL ");
                veltrix_uart::print($name);
                veltrix_uart::print("\r\n");
                fail += 1;
            }
        }};
    }

    // ---- T1: Kernel threads + real ARM64 context switch + preemptive scheduling ----
    KT_COUNT_A.store(0, Ordering::Relaxed);
    KT_COUNT_B.store(0, Ordering::Relaxed);
    KT_INTERLEAVE.store(0, Ordering::Relaxed);
    KT_LAST_WHO.store(0, Ordering::Relaxed);
    let sw0 = CONTEXT_SWITCHES.load(Ordering::Relaxed);
    let pr0 = PREEMPTIONS.load(Ordering::Relaxed);

    let ta = sched::spawn_kernel_thread("kt_spin_a", kthread_spin, 1);
    let tb = sched::spawn_kernel_thread("kt_spin_b", kthread_spin, 2);
    let t1_ok = match (ta, tb) {
        (Ok(tid_a), Ok(tid_b)) => {
            let ea = sched::wait_thread(tid_a, 3000);
            let eb = sched::wait_thread(tid_b, 3000);
            let ca = KT_COUNT_A.load(Ordering::Relaxed);
            let cb = KT_COUNT_B.load(Ordering::Relaxed);
            let il = KT_INTERLEAVE.load(Ordering::Relaxed);
            let sw = CONTEXT_SWITCHES.load(Ordering::Relaxed) - sw0;
            let pr = PREEMPTIONS.load(Ordering::Relaxed) - pr0;
            veltrix_uart::print("[life] kthread_preempt ca=");
            print_u64(ca);
            veltrix_uart::print(" cb=");
            print_u64(cb);
            veltrix_uart::print(" interleave=");
            print_u64(il);
            veltrix_uart::print(" switches=");
            print_u64(sw);
            veltrix_uart::print(" preempts=");
            print_u64(pr);
            veltrix_uart::print("\r\n");
            ea == Some(11) && eb == Some(22) && ca > 0 && cb > 0 && il > 0 && pr > 0
        }
        _ => false,
    };
    check!("kthread_preempt", t1_ok);

    // ---- T2: Thread sleep & explicit block/wake ----
    KT_WAKE_VAL.store(0, Ordering::Relaxed);
    KT_SLEPT_MS.store(0, Ordering::Relaxed);
    let t2_ok = match sched::spawn_kernel_thread("kt_sleep_wake", kthread_sleep_wake, 0) {
        Ok(tid) => {
            // Wait until thread enters Blocked state after sleeping 50ms
            let mut blocked = false;
            for _ in 0..50 {
                if sched::thread_state(tid) == Some(ThreadState::Blocked) {
                    blocked = true;
                    break;
                }
                sched::sleep_ms(10);
            }
            let woke = blocked && sched::wake_thread(tid, 0xCAFE);
            let ec = sched::wait_thread(tid, 2000);
            let slept = KT_SLEPT_MS.load(Ordering::Acquire);
            let wv = KT_WAKE_VAL.load(Ordering::Acquire);
            veltrix_uart::print("[life] sleep_wake slept_ms=");
            print_u64(slept);
            veltrix_uart::print(" wake_val=");
            print_hex(wv);
            veltrix_uart::print("\r\n");
            blocked && woke && ec == Some(33) && slept >= 30 && wv == 0xCAFE
        }
        Err(_) => false,
    };
    check!("kthread_sleep_wake", t2_ok);

    // ---- T3: ELF64 loader rejects malformed / W+X / kernel-VA ELFs ----
    let bad_magic = [0u8; 128];
    let r_magic = matches!(
        sched::spawn_user_elf("bad_magic", &bad_magic, 0, 0),
        Err(SpawnError::Elf(ElfError::BadMagic))
    );
    let wx_elf = build_test_elf(0x0040_0000, 0x0040_0000, 7); // PF_R|PF_W|PF_X
    let r_wx = matches!(
        sched::spawn_user_elf("bad_wx", &wx_elf, 0, 0),
        Err(SpawnError::Elf(ElfError::WritableAndExecutable))
    );
    let kva_elf = build_test_elf(0x4000_0000, 0x4000_0000, 5);
    let r_kva = matches!(
        sched::spawn_user_elf("bad_kva", &kva_elf, 0, 0),
        Err(SpawnError::Elf(ElfError::SegmentVaInvalid))
    );
    let mmio_elf = build_test_elf(0x0900_0000, 0x0900_0000, 5);
    let r_mmio = matches!(
        sched::spawn_user_elf("bad_mmio", &mmio_elf, 0, 0),
        Err(SpawnError::Elf(ElfError::SegmentVaInvalid))
    );
    let ov_elf = build_overlap_elf();
    let r_ov = matches!(
        sched::spawn_user_elf("bad_overlap", &ov_elf, 0, 0),
        Err(SpawnError::Elf(ElfError::OverlappingSegments))
    );
    check!("elf_validation", r_magic && r_wx && r_kva && r_mmio && r_ov);

    // ---- T4: Concurrent EL0 ELF64 processes + independent AddressSpaces + preemption + syscalls ----
    let pages_before_el0 = PhysAllocator::free_pages();
    let sc0 = veltrix_exception::SYSCALL_COUNT.load(Ordering::Relaxed);
    let pa = sched::spawn_user_elf("u_worker_a", ELF_WORKER_A, 0, 0);
    let pb = sched::spawn_user_elf("u_worker_b", ELF_WORKER_B, 0, 0);
    let t4_ok = match (pa, pb) {
        (Ok((pid_a, _)), Ok((pid_b, _))) => {
            let ex_a = sched::wait_process(pid_a, 5000);
            let ex_b = sched::wait_process(pid_b, 5000);
            let sc = veltrix_exception::SYSCALL_COUNT.load(Ordering::Relaxed) - sc0;
            veltrix_uart::print("[life] el0_workers pid_a=");
            print_u64(pid_a as u64);
            veltrix_uart::print(" pid_b=");
            print_u64(pid_b as u64);
            veltrix_uart::print(" syscalls=");
            print_u64(sc);
            veltrix_uart::print("\r\n");
            match (ex_a, ex_b) {
                (Some(a), Some(b)) => {
                    !a.faulted
                        && a.exit_code == 42
                        && !b.faulted
                        && b.exit_code == 77
                        && pid_a != pid_b
                        && sc >= 8
                }
                _ => false,
            }
        }
        _ => false,
    };
    check!("el0_multitask_isolation", t4_ok);

    // ---- T5..T9: Illegal EL0 operations MUST fault & terminate without harming kernel ----
    let canary_va = addr_of!(KERNEL_CANARY) as usize as u64;

    let t5_ok = expect_el0_fault("u_fault_kread", ELF_FAULT_KREAD, canary_va);
    check!("el0_fault_kread", t5_ok && KERNEL_CANARY.load(Ordering::Relaxed) == 0xDEAD_BEEF_CAFE_BABE);

    let t6_ok = expect_el0_fault("u_fault_kwrite", ELF_FAULT_KWRITE, 0);
    check!("el0_fault_kwrite", t6_ok);

    let t7_ok = expect_el0_fault("u_fault_priv", ELF_FAULT_PRIV, 0);
    check!("el0_fault_priv", t7_ok);

    let t8_ok = expect_el0_fault("u_fault_null", ELF_FAULT_NULL, 0);
    check!("el0_fault_null", t8_ok);

    let t9_ok = expect_el0_fault("u_fault_wx", ELF_FAULT_WX, 0);
    check!("el0_fault_wx", t9_ok);

    // ---- T10: Confused-deputy syscall pointer validation ----
    let t10_ok = match sched::spawn_user_elf("u_fault_badptr", ELF_FAULT_BADPTR, canary_va, 0) {
        Ok((pid, _)) => match sched::wait_process(pid, 3000) {
            Some(ex) => !ex.faulted && ex.exit_code == 0,
            None => false,
        },
        Err(_) => false,
    };
    check!("el0_syscall_badptr", t10_ok);

    // ---- T11: Post-fault kernel & userspace health + zero PMM page leak ----
    let t11_run_ok = match sched::spawn_user_elf("u_worker_post", ELF_WORKER_B, 0, 0) {
        Ok((pid, _)) => match sched::wait_process(pid, 5000) {
            Some(ex) => !ex.faulted && ex.exit_code == 77,
            None => false,
        },
        Err(_) => false,
    };
    sched::reap_dead();
    let pages_after_el0 = PhysAllocator::free_pages();
    let leaked = pages_before_el0.saturating_sub(pages_after_el0);
    veltrix_uart::print("[life] pmm_before=");
    print_u64(pages_before_el0 as u64);
    veltrix_uart::print(" pmm_after=");
    print_u64(pages_after_el0 as u64);
    veltrix_uart::print(" leaked=");
    print_u64(leaked as u64);
    veltrix_uart::print(" procs_faulted=");
    print_u64(PROCS_FAULTED.load(Ordering::Relaxed));
    veltrix_uart::print("\r\n");
    check!("post_fault_health_zero_leak", t11_run_ok && leaked == 0 && PROCS_FAULTED.load(Ordering::Relaxed) >= 5);

    veltrix_uart::print("[life] summary pass=");
    print_u64(pass as u64);
    veltrix_uart::print(" fail=");
    print_u64(fail as u64);
    veltrix_uart::print(" total=");
    print_u64((pass + fail) as u64);
    veltrix_uart::print("\r\n");

    if fail == 0 {
        veltrix_uart::print("[life] LIFE_ALL_PASS\r\n");
        true
    } else {
        veltrix_uart::print("[life] LIFE_FAIL\r\n");
        false
    }
}

fn expect_el0_fault(name: &str, elf: &[u8], arg0: u64) -> bool {
    match sched::spawn_user_elf(name, elf, arg0, 0) {
        Ok((pid, _)) => match sched::wait_process(pid, 3000) {
            Some(ex) => ex.faulted && ex.fault.is_some(),
            None => false,
        },
        Err(_) => false,
    }
}

fn build_test_elf(entry: u64, vaddr: u64, flags: u32) -> [u8; 256] {
    let mut buf = [0u8; 256];
    buf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    buf[4] = 2;
    buf[5] = 1;
    buf[6] = 1;
    buf[16..18].copy_from_slice(&2u16.to_le_bytes());
    buf[18..20].copy_from_slice(&183u16.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[24..32].copy_from_slice(&entry.to_le_bytes());
    buf[32..40].copy_from_slice(&64u64.to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes());
    buf[54..56].copy_from_slice(&56u16.to_le_bytes());
    buf[56..58].copy_from_slice(&1u16.to_le_bytes());
    buf[64..68].copy_from_slice(&1u32.to_le_bytes());
    buf[68..72].copy_from_slice(&flags.to_le_bytes());
    buf[72..80].copy_from_slice(&128u64.to_le_bytes());
    buf[80..88].copy_from_slice(&vaddr.to_le_bytes());
    buf[88..96].copy_from_slice(&vaddr.to_le_bytes());
    buf[96..104].copy_from_slice(&16u64.to_le_bytes());
    buf[104..112].copy_from_slice(&16u64.to_le_bytes());
    buf[112..120].copy_from_slice(&4096u64.to_le_bytes());
    buf
}

fn build_overlap_elf() -> [u8; 320] {
    let mut buf = [0u8; 320];
    buf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    buf[4] = 2;
    buf[5] = 1;
    buf[6] = 1;
    buf[16..18].copy_from_slice(&2u16.to_le_bytes());
    buf[18..20].copy_from_slice(&183u16.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[24..32].copy_from_slice(&0x0040_0000u64.to_le_bytes());
    buf[32..40].copy_from_slice(&64u64.to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes());
    buf[54..56].copy_from_slice(&56u16.to_le_bytes());
    buf[56..58].copy_from_slice(&2u16.to_le_bytes());
    // Seg 0: RX at 0x0040_0000
    buf[64..68].copy_from_slice(&1u32.to_le_bytes());
    buf[68..72].copy_from_slice(&5u32.to_le_bytes());
    buf[72..80].copy_from_slice(&200u64.to_le_bytes());
    buf[80..88].copy_from_slice(&0x0040_0000u64.to_le_bytes());
    buf[96..104].copy_from_slice(&16u64.to_le_bytes());
    buf[104..112].copy_from_slice(&16u64.to_le_bytes());
    // Seg 1: RW overlapping same 4K page at 0x0040_0100
    let o = 64 + 56;
    buf[o..o + 4].copy_from_slice(&1u32.to_le_bytes());
    buf[o + 4..o + 8].copy_from_slice(&6u32.to_le_bytes());
    buf[o + 8..o + 16].copy_from_slice(&200u64.to_le_bytes());
    buf[o + 16..o + 24].copy_from_slice(&0x0040_0100u64.to_le_bytes());
    buf[o + 32..o + 40].copy_from_slice(&16u64.to_le_bytes());
    buf[o + 40..o + 48].copy_from_slice(&16u64.to_le_bytes());
    buf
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
    let mut shift = 60i32;
    while shift >= 0 {
        let nib = ((v >> shift) & 0xf) as u8;
        let s = [HEX[nib as usize]];
        if let Ok(t) = core::str::from_utf8(&s) {
            veltrix_uart::print(t);
        }
        shift -= 4;
    }
}
