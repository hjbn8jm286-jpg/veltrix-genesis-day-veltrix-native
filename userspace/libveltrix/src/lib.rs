#![no_std]

//! Veltrix Native EL0 userspace runtime (real ARM64 `svc #0` syscalls).

use core::arch::asm;
use core::panic::PanicInfo;
pub use veltrix_abi::*;

#[inline(always)]
pub fn syscall0(nr: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "svc #0",
            in("x8") nr,
            lateout("x0") ret,
            options(nostack),
        );
    }
    ret
}

#[inline(always)]
pub fn syscall1(nr: u64, a0: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "svc #0",
            in("x8") nr,
            inout("x0") a0 => ret,
            options(nostack),
        );
    }
    ret
}

#[inline(always)]
pub fn syscall2(nr: u64, a0: u64, a1: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "svc #0",
            in("x8") nr,
            inout("x0") a0 => ret,
            in("x1") a1,
            options(nostack),
        );
    }
    ret
}

#[inline(always)]
pub fn syscall3(nr: u64, a0: u64, a1: u64, a2: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "svc #0",
            in("x8") nr,
            inout("x0") a0 => ret,
            in("x1") a1,
            in("x2") a2,
            options(nostack),
        );
    }
    ret
}

#[inline(always)]
pub fn syscall4(nr: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "svc #0",
            in("x8") nr,
            inout("x0") a0 => ret,
            in("x1") a1,
            in("x2") a2,
            in("x3") a3,
            options(nostack),
        );
    }
    ret
}

pub fn write_raw(ptr: usize, len: usize) -> i64 {
    syscall2(SYS_WRITE, ptr as u64, len as u64)
}

pub fn print(s: &str) {
    let bytes = s.as_bytes();
    let mut off = 0;
    while off < bytes.len() {
        let chunk = (bytes.len() - off).min(240);
        let _ = write_raw(bytes.as_ptr() as usize + off, chunk);
        off += chunk;
    }
}

pub fn print_u64(v: u64) {
    if v == 0 {
        print("0");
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
        print(s);
    }
}

pub fn print_i64(v: i64) {
    if v < 0 {
        print("-");
        print_u64(v.wrapping_neg() as u64);
    } else {
        print_u64(v as u64);
    }
}

pub fn print_hex(v: u64) {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut buf = [0u8; 18];
    buf[0] = b'0';
    buf[1] = b'x';
    for i in 0..16 {
        let shift = (15 - i) * 4;
        buf[2 + i] = HEX[((v >> shift) & 0xf) as usize];
    }
    if let Ok(s) = core::str::from_utf8(&buf) {
        print(s);
    }
}

pub fn exit(code: i32) -> ! {
    syscall1(SYS_EXIT, code as u64);
    loop {
        core::hint::spin_loop();
    }
}

pub fn yield_now() {
    let _ = syscall0(SYS_YIELD);
}

pub fn sleep_ms(ms: u64) {
    let _ = syscall1(SYS_SLEEP_MS, ms);
}

pub fn getpid() -> u32 {
    syscall0(SYS_GETPID) as u32
}

pub fn gettid() -> u32 {
    syscall0(SYS_GETTID) as u32
}

pub fn uptime_ms() -> u64 {
    syscall0(SYS_UPTIME_MS) as u64
}

// ---- Nexus 0.0.4 IPC / Capability / Service wrappers ----

pub fn ep_create() -> i64 {
    syscall0(SYS_EP_CREATE)
}

pub fn ipc_send(ep_cap: u32, msg: &IpcMsg) -> i64 {
    syscall2(SYS_IPC_SEND, ep_cap as u64, msg as *const IpcMsg as u64)
}

pub fn ipc_recv(ep_cap: u32, out: &mut IpcMsg) -> i64 {
    syscall2(SYS_IPC_RECV, ep_cap as u64, out as *mut IpcMsg as u64)
}

pub fn ipc_call(ep_cap: u32, req: &IpcMsg, reply: &mut IpcMsg) -> i64 {
    syscall3(
        SYS_IPC_CALL,
        ep_cap as u64,
        req as *const IpcMsg as u64,
        reply as *mut IpcMsg as u64,
    )
}

pub fn ipc_reply(reply_cap: u32, reply: &IpcMsg) -> i64 {
    syscall2(SYS_IPC_REPLY, reply_cap as u64, reply as *const IpcMsg as u64)
}

pub fn cap_derive(src_cap: u32, new_rights: u32) -> i64 {
    syscall2(SYS_CAP_DERIVE, src_cap as u64, new_rights as u64)
}

pub fn cap_close(cap: u32) -> i64 {
    syscall1(SYS_CAP_CLOSE, cap as u64)
}

pub fn svc_register(name: &str, ep_cap: u32) -> i64 {
    syscall3(
        SYS_SVC_REGISTER,
        name.as_ptr() as u64,
        name.len() as u64,
        ep_cap as u64,
    )
}

pub fn svc_lookup(name: &str) -> i64 {
    syscall2(SYS_SVC_LOOKUP, name.as_ptr() as u64, name.len() as u64)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    print("[user] PANIC\n");
    exit(-99)
}
