#![no_std]

//! Veltrix Native — EL0 -> EL1 System Call Dispatcher (Life 0.0.3 + extensible Nexus 0.0.4 hook).

use core::ptr::addr_of_mut;
use veltrix_abi::*;
use veltrix_exception::TrapFrame;
use veltrix_sched::{
    current_pid, current_tid, exit_current, sleep_ms, with_current_address_space, yield_now,
};
use veltrix_timer;
use veltrix_uart;

pub type ExtSyscallFn = fn(u64, &mut TrapFrame) -> Option<i64>;

static mut EXT_HANDLER: Option<ExtSyscallFn> = None;

/// Register an extended syscall handler (used by Nexus 0.0.4 IPC/Cap/Service layer).
pub fn set_ext_handler(f: ExtSyscallFn) {
    unsafe {
        *addr_of_mut!(EXT_HANDLER) = Some(f);
    }
}

/// Main SVC #0 handler invoked from `veltrix_exception` when EC == 0x15 (EL0 SVC).
/// ABI: x8 = syscall number, x0..x5 = args, x0 = i64 return value.
pub fn dispatch(frame: &mut TrapFrame) {
    let nr = frame.x[8];
    let ret: i64 = match nr {
        SYS_WRITE => sys_write(frame.x[0] as usize, frame.x[1] as usize),
        SYS_EXIT => {
            let code = frame.x[0] as i32;
            exit_current(code)
        }
        SYS_YIELD => {
            yield_now();
            E_OK
        }
        SYS_SLEEP_MS => {
            let ms = frame.x[0].min(60_000);
            sleep_ms(ms);
            E_OK
        }
        SYS_GETPID => current_pid() as i64,
        SYS_GETTID => current_tid() as i64,
        SYS_UPTIME_MS => veltrix_timer::uptime_ms() as i64,
        _ => {
            if let Some(ext) = unsafe { *addr_of_mut!(EXT_HANDLER) } {
                ext(nr, frame).unwrap_or(E_NOSYS)
            } else {
                E_NOSYS
            }
        }
    };
    frame.x[0] = ret as u64;
}

/// SYS_WRITE(ptr: usize, len: usize) -> bytes written or -EFAULT/-EINVAL.
/// Strictly validates that `[ptr .. ptr + len)` is mapped & readable in the caller's EL0 AddressSpace.
fn sys_write(ptr: usize, len: usize) -> i64 {
    if len == 0 {
        return 0;
    }
    if len > 256 {
        return E_INVAL;
    }
    let mut kbuf = [0u8; 256];
    let ok = with_current_address_space(|space| space.copy_from_user(ptr, &mut kbuf[..len]));
    match ok {
        Some(Ok(())) => {
            veltrix_uart::write_bytes(&kbuf[..len]);
            len as i64
        }
        _ => E_FAULT,
    }
}
