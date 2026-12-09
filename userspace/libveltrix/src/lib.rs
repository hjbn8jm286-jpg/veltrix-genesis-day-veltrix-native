#![no_std]

//! Veltrix Native EL0 userspace runtime (real ARM64 `svc #0` syscalls).

use core::arch::asm;
use core::panic::PanicInfo;
pub use veltrix_abi::*;

pub mod heap;
pub mod net_io;
pub mod gfx;
pub mod font;
pub mod ime;
pub mod ui;
pub mod sdk;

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

#[inline(always)]
pub fn syscall6(nr: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "svc #0",
            in("x8") nr,
            inout("x0") a0 => ret,
            in("x1") a1,
            in("x2") a2,
            in("x3") a3,
            in("x4") a4,
            in("x5") a5,
            options(nostack),
        );
    }
    ret
}

pub fn write_raw(ptr: usize, len: usize) -> i64 {
    syscall2(SYS_WRITE, ptr as u64, len as u64)
}

pub fn console_read(buf: &mut [u8], blocking: bool) -> i64 {
    syscall3(
        SYS_CONSOLE_READ,
        buf.as_mut_ptr() as u64,
        buf.len() as u64,
        blocking as u64,
    )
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

pub fn print_bytes(bytes: &[u8]) {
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

/// Ask the scheduler to give `pid` to the next process, only when it is not alive.
pub fn arm_pid_reuse(pid: u32) -> i64 {
    syscall1(SYS_PID_REUSE, pid as u64)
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

pub fn ipc_try_recv(ep_cap: u32, out: &mut IpcMsg) -> i64 {
    syscall2(SYS_IPC_TRY_RECV, ep_cap as u64, out as *mut IpcMsg as u64)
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

// ---- Foundation 0.0.5 V-SHM wrappers ----

pub fn shm_create(size_bytes: usize) -> i64 {
    syscall1(SYS_SHM_CREATE, size_bytes as u64)
}

pub fn shm_map(shm_cap: u32, va_hint: usize, map_flags: u32) -> i64 {
    syscall3(
        SYS_SHM_MAP,
        shm_cap as u64,
        va_hint as u64,
        map_flags as u64,
    )
}

pub fn shm_unmap(va: usize) -> i64 {
    syscall1(SYS_SHM_UNMAP, va as u64)
}

pub fn shm_info(shm_cap: u32, out: &mut ShmInfo) -> i64 {
    syscall2(SYS_SHM_INFO, shm_cap as u64, out as *mut ShmInfo as u64)
}

// ---- Foundation 0.0.5 VirtIO Block wrappers ----

pub fn blk_info(blk_cap: u32, out: &mut BlkInfo) -> i64 {
    syscall2(SYS_BLK_INFO, blk_cap as u64, out as *mut BlkInfo as u64)
}

pub fn blk_read(blk_cap: u32, lba: u64, count: usize, buf: &mut [u8]) -> i64 {
    syscall4(
        SYS_BLK_READ,
        blk_cap as u64,
        lba,
        count as u64,
        buf.as_mut_ptr() as u64,
    )
}

pub fn blk_write(blk_cap: u32, lba: u64, count: usize, buf: &[u8]) -> i64 {
    syscall4(
        SYS_BLK_WRITE,
        blk_cap as u64,
        lba,
        count as u64,
        buf.as_ptr() as u64,
    )
}

/// Issue a durable media flush on `blk_cap` (VirtIO FLUSH when negotiated).
pub fn blk_flush(blk_cap: u32) -> i64 {
    syscall1(SYS_BLK_FLUSH, blk_cap as u64)
}

// ---- Foundation 0.0.5 Process & Telemetry wrappers ----

pub fn proc_spawn_shm(
    proc_auth_cap: u32,
    name: &str,
    shm_cap: u32,
    elf_len: usize,
    grant_flags: u64,
) -> i64 {
    syscall6(
        SYS_PROC_SPAWN_SHM,
        proc_auth_cap as u64,
        name.as_ptr() as u64,
        name.len() as u64,
        shm_cap as u64,
        elf_len as u64,
        grant_flags,
    )
}

pub fn proc_wait(proc_auth_cap: u32, pid: u32, nonblock: bool) -> i64 {
    syscall3(
        SYS_PROC_WAIT,
        proc_auth_cap as u64,
        pid as u64,
        nonblock as u64,
    )
}

pub fn proc_kill(proc_auth_cap: u32, pid: u32) -> i64 {
    syscall2(SYS_PROC_KILL, proc_auth_cap as u64, pid as u64)
}

pub fn sysinfo_mem(out: &mut MemInfo) -> i64 {
    syscall3(SYS_SYSINFO, SYSINFO_MEM, 0, out as *mut MemInfo as u64)
}

pub fn sysinfo_resources(out: &mut ResourceInfo) -> i64 {
    syscall3(
        SYS_SYSINFO,
        SYSINFO_RESOURCES,
        0,
        out as *mut ResourceInfo as u64,
    )
}

pub fn sysinfo_proc(slot: usize, out: &mut ProcInfo) -> i64 {
    syscall3(
        SYS_SYSINFO,
        SYSINFO_PROC,
        slot as u64,
        out as *mut ProcInfo as u64,
    )
}

pub fn sysinfo_service(slot: usize, out: &mut SvcInfo) -> i64 {
    syscall3(
        SYS_SYSINFO,
        SYSINFO_SERVICE,
        slot as u64,
        out as *mut SvcInfo as u64,
    )
}

pub fn sysinfo_version(out: &mut VersionInfo) -> i64 {
    syscall3(
        SYS_SYSINFO,
        SYSINFO_VERSION,
        0,
        out as *mut VersionInfo as u64,
    )
}

pub fn sysinfo_heap(out: &mut HeapInfo) -> i64 {
    syscall3(
        SYS_SYSINFO,
        SYSINFO_HEAP,
        0,
        out as *mut HeapInfo as u64,
    )
}

pub fn sysinfo_kernel_stats(out: &mut KernelStatsInfo) -> i64 {
    syscall3(
        SYS_SYSINFO,
        SYSINFO_KERNEL_STATS,
        0,
        out as *mut KernelStatsInfo as u64,
    )
}

/// Helper to read a NUL-terminated fixed byte array as `&str`.
pub fn cstr_slice(buf: &[u8]) -> &str {
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    core::str::from_utf8(&buf[..len]).unwrap_or("?")
}

/// Wait for a named service to become discoverable via Nexus registry.
pub fn wait_for_service(name: &str, max_wait_ms: u64) -> Option<u32> {
    let mut waited = 0u64;
    while waited <= max_wait_ms {
        let cap = svc_lookup(name);
        if cap > 0 {
            return Some(cap as u32);
        }
        sleep_ms(10);
        waited += 10;
    }
    None
}

// ---- V-FS client helpers over Nexus IPC + V-SHM ----

pub fn vfs_open(vfs_ep: u32, path: &str) -> Result<(u32, u32, u32), i64> {
    let req = IpcMsg::from_bytes(VFS_OP_OPEN, path.as_bytes());
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vfs_ep, &req, &mut rep);
    if rc < 0 {
        return Err(rc);
    }
    if rep.tag != 0 {
        return Err(rep.tag as i64);
    }
    let fd = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]);
    let size = u32::from_le_bytes([rep.data[4], rep.data[5], rep.data[6], rep.data[7]]);
    let flags = u32::from_le_bytes([rep.data[8], rep.data[9], rep.data[10], rep.data[11]]);
    Ok((fd, size, flags))
}

pub fn vfs_close(vfs_ep: u32, fd: u32) -> i64 {
    let mut req = IpcMsg::empty();
    req.tag = VFS_OP_CLOSE;
    req.len = 4;
    req.data[0..4].copy_from_slice(&fd.to_le_bytes());
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vfs_ep, &req, &mut rep);
    if rc < 0 {
        rc
    } else {
        rep.tag as i64
    }
}

pub fn vfs_seek(vfs_ep: u32, fd: u32, offset: u32) -> i64 {
    let mut req = IpcMsg::empty();
    req.tag = VFS_OP_SEEK;
    req.len = 8;
    req.data[0..4].copy_from_slice(&fd.to_le_bytes());
    req.data[4..8].copy_from_slice(&offset.to_le_bytes());
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vfs_ep, &req, &mut rep);
    if rc < 0 {
        rc
    } else {
        rep.tag as i64
    }
}

pub fn vfs_read_shm(vfs_ep: u32, fd: u32, max_len: u32, shm_cap: u32) -> Result<u32, i64> {
    let mut req = IpcMsg::empty();
    req.tag = VFS_OP_READ_SHM;
    req.cap = shm_cap;
    req.len = 8;
    req.data[0..4].copy_from_slice(&fd.to_le_bytes());
    req.data[4..8].copy_from_slice(&max_len.to_le_bytes());
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vfs_ep, &req, &mut rep);
    if rc < 0 {
        return Err(rc);
    }
    if rep.tag != 0 {
        return Err(rep.tag as i64);
    }
    let n = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]);
    Ok(n)
}

pub fn vfs_write_shm(vfs_ep: u32, fd: u32, len: u32, shm_cap: u32) -> Result<u32, i64> {
    let mut req = IpcMsg::empty();
    req.tag = VFS_OP_WRITE_SHM;
    req.cap = shm_cap;
    req.len = 8;
    req.data[0..4].copy_from_slice(&fd.to_le_bytes());
    req.data[4..8].copy_from_slice(&len.to_le_bytes());
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vfs_ep, &req, &mut rep);
    if rc < 0 {
        return Err(rc);
    }
    if rep.tag != 0 {
        return Err(rep.tag as i64);
    }
    let n = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]);
    Ok(n)
}

pub fn vfs_create(vfs_ep: u32, path: &str) -> i64 {
    let req = IpcMsg::from_bytes(VFS_OP_CREATE, path.as_bytes());
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vfs_ep, &req, &mut rep);
    if rc < 0 {
        rc
    } else {
        rep.tag as i64
    }
}

pub fn vfs_mkdir(vfs_ep: u32, path: &str) -> i64 {
    let req = IpcMsg::from_bytes(VFS_OP_MKDIR, path.as_bytes());
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vfs_ep, &req, &mut rep);
    if rc < 0 {
        rc
    } else {
        rep.tag as i64
    }
}

pub fn vfs_unlink(vfs_ep: u32, path: &str) -> i64 {
    let req = IpcMsg::from_bytes(VFS_OP_UNLINK, path.as_bytes());
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vfs_ep, &req, &mut rep);
    if rc < 0 {
        rc
    } else {
        rep.tag as i64
    }
}

pub fn vfs_stat(vfs_ep: u32, path: &str) -> Result<(u32, u32, u32), i64> {
    let req = IpcMsg::from_bytes(VFS_OP_STAT, path.as_bytes());
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vfs_ep, &req, &mut rep);
    if rc < 0 {
        return Err(rc);
    }
    if rep.tag != 0 {
        return Err(rep.tag as i64);
    }
    let size = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]);
    let flags = u32::from_le_bytes([rep.data[4], rep.data[5], rep.data[6], rep.data[7]]);
    let crc = u32::from_le_bytes([rep.data[8], rep.data[9], rep.data[10], rep.data[11]]);
    Ok((size, flags, crc))
}

pub fn vfs_sync(vfs_ep: u32) -> i64 {
    let req = IpcMsg::from_bytes(VFS_OP_SYNC, b"");
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vfs_ep, &req, &mut rep);
    if rc < 0 {
        rc
    } else {
        rep.tag as i64
    }
}

pub fn vfs_volume_info(vfs_ep: u32) -> Result<(bool, u32, bool, bool, u64), i64> {
    let req = IpcMsg::from_bytes(VFS_OP_VOLUME_INFO, b"");
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vfs_ep, &req, &mut rep);
    if rc < 0 {
        return Err(rc);
    }
    if rep.tag != 0 || rep.len < 24 {
        return Err(if rep.tag != 0 { rep.tag as i64 } else { E_INVAL });
    }
    let boot_ok = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]) != 0;
    let boot_cnt = u32::from_le_bytes([rep.data[4], rep.data[5], rep.data[6], rep.data[7]]);
    let data_ok = u32::from_le_bytes([rep.data[8], rep.data[9], rep.data[10], rep.data[11]]) != 0;
    let data_corrupt = u32::from_le_bytes([rep.data[12], rep.data[13], rep.data[14], rep.data[15]]) != 0;
    let data_gen = u64::from_le_bytes(rep.data[16..24].try_into().unwrap());
    Ok((boot_ok, boot_cnt, data_ok, data_corrupt, data_gen))
}

/// Free inodes and free data sectors. Counts only; no file names.
pub fn vfs_data_resources(vfs_ep: u32) -> Result<(u32, u32, u32, u32), i64> {
    let req = IpcMsg::from_bytes(VFS_OP_VOLUME_INFO, b"");
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vfs_ep, &req, &mut rep);
    if rc < 0 {
        return Err(rc);
    }
    if rep.tag != 0 || rep.len < 40 {
        return Err(if rep.tag != 0 { rep.tag as i64 } else { E_INVAL });
    }
    let word = |off: usize| u32::from_le_bytes(rep.data[off..off + 4].try_into().unwrap());
    Ok((word(24), word(28), word(32), word(36)))
}

/// High-level helper: create/overwrite `path` on `/data` with `data` via V-SHM.
pub fn vfs_write_file(vfs_ep: u32, path: &str, data: &[u8]) -> i64 {
    let _ = vfs_create(vfs_ep, path);
    let Ok((fd, _, _)) = vfs_open(vfs_ep, path) else {
        return E_IO;
    };
    let shm_sz = (data.len().max(1) + 4095) & !4095;
    let shm = shm_create(shm_sz);
    if shm <= 0 {
        let _ = vfs_close(vfs_ep, fd);
        return E_NOMEM;
    }
    let shm_cap = shm as u32;
    let va = shm_map(shm_cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
    if va <= 0 {
        let _ = cap_close(shm_cap);
        let _ = vfs_close(vfs_ep, fd);
        return E_FAULT;
    }
    if !data.is_empty() {
        unsafe {
            core::ptr::copy_nonoverlapping(data.as_ptr(), va as usize as *mut u8, data.len());
        }
    }
    let _ = shm_unmap(va as usize);
    let res = match vfs_write_shm(vfs_ep, fd, data.len() as u32, shm_cap) {
        Ok(n) => n as i64,
        Err(e) => e,
    };
    let _ = cap_close(shm_cap);
    let _ = vfs_close(vfs_ep, fd);
    res
}

pub fn vfs_listdir(vfs_ep: u32, dir: &str, idx: u32, name_out: &mut [u8; 40]) -> Result<(usize, u32, u32), i64> {
    let mut req = IpcMsg::empty();
    req.tag = VFS_OP_LISTDIR;
    let db = dir.as_bytes();
    let dlen = db.len().min(44);
    req.data[0..4].copy_from_slice(&idx.to_le_bytes());
    req.data[4..4 + dlen].copy_from_slice(&db[..dlen]);
    req.len = (4 + dlen) as u32;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vfs_ep, &req, &mut rep);
    if rc < 0 {
        return Err(rc);
    }
    if rep.tag != 0 {
        return Err(rep.tag as i64);
    }
    let size = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]);
    let flags = u32::from_le_bytes([rep.data[4], rep.data[5], rep.data[6], rep.data[7]]);
    let nlen = (rep.len as usize).saturating_sub(8).min(40);
    *name_out = [0; 40];
    name_out[..nlen].copy_from_slice(&rep.data[8..8 + nlen]);
    Ok((nlen, size, flags))
}

// ---- Awakening 0.1.0 VirtIO-Net & Syslog helpers ----

pub fn net_info(net_cap: u32, out: &mut NetInfo) -> i64 {
    syscall3(SYS_NET_INFO, net_cap as u64, out as *mut NetInfo as u64, 0)
}

pub fn net_tx(net_cap: u32, frame: &[u8]) -> i64 {
    syscall3(
        SYS_NET_TX,
        net_cap as u64,
        frame.as_ptr() as u64,
        frame.len() as u64,
    )
}

pub fn net_rx(net_cap: u32, buf: &mut [u8]) -> i64 {
    syscall3(
        SYS_NET_RX,
        net_cap as u64,
        buf.as_mut_ptr() as u64,
        buf.len() as u64,
    )
}

pub fn net_reset(net_cap: u32) -> i64 {
    syscall1(SYS_NET_RESET, net_cap as u64)
}

pub fn getrandom(buf: &mut [u8]) -> i64 {
    syscall3(SYS_GETRANDOM, buf.as_mut_ptr() as u64, buf.len() as u64, 0)
}

/// Map anonymous non-executable pages in the high user window. Returns the virtual address.
pub fn anon_map(len: usize) -> i64 {
    syscall1(SYS_ANON_MAP, len as u64)
}

/// Release a range from `anon_map`. The length must be a multiple of the page size.
pub fn anon_unmap(va: usize, len: usize) -> i64 {
    syscall2(SYS_ANON_UNMAP, va as u64, len as u64)
}

pub fn rng_info(out: &mut RngInfo) -> i64 {
    syscall1(SYS_RNG_INFO, out as *mut RngInfo as u64)
}

// ---- VOS Network Foundation 0.1.0: Generation-Hardened Socket + V-SHM Client Helpers ----

pub fn net_sock_create(net_ep: u32, proto: u8) -> Result<u64, i64> {
    let mut req = IpcMsg::empty();
    req.tag = NET_OP_SOCK_CREATE;
    req.data[0] = proto;
    req.len = 1;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(net_ep, &req, &mut rep);
    if rc < 0 {
        return Err(rc);
    }
    if rep.tag != 0 {
        return Err(rep.tag as i64);
    }
    if rep.len < 8 {
        return Err(E_IO);
    }
    Ok(u64::from_le_bytes([
        rep.data[0], rep.data[1], rep.data[2], rep.data[3],
        rep.data[4], rep.data[5], rep.data[6], rep.data[7],
    ]))
}

pub fn net_sock_bind(net_ep: u32, handle: u64, ip: [u8; 4], port: u16) -> Result<u16, i64> {
    let mut req = IpcMsg::empty();
    req.tag = NET_OP_SOCK_BIND;
    req.data[0..8].copy_from_slice(&handle.to_le_bytes());
    req.data[8..12].copy_from_slice(&ip);
    req.data[12..14].copy_from_slice(&port.to_be_bytes());
    req.len = 14;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(net_ep, &req, &mut rep);
    if rc < 0 {
        return Err(rc);
    }
    if rep.tag != 0 {
        return Err(rep.tag as i64);
    }
    if rep.len >= 2 {
        Ok(u16::from_be_bytes([rep.data[0], rep.data[1]]))
    } else {
        Ok(port)
    }
}

pub fn net_sock_close(net_ep: u32, handle: u64) -> i64 {
    let mut req = IpcMsg::empty();
    req.tag = NET_OP_SOCK_CLOSE;
    req.data[0..8].copy_from_slice(&handle.to_le_bytes());
    req.len = 8;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(net_ep, &req, &mut rep);
    if rc < 0 {
        rc
    } else {
        rep.tag as i64
    }
}

pub fn net_sock_poll(net_ep: u32, handle: u64, want_ev: u32, timeout_ms: u16) -> Result<u32, i64> {
    let mut req = IpcMsg::empty();
    req.tag = NET_OP_SOCK_POLL;
    req.data[0..8].copy_from_slice(&handle.to_le_bytes());
    req.data[8..12].copy_from_slice(&want_ev.to_le_bytes());
    req.data[12..14].copy_from_slice(&timeout_ms.to_le_bytes());
    req.len = 14;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(net_ep, &req, &mut rep);
    if rc < 0 {
        return Err(rc);
    }
    if rep.tag != 0 {
        return Err(rep.tag as i64);
    }
    if rep.len < 4 {
        return Err(E_IO);
    }
    Ok(u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]))
}

pub fn net_sock_cancel(net_ep: u32, handle: u64) -> i64 {
    let mut req = IpcMsg::empty();
    req.tag = NET_OP_SOCK_CANCEL;
    req.data[0..8].copy_from_slice(&handle.to_le_bytes());
    req.len = 8;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(net_ep, &req, &mut rep);
    if rc < 0 {
        rc
    } else {
        rep.tag as i64
    }
}

/// Returns this caller's socket slots (including TCP teardown) and pending waiters.
pub fn net_caller_usage(net_ep: u32) -> Result<(u32, u32), i64> {
    let req = IpcMsg::from_bytes(NET_OP_CALLER_USAGE, &[]);
    let mut reply = IpcMsg::empty();
    let rc = ipc_call(net_ep, &req, &mut reply);
    if rc < 0 {
        return Err(rc);
    }
    if reply.tag != 0 {
        return Err(reply.tag as i64);
    }
    if reply.len != 8 {
        return Err(E_IO);
    }
    Ok((
        u32::from_le_bytes(reply.data[..4].try_into().unwrap()),
        u32::from_le_bytes(reply.data[4..8].try_into().unwrap()),
    ))
}

pub fn net_daemon_stats(net_ep: u32) -> Result<NetDaemonStats, i64> {
    let mut req = IpcMsg::empty();
    req.tag = NET_OP_SOCK_STATS;
    req.len = 8;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(net_ep, &req, &mut rep);
    if rc < 0 {
        return Err(rc);
    }
    if rep.tag != 0 {
        return Err(rep.tag as i64);
    }
    if (rep.len as usize) < core::mem::size_of::<NetDaemonStats>() {
        return Err(E_IO);
    }
    let mut st = NetDaemonStats::empty();
    unsafe {
        core::ptr::copy_nonoverlapping(
            rep.data.as_ptr(),
            (&mut st as *mut NetDaemonStats) as *mut u8,
            core::mem::size_of::<NetDaemonStats>(),
        );
    }
    Ok(st)
}

pub fn net_caps(net_ep: u32) -> Result<NetCaps, i64> {
    let mut req = IpcMsg::empty();
    req.tag = NET_OP_CAPS;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(net_ep, &req, &mut rep);
    if rc < 0 {
        return Err(rc);
    }
    if rep.tag != 0 {
        return Err(rep.tag as i64);
    }
    if (rep.len as usize) < core::mem::size_of::<NetCaps>() {
        return Err(E_IO);
    }
    let mut caps = NetCaps {
        ipc_inline_max: 0,
        eth_mtu: 0,
        udp_max_dgram: 0,
        tcp_mss: 0,
        shm_max_transfer: 0,
        max_sockets: 0,
        per_pid_quota: 0,
        flags: 0,
    };
    unsafe {
        core::ptr::copy_nonoverlapping(
            rep.data.as_ptr(),
            (&mut caps as *mut NetCaps) as *mut u8,
            core::mem::size_of::<NetCaps>(),
        );
    }
    Ok(caps)
}

pub fn net_udp_send_shm(
    net_ep: u32,
    handle: u64,
    dst_ip: [u8; 4],
    dst_port: u16,
    shm_cap: u32,
    offset: u32,
    len: u32,
) -> Result<u32, i64> {
    let mut req = IpcMsg::empty();
    req.tag = NET_OP_UDP_SEND_SHM;
    req.cap = shm_cap;
    req.data[0..8].copy_from_slice(&handle.to_le_bytes());
    req.data[8..12].copy_from_slice(&dst_ip);
    req.data[12..14].copy_from_slice(&dst_port.to_be_bytes());
    req.data[14..18].copy_from_slice(&offset.to_le_bytes());
    req.data[18..22].copy_from_slice(&len.to_le_bytes());
    req.len = 22;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(net_ep, &req, &mut rep);
    if rc < 0 {
        return Err(rc);
    }
    if rep.tag != 0 {
        return Err(rep.tag as i64);
    }
    if rep.len >= 4 {
        Ok(u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]))
    } else {
        Ok(len)
    }
}

pub fn net_udp_recv_shm(
    net_ep: u32,
    handle: u64,
    shm_cap: u32,
    offset: u32,
    max_len: u32,
    timeout_ms: u16,
) -> Result<([u8; 4], u16, u32, u32), i64> {
    let mut req = IpcMsg::empty();
    req.tag = NET_OP_UDP_RECV_SHM;
    req.cap = shm_cap;
    req.data[0..8].copy_from_slice(&handle.to_le_bytes());
    req.data[8..12].copy_from_slice(&offset.to_le_bytes());
    req.data[12..16].copy_from_slice(&max_len.to_le_bytes());
    req.data[16..18].copy_from_slice(&timeout_ms.to_le_bytes());
    req.len = 18;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(net_ep, &req, &mut rep);
    if rc < 0 {
        return Err(rc);
    }
    if rep.tag != 0 {
        return Err(rep.tag as i64);
    }
    if rep.len < 14 {
        return Err(E_IO);
    }
    let ip = [rep.data[0], rep.data[1], rep.data[2], rep.data[3]];
    let port = u16::from_be_bytes([rep.data[4], rep.data[5]]);
    let rlen = u32::from_le_bytes([rep.data[6], rep.data[7], rep.data[8], rep.data[9]]);
    let olen = u32::from_le_bytes([rep.data[10], rep.data[11], rep.data[12], rep.data[13]]);
    Ok((ip, port, rlen, olen))
}

pub fn net_tcp_listen(net_ep: u32, handle: u64, backlog: u8) -> i64 {
    let mut req = IpcMsg::empty();
    req.tag = NET_OP_TCP_LISTEN;
    req.data[0..8].copy_from_slice(&handle.to_le_bytes());
    req.data[8] = backlog;
    req.len = 9;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(net_ep, &req, &mut rep);
    if rc < 0 { rc } else { rep.tag as i64 }
}

pub fn net_tcp_accept(net_ep: u32, handle: u64, timeout_ms: u16) -> Result<(u64, [u8; 4], u16), i64> {
    let mut req = IpcMsg::empty();
    req.tag = NET_OP_TCP_ACCEPT;
    req.data[0..8].copy_from_slice(&handle.to_le_bytes());
    req.data[8..10].copy_from_slice(&timeout_ms.to_le_bytes());
    req.len = 10;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(net_ep, &req, &mut rep);
    if rc < 0 {
        return Err(rc);
    }
    if rep.tag != 0 {
        return Err(rep.tag as i64);
    }
    if rep.len < 14 {
        return Err(E_IO);
    }
    let ch = u64::from_le_bytes([
        rep.data[0], rep.data[1], rep.data[2], rep.data[3],
        rep.data[4], rep.data[5], rep.data[6], rep.data[7],
    ]);
    let ip = [rep.data[8], rep.data[9], rep.data[10], rep.data[11]];
    let port = u16::from_be_bytes([rep.data[12], rep.data[13]]);
    Ok((ch, ip, port))
}

pub fn net_tcp_connect(net_ep: u32, handle: u64, dst_ip: [u8; 4], dst_port: u16, timeout_ms: u16) -> i64 {
    let mut req = IpcMsg::empty();
    req.tag = NET_OP_TCP_CONNECT;
    req.data[0..8].copy_from_slice(&handle.to_le_bytes());
    req.data[8..12].copy_from_slice(&dst_ip);
    req.data[12..14].copy_from_slice(&dst_port.to_be_bytes());
    req.data[14..16].copy_from_slice(&timeout_ms.to_le_bytes());
    req.len = 16;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(net_ep, &req, &mut rep);
    if rc < 0 { rc } else { rep.tag as i64 }
}

pub fn net_tcp_send_shm(
    net_ep: u32,
    handle: u64,
    shm_cap: u32,
    offset: u32,
    len: u32,
    timeout_ms: u16,
) -> Result<u32, i64> {
    let mut req = IpcMsg::empty();
    req.tag = NET_OP_TCP_SEND_SHM;
    req.cap = shm_cap;
    req.data[0..8].copy_from_slice(&handle.to_le_bytes());
    req.data[8..12].copy_from_slice(&offset.to_le_bytes());
    req.data[12..16].copy_from_slice(&len.to_le_bytes());
    req.data[16..18].copy_from_slice(&timeout_ms.to_le_bytes());
    req.len = 18;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(net_ep, &req, &mut rep);
    if rc < 0 {
        return Err(rc);
    }
    if rep.tag != 0 {
        return Err(rep.tag as i64);
    }
    if rep.len >= 4 {
        Ok(u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]))
    } else {
        Ok(0)
    }
}

pub fn net_tcp_recv_shm(
    net_ep: u32,
    handle: u64,
    shm_cap: u32,
    offset: u32,
    max_len: u32,
    timeout_ms: u16,
) -> Result<u32, i64> {
    let mut req = IpcMsg::empty();
    req.tag = NET_OP_TCP_RECV_SHM;
    req.cap = shm_cap;
    req.data[0..8].copy_from_slice(&handle.to_le_bytes());
    req.data[8..12].copy_from_slice(&offset.to_le_bytes());
    req.data[12..16].copy_from_slice(&max_len.to_le_bytes());
    req.data[16..18].copy_from_slice(&timeout_ms.to_le_bytes());
    req.len = 18;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(net_ep, &req, &mut rep);
    if rc < 0 {
        return Err(rc);
    }
    if rep.tag != 0 {
        return Err(rep.tag as i64);
    }
    if rep.len >= 4 {
        Ok(u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]))
    } else {
        Ok(0)
    }
}

pub fn net_tcp_shutdown(net_ep: u32, handle: u64, how: u8) -> i64 {
    let mut req = IpcMsg::empty();
    req.tag = NET_OP_TCP_SHUTDOWN;
    req.data[0..8].copy_from_slice(&handle.to_le_bytes());
    req.data[8] = how;
    req.len = 9;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(net_ep, &req, &mut rep);
    if rc < 0 { rc } else { rep.tag as i64 }
}

pub fn net_nic_reset(net_ep: u32) -> Result<(u32, u32), i64> {
    let mut req = IpcMsg::empty();
    req.tag = NET_OP_NIC_RESET;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(net_ep, &req, &mut rep);
    if rc < 0 {
        return Err(rc);
    }
    if rep.tag != 0 {
        return Err(rep.tag as i64);
    }
    if rep.len < 8 {
        return Err(E_IO);
    }
    let resets = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]);
    let link = u32::from_le_bytes([rep.data[4], rep.data[5], rep.data[6], rep.data[7]]);
    Ok((resets, link))
}

pub fn net_ping_ip(net_ep: u32, dst_ip: [u8; 4], seq: u16) -> Result<u64, i64> {
    let mut req = IpcMsg::empty();
    req.tag = NET_OP_PING;
    req.data[0..4].copy_from_slice(&dst_ip);
    req.data[4..6].copy_from_slice(&seq.to_le_bytes());
    req.len = 6;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(net_ep, &req, &mut rep);
    if rc < 0 {
        return Err(rc);
    }
    if rep.tag != 0 {
        return Err(rep.tag as i64);
    }
    if rep.len < 8 {
        return Err(E_IO);
    }
    Ok(u64::from_le_bytes([
        rep.data[0], rep.data[1], rep.data[2], rep.data[3],
        rep.data[4], rep.data[5], rep.data[6], rep.data[7],
    ]))
}

pub fn syslog(log_ep: u32, level: u8, text: &str) -> i64 {
    let mut msg = IpcMsg::empty();
    msg.tag = LOG_OP_WRITE;
    msg.data[0] = level;
    let b = text.as_bytes();
    let n = b.len().min(47);
    msg.data[1..1 + n].copy_from_slice(&b[..n]);
    msg.len = (1 + n) as u32;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(log_ep, &msg, &mut rep);
    if rc == E_OK { rep.tag as i64 } else { rc }
}

// ---- V-Mail client helpers over Nexus IPC + V-SHM ----

pub fn vmail_status(vmail_ep: u32) -> Result<VmailStatus, i64> {
    let mut req = IpcMsg::empty();
    req.tag = VMAIL_OP_STATUS;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vmail_ep, &req, &mut rep);
    if rc < 0 {
        return Err(rc);
    }
    if rep.tag != 0 {
        return Err(rep.tag as i64);
    }
    if (rep.len as usize) < VmailStatus::SIZE {
        return Err(E_IO);
    }
    let mut st = VmailStatus::empty();
    unsafe {
        core::ptr::copy_nonoverlapping(
            rep.data.as_ptr(),
            (&mut st as *mut VmailStatus) as *mut u8,
            VmailStatus::SIZE,
        );
    }
    Ok(st)
}

fn vmail_auth_call(vmail_ep: u32, op: u64, mailbox: &str, token: &[u8; 32]) -> i64 {
    let mb = mailbox.as_bytes();
    if mb.is_empty() || mb.len() > VMAIL_MAX_ID_LEN {
        return E_INVAL;
    }
    let shm = shm_create(VmailAuthPayload::SIZE);
    if shm < 0 {
        return shm;
    }
    let shm_cap = shm as u32;
    let va = shm_map(shm_cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
    if va < 0 {
        let _ = cap_close(shm_cap);
        return va;
    }
    let mut payload = VmailAuthPayload::empty();
    payload.mailbox[..mb.len()].copy_from_slice(mb);
    payload.mailbox_len = mb.len() as u32;
    payload.token = *token;
    unsafe {
        core::ptr::copy_nonoverlapping(
            (&payload as *const VmailAuthPayload) as *const u8,
            va as *mut u8,
            VmailAuthPayload::SIZE,
        );
    }
    let _ = shm_unmap(va as usize);

    let ro_cap = cap_derive(shm_cap, RIGHT_SHM_READ | RIGHT_GRANT);
    let _ = cap_close(shm_cap);
    if ro_cap < 0 {
        return ro_cap;
    }
    let ro_u32 = ro_cap as u32;

    let mut req = IpcMsg::empty();
    req.tag = op;
    req.cap = ro_u32;
    req.len = 4;
    req.data[0..4].copy_from_slice(&(VmailAuthPayload::SIZE as u32).to_le_bytes());
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vmail_ep, &req, &mut rep);
    let _ = cap_close(ro_u32);
    if rc < 0 {
        rc
    } else {
        rep.tag as i64
    }
}

pub fn vmail_register_box(vmail_ep: u32, mailbox: &str, verifier: &[u8; 32]) -> i64 {
    vmail_auth_call(vmail_ep, VMAIL_OP_REGISTER_BOX, mailbox, verifier)
}

pub fn vmail_auth_box(vmail_ep: u32, mailbox: &str, secret: &[u8; 32]) -> i64 {
    vmail_auth_call(vmail_ep, VMAIL_OP_AUTH_BOX, mailbox, secret)
}

pub fn vmail_logout(vmail_ep: u32) -> i64 {
    let mut req = IpcMsg::empty();
    req.tag = VMAIL_OP_LOGOUT;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vmail_ep, &req, &mut rep);
    if rc < 0 {
        rc
    } else {
        rep.tag as i64
    }
}

/// Publish this session's HPKE X25519 public key (32 raw bytes). Secret key never sent.
pub fn vmail_set_hpke_pk(vmail_ep: u32, pk: &[u8; 32]) -> i64 {
    let mut req = IpcMsg::empty();
    req.tag = VMAIL_OP_SET_HPKE_PK;
    req.len = 32;
    req.data[..32].copy_from_slice(pk);
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vmail_ep, &req, &mut rep);
    if rc < 0 {
        rc
    } else {
        rep.tag as i64
    }
}

/// Fetch a mailbox's published HPKE public key (directory lookup; no auth required).
pub fn vmail_get_hpke_pk(vmail_ep: u32, mailbox: &str) -> Result<[u8; 32], i64> {
    if mailbox.is_empty() || mailbox.len() > VMAIL_MAX_ID_LEN {
        return Err(E_INVAL);
    }
    let mut req = IpcMsg::empty();
    req.tag = VMAIL_OP_GET_HPKE_PK;
    req.len = (4 + mailbox.len()) as u32;
    req.data[0..4].copy_from_slice(&(mailbox.len() as u32).to_le_bytes());
    req.data[4..4 + mailbox.len()].copy_from_slice(mailbox.as_bytes());
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vmail_ep, &req, &mut rep);
    if rc < 0 {
        return Err(rc);
    }
    if rep.tag != 0 {
        return Err(rep.tag as i64);
    }
    if rep.len < 32 {
        return Err(E_INVAL);
    }
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&rep.data[..32]);
    Ok(pk)
}

/// Store an opaque client-wrapped HPKE secret (daemon stores blindly; never unwraps).
pub fn vmail_set_sk_wrap(vmail_ep: u32, wrap: &[u8; vmail_crypto::VMAIL_SK_WRAP_LEN]) -> i64 {
    let shm = shm_create(vmail_crypto::VMAIL_SK_WRAP_LEN);
    if shm < 0 {
        return shm;
    }
    let shm_cap = shm as u32;
    let va = shm_map(shm_cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
    if va < 0 {
        let _ = cap_close(shm_cap);
        return va;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(
            wrap.as_ptr(),
            va as *mut u8,
            vmail_crypto::VMAIL_SK_WRAP_LEN,
        );
    }
    let _ = shm_unmap(va as usize);
    let ro_cap = cap_derive(shm_cap, RIGHT_SHM_READ | RIGHT_GRANT);
    let _ = cap_close(shm_cap);
    if ro_cap < 0 {
        return ro_cap;
    }
    let ro_u32 = ro_cap as u32;
    let mut req = IpcMsg::empty();
    req.tag = VMAIL_OP_SET_SK_WRAP;
    req.cap = ro_u32;
    req.len = 4;
    req.data[0..4].copy_from_slice(&(vmail_crypto::VMAIL_SK_WRAP_LEN as u32).to_le_bytes());
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vmail_ep, &req, &mut rep);
    let _ = cap_close(ro_u32);
    if rc < 0 {
        rc
    } else {
        rep.tag as i64
    }
}

/// Fetch opaque wrapped HPKE secret for the current session (if previously stored).
pub fn vmail_get_sk_wrap(
    vmail_ep: u32,
) -> Result<[u8; vmail_crypto::VMAIL_SK_WRAP_LEN], i64> {
    let shm = shm_create(vmail_crypto::VMAIL_SK_WRAP_LEN);
    if shm < 0 {
        return Err(shm);
    }
    let shm_cap = shm as u32;
    let mut req = IpcMsg::empty();
    req.tag = VMAIL_OP_GET_SK_WRAP;
    req.cap = shm_cap;
    req.len = 4;
    req.data[0..4].copy_from_slice(&(vmail_crypto::VMAIL_SK_WRAP_LEN as u32).to_le_bytes());
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vmail_ep, &req, &mut rep);
    if rc < 0 {
        let _ = cap_close(shm_cap);
        return Err(rc);
    }
    if rep.tag != 0 {
        let _ = cap_close(shm_cap);
        return Err(rep.tag as i64);
    }
    let got = if rep.len >= 4 {
        u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]) as usize
    } else {
        0
    };
    if got != vmail_crypto::VMAIL_SK_WRAP_LEN {
        let _ = cap_close(shm_cap);
        return Err(E_INVAL);
    }
    let va = shm_map(shm_cap, 0, SHM_MAP_READ);
    if va < 0 {
        let _ = cap_close(shm_cap);
        return Err(va);
    }
    let mut wrap = [0u8; vmail_crypto::VMAIL_SK_WRAP_LEN];
    unsafe {
        core::ptr::copy_nonoverlapping(
            va as *const u8,
            wrap.as_mut_ptr(),
            vmail_crypto::VMAIL_SK_WRAP_LEN,
        );
    }
    let _ = shm_unmap(va as usize);
    let _ = cap_close(shm_cap);
    Ok(wrap)
}

pub fn vmail_send_envelope(vmail_ep: u32, envelope: &[u8]) -> Result<u32, i64> {
    vmail_commit_envelope(vmail_ep, envelope, None)
}

pub fn vmail_commit_envelope(vmail_ep: u32, envelope: &[u8], draft: Option<(u32, [u8; 16])>) -> Result<u32, i64> {
    if envelope.len() < VmailEnvelopeHeader::SIZE || envelope.len() > VMAIL_MAX_ENVELOPE_LEN {
        return Err(E_INVAL);
    }
    let shm = shm_create(envelope.len());
    if shm < 0 {
        return Err(shm);
    }
    let shm_cap = shm as u32;
    let va = shm_map(shm_cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
    if va < 0 {
        let _ = cap_close(shm_cap);
        return Err(va);
    }
    unsafe {
        core::ptr::copy_nonoverlapping(envelope.as_ptr(), va as *mut u8, envelope.len());
    }
    let _ = shm_unmap(va as usize);

    // Principle of least privilege: hand `svc_vmail` a READ-ONLY SHM capability.
    let ro_cap = cap_derive(shm_cap, RIGHT_SHM_READ | RIGHT_GRANT);
    let _ = cap_close(shm_cap);
    if ro_cap < 0 {
        return Err(ro_cap);
    }
    let ro_u32 = ro_cap as u32;

    let mut req = IpcMsg::empty();
    req.cap = ro_u32;
    if let Some((id, nonce)) = draft {
        req.tag = VMAIL_OP_COMMIT_DRAFT;
        req.len = 24;
        req.data[4..8].copy_from_slice(&id.to_le_bytes());
        req.data[8..24].copy_from_slice(&nonce);
    } else {
        req.tag = VMAIL_OP_SEND_SHM;
        req.len = 4;
    }
    req.data[0..4].copy_from_slice(&(envelope.len() as u32).to_le_bytes());
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vmail_ep, &req, &mut rep);
    let _ = cap_close(ro_u32);
    if rc < 0 {
        return Err(rc);
    }
    if rep.tag != 0 {
        return Err(rep.tag as i64);
    }
    let msg_id = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]);
    Ok(msg_id)
}

pub fn vmail_list(
    vmail_ep: u32,
    idx: u32,
) -> Result<(u32, u64, u32, u32, [u8; VMAIL_MAX_ID_LEN]), i64> {
    let (msg_id, ts_ms, cipher_len, mode, _flags, sender) = vmail_list_ex(vmail_ep, idx)?;
    Ok((msg_id, ts_ms, cipher_len, mode, sender))
}

pub fn vmail_list_ex(
    vmail_ep: u32,
    idx: u32,
) -> Result<(u32, u64, u32, u32, u32, [u8; VMAIL_MAX_ID_LEN]), i64> {
    let mut req = IpcMsg::empty();
    req.tag = VMAIL_OP_LIST;
    req.len = 4;
    req.data[0..4].copy_from_slice(&idx.to_le_bytes());
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vmail_ep, &req, &mut rep);
    if rc < 0 {
        return Err(rc);
    }
    if rep.tag != 0 {
        return Err(rep.tag as i64);
    }
    if rep.len < 44 {
        return Err(E_IO);
    }
    let msg_id = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]);
    let ts_ms = u64::from_le_bytes([
        rep.data[4],
        rep.data[5],
        rep.data[6],
        rep.data[7],
        rep.data[8],
        rep.data[9],
        rep.data[10],
        rep.data[11],
    ]);
    let cipher_len = u32::from_le_bytes([rep.data[12], rep.data[13], rep.data[14], rep.data[15]]);
    let mode = u32::from_le_bytes([rep.data[16], rep.data[17], rep.data[18], rep.data[19]]);
    let mut sender = [0u8; VMAIL_MAX_ID_LEN];
    sender.copy_from_slice(&rep.data[20..44]);
    let flags = if rep.len >= 48 {
        u32::from_le_bytes([rep.data[44], rep.data[45], rep.data[46], rep.data[47]])
    } else {
        0
    };
    Ok((msg_id, ts_ms, cipher_len, mode, flags, sender))
}

pub fn vmail_read_envelope(vmail_ep: u32, msg_id: u32, out_buf: &mut [u8]) -> Result<usize, i64> {
    let cap_bytes = out_buf.len().min(VMAIL_MAX_ENVELOPE_LEN);
    if cap_bytes < VmailEnvelopeHeader::SIZE {
        return Err(E_INVAL);
    }
    let shm = shm_create(cap_bytes);
    if shm < 0 {
        return Err(shm);
    }
    let shm_cap = shm as u32;

    let mut req = IpcMsg::empty();
    req.tag = VMAIL_OP_READ_SHM;
    req.cap = shm_cap;
    req.len = 8;
    req.data[0..4].copy_from_slice(&msg_id.to_le_bytes());
    req.data[4..8].copy_from_slice(&(cap_bytes as u32).to_le_bytes());
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vmail_ep, &req, &mut rep);
    if rc < 0 {
        let _ = cap_close(shm_cap);
        return Err(rc);
    }
    if rep.tag != 0 {
        let _ = cap_close(shm_cap);
        return Err(rep.tag as i64);
    }
    let got = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]) as usize;
    if got > cap_bytes {
        let _ = cap_close(shm_cap);
        return Err(E_IO);
    }
    let va = shm_map(shm_cap, 0, SHM_MAP_READ);
    if va < 0 {
        let _ = cap_close(shm_cap);
        return Err(va);
    }
    unsafe {
        core::ptr::copy_nonoverlapping(va as *const u8, out_buf.as_mut_ptr(), got);
    }
    let _ = shm_unmap(va as usize);
    let _ = cap_close(shm_cap);
    Ok(got)
}

pub fn vmail_delete(vmail_ep: u32, msg_id: u32) -> i64 {
    let mut req = IpcMsg::empty();
    req.tag = VMAIL_OP_DELETE;
    req.len = 4;
    req.data[0..4].copy_from_slice(&msg_id.to_le_bytes());
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vmail_ep, &req, &mut rep);
    if rc < 0 {
        rc
    } else {
        rep.tag as i64
    }
}

pub fn vmail_peer_send_envelope(
    vmail_ep: u32,
    peer_ip: [u8; 4],
    peer_port: u16,
    sni: &str,
    envelope: &[u8],
) -> Result<u32, i64> {
    let sni_b = sni.as_bytes();
    if sni_b.is_empty()
        || sni_b.len() > VMAIL_MAX_SNI_LEN
        || envelope.is_empty()
        || envelope.len() > VMAIL_MAX_ENVELOPE_LEN
    {
        return Err(E_INVAL);
    }
    let total = VmailPeerJobHeader::SIZE + envelope.len();
    let shm = shm_create(total);
    if shm < 0 {
        return Err(shm);
    }
    let shm_cap = shm as u32;
    let va = shm_map(shm_cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
    if va < 0 {
        let _ = cap_close(shm_cap);
        return Err(va);
    }
    let mut hdr = VmailPeerJobHeader::empty();
    hdr.peer_ip = peer_ip;
    hdr.peer_port = peer_port;
    hdr.sni_len = sni_b.len() as u16;
    hdr.env_len = envelope.len() as u32;
    hdr.sni[..sni_b.len()].copy_from_slice(sni_b);
    unsafe {
        core::ptr::copy_nonoverlapping(
            (&hdr as *const VmailPeerJobHeader) as *const u8,
            va as *mut u8,
            VmailPeerJobHeader::SIZE,
        );
        core::ptr::copy_nonoverlapping(
            envelope.as_ptr(),
            (va as usize + VmailPeerJobHeader::SIZE) as *mut u8,
            envelope.len(),
        );
    }
    let _ = shm_unmap(va as usize);

    let ro_cap = cap_derive(shm_cap, RIGHT_SHM_READ | RIGHT_GRANT);
    let _ = cap_close(shm_cap);
    if ro_cap < 0 {
        return Err(ro_cap);
    }
    let tx_cap = ro_cap as u32;

    let mut req = IpcMsg::empty();
    req.tag = VMAIL_OP_PEER_SEND_SHM;
    req.cap = tx_cap;
    req.len = 4;
    req.data[0..4].copy_from_slice(&(total as u32).to_le_bytes());
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vmail_ep, &req, &mut rep);
    let _ = cap_close(tx_cap);
    if rc < 0 {
        return Err(rc);
    }
    if rep.tag != 0 {
        return Err(rep.tag as i64);
    }
    Ok(u32::from_le_bytes([
        rep.data[0],
        rep.data[1],
        rep.data[2],
        rep.data[3],
    ]))
}

pub fn vmail_peer_outbox_stat(vmail_ep: u32) -> Result<VmailPeerStats, i64> {
    let mut req = IpcMsg::empty();
    req.tag = VMAIL_OP_PEER_OUTBOX_STAT;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vmail_ep, &req, &mut rep);
    if rc < 0 {
        return Err(rc);
    }
    if rep.tag != 0 {
        return Err(rep.tag as i64);
    }
    if (rep.len as usize) < VmailPeerStats::SIZE {
        return Err(E_IO);
    }
    let mut st = VmailPeerStats::empty();
    unsafe {
        core::ptr::copy_nonoverlapping(
            rep.data.as_ptr(),
            (&mut st as *mut VmailPeerStats) as *mut u8,
            VmailPeerStats::SIZE,
        );
    }
    Ok(st)
}

/// List caller mailbox's queued outbound jobs (`idx = 0, 1, ...`).
/// Returns `(job_id, attempts, peer_ip, peer_port, sni_trunc_len, sni_trunc_24B)`.
pub fn vmail_peer_outbox_list(
    vmail_ep: u32,
    idx: u32,
) -> Result<(u32, u32, [u8; 4], u16, usize, [u8; 24]), i64> {
    let mut req = IpcMsg::empty();
    req.tag = VMAIL_OP_PEER_OUTBOX_LIST;
    req.len = 4;
    req.data[0..4].copy_from_slice(&idx.to_le_bytes());
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vmail_ep, &req, &mut rep);
    if rc < 0 {
        return Err(rc);
    }
    if rep.tag != 0 {
        return Err(rep.tag as i64);
    }
    if rep.len < 40 {
        return Err(E_IO);
    }
    let job_id = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]);
    let attempts = u32::from_le_bytes([rep.data[4], rep.data[5], rep.data[6], rep.data[7]]);
    let ip = [rep.data[8], rep.data[9], rep.data[10], rep.data[11]];
    let port = u16::from_le_bytes([rep.data[12], rep.data[13]]);
    let slen = u16::from_le_bytes([rep.data[14], rep.data[15]]) as usize;
    let mut sni = [0u8; 24];
    sni.copy_from_slice(&rep.data[16..40]);
    Ok((job_id, attempts, ip, port, slen.min(24), sni))
}

/// Pull next ready outbound job (ONLY allowed for `"veltrix.vmail.net"` owner PID).
pub fn vmail_peer_queue_pull(
    vmail_ep: u32,
    out_buf: &mut [u8],
) -> Result<(VmailPeerJobHeader, usize), i64> {
    if out_buf.len() < VMAIL_MAX_PEER_JOB_LEN {
        return Err(E_INVAL);
    }
    let shm = shm_create(out_buf.len());
    if shm < 0 {
        return Err(shm);
    }
    let shm_cap = shm as u32;
    let mut req = IpcMsg::empty();
    req.tag = VMAIL_OP_PEER_QUEUE_PULL;
    req.cap = shm_cap;
    req.len = 4;
    req.data[0..4].copy_from_slice(&(out_buf.len() as u32).to_le_bytes());
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vmail_ep, &req, &mut rep);
    if rc < 0 {
        let _ = cap_close(shm_cap);
        return Err(rc);
    }
    if rep.tag != 0 {
        let _ = cap_close(shm_cap);
        return Err(rep.tag as i64);
    }
    let got = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]) as usize;
    if got < VmailPeerJobHeader::SIZE || got > out_buf.len() {
        let _ = cap_close(shm_cap);
        return Err(E_IO);
    }
    let va = shm_map(shm_cap, 0, SHM_MAP_READ);
    if va < 0 {
        let _ = cap_close(shm_cap);
        return Err(va);
    }
    unsafe {
        core::ptr::copy_nonoverlapping(va as *const u8, out_buf.as_mut_ptr(), got);
    }
    let _ = shm_unmap(va as usize);
    let _ = cap_close(shm_cap);
    let mut hdr = VmailPeerJobHeader::empty();
    unsafe {
        core::ptr::copy_nonoverlapping(
            out_buf.as_ptr(),
            (&mut hdr as *mut VmailPeerJobHeader) as *mut u8,
            VmailPeerJobHeader::SIZE,
        );
    }
    Ok((hdr, got - VmailPeerJobHeader::SIZE))
}

pub fn vmail_peer_queue_ack(
    vmail_ep: u32,
    job_id: u32,
    remote_msg_id: u32,
    bytes_tx: u32,
) -> i64 {
    let mut req = IpcMsg::empty();
    req.tag = VMAIL_OP_PEER_QUEUE_ACK;
    req.len = 12;
    req.data[0..4].copy_from_slice(&job_id.to_le_bytes());
    req.data[4..8].copy_from_slice(&remote_msg_id.to_le_bytes());
    req.data[8..12].copy_from_slice(&bytes_tx.to_le_bytes());
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vmail_ep, &req, &mut rep);
    if rc < 0 { rc } else { rep.tag as i64 }
}

/// Ask svc_vmail to compute `auth_mac` with the node receipt secret (reply carries 32B tag).
pub fn vmail_peer_seal_receipt(vmail_ep: u32, ack: &mut VmailDurableAck) -> i64 {
    let shm = shm_create(VmailDurableAck::SIZE);
    if shm < 0 {
        return shm;
    }
    let shm_cap = shm as u32;
    let va = shm_map(shm_cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
    if va < 0 {
        let _ = cap_close(shm_cap);
        return va;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(
            (ack as *const VmailDurableAck) as *const u8,
            va as *mut u8,
            VmailDurableAck::SIZE,
        );
    }
    let _ = shm_unmap(va as usize);
    let ro = cap_derive(shm_cap, RIGHT_SHM_READ | RIGHT_GRANT);
    let _ = cap_close(shm_cap);
    if ro < 0 {
        return ro;
    }
    let mut req = IpcMsg::empty();
    req.tag = VMAIL_OP_PEER_SEAL_RECEIPT;
    req.cap = ro as u32;
    req.len = 4;
    req.data[0..4].copy_from_slice(&(VmailDurableAck::SIZE as u32).to_le_bytes());
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vmail_ep, &req, &mut rep);
    let _ = cap_close(ro as u32);
    if rc < 0 {
        return rc;
    }
    if (rep.tag as i64) != E_OK {
        return rep.tag as i64;
    }
    if (rep.len as usize) < 32 {
        return E_IO;
    }
    ack.auth_mac.copy_from_slice(&rep.data[..32]);
    E_OK
}

/// Submit a sealed persistence receipt.
/// Returns `E_OK` only when outbox wiped (D3+). `VMAIL_RC_REMOTE_SYNCED` = held at SYNCED.
pub fn vmail_peer_persist_ack(vmail_ep: u32, ack: &VmailDurableAck) -> i64 {
    let shm = shm_create(VmailDurableAck::SIZE);
    if shm < 0 {
        return shm;
    }
    let shm_cap = shm as u32;
    let va = shm_map(shm_cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
    if va < 0 {
        let _ = cap_close(shm_cap);
        return va;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(
            (ack as *const VmailDurableAck) as *const u8,
            va as *mut u8,
            VmailDurableAck::SIZE,
        );
    }
    let _ = shm_unmap(va as usize);
    let ro = cap_derive(shm_cap, RIGHT_SHM_READ | RIGHT_GRANT);
    let _ = cap_close(shm_cap);
    if ro < 0 {
        return ro;
    }
    let mut req = IpcMsg::empty();
    req.tag = VMAIL_OP_PEER_PERSIST_ACK;
    req.cap = ro as u32;
    req.len = 4;
    req.data[0..4].copy_from_slice(&(VmailDurableAck::SIZE as u32).to_le_bytes());
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vmail_ep, &req, &mut rep);
    let _ = cap_close(ro as u32);
    if rc < 0 {
        rc
    } else {
        rep.tag as i64
    }
}

pub fn vmail_peer_delivery_stat(vmail_ep: u32) -> Result<VmailDeliveryStats, i64> {
    let mut req = IpcMsg::empty();
    req.tag = VMAIL_OP_PEER_DELIVERY_STAT;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vmail_ep, &req, &mut rep);
    if rc < 0 {
        return Err(rc);
    }
    if rep.tag != 0 {
        return Err(rep.tag as i64);
    }
    if (rep.len as usize) < VmailDeliveryStats::SIZE {
        return Err(E_IO);
    }
    let mut st = VmailDeliveryStats::empty();
    unsafe {
        core::ptr::copy_nonoverlapping(
            rep.data.as_ptr(),
            (&mut st as *mut VmailDeliveryStats) as *mut u8,
            VmailDeliveryStats::SIZE,
        );
    }
    Ok(st)
}

pub fn vmail_peer_cancel(vmail_ep: u32, job_id: u32) -> i64 {
    let mut req = IpcMsg::empty();
    req.tag = VMAIL_OP_PEER_CANCEL;
    req.len = 4;
    req.data[0..4].copy_from_slice(&job_id.to_le_bytes());
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vmail_ep, &req, &mut rep);
    if rc < 0 {
        rc
    } else {
        rep.tag as i64
    }
}

pub fn vmail_peer_queue_nack(
    vmail_ep: u32,
    job_id: u32,
    err: i64,
    is_tls_reject: bool,
) -> i64 {
    let mut req = IpcMsg::empty();
    req.tag = VMAIL_OP_PEER_QUEUE_NACK;
    req.len = 12;
    req.data[0..4].copy_from_slice(&job_id.to_le_bytes());
    req.data[4..8].copy_from_slice(&(err as i32).to_le_bytes());
    req.data[8..12].copy_from_slice(&(if is_tls_reject { 1u32 } else { 0 }).to_le_bytes());
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vmail_ep, &req, &mut rep);
    if rc < 0 { rc } else { rep.tag as i64 }
}

pub fn vmail_peer_tls_reject(vmail_ep: u32, dir_inbound: bool, err: i64) -> i64 {
    let mut req = IpcMsg::empty();
    req.tag = VMAIL_OP_PEER_TLS_REJECT;
    req.len = 8;
    req.data[0..4].copy_from_slice(&(if dir_inbound { 1u32 } else { 0 }).to_le_bytes());
    req.data[4..8].copy_from_slice(&(err as i32).to_le_bytes());
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vmail_ep, &req, &mut rep);
    if rc < 0 { rc } else { rep.tag as i64 }
}

pub fn vmail_peer_deliver_inbound(
    vmail_ep: u32,
    envelope: &[u8],
    bytes_rx: u32,
) -> Result<u32, i64> {
    if envelope.len() < VmailEnvelopeHeader::SIZE || envelope.len() > VMAIL_MAX_ENVELOPE_LEN {
        return Err(E_INVAL);
    }
    let shm = shm_create(envelope.len());
    if shm < 0 {
        return Err(shm);
    }
    let shm_cap = shm as u32;
    let va = shm_map(shm_cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
    if va < 0 {
        let _ = cap_close(shm_cap);
        return Err(va);
    }
    unsafe {
        core::ptr::copy_nonoverlapping(envelope.as_ptr(), va as *mut u8, envelope.len());
    }
    let _ = shm_unmap(va as usize);

    let ro_cap = cap_derive(shm_cap, RIGHT_SHM_READ | RIGHT_GRANT);
    let _ = cap_close(shm_cap);
    if ro_cap < 0 {
        return Err(ro_cap);
    }
    let tx_cap = ro_cap as u32;

    let mut req = IpcMsg::empty();
    req.tag = VMAIL_OP_PEER_DELIVER_INBOUND;
    req.cap = tx_cap;
    req.len = 8;
    req.data[0..4].copy_from_slice(&(envelope.len() as u32).to_le_bytes());
    req.data[4..8].copy_from_slice(&bytes_rx.to_le_bytes());
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vmail_ep, &req, &mut rep);
    let _ = cap_close(tx_cap);
    if rc < 0 {
        return Err(rc);
    }
    if rep.tag != 0 {
        return Err(rep.tag as i64);
    }
    Ok(u32::from_le_bytes([
        rep.data[0],
        rep.data[1],
        rep.data[2],
        rep.data[3],
    ]))
}

pub fn vmail_net_daemon_status(vmail_net_ep: u32) -> Result<VmailNetDaemonStatus, i64> {
    let mut req = IpcMsg::empty();
    req.tag = VMAIL_NET_OP_STATUS;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vmail_net_ep, &req, &mut rep);
    if rc < 0 {
        return Err(rc);
    }
    if rep.tag != 0 {
        return Err(rep.tag as i64);
    }
    if (rep.len as usize) < VmailNetDaemonStatus::SIZE {
        return Err(E_IO);
    }
    let mut st = VmailNetDaemonStatus::empty();
    unsafe {
        core::ptr::copy_nonoverlapping(
            rep.data.as_ptr(),
            (&mut st as *mut VmailNetDaemonStatus) as *mut u8,
            VmailNetDaemonStatus::SIZE,
        );
    }
    Ok(st)
}

pub fn vmail_net_daemon_flush(vmail_net_ep: u32) -> i64 {
    let mut req = IpcMsg::empty();
    req.tag = VMAIL_NET_OP_FLUSH;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vmail_net_ep, &req, &mut rep);
    if rc < 0 { rc } else { rep.tag as i64 }
}

// ---- System-Level Federation Client Helpers ("veltrix.federation") ----

pub fn fed_status(fed_ep: u32) -> Result<FedStatus, i64> {
    let mut req = IpcMsg::empty();
    req.tag = FED_OP_STATUS;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(fed_ep, &req, &mut rep);
    if rc < 0 {
        return Err(rc);
    }
    if rep.tag != 0 {
        return Err(rep.tag as i64);
    }
    if (rep.len as usize) < FedStatus::SIZE {
        return Err(E_IO);
    }
    let mut st = FedStatus::empty();
    unsafe {
        core::ptr::copy_nonoverlapping(
            rep.data.as_ptr(),
            (&mut st as *mut FedStatus) as *mut u8,
            FedStatus::SIZE,
        );
    }
    Ok(st)
}

pub fn fed_claim_admin(fed_ep: u32) -> i64 {
    let mut req = IpcMsg::empty();
    req.tag = FED_OP_CLAIM_ADMIN;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(fed_ep, &req, &mut rep);
    if rc < 0 { rc } else { rep.tag as i64 }
}

pub fn fed_grant_app(fed_ep: u32, target_pid: u32, caps_mask: u32, quota_limit: u32) -> i64 {
    let mut req = IpcMsg::empty();
    req.tag = FED_OP_GRANT_APP;
    req.len = 12;
    req.data[0..4].copy_from_slice(&target_pid.to_le_bytes());
    req.data[4..8].copy_from_slice(&caps_mask.to_le_bytes());
    req.data[8..12].copy_from_slice(&quota_limit.to_le_bytes());
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(fed_ep, &req, &mut rep);
    if rc < 0 { rc } else { rep.tag as i64 }
}

/// Perform a SHM request/response RPC to `"veltrix.federation"` with guaranteed SHM unmap & close.
pub fn fed_call_shm(fed_ep: u32, op: u64, req_bytes: &[u8], resp_out: &mut [u8]) -> Result<usize, i64> {
    if req_bytes.len() > FED_SHM_MAX {
        return Err(E_INVAL);
    }
    let shm_rc = shm_create(FED_SHM_MAX);
    if shm_rc < 0 {
        return Err(shm_rc);
    }
    let shm_cap = shm_rc as u32;
    let va = shm_map(shm_cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
    if va < 0 {
        let _ = cap_close(shm_cap);
        return Err(va);
    }
    let va_u = va as usize;
    if !req_bytes.is_empty() {
        unsafe {
            core::ptr::copy_nonoverlapping(req_bytes.as_ptr(), va_u as *mut u8, req_bytes.len());
        }
    }
    let rw_cap = cap_derive(shm_cap, RIGHT_SHM_READ | RIGHT_SHM_WRITE | RIGHT_GRANT);
    if rw_cap < 0 {
        let _ = shm_unmap(va_u);
        let _ = cap_close(shm_cap);
        return Err(rw_cap);
    }
    let tx_cap = rw_cap as u32;
    let mut req = IpcMsg::empty();
    req.tag = op;
    req.cap = tx_cap;
    req.len = 8;
    req.data[0..4].copy_from_slice(&(req_bytes.len() as u32).to_le_bytes());
    req.data[4..8].copy_from_slice(&(resp_out.len().min(FED_SHM_MAX) as u32).to_le_bytes());
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(fed_ep, &req, &mut rep);
    let _ = cap_close(tx_cap);
    let out_len = if rc >= 0 && rep.tag == 0 && rep.len >= 4 {
        let n = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]) as usize;
        let take = n.min(resp_out.len()).min(FED_SHM_MAX);
        if take > 0 {
            unsafe {
                core::ptr::copy_nonoverlapping(va_u as *const u8, resp_out.as_mut_ptr(), take);
            }
        }
        Ok(take)
    } else if rc < 0 {
        Err(rc)
    } else {
        Err(rep.tag as i64)
    };
    let _ = shm_unmap(va_u);
    let _ = cap_close(shm_cap);
    out_len
}

pub fn vmail_shm_text_call(vmail_ep: u32, op: u64, req_bytes: &[u8], resp_out: &mut [u8]) -> Result<usize, i64> {
    if req_bytes.len() > 8192 {
        return Err(E_INVAL);
    }
    let shm_rc = shm_create(8192);
    if shm_rc < 0 {
        return Err(shm_rc);
    }
    let shm_cap = shm_rc as u32;
    let va = shm_map(shm_cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
    if va < 0 {
        let _ = cap_close(shm_cap);
        return Err(va);
    }
    let va_u = va as usize;
    if !req_bytes.is_empty() {
        unsafe {
            core::ptr::copy_nonoverlapping(req_bytes.as_ptr(), va_u as *mut u8, req_bytes.len());
        }
    }
    let rw_cap = cap_derive(shm_cap, RIGHT_SHM_READ | RIGHT_SHM_WRITE | RIGHT_GRANT);
    if rw_cap < 0 {
        let _ = shm_unmap(va_u);
        let _ = cap_close(shm_cap);
        return Err(rw_cap);
    }
    let tx_cap = rw_cap as u32;
    let mut req = IpcMsg::empty();
    req.tag = op;
    req.cap = tx_cap;
    req.len = 8;
    req.data[0..4].copy_from_slice(&(req_bytes.len() as u32).to_le_bytes());
    req.data[4..8].copy_from_slice(&(resp_out.len().min(8192) as u32).to_le_bytes());
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vmail_ep, &req, &mut rep);
    let _ = cap_close(tx_cap);
    let out_len = if rc >= 0 && rep.tag == 0 && rep.len >= 4 {
        let n = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]) as usize;
        let take = n.min(resp_out.len()).min(8192);
        if take > 0 {
            unsafe {
                core::ptr::copy_nonoverlapping(va_u as *const u8, resp_out.as_mut_ptr(), take);
            }
        }
        Ok(take)
    } else if rc < 0 {
        Err(rc)
    } else {
        Err(rep.tag as i64)
    };
    let _ = shm_unmap(va_u);
    let _ = cap_close(shm_cap);
    out_len
}

pub fn vmail_move_folder(vmail_ep: u32, msg_id: u32, folder: u32) -> i64 {
    let mut req = IpcMsg::empty();
    req.tag = VMAIL_OP_MOVE_FOLDER;
    req.data[0..4].copy_from_slice(&msg_id.to_le_bytes());
    req.data[4..8].copy_from_slice(&folder.to_le_bytes());
    req.len = 8;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vmail_ep, &req, &mut rep);
    if rc < 0 { rc } else { rep.tag as i64 }
}

pub fn vmail_mark_read(vmail_ep: u32, msg_id: u32, read: bool) -> i64 {
    let mut req = IpcMsg::empty();
    req.tag = VMAIL_OP_MARK_READ;
    req.data[0..4].copy_from_slice(&msg_id.to_le_bytes());
    req.data[4..8].copy_from_slice(&(if read { 1u32 } else { 0u32 }).to_le_bytes());
    req.len = 8;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vmail_ep, &req, &mut rep);
    if rc < 0 { rc } else { rep.tag as i64 }
}

pub fn vmail_set_conversation(vmail_ep: u32, msg_id: u32, conversation_id: u32) -> i64 {
    let mut req = IpcMsg::empty();
    req.tag = VMAIL_OP_SET_CONVERSATION;
    req.data[0..4].copy_from_slice(&msg_id.to_le_bytes());
    req.data[4..8].copy_from_slice(&conversation_id.to_le_bytes());
    req.len = 8;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vmail_ep, &req, &mut rep);
    if rc < 0 { rc } else { rep.tag as i64 }
}

pub fn vmail_restore_from_trash(vmail_ep: u32, msg_id: u32) -> i64 {
    vmail_move_folder(vmail_ep, msg_id, VMAIL_FOLDER_INBOX)
}

pub fn vmail_contacts(vmail_ep: u32, cmd: &[u8], out: &mut [u8]) -> Result<usize, i64> {
    vmail_shm_text_call(vmail_ep, VMAIL_OP_CONTACTS, cmd, out)
}

pub fn vmail_verify_contact(vmail_ep: u32, cmd: &[u8], out: &mut [u8]) -> Result<usize, i64> {
    vmail_shm_text_call(vmail_ep, VMAIL_OP_VERIFY_CONTACT, cmd, out)
}

pub fn vmail_devices(vmail_ep: u32, cmd: &[u8], out: &mut [u8]) -> Result<usize, i64> {
    vmail_shm_text_call(vmail_ep, VMAIL_OP_DEVICES, cmd, out)
}

pub fn vmail_search(vmail_ep: u32, query: &[u8], out: &mut [u8]) -> Result<usize, i64> {
    vmail_shm_text_call(vmail_ep, VMAIL_OP_SEARCH, query, out)
}

pub fn fed_node_list(fed_ep: u32, out: &mut [u8]) -> Result<usize, i64> {
    fed_call_shm(fed_ep, FED_OP_NODE_LIST, &[], out)
}

pub fn fed_discover(fed_ep: u32, ip_port: &[u8], out: &mut [u8]) -> Result<usize, i64> {
    fed_call_shm(fed_ep, FED_OP_DISCOVER, ip_port, out)
}

pub fn fed_trust_node(fed_ep: u32, cmd: &[u8], out: &mut [u8]) -> Result<usize, i64> {
    fed_call_shm(fed_ep, FED_OP_TRUST_NODE, cmd, out)
}

pub fn fed_forward_sealed(fed_ep: u32, req: &[u8], out: &mut [u8]) -> Result<usize, i64> {
    fed_call_shm(fed_ep, FED_OP_FORWARD_SEALED, req, out)
}

pub fn fed_remote_call(fed_ep: u32, req: &[u8], out: &mut [u8]) -> Result<usize, i64> {
    fed_call_shm(fed_ep, FED_OP_REMOTE_CALL, req, out)
}

pub fn aurum_status(aurum_ep: u32) -> Result<AurumStatus, i64> {
    let mut req = IpcMsg::empty();
    req.tag = AURUM_OP_STATUS;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(aurum_ep, &req, &mut rep);
    if rc != E_OK {
        return Err(rc);
    }
    if rep.tag != 0 || (rep.len as usize) < AurumStatus::SIZE {
        return Err(if rep.tag != 0 { rep.tag as i64 } else { E_INVAL });
    }
    let mut out = AurumStatus::empty();
    unsafe {
        core::ptr::copy_nonoverlapping(
            rep.data.as_ptr(),
            (&mut out as *mut AurumStatus) as *mut u8,
            AurumStatus::SIZE,
        );
    }
    Ok(out)
}

pub fn aurum_claim_owner(aurum_ep: u32) -> i64 {
    let mut req = IpcMsg::empty();
    req.tag = AURUM_OP_CLAIM_OWNER;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(aurum_ep, &req, &mut rep);
    if rc < 0 { rc } else { rep.tag as i64 }
}

pub fn aurum_call_shm(aurum_ep: u32, op: u64, req_bytes: &[u8], resp_out: &mut [u8]) -> Result<usize, i64> {
    if req_bytes.len() > AURUM_SHM_MAX {
        return Err(E_INVAL);
    }
    let shm_rc = shm_create(AURUM_SHM_MAX);
    if shm_rc < 0 {
        return Err(shm_rc);
    }
    let shm_cap = shm_rc as u32;
    let va = shm_map(shm_cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
    if va < 0 {
        let _ = cap_close(shm_cap);
        return Err(va);
    }
    let va_u = va as usize;
    if !req_bytes.is_empty() {
        unsafe {
            core::ptr::copy_nonoverlapping(req_bytes.as_ptr(), va_u as *mut u8, req_bytes.len());
        }
    }
    let rw_cap = cap_derive(shm_cap, RIGHT_SHM_READ | RIGHT_SHM_WRITE | RIGHT_GRANT);
    if rw_cap < 0 {
        let _ = shm_unmap(va_u);
        let _ = cap_close(shm_cap);
        return Err(rw_cap);
    }
    let tx_cap = rw_cap as u32;
    let mut req = IpcMsg::empty();
    req.tag = op;
    req.cap = tx_cap;
    req.len = 8;
    req.data[0..4].copy_from_slice(&(req_bytes.len() as u32).to_le_bytes());
    req.data[4..8].copy_from_slice(&(resp_out.len().min(AURUM_SHM_MAX) as u32).to_le_bytes());
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(aurum_ep, &req, &mut rep);
    let _ = cap_close(tx_cap);
    let out_len = if rc >= 0 && rep.tag == 0 && rep.len >= 4 {
        let n = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]) as usize;
        let take = n.min(resp_out.len()).min(AURUM_SHM_MAX);
        if take > 0 {
            unsafe {
                core::ptr::copy_nonoverlapping(va_u as *const u8, resp_out.as_mut_ptr(), take);
            }
        }
        Ok(take)
    } else if rc < 0 {
        Err(rc)
    } else {
        Err(rep.tag as i64)
    };
    let _ = shm_unmap(va_u);
    let _ = cap_close(shm_cap);
    out_len
}

// ---- Genesis Day 0.2.0: Display, VirtIO-Input, RTC, PSCI Power & GUI TTY Syscalls ----

pub fn fb_info(out: &mut FbInfo) -> i64 {
    syscall1(SYS_FB_INFO, out as *mut FbInfo as u64)
}

pub fn fb_map() -> i64 {
    syscall0(SYS_FB_MAP)
}

pub fn fb_flush(x: u32, y: u32, w: u32, h: u32) -> i64 {
    syscall4(SYS_FB_FLUSH, x as u64, y as u64, w as u64, h as u64)
}

pub fn input_poll(out: &mut [InputEvent]) -> i64 {
    syscall2(
        SYS_INPUT_POLL,
        out.as_mut_ptr() as u64,
        out.len() as u64,
    )
}

pub fn rtc_read() -> u64 {
    let v = syscall0(SYS_RTC_READ);
    if v < 0 { 0 } else { v as u64 }
}

pub fn power_shutdown() -> i64 {
    syscall1(SYS_POWER, POWER_OP_SHUTDOWN)
}

pub fn power_reboot() -> i64 {
    syscall1(SYS_POWER, POWER_OP_REBOOT)
}

pub fn tty_attach() -> i64 {
    syscall3(SYS_TTY_CTL, TTY_OP_ATTACH, 0, 0)
}

pub fn tty_detach() -> i64 {
    syscall3(SYS_TTY_CTL, TTY_OP_DETACH, 0, 0)
}

pub fn tty_read_out(buf: &mut [u8]) -> i64 {
    syscall3(SYS_TTY_CTL, TTY_OP_READ_OUT, buf.as_mut_ptr() as u64, buf.len() as u64)
}

pub fn tty_write_in(buf: &[u8]) -> i64 {
    syscall3(SYS_TTY_CTL, TTY_OP_WRITE_IN, buf.as_ptr() as u64, buf.len() as u64)
}

/// Convert Unix epoch seconds (e.g. from PL031 `rtc_read()`) into `(year, month, day, hour, min, sec)` UTC.
pub fn unix_to_utc(unix_secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    let sec = (unix_secs % 60) as u32;
    let total_min = unix_secs / 60;
    let min = (total_min % 60) as u32;
    let total_hr = total_min / 60;
    let hour = (total_hr % 24) as u32;
    let z = (total_hr / 24) as i64 + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32, hour, min, sec)
}

// ---- Native Window Manager Client Helpers ("veltrix.wm") ----

pub mod window_buffer;

pub struct WmWindow {
    pub wm_ep: u32,
    pub win_id: u32,
    pub width: u32,
    pub height: u32,
    shm_cap: u32,
    buf_va: usize,
    mapped_pixels: usize,
    pub pixel_format: u32,
}

impl WmWindow {
    pub fn create(title: &str, width: u32, height: u32) -> Result<Self, i64> {
        let bytes = window_buffer::byte_len(width, height).ok_or(E_INVAL)?;
        let ep_rc = svc_lookup(WM_SVC_NAME);
        if ep_rc <= 0 {
            return Err(E_NOTFOUND);
        }
        let wm_ep = ep_rc as u32;
        let shm_rc = shm_create(bytes);
        if shm_rc <= 0 {
            let _ = cap_close(wm_ep);
            return Err(E_NOMEM);
        }
        let shm_cap = shm_rc as u32;
        let va = shm_map(shm_cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
        if va <= 0 {
            let _ = cap_close(shm_cap);
            let _ = cap_close(wm_ep);
            return Err(E_FAULT);
        }
        let ro_rc = cap_derive(shm_cap, RIGHT_SHM_READ | RIGHT_GRANT);
        if ro_rc <= 0 {
            let _ = shm_unmap(va as usize);
            let _ = cap_close(shm_cap);
            let _ = cap_close(wm_ep);
            return Err(E_PERM);
        }
        let ro_cap = ro_rc as u32;

        let mut req = IpcMsg::empty();
        req.tag = WM_OP_CREATE_WIN;
        req.cap = ro_cap;
        let tb = title.as_bytes();
        let tlen = tb.len().min(32);
        req.data[0..4].copy_from_slice(&width.to_le_bytes());
        req.data[4..8].copy_from_slice(&height.to_le_bytes());
        req.data[8..12].copy_from_slice(&0u32.to_le_bytes());
        req.data[12..16].copy_from_slice(&(tlen as u32).to_le_bytes());
        req.data[16..16 + tlen].copy_from_slice(&tb[..tlen]);
        req.len = (16 + tlen) as u32;

        let mut rep = IpcMsg::empty();
        let rc = ipc_call(wm_ep, &req, &mut rep);
        let _ = cap_close(ro_cap);
        if rc != E_OK || rep.tag != 0 || rep.len < 8 {
            let _ = shm_unmap(va as usize);
            let _ = cap_close(shm_cap);
            let _ = cap_close(wm_ep);
            return Err(if rc != E_OK { rc } else if rep.tag != 0 { rep.tag as i64 } else { E_IO });
        }
        let win_id = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]);
        let fmt = u32::from_le_bytes([rep.data[4], rep.data[5], rep.data[6], rep.data[7]]);
        Ok(Self {
            wm_ep,
            win_id,
            width,
            height,
            shm_cap,
            buf_va: va as usize,
            mapped_pixels: bytes / core::mem::size_of::<u32>(),
            pixel_format: fmt,
        })
    }

    #[inline(always)]
    pub fn pixels_mut(&mut self) -> &mut [u32] {
        // The mapping address and its validated capacity are owned together.
        // Window dimensions may change independently of the mapped buffer.
        unsafe { core::slice::from_raw_parts_mut(self.buf_va as *mut u32, self.mapped_pixels) }
    }

    pub fn present(&self) -> i64 {
        let mut req = IpcMsg::empty();
        req.tag = WM_OP_PRESENT;
        req.data[0..4].copy_from_slice(&self.win_id.to_le_bytes());
        req.data[4..8].copy_from_slice(&0u32.to_le_bytes());
        req.data[8..12].copy_from_slice(&0u32.to_le_bytes());
        req.data[12..16].copy_from_slice(&self.width.to_le_bytes());
        req.data[16..20].copy_from_slice(&self.height.to_le_bytes());
        req.len = 20;
        let mut rep = IpcMsg::empty();
        let rc = ipc_call(self.wm_ep, &req, &mut rep);
        if rc != E_OK { rc } else { rep.tag as i64 }
    }

    pub fn poll_event(&self) -> Option<(u32, i32, i32, u32, u32)> {
        let mut req = IpcMsg::empty();
        req.tag = WM_OP_POLL_EVENT;
        req.data[0..4].copy_from_slice(&self.win_id.to_le_bytes());
        req.len = 4;
        let mut rep = IpcMsg::empty();
        if ipc_call(self.wm_ep, &req, &mut rep) != E_OK || rep.tag != 0 || rep.len < 20 {
            return None;
        }
        let kind = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]);
        if kind == WM_EVT_NONE {
            return None;
        }
        let a = i32::from_le_bytes([rep.data[4], rep.data[5], rep.data[6], rep.data[7]]);
        let b = i32::from_le_bytes([rep.data[8], rep.data[9], rep.data[10], rep.data[11]]);
        let c = u32::from_le_bytes([rep.data[12], rep.data[13], rep.data[14], rep.data[15]]);
        let d = u32::from_le_bytes([rep.data[16], rep.data[17], rep.data[18], rep.data[19]]);
        Some((kind, a, b, c, d))
    }

    pub fn close(self) {
        let mut req = IpcMsg::empty();
        req.tag = WM_OP_CLOSE_WIN;
        req.data[0..4].copy_from_slice(&self.win_id.to_le_bytes());
        req.len = 4;
        let mut rep = IpcMsg::empty();
        let _ = ipc_call(self.wm_ep, &req, &mut rep);
        let _ = shm_unmap(self.buf_va);
        let _ = cap_close(self.shm_cap);
        let _ = cap_close(self.wm_ep);
    }
}

// ---- VTX Genesis 0.0.1 native EL0 client helpers ("veltrix.vtx") ----

fn copy_field(dst: &mut [u8], src: &[u8]) -> u32 {
    let n = src.len().min(dst.len());
    dst[..n].copy_from_slice(&src[..n]);
    n as u32
}

#[derive(Clone, Copy, Debug)]
pub struct VtxCpuSample {
    pub pid: u32,
    pub active_cores: u32,
    pub smp_enabled: bool,
    pub run_ticks: u64,
}

/// Scheduler ticks attributed to the calling process by SYSINFO_PROC.
pub fn vtx_caller_cpu(ep: u32) -> Result<VtxCpuSample, i64> {
    let req = IpcMsg::from_bytes(VTX_OP_CALLER_CPU, &[]);
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(ep, &req, &mut rep);
    if rc != E_OK { return Err(rc); }
    if rep.tag != 0 { return Err(rep.tag as i64); }
    if rep.len != 20 { return Err(E_IO); }
    Ok(VtxCpuSample {
        pid: u32::from_le_bytes(rep.data[..4].try_into().unwrap()),
        active_cores: u32::from_le_bytes(rep.data[4..8].try_into().unwrap()),
        smp_enabled: u32::from_le_bytes(rep.data[8..12].try_into().unwrap()) != 0,
        run_ticks: u64::from_le_bytes(rep.data[12..20].try_into().unwrap()),
    })
}

pub fn vtx_status(vtx_ep: u32) -> Result<VtxServiceStatus, i64> {
    let mut req = IpcMsg::empty();
    req.tag = VTX_OP_STATUS;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vtx_ep, &req, &mut rep);
    if rc < 0 {
        return Err(rc);
    }
    if rep.tag != 0 || (rep.len as usize) < VtxServiceStatus::SIZE {
        return Err(if rep.tag != 0 { rep.tag as i64 } else { E_IO });
    }
    let mut st = VtxServiceStatus::empty();
    unsafe {
        core::ptr::copy_nonoverlapping(
            rep.data.as_ptr(),
            &mut st as *mut VtxServiceStatus as *mut u8,
            VtxServiceStatus::SIZE,
        );
    }
    Ok(st)
}

pub fn vtx_rpc(vtx_ep: u32, req_body: &VtxIpcReq) -> Result<VtxIpcResp, i64> {
    let shm = shm_create(4096);
    if shm <= 0 {
        return Err(E_NOMEM);
    }
    let shm_cap = shm as u32;
    let va = shm_map(shm_cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
    if va <= 0 {
        let _ = cap_close(shm_cap);
        return Err(E_FAULT);
    }
    unsafe {
        core::ptr::copy_nonoverlapping(
            req_body as *const VtxIpcReq as *const u8,
            va as usize as *mut u8,
            VtxIpcReq::SIZE,
        );
    }
    let mut ipc = IpcMsg::empty();
    ipc.tag = req_body.op as u64;
    ipc.cap = shm_cap;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vtx_ep, &ipc, &mut rep);

    let mut out = VtxIpcResp::empty();
    if rc == E_OK {
        unsafe {
            core::ptr::copy_nonoverlapping(
                (va as usize + 512) as *const u8,
                &mut out as *mut VtxIpcResp as *mut u8,
                VtxIpcResp::SIZE,
            );
        }
    }
    let _ = shm_unmap(va as usize);
    let _ = cap_close(shm_cap);
    if rc < 0 {
        return Err(rc);
    }
    if rep.tag != 0 {
        return Err(rep.tag as i64);
    }
    if out.status != 0 {
        return Err(out.status);
    }
    Ok(out)
}

pub fn vtx_mercatus(vtx_ep: u32, req_body: &MercatusIpcReq) -> Result<VtxIpcResp, i64> {
    let shm = shm_create(4096);
    if shm <= 0 {
        return Err(E_NOMEM);
    }
    let shm_cap = shm as u32;
    let va = shm_map(shm_cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
    if va <= 0 {
        let _ = cap_close(shm_cap);
        return Err(E_FAULT);
    }
    unsafe {
        core::ptr::copy_nonoverlapping(
            req_body as *const MercatusIpcReq as *const u8,
            va as usize as *mut u8,
            MercatusIpcReq::SIZE,
        );
    }
    let mut ipc = IpcMsg::empty();
    ipc.tag = req_body.op as u64;
    ipc.cap = shm_cap;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vtx_ep, &ipc, &mut rep);
    let mut out = VtxIpcResp::empty();
    if rc == E_OK {
        unsafe {
            core::ptr::copy_nonoverlapping(
                (va as usize + 512) as *const u8,
                &mut out as *mut VtxIpcResp as *mut u8,
                VtxIpcResp::SIZE,
            );
        }
    }
    let _ = shm_unmap(va as usize);
    let _ = cap_close(shm_cap);
    if rc < 0 {
        return Err(rc);
    }
    if rep.tag != 0 {
        return Err(rep.tag as i64);
    }
    if out.status != 0 {
        return Err(out.status);
    }
    Ok(out)
}

pub fn vtx_auth(vtx_ep: u32, account: &[u8], token: &[u8]) -> Result<VtxIpcResp, i64> {
    let mut r = VtxIpcReq::empty();
    r.op = VTX_OP_AUTH as u32;
    r.code_len = copy_field(&mut r.code, account);
    r.token_len = copy_field(&mut r.token, token);
    vtx_rpc(vtx_ep, &r)
}

pub fn vtx_logout(vtx_ep: u32) -> Result<VtxIpcResp, i64> {
    let mut r = VtxIpcReq::empty();
    r.op = VTX_OP_LOGOUT as u32;
    vtx_rpc(vtx_ep, &r)
}

pub fn vtx_whoami(vtx_ep: u32) -> Result<VtxIpcResp, i64> {
    let mut r = VtxIpcReq::empty();
    r.op = VTX_OP_WHOAMI as u32;
    vtx_rpc(vtx_ep, &r)
}

pub fn vtx_create_account(
    vtx_ep: u32,
    code: &[u8],
    role: u8,
    token: &[u8],
) -> Result<VtxIpcResp, i64> {
    let mut r = VtxIpcReq::empty();
    r.op = VTX_OP_CREATE_ACCOUNT as u32;
    r.role = role;
    r.code_len = copy_field(&mut r.code, code);
    r.token_len = copy_field(&mut r.token, token);
    vtx_rpc(vtx_ep, &r)
}

pub fn vtx_register_asset(
    vtx_ep: u32,
    symbol: &[u8],
    unit: &[u8],
    max_supply: u64,
    flags: u32,
) -> Result<VtxIpcResp, i64> {
    let mut r = VtxIpcReq::empty();
    r.op = VTX_OP_REGISTER_ASSET as u32;
    r.flags = flags;
    r.amount = max_supply;
    r.symbol_len = copy_field(&mut r.symbol, symbol);
    r.unit_len = copy_field(&mut r.unit, unit);
    vtx_rpc(vtx_ep, &r)
}

pub fn vtx_mint(
    vtx_ep: u32,
    to_account: &[u8],
    symbol: &[u8],
    amount: u64,
    idem: &[u8],
) -> Result<VtxIpcResp, i64> {
    let mut r = VtxIpcReq::empty();
    r.op = VTX_OP_MINT as u32;
    r.target_len = copy_field(&mut r.target, to_account);
    r.symbol_len = copy_field(&mut r.symbol, symbol);
    r.amount = amount;
    r.idem_len = copy_field(&mut r.idem, idem);
    vtx_rpc(vtx_ep, &r)
}

pub fn vtx_balance(vtx_ep: u32, account: &[u8], symbol: &[u8]) -> Result<VtxIpcResp, i64> {
    let mut r = VtxIpcReq::empty();
    r.op = VTX_OP_BALANCE as u32;
    r.code_len = copy_field(&mut r.code, account);
    r.symbol_len = copy_field(&mut r.symbol, symbol);
    vtx_rpc(vtx_ep, &r)
}

pub fn vtx_transfer(
    vtx_ep: u32,
    to_account: &[u8],
    symbol: &[u8],
    amount: u64,
    idem: &[u8],
) -> Result<VtxIpcResp, i64> {
    let mut r = VtxIpcReq::empty();
    r.op = VTX_OP_TRANSFER as u32;
    r.target_len = copy_field(&mut r.target, to_account);
    r.symbol_len = copy_field(&mut r.symbol, symbol);
    r.amount = amount;
    r.idem_len = copy_field(&mut r.idem, idem);
    vtx_rpc(vtx_ep, &r)
}

pub fn vtx_freeze(
    vtx_ep: u32,
    target_account: &[u8],
    symbol: &[u8],
    amount: u64,
    idem: &[u8],
) -> Result<VtxIpcResp, i64> {
    let mut r = VtxIpcReq::empty();
    r.op = VTX_OP_FREEZE as u32;
    r.target_len = copy_field(&mut r.target, target_account);
    r.symbol_len = copy_field(&mut r.symbol, symbol);
    r.amount = amount;
    r.idem_len = copy_field(&mut r.idem, idem);
    vtx_rpc(vtx_ep, &r)
}

pub fn vtx_unfreeze(
    vtx_ep: u32,
    target_account: &[u8],
    symbol: &[u8],
    amount: u64,
    idem: &[u8],
) -> Result<VtxIpcResp, i64> {
    let mut r = VtxIpcReq::empty();
    r.op = VTX_OP_UNFREEZE as u32;
    r.target_len = copy_field(&mut r.target, target_account);
    r.symbol_len = copy_field(&mut r.symbol, symbol);
    r.amount = amount;
    r.idem_len = copy_field(&mut r.idem, idem);
    vtx_rpc(vtx_ep, &r)
}

pub fn vtx_consume(
    vtx_ep: u32,
    symbol: &[u8],
    amount: u64,
    idem: &[u8],
) -> Result<VtxIpcResp, i64> {
    let mut r = VtxIpcReq::empty();
    r.op = VTX_OP_CONSUME as u32;
    r.symbol_len = copy_field(&mut r.symbol, symbol);
    r.amount = amount;
    r.idem_len = copy_field(&mut r.idem, idem);
    vtx_rpc(vtx_ep, &r)
}

pub fn vtx_burn(
    vtx_ep: u32,
    symbol: &[u8],
    amount: u64,
    idem: &[u8],
) -> Result<VtxIpcResp, i64> {
    let mut r = VtxIpcReq::empty();
    r.op = VTX_OP_BURN as u32;
    r.symbol_len = copy_field(&mut r.symbol, symbol);
    r.amount = amount;
    r.idem_len = copy_field(&mut r.idem, idem);
    vtx_rpc(vtx_ep, &r)
}

pub fn vtx_verify(vtx_ep: u32) -> Result<VtxIpcResp, i64> {
    let mut r = VtxIpcReq::empty();
    r.op = VTX_OP_VERIFY as u32;
    vtx_rpc(vtx_ep, &r)
}

pub fn vtx_audit_get(vtx_ep: u32, seq: u64) -> Result<VtxIpcResp, i64> {
    let mut r = VtxIpcReq::empty();
    r.op = VTX_OP_AUDIT_GET as u32;
    r.aux_u64 = seq;
    vtx_rpc(vtx_ep, &r)
}

pub fn vtx_asset_info(vtx_ep: u32, symbol: &[u8]) -> Result<VtxIpcResp, i64> {
    let mut r = VtxIpcReq::empty();
    r.op = VTX_OP_ASSET_INFO as u32;
    r.symbol_len = copy_field(&mut r.symbol, symbol);
    vtx_rpc(vtx_ep, &r)
}

pub fn vtx_meter_sync(vtx_ep: u32, account: &[u8], cpu_units: u64, mem_kib: u64, disk_kib: u64, net_kib: u64) -> Result<VtxIpcResp, i64> {
    vtx_meter_sync_ex(vtx_ep, account, cpu_units, mem_kib, disk_kib, net_kib, 0, 0)
}

pub fn vtx_meter_sync_ex(
    vtx_ep: u32,
    account: &[u8],
    cpu_units: u64,
    mem_kib: u64,
    disk_kib: u64,
    net_kib: u64,
    ai_units: u16,
    task_units: u16,
) -> Result<VtxIpcResp, i64> {
    let mut r = VtxIpcReq::empty();
    r.op = VTX_OP_METER_SYNC as u32;
    r.flags = (ai_units as u32) | ((task_units as u32) << 16);
    r.code_len = copy_field(&mut r.code, account);
    r.amount = cpu_units;
    r.aux_u64 = (mem_kib & 0xFFFF_FFFF) | ((disk_kib.min(0xFFFF)) << 32) | ((net_kib.min(0xFFFF)) << 48);
    vtx_rpc(vtx_ep, &r)
}

pub fn vtx_budget_set(vtx_ep: u32, account: &[u8], limit: u64) -> Result<VtxIpcResp, i64> {
    let mut r = VtxIpcReq::empty();
    r.op = VTX_OP_BUDGET_SET as u32;
    r.code_len = copy_field(&mut r.code, account);
    r.amount = limit;
    vtx_rpc(vtx_ep, &r)
}

pub fn vtx_resource_log(vtx_ep: u32, account: &[u8]) -> Result<VtxIpcResp, i64> {
    let mut r = VtxIpcReq::empty();
    r.op = VTX_OP_RESOURCE_LOG as u32;
    r.code_len = copy_field(&mut r.code, account);
    vtx_rpc(vtx_ep, &r)
}

pub fn audio_info(out: &mut AudioInfo) -> i64 {
    syscall1(SYS_AUDIO_INFO, (out as *mut AudioInfo) as u64)
}

pub fn audio_ctl(op: u64) -> i64 {
    syscall1(SYS_AUDIO_CTL, op)
}

pub fn audio_write(pcm: &[u8]) -> i64 {
    syscall2(SYS_AUDIO_WRITE, pcm.as_ptr() as u64, pcm.len() as u64)
}

pub fn audio_read(out: &mut [u8]) -> i64 {
    syscall2(SYS_AUDIO_READ, out.as_mut_ptr() as u64, out.len() as u64)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    print("[user] PANIC\n");
    exit(-99)
}
