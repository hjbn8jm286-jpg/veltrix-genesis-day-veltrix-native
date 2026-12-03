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

pub fn syslog(log_ep: u32, level: u8, text: &str) -> i64 {
    let mut msg = IpcMsg::empty();
    msg.tag = LOG_OP_WRITE;
    msg.data[0] = level;
    let b = text.as_bytes();
    let n = b.len().min(47);
    msg.data[1..1 + n].copy_from_slice(&b[..n]);
    msg.len = (1 + n) as u32;
    let mut rep = IpcMsg::empty();
    ipc_call(log_ep, &msg, &mut rep)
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

pub fn vmail_send_envelope(vmail_ep: u32, envelope: &[u8]) -> Result<u32, i64> {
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
    req.tag = VMAIL_OP_SEND_SHM;
    req.cap = ro_u32;
    req.len = 4;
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
    Ok((msg_id, ts_ms, cipher_len, mode, sender))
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

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    print("[user] PANIC\n");
    exit(-99)
}
