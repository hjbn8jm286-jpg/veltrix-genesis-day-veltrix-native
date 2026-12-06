#![no_std]
#![no_main]

//! Foundation F06 — Real Userspace Interactive Shell (`v_shell`, loaded from `/bin/v_shell`).
//! Every command reads live kernel / V-FS / V-Init state — zero simulated/preset demo data.
//! Commands: help, version, ls, cat, ps, mem, uptime, services, run, clear,
//!           write, rm, mkdir, stat, sync, exit.

extern crate alloc;
mod system_snapshot;

use core::cell::UnsafeCell;
use core::ptr::{addr_of_mut, write_volatile};
use libveltrix::heap::CoalescingHeap;
use libveltrix::vmail_crypto::{
    derive_account_secret, derive_auth_verifier, derive_seal_key, id_slice,
    open_local_envelope, seal_local_envelope, seal_local_envelope_with_flags,
    unwrap_hpke_secret, valid_mailbox_id, valid_sni, wrap_hpke_secret, VMAIL_KDF_ROUNDS,
};
use libveltrix::*;
use veltrix_federation_sdk::hpke::{HpkePublicKey32, HpkeSecretKey, NativeHpkeEndpoint};
use veltrix_federation_sdk::SdkError;

#[global_allocator]
static HEAP: CoalescingHeap<{ 96 * 1024 }> = CoalescingHeap::new();

const MAX_LINE: usize = 256;
const MIN_SECRET_LEN: usize = 8;
const MAX_SECRET_LEN: usize = 96;

/// Single-owner UART RX queue shared by top-level and nested prompts.
/// Bounds are enforced with checked indexing; `UnsafeCell` is only for static storage
/// (v_shell is single-threaded EL0 — no concurrent reentry into this queue).
struct RxQueue {
    buf: [u8; 64],
    pos: usize,
    len: usize,
    last_was_cr: bool,
}

impl RxQueue {
    const fn new() -> Self {
        Self {
            buf: [0; 64],
            pos: 0,
            len: 0,
            last_was_cr: false,
        }
    }

    fn next_byte(&mut self) -> u8 {
        loop {
            if self.pos < self.len {
                let b = self.buf[self.pos];
                self.pos += 1;
                return b;
            }
            let n = console_read(&mut self.buf[..], true);
            if n <= 0 {
                sleep_ms(10);
                continue;
            }
            self.pos = 0;
            self.len = (n as usize).min(self.buf.len());
        }
    }

    /// Read one line into `buf`. `echo=false` hides input (passwords). Over-long input is truncated
    /// and `overflow` reports it. Returns bytes stored (LF/CR terminated, CRLF = one line).
    fn read_line(&mut self, buf: &mut [u8], echo: bool, overflow: &mut bool) -> usize {
        let mut len = 0usize;
        *overflow = false;
        loop {
            let b = self.next_byte();
            let was_cr = self.last_was_cr;
            self.last_was_cr = b == b'\r';
            if b == b'\n' && was_cr {
                continue;
            }
            if b == b'\r' || b == b'\n' {
                print("\n");
                return len;
            } else if b == 0x08 || b == 0x7f {
                if len > 0 {
                    while len > 0 && (buf[len - 1] & 0xC0) == 0x80 {
                        len -= 1;
                    }
                    if len > 0 {
                        len -= 1;
                    }
                    if echo {
                        print("\x08 \x08");
                    }
                }
            } else if (0x20..0x7f).contains(&b) || (0x80..=0xf4).contains(&b) {
                if len < buf.len() {
                    buf[len] = b;
                    len += 1;
                    if echo {
                        print_bytes(&[b]);
                    }
                } else {
                    *overflow = true;
                }
            }
        }
    }
}

struct SyncUnsafeCell<T>(UnsafeCell<T>);
// SAFETY: v_shell never shares this across threads; EL0 process is single-threaded.
unsafe impl<T> Sync for SyncUnsafeCell<T> {}

static RX: SyncUnsafeCell<RxQueue> = SyncUnsafeCell(UnsafeCell::new(RxQueue::new()));

fn with_rx<R>(f: impl FnOnce(&mut RxQueue) -> R) -> R {
    // SAFETY: exclusive access — shell is single-threaded and does not re-enter via IRQ handlers.
    f(unsafe { &mut *RX.0.get() })
}

fn read_line(buf: &mut [u8], echo: bool, overflow: &mut bool) -> usize {
    with_rx(|rx| rx.read_line(buf, echo, overflow))
}

fn wipe(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { write_volatile(b, 0) };
    }
}

/// Print untrusted (decrypted) text with control characters neutralised (no terminal-escape injection).
fn print_safe(bytes: &[u8]) {
    for &b in bytes {
        if b == b'\n' || (b >= 0x20 && b < 0x7f) {
            print_bytes(&[b]);
        } else {
            print_bytes(b"?");
        }
    }
}

fn trim_ascii(s: &[u8]) -> &[u8] {
    let mut start = 0;
    let mut end = s.len();
    while start < end && (s[start] == b' ' || s[start] == b'\t' || s[start] == b'\r' || s[start] == b'\n') {
        start += 1;
    }
    while end > start && (s[end - 1] == b' ' || s[end - 1] == b'\t' || s[end - 1] == b'\r' || s[end - 1] == b'\n') {
        end -= 1;
    }
    &s[start..end]
}

fn split_first(s: &[u8]) -> (&[u8], &[u8]) {
    let s = trim_ascii(s);
    if let Some(pos) = s.iter().position(|&b| b == b' ' || b == b'\t') {
        (&s[..pos], trim_ascii(&s[pos + 1..]))
    } else {
        (s, b"")
    }
}

fn cmd_help() {
    print("Veltrix V-Shell 0.3.0 (Horizon — live kernel & system state):\n");
    print("  help                       show this help\n");
    print("  version | uname            kernel version & architecture\n");
    print("  date                       live PL031 hardware RTC UTC clock\n");
    print("  echo <text>                print text to console / TTY\n");
    print("  ls [dir]                   list directory (/, /boot, /bin, /data)\n");
    print("  cat <path>                 read & print file via V-FS + V-SHM\n");
    print("  write <path> <text>        create/write file on /data\n");
    print("  cp <src> <dst>             copy file via zero-copy V-SHM\n");
    print("  mv <src> <dst>             move/rename file on /data\n");
    print("  rm <path>                  delete file on /data\n");
    print("  mkdir <path>               create directory on /data\n");
    print("  stat <path>                file metadata & CRC32\n");
    print("  sync                       flush persistent data volume\n");
    print("  service status | services  live registered services & supervisor state\n");
    print("  app list | app launch <n>  list & launch real EL0 applications\n");
    print("  pkg list|install|pull|run|rollback|uninstall|info  VPK1 package manager\n");
    print("  sys info|init|backup|verify|restore|check          virtual disk & recovery\n");
    print("  config show|get|set        persistent /data/etc/system.conf\n");
    print("  net info|ping|arp|udp|http live VirtIO-Net TCP/IP stack\n");
    print("  dmesg | log dump|stats|write|persist  syslog & diagnostics\n");
    print("  vmail <subcmd>             native sealed & Treaty HPKE mail ('vmail help')\n");
    print("  aurum <subcmd>             AURUM IV Native Olm-v3 + Vault ('aurum help')\n");
    print("  media <subcmd>             V-Lens Native Audio/Screen/Media ('media help')\n");
    print("  vtx <subcmd>               VTX Genesis 0.0.1 test quota ledger ('vtx help')\n");
    print("  ps | mem | res | uptime | run <path> | clear | reboot | shutdown | exit\n");
}

fn cmd_version() {
    let mut vi = VersionInfo::empty();
    if sysinfo_version(&mut vi) == E_OK {
        print("Veltrix OS ");
        print(cstr_slice(&vi.version));
        print(" (");
        print(cstr_slice(&vi.codename));
        print(") arch=");
        print(cstr_slice(&vi.arch));
        print(" pid=");
        print_u64(getpid() as u64);
        print("\n");
    } else {
        print("version: sysinfo failed\n");
    }
}

fn cmd_uptime() {
    let ms = uptime_ms();
    print("uptime: ");
    print_u64(ms);
    print(" ms (");
    print_u64(ms / 1000);
    print(" s)\n");
}

fn cmd_mem() {
    let mut mi = MemInfo::empty();
    if sysinfo_mem(&mut mi) == E_OK {
        let used_pages = mi.total_pages.saturating_sub(mi.free_pages);
        let total_kib = (mi.total_pages * mi.page_size) / 1024;
        let free_kib = (mi.free_pages * mi.page_size) / 1024;
        let used_kib = (used_pages * mi.page_size) / 1024;
        print("PMM: total=");
        print_u64(total_kib);
        print(" KiB used=");
        print_u64(used_kib);
        print(" KiB free=");
        print_u64(free_kib);
        print(" KiB (pages=");
        print_u64(mi.free_pages);
        print("/");
        print_u64(mi.total_pages);
        print(")\n");
        print("SHM: objects=");
        print_u64(mi.shm_objects as u64);
        print(" pages=");
        print_u64(mi.shm_pages as u64);
        print(" | active procs=");
        print_u64(mi.active_procs as u64);
        print(" threads=");
        print_u64(mi.active_threads as u64);
        print("\n");
    } else {
        print("mem: sysinfo failed\n");
    }
}

fn cmd_res(vfs_ep: u32, net_ep: Option<u32>) {
    let mut info = ResourceInfo::empty();
    let rc = sysinfo_resources(&mut info);
    if rc == E_PERM {
        print("res: permission denied\n");
        return;
    }
    if rc != E_OK {
        print("res: sysinfo failed\n");
        return;
    }
    print("res: caps=");
    print_u64(info.capabilities as u64);
    print(" ipc_ep=");
    print_u64(info.ipc_endpoints as u64);
    print(" ipc_replies=");
    print_u64(info.ipc_replies as u64);
    print(" shm=");
    print_u64(info.shm_objects as u64);
    print(" procs=");
    print_u64(info.processes as u64);
    print(" threads=");
    print_u64(info.threads as u64);
    print("\n");
    if let Some(ep) = net_ep {
        let mut req = IpcMsg::empty();
        req.tag = NET_OP_SOCK_STATS;
        req.len = 8;
        let mut rep = IpcMsg::empty();
        if ipc_call(ep, &req, &mut rep) == E_OK && rep.tag == 0 && rep.len >= 8 {
            let sockets = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]);
            let waiters = u32::from_le_bytes([rep.data[4], rep.data[5], rep.data[6], rep.data[7]]);
            print("res: sockets=");
            print_u64(sockets as u64);
            print(" waiters=");
            print_u64(waiters as u64);
            print("\n");
        } else {
            print("res: sockets=unavailable\n");
        }
    } else {
        print("res: sockets=unavailable\n");
    }
    match vfs_data_resources(vfs_ep) {
        Ok((free_inodes, inode_cap, free_sectors, sector_cap)) => {
            print("res: free_inodes=");
            print_u64(free_inodes as u64);
            print("/");
            print_u64(inode_cap as u64);
            print(" free_sectors=");
            print_u64(free_sectors as u64);
            print("/");
            print_u64(sector_cap as u64);
            print("\n");
        }
        Err(_) => print("res: fs=unavailable\n"),
    }
}

fn cmd_ps() {
    print("PID   STATE    TICKS    NAME\n");
    for slot in 0..64usize {
        let mut pi = ProcInfo::empty();
        if sysinfo_proc(slot, &mut pi) == E_OK && pi.state != 0 {
            print_u64(pi.pid as u64);
            print("     ");
            match pi.state {
                1 => print("ALIVE   "),
                2 => print("EXITED  "),
                3 => print("FAULTED "),
                _ => print("?       "),
            }
            print(" ");
            print_u64(pi.run_ticks);
            print("        ");
            print(cstr_slice(&pi.name));
            print("\n");
        }
    }
}

fn cmd_services() {
    print("SERVICE              OWNER_PID\n");
    let mut any = false;
    for slot in 0..48usize {
        let mut si = SvcInfo::empty();
        if sysinfo_service(slot, &mut si) == E_OK && si.used != 0 {
            any = true;
            let nlen = (si.name_len as usize).min(si.name.len());
            if let Ok(s) = core::str::from_utf8(&si.name[..nlen]) {
                print(s);
            }
            print("  pid=");
            print_u64(si.owner_pid as u64);
            print("\n");
        }
    }
    if !any {
        print("(none)\n");
    }
}

fn print_2d(v: u32) {
    let b = [b'0' + ((v / 10) % 10) as u8, b'0' + (v % 10) as u8];
    print_bytes(&b);
}

fn cmd_date() {
    let secs = rtc_read();
    if secs == 0 {
        print("date: hardware RTC unavailable\n");
        return;
    }
    let (y, m, d, hh, mm, ss) = unix_to_utc(secs);
    if y >= 0 {
        print_u64(y as u64);
    }
    print("-");
    print_2d(m);
    print("-");
    print_2d(d);
    print(" ");
    print_2d(hh);
    print(":");
    print_2d(mm);
    print(":");
    print_2d(ss);
    print(" UTC (unix=");
    print_u64(secs);
    print(")\n");
}

fn cmd_service(init_ep: u32, arg: &[u8]) {
    let (sub, _) = split_first(arg);
    if sub != b"" && sub != b"status" {
        print("usage: service status\n");
        return;
    }
    cmd_services();
    let mut req = IpcMsg::empty();
    req.tag = INIT_OP_STATUS;
    let mut rep = IpcMsg::empty();
    if ipc_call(init_ep, &req, &mut rep) == E_OK && rep.tag == 0 && rep.len >= 16 {
        let spawned = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]);
        let restarts = u32::from_le_bytes([rep.data[4], rep.data[5], rep.data[6], rep.data[7]]);
        let active = u32::from_le_bytes([rep.data[8], rep.data[9], rep.data[10], rep.data[11]]);
        let capped = u32::from_le_bytes([rep.data[12], rep.data[13], rep.data[14], rep.data[15]]);
        print("SUPERVISOR (v_init): spawned=");
        print_u64(spawned as u64);
        print(" active=");
        print_u64(active as u64);
        print(" restarts=");
        print_u64(restarts as u64);
        print(" capped=");
        print_u64(capped as u64);
        print("\n");
    }
}

fn cmd_app(vfs_ep: u32, init_ep: u32, arg: &[u8]) {
    let (sub, rest) = split_first(arg);
    match sub {
        b"" | b"list" => {
            print("REGISTERED NATIVE APPS (/bin ELF64 EL0):\n");
            print("  vmail       /bin/u_vmail_gui           [native-live] V-Mail GUI client\n");
            print("  vtx         /bin/u_vtx_gui             [native-live] VTX Isolated Quota Ledger\n");
            print("  hello       /bin/u_ext_hello           [native-live] External EL0 Hello\n");
            print("  calc        /bin/u_ext_calc            [native-live] External EL0 Calculator\n");
            print("  vlens       /bin/u_vlens_gui           V-Lens native meeting and media window\n  vlens-probe /bin/u_vlens_entity_probe  V-Lens Entity IPC diagnostics\n");
            print("  fed         /bin/u_fed_agent           [native-live] Federation capability probe\n");
            print("  bridge      /bin/u_fed_gui             [component] Federation and Bridge control\n");
            print("  vtx-test    /bin/u_vtx_test            [native-live] VTX Ledger integrity suite\n");
            let mut idx = 0u32;
            let mut nbuf = [0u8; 40];
            while let Ok((nlen, size, _)) = vfs_listdir(vfs_ep, "/data/apps", idx, &mut nbuf) {
                if idx == 0 {
                    print("USER PACKAGES (/data/apps):\n");
                }
                if let Ok(n) = core::str::from_utf8(&nbuf[..nlen]) {
                    print("  ");
                    print(n);
                    print(" (");
                    print_u64(size as u64);
                    print(" bytes)\n");
                }
                idx += 1;
            }
        }
        b"launch" => {
            let (name_b, _) = split_first(rest);
            if name_b.is_empty() {
                print("usage: app launch <name|/bin/path>\n");
                return;
            }
            let (path, async_spawn): (&str, bool) = match name_b {
                b"vmail" | b"u_vmail_gui" => ("/bin/u_vmail_gui", true),
                b"vtx" | b"u_vtx_gui" => ("/bin/u_vtx_gui", true),
                b"hello" | b"u_ext_hello" => ("/bin/u_ext_hello", false),
                b"calc" | b"u_ext_calc" => ("/bin/u_ext_calc", false),
                b"vlens" | b"u_vlens_gui" => ("/bin/u_vlens_gui", true),
                b"vlens-probe" | b"u_vlens_entity_probe" => ("/bin/u_vlens_entity_probe", false),
                b"fed" | b"u_fed_agent" => ("/bin/u_fed_agent", false),
                b"bridge" | b"u_fed_gui" => ("/bin/u_fed_gui", true),
                b"vtx-test" | b"u_vtx_test" => ("/bin/u_vtx_test", false),
                _ => {
                    let s = core::str::from_utf8(name_b).unwrap_or("");
                    if !s.starts_with('/') {
                        print("app launch: unknown app name (use 'app list' or full path '/bin/...')\n");
                        return;
                    }
                    (s, s.ends_with("_gui") || s.ends_with("v_desktop"))
                }
            };
            if async_spawn {
                let mut req = IpcMsg::from_bytes(INIT_OP_SPAWN_ELF, path.as_bytes());
                req.tag = INIT_OP_SPAWN_ELF;
                let mut rep = IpcMsg::empty();
                if ipc_call(init_ep, &req, &mut rep) == E_OK && rep.tag == 0 && rep.len >= 4 {
                    let pid = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]);
                    if path == "/bin/u_fed_gui" {
                        if let Some(fed_ep) = wait_for_service(FED_SVC_NAME, 2000) {
                            let granted = fed_grant_app(
                                fed_ep,
                                pid,
                                FED_CAP_ALL | FED_CAP_DOMAIN_CREATE,
                                0,
                            );
                            print("[app] bridge grant=");
                            print_i64(granted);
                            print("\n");
                            let _ = cap_close(fed_ep);
                        }
                    }
                    print("[app] launched ");
                    print(path);
                    print(" pid=");
                    print_u64(pid as u64);
                    print("\n");
                } else {
                    print("[app] launch failed err=");
                    print_i64(rep.tag as i64);
                    print("\n");
                }
            } else {
                cmd_run(init_ep, path.as_bytes());
            }
        }
        _ => print("usage: app list | app launch <name|/bin/path>\n"),
    }
}

fn cmd_power(vfs_ep: u32, log_ep: Option<u32>, reboot: bool) {
    if let Some(ep) = log_ep {
        let msg = if reboot { "system reboot requested" } else { "system shutdown requested" };
        let _ = syslog(ep, 1, msg);
        let mut req = IpcMsg::empty();
        req.tag = LOG_OP_PERSIST;
        let mut rep = IpcMsg::empty();
        let _ = ipc_call(ep, &req, &mut rep);
    }
    let _ = vfs_sync(vfs_ep);
    print(if reboot {
        "[power] VFS synced; executing PSCI system reboot...\n"
    } else {
        "[power] VFS synced; executing PSCI system shutdown...\n"
    });
    let rc = if reboot { power_reboot() } else { power_shutdown() };
    print("[power] failed err=");
    print_i64(rc);
    print("\n");
}

fn cmd_ls(vfs_ep: u32, arg: &[u8]) {
    let dir = if arg.is_empty() {
        "/"
    } else {
        core::str::from_utf8(arg).unwrap_or("/")
    };
    let mut idx = 0u32;
    let mut count = 0u32;
    let mut name_buf = [0u8; 40];
    while let Ok((nlen, size, flags)) = vfs_listdir(vfs_ep, dir, idx, &mut name_buf) {
        if (flags & VFS_FLAG_DIR) != 0 {
            print("d ");
        } else if (flags & VFS_FLAG_EXEC) != 0 {
            print("x ");
        } else {
            print("- ");
        }
        print_u64(size as u64);
        print(" ");
        if let Ok(name) = core::str::from_utf8(&name_buf[..nlen]) {
            print(name);
        }
        print("\n");
        idx += 1;
        count += 1;
    }
    if count == 0 {
        print("(empty or not found)\n");
    }
}

fn cmd_cat(vfs_ep: u32, arg: &[u8]) {
    let Ok(path) = core::str::from_utf8(arg) else {
        print("cat: invalid path\n");
        return;
    };
    if path.is_empty() {
        print("usage: cat <path>\n");
        return;
    }
    let Ok((fd, size, _flags)) = vfs_open(vfs_ep, path) else {
        print("cat: not found: ");
        print(path);
        print("\n");
        return;
    };
    if size == 0 {
        let _ = vfs_close(vfs_ep, fd);
        return;
    }
    let read_size = (size as usize).min(16 * 1024);
    let shm = shm_create(read_size);
    if shm < 0 {
        let _ = vfs_close(vfs_ep, fd);
        print("cat: shm_create failed\n");
        return;
    }
    let shm_cap = shm as u32;
    let va = shm_map(shm_cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
    if va < 0 {
        let _ = cap_close(shm_cap);
        let _ = vfs_close(vfs_ep, fd);
        print("cat: shm_map failed\n");
        return;
    }
    match vfs_read_shm(vfs_ep, fd, read_size as u32, shm_cap) {
        Ok(got) => {
            let slice = unsafe { core::slice::from_raw_parts(va as *const u8, got as usize) };
            print_bytes(slice);
            if got > 0 && slice[got as usize - 1] != b'\n' {
                print("\n");
            }
        }
        Err(e) => {
            print("cat: read error ");
            print_i64(e);
            print("\n");
        }
    }
    let _ = shm_unmap(va as usize);
    let _ = cap_close(shm_cap);
    let _ = vfs_close(vfs_ep, fd);
}

fn cmd_write(vfs_ep: u32, arg: &[u8]) {
    let (path_b, text_b) = split_first(arg);
    let Ok(path) = core::str::from_utf8(path_b) else {
        print("write: invalid path\n");
        return;
    };
    if path.is_empty() {
        print("usage: write <path> <text>\n");
        return;
    }
    let cr = vfs_create(vfs_ep, path);
    if cr != E_OK && cr != E_EXISTS {
        print("write: create failed err=");
        print_i64(cr);
        print("\n");
        return;
    }
    let Ok((fd, _, _)) = vfs_open(vfs_ep, path) else {
        print("write: open failed\n");
        return;
    };
    let len = text_b.len().max(1);
    let shm = shm_create(len);
    if shm < 0 {
        let _ = vfs_close(vfs_ep, fd);
        return;
    }
    let shm_cap = shm as u32;
    let va = shm_map(shm_cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
    if va >= 0 {
        unsafe {
            core::ptr::copy_nonoverlapping(text_b.as_ptr(), va as *mut u8, text_b.len());
        }
        match vfs_write_shm(vfs_ep, fd, text_b.len() as u32, shm_cap) {
            Ok(n) => {
                print("wrote ");
                print_u64(n as u64);
                print(" bytes to ");
                print(path);
                print("\n");
            }
            Err(e) => {
                print("write: failed err=");
                print_i64(e);
                print("\n");
            }
        }
        let _ = shm_unmap(va as usize);
    }
    let _ = cap_close(shm_cap);
    let _ = vfs_close(vfs_ep, fd);
}

fn cmd_rm(vfs_ep: u32, arg: &[u8]) {
    let Ok(path) = core::str::from_utf8(arg) else {
        return;
    };
    let rc = vfs_unlink(vfs_ep, path);
    if rc == E_OK {
        print("removed ");
        print(path);
        print("\n");
    } else {
        print("rm: failed err=");
        print_i64(rc);
        print("\n");
    }
}

fn cmd_mkdir(vfs_ep: u32, arg: &[u8]) {
    let Ok(path) = core::str::from_utf8(arg) else {
        return;
    };
    let rc = vfs_mkdir(vfs_ep, path);
    if rc == E_OK {
        print("mkdir ok: ");
        print(path);
        print("\n");
    } else {
        print("mkdir: failed err=");
        print_i64(rc);
        print("\n");
    }
}

fn cmd_stat(vfs_ep: u32, arg: &[u8]) {
    let req = IpcMsg::from_bytes(VFS_OP_STAT, arg);
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vfs_ep, &req, &mut rep);
    if rc < 0 || rep.tag != 0 {
        print("stat: not found\n");
        return;
    }
    let size = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]);
    let flags = u32::from_le_bytes([rep.data[4], rep.data[5], rep.data[6], rep.data[7]]);
    let crc = u32::from_le_bytes([rep.data[8], rep.data[9], rep.data[10], rep.data[11]]);
    print("size=");
    print_u64(size as u64);
    print(" flags=");
    print_hex(flags as u64);
    print(" crc32=");
    print_hex(crc as u64);
    print("\n");
}

fn cmd_sync(vfs_ep: u32) {
    let mut req = IpcMsg::empty();
    req.tag = VFS_OP_SYNC;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vfs_ep, &req, &mut rep);
    if rc == E_OK && rep.tag == 0 {
        print("sync ok\n");
    } else {
        print("sync failed\n");
    }
}

fn cmd_run(init_ep: u32, arg: &[u8]) {
    let Ok(path) = core::str::from_utf8(arg) else {
        print("run: invalid path\n");
        return;
    };
    if path.is_empty() {
        print("usage: run <path>\n");
        return;
    }
    let req = IpcMsg::from_bytes(INIT_OP_RUN_ELF, path.as_bytes());
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(init_ep, &req, &mut rep);
    if rc < 0 {
        print("run: ipc error ");
        print_i64(rc);
        print("\n");
        return;
    }
    if rep.tag != 0 {
        print("run: load/exec rejected err=");
        print_i64(rep.tag as i64);
        print("\n");
        return;
    }
    let pid = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]);
    let code = u32::from_le_bytes([rep.data[4], rep.data[5], rep.data[6], rep.data[7]]) as i32;
    let faulted = u32::from_le_bytes([rep.data[8], rep.data[9], rep.data[10], rep.data[11]]);
    print("[v_shell] ran ");
    print(path);
    print(" pid=");
    print_u64(pid as u64);
    print(" exit=");
    print_i64(code as i64);
    print(" faulted=");
    print_u64(faulted as u64);
    print("\n");
}

fn parse_ipv4(s: &[u8]) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut oct = 0usize;
    let mut val = 0u32;
    let mut has_digit = false;
    for &b in s {
        if b == b'.' {
            if !has_digit || oct >= 3 || val > 255 {
                return None;
            }
            out[oct] = val as u8;
            oct += 1;
            val = 0;
            has_digit = false;
        } else if b >= b'0' && b <= b'9' {
            val = val * 10 + (b - b'0') as u32;
            has_digit = true;
            if val > 255 {
                return None;
            }
        } else {
            return None;
        }
    }
    if oct != 3 || !has_digit || val > 255 {
        return None;
    }
    out[3] = val as u8;
    Some(out)
}

fn parse_u64(s: &[u8]) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    let mut v = 0u64;
    for &b in s {
        if b < b'0' || b > b'9' {
            return None;
        }
        v = v.checked_mul(10)?.checked_add((b - b'0') as u64)?;
    }
    Some(v)
}

fn parse_u16(s: &[u8]) -> Option<u16> {
    if s.is_empty() {
        return None;
    }
    let mut v = 0u32;
    for &b in s {
        if b < b'0' || b > b'9' {
            return None;
        }
        v = v * 10 + (b - b'0') as u32;
        if v > 65535 {
            return None;
        }
    }
    Some(v as u16)
}

fn vfs_copy_file(vfs_ep: u32, src: &str, dst: &str, verify_elf: bool) -> Result<usize, i64> {
    let (size, _, _) = vfs_stat(vfs_ep, src)?;
    if size == 0 || size > 64 * 1024 {
        return Err(E_INVAL);
    }
    let (fd, _, _) = vfs_open(vfs_ep, src)?;
    let shm_sz = ((size as usize) + 4095) & !4095;
    let shm = shm_create(shm_sz);
    if shm <= 0 {
        let _ = vfs_close(vfs_ep, fd);
        return Err(E_NOMEM);
    }
    let shm_cap = shm as u32;
    let n = vfs_read_shm(vfs_ep, fd, size, shm_cap);
    let _ = vfs_close(vfs_ep, fd);
    let nbytes = match n {
        Ok(v) if v > 0 => v as usize,
        Ok(_) => {
            let _ = cap_close(shm_cap);
            return Err(E_IO);
        }
        Err(e) => {
            let _ = cap_close(shm_cap);
            return Err(e);
        }
    };
    let va = shm_map(shm_cap, 0, SHM_MAP_READ);
    if va <= 0 {
        let _ = cap_close(shm_cap);
        return Err(E_FAULT);
    }
    let data = unsafe { core::slice::from_raw_parts(va as usize as *const u8, nbytes) };
    if verify_elf {
        // Validate ELF64 + AArch64 (EM_AARCH64=183) header before installing
        if data.len() < 64
            || data[0..4] != [0x7f, b'E', b'L', b'F']
            || data[4] != 2
            || u16::from_le_bytes([data[18], data[19]]) != 183
        {
            let _ = shm_unmap(va as usize);
            let _ = cap_close(shm_cap);
            return Err(E_INVAL);
        }
    }
    let wrc = vfs_write_file(vfs_ep, dst, data);
    let _ = shm_unmap(va as usize);
    let _ = cap_close(shm_cap);
    if wrc < 0 {
        return Err(wrc);
    }
    Ok(nbytes)
}

fn cmd_cp(vfs_ep: u32, arg: &[u8]) {
    let (src_b, dst_b) = split_first(arg);
    let (Ok(src), Ok(dst)) = (core::str::from_utf8(src_b), core::str::from_utf8(dst_b)) else {
        print("usage: cp <src> <dst>\n");
        return;
    };
    if src.is_empty() || dst.is_empty() {
        print("usage: cp <src> <dst>\n");
        return;
    }
    match vfs_copy_file(vfs_ep, src, dst, false) {
        Ok(n) => {
            print("copied ");
            print_u64(n as u64);
            print(" bytes: ");
            print(src);
            print(" -> ");
            print(dst);
            print("\n");
        }
        Err(e) => {
            print("cp failed err=");
            print_i64(e);
            print("\n");
        }
    }
}

fn cmd_mv(vfs_ep: u32, arg: &[u8]) {
    let (src_b, dst_b) = split_first(arg);
    let (Ok(src), Ok(dst)) = (core::str::from_utf8(src_b), core::str::from_utf8(dst_b)) else {
        print("usage: mv <src> <dst>\n");
        return;
    };
    if src.is_empty() || dst.is_empty() {
        print("usage: mv <src> <dst>\n");
        return;
    }
    match vfs_copy_file(vfs_ep, src, dst, false) {
        Ok(n) => {
            let _ = vfs_unlink(vfs_ep, src);
            print("moved ");
            print_u64(n as u64);
            print(" bytes: ");
            print(src);
            print(" -> ");
            print(dst);
            print("\n");
        }
        Err(e) => {
            print("mv failed err=");
            print_i64(e);
            print("\n");
        }
    }
}

fn ensure_default_config(vfs_ep: u32) {
    if vfs_stat(vfs_ep, "/data/etc/system.conf").is_err() {
        let _ = vfs_mkdir(vfs_ep, "/data/etc");
        let def = b"hostname=veltrix-alpha\nip=10.0.2.15\ngateway=10.0.2.2\nnetmask=255.255.255.0\nlog_level=info\n";
        let _ = vfs_write_file(vfs_ep, "/data/etc/system.conf", def);
        let _ = vfs_sync(vfs_ep);
    }
}

fn read_small_file(vfs_ep: u32, path: &str, out: &mut [u8]) -> usize {
    let Ok((fd, _, _)) = vfs_open(vfs_ep, path) else {
        return 0;
    };
    let shm = shm_create(4096);
    if shm <= 0 {
        let _ = vfs_close(vfs_ep, fd);
        return 0;
    }
    let n = vfs_read_shm(vfs_ep, fd, out.len().min(4096) as u32, shm as u32);
    let _ = vfs_close(vfs_ep, fd);
    let mut got = 0usize;
    if let Ok(cnt) = n {
        if cnt > 0 {
            let va = shm_map(shm as u32, 0, SHM_MAP_READ);
            if va > 0 {
                got = (cnt as usize).min(out.len());
                unsafe {
                    core::ptr::copy_nonoverlapping(va as usize as *const u8, out.as_mut_ptr(), got);
                }
                let _ = shm_unmap(va as usize);
            }
        }
    }
    let _ = cap_close(shm as u32);
    got
}

fn cmd_config(vfs_ep: u32, log_ep: Option<u32>, arg: &[u8]) {
    ensure_default_config(vfs_ep);
    let (sub, rest) = split_first(arg);
    let mut buf = [0u8; 512];
    let n = read_small_file(vfs_ep, "/data/etc/system.conf", &mut buf);
    match sub {
        b"" | b"show" => {
            print_bytes(&buf[..n]);
        }
        b"get" => {
            let key = trim_ascii(rest);
            let mut pos = 0usize;
            while pos < n {
                let end = buf[pos..n].iter().position(|&b| b == b'\n').map(|p| pos + p).unwrap_or(n);
                let line = &buf[pos..end];
                if let Some(eq) = line.iter().position(|&b| b == b'=') {
                    if &line[..eq] == key {
                        print_bytes(&line[eq + 1..]);
                        print("\n");
                        return;
                    }
                }
                pos = end + 1;
            }
            print("config: key not found\n");
        }
        b"set" => {
            let (key, val) = split_first(rest);
            if key.is_empty() || val.is_empty() {
                print("usage: config set <key> <value>\n");
                return;
            }
            let mut out = [0u8; 512];
            let mut opos = 0usize;
            let mut replaced = false;
            let mut pos = 0usize;
            while pos < n {
                let end = buf[pos..n].iter().position(|&b| b == b'\n').map(|p| pos + p).unwrap_or(n);
                let line = &buf[pos..end];
                if !line.is_empty() {
                    if let Some(eq) = line.iter().position(|&b| b == b'=') {
                        if &line[..eq] == key {
                            for &b in key { if opos < out.len() { out[opos] = b; opos += 1; } }
                            if opos < out.len() { out[opos] = b'='; opos += 1; }
                            for &b in val { if opos < out.len() { out[opos] = b; opos += 1; } }
                            if opos < out.len() { out[opos] = b'\n'; opos += 1; }
                            replaced = true;
                        } else {
                            for &b in line { if opos < out.len() { out[opos] = b; opos += 1; } }
                            if opos < out.len() { out[opos] = b'\n'; opos += 1; }
                        }
                    }
                }
                pos = end + 1;
            }
            if !replaced {
                for &b in key { if opos < out.len() { out[opos] = b; opos += 1; } }
                if opos < out.len() { out[opos] = b'='; opos += 1; }
                for &b in val { if opos < out.len() { out[opos] = b; opos += 1; } }
                if opos < out.len() { out[opos] = b'\n'; opos += 1; }
            }
            if vfs_write_file(vfs_ep, "/data/etc/system.conf", &out[..opos]) >= 0 {
                let _ = vfs_sync(vfs_ep);
                print("[config] saved ");
                print_bytes(key);
                print("=");
                print_bytes(val);
                print("\n");
                if let Some(lep) = log_ep {
                    let _ = syslog(lep, LOG_LEVEL_INFO, "config updated /data/etc/system.conf");
                }
            } else {
                print("config: write failed\n");
            }
        }
        _ => print("usage: config show | config get <k> | config set <k> <v>\n"),
    }
}

fn cmd_sys(vfs_ep: u32, log_ep: Option<u32>, arg: &[u8]) {
    let (sub, _) = split_first(arg);
    use system_snapshot::{CONF, PATH as SNAP};
    match sub {
        b"" | b"info" => {
            print("[sys] disk_scope=virtio-virtual-only (VFS0 RO + VFSW RW)\n");
            let mut buf = [0u8; 128];
            let vn = read_small_file(vfs_ep, "/boot/version.txt", &mut buf);
            if vn > 0 {
                print("[sys] boot:\n");
                print_bytes(&buf[..vn]);
            }
            print("[sys] data=");
            let data_mounted = vfs_volume_info(vfs_ep)
                .map(|(_, _, ok, bad, _)| ok && !bad)
                .unwrap_or(false);
            print(if data_mounted { "mounted" } else { "offline" });
            print(" conf=");
            print(if vfs_stat(vfs_ep, CONF).is_ok() { "yes" } else { "no" });
            print(" snapshot=");
            if let Ok((sz, _fl, _crc)) = vfs_stat(vfs_ep, SNAP) {
                print("present (");
                print_u64(sz as u64);
                print(" bytes)\n");
            } else {
                print("none\n");
            }
        }
        b"init" => {
            for d in ["/data/etc", "/data/app", "/data/apps", "/data/ad", "/data/inbox", "/data/backup"] {
                let _ = vfs_mkdir(vfs_ep, d);
            }
            if vfs_stat(vfs_ep, CONF).is_err() {
                let _ = vfs_write_file(vfs_ep, CONF, b"os=veltrix-0.3.0-horizon\ndisk_scope=virtio-virtual-only\n");
            }
            let _ = vfs_sync(vfs_ep);
            print("[sys] virtual disk /data layout initialized\n");
        }
        b"backup" => {
            print(if system_snapshot::save(vfs_ep).is_ok() { "[sys] snapshot saved OK\n" } else { "[sys] snapshot FAILED\n" });
        }
        b"verify" => match system_snapshot::verify(vfs_ep) {
            Ok(n) => {
                print("[sys] snapshot CRC32 VERIFIED bytes=");
                print_u64(n as u64);
                print("\n");
            }
            Err(_) => print("[sys] verify FAILED (snapshot unreadable or invalid)\n"),
        },
        b"restore" => {
            if system_snapshot::restore(vfs_ep).is_err() {
                print("[sys] restore FAILED (check snapshot and volume)\n");
                return;
            }
            if let Some(lep) = log_ep { let _ = syslog(lep, LOG_LEVEL_INFO, "sys snapshot restored"); }
            print("[sys] snapshot restored OK\n");
        }
        b"check" => {
            let _ = vfs_mkdir(vfs_ep, "/data/backup");
            let p = "/data/backup/_chk.tmp";
            let pat = b"VFSW_CHECK_OK";
            let _ = vfs_unlink(vfs_ep, p);
            let w = vfs_write_file(vfs_ep, p, pat);
            let _ = vfs_sync(vfs_ep);
            let mut rd = [0u8; 32];
            let r = read_small_file(vfs_ep, p, &mut rd);
            let _ = vfs_unlink(vfs_ep, p);
            let _ = vfs_sync(vfs_ep);
            if w >= 0 && r == pat.len() && &rd[..r] == pat {
                print("[sys] VFSW integrity check PASSED\n");
            } else {
                print("[sys] VFSW integrity check FAILED\n");
            }
        }
        _ => print("usage: sys info | init | backup | verify | restore | check\n"),
    }
}

fn cmd_pkg(vfs_ep: u32, init_ep: u32, net_ep: Option<u32>, log_ep: Option<u32>, arg: &[u8]) {
    let (sub, rest) = split_first(arg);
    let pkg_ep = svc_lookup(PKG_SVC_NAME);
    let has_pkg = pkg_ep > 0;

    match sub {
        b"list" => {
            if has_pkg {
                let ep = pkg_ep as u32;
                let mut cnt = 0u32;
                print("VPK1 SIGNED APPS:\n");
                loop {
                    match libveltrix::sdk::vpackage::list_slot_ex(ep, cnt) {
                        Ok(e) => {
                            print("  ");
                            print(e.id_str());
                            print(" v=");
                            print_u64(e.version as u64);
                            print(" elf=");
                            print_u64(e.elf_len as u64);
                            print(if e.has_prev { " [rollback-ready]\n" } else { "\n" });
                            cnt += 1;
                        }
                        Err(_) => break,
                    }
                }
                if cnt == 0 {
                    print("  (none)\n");
                }
                let _ = cap_close(ep);
            } else {
                let mut db = [0u8; 512];
                let n = read_small_file(vfs_ep, "/data/etc/packages.db", &mut db);
                if n == 0 {
                    print("(no packages installed)\n");
                } else {
                    print("INSTALLED APPS:\n");
                    print_bytes(&db[..n]);
                }
            }
        }
        b"install" => {
            let (src_b, name_b) = split_first(rest);
            let Ok(src) = core::str::from_utf8(src_b) else {
                if has_pkg { let _ = cap_close(pkg_ep as u32); }
                print("usage: pkg install <vpk_path> | pkg install <src_elf> <app_name>\n");
                return;
            };
            if name_b.is_empty() && has_pkg && !src.is_empty() {
                let ep = pkg_ep as u32;
                match libveltrix::sdk::vpackage::install_from_vfs(ep, vfs_ep, src) {
                    Ok((ver, upg)) => {
                        print("[pkg] VPK1 verified & ");
                        print(if upg { "upgraded v=" } else { "installed v=" });
                        print_u64(ver as u64);
                        print("\n");
                        if let Some(lep) = log_ep {
                            let _ = syslog(lep, LOG_LEVEL_INFO, "vpk installed signed app");
                        }
                    }
                    Err(e) => {
                        print("[pkg] VPK1 REJECTED err=");
                        print_i64(e);
                        print("\n");
                    }
                }
                let _ = cap_close(ep);
                return;
            }
            if has_pkg {
                let _ = cap_close(pkg_ep as u32);
            }
            let Ok(name) = core::str::from_utf8(name_b) else {
                print("usage: pkg install <src_elf> <app_name>\n");
                return;
            };
            if src.is_empty() || name.is_empty() || name.len() > 20 {
                print("usage: pkg install <src_elf> <app_name>\n");
                return;
            }
            let _ = vfs_mkdir(vfs_ep, "/data/apps");
            let _ = vfs_mkdir(vfs_ep, "/data/etc");
            let mut dst = [0u8; 40];
            let prefix = b"/data/apps/";
            dst[..prefix.len()].copy_from_slice(prefix);
            dst[prefix.len()..prefix.len() + name.len()].copy_from_slice(name.as_bytes());
            let dst_str = core::str::from_utf8(&dst[..prefix.len() + name.len()]).unwrap_or("");
            match vfs_copy_file(vfs_ep, src, dst_str, true) {
                Ok(nbytes) => {
                    let mut db = [0u8; 512];
                    let old_n = read_small_file(vfs_ep, "/data/etc/packages.db", &mut db);
                    let mut new_db = [0u8; 512];
                    let mut npos = 0usize;
                    let mut pos = 0usize;
                    while pos < old_n {
                        let end = db[pos..old_n].iter().position(|&b| b == b'\n').map(|p| pos + p).unwrap_or(old_n);
                        let line = &db[pos..end];
                        if !line.is_empty() && line != name.as_bytes() {
                            for &b in line { if npos < new_db.len() { new_db[npos] = b; npos += 1; } }
                            if npos < new_db.len() { new_db[npos] = b'\n'; npos += 1; }
                        }
                        pos = end + 1;
                    }
                    for &b in name.as_bytes() { if npos < new_db.len() { new_db[npos] = b; npos += 1; } }
                    if npos < new_db.len() { new_db[npos] = b'\n'; npos += 1; }
                    let _ = vfs_write_file(vfs_ep, "/data/etc/packages.db", &new_db[..npos]);
                    let _ = vfs_sync(vfs_ep);
                    print("[pkg] installed ");
                    print(name);
                    print(" -> ");
                    print(dst_str);
                    print(" (");
                    print_u64(nbytes as u64);
                    print(" bytes)\n");
                }
                Err(e) => {
                    print("[pkg] install rejected err=");
                    print_i64(e);
                    print("\n");
                }
            }
        }
        b"pull" => {
            if !has_pkg {
                print("[pkg] veltrix.pkg offline\n");
                return;
            }
            let ep = pkg_ep as u32;
            let Some(nep) = net_ep else {
                let _ = cap_close(ep);
                print("[pkg] veltrix.net offline\n");
                return;
            };
            let (ip_b, r2) = split_first(rest);
            let (port_b, uri_b) = split_first(r2);
            let (Some(ip), Some(port), Ok(uri)) = (
                parse_ipv4(ip_b),
                parse_u16(port_b),
                core::str::from_utf8(trim_ascii(uri_b)),
            ) else {
                let _ = cap_close(ep);
                print("usage: pkg pull <ip> <port> <uri>\n");
                return;
            };
            match libveltrix::sdk::vpackage::http_fetch_to_shm(nep, ip, port, uri, 512 * 1024) {
                Ok((shm_cap, body_len, _st)) => {
                    let ro = cap_derive(shm_cap, RIGHT_SHM_READ | RIGHT_GRANT);
                    let _ = cap_close(shm_cap);
                    if ro <= 0 {
                        print("[pkg] shm derive failed\n");
                    } else {
                        match libveltrix::sdk::vpackage::install_shm(ep, ro as u32, body_len) {
                            Ok((ver, upg)) => {
                                print("[pkg] pulled & ");
                                print(if upg { "upgraded v=" } else { "installed v=" });
                                print_u64(ver as u64);
                                print(" bytes=");
                                print_u64(body_len as u64);
                                print("\n");
                            }
                            Err(e) => {
                                print("[pkg] pulled package REJECTED err=");
                                print_i64(e);
                                print("\n");
                            }
                        }
                    }
                }
                Err(e) => {
                    print("[pkg] HTTP pull failed err=");
                    print_i64(e);
                    print("\n");
                }
            }
            let _ = cap_close(ep);
        }
        b"run" => {
            let name_b = trim_ascii(rest);
            let Ok(name) = core::str::from_utf8(name_b) else {
                if has_pkg { let _ = cap_close(pkg_ep as u32); }
                print("usage: pkg run <app_id>\n");
                return;
            };
            if has_pkg {
                let ep = pkg_ep as u32;
                if let Ok(pid) = libveltrix::sdk::vpackage::launch(ep, name) {
                    let _ = cap_close(ep);
                    let mut wreq = IpcMsg::empty();
                    wreq.tag = INIT_OP_WAIT_CHILD;
                    wreq.data[0..4].copy_from_slice(&pid.to_le_bytes());
                    wreq.len = 4;
                    let mut wrep = IpcMsg::empty();
                    if ipc_call(init_ep, &wreq, &mut wrep) == E_OK && wrep.tag == 0 && wrep.len >= 12 {
                        let code = u32::from_le_bytes([wrep.data[4], wrep.data[5], wrep.data[6], wrep.data[7]]) as i32;
                        let faulted = u32::from_le_bytes([wrep.data[8], wrep.data[9], wrep.data[10], wrep.data[11]]);
                        print("[pkg] exited pid=");
                        print_u64(pid as u64);
                        print(" code=");
                        print_i64(code as i64);
                        print(" faulted=");
                        print_u64(faulted as u64);
                        print("\n");
                    }
                    return;
                }
                let _ = cap_close(ep);
            }
            if name_b.is_empty() || name_b.len() > 20 {
                print("usage: pkg run <app_name>\n");
                return;
            }
            let mut path = [0u8; 40];
            let prefix = b"/data/apps/";
            path[..prefix.len()].copy_from_slice(prefix);
            path[prefix.len()..prefix.len() + name_b.len()].copy_from_slice(name_b);
            cmd_run(init_ep, &path[..prefix.len() + name_b.len()]);
        }
        b"rollback" => {
            if !has_pkg {
                print("[pkg] veltrix.pkg offline\n");
                return;
            }
            let ep = pkg_ep as u32;
            let id = core::str::from_utf8(trim_ascii(rest)).unwrap_or("");
            match libveltrix::sdk::vpackage::rollback(ep, id) {
                Ok(ver) => {
                    print("[pkg] rolled back ");
                    print(id);
                    print(" to v=");
                    print_u64(ver as u64);
                    print("\n");
                }
                Err(e) => {
                    print("[pkg] rollback failed err=");
                    print_i64(e);
                    print("\n");
                }
            }
            let _ = cap_close(ep);
        }
        b"info" => {
            if !has_pkg {
                print("[pkg] veltrix.pkg offline\n");
                return;
            }
            let ep = pkg_ep as u32;
            let id = core::str::from_utf8(trim_ascii(rest)).unwrap_or("");
            match libveltrix::sdk::vpackage::info(ep, id) {
                Ok(inf) => {
                    print("[pkg] ");
                    print(id);
                    print(" v=");
                    print_u64(inf.version as u64);
                    print(" prev=");
                    print_u64(inf.prev_version as u64);
                    print(" has_prev=");
                    print_u64(inf.has_prev as u64);
                    print(" elf=");
                    print_u64(inf.elf_len as u64);
                    print(" perm=");
                    print_u64(inf.perm_mask as u64);
                    print("\n");
                }
                Err(e) => {
                    print("[pkg] info not found err=");
                    print_i64(e);
                    print("\n");
                }
            }
            let _ = cap_close(ep);
        }
        b"uninstall" => {
            let name_b = trim_ascii(rest);
            let Ok(name) = core::str::from_utf8(name_b) else {
                if has_pkg { let _ = cap_close(pkg_ep as u32); }
                print("usage: pkg uninstall <app_name>\n");
                return;
            };
            if has_pkg {
                let ep = pkg_ep as u32;
                let r = libveltrix::sdk::vpackage::uninstall(ep, name);
                let _ = cap_close(ep);
                if r == E_OK {
                    print("[pkg] uninstalled ");
                    print(name);
                    print("\n");
                    return;
                }
            }
            if name.is_empty() || name.len() > 20 {
                print("usage: pkg uninstall <app_name>\n");
                return;
            }
            let mut path = [0u8; 40];
            let prefix = b"/data/apps/";
            path[..prefix.len()].copy_from_slice(prefix);
            path[prefix.len()..prefix.len() + name.len()].copy_from_slice(name.as_bytes());
            let path_str = core::str::from_utf8(&path[..prefix.len() + name.len()]).unwrap_or("");
            let _ = vfs_unlink(vfs_ep, path_str);
            let mut db = [0u8; 512];
            let old_n = read_small_file(vfs_ep, "/data/etc/packages.db", &mut db);
            let mut new_db = [0u8; 512];
            let mut npos = 0usize;
            let mut pos = 0usize;
            while pos < old_n {
                let end = db[pos..old_n].iter().position(|&b| b == b'\n').map(|p| pos + p).unwrap_or(old_n);
                let line = &db[pos..end];
                if !line.is_empty() && line != name.as_bytes() {
                    for &b in line { if npos < new_db.len() { new_db[npos] = b; npos += 1; } }
                    if npos < new_db.len() { new_db[npos] = b'\n'; npos += 1; }
                }
                pos = end + 1;
            }
            let _ = vfs_write_file(vfs_ep, "/data/etc/packages.db", &new_db[..npos]);
            let _ = vfs_sync(vfs_ep);
            print("[pkg] uninstalled ");
            print(name);
            print("\n");
        }
        _ => print("usage: pkg list | install <vpk> | pull <ip> <port> <uri> | run <id> | rollback <id> | info <id> | uninstall <id>\n"),
    }
}

fn udp_slot(value: &[u8], last: Option<u8>) -> Option<u8> {
    if value == b"last" {
        return last;
    }
    u8::try_from(parse_u16(value)?).ok()
}

fn cmd_net(net_ep: Option<u32>, arg: &[u8], last_udp: &mut Option<u8>) {
    let Some(ep) = net_ep else {
        print("net: veltrix.net service not online\n");
        return;
    };
    let (sub, rest) = split_first(arg);
    match sub {
        b"" | b"info" => {
            let req = IpcMsg::from_bytes(NET_OP_INFO, b"");
            let mut rep = IpcMsg::empty();
            if ipc_call(ep, &req, &mut rep) == E_OK && rep.tag == 0 {
                print("[net] ");
                print_bytes(rep.as_bytes());
                print("\n");
            } else {
                print("net: info failed\n");
            }
        }
        b"arp" => {
            let req = IpcMsg::from_bytes(NET_OP_ARP_LIST, b"");
            let mut rep = IpcMsg::empty();
            if ipc_call(ep, &req, &mut rep) == E_OK && rep.tag == 0 {
                print("[net] arp: ");
                print_bytes(rep.as_bytes());
                print("\n");
            } else {
                print("net: arp failed\n");
            }
        }
        b"ping" => {
            let Some(ip) = parse_ipv4(trim_ascii(rest)) else {
                print("usage: net ping <a.b.c.d>\n");
                return;
            };
            let mut req = IpcMsg::empty();
            req.tag = NET_OP_PING;
            req.data[0..4].copy_from_slice(&ip);
            req.data[4..6].copy_from_slice(&1u16.to_le_bytes());
            req.len = 6;
            let mut rep = IpcMsg::empty();
            if ipc_call(ep, &req, &mut rep) == E_OK && rep.tag == 0 && rep.len >= 8 {
                let rtt = u64::from_le_bytes([
                    rep.data[0], rep.data[1], rep.data[2], rep.data[3],
                    rep.data[4], rep.data[5], rep.data[6], rep.data[7],
                ]);
                print("[net] PING ");
                print_bytes(trim_ascii(rest));
                print(" reply rtt=");
                print_u64(rtt);
                print(" ms\n");
            } else {
                print("[net] PING timeout\n");
            }
        }
        b"udp" => {
            let (ip_b, rest2) = split_first(rest);
            let (port_b, msg_b) = split_first(rest2);
            let (Some(ip), Some(port)) = (parse_ipv4(ip_b), parse_u16(port_b)) else {
                print("usage: net udp <a.b.c.d> <port> <msg>\n");
                return;
            };
            let mut req = IpcMsg::empty();
            req.tag = NET_OP_UDP_ECHO;
            req.data[0..4].copy_from_slice(&ip);
            req.data[4..6].copy_from_slice(&port.to_be_bytes());
            let mlen = msg_b.len().min(42);
            req.data[6..6 + mlen].copy_from_slice(&msg_b[..mlen]);
            req.len = (6 + mlen) as u32;
            let mut rep = IpcMsg::empty();
            if ipc_call(ep, &req, &mut rep) == E_OK && rep.tag == 0 {
                print("[net] UDP reply: ");
                print_bytes(rep.as_bytes());
                print("\n");
            } else {
                print("[net] UDP timeout\n");
            }
        }
        b"http" => {
            let (ip_b, rest2) = split_first(rest);
            let (port_b, path_b) = split_first(rest2);
            let (Some(ip), Some(port)) = (parse_ipv4(ip_b), parse_u16(port_b)) else {
                print("usage: net http <a.b.c.d> <port> <path>\n");
                return;
            };
            let path = if path_b.is_empty() { b"/" as &[u8] } else { path_b };
            let shm = shm_create(4096);
            let mut req = IpcMsg::empty();
            req.tag = NET_OP_TCP_HTTP;
            req.cap = if shm > 0 { shm as u32 } else { CAP_NONE };
            req.data[0..4].copy_from_slice(&ip);
            req.data[4..6].copy_from_slice(&port.to_be_bytes());
            let plen = path.len().min(42);
            req.data[6..6 + plen].copy_from_slice(&path[..plen]);
            req.len = (6 + plen) as u32;
            let mut rep = IpcMsg::empty();
            if ipc_call(ep, &req, &mut rep) == E_OK && rep.tag == 0 && rep.len >= 4 {
                let n = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]) as usize;
                print("[net] HTTP OK bytes=");
                print_u64(n as u64);
                print("\n");
                if shm > 0 {
                    let va = shm_map(shm as u32, 0, SHM_MAP_READ);
                    if va > 0 {
                        let slice = unsafe { core::slice::from_raw_parts(va as usize as *const u8, n.min(512)) };
                        print_bytes(slice);
                        print("\n");
                        let _ = shm_unmap(va as usize);
                    }
                }
            } else {
                print("[net] HTTP failed\n");
            }
            if shm > 0 {
                let _ = cap_close(shm as u32);
            }
        }
        b"cfg" => {
            // net cfg <ip> <gw> <mask>  (static addressing; used for direct VM-to-VM links)
            let (ip_b, r2) = split_first(rest);
            let (gw_b, mask_b) = split_first(r2);
            let (Some(ip), Some(gw), Some(mask)) =
                (parse_ipv4(ip_b), parse_ipv4(gw_b), parse_ipv4(trim_ascii(mask_b)))
            else {
                print("usage: net cfg <ip> <gw> <mask>\n");
                return;
            };
            let mut req = IpcMsg::empty();
            req.tag = NET_OP_SET_CFG;
            req.data[0..4].copy_from_slice(&ip);
            req.data[4..8].copy_from_slice(&gw);
            req.data[8..12].copy_from_slice(&mask);
            req.len = 12;
            let mut rep = IpcMsg::empty();
            if ipc_call(ep, &req, &mut rep) == E_OK && rep.tag == 0 {
                print("[net] cfg applied\n");
            } else {
                print("[net] cfg failed\n");
            }
        }
        b"ubind" => {
            let Some(port) = parse_u16(trim_ascii(rest)) else {
                print("usage: net ubind <port>\n");
                return;
            };
            let mut req = IpcMsg::empty();
            req.tag = NET_OP_UDP_BIND;
            req.data[0..2].copy_from_slice(&port.to_be_bytes());
            req.len = 2;
            let mut rep = IpcMsg::empty();
            if ipc_call(ep, &req, &mut rep) == E_OK && rep.tag == 0 && rep.len >= 1 {
                *last_udp = Some(rep.data[0]);
                print("[net] udp bound port=");
                print_u64(port as u64);
                print(" sock=");
                print_u64(rep.data[0] as u64);
                print("\n");
            } else {
                print("[net] udp bind failed (port busy or no free socket)\n");
            }
        }
        b"usend" => {
            // net usend <sock|last> <ip> <port> <msg>   (datagram <= 41 bytes, plaintext, unauthenticated)
            let (sock_b, r2) = split_first(rest);
            let (ip_b, r3) = split_first(r2);
            let (port_b, msg_b) = split_first(r3);
            let (Some(sock), Some(ip), Some(port)) =
                (udp_slot(sock_b, *last_udp), parse_ipv4(ip_b), parse_u16(port_b))
            else {
                print("usage: net usend <sock|last> <ip> <port> <msg>\n");
                return;
            };
            let mut req = IpcMsg::empty();
            req.tag = NET_OP_UDP_SENDTO;
            req.data[0] = sock;
            req.data[1..5].copy_from_slice(&ip);
            req.data[5..7].copy_from_slice(&port.to_be_bytes());
            let mlen = msg_b.len().min(NET_UDP_MAX_PAYLOAD);
            req.data[7..7 + mlen].copy_from_slice(&msg_b[..mlen]);
            req.len = (7 + mlen) as u32;
            let mut rep = IpcMsg::empty();
            if ipc_call(ep, &req, &mut rep) == E_OK && rep.tag == 0 {
                print("[net] udp sent bytes=");
                print_u64(mlen as u64);
                print("\n");
            } else {
                print("[net] udp send failed\n");
            }
        }
        b"urecv" => {
            let (sock_b, ms_b) = split_first(rest);
            let Some(sock) = udp_slot(sock_b, *last_udp) else {
                print("usage: net urecv <sock|last> [timeout_ms]\n");
                return;
            };
            let ms = parse_u16(trim_ascii(ms_b)).unwrap_or(1000);
            let mut req = IpcMsg::empty();
            req.tag = NET_OP_UDP_RECV;
            req.data[0] = sock;
            req.data[1..3].copy_from_slice(&ms.to_le_bytes());
            req.len = 3;
            let mut rep = IpcMsg::empty();
            if ipc_call(ep, &req, &mut rep) == E_OK && rep.tag == 0 && rep.len >= 6 {
                print("[net] udp recv from ");
                print_u64(rep.data[0] as u64);
                print(".");
                print_u64(rep.data[1] as u64);
                print(".");
                print_u64(rep.data[2] as u64);
                print(".");
                print_u64(rep.data[3] as u64);
                print(":");
                print_u64(u16::from_be_bytes([rep.data[4], rep.data[5]]) as u64);
                print(" data=");
                print_bytes(&rep.data[6..rep.len as usize]);
                print("\n");
            } else {
                print("[net] udp recv timeout\n");
            }
        }
        b"nlisten" => net_nlisten(ep, rest),
        b"naccept" => net_naccept(ep, rest),
        b"nconnect" => net_nconnect(ep, rest),
        b"nsend" => net_nsend(ep, rest),
        b"nrecv" => net_nrecv(ep, rest),
        b"nshut" => net_nshut(ep, rest),
        b"nclose" => net_nclose(ep, rest),
        b"nstats" => net_nstats(ep),
        b"uclose" => {
            let Some(sock) = udp_slot(trim_ascii(rest), *last_udp) else {
                print("usage: net uclose <sock|last>\n");
                return;
            };
            let mut req = IpcMsg::empty();
            req.tag = NET_OP_UDP_CLOSE;
            req.data[0] = sock;
            req.len = 1;
            let mut rep = IpcMsg::empty();
            if ipc_call(ep, &req, &mut rep) == E_OK && rep.tag == 0 {
                if *last_udp == Some(sock) { *last_udp = None; }
                print("[net] udp closed\n");
            } else {
                print("[net] udp close failed\n");
            }
        }
        _ => print("usage: net info | ping <ip> | arp | udp <ip> <port> <msg> | http <ip> <port> <path> | cfg <ip> <gw> <mask> | ubind|usend|urecv|uclose (UDP datagrams)\n"),
    }
}

fn net_nlisten(ep: u32, rest: &[u8]) {
    let (kind, port_b) = split_first(rest);
    let Some(port) = parse_u16(trim_ascii(port_b)) else {
        print("usage: net nlisten tcp <port>\n");
        return;
    };
    if kind != b"tcp" {
        print("usage: net nlisten tcp <port>\n");
        return;
    }
    let Ok(h) = net_sock_create(ep, NET_PROTO_TCP) else {
        print("[net] tcp listen create failed\n");
        return;
    };
    if net_sock_bind(ep, h, [0, 0, 0, 0], port).is_err() || net_tcp_listen(ep, h, 1) != E_OK {
        let _ = net_sock_close(ep, h);
        print("[net] tcp listen failed\n");
        return;
    }
    print("[net] listen handle=");
    print_u64(h);
    print(" port=");
    print_u64(port as u64);
    print("\n");
}

fn net_naccept(ep: u32, rest: &[u8]) {
    let (hb, tb) = split_first(rest);
    let (Some(h), Some(tmo)) = (parse_u64(hb), parse_u16(trim_ascii(tb))) else {
        print("usage: net naccept <handle> <timeout_ms>\n");
        return;
    };
    match net_tcp_accept(ep, h, tmo) {
        Ok((ch, ip, port)) => {
            print("[net] accept handle=");
            print_u64(ch);
            print(" peer=");
            print_u64(ip[0] as u64);
            print(".");
            print_u64(ip[1] as u64);
            print(".");
            print_u64(ip[2] as u64);
            print(".");
            print_u64(ip[3] as u64);
            print(":");
            print_u64(port as u64);
            print("\n");
        }
        Err(_) => print("[net] tcp accept failed\n"),
    }
}

fn net_nconnect(ep: u32, rest: &[u8]) {
    let (ip_b, r2) = split_first(rest);
    let (port_b, tmo_b) = split_first(r2);
    let (Some(ip), Some(port), Some(tmo)) = (parse_ipv4(ip_b), parse_u16(port_b), parse_u16(trim_ascii(tmo_b))) else {
        print("usage: net nconnect <ip> <port> <timeout_ms>\n");
        return;
    };
    let Ok(h) = net_sock_create(ep, NET_PROTO_TCP) else {
        print("[net] tcp connect create failed\n");
        return;
    };
    if net_sock_bind(ep, h, [0, 0, 0, 0], 0).is_err() || net_tcp_connect(ep, h, ip, port, tmo) != E_OK {
        let _ = net_sock_close(ep, h);
        print("[net] tcp connect failed\n");
        return;
    }
    print("[net] connected handle=");
    print_u64(h);
    print("\n");
}

fn net_with_msg(ep: u32, h: u64, msg: &[u8], send: bool, tmo: u16) {
    let shm = shm_create(4096);
    if shm <= 0 {
        print("[net] tcp shm failed\n");
        return;
    }
    let cap = shm as u32;
    let va = shm_map(cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
    if va <= 0 {
        let _ = cap_close(cap);
        print("[net] tcp map failed\n");
        return;
    }
    let n = msg.len().min(64);
    if send {
        unsafe { core::ptr::copy_nonoverlapping(msg.as_ptr(), va as *mut u8, n); }
        let _ = shm_unmap(va as usize);
        match net_tcp_send_shm(ep, h, cap, 0, n as u32, tmo) {
            Ok(sent) => {
                print("[net] tcp sent bytes=");
                print_u64(sent as u64);
                print("\n");
            }
            Err(_) => print("[net] tcp send failed\n"),
        }
    } else {
        let _ = shm_unmap(va as usize);
        match net_tcp_recv_shm(ep, h, cap, 0, 64, tmo) {
            Ok(0) => {
                print("[net] tcp recv eof\n");
            }
            Ok(got) => {
                let va2 = shm_map(cap, 0, SHM_MAP_READ);
                print("[net] tcp recv data=");
                if va2 > 0 {
                    let slice = unsafe { core::slice::from_raw_parts(va2 as *const u8, got as usize) };
                    print_bytes(slice);
                    let _ = shm_unmap(va2 as usize);
                }
                print("\n");
            }
            Err(_) => print("[net] tcp recv failed\n"),
        }
    }
    let _ = cap_close(cap);
}

fn net_nsend(ep: u32, rest: &[u8]) {
    let (hb, msg) = split_first(rest);
    let Some(h) = parse_u64(hb) else {
        print("usage: net nsend <handle> <msg>\n");
        return;
    };
    net_with_msg(ep, h, trim_ascii(msg), true, 2000);
}

fn net_nrecv(ep: u32, rest: &[u8]) {
    let (hb, tb) = split_first(rest);
    let (Some(h), Some(tmo)) = (parse_u64(hb), parse_u16(trim_ascii(tb))) else {
        print("usage: net nrecv <handle> <timeout_ms>\n");
        return;
    };
    net_with_msg(ep, h, b"", false, tmo);
}

fn net_nshut(ep: u32, rest: &[u8]) {
    let Some(h) = parse_u64(trim_ascii(rest)) else {
        print("usage: net nshut <handle>\n");
        return;
    };
    if net_tcp_shutdown(ep, h, NET_SHUT_WR) == E_OK {
        print("[net] tcp shut_wr\n");
    } else {
        print("[net] tcp shut failed\n");
    }
}

fn net_nclose(ep: u32, rest: &[u8]) {
    let Some(h) = parse_u64(trim_ascii(rest)) else {
        print("usage: net nclose <handle>\n");
        return;
    };
    if net_sock_close(ep, h) == E_OK {
        print("[net] tcp closed\n");
    } else {
        print("[net] tcp close failed\n");
    }
}

fn net_nstats(ep: u32) {
    match net_daemon_stats(ep) {
        Ok(st) => {
            print("[net] stats socks=");
            print_u64(st.active_sockets as u64);
            print(" waiters=");
            print_u64(st.active_waiters as u64);
            print(" tcp_tx=");
            print_u64(st.tcp_tx_segs as u64);
            print(" tcp_rx=");
            print_u64(st.tcp_rx_segs as u64);
            print(" retrans=");
            print_u64(st.tcp_retrans as u64);
            print(" bad=");
            print_u64(st.bad_packets as u64);
            print("\n");
        }
        Err(_) => print("[net] stats failed\n"),
    }
}

fn print_hex_bytes(bs: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 2];
    for &b in bs {
        out[0] = HEX[(b >> 4) as usize];
        out[1] = HEX[(b & 0x0f) as usize];
        print_bytes(&out);
    }
}

fn cmd_rng() {
    let mut info = RngInfo::empty();
    let irc = rng_info(&mut info);
    print("[rng] info rc=");
    print_i64(irc);
    print(" seeded=");
    print_u64(info.seeded as u64);
    print(" hw_sources=");
    print_u64(info.hw_sources as u64);
    print(" bytes=");
    print_u64(info.bytes_generated);
    print(" reseeds=");
    print_u64(info.reseed_count);
    print(" health_fail=");
    print_u64(info.health_failures);
    print("\n");
    let mut s1 = [0u8; 16];
    let mut s2 = [0u8; 16];
    let r1 = getrandom(&mut s1);
    let r2 = getrandom(&mut s2);
    if r1 == 16 && r2 == 16 {
        let nonzero = s1 != [0u8; 16] && s2 != [0u8; 16];
        let distinct = s1 != s2;
        print("[rng] ok s1=");
        print_hex_bytes(&s1);
        print(" s2=");
        print_hex_bytes(&s2);
        print(" distinct=");
        print_u64(if nonzero && distinct { 1 } else { 0 });
        print("\n");
    } else {
        print("[rng] fail_closed rc=");
        print_i64(if r1 < 0 { r1 } else { r2 });
        print("\n");
    }
}

fn cmd_log(log_ep: Option<u32>, arg: &[u8]) {
    let Some(ep) = log_ep else {
        print("log: veltrix.log service not online\n");
        return;
    };
    let (sub, rest) = split_first(arg);
    match sub {
        b"" | b"dump" => {
            let shm = shm_create(4096);
            if shm <= 0 {
                return;
            }
            let mut req = IpcMsg::empty();
            req.tag = LOG_OP_DUMP_SHM;
            req.cap = shm as u32;
            let mut rep = IpcMsg::empty();
            if ipc_call(ep, &req, &mut rep) == E_OK && rep.tag == 0 && rep.len >= 4 {
                let n = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]) as usize;
                let va = shm_map(shm as u32, 0, SHM_MAP_READ);
                if va > 0 {
                    let s = unsafe { core::slice::from_raw_parts(va as usize as *const u8, n.min(4096)) };
                    print_bytes(s);
                    let _ = shm_unmap(va as usize);
                }
            }
            let _ = cap_close(shm as u32);
        }
        b"stats" => {
            let req = IpcMsg::from_bytes(LOG_OP_STATS, b"");
            let mut rep = IpcMsg::empty();
            if ipc_call(ep, &req, &mut rep) == E_OK && rep.tag == 0 {
                print("[log] ");
                print_bytes(rep.as_bytes());
                print("\n");
            }
        }
        b"write" => {
            if let Ok(s) = core::str::from_utf8(rest) {
                if !s.is_empty() && syslog(ep, LOG_LEVEL_INFO, s) == E_OK {
                    print("[log] recorded\n");
                }
            }
        }
        b"persist" => {
            let req = IpcMsg::from_bytes(LOG_OP_PERSIST, b"");
            let mut rep = IpcMsg::empty();
            if ipc_call(ep, &req, &mut rep) == E_OK && rep.tag == 0 {
                let n = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]);
                print("[log] persisted ");
                print_u64(n as u64);
                print(" bytes -> /data/var/syslog.log\n");
            } else {
                print("[log] persist failed\n");
            }
        }
        _ => print("usage: log dump | stats | write <msg> | persist\n"),
    }
}

// ---- V-Mail interactive commands (LOCAL_SEALED + TREATY_HPKE) ----

static mut SESSION_BOX: [u8; VMAIL_MAX_ID_LEN] = [0; VMAIL_MAX_ID_LEN];
static mut SESSION_LEN: usize = 0;
static mut ENV_BUF: [u8; VMAIL_MAX_ENVELOPE_LEN] = [0; VMAIL_MAX_ENVELOPE_LEN];
static mut SUBJ_BUF: [u8; VMAIL_MAX_SUBJECT_LEN] = [0; VMAIL_MAX_SUBJECT_LEN];
static mut BODY_BUF: [u8; VMAIL_MAX_BODY_LEN] = [0; VMAIL_MAX_BODY_LEN];
static mut HPKE_SK: [u8; 32] = [0; 32];
static mut HPKE_PK: [u8; 32] = [0; 32];
static mut HPKE_READY: bool = false;
const MAX_PEER_KEYS: usize = 8;
static mut PEER_NAME: [[u8; VMAIL_MAX_ID_LEN]; MAX_PEER_KEYS] = [[0; VMAIL_MAX_ID_LEN]; MAX_PEER_KEYS];
static mut PEER_NLEN: [usize; MAX_PEER_KEYS] = [0; MAX_PEER_KEYS];
static mut PEER_PK: [[u8; 32]; MAX_PEER_KEYS] = [[0; 32]; MAX_PEER_KEYS];

fn session_name() -> Option<&'static [u8]> {
    unsafe {
        let n = SESSION_LEN;
        if n == 0 {
            None
        } else {
            let b: &'static [u8; VMAIL_MAX_ID_LEN] = &*addr_of_mut!(SESSION_BOX);
            Some(&b[..n])
        }
    }
}

fn set_session(name: &[u8]) {
    unsafe {
        let b = &mut *addr_of_mut!(SESSION_BOX);
        *b = [0; VMAIL_MAX_ID_LEN];
        b[..name.len()].copy_from_slice(name);
        SESSION_LEN = name.len();
        // Keys are per mailbox session; wipe on identity change.
        *addr_of_mut!(HPKE_SK) = [0; 32];
        *addr_of_mut!(HPKE_PK) = [0; 32];
        HPKE_READY = false;
    }
}

fn clear_session() {
    unsafe {
        *addr_of_mut!(SESSION_BOX) = [0; VMAIL_MAX_ID_LEN];
        SESSION_LEN = 0;
        *addr_of_mut!(HPKE_SK) = [0; 32];
        *addr_of_mut!(HPKE_PK) = [0; 32];
        HPKE_READY = false;
    }
}

fn try_restore_hpke_sk(ep: u32, password: &[u8], mailbox: &[u8]) {
    match vmail_get_sk_wrap(ep) {
        Ok(wrap) => match unwrap_hpke_secret(password, mailbox, &wrap) {
            Ok(sk_raw) => {
                let sk = HpkeSecretKey(sk_raw);
                let pk = NativeHpkeEndpoint::public_from_secret(&sk);
                unsafe {
                    *addr_of_mut!(HPKE_SK) = sk_raw;
                    *addr_of_mut!(HPKE_PK) = pk.0;
                    HPKE_READY = true;
                }
                print("vmail: HPKE sk restored from wrapped store\n");
            }
            Err(_) => {
                print("vmail: wrapped sk present but unwrap failed (wrong password?)\n");
            }
        },
        Err(e) if e == E_NOTFOUND => {}
        Err(e) => print_err("sk-wrap load", e),
    }
}

fn persist_hpke_sk_wrap(ep: u32, password: &[u8], mailbox: &[u8], sk: &[u8; 32]) -> bool {
    let mut nonce = [0u8; 16];
    if vos_hpke_rng(&mut nonce).is_err() {
        print("vmail: ERR no entropy for sk wrap\n");
        return false;
    }
    let wrap = wrap_hpke_secret(password, mailbox, sk, &nonce);
    let rc = vmail_set_sk_wrap(ep, &wrap);
    if rc == E_OK {
        print("vmail: HPKE sk wrapped for login restore\n");
        true
    } else {
        print_err("sk-wrap save", rc);
        false
    }
}

fn prompt_wrap_password(out: &mut [u8]) -> Option<usize> {
    let mut over = false;
    print("wrap password: ");
    let n = read_line(out, false, &mut over);
    if over || n == 0 {
        None
    } else {
        Some(n)
    }
}

fn vos_hpke_rng(out: &mut [u8]) -> Result<(), SdkError> {
    let mut off = 0usize;
    while off < out.len() {
        let take = (out.len() - off).min(256);
        let rc = getrandom(&mut out[off..off + take]);
        if rc != take as i64 {
            return Err(SdkError::EntropyUnavailable);
        }
        off += take;
    }
    Ok(())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_hex32(s: &[u8]) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(s[i * 2])?;
        let lo = hex_nibble(s[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn print_hex32(b: &[u8; 32]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 64];
    for i in 0..32 {
        out[i * 2] = HEX[(b[i] >> 4) as usize];
        out[i * 2 + 1] = HEX[(b[i] & 0xf) as usize];
    }
    print_bytes(&out);
}

fn peer_store(name: &[u8], pk: &[u8; 32]) -> bool {
    unsafe {
        for i in 0..MAX_PEER_KEYS {
            if PEER_NLEN[i] == name.len() && &PEER_NAME[i][..name.len()] == name {
                PEER_PK[i] = *pk;
                return true;
            }
        }
        for i in 0..MAX_PEER_KEYS {
            if PEER_NLEN[i] == 0 {
                PEER_NAME[i] = [0; VMAIL_MAX_ID_LEN];
                PEER_NAME[i][..name.len()].copy_from_slice(name);
                PEER_NLEN[i] = name.len();
                PEER_PK[i] = *pk;
                return true;
            }
        }
    }
    false
}

fn peer_lookup(name: &[u8]) -> Option<[u8; 32]> {
    unsafe {
        for i in 0..MAX_PEER_KEYS {
            if PEER_NLEN[i] == name.len() && &PEER_NAME[i][..name.len()] == name {
                return Some(PEER_PK[i]);
            }
        }
    }
    None
}

fn resolve_recipient_pk(ep: u32, name: &[u8]) -> Option<[u8; 32]> {
    if let Some(pk) = peer_lookup(name) {
        return Some(pk);
    }
    let s = core::str::from_utf8(name).ok()?;
    vmail_get_hpke_pk(ep, s).ok()
}

fn parse_u32(s: &[u8]) -> Option<u32> {
    if s.is_empty() || s.len() > 10 {
        return None;
    }
    let mut v: u64 = 0;
    for &c in s {
        if c < b'0' || c > b'9' {
            return None;
        }
        v = v * 10 + (c - b'0') as u64;
    }
    if v > u32::MAX as u64 {
        None
    } else {
        Some(v as u32)
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > hay.len() {
        return false;
    }
    for i in 0..=(hay.len() - needle.len()) {
        if &hay[i..i + needle.len()] == needle {
            return true;
        }
    }
    false
}

/// Resolve `<id>` or the keyword `last` (highest message id in the logged-in inbox).
fn resolve_id(ep: u32, arg: &[u8]) -> Option<u32> {
    let (tok, _) = split_first(arg);
    if tok == b"last" {
        let mut idx = 0u32;
        let mut best: Option<u32> = None;
        while let Ok((mid, _ts, _clen, _mode, _s)) = vmail_list(ep, idx) {
            best = Some(best.map_or(mid, |b| b.max(mid)));
            idx += 1;
        }
        if best.is_none() {
            print("vmail: (no messages)\n");
        }
        return best;
    }
    let v = parse_u32(tok);
    if v.is_none() {
        print("vmail: expected a message id or 'last'\n");
    }
    v
}

fn print_err(what: &str, e: i64) {
    print("vmail: ");
    print(what);
    print(" failed: ");
    match e {
        E_PERM => print("permission denied / not logged in"),
        E_NOTFOUND => print("not found"),
        E_EXISTS => print("already exists"),
        E_NOSPC => print("no space (table full)"),
        E_INVAL => print("invalid argument"),
        E_NOSYS => print("not implemented"),
        _ => {
            print("err=");
            print_i64(e);
        }
    }
    print("\n");
}

/// Read a hidden secret into `buf`; returns length, or None on policy violation.
fn prompt_secret(label: &str, buf: &mut [u8; MAX_SECRET_LEN], confirm: bool) -> Option<usize> {
    let mut over = false;
    print(label);
    let n = read_line(&mut buf[..], false, &mut over);
    if over || n < MIN_SECRET_LEN {
        print("vmail: secret must be 8-96 printable characters\n");
        return None;
    }
    if confirm {
        let mut again = [0u8; MAX_SECRET_LEN];
        print("confirm: ");
        let m = read_line(&mut again[..], false, &mut over);
        let same = m == n && !over && &again[..m] == &buf[..n];
        wipe(&mut again);
        if !same {
            print("vmail: secrets do not match\n");
            return None;
        }
    }
    Some(n)
}

fn vmail_cmd_register(ep: u32, arg: &[u8]) {
    let (boxname, _) = split_first(arg);
    if !valid_mailbox_id(boxname) {
        print("usage: vmail register <mailbox>   (1-24 chars: a-z 0-9 . _ -)\n");
        return;
    }
    let mut pw = [0u8; MAX_SECRET_LEN];
    let Some(n) = prompt_secret("new password: ", &mut pw, true) else {
        wipe(&mut pw);
        return;
    };
    let mut secret = derive_account_secret(&pw[..n], boxname, VMAIL_KDF_ROUNDS);
    wipe(&mut pw);
    let verifier = derive_auth_verifier(&secret);
    wipe(&mut secret);
    let name = core::str::from_utf8(boxname).unwrap_or("");
    let rc = vmail_register_box(ep, name, &verifier);
    if rc == E_OK {
        print("vmail: mailbox registered: ");
        print(name);
        print(" (use 'vmail login ");
        print(name);
        print("')\n");
    } else {
        print_err("register", rc);
    }
}

fn vmail_cmd_login(ep: u32, arg: &[u8]) {
    let (boxname, _) = split_first(arg);
    if !valid_mailbox_id(boxname) {
        print("usage: vmail login <mailbox>\n");
        return;
    }
    let mut pw = [0u8; MAX_SECRET_LEN];
    let mut over = false;
    print("password: ");
    let n = read_line(&mut pw[..], false, &mut over);
    if over || n == 0 {
        wipe(&mut pw);
        print("vmail: login failed\n");
        return;
    }
    let mut secret = derive_account_secret(&pw[..n], boxname, VMAIL_KDF_ROUNDS);
    let name = core::str::from_utf8(boxname).unwrap_or("");
    let rc = vmail_auth_box(ep, name, &secret);
    wipe(&mut secret);
    if rc == E_OK {
        set_session(boxname);
        print("vmail: logged in as ");
        print(name);
        print("\n");
        try_restore_hpke_sk(ep, &pw[..n], boxname);
        wipe(&mut pw);
    } else {
        wipe(&mut pw);
        clear_session();
        print("vmail: login failed (bad mailbox or password)\n");
    }
}

fn vmail_cmd_logout(ep: u32) {
    let rc = vmail_logout(ep);
    clear_session();
    if rc == E_OK {
        print("vmail: logged out\n");
    } else {
        print_err("logout", rc);
    }
}

fn vmail_cmd_keygen(ep: u32) {
    let Some(boxname) = session_name() else {
        print("vmail: login first\n");
        return;
    };
    match NativeHpkeEndpoint::generate_keypair(vos_hpke_rng) {
        Ok((sk, pk)) => {
            unsafe {
                *addr_of_mut!(HPKE_SK) = sk.0;
                *addr_of_mut!(HPKE_PK) = pk.0;
                HPKE_READY = true;
            }
            let rc = vmail_set_hpke_pk(ep, &pk.0);
            if rc == E_OK {
                print("vmail: HPKE keypair ready; pubkey=");
                print_hex32(&pk.0);
                print(" (published)\n");
                let mut pw = [0u8; MAX_SECRET_LEN];
                if let Some(n) = prompt_wrap_password(&mut pw) {
                    let _ = persist_hpke_sk_wrap(ep, &pw[..n], boxname, &sk.0);
                    wipe(&mut pw);
                } else {
                    wipe(&mut pw);
                    print("vmail: sk wrap skipped (re-login will not restore sk)\n");
                }
            } else {
                print_err("keygen publish", rc);
            }
        }
        Err(SdkError::EntropyUnavailable) => {
            print("vmail: ERR no trusted entropy (CSPRNG offline)\n");
        }
        Err(_) => print("vmail: keygen failed\n"),
    }
}

fn vmail_cmd_pubkey(ep: u32, arg: &[u8]) {
    let (who, _) = split_first(arg);
    if who.is_empty() {
        unsafe {
            if !HPKE_READY {
                print("vmail: no local HPKE key (run 'vmail keygen')\n");
                return;
            }
            print("vmail: pubkey=");
            print_hex32(&*addr_of_mut!(HPKE_PK));
            print("\n");
        }
        return;
    }
    if !valid_mailbox_id(who) {
        print("usage: vmail pubkey [mailbox]\n");
        return;
    }
    let name = core::str::from_utf8(who).unwrap_or("");
    match vmail_get_hpke_pk(ep, name) {
        Ok(pk) => {
            print("vmail: ");
            print(name);
            print(" pubkey=");
            print_hex32(&pk);
            print("\n");
        }
        Err(e) => print_err("pubkey", e),
    }
}

fn vmail_cmd_export_sk() {
    unsafe {
        if !HPKE_READY {
            print("vmail: no local HPKE key\n");
            return;
        }
        print("vmail: sk=");
        print_hex32(&*addr_of_mut!(HPKE_SK));
        print(" (lab export only; wipe after transfer)\n");
    }
}

fn vmail_cmd_import_sk(ep: u32, arg: &[u8]) {
    let Some(boxname) = session_name() else {
        print("vmail: login first\n");
        return;
    };
    let (hex, _) = split_first(arg);
    let Some(sk_raw) = parse_hex32(hex) else {
        print("usage: vmail import-sk <64-hex-sk>\n");
        return;
    };
    let sk = HpkeSecretKey(sk_raw);
    let pk = NativeHpkeEndpoint::public_from_secret(&sk);
    unsafe {
        *addr_of_mut!(HPKE_SK) = sk_raw;
        *addr_of_mut!(HPKE_PK) = pk.0;
        HPKE_READY = true;
    }
    let rc = vmail_set_hpke_pk(ep, &pk.0);
    if rc == E_OK {
        print("vmail: imported HPKE sk; pubkey=");
        print_hex32(&pk.0);
        print("\n");
        let mut pw = [0u8; MAX_SECRET_LEN];
        if let Some(n) = prompt_wrap_password(&mut pw) {
            let _ = persist_hpke_sk_wrap(ep, &pw[..n], boxname, &sk_raw);
            wipe(&mut pw);
        } else {
            wipe(&mut pw);
            print("vmail: sk wrap skipped\n");
        }
    } else {
        print_err("import-sk publish", rc);
    }
}

fn vmail_cmd_peer_key(arg: &[u8]) {
    let (name, rest) = split_first(arg);
    let (hex, _) = split_first(rest);
    if !valid_mailbox_id(name) {
        print("usage: vmail peer-key <mailbox> <64-hex-pk>\n");
        return;
    }
    let Some(pk) = parse_hex32(hex) else {
        print("usage: vmail peer-key <mailbox> <64-hex-pk>\n");
        return;
    };
    if !peer_store(name, &pk) {
        print("vmail: peer-key table full (max 8)\n");
        return;
    }
    print("vmail: trusted peer ");
    print_bytes(name);
    print(" pk=");
    print_hex32(&pk);
    print("\n");
}

fn read_body_into(body: &mut [u8]) -> Option<usize> {
    print("body (end with a line containing only '.', max 2048 bytes):\n");
    let mut blen = 0usize;
    let mut too_long = false;
    loop {
        let mut line = [0u8; MAX_LINE];
        let mut over = false;
        let n = read_line(&mut line[..], true, &mut over);
        if n == 1 && line[0] == b'.' {
            break;
        }
        if over || blen + n + 1 > VMAIL_MAX_BODY_LEN {
            too_long = true;
            continue;
        }
        body[blen..blen + n].copy_from_slice(&line[..n]);
        blen += n;
        body[blen] = b'\n';
        blen += 1;
    }
    if too_long {
        wipe(body);
        print("vmail: body too long or line too long; nothing sent\n");
        None
    } else {
        Some(blen)
    }
}

fn vmail_cmd_send_hpke(ep: u32, arg: &[u8], tls: bool) {
    let Some(me) = session_name() else {
        print("vmail: login first\n");
        return;
    };
    unsafe {
        if !HPKE_READY {
            print("vmail: run 'vmail keygen' first (sender identity key optional; recipient pk required)\n");
            // Sender sk not required for Base HPKE seal; only recipient pk. Continue.
        }
    }
    let (to, rest) = split_first(arg);
    if !valid_mailbox_id(to) {
        if tls {
            print("usage: vmail send-hpke-tls <to> <ip>[:port] <sni> <subject>\n");
        } else {
            print("usage: vmail send-hpke <to> <subject>\n");
        }
        return;
    }
    let (peer_ip, peer_port, sni_str, subject) = if tls {
        let (ipport, rest2) = split_first(rest);
        let (sni, subject) = split_first(rest2);
        let Some((ip_s, port)) = parse_ip_opt_port(ipport, VMAIL_PEER_DEFAULT_PORT) else {
            print("usage: vmail send-hpke-tls <to> <ip>[:port] <sni> <subject>\n");
            return;
        };
        if sni.is_empty()
            || !valid_sni(sni)
            || subject.is_empty()
            || subject.len() > VMAIL_MAX_SUBJECT_LEN
        {
            print("usage: vmail send-hpke-tls <to> <ip>[:port] <sni> <subject>\n");
            return;
        }
        let sni_str = core::str::from_utf8(sni).unwrap_or("");
        (ip_s, port, sni_str, subject)
    } else {
        let (subject, _) = split_first(rest);
        if subject.is_empty() || subject.len() > VMAIL_MAX_SUBJECT_LEN {
            print("usage: vmail send-hpke <to> <subject>\n");
            return;
        }
        ([0u8; 4], 0u16, "", subject)
    };

    let Some(pk_raw) = resolve_recipient_pk(ep, to) else {
        print("vmail: recipient HPKE pubkey unknown (use 'vmail peer-key' or publish on same host)\n");
        return;
    };
    let body = unsafe { &mut *addr_of_mut!(BODY_BUF) };
    let Some(blen) = read_body_into(body) else {
        return;
    };
    let flags = if tls {
        VMAIL_FLAG_SEALED | VMAIL_FLAG_TLS_PEER
    } else {
        VMAIL_FLAG_SEALED | VMAIL_FLAG_OFFLINE_LOCAL
    };
    let env = unsafe { &mut *addr_of_mut!(ENV_BUF) };
    let recip_pk = HpkePublicKey32(pk_raw);
    let res = NativeHpkeEndpoint::seal_vmail_envelope(
        vos_hpke_rng,
        &recip_pk,
        me,
        to,
        subject,
        &body[..blen],
        flags,
        &mut env[..],
    );
    wipe(&mut body[..]);
    let total = match res {
        Ok(t) => t,
        Err(SdkError::EntropyUnavailable) => {
            print("vmail: ERR no trusted entropy (CSPRNG offline)\n");
            return;
        }
        Err(_) => {
            print("vmail: HPKE seal failed\n");
            return;
        }
    };
    if tls {
        let rc = vmail_peer_send_envelope(ep, peer_ip, peer_port, sni_str, &env[..total]);
        wipe(&mut env[..total]);
        match rc {
            Ok(jid) => {
                print("vmail: queued job=");
                print_u64(jid as u64);
                print(" (TLS_PEER+TREATY_HPKE 1:1; not MLS)\n");
            }
            Err(e) => print_err("send-hpke-tls", e),
        }
    } else {
        let rc = vmail_send_envelope(ep, &env[..total]);
        wipe(&mut env[..total]);
        match rc {
            Ok(mid) => {
                print("vmail: sent id=");
                print_u64(mid as u64);
                print(" (TREATY_HPKE 1:1, same-machine; not MLS)\n");
            }
            Err(e) => print_err("send-hpke", e),
        }
    }
}

fn vmail_cmd_send(ep: u32, arg: &[u8]) {
    let Some(me) = session_name() else {
        print("vmail: login first ('vmail login <mailbox>')\n");
        return;
    };
    let (to, subject) = split_first(arg);
    if !valid_mailbox_id(to) || subject.is_empty() || subject.len() > VMAIL_MAX_SUBJECT_LEN {
        print("usage: vmail send <to> <subject (1-64 chars)>\n");
        return;
    }
    let body = unsafe { &mut *addr_of_mut!(BODY_BUF) };
    print("body (end with a line containing only '.', max 2048 bytes):\n");
    let mut blen = 0usize;
    let mut too_long = false;
    loop {
        let mut line = [0u8; MAX_LINE];
        let mut over = false;
        let n = read_line(&mut line[..], true, &mut over);
        if n == 1 && line[0] == b'.' {
            break;
        }
        if over || blen + n + 1 > VMAIL_MAX_BODY_LEN {
            too_long = true;
            continue;
        }
        body[blen..blen + n].copy_from_slice(&line[..n]);
        blen += n;
        body[blen] = b'\n';
        blen += 1;
    }
    if too_long {
        wipe(&mut body[..]);
        print("vmail: body too long or line over 128 chars; nothing sent\n");
        return;
    }
    let mut pass = [0u8; MAX_SECRET_LEN];
    let Some(pn) = prompt_secret("shared passphrase (told to recipient out-of-band): ", &mut pass, true) else {
        wipe(&mut pass);
        wipe(&mut body[..]);
        return;
    };
    let mut key = derive_seal_key(&pass[..pn], me, to, VMAIL_KDF_ROUNDS);
    wipe(&mut pass);
    let mut nonce = [0u8; 16];
    if getrandom(&mut nonce) != 16 {
        wipe(&mut key);
        wipe(&mut body[..]);
        print("vmail: ERR no trusted entropy (CSPRNG offline)\n");
        return;
    }
    let env = unsafe { &mut *addr_of_mut!(ENV_BUF) };
    let res = seal_local_envelope(&key, &nonce, me, to, subject, &body[..blen], &mut env[..]);
    wipe(&mut nonce);
    wipe(&mut key);
    wipe(&mut body[..]);
    let total = match res {
        Ok(t) => t,
        Err(e) => {
            print_err("seal", e);
            return;
        }
    };
    let rc = vmail_send_envelope(ep, &env[..total]);
    wipe(&mut env[..total]);
    match rc {
        Ok(id) => {
            print("vmail: sent id=");
            print_u64(id as u64);
            print(" to ");
            print_bytes(to);
            print(" (LOCAL_SEALED, same-machine delivery only; not sent over any network)\n");
        }
        Err(e) => print_err("send", e),
    }
}

fn parse_ip_opt_port(s: &[u8], default_port: u16) -> Option<([u8; 4], u16)> {
    if let Some(pos) = s.iter().position(|&b| b == b':') {
        let ip = parse_ipv4(&s[..pos])?;
        let port = parse_u16(&s[pos + 1..])?;
        if port == 0 {
            return None;
        }
        Some((ip, port))
    } else {
        Some((parse_ipv4(s)?, default_port))
    }
}

fn print_ip4(ip: [u8; 4]) {
    print_u64(ip[0] as u64);
    print(".");
    print_u64(ip[1] as u64);
    print(".");
    print_u64(ip[2] as u64);
    print(".");
    print_u64(ip[3] as u64);
}

fn vmail_cmd_send_tls(ep: u32, arg: &[u8]) {
    let Some(me) = session_name() else {
        print("vmail: login first ('vmail login <mailbox>')\n");
        return;
    };
    let (to, rest1) = split_first(arg);
    let (host, rest2) = split_first(rest1);
    let (sni, subject) = split_first(rest2);
    let Some((peer_ip, peer_port)) = parse_ip_opt_port(host, VMAIL_PEER_DEFAULT_PORT) else {
        print("usage: vmail send-tls <to> <ip>[:port] <sni> <subject (1-64 chars)>\n");
        return;
    };
    if !valid_mailbox_id(to)
        || !valid_sni(sni)
        || subject.is_empty()
        || subject.len() > VMAIL_MAX_SUBJECT_LEN
    {
        print("usage: vmail send-tls <to> <ip>[:port] <sni> <subject (1-64 chars)>\n");
        return;
    }
    let body = unsafe { &mut *addr_of_mut!(BODY_BUF) };
    print("body (end with a line containing only '.', max 2048 bytes):\n");
    let mut blen = 0usize;
    let mut too_long = false;
    loop {
        let mut line = [0u8; MAX_LINE];
        let mut over = false;
        let n = read_line(&mut line[..], true, &mut over);
        if n == 1 && line[0] == b'.' {
            break;
        }
        if over || blen + n + 1 > VMAIL_MAX_BODY_LEN {
            too_long = true;
            continue;
        }
        body[blen..blen + n].copy_from_slice(&line[..n]);
        blen += n;
        body[blen] = b'\n';
        blen += 1;
    }
    if too_long {
        wipe(&mut body[..]);
        print("vmail: body too long or line over 128 chars; nothing sent\n");
        return;
    }
    let mut pass = [0u8; MAX_SECRET_LEN];
    let Some(pn) = prompt_secret("shared passphrase (told to recipient out-of-band): ", &mut pass, true) else {
        wipe(&mut pass);
        wipe(&mut body[..]);
        return;
    };
    let mut key = derive_seal_key(&pass[..pn], me, to, VMAIL_KDF_ROUNDS);
    wipe(&mut pass);
    let mut nonce = [0u8; 16];
    if getrandom(&mut nonce) != 16 {
        wipe(&mut key);
        wipe(&mut body[..]);
        print("vmail: ERR no trusted entropy (CSPRNG offline)\n");
        return;
    }
    let env = unsafe { &mut *addr_of_mut!(ENV_BUF) };
    let res = seal_local_envelope_with_flags(
        &key,
        &nonce,
        me,
        to,
        subject,
        &body[..blen],
        VMAIL_FLAG_SEALED | VMAIL_FLAG_TLS_PEER,
        &mut env[..],
    );
    wipe(&mut nonce);
    wipe(&mut key);
    wipe(&mut body[..]);
    let total = match res {
        Ok(t) => t,
        Err(e) => {
            print_err("seal", e);
            return;
        }
    };
    let sni_str = core::str::from_utf8(sni).unwrap_or("");
    let rc = vmail_peer_send_envelope(ep, peer_ip, peer_port, sni_str, &env[..total]);
    wipe(&mut env[..total]);
    match rc {
        Ok(job_id) => {
            print("vmail: queued job=");
            print_u64(job_id as u64);
            print(" to ");
            print_bytes(to);
            print("@");
            print_ip4(peer_ip);
            print(":");
            print_u64(peer_port as u64);
            print(" sni=");
            print_bytes(sni);
            print(" (TLS_PEER+LOCAL_SEALED; not HPKE/MLS)\n");
        }
        Err(e) => print_err("send-tls", e),
    }
}

fn vmail_cmd_outbox(ep: u32) {
    match vmail_peer_outbox_stat(ep) {
        Ok(st) => {
            print("vmail: outbox pending=");
            print_u64(st.pending as u64);
            print(" delivered=");
            print_u64(st.delivered as u64);
            print(" failed_perm=");
            print_u64(st.failed_perm as u64);
            print(" tls_online=");
            print_u64(st.tls_online as u64);
            print(" tls_rejects=");
            print_u64(st.tls_rejects as u64);
            print(" tx_bytes=");
            print_u64(st.tx_bytes as u64);
            print(" rx_bytes=");
            print_u64(st.rx_bytes as u64);
            print("\n");
        }
        Err(e) => {
            print_err("outbox", e);
            return;
        }
    }
    if session_name().is_some() {
        let mut idx = 0u32;
        while let Ok((jid, att, ip, port, slen, sni)) = vmail_peer_outbox_list(ep, idx) {
            print("  job=");
            print_u64(jid as u64);
            print(" attempts=");
            print_u64(att as u64);
            print(" dst=");
            print_ip4(ip);
            print(":");
            print_u64(port as u64);
            print(" sni=");
            print_bytes(&sni[..slen]);
            print("\n");
            idx += 1;
        }
    }
    let net_cap = svc_lookup("veltrix.vmail.net");
    if net_cap > 0 {
        if let Ok(nst) = vmail_net_daemon_status(net_cap as u32) {
            print("vmail-net: tls13=");
            print_u64(nst.tls_ready as u64);
            print(" port=");
            print_u64(nst.listen_port as u64);
            print(" tx_ok=");
            print_u64(nst.tx_ok as u64);
            print(" rx_ok=");
            print_u64(nst.rx_ok as u64);
            print(" tls_rejects=");
            print_u64(nst.tls_rejects as u64);
            print(" heap_live=");
            print_u64(nst.heap_live as u64);
            print(" heap_peak=");
            print_u64(nst.heap_peak as u64);
            print("\n");
        }
        let _ = cap_close(net_cap as u32);
    }
}

fn vmail_sec_label(mode: u32, flags: u32) -> &'static str {
    if mode == VMAIL_MODE_TREATY_HPKE_MLS {
        "HPKE E2EE"
    } else if mode == VMAIL_MODE_SMTP_TRANSPORT {
        "SMTP(E_NOSYS)"
    } else if (flags & VMAIL_FLAG_TLS_PEER) != 0 {
        "TLS"
    } else {
        "LOCAL"
    }
}

fn vmail_cmd_list(ep: u32, only_from: Option<&[u8]>) {
    let mut idx = 0u32;
    let mut shown = 0u32;
    loop {
        match vmail_list_ex(ep, idx) {
            Ok((mid, ts, clen, mode, flags, sender)) => {
                idx += 1;
                let sid = id_slice(&sender);
                if let Some(f) = only_from {
                    if sid != f {
                        continue;
                    }
                }
                if shown == 0 {
                    print("ID     SECURITY    FROM                      T_MS        SEALED_BYTES\n");
                }
                print_u64(mid as u64);
                print("      ");
                let sl = vmail_sec_label(mode, flags);
                print(sl);
                for _ in sl.len()..12 {
                    print(" ");
                }
                print_bytes(sid);
                print("   ");
                print_u64(ts);
                print("   ");
                print_u64(clen as u64);
                print("\n");
                shown += 1;
            }
            Err(E_NOTFOUND) => break,
            Err(e) => {
                print_err("list", e);
                return;
            }
        }
    }
    if shown == 0 {
        print("(no messages)\n");
    }
}

/// Fetch envelope `id` into ENV_BUF and parse its plaintext header.
fn fetch_header(ep: u32, id: u32) -> Result<(usize, VmailEnvelopeHeader), i64> {
    let env = unsafe { &mut *addr_of_mut!(ENV_BUF) };
    let got = vmail_read_envelope(ep, id, &mut env[..])?;
    if got < VmailEnvelopeHeader::SIZE {
        return Err(E_IO);
    }
    let mut hdr = VmailEnvelopeHeader::empty();
    unsafe {
        core::ptr::copy_nonoverlapping(
            env.as_ptr(),
            (&mut hdr as *mut VmailEnvelopeHeader) as *mut u8,
            VmailEnvelopeHeader::SIZE,
        );
    }
    Ok((got, hdr))
}

fn vmail_print_opened(h: &VmailEnvelopeHeader, subj: &[u8], body: &[u8]) {
    print("Security: ");
    print(vmail_sec_label(h.security_mode, h.flags));
    print("\nFrom: ");
    print_bytes(id_slice(&h.sender));
    print("\nTo: ");
    print_bytes(id_slice(&h.recipient));
    print("\nSubject: ");
    print_safe(subj);
    print("\n\n");
    print_safe(body);
    if body.is_empty() || body[body.len() - 1] != b'\n' {
        print("\n");
    }
}

fn vmail_cmd_read(ep: u32, arg: &[u8]) {
    let Some(id) = resolve_id(ep, arg) else {
        return;
    };
    let (got, hdr) = match fetch_header(ep, id) {
        Ok(v) => v,
        Err(e) => {
            print_err("read", e);
            return;
        }
    };
    let env = unsafe { &mut *addr_of_mut!(ENV_BUF) };
    let subj = unsafe { &mut *addr_of_mut!(SUBJ_BUF) };
    let body = unsafe { &mut *addr_of_mut!(BODY_BUF) };

    if hdr.security_mode == VMAIL_MODE_TREATY_HPKE_MLS {
        let ready = unsafe { HPKE_READY };
        if !ready {
            wipe(&mut env[..got]);
            print("vmail: TREATY_HPKE message needs local sk (keygen or import-sk)\n");
            return;
        }
        let sk = HpkeSecretKey(unsafe { *addr_of_mut!(HPKE_SK) });
        let res = NativeHpkeEndpoint::open_vmail_envelope(&sk, &env[..got], &mut subj[..], &mut body[..]);
        wipe(&mut env[..got]);
        match res {
            Ok((h, sl, bl)) => vmail_print_opened(&h, &subj[..sl], &body[..bl]),
            Err(_) => print("vmail: cannot open: wrong HPKE key or message was tampered with\n"),
        }
        wipe(&mut subj[..]);
        wipe(&mut body[..]);
        return;
    }

    let mut pass = [0u8; MAX_SECRET_LEN];
    let mut over = false;
    print("shared passphrase: ");
    let pn = read_line(&mut pass[..], false, &mut over);
    if over || pn == 0 {
        wipe(&mut pass);
        wipe(&mut env[..got]);
        print("vmail: no passphrase given\n");
        return;
    }
    let mut key = derive_seal_key(&pass[..pn], id_slice(&hdr.sender), id_slice(&hdr.recipient), VMAIL_KDF_ROUNDS);
    wipe(&mut pass);
    let res = open_local_envelope(&key, &env[..got], &mut subj[..], &mut body[..]);
    wipe(&mut env[..got]);
    wipe(&mut key);
    match res {
        Ok((h, sl, bl)) => vmail_print_opened(&h, &subj[..sl], &body[..bl]),
        Err(_) => print("vmail: cannot open: wrong passphrase or message was tampered with\n"),
    }
    wipe(&mut subj[..]);
    wipe(&mut body[..]);
}

fn vmail_cmd_rm(ep: u32, arg: &[u8]) {
    let Some(id) = resolve_id(ep, arg) else {
        return;
    };
    let rc = vmail_delete(ep, id);
    if rc == E_OK {
        print("vmail: deleted id=");
        print_u64(id as u64);
        print("\n");
    } else {
        print_err("delete", rc);
    }
}

fn vmail_cmd_search(ep: u32, arg: &[u8]) {
    let q = trim_ascii(arg);
    if q.is_empty() || q.len() > VMAIL_MAX_SUBJECT_LEN {
        print("usage: vmail search from:<mailbox> | vmail search <text>\n");
        return;
    }
    if q.len() > 5 && &q[..5] == b"from:" {
        vmail_cmd_list(ep, Some(&q[5..]));
        return;
    }
    let mut pass = [0u8; MAX_SECRET_LEN];
    let mut over = false;
    print("shared passphrase (text search decrypts each message locally): ");
    let pn = read_line(&mut pass[..], false, &mut over);
    if over || pn == 0 {
        wipe(&mut pass);
        print("vmail: no passphrase given\n");
        return;
    }
    let mut idx = 0u32;
    let mut hits = 0u32;
    let mut unreadable = 0u32;
    print("ID     FROM        SUBJECT\n");
    loop {
        let (mid, sender) = match vmail_list(ep, idx) {
            Ok((mid, _ts, _clen, _mode, sender)) => (mid, sender),
            Err(E_NOTFOUND) => break,
            Err(e) => {
                wipe(&mut pass);
                print_err("search", e);
                return;
            }
        };
        idx += 1;
        let Ok((got, hdr)) = fetch_header(ep, mid) else {
            unreadable += 1;
            continue;
        };
        let mut key = derive_seal_key(&pass[..pn], id_slice(&hdr.sender), id_slice(&hdr.recipient), VMAIL_KDF_ROUNDS);
        let env = unsafe { &mut *addr_of_mut!(ENV_BUF) };
        let subj = unsafe { &mut *addr_of_mut!(SUBJ_BUF) };
        let body = unsafe { &mut *addr_of_mut!(BODY_BUF) };
        let res = open_local_envelope(&key, &env[..got], &mut subj[..], &mut body[..]);
        wipe(&mut env[..got]);
        wipe(&mut key);
        match res {
            Ok((_h, sl, bl)) => {
                if contains(&subj[..sl], q) || contains(&body[..bl], q) {
                    print_u64(mid as u64);
                    print("      ");
                    print_bytes(id_slice(&sender));
                    print("   ");
                    print_safe(&subj[..sl]);
                    print("\n");
                    hits += 1;
                }
            }
            Err(_) => unreadable += 1,
        }
        wipe(&mut subj[..]);
        wipe(&mut body[..]);
    }
    wipe(&mut pass);
    print_u64(hits as u64);
    print(" match(es); ");
    print_u64(unreadable as u64);
    print(" message(s) not readable with this passphrase (case-sensitive search)\n");
}

fn vmail_cmd_status(ep: u32) {
    match vmail_status(ep) {
        Ok(st) => {
            print("vmail: mode=");
            match st.security_mode {
                VMAIL_MODE_LOCAL_SEALED => print("LOCAL_SEALED"),
                VMAIL_MODE_TREATY_HPKE_MLS => print("TREATY_HPKE_MLS"),
                VMAIL_MODE_SMTP_TRANSPORT => print("SMTP_TRANSPORT(reserved)"),
                _ => print("UNKNOWN"),
            }
            print(" boxes=");
            print_u64(st.box_count as u64);
            print(" msgs=");
            print_u64(st.msg_count as u64);
            print(" next_id=");
            print_u64(st.next_msg_id as u64);
            print(" storage_ok=");
            print_u64(st.storage_ok as u64);
            print(" net_online=");
            print_u64(st.network_online as u64);
            print(" pid=");
            print_u64(st.owner_pid as u64);
            print("\n");
        }
        Err(e) => print_err("status", e),
    }
    let fcap = svc_lookup(FED_SVC_NAME);
    if fcap > 0 {
        if let Ok(fst) = fed_status(fcap as u32) {
            print("vmail: security=[LOCAL:READY, TLS:READY, HPKE E2EE:READY, MLS E2EE:UNAVAILABLE(E_NOSYS)] fed_online=");
            print_u64(fst.online as u64);
            print(" fed_bound=");
            print_u64(fst.bound as u64);
            print(" fed_auth=");
            print_u64(fst.auth_ok as u64);
            print(" fed_mls=UNAVAILABLE(E_NOSYS)\n");
        }
        let _ = cap_close(fcap as u32);
    } else {
        print("vmail: security=[LOCAL:READY, TLS:READY, HPKE E2EE:READY, MLS E2EE:UNAVAILABLE(E_NOSYS)] fed_online=0\n");
    }
}

fn vmail_cmd_send_mls() {
    print("vmail: MLS E2EE is UNAVAILABLE (err=E_NOSYS; OpenMLS/group MLS requires std+RTC+atomic tree; use HPKE E2EE)\n");
    let fcap = svc_lookup(FED_SVC_NAME);
    if fcap > 0 {
        let fed_ep = fcap as u32;
        if fed_claim_admin(fed_ep) == E_OK {
            let mut resp = [0u8; 64];
            let rc = fed_call_shm(fed_ep, FED_OP_SEND_HPKE, b"MLS|probe|mls|probe", &mut resp);
            if let Err(e) = rc {
                print("vmail: svc_federation MLS probe returned err=");
                print_i64(e);
                print("\n");
            }
        }
        let _ = cap_close(fed_ep);
    }
}

fn parse_fed_caps(s: &[u8]) -> Option<u32> {
    if s.starts_with(b"0x") || s.starts_with(b"0X") {
        let mut v: u32 = 0;
        let hex = &s[2..];
        if hex.is_empty() {
            return None;
        }
        for &b in hex {
            let d = match b {
                b'0'..=b'9' => (b - b'0') as u32,
                b'a'..=b'f' => (b - b'a' + 10) as u32,
                b'A'..=b'F' => (b - b'A' + 10) as u32,
                _ => return None,
            };
            v = (v << 4) | d;
        }
        return Some(v);
    }
    if let Some(v) = parse_u32(s) {
        return Some(v);
    }
    let st = core::str::from_utf8(s).ok()?;
    let mut mask = 0u32;
    for part in st.split(|c| c == '+' || c == ',' || c == '|') {
        match part {
            "status" => mask |= FED_CAP_STATUS,
            "send" => mask |= FED_CAP_SEND,
            "recv" => mask |= FED_CAP_RECV,
            "dir" => mask |= FED_CAP_DIR,
            "admin" => mask |= FED_CAP_ADMIN,
            "domaincreate" => mask |= FED_CAP_DOMAIN_CREATE,
            "all" => mask |= FED_CAP_ALL,
            _ => return None,
        }
    }
    if mask == 0 { None } else { Some(mask) }
}

fn vmail_fed_help() {
    print("V-Mail Native Federation (via system service veltrix.federation):\n");
    print("  vmail fed status                               live svc_federation state\n");
    print("  vmail fed stats                                zero-leak SHM/TLS/HPKE counters\n");
    print("  vmail fed config <ip> <port> <sni> <dom> <trty> configure TLS 1.3 gateway\n");
    print("  vmail fed bind <display_name>                  endpoint Ed25519 + X25519 bind\n");
    print("  vmail fed contact <alias> <id> <dom> <pk_b64>  pin trusted contact HPKE pk\n");
    print("  vmail fed sync-contact <alias> <id> <dom>      sync contact pk from Vault\n");
    print("  vmail fed contacts                             list pinned contacts\n");
    print("  vmail fed send <rcpt> <subj>[|body]            RFC9180 HPKE E2EE + Treaty send\n");
    print("  vmail fed send-mls <rcpt> <subj>               probes MLS E2EE (honest E_NOSYS)\n");
    print("  vmail fed poll                                 poll Pulse, HPKE open, real ACK\n");
    print("  vmail fed inbox | search [query]               search persisted HPKE inbox\n");
    print("  vmail fed flush                                flush persistent offline outbox\n");
    print("  vmail fed reauth | revoke                      Ed25519 re-auth or identity revoke\n");
    print("  vmail fed grant <pid> <caps> [quota]           grant scoped Federation caps\n");
    print("  vmail fed agent-test <rcpt> [subj|body]        run isolated /bin/u_fed_agent\n");
    print("  vmail fed discover <ip[:port]>                 discover & Ed25519-verify peer node\n");
    print("  vmail fed nodes                                list local & trusted federation nodes\n");
    print("  vmail fed trust <trust|revoke> <node_id>       manage node trust authorization\n");
    print("  vmail fed forward <dom> <node> <kind> <env>    signed sealed relay + offline queue\n");
    print("  vmail fed call <node> <svc> [payload]          verified cross-node RPC call\n");
}

fn vmail_cmd_fed(vfs_ep: u32, init_ep: u32, arg: &[u8]) {
    let (sub, rest) = split_first(arg);
    if sub == b"help" {
        vmail_fed_help();
        return;
    }
    let fcap = svc_lookup(FED_SVC_NAME);
    if fcap <= 0 {
        print("vmail: service veltrix.federation unavailable\n");
        return;
    }
    let fed_ep = fcap as u32;

    if sub.is_empty() || sub == b"status" {
        match fed_status(fed_ep) {
            Ok(st) => {
                print("vmail-fed: online=");
                print_u64(st.online as u64);
                print(" bound=");
                print_u64(st.bound as u64);
                print(" auth_ok=");
                print_u64(st.auth_ok as u64);
                print(" mls=UNAVAILABLE(E_NOSYS) contacts=");
                print_u64(st.contacts as u64);
                print(" pending=");
                print_u64(st.outbox_pending as u64);
                print(" sent=");
                print_u64(st.outbox_sent as u64);
                print(" inbox=");
                print_u64(st.inbox_count as u64);
                print(" auth_denies=");
                print_u64(st.auth_denies as u64);
                print(" restarts=");
                print_u64(st.restarts as u64);
                print("\n");
            }
            Err(e) => print_err("fed status", e),
        }
        let _ = cap_close(fed_ep);
        return;
    }

    let claim_rc = fed_claim_admin(fed_ep);
    if claim_rc != E_OK {
        print_err("fed claim_admin", claim_rc);
        let _ = cap_close(fed_ep);
        return;
    }

    let mut resp = alloc::vec![0u8; 8192];
    match sub {
        b"stats" => match fed_call_shm(fed_ep, FED_OP_STATS, b"", &mut resp) {
            Ok(n) => print_safe(&resp[..n]),
            Err(e) => print_err("fed stats", e),
        },
        b"config" => {
            let (ip, r1) = split_first(rest);
            let (port, r2) = split_first(r1);
            let (sni, r3) = split_first(r2);
            let (dom, r4) = split_first(r3);
            let (trty, _) = split_first(r4);
            if ip.is_empty() || port.is_empty() || sni.is_empty() || dom.is_empty() || trty.is_empty() {
                print("usage: vmail fed config <ip> <port> <sni> <domain_id> <treaty_id>\n");
            } else {
                let mut req = alloc::vec::Vec::with_capacity(160);
                req.extend_from_slice(ip);
                req.push(b'|');
                req.extend_from_slice(port);
                req.push(b'|');
                req.extend_from_slice(sni);
                req.push(b'|');
                req.extend_from_slice(dom);
                req.push(b'|');
                req.extend_from_slice(trty);
                match fed_call_shm(fed_ep, FED_OP_CONFIG, &req, &mut resp) {
                    Ok(n) => {
                        print_safe(&resp[..n]);
                        print("\n");
                    }
                    Err(e) => print_err("fed config", e),
                }
            }
        }
        b"bind" => {
            let name = trim_ascii(rest);
            if name.is_empty() {
                print("usage: vmail fed bind <display_name>\n");
            } else {
                match fed_call_shm(fed_ep, FED_OP_IDENTITY_BIND, name, &mut resp) {
                    Ok(n) => {
                        print_safe(&resp[..n]);
                        print("\n");
                    }
                    Err(e) => print_err("fed bind", e),
                }
            }
        }
        b"contact" => {
            let (alias, r1) = split_first(rest);
            let (id, r2) = split_first(r1);
            let (dom, r3) = split_first(r2);
            let (pk, _) = split_first(r3);
            if alias.is_empty() || id.is_empty() || dom.is_empty() || pk.is_empty() {
                print("usage: vmail fed contact <alias> <identity_id> <domain_id> <hpke_pk_b64>\n");
            } else {
                let mut req = alloc::vec::Vec::with_capacity(192);
                req.extend_from_slice(alias);
                req.push(b'|');
                req.extend_from_slice(id);
                req.push(b'|');
                req.extend_from_slice(dom);
                req.push(b'|');
                req.extend_from_slice(pk);
                match fed_call_shm(fed_ep, FED_OP_CONTACT_UPSERT, &req, &mut resp) {
                    Ok(n) => {
                        print_safe(&resp[..n]);
                        print("\n");
                    }
                    Err(e) => print_err("fed contact", e),
                }
            }
        }
        b"sync-contact" => {
            let (alias, r1) = split_first(rest);
            let (id, r2) = split_first(r1);
            let (dom, _) = split_first(r2);
            if alias.is_empty() || id.is_empty() || dom.is_empty() {
                print("usage: vmail fed sync-contact <alias> <identity_id> <domain_id>\n");
            } else {
                let mut req = alloc::vec::Vec::with_capacity(128);
                req.extend_from_slice(alias);
                req.push(b'|');
                req.extend_from_slice(id);
                req.push(b'|');
                req.extend_from_slice(dom);
                match fed_call_shm(fed_ep, FED_OP_CONTACT_SYNC, &req, &mut resp) {
                    Ok(n) => {
                        print_safe(&resp[..n]);
                        print("\n");
                    }
                    Err(e) => print_err("fed sync-contact", e),
                }
            }
        }
        b"contacts" => match fed_call_shm(fed_ep, FED_OP_CONTACT_LIST, b"", &mut resp) {
            Ok(n) => print_safe(&resp[..n]),
            Err(e) => print_err("fed contacts", e),
        },
        b"send" => {
            let (rcpt, subj_rest) = split_first(rest);
            if rcpt.is_empty() || subj_rest.is_empty() {
                print("usage: vmail fed send <recipient> <subject>[|inline_body]\n");
            } else {
                let (subj, inline_body) = if let Some(bar) = subj_rest.iter().position(|&b| b == b'|') {
                    (&subj_rest[..bar], Some(&subj_rest[bar + 1..]))
                } else {
                    (subj_rest, None)
                };
                if let Some(ib) = inline_body {
                    let mut req = alloc::vec::Vec::with_capacity(16 + rcpt.len() + subj.len() + ib.len());
                    req.extend_from_slice(b"HPKE|");
                    req.extend_from_slice(rcpt);
                    req.push(b'|');
                    req.extend_from_slice(subj);
                    req.push(b'|');
                    req.extend_from_slice(ib);
                    match fed_call_shm(fed_ep, FED_OP_SEND_HPKE, &req, &mut resp) {
                        Ok(n) => {
                            print("vmail-fed: [HPKE E2EE] ");
                            print_safe(&resp[..n]);
                            print("\n");
                        }
                        Err(e) => print_err("fed send", e),
                    }
                    wipe(&mut req);
                } else {
                    let body = unsafe { &mut *addr_of_mut!(BODY_BUF) };
                    if let Some(blen) = read_body_into(body) {
                        let mut req = alloc::vec::Vec::with_capacity(16 + rcpt.len() + subj.len() + blen);
                        req.extend_from_slice(b"HPKE|");
                        req.extend_from_slice(rcpt);
                        req.push(b'|');
                        req.extend_from_slice(subj);
                        req.push(b'|');
                        req.extend_from_slice(&body[..blen]);
                        wipe(&mut body[..blen]);
                        match fed_call_shm(fed_ep, FED_OP_SEND_HPKE, &req, &mut resp) {
                            Ok(n) => {
                                print("vmail-fed: [HPKE E2EE] ");
                                print_safe(&resp[..n]);
                                print("\n");
                            }
                            Err(e) => print_err("fed send", e),
                        }
                        wipe(&mut req);
                    }
                }
            }
        }
        b"send-mls" => {
            let (rcpt, subj) = split_first(rest);
            let mut req = alloc::vec::Vec::with_capacity(64);
            req.extend_from_slice(b"MLS|");
            req.extend_from_slice(if rcpt.is_empty() { b"peer" } else { rcpt });
            req.push(b'|');
            req.extend_from_slice(if subj.is_empty() { b"mls" } else { subj });
            req.extend_from_slice(b"|probe");
            match fed_call_shm(fed_ep, FED_OP_SEND_HPKE, &req, &mut resp) {
                Ok(n) => {
                    print_safe(&resp[..n]);
                    print("\n");
                }
                Err(e) => {
                    print("vmail-fed: MLS E2EE UNAVAILABLE (err=");
                    print_i64(e);
                    print(")\n");
                }
            }
        }
        b"poll" => match fed_call_shm(fed_ep, FED_OP_POLL_INBOX, b"", &mut resp) {
            Ok(n) => {
                print_safe(&resp[..n]);
                print("\n");
            }
            Err(e) => print_err("fed poll", e),
        },
        b"inbox" | b"search" => {
            let q = trim_ascii(rest);
            match fed_call_shm(fed_ep, FED_OP_INBOX_SEARCH, q, &mut resp) {
                Ok(n) => print_safe(&resp[..n]),
                Err(e) => print_err("fed inbox", e),
            }
        }
        b"flush" => match fed_call_shm(fed_ep, FED_OP_FLUSH, b"", &mut resp) {
            Ok(n) => {
                print_safe(&resp[..n]);
                print("\n");
            }
            Err(e) => print_err("fed flush", e),
        },
        b"reauth" => match fed_call_shm(fed_ep, FED_OP_REAUTH, b"", &mut resp) {
            Ok(n) => {
                print_safe(&resp[..n]);
                print("\n");
            }
            Err(e) => print_err("fed reauth", e),
        },
        b"revoke" => match fed_call_shm(fed_ep, FED_OP_REVOKE_SELF, b"", &mut resp) {
            Ok(n) => {
                print_safe(&resp[..n]);
                print("\n");
            }
            Err(e) => print_err("fed revoke", e),
        },
        b"grant" => {
            let (pid_tok, r1) = split_first(rest);
            let (caps_tok, r2) = split_first(r1);
            let (quota_tok, _) = split_first(r2);
            let Some(pid) = parse_u32(pid_tok) else {
                print("usage: vmail fed grant <pid> <caps_hex|send+dir> [quota]\n");
                let _ = cap_close(fed_ep);
                return;
            };
            let Some(caps) = parse_fed_caps(caps_tok) else {
                print("usage: vmail fed grant <pid> <caps_hex|send+dir> [quota]\n");
                let _ = cap_close(fed_ep);
                return;
            };
            let quota = if quota_tok.is_empty() { 0 } else { parse_u32(quota_tok).unwrap_or(0) };
            let rc = fed_grant_app(fed_ep, pid, caps, quota);
            if rc == E_OK {
                print("vmail-fed: grant ok pid=");
                print_u64(pid as u64);
                print("\n");
            } else {
                print_err("fed grant", rc);
            }
        }
        b"agent-test" => {
            let (rcpt, msg_rest) = split_first(rest);
            if rcpt.is_empty() {
                print("usage: vmail fed agent-test <recipient> [subject|body]\n");
            } else {
                let (subj, body) = if msg_rest.is_empty() {
                    (&b"AgentSubj"[..], &b"Agent E2EE payload"[..])
                } else if let Some(bar) = msg_rest.iter().position(|&b| b == b'|') {
                    (&msg_rest[..bar], &msg_rest[bar + 1..])
                } else {
                    (msg_rest, &b"Agent E2EE payload"[..])
                };
                let mut job = alloc::vec::Vec::with_capacity(160);
                job.extend_from_slice(rcpt);
                job.push(b'|');
                job.extend_from_slice(subj);
                job.push(b'|');
                job.extend_from_slice(body);
                if vfs_write_file(vfs_ep, "/data/fed_agent.job", &job) < 0 {
                    print("vmail-fed: failed to write /data/fed_agent.job\n");
                } else {
                    let base_denies = fed_status(fed_ep).map(|s| s.auth_denies).unwrap_or(0);
                    let req = IpcMsg::from_bytes(INIT_OP_SPAWN_ELF, b"/bin/u_fed_agent");
                    let mut rep = IpcMsg::empty();
                    if ipc_call(init_ep, &req, &mut rep) >= 0 && rep.tag == 0 && rep.len >= 4 {
                        let cpid = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]);
                        // Wait for u_fed_agent's 5 default-deny assertions BEFORE granting scoped cap
                        for _ in 0..40 {
                            if fed_status(fed_ep).map(|s| s.auth_denies).unwrap_or(0) >= base_denies + 5 {
                                break;
                            }
                            sleep_ms(50);
                        }
                        let grc = fed_grant_app(fed_ep, cpid, FED_CAP_SEND | FED_CAP_DIR, 1);
                        let mut wreq = IpcMsg::empty();
                        wreq.tag = INIT_OP_WAIT_CHILD;
                        wreq.len = 4;
                        wreq.data[0..4].copy_from_slice(&cpid.to_le_bytes());
                        let mut wrep = IpcMsg::empty();
                        let wrc = ipc_call(init_ep, &wreq, &mut wrep);
                        let (ex, flt) = if wrc >= 0 && wrep.tag == 0 && wrep.len >= 12 {
                            (
                                u32::from_le_bytes([wrep.data[4], wrep.data[5], wrep.data[6], wrep.data[7]]) as i32,
                                u32::from_le_bytes([wrep.data[8], wrep.data[9], wrep.data[10], wrep.data[11]]),
                            )
                        } else {
                            (-1, 1)
                        };
                        print("vmail-fed: agent-test grant_rc=");
                        print_i64(grc);
                        print(" pid=");
                        print_u64(cpid as u64);
                        print(" exit=");
                        print_i64(ex as i64);
                        print(" faulted=");
                        print_u64(flt as u64);
                        print("\n");
                    } else {
                        print("vmail-fed: spawn /bin/u_fed_agent failed\n");
                    }
                    let _ = vfs_unlink(vfs_ep, "/data/fed_agent.job");
                }
            }
        }
        b"discover" => {
            let tgt = trim_ascii(rest);
            if tgt.is_empty() {
                print("usage: vmail fed discover <ip[:port]>\n");
            } else {
                match fed_call_shm(fed_ep, FED_OP_DISCOVER, tgt, &mut resp) {
                    Ok(n) => {
                        print_safe(&resp[..n]);
                        print("\n");
                    }
                    Err(e) => print_err("fed discover", e),
                }
            }
        }
        b"nodes" => match fed_call_shm(fed_ep, FED_OP_NODE_LIST, b"", &mut resp) {
            Ok(n) => print_safe(&resp[..n]),
            Err(e) => print_err("fed nodes", e),
        },
        b"trust" => {
            let (act, nid) = split_first(rest);
            let nid = trim_ascii(nid);
            if nid.is_empty() || (act != b"trust" && act != b"revoke") {
                print("usage: vmail fed trust <trust|revoke> <node_id>\n");
            } else {
                let mut req = alloc::vec::Vec::with_capacity(act.len() + 1 + nid.len());
                req.extend_from_slice(act);
                req.push(b'|');
                req.extend_from_slice(nid);
                match fed_call_shm(fed_ep, FED_OP_TRUST_NODE, &req, &mut resp) {
                    Ok(n) => {
                        print_safe(&resp[..n]);
                        print("\n");
                    }
                    Err(e) => print_err("fed trust", e),
                }
            }
        }
        b"forward" => {
            let (dom, r1) = split_first(rest);
            let (node, r2) = split_first(r1);
            let (kind, env) = split_first(r2);
            let env = trim_ascii(env);
            if dom.is_empty() || node.is_empty() || kind.is_empty() || env.is_empty() {
                print("usage: vmail fed forward <domain> <node> <kind> <envelope>\n");
            } else {
                let mut req = alloc::vec::Vec::with_capacity(dom.len() + node.len() + kind.len() + env.len() + 4);
                req.extend_from_slice(dom);
                req.push(b'|');
                req.extend_from_slice(node);
                req.push(b'|');
                req.extend_from_slice(kind);
                req.push(b'|');
                req.extend_from_slice(env);
                match fed_call_shm(fed_ep, FED_OP_FORWARD_SEALED, &req, &mut resp) {
                    Ok(n) => {
                        print_safe(&resp[..n]);
                        print("\n");
                    }
                    Err(e) => print_err("fed forward", e),
                }
            }
        }
        b"call" => {
            let (node, r1) = split_first(rest);
            let (svc, pay) = split_first(r1);
            let pay = trim_ascii(pay);
            if node.is_empty() || svc.is_empty() {
                print("usage: vmail fed call <node> <svc> [payload]\n");
            } else {
                let mut req = alloc::vec::Vec::with_capacity(node.len() + svc.len() + pay.len() + 3);
                req.extend_from_slice(node);
                req.push(b'|');
                req.extend_from_slice(svc);
                req.push(b'|');
                req.extend_from_slice(pay);
                match fed_call_shm(fed_ep, FED_OP_REMOTE_CALL, &req, &mut resp) {
                    Ok(n) => {
                        print_safe(&resp[..n]);
                        print("\n");
                    }
                    Err(e) => print_err("fed call", e),
                }
            }
        }
        _ => vmail_fed_help(),
    }
    let _ = cap_close(fed_ep);
}

fn vmail_mail_help() {
    print("V-Mail Global Mail (SMTP/IMAP/JMAP + Federation Dual-System):\n");
    print("  vmail mail bind <email> <pw|->               bind global email to Federation ID\n");
    print("  vmail mail route <to> [auto|standard|hpke|mls] probe security channel & policy\n");
    print("  vmail mail send <to> <subj>[|body]           smart send (HPKE E2EE or STANDARD TLS)\n");
    print("  vmail mail send-std <to> <subj>[|body]       force standard SMTP/DKIM/SPF/DMARC\n");
    print("  vmail mail send-hpke <to> <subj>[|body]      force FEDERATION HPKE E2EE (sealed EL0)\n");
    print("  vmail mail send-mls <to> [subj]              probe MLS E2EE (honest E_NOSYS)\n");
    print("  vmail mail inbox [mailbox]                   list unified inbox w/ security levels\n");
    print("  vmail mail search <query>                    FTS5 full-text search across mail\n");
    print("  vmail mail read <msg_id>                     read (or locally decrypt) message\n");
}

fn vmail_mail_do_send(fed_ep: u32, mode: &[u8], rest: &[u8], resp: &mut [u8]) {
    let (to, subj_rest) = split_first(rest);
    if to.is_empty() || subj_rest.is_empty() {
        print("usage: vmail mail send <to> <subj>[|body]\n");
        return;
    }
    let (subj, inline_body) = if let Some(bar) = subj_rest.iter().position(|&b| b == b'|') {
        (&subj_rest[..bar], Some(&subj_rest[bar + 1..]))
    } else {
        (subj_rest, None)
    };
    let mut req = alloc::vec::Vec::with_capacity(256);
    req.extend_from_slice(mode);
    req.push(b'|');
    req.extend_from_slice(to);
    req.push(b'|');
    req.extend_from_slice(subj);
    req.push(b'|');
    if let Some(ib) = inline_body {
        req.extend_from_slice(ib);
    } else {
        let body = unsafe { &mut *addr_of_mut!(BODY_BUF) };
        let Some(blen) = read_body_into(body) else {
            return;
        };
        req.extend_from_slice(&body[..blen]);
        wipe(&mut body[..blen]);
    }
    match fed_call_shm(fed_ep, FED_OP_MAIL_SEND, &req, resp) {
        Ok(n) => {
            print("vmail-global: ");
            print_safe(&resp[..n]);
            print("\n");
        }
        Err(E_NOSYS) => {
            print("vmail-global: FEDERATION MLS E2EE UNAVAILABLE (E_NOSYS)\n");
        }
        Err(e) => print_err("mail send", e),
    }
    wipe(&mut req);
}

fn vmail_cmd_mail(arg: &[u8]) {
    let (sub, rest) = split_first(arg);
    if sub == b"help" || sub.is_empty() {
        vmail_mail_help();
        return;
    }
    let fcap = svc_lookup(FED_SVC_NAME);
    if fcap <= 0 {
        print("vmail: service veltrix.federation unavailable\n");
        return;
    }
    let fed_ep = fcap as u32;
    if fed_claim_admin(fed_ep) != E_OK {
        print("vmail-global: fed claim_admin denied\n");
        let _ = cap_close(fed_ep);
        return;
    }
    let mut resp = alloc::vec![0u8; 8192];
    match sub {
        b"bind" => {
            let (email, r1) = split_first(rest);
            let (pw, _) = split_first(r1);
            if email.is_empty() || pw.is_empty() {
                print("usage: vmail mail bind <email> <password|->\n");
            } else {
                let mut req = alloc::vec::Vec::with_capacity(email.len() + pw.len() + 2);
                req.extend_from_slice(email);
                req.push(b'|');
                req.extend_from_slice(pw);
                match fed_call_shm(fed_ep, FED_OP_MAIL_BIND, &req, &mut resp) {
                    Ok(n) => {
                        print("vmail-global: ");
                        print_safe(&resp[..n]);
                        print("\n");
                    }
                    Err(e) => print_err("mail bind", e),
                }
                wipe(&mut req);
            }
        }
        b"route" => {
            let (to, r1) = split_first(rest);
            let (pol, r2) = split_first(r1);
            let (sec, _) = split_first(r2);
            if to.is_empty() {
                print("usage: vmail mail route <to> [auto|standard_only|federation_required] [MLS]\n");
            } else {
                let mut req = alloc::vec::Vec::with_capacity(to.len() + pol.len() + sec.len() + 4);
                req.extend_from_slice(to);
                if !pol.is_empty() {
                    req.push(b'|');
                    req.extend_from_slice(pol);
                    if !sec.is_empty() {
                        req.push(b'|');
                        req.extend_from_slice(sec);
                    }
                }
                match fed_call_shm(fed_ep, FED_OP_MAIL_ROUTE, &req, &mut resp) {
                    Ok(n) => {
                        print("vmail-global: ");
                        print_safe(&resp[..n]);
                        print("\n");
                    }
                    Err(E_NOSYS) => {
                        print("vmail-global: ROUTE|sec=FEDERATION MLS E2EE|available=false|errno=E_NOSYS\n");
                    }
                    Err(e) => print_err("mail route", e),
                }
            }
        }
        b"send" => vmail_mail_do_send(fed_ep, b"auto", rest, &mut resp),
        b"send-std" => vmail_mail_do_send(fed_ep, b"standard", rest, &mut resp),
        b"send-hpke" => vmail_mail_do_send(fed_ep, b"hpke", rest, &mut resp),
        b"send-mls" => {
            let (to, _) = split_first(rest);
            let rcpt = if to.is_empty() { b"peer@beta.veltrix.test" } else { to };
            let mut req = alloc::vec::Vec::with_capacity(rcpt.len() + 16);
            req.extend_from_slice(b"mls|");
            req.extend_from_slice(rcpt);
            req.extend_from_slice(b"|mls|probe");
            match fed_call_shm(fed_ep, FED_OP_MAIL_SEND, &req, &mut resp) {
                Ok(n) => {
                    print_safe(&resp[..n]);
                    print("\n");
                }
                Err(E_NOSYS) => {
                    print("vmail-global: FEDERATION MLS E2EE UNAVAILABLE (E_NOSYS)\n");
                }
                Err(e) => print_err("mail send-mls", e),
            }
        }
        b"inbox" => {
            let mbox = trim_ascii(rest);
            match fed_call_shm(fed_ep, FED_OP_MAIL_INBOX, mbox, &mut resp) {
                Ok(n) => print_safe(&resp[..n]),
                Err(e) => print_err("mail inbox", e),
            }
        }
        b"search" => {
            let q = trim_ascii(rest);
            let mut req = alloc::vec::Vec::with_capacity(q.len() + 2);
            req.extend_from_slice(b"q:");
            req.extend_from_slice(q);
            match fed_call_shm(fed_ep, FED_OP_MAIL_INBOX, &req, &mut resp) {
                Ok(n) => print_safe(&resp[..n]),
                Err(e) => print_err("mail search", e),
            }
        }
        b"read" => {
            let mid = trim_ascii(rest);
            if mid.is_empty() {
                print("usage: vmail mail read <msg_id>\n");
            } else {
                match fed_call_shm(fed_ep, FED_OP_MAIL_READ, mid, &mut resp) {
                    Ok(n) => print_safe(&resp[..n]),
                    Err(e) => print_err("mail read", e),
                }
            }
        }
        _ => vmail_mail_help(),
    }
    let _ = cap_close(fed_ep);
}

fn vmail_help() {
    print("V-Mail (LOCAL + TLS + HPKE E2EE + Federation; MLS E2EE=E_NOSYS):\n");
    print("  vmail status                 live V-Mail + security levels + Federation state\n");
    print("  vmail register <box>         create mailbox (prompts password twice)\n");
    print("  vmail login <box>            authenticate this shell (prompts password)\n");
    print("  vmail logout | whoami\n");
    print("  vmail keygen                 create HPKE keypair; publish pk; wrap sk w/ password\n");
    print("  vmail pubkey [box]           show own or directory pk (64-hex)\n");
    print("  vmail peer-key <box> <hex>   trust remote pk (dual-VM / offline exchange)\n");
    print("  vmail export-sk | import-sk <64-hex-sk>  lab key transfer (+ optional wrap)\n");
    print("  vmail send <to> <subject>    [LOCAL] passphrase LOCAL_SEALED\n");
    print("  vmail send-hpke <to> <subj>  [HPKE E2EE] same-machine\n");
    print("  vmail send-hpke-tls <to> <ip>[:port] <sni> <subj>  [HPKE E2EE] TLS 1.3 peer\n");
    print("  vmail send-tls ...           [TLS] passphrase + TLS 1.3 peer\n");
    print("  vmail send-mls               [MLS E2EE] honest E_NOSYS probe\n");
    print("  vmail fed <subcmd>           native Federation gateway/HPKE (try 'vmail fed help')\n");
    print("  vmail mail <subcmd>          Global Mail SMTP/IMAP/JMAP + HPKE (try 'vmail mail help')\n");
    print("  vmail list | read | rm | search | outbox\n");
}

fn cmd_vmail(vfs_ep: u32, init_ep: u32, arg: &[u8]) {
    let (sub, rest) = split_first(arg);
    if sub == b"help" {
        vmail_help();
        return;
    }
    if sub == b"fed" {
        vmail_cmd_fed(vfs_ep, init_ep, rest);
        return;
    }
    if sub == b"mail" {
        vmail_cmd_mail(rest);
        return;
    }
    if sub == b"send-mls" {
        vmail_cmd_send_mls();
        return;
    }
    let cap = svc_lookup("veltrix.vmail");
    if cap <= 0 {
        print("vmail: service veltrix.vmail unavailable\n");
        return;
    }
    let ep = cap as u32;
    match sub {
        b"" | b"status" => vmail_cmd_status(ep),
        b"register" => vmail_cmd_register(ep, rest),
        b"login" => vmail_cmd_login(ep, rest),
        b"logout" => vmail_cmd_logout(ep),
        b"whoami" => match session_name() {
            Some(n) => {
                print_bytes(n);
                print("\n");
            }
            None => print("(not logged in)\n"),
        },
        b"keygen" => vmail_cmd_keygen(ep),
        b"pubkey" => vmail_cmd_pubkey(ep, rest),
        b"export-sk" => vmail_cmd_export_sk(),
        b"import-sk" => vmail_cmd_import_sk(ep, rest),
        b"peer-key" => vmail_cmd_peer_key(rest),
        b"send" => vmail_cmd_send(ep, rest),
        b"send-hpke" => vmail_cmd_send_hpke(ep, rest, false),
        b"send-hpke-tls" => vmail_cmd_send_hpke(ep, rest, true),
        b"send-tls" => vmail_cmd_send_tls(ep, rest),
        b"outbox" => vmail_cmd_outbox(ep),
        b"list" => vmail_cmd_list(ep, None),
        b"read" => vmail_cmd_read(ep, rest),
        b"rm" | b"delete" => vmail_cmd_rm(ep, rest),
        b"search" => vmail_cmd_search(ep, rest),
        _ => vmail_help(),
    }
    let _ = cap_close(ep);
}

// ---- VTX Genesis 0.0.1 interactive V-Shell CLI ("veltrix.vtx") ----

fn vtx_parse_u64(s: &[u8]) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    let mut acc: u64 = 0;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add((b - b'0') as u64)?;
    }
    Some(acc)
}

fn vtx_print_err(op: &str, e: i64) {
    print("vtx: ");
    print(op);
    print(" failed: ");
    match e {
        VTX_ERR_UNAUTH => print("unauthorized"),
        VTX_ERR_FORBIDDEN_ASSET => print("forbidden asset (real funds / 3rd-party blocked)"),
        VTX_ERR_INSUFFICIENT => print("insufficient available/frozen balance"),
        VTX_ERR_IDEM_CONFLICT => print("idempotency key conflict"),
        VTX_ERR_OVERFLOW => print("integer overflow"),
        VTX_ERR_SUPPLY_CAP => print("supply cap exceeded"),
        VTX_ERR_CONSERVATION => print("conservation violation"),
        VTX_ERR_AUDIT_BROKEN => print("audit hash chain broken"),
        VTX_ERR_NOT_FOUND => print("not found"),
        VTX_ERR_EXISTS => print("already exists"),
        VTX_ERR_INVALID => print("invalid input"),
        VTX_ERR_CAPACITY => print("capacity exceeded"),
        VTX_ERR_SUSPENDED => print("account suspended"),
        VTX_ERR_STORAGE => print("storage error"),
        _ => print_i64(e),
    }
    print("\n");
}

fn vtx_help() {
    print("VTX Genesis 0.0.1 (VTX-TEST-ISOLATED, live_market=false, integer-only):\n");
    print("  vtx status                                  live ledger & boundary status\n");
    print("  vtx login <account> <token>                 authenticate session\n");
    print("  vtx logout | whoami                         session control\n");
    print("  vtx account create <code> <role> <token>    create account (admin)\n");
    print("  vtx asset register <sym> <unit> <max>       register isolated test asset (admin)\n");
    print("  vtx asset info <sym>                        inspect asset supply totals\n");
    print("  vtx mint <to> <sym> <amt> <idem>            issue integer test quotas (admin)\n");
    print("  vtx balance <account> <sym>                 query available/frozen/total\n");
    print("  vtx transfer <to> <sym> <amt> <idem>        atomic double-entry transfer\n");
    print("  vtx freeze <acct> <sym> <amt> <idem>        freeze available -> frozen\n");
    print("  vtx unfreeze <acct> <sym> <amt> <idem>      unfreeze frozen -> available\n");
    print("  vtx consume <sym> <amt> <idem>              consume available quotas\n");
    print("  vtx burn <sym> <amt> <idem>                 permanently burn available quotas\n");
    print("  vtx verify                                  check conservation + SHA-256 audit chain\n");
    print("  vtx audit [count]                           print recent audit chain records\n");
    print("  vtx budget <app> <limit>                    set user/app resource quota budget\n");
    print("  vtx cpu                                     sample this process scheduler ticks\n");
    print("  vtx meter <app> <cpu> <mem> <d> <n> [ai]    record manual isolated-test usage\n");
    print("  vtx resources <app>                         inspect metered resources & budget\n");
}

fn vtx_print_hex_bytes(b: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 32];
    let n = b.len().min(16);
    for i in 0..n {
        out[i * 2] = HEX[(b[i] >> 4) as usize];
        out[i * 2 + 1] = HEX[(b[i] & 0x0F) as usize];
    }
    print_bytes(&out[..n * 2]);
}

fn cmd_vtx(arg: &[u8]) {
    let (sub, rest) = split_first(arg);
    if sub == b"help" {
        vtx_help();
        return;
    }
    let cap = svc_lookup(VTX_SERVICE_NAME);
    if cap <= 0 {
        print("vtx: service veltrix.vtx unavailable\n");
        return;
    }
    let ep = cap as u32;
    match sub {
        b"" | b"status" => match vtx_status(ep) {
            Ok(st) => {
                print("vtx: version=");
                print(VTX_VERSION_STR);
                print(" env=");
                print(VTX_ENV_ISOLATED_TEST);
                print(" live_market=");
                print_u64(st.live_market_enabled as u64);
                print(" accounts=");
                print_u64(st.account_count as u64);
                print(" assets=");
                print_u64(st.asset_count as u64);
                print(" wallets=");
                print_u64(st.wallet_count as u64);
                print(" txs=");
                print_u64(st.tx_count as u64);
                print(" audit_seq=");
                print_u64(st.audit_seq);
                print(" snap_gen=");
                print_u64(st.snapshot_gen);
                print("\n");
            }
            Err(e) => vtx_print_err("status", e),
        },
        b"login" => {
            let (acct, tok) = split_first(rest);
            let (tok, _) = split_first(tok);
            if acct.is_empty() || tok.is_empty() {
                print("usage: vtx login <account> <token>\n");
            } else {
                match vtx_auth(ep, acct, tok) {
                    Ok(r) => {
                        print("vtx: logged in account=");
                        print_bytes(acct);
                        print(" id=");
                        print_u64(r.account_id);
                        print("\n");
                    }
                    Err(e) => vtx_print_err("login", e),
                }
            }
        }
        b"logout" => match vtx_logout(ep) {
            Ok(_) => print("vtx: logged out\n"),
            Err(e) => vtx_print_err("logout", e),
        },
        b"whoami" => match vtx_whoami(ep) {
            Ok(r) => {
                print("vtx: account_id=");
                print_u64(r.account_id);
                print(" role=");
                print_u64(r.role as u64);
                print("\n");
            }
            Err(e) => vtx_print_err("whoami", e),
        },
        b"account" => {
            let (act, r1) = split_first(rest);
            let (code, r2) = split_first(r1);
            let (role_b, r3) = split_first(r2);
            let (tok, _) = split_first(r3);
            if act != b"create" || code.is_empty() || role_b.is_empty() || tok.is_empty() {
                print("usage: vtx account create <code> <standard|auditor|issuer_admin> <token>\n");
            } else {
                let role = match role_b {
                    b"standard" => VTX_ROLE_STANDARD,
                    b"auditor" => VTX_ROLE_AUDITOR,
                    b"issuer_admin" => VTX_ROLE_ISSUER_ADMIN,
                    _ => 0,
                };
                match vtx_create_account(ep, code, role, tok) {
                    Ok(r) => {
                        print("vtx: account created code=");
                        print_bytes(code);
                        print(" id=");
                        print_u64(r.account_id);
                        print("\n");
                    }
                    Err(e) => vtx_print_err("account create", e),
                }
            }
        }
        b"asset" => {
            let (act, r1) = split_first(rest);
            if act == b"register" {
                let (sym, r2) = split_first(r1);
                let (unit, r3) = split_first(r2);
                let (max_b, _) = split_first(r3);
                if let Some(max_s) = vtx_parse_u64(max_b) {
                    match vtx_register_asset(ep, sym, unit, max_s, VTX_ASSET_FLAG_ISOLATED_TEST) {
                        Ok(r) => {
                            print("vtx: asset registered id=");
                            print_u64(r.asset_id as u64);
                            print(" symbol=");
                            print_bytes(sym);
                            print(" max_supply=");
                            print_u64(r.max_supply);
                            print("\n");
                        }
                        Err(e) => vtx_print_err("asset register", e),
                    }
                } else {
                    print("usage: vtx asset register <symbol> <unit> <max_supply>\n");
                }
            } else if act == b"info" {
                let (sym, _) = split_first(r1);
                match vtx_asset_info(ep, sym) {
                    Ok(r) => {
                        print("vtx: asset ");
                        print_bytes(sym);
                        print(" minted=");
                        print_u64(r.minted);
                        print(" circ=");
                        print_u64(r.circulating);
                        print(" consumed=");
                        print_u64(r.consumed);
                        print(" burned=");
                        print_u64(r.burned);
                        print(" cap=");
                        print_u64(r.max_supply);
                        print("\n");
                    }
                    Err(e) => vtx_print_err("asset info", e),
                }
            } else {
                print("usage: vtx asset register <sym> <unit> <max> | vtx asset info <sym>\n");
            }
        }
        b"balance" => {
            let (acct, r1) = split_first(rest);
            let (sym, _) = split_first(r1);
            if acct.is_empty() || sym.is_empty() {
                print("usage: vtx balance <account> <symbol>\n");
            } else {
                match vtx_balance(ep, acct, sym) {
                    Ok(r) => {
                        print("vtx: balance account=");
                        print_bytes(acct);
                        print(" asset=");
                        print_bytes(sym);
                        print(" available=");
                        print_u64(r.available);
                        print(" frozen=");
                        print_u64(r.frozen);
                        print(" total=");
                        print_u64(r.total);
                        print("\n");
                    }
                    Err(e) => vtx_print_err("balance", e),
                }
            }
        }
        b"mint" | b"transfer" | b"freeze" | b"unfreeze" => {
            let (target, r1) = split_first(rest);
            let (sym, r2) = split_first(r1);
            let (amt_b, r3) = split_first(r2);
            let (idem, _) = split_first(r3);
            if target.is_empty() || sym.is_empty() || idem.is_empty() {
                print("usage: vtx <mint|transfer|freeze|unfreeze> <target> <sym> <amt> <idem>\n");
            } else if let Some(amt) = vtx_parse_u64(amt_b) {
                let res = match sub {
                    b"mint" => vtx_mint(ep, target, sym, amt, idem),
                    b"transfer" => vtx_transfer(ep, target, sym, amt, idem),
                    b"freeze" => vtx_freeze(ep, target, sym, amt, idem),
                    _ => vtx_unfreeze(ep, target, sym, amt, idem),
                };
                match res {
                    Ok(r) => {
                        print("vtx: ");
                        print_bytes(sub);
                        print(" ok amt=");
                        print_u64(amt);
                        print(" tx=");
                        print_u64(r.tx_id);
                        print(" audit=");
                        print_u64(r.audit_seq);
                        print(" replayed=");
                        print_u64(r.replayed as u64);
                        print("\n");
                    }
                    Err(e) => vtx_print_err(core::str::from_utf8(sub).unwrap_or("op"), e),
                }
            } else {
                print("vtx: amount must be an unsigned integer (no floats)\n");
            }
        }
        b"consume" | b"burn" => {
            let (sym, r1) = split_first(rest);
            let (amt_b, r2) = split_first(r1);
            let (idem, _) = split_first(r2);
            if sym.is_empty() || idem.is_empty() {
                print("usage: vtx <consume|burn> <sym> <amt> <idem>\n");
            } else if let Some(amt) = vtx_parse_u64(amt_b) {
                let res = if sub == b"consume" {
                    vtx_consume(ep, sym, amt, idem)
                } else {
                    vtx_burn(ep, sym, amt, idem)
                };
                match res {
                    Ok(r) => {
                        print("vtx: ");
                        print_bytes(sub);
                        print(" ok amt=");
                        print_u64(amt);
                        print(" tx=");
                        print_u64(r.tx_id);
                        print(" audit=");
                        print_u64(r.audit_seq);
                        print(" replayed=");
                        print_u64(r.replayed as u64);
                        print("\n");
                    }
                    Err(e) => vtx_print_err(core::str::from_utf8(sub).unwrap_or("op"), e),
                }
            } else {
                print("vtx: amount must be an unsigned integer (no floats)\n");
            }
        }
        b"verify" => match vtx_verify(ep) {
            Ok(r) => {
                print("vtx: VERIFY OK txs=");
                print_u64(r.tx_id);
                print(" circ=");
                print_u64(r.circulating);
                print(" reconciled=");
                print_u64(r.replayed as u64);
                print(" audit_records=");
                print_u64(r.audit_seq);
                print(" tail=");
                vtx_print_hex_bytes(&r.hash_prefix[..8]);
                print("\n");
            }
            Err(e) => vtx_print_err("verify", e),
        },
        b"audit" => {
            let (cnt_b, _) = split_first(rest);
            let want = vtx_parse_u64(cnt_b).unwrap_or(8).min(32);
            if let Ok(st) = vtx_status(ep) {
                let start = st.audit_seq.saturating_sub(want).saturating_add(1).max(1);
                let mut seq = start;
                while seq <= st.audit_seq {
                    if let Ok(r) = vtx_audit_get(ep, seq) {
                        print("vtx: audit seq=");
                        print_u64(r.audit_seq);
                        print(" op=");
                        print_u64(r.op_code as u64);
                        print(" outcome=");
                        print(if r.outcome == 1 { "COMMITTED" } else { "DENIED" });
                        print(" actor=");
                        print_u64(r.actor_id);
                        print(" amt=");
                        print_u64(r.amount);
                        print(" tx=");
                        print_u64(r.tx_id);
                        print(" hash=");
                        vtx_print_hex_bytes(&r.hash_prefix[..6]);
                        print("\n");
                    }
                    seq += 1;
                }
            }
        }
        b"budget" => {
            let (acct, r1) = split_first(rest);
            let (lim_b, _) = split_first(r1);
            if let Some(lim) = vtx_parse_u64(lim_b) {
                match vtx_budget_set(ep, acct, lim) {
                    Ok(r) => {
                        print("vtx: budget set acct=");
                        print_bytes(acct);
                        print(" limit=");
                        print_u64(lim);
                        print(" avail=");
                        print_u64(r.available);
                        print(" spent=");
                        print_u64(r.total);
                        print("\n");
                    }
                    Err(e) => vtx_print_err("budget", e),
                }
            } else {
                print("usage: vtx budget <app> <limit>\n");
            }
        }
        b"cpu" => {
            match vtx_caller_cpu(ep) {
                Ok(sample) => {
                    print("vtx: source=scheduler pid=");
                    print_u64(sample.pid as u64);
                    print(" run_ticks=");
                    print_u64(sample.run_ticks);
                    print(" active_cores=");
                    print_u64(sample.active_cores as u64);
                    print(" smp_enabled=");
                    print_u64(sample.smp_enabled as u64);
                    print(" mem/storage/net/task/ai=unavailable charged=0\n");
                }
                Err(e) => vtx_print_err("cpu", e),
            }
        }
        b"meter" => {
            let (acct, r1) = split_first(rest);
            let (cpu_b, r2) = split_first(r1);
            let (mem_b, r3) = split_first(r2);
            let (disk_b, r4) = split_first(r3);
            let (net_b, r5) = split_first(r4);
            let (ai_b, r6) = split_first(r5);
            let (task_b, _) = split_first(r6);
            if let (Some(cpu), Some(mem), Some(disk), Some(net)) = (
                vtx_parse_u64(cpu_b),
                vtx_parse_u64(mem_b),
                vtx_parse_u64(disk_b),
                vtx_parse_u64(net_b),
            ) {
                let ai = vtx_parse_u64(ai_b).unwrap_or(0) as u16;
                let task = vtx_parse_u64(task_b).unwrap_or(0) as u16;
                match vtx_meter_sync_ex(ep, acct, cpu, mem, disk, net, ai, task) {
                    Ok(r) => {
                        print("vtx: meter acct=");
                        print_bytes(acct);
                        print(" cost=");
                        print_u64(r.amount);
                        print(" spent=");
                        print_u64(r.total);
                        print(" avail=");
                        print_u64(r.available);
                        print(" ai=");
                        print_u64(r.tx_id);
                        print(" task=");
                        print_u64(r.audit_seq);
                        print(" source=manual\n");
                    }
                    Err(e) => vtx_print_err("meter", e),
                }
            } else {
                print("usage: vtx meter <app> <cpu> <mem_k> <disk_k> <net_k> [ai] [task]\n");
            }
        }
        b"resources" => {
            let (acct, _) = split_first(rest);
            if acct.is_empty() {
                print("usage: vtx resources <app>\n");
            } else {
                match vtx_resource_log(ep, acct) {
                    Ok(r) => {
                        print("vtx: resources acct=");
                        print_bytes(acct);
                        print(" limit=");
                        print_u64(r.frozen);
                        print(" spent=");
                        print_u64(r.total);
                        print(" avail=");
                        print_u64(r.available);
                        print(" last_global_manual_sample cpu=");
                        print_u64(r.minted);
                        print(" mem_k=");
                        print_u64(r.consumed);
                        print(" disk_k=");
                        print_u64(r.circulating);
                        print(" net_k=");
                        print_u64(r.max_supply);
                        print(" ai=");
                        print_u64(r.tx_id);
                        print("\n");
                    }
                    Err(e) => vtx_print_err("resources", e),
                }
            }
        }
        _ => vtx_help(),
    }
    let _ = cap_close(ep);
}

fn cmd_aurum(arg: &[u8]) {
    let (sub, rest) = split_first(arg);
    if sub == b"help" {
        print("AURUM IV Native (svc_aurum Olm-v3 + V-Vault, production_clearance=false):\n");
        print("  aurum status | diag                   live AURUM status & Vault ACL diagnostics\n");
        print("  aurum init <name>                     generate V-ID + Olm Ed25519/X25519 keys\n");
        print("  aurum prekey                          export Olm v3 prekey bundle\n");
        print("  aurum bind <vid>|<x25519>|<ed25519>   establish 1:1 unique binding\n");
        print("  aurum unbind | verify                 release or inspect unique binding\n");
        print("  aurum domain <alias>                  set private aurum:// domain\n");
        print("  aurum chat <text> | chats             Olm v3 encrypt/send or list chat\n");
        print("  aurum letter <text> | letters         Olm v3 encrypt/send or list letter\n");
        print("  aurum open <envelope>                 Olm v3 decrypt incoming envelope\n");
        print("  aurum mem <title>|<body> | mems       add or list persistent encrypted memories\n");
        print("  aurum book | compile | export         1-year LIBER MEMORIAE & data export\n");
        print("  aurum fed-send <node>|<kind>|<msg>    send Olm v3 over aurum:// federation\n");
        print("  aurum fed-poll                        poll isolated aurum:// federation inbox\n");
        return;
    }
    let cap = svc_lookup(AURUM_SVC_NAME);
    if cap <= 0 {
        print("aurum: service veltrix.aurum unavailable\n");
        return;
    }
    let ep = cap as u32;
    if sub.is_empty() || sub == b"status" {
        match aurum_status(ep) {
            Ok(st) => {
                print("aurum: init=");
                print_u64(st.initialized as u64);
                print(" bound=");
                print_u64(st.bound as u64);
                print(" msgs=");
                print_u64(st.msg_count as u64);
                print(" letters=");
                print_u64(st.letter_count as u64);
                print(" mems=");
                print_u64(st.memory_count as u64);
                print(" ratchet_tx=");
                print_u64(st.olm_ratchet_tx as u64);
                print(" ratchet_rx=");
                print_u64(st.olm_ratchet_rx as u64);
                print(" otks=");
                print_u64(st.olm_otk_count as u64);
                print(" denies=");
                print_u64(st.auth_denies as u64);
                print(" prod_clearance=");
                print_u64(st.production_clearance as u64);
                print("\n");
            }
            Err(e) => print_err("aurum status", e),
        }
        let _ = cap_close(ep);
        return;
    }
    let claim_rc = aurum_claim_owner(ep);
    if claim_rc != E_OK && claim_rc != 0 {
        print_err("aurum claim_owner", claim_rc);
        let _ = cap_close(ep);
        return;
    }
    let op_opt: Option<(u64, &[u8])> = match sub {
        b"init" => Some((AURUM_OP_INIT_ID, trim_ascii(rest))),
        b"prekey" => Some((AURUM_OP_OLM_PREKEY, b"")),
        b"bind" => Some((AURUM_OP_BIND, trim_ascii(rest))),
        b"unbind" => Some((AURUM_OP_UNBIND, b"")),
        b"verify" => Some((AURUM_OP_VERIFY_BINDING, b"")),
        b"domain" => Some((AURUM_OP_DOMAIN_ALIAS, trim_ascii(rest))),
        b"chat" => Some((AURUM_OP_CHAT_SEND, trim_ascii(rest))),
        b"chats" => Some((AURUM_OP_CHAT_LIST, b"")),
        b"letter" => Some((AURUM_OP_LETTER_SEND, trim_ascii(rest))),
        b"letters" => Some((AURUM_OP_LETTER_LIST, b"")),
        b"open" => Some((AURUM_OP_OPEN_MSG, trim_ascii(rest))),
        b"mem" => Some((AURUM_OP_MEMORY_ADD, trim_ascii(rest))),
        b"mems" => Some((AURUM_OP_MEMORY_LIST, b"")),
        b"book" => Some((AURUM_OP_BOOK_STATUS, b"")),
        b"compile" => Some((AURUM_OP_BOOK_COMPILE, b"")),
        b"export" => Some((AURUM_OP_EXPORT_DATA, trim_ascii(rest))),
        b"fed-send" => Some((AURUM_OP_FED_SEND, trim_ascii(rest))),
        b"fed-poll" => Some((AURUM_OP_FED_POLL, b"")),
        b"diag" => Some((AURUM_OP_DIAGNOSTICS, b"")),
        _ => None,
    };
    if let Some((op, pay)) = op_opt {
        let mut resp = alloc::vec![0u8; 8192];
        match aurum_call_shm(ep, op, pay, &mut resp) {
            Ok(n) => {
                print_safe(&resp[..n]);
                print("\n");
            }
            Err(e) => print_err("aurum", e),
        }
    } else {
        print("unknown aurum subcommand (type 'aurum help')\n");
    }
    let _ = cap_close(ep);
}

fn cmd_media(arg: &[u8]) {
    let (sub, rest) = split_first(arg);
    if sub == b"help" {
        print("V-Lens Native Media (svc_media + VirtIO-Sound + Capture):\n");
        print("  media status             VirtIO-Sound + capture + privacy gate status\n");
        print("  media perm <0|1> [priv]  grant/revoke audio perm (priv=1 -> private gate)\n");
        print("  media tone [hz] [ms]     play PCM tone via VirtIO-Sound\n");
        print("  media mic                capture VirtIO-Sound RX PCM & RMS level\n");
        print("  media capture            request compositor screen capture buffer (RGB565)\n");
        print("  media submit             submit an RGB565 test pattern via V-SHM\n  media poll               read the latest permitted RGB565 frame\n");
        return;
    }
    let cap = svc_lookup(MEDIA_SVC_NAME);
    if cap <= 0 {
        print("media: service veltrix.media unavailable\n");
        return;
    }
    let ep = cap as u32;
    let mut req = IpcMsg::empty();
    let mut rep = IpcMsg::empty();
    match sub {
        b"" | b"status" => {
            req.tag = MEDIA_OP_CAPS;
            if ipc_call(ep, &req, &mut rep) == E_OK && rep.tag == 0 && rep.len >= 32 {
                let present = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]);
                let rate = u32::from_le_bytes([rep.data[4], rep.data[5], rep.data[6], rep.data[7]]);
                let ch_bits = u32::from_le_bytes([rep.data[8], rep.data[9], rep.data[10], rep.data[11]]);
                let has_wm = u32::from_le_bytes([rep.data[12], rep.data[13], rep.data[14], rep.data[15]]);
                let cam_hw = u32::from_le_bytes([rep.data[16], rep.data[17], rep.data[18], rep.data[19]]);
                let priv_call = u32::from_le_bytes([rep.data[20], rep.data[21], rep.data[22], rep.data[23]]);
                let denies = u32::from_le_bytes([rep.data[24], rep.data[25], rep.data[26], rep.data[27]]);
                let frame_seq = u32::from_le_bytes([rep.data[28], rep.data[29], rep.data[30], rep.data[31]]);
                let mut ai = AudioInfo::empty();
                let mut sreq = IpcMsg::empty();
                sreq.tag = MEDIA_OP_AUDIO_STATUS;
                let mut srep = IpcMsg::empty();
                if ipc_call(ep, &sreq, &mut srep) == E_OK && srep.tag == 0 && (srep.len as usize) >= core::mem::size_of::<AudioInfo>() {
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            srep.data.as_ptr(),
                            (&mut ai as *mut AudioInfo) as *mut u8,
                            core::mem::size_of::<AudioInfo>(),
                        );
                    }
                }
                print("media: sound_hw=");
                print_u64(present as u64);
                print(" rate=");
                print_u64(rate as u64);
                print(" ch=");
                print_u64((ch_bits & 0xFFFF) as u64);
                print(" wm=");
                print_u64(has_wm as u64);
                print(" aurum_private=");
                print_u64(priv_call as u64);
                print(" denies=");
                print_u64(denies as u64);
                print(" tx_bytes=");
                print_u64(ai.tx_bytes);
                print(" rx_bytes=");
                print_u64(ai.rx_bytes);
                print(" frames=");
                print_u64(frame_seq as u64);
                print(" camera_hw=");
                print_u64(cam_hw as u64);
                print("\n");
            } else {
                print_err("media status", rep.tag as i64);
            }
        }
        b"perm" => {
            let (allow_b, r1) = split_first(rest);
            let (priv_b, _) = split_first(r1);
            req.tag = MEDIA_OP_AUDIO_PERM;
            req.data[0] = if allow_b == b"1" { 1 } else { 0 };
            req.data[1] = if priv_b == b"1" || priv_b == b"priv" { 1 } else { 0 };
            req.len = 2;
            let rc = ipc_call(ep, &req, &mut rep);
            if rc == E_OK && rep.tag == 0 {
                print("media: perm updated\n");
            } else {
                print_err("media perm", if rc != E_OK { rc } else { rep.tag as i64 });
            }
        }
        b"tone" => {
            let (hz_b, r1) = split_first(rest);
            let (ms_b, _) = split_first(r1);
            let hz = vtx_parse_u64(hz_b).unwrap_or(440) as u32;
            let ms = vtx_parse_u64(ms_b).unwrap_or(40) as u32;
            req.tag = MEDIA_OP_PLAY_TONE;
            req.data[0..4].copy_from_slice(&hz.to_le_bytes());
            req.data[4..8].copy_from_slice(&ms.to_le_bytes());
            req.len = 8;
            let rc = ipc_call(ep, &req, &mut rep);
            if rc == E_OK && rep.tag == 0 {
                let wrote = if rep.len >= 4 {
                    u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]])
                } else {
                    0
                };
                print("media: tone played ok bytes=");
                print_u64(wrote as u64);
                print("\n");
            } else {
                print_err("media tone", if rc != E_OK { rc } else { rep.tag as i64 });
            }
        }
        b"mic" => {
            req.tag = MEDIA_OP_MIC_TEST;
            let rc = ipc_call(ep, &req, &mut rep);
            if rc == E_OK && rep.tag == 0 && rep.len >= 16 {
                let rx_n = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]);
                let rms = u32::from_le_bytes([rep.data[4], rep.data[5], rep.data[6], rep.data[7]]);
                print("media: mic rx_bytes=");
                print_u64(rx_n as u64);
                print(" rms=");
                print_u64(rms as u64);
                print("\n");
            } else {
                print_err("media mic", if rc != E_OK { rc } else { rep.tag as i64 });
            }
        }
        b"capture" | b"poll" => {
            let rw = 160u32;
            let rh = 90u32;
            let bytes = (rw * rh * 2) as usize;
            let shm = shm_create(bytes);
            if shm <= 0 {
                print_err("media capture shm", shm);
            } else {
                let shm_cap = shm as u32;
                req.tag = if sub == b"poll" { MEDIA_OP_FRAME_POLL } else { MEDIA_OP_CAPTURE_SCREEN };
                req.cap = shm_cap;
                req.data[0..4].copy_from_slice(&rw.to_le_bytes());
                req.data[4..8].copy_from_slice(&rh.to_le_bytes());
                req.len = 8;
                let rc = ipc_call(ep, &req, &mut rep);
                if rc == E_OK && rep.tag == 0 && rep.len >= 12 {
                    let w = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]);
                    let h = u32::from_le_bytes([rep.data[4], rep.data[5], rep.data[6], rep.data[7]]);
                    let ob = u32::from_le_bytes([rep.data[8], rep.data[9], rep.data[10], rep.data[11]]);
                    print(if sub == b"poll" { "media: latest frame " } else { "media: captured frame " });
                    print_u64(w as u64);
                    print("x");
                    print_u64(h as u64);
                    print(" bytes=");
                    print_u64(ob as u64);
                    print("\n");
                } else if sub == b"poll" && rc == E_OK && rep.tag as i64 == E_AGAIN {
                    print("media: no frame available\n");
                } else {
                    print_err(if sub == b"poll" { "media poll" } else { "media capture" }, if rc != E_OK { rc } else { rep.tag as i64 });
                }
                let _ = cap_close(shm_cap);
            }
        }
        b"submit" => {
            let rw = 160u32;
            let rh = 90u32;
            let bytes = (rw * rh * 2) as usize;
            let shm = shm_create(bytes);
            if shm <= 0 {
                print_err("media submit shm", shm);
            } else {
                let shm_cap = shm as u32;
                let va = shm_map(shm_cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
                if va > 0 {
                    let slice = unsafe { core::slice::from_raw_parts_mut(va as usize as *mut u8, bytes) };
                    for i in 0..bytes {
                        slice[i] = ((i * 7) & 0xff) as u8;
                    }
                    let _ = shm_unmap(va as usize);
                }
                req.tag = MEDIA_OP_FRAME_SUBMIT;
                req.cap = shm_cap;
                req.data[0..4].copy_from_slice(&rw.to_le_bytes());
                req.data[4..8].copy_from_slice(&rh.to_le_bytes());
                req.data[8..12].copy_from_slice(&(bytes as u32).to_le_bytes());
                req.len = 12;
                let rc = ipc_call(ep, &req, &mut rep);
                let _ = cap_close(shm_cap);
                if rc == E_OK && rep.tag == 0 && rep.len >= 4 {
                    let seq = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]);
                    print("media: frame submitted seq=");
                    print_u64(seq as u64);
                    print(" bytes=");
                    print_u64(bytes as u64);
                    print("\n");
                } else {
                    print_err("media submit", if rc != E_OK { rc } else { rep.tag as i64 });
                }
            }
        }
        _ => print("unknown media subcommand (type 'media help')\n"),
    }
    let _ = cap_close(ep);
}

fn domain_call(fed_ep: u32, op: u64, req: &[u8]) {
    let mut resp = alloc::vec![0u8; 1024];
    match fed_call_shm(fed_ep, op, req, &mut resp) {
        Ok(n) => {
            print_safe(&resp[..n]);
            print("\n");
        }
        Err(e) => print_err("domain", e),
    }
}

fn domain_ensure_create(fed_ep: u32) -> bool {
    if fed_claim_admin(fed_ep) != E_OK {
        print_err("domain claim", E_PERM);
        return false;
    }
    fed_grant_app(fed_ep, getpid(), FED_CAP_ALL | FED_CAP_DOMAIN_CREATE, 0) == E_OK
}

fn spawn_elf(init_ep: u32, path: &[u8]) -> Option<u32> {
    let req = IpcMsg::from_bytes(INIT_OP_SPAWN_ELF, path);
    let mut rep = IpcMsg::empty();
    if ipc_call(init_ep, &req, &mut rep) < 0 || rep.tag != 0 || rep.len < 4 {
        None
    } else {
        Some(u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]))
    }
}

fn wait_elf(init_ep: u32, pid: u32) -> i32 {
    let mut wreq = IpcMsg::empty();
    wreq.tag = INIT_OP_WAIT_CHILD;
    wreq.len = 4;
    wreq.data[0..4].copy_from_slice(&pid.to_le_bytes());
    let mut wrep = IpcMsg::empty();
    let wrc = ipc_call(init_ep, &wreq, &mut wrep);
    if wrc >= 0 && wrep.tag == 0 && wrep.len >= 8 {
        u32::from_le_bytes([wrep.data[4], wrep.data[5], wrep.data[6], wrep.data[7]]) as i32
    } else {
        -1
    }
}

fn domain_spawn(fed_ep: u32, init_ep: u32, path: &[u8], caps: u32) {
    let req = IpcMsg::from_bytes(INIT_OP_SPAWN_ELF, path);
    let mut rep = IpcMsg::empty();
    if ipc_call(init_ep, &req, &mut rep) < 0 || rep.tag != 0 || rep.len < 4 {
        print("domain: spawn failed\n");
        return;
    }
    let cpid = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]);
    sleep_ms(30);
    let grc = fed_grant_app(fed_ep, cpid, caps, 0);
    let mut wreq = IpcMsg::empty();
    wreq.tag = INIT_OP_WAIT_CHILD;
    wreq.len = 4;
    wreq.data[0..4].copy_from_slice(&cpid.to_le_bytes());
    let mut wrep = IpcMsg::empty();
    let wrc = ipc_call(init_ep, &wreq, &mut wrep);
    let exit_code = if wrc >= 0 && wrep.tag == 0 && wrep.len >= 8 {
        u32::from_le_bytes([wrep.data[4], wrep.data[5], wrep.data[6], wrep.data[7]]) as i32
    } else {
        -1
    };
    print("domain: spawn grant_rc=");
    print_i64(grc);
    print(" exit=");
    print_i64(exit_code as i64);
    print("\n");
}

fn cmd_domain(vfs_ep: u32, init_ep: u32, arg: &[u8]) {
    let Some(fed_ep) = wait_for_service(FED_SVC_NAME, 2000) else {
        print("domain: svc_federation missing\n");
        return;
    };
    if !domain_ensure_create(fed_ep) {
        let _ = cap_close(fed_ep);
        return;
    }
    let (sub, rest) = split_first(arg);
    match sub {
        b"create" => {
            let (name, r1) = split_first(rest);
            let (vis, r2) = split_first(r1);
            let (life, r3) = split_first(r2);
            let (budget, r4) = split_first(r3);
            let (parent, secret) = split_first(r4);
            if name.is_empty() || vis.is_empty() || life.is_empty() || budget.is_empty() || parent.is_empty() {
                print("usage: domain create <name> <public|restricted|private> <persistent|temporary|task|session|contract> <budget> <parent|-> <secret>\n");
            } else {
                let mut req = alloc::vec::Vec::new();
                for part in [name, vis, life, budget, parent, secret] {
                    if !req.is_empty() {
                        req.push(b'|');
                    }
                    req.extend_from_slice(part);
                }
                domain_call(fed_ep, FED_OP_DOMAIN_CREATE, &req);
            }
        }
        b"discover" => domain_call(fed_ep, FED_OP_DOMAIN_DISCOVER, trim_ascii(rest)),
        b"list" => domain_call(fed_ep, FED_OP_DOMAIN_DISCOVER, b""),
        b"read" => domain_call(fed_ep, FED_OP_DOMAIN_READ, trim_ascii(rest)),
        b"children" => domain_call(fed_ep, FED_OP_DOMAIN_CHILDREN, trim_ascii(rest)),
        b"member" => {
            let (id, principal) = split_first(rest);
            if id.is_empty() || principal.is_empty() {
                print("usage: domain member <domain_id> <principal>\n");
            } else {
                let mut req = alloc::vec::Vec::new();
                req.extend_from_slice(id);
                req.push(b'|');
                req.extend_from_slice(principal);
                domain_call(fed_ep, FED_OP_DOMAIN_MEMBER, &req);
            }
        }
        b"child" => {
            let parent = trim_ascii(rest);
            if parent.is_empty() {
                print("usage: domain child <parent_id>\n");
            } else if vfs_write_file(vfs_ep, "/data/domain_job", parent) < 0 {
                print("domain: failed to write /data/domain_job\n");
            } else {
                domain_spawn(fed_ep, init_ep, b"/bin/u_domain_child", FED_CAP_DOMAIN_CREATE);
            }
        }
        b"restrict" => {
            let (id, secret) = split_first(rest);
            if id.is_empty() || secret.is_empty() {
                print("usage: domain restrict <domain_id> <new_secret>\n");
            } else {
                let mut req = alloc::vec::Vec::new();
                req.extend_from_slice(id);
                req.push(b'|');
                req.extend_from_slice(secret);
                domain_call(fed_ep, FED_OP_DOMAIN_RESTRICT, &req);
            }
        }
        b"treaty" => {
            let (local, r1) = split_first(rest);
            let (peer_node, peer_domain) = split_first(r1);
            let peer_domain = trim_ascii(peer_domain);
            if local.is_empty() || peer_node.is_empty() || peer_domain.is_empty() {
                print("usage: domain treaty <local_root> <peer_node> <peer_root>\n");
            } else {
                let mut req = alloc::vec::Vec::new();
                req.extend_from_slice(local);
                req.push(b'|');
                req.extend_from_slice(peer_node);
                req.push(b'|');
                req.extend_from_slice(peer_domain);
                domain_call(fed_ep, FED_OP_DOMAIN_TREATY, &req);
            }
        }
        b"race" => {
            let parent = trim_ascii(rest);
            if parent.is_empty() {
                print("usage: domain race <parent_id>\n");
            } else if vfs_write_file(vfs_ep, "/data/domain_race", parent) < 0 {
                print("domain: failed to write race job\n");
            } else {
                let mut pids = [0u32; 2];
                let mut spawned = true;
                for slot in 0..2 {
                    match spawn_elf(init_ep, b"/bin/u_domain_racer") {
                        Some(pid) => pids[slot] = pid,
                        None => {
                            spawned = false;
                            break;
                        }
                    }
                }
                if spawned {
                    sleep_ms(30);
                    for pid in pids {
                        let granted = fed_grant_app(fed_ep, pid, FED_CAP_DOMAIN_CREATE, 0);
                        print("domain: racer pid=");
                        print_u64(pid as u64);
                        print(" grant=");
                        print_i64(granted);
                        print("\n");
                    }
                    for pid in pids {
                        print("domain: racer exit=");
                        print_i64(wait_elf(init_ep, pid) as i64);
                        print("\n");
                    }
                } else {
                    print("domain: racer spawn failed\n");
                }
            }
        }
        b"pidreuse" => {
            if let Some(holder) = spawn_elf(init_ep, b"/bin/u_pid_holder") {
                sleep_ms(30);
                let granted = fed_grant_app(fed_ep, holder, FED_CAP_ALL | FED_CAP_DOMAIN_CREATE, 0);
                print("domain: holder pid=");
                print_u64(holder as u64);
                print(" grant=");
                print_i64(granted);
                print(" exit=");
                print_i64(wait_elf(init_ep, holder) as i64);
                print("\n");
                domain_call(fed_ep, FED_OP_DOMAIN_DISCOVER, b"");
                print("domain: pid reuse arm=");
                print_i64(arm_pid_reuse(holder));
                print("\n");
                if let Some(outsider) = spawn_elf(init_ep, b"/bin/u_pid_outsider") {
                    print("domain: outsider exit=");
                    print_i64(wait_elf(init_ep, outsider) as i64);
                    print("\n");
                } else {
                    print("domain: outsider spawn failed\n");
                }
            } else {
                print("domain: holder spawn failed\n");
            }
        }
        b"outsider" => {
            let id = trim_ascii(rest);
            if id.is_empty() {
                print("usage: domain outsider <domain_id>\n");
            } else if vfs_write_file(vfs_ep, "/data/domain_outsider.job", id) < 0 {
                print("domain: failed to write outsider job\n");
            } else {
                domain_spawn(fed_ep, init_ep, b"/bin/u_domain_outsider", FED_CAP_STATUS);
            }
        }
        _ => print("usage: domain create|discover|list|read|children|member|child|outsider|restrict|treaty|race|pidreuse\n"),
    }
    let _ = cap_close(fed_ep);
}

fn execute_line(
    last_udp: &mut Option<u8>,
    vfs_ep: u32,
    init_ep: u32,
    net_ep: Option<u32>,
    log_ep: Option<u32>,
    line: &[u8],
) -> bool {
    let (cmd, arg) = split_first(line);
    if cmd.is_empty() {
        return true;
    }
    match cmd {
        b"help" => cmd_help(),
        b"version" | b"uname" => cmd_version(),
        b"date" => cmd_date(),
        b"echo" => {
            print_bytes(arg);
            print("\n");
        }
        b"uptime" => cmd_uptime(),
        b"mem" => cmd_mem(),
        b"res" => cmd_res(vfs_ep, net_ep),
        b"ps" => cmd_ps(),
        b"services" => cmd_services(),
        b"service" => cmd_service(init_ep, arg),
        b"app" => cmd_app(vfs_ep, init_ep, arg),
        b"vmail" => cmd_vmail(vfs_ep, init_ep, arg),
        b"domain" => cmd_domain(vfs_ep, init_ep, arg),
        b"aurum" => cmd_aurum(arg),
        b"media" => cmd_media(arg),
        b"vtx" => cmd_vtx(arg),
        b"ls" => cmd_ls(vfs_ep, arg),
        b"cat" => cmd_cat(vfs_ep, arg),
        b"write" => cmd_write(vfs_ep, arg),
        b"cp" => cmd_cp(vfs_ep, arg),
        b"mv" => cmd_mv(vfs_ep, arg),
        b"rm" => cmd_rm(vfs_ep, arg),
        b"mkdir" => cmd_mkdir(vfs_ep, arg),
        b"stat" => cmd_stat(vfs_ep, arg),
        b"sync" => cmd_sync(vfs_ep),
        b"pkg" => cmd_pkg(vfs_ep, init_ep, net_ep, log_ep, arg),
        b"sys" => cmd_sys(vfs_ep, log_ep, arg),
        b"config" => cmd_config(vfs_ep, log_ep, arg),
        b"net" => cmd_net(net_ep, arg, last_udp),
        b"rng" => cmd_rng(),
        b"dmesg" => cmd_log(log_ep, b"dump"),
        b"log" => cmd_log(log_ep, arg),
        b"run" => cmd_run(init_ep, arg),
        b"clear" => print("\x1b[2J\x1b[H"),
        b"reboot" => cmd_power(vfs_ep, log_ep, true),
        b"shutdown" => cmd_power(vfs_ep, log_ep, false),
        b"exit" => {
            print("[v_shell] exiting\n");
            return false;
        }
        _ => {
            print("unknown command: ");
            print_bytes(cmd);
            print(" (type 'help')\n");
        }
    }
    true
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let Some(vfs_ep) = wait_for_service("veltrix.vfs", 3000) else {
        print("[v_shell] FATAL: veltrix.vfs unavailable\n");
        exit(1);
    };
    let Some(init_ep) = wait_for_service("veltrix.init", 3000) else {
        print("[v_shell] FATAL: veltrix.init unavailable\n");
        exit(2);
    };
    let mut last_udp = None;
    let net_ep = wait_for_service("veltrix.net", 200);
    let log_ep = wait_for_service("veltrix.log", 200);
    match wait_for_service(PKG_SVC_NAME, 15000) {
        Some(cap) => {
            let _ = cap_close(cap);
        }
        None => print("[v_shell] WARN: veltrix.pkg not ready; package recovery may still be running\n"),
    }

    print("[v_shell] Veltrix Shell ready (pid=");
    print_u64(getpid() as u64);
    print("). Type 'help' for commands.\n");

    let mut line = [0u8; MAX_LINE];
    loop {
        print("veltrix> ");
        let mut over = false;
        let len = read_line(&mut line[..], true, &mut over);
        if over {
            print("(line too long; ignored)\n");
            continue;
        }
        if !execute_line(&mut last_udp, vfs_ep, init_ep, net_ep, log_ep, &line[..len]) {
            exit(0);
        }
    }
}
