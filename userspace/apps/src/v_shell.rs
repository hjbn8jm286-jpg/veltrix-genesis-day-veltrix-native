#![no_std]
#![no_main]

//! Foundation F06 — Real Userspace Interactive Shell (`v_shell`, loaded from `/bin/v_shell`).
//! Every command reads live kernel / V-FS / V-Init state — zero simulated/preset demo data.
//! Commands: help, version, ls, cat, ps, mem, uptime, services, run, clear,
//!           write, rm, mkdir, stat, sync, exit.

use libveltrix::*;

const MAX_LINE: usize = 128;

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
    print("Veltrix V-Shell commands (live system state):\n");
    print("  help                 show this help\n");
    print("  version              kernel version & architecture\n");
    print("  ls [dir]             list directory (/, /boot, /bin, /data)\n");
    print("  cat <path>           read & print file via V-FS + V-SHM\n");
    print("  write <path> <text>  create/write file on /data\n");
    print("  rm <path>            delete file on /data\n");
    print("  mkdir <path>         create directory entry on /data\n");
    print("  stat <path>          file metadata & CRC32\n");
    print("  sync                 flush persistent data volume\n");
    print("  ps                   list live kernel/user processes\n");
    print("  mem                  live PMM, SHM & task counters\n");
    print("  uptime               live kernel uptime (ms)\n");
    print("  services             list registered Nexus services\n");
    print("  vmail [status]       query live V-Mail native service status\n");
    print("  run <path>           load & execute external ELF64 via V-Loader\n");
    print("  clear                clear terminal\n");
    print("  exit                 exit shell\n");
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

fn cmd_ps() {
    print("PID   STATE    TICKS    NAME\n");
    for slot in 0..32usize {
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
    for slot in 0..16usize {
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

fn cmd_vmail(_arg: &[u8]) {
    let cap = svc_lookup("veltrix.vmail");
    if cap <= 0 {
        print("vmail: service veltrix.vmail unavailable\n");
        return;
    }
    let vmail_ep = cap as u32;
    match vmail_status(vmail_ep) {
        Ok(st) => {
            print("vmail: mode=");
            match st.security_mode {
                VMAIL_MODE_LOCAL_SEALED => print("LOCAL_SEALED"),
                VMAIL_MODE_TREATY_HPKE_MLS => print("TREATY_HPKE_MLS(reserved)"),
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
        Err(e) => {
            print("vmail: status failed err=");
            print_i64(e);
            print("\n");
        }
    }
    let _ = cap_close(vmail_ep);
}

fn execute_line(vfs_ep: u32, init_ep: u32, line: &[u8]) -> bool {
    let (cmd, arg) = split_first(line);
    if cmd.is_empty() {
        return true;
    }
    match cmd {
        b"help" => cmd_help(),
        b"version" => cmd_version(),
        b"uptime" => cmd_uptime(),
        b"mem" => cmd_mem(),
        b"ps" => cmd_ps(),
        b"services" => cmd_services(),
        b"vmail" => cmd_vmail(arg),
        b"ls" => cmd_ls(vfs_ep, arg),
        b"cat" => cmd_cat(vfs_ep, arg),
        b"write" => cmd_write(vfs_ep, arg),
        b"rm" => cmd_rm(vfs_ep, arg),
        b"mkdir" => cmd_mkdir(vfs_ep, arg),
        b"stat" => cmd_stat(vfs_ep, arg),
        b"sync" => cmd_sync(vfs_ep),
        b"run" => cmd_run(init_ep, arg),
        b"clear" => print("\x1b[2J\x1b[H"),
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

    print("[v_shell] Veltrix Shell ready (pid=");
    print_u64(getpid() as u64);
    print("). Type 'help' for commands.\n");

    let mut line = [0u8; MAX_LINE];
    let mut len = 0usize;
    let mut rx = [0u8; 32];

    print("veltrix> ");
    loop {
        let n = console_read(&mut rx, true);
        if n <= 0 {
            sleep_ms(10);
            continue;
        }
        for i in 0..(n as usize) {
            let b = rx[i];
            if b == b'\r' || b == b'\n' {
                print("\n");
                let keep = execute_line(vfs_ep, init_ep, &line[..len]);
                len = 0;
                if !keep {
                    exit(0);
                }
                print("veltrix> ");
            } else if b == 0x08 || b == 0x7f {
                if len > 0 {
                    len -= 1;
                    print("\x08 \x08");
                }
            } else if b >= 0x20 && b < 0x7f && len < MAX_LINE {
                line[len] = b;
                len += 1;
                print_bytes(&[b]);
            }
        }
    }
}
