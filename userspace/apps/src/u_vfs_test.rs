#![no_std]
#![no_main]

//! Foundation F02, F03, F04, F07 End-to-End Verification Client:
//! - Verifies V-FS read-only boot volume (`/boot/motd.txt`, seek, listdir, RO write rejection)
//! - Verifies V-Loader external ELF64 execution (`/bin/u_ext_hello`, `/bin/u_ext_calc`)
//! - Verifies V-Loader rejects corrupt/W+X/wrong-arch/kernel-VA on-disk ELFs
//! - Verifies V-Init bounded restart policy (`total_restarts >= 3`, `restart_capped >= 1`)
//! - Verifies F07 persistent writable `/data` volume (create, write, read, seek, unlink, mkdir,
//!   disk-full handling, and persistent reboot marker check/creation).

use libveltrix::*;

fn run_ext(init_ep: u32, path: &str) -> Result<(u32, i32, u32), i64> {
    let req = IpcMsg::from_bytes(INIT_OP_RUN_ELF, path.as_bytes());
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(init_ep, &req, &mut rep);
    if rc < 0 {
        return Err(rc);
    }
    if rep.tag != 0 {
        return Err(rep.tag as i64);
    }
    let pid = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]);
    let code = u32::from_le_bytes([rep.data[4], rep.data[5], rep.data[6], rep.data[7]]) as i32;
    let faulted = u32::from_le_bytes([rep.data[8], rep.data[9], rep.data[10], rep.data[11]]);
    Ok((pid, code, faulted))
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let Some(vfs_ep) = wait_for_service("veltrix.vfs", 3000) else {
        print("[user:vfs] FAIL no veltrix.vfs\n");
        exit(1);
    };
    let Some(init_ep) = wait_for_service("veltrix.init", 3000) else {
        print("[user:vfs] FAIL no veltrix.init\n");
        exit(2);
    };

    // ---- 1. F02 Read-only boot volume checks ----
    let Ok((fd, size, flags)) = vfs_open(vfs_ep, "/boot/motd.txt") else {
        print("[user:vfs] FAIL open /boot/motd.txt\n");
        exit(3);
    };
    if size == 0 || (flags & VFS_FLAG_READONLY) == 0 {
        print("[user:vfs] FAIL motd flags/size\n");
        exit(4);
    }
    let shm = shm_create(4096) as u32;
    let va = shm_map(shm, 0, SHM_MAP_READ | SHM_MAP_WRITE) as usize;
    let Ok(n1) = vfs_read_shm(vfs_ep, fd, size, shm) else {
        print("[user:vfs] FAIL read motd\n");
        exit(5);
    };
    let content = unsafe { core::slice::from_raw_parts(va as *const u8, n1 as usize) };
    if n1 != size || !content.starts_with(b"Veltrix") {
        print("[user:vfs] FAIL motd content mismatch\n");
        exit(6);
    }
    // Seek test: seek to offset 8 and read remaining bytes
    if vfs_seek(vfs_ep, fd, 8) != E_OK {
        print("[user:vfs] FAIL seek\n");
        exit(7);
    }
    let Ok(n2) = vfs_read_shm(vfs_ep, fd, 16, shm) else {
        print("[user:vfs] FAIL seek read\n");
        exit(8);
    };
    if n2 == 0 {
        print("[user:vfs] FAIL seek read 0\n");
        exit(9);
    }
    // Write to read-only boot file MUST fail with E_PERM
    if vfs_write_shm(vfs_ep, fd, 4, shm) != Err(E_PERM) {
        print("[user:vfs] FAIL write to RO boot file allowed\n");
        exit(10);
    }
    let _ = vfs_close(vfs_ep, fd);
    if vfs_create(vfs_ep, "/boot/illegal.txt") != E_PERM {
        print("[user:vfs] FAIL create in /boot allowed\n");
        exit(11);
    }

    // Directory enumeration check
    let mut name_buf = [0u8; 40];
    let mut bin_count = 0u32;
    while vfs_listdir(vfs_ep, "/bin", bin_count, &mut name_buf).is_ok() {
        bin_count += 1;
    }
    if bin_count < 4 {
        print("[user:vfs] FAIL /bin listdir too few entries\n");
        exit(12);
    }
    print("[user:vfs] PASS bootfs_ro_read_seek_listdir bin_entries=");
    print_u64(bin_count as u64);
    print("\n");

    // ---- 2. F03 External ELF64 execution & bad ELF rejection ----
    match run_ext(init_ep, "/bin/u_ext_hello") {
        Ok((_pid, 0, 0)) => {}
        _ => {
            print("[user:vfs] FAIL run /bin/u_ext_hello\n");
            exit(13);
        }
    }
    match run_ext(init_ep, "/bin/u_ext_calc") {
        Ok((_pid, 0, 0)) => {}
        _ => {
            print("[user:vfs] FAIL run /bin/u_ext_calc\n");
            exit(14);
        }
    }
    // Reject corrupted, W+X, wrong-arch, and kernel-VA on-disk ELFs!
    let bad_elfs = [
        "/boot/bad_magic.elf",
        "/boot/bad_wx.elf",
        "/boot/bad_arch.elf",
        "/boot/bad_kaddr.elf",
    ];
    for p in bad_elfs {
        match run_ext(init_ep, p) {
            Err(E_INVAL) => {}
            other => {
                print("[user:vfs] FAIL bad elf not rejected: ");
                print(p);
                print("\n");
                let _ = other;
                exit(15);
            }
        }
    }
    print("[user:vfs] PASS external_elf_run_and_bad_elf_rejected\n");

    // ---- 3. F04 V-Init status & bounded restart verification ----
    let mut ireq = IpcMsg::empty();
    ireq.tag = INIT_OP_STATUS;
    let mut irep = IpcMsg::empty();
    if ipc_call(init_ep, &ireq, &mut irep) != E_OK || irep.tag != 0 {
        print("[user:vfs] FAIL init status\n");
        exit(16);
    }
    let spawned = u32::from_le_bytes([irep.data[0], irep.data[1], irep.data[2], irep.data[3]]);
    let restarts = u32::from_le_bytes([irep.data[4], irep.data[5], irep.data[6], irep.data[7]]);
    let active = u32::from_le_bytes([irep.data[8], irep.data[9], irep.data[10], irep.data[11]]);
    let capped = u32::from_le_bytes([irep.data[12], irep.data[13], irep.data[14], irep.data[15]]);
    if active < 2 || restarts < 3 || capped < 1 {
        print("[user:vfs] FAIL init policy active=");
        print_u64(active as u64);
        print(" restarts=");
        print_u64(restarts as u64);
        print(" capped=");
        print_u64(capped as u64);
        print("\n");
        exit(17);
    }
    print("[user:vfs] PASS v_init_supervision spawned=");
    print_u64(spawned as u64);
    print(" restarts=");
    print_u64(restarts as u64);
    print(" capped=");
    print_u64(capped as u64);
    print("\n");

    // ---- 4. F07 Persistent Writable Data Volume (`/data`) ----
    // Check if persistent marker from a PRIOR boot already exists!
    if let Ok((pfd, psize, _)) = vfs_open(vfs_ep, "/data/persist_boot.txt") {
        if let Ok(pn) = vfs_read_shm(vfs_ep, pfd, psize, shm) {
            let pb = unsafe { core::slice::from_raw_parts(va as *const u8, pn as usize) };
            if pb == b"VELTRIX_PERSIST_OK_005" {
                print("[user:vfs] PERSIST_SURVIVED_REBOOT ok\n");
            }
        }
        let _ = vfs_close(vfs_ep, pfd);
    } else {
        // First boot on fresh data volume: create & write persistent marker
        if vfs_create(vfs_ep, "/data/persist_boot.txt") != E_OK {
            print("[user:vfs] FAIL create /data/persist_boot.txt\n");
            exit(18);
        }
        let Ok((pfd, _, _)) = vfs_open(vfs_ep, "/data/persist_boot.txt") else {
            print("[user:vfs] FAIL open /data/persist_boot.txt\n");
            exit(19);
        };
        let payload = b"VELTRIX_PERSIST_OK_005";
        unsafe {
            core::ptr::copy_nonoverlapping(payload.as_ptr(), va as *mut u8, payload.len());
        }
        if vfs_write_shm(vfs_ep, pfd, payload.len() as u32, shm) != Ok(payload.len() as u32) {
            print("[user:vfs] FAIL write /data/persist_boot.txt\n");
            exit(20);
        }
        let _ = vfs_close(vfs_ep, pfd);
        print("[user:vfs] PERSIST_WRITTEN_FIRST_BOOT ok\n");
    }

    // Create, write, read-back, overwrite, unlink lifecycle test on `/data/rw_test.txt`
    let _ = vfs_unlink(vfs_ep, "/data/rw_test.txt");
    if vfs_create(vfs_ep, "/data/rw_test.txt") != E_OK {
        print("[user:vfs] FAIL create rw_test\n");
        exit(21);
    }
    let Ok((rfd, _, _)) = vfs_open(vfs_ep, "/data/rw_test.txt") else {
        print("[user:vfs] FAIL open rw_test\n");
        exit(22);
    };
    let msg = b"foundation-0.0.5-writable-volume-verified";
    unsafe {
        core::ptr::copy_nonoverlapping(msg.as_ptr(), va as *mut u8, msg.len());
    }
    if vfs_write_shm(vfs_ep, rfd, msg.len() as u32, shm) != Ok(msg.len() as u32) {
        print("[user:vfs] FAIL write rw_test\n");
        exit(23);
    }
    let _ = vfs_close(vfs_ep, rfd);

    // Re-open & verify exact readback
    let Ok((rfd2, rsz, _)) = vfs_open(vfs_ep, "/data/rw_test.txt") else {
        print("[user:vfs] FAIL reopen rw_test\n");
        exit(24);
    };
    unsafe {
        core::ptr::write_bytes(va as *mut u8, 0, 128);
    }
    let Ok(rn) = vfs_read_shm(vfs_ep, rfd2, rsz, shm) else {
        print("[user:vfs] FAIL readback rw_test\n");
        exit(25);
    };
    let got = unsafe { core::slice::from_raw_parts(va as *const u8, rn as usize) };
    if got != msg {
        print("[user:vfs] FAIL rw_test data mismatch\n");
        exit(26);
    }
    let _ = vfs_close(vfs_ep, rfd2);
    if vfs_unlink(vfs_ep, "/data/rw_test.txt") != E_OK {
        print("[user:vfs] FAIL unlink rw_test\n");
        exit(27);
    }
    if vfs_open(vfs_ep, "/data/rw_test.txt") != Err(E_NOTFOUND) {
        print("[user:vfs] FAIL unlinked file still opens\n");
        exit(28);
    }

    // Mkdir test
    let mk = vfs_mkdir(vfs_ep, "/data/sys");
    if mk != E_OK && mk != E_EXISTS {
        print("[user:vfs] FAIL mkdir /data/sys\n");
        exit(29);
    }

    // Disk-full / inode-exhaustion check: fill remaining inodes cleanly, verify E_NOSPC, then clean up!
    let mut created_fill = 0u32;
    let mut got_nospc = false;
    for k in 0..140u32 {
        let mut pbuf = [0u8; 24];
        pbuf[0..11].copy_from_slice(b"/data/fill_");
        pbuf[11] = b'0' + ((k / 100) as u8);
        pbuf[12] = b'0' + (((k / 10) % 10) as u8);
        pbuf[13] = b'0' + ((k % 10) as u8);
        let pstr = core::str::from_utf8(&pbuf[..14]).unwrap();
        let rc = vfs_create(vfs_ep, pstr);
        if rc == E_OK {
            created_fill += 1;
        } else if rc == E_NOSPC {
            got_nospc = true;
            break;
        }
    }
    for k in 0..140u32 {
        let mut pbuf = [0u8; 24];
        pbuf[0..11].copy_from_slice(b"/data/fill_");
        pbuf[11] = b'0' + ((k / 100) as u8);
        pbuf[12] = b'0' + (((k / 10) % 10) as u8);
        pbuf[13] = b'0' + ((k % 10) as u8);
        let pstr = core::str::from_utf8(&pbuf[..14]).unwrap();
        let _ = vfs_unlink(vfs_ep, pstr);
    }
    if !got_nospc {
        print("[user:vfs] FAIL disk/inode full did not return E_NOSPC\n");
        exit(30);
    }

    let _ = shm_unmap(va);
    let _ = cap_close(shm);
    let _ = cap_close(vfs_ep);
    let _ = cap_close(init_ep);

    print("[user:vfs] ALL_PASS vfs + v_loader + v_init + persistent_data (nospc_at=");
    print_u64(created_fill as u64);
    print(")\n");
    exit(0)
}
