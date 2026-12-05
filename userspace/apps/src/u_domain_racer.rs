#![no_std]
#![no_main]

//! Two of these run at once and each tries to spend the whole parent budget.

use libveltrix::*;

fn read_job(vfs_ep: u32, path: &str, buf: &mut [u8]) -> Option<usize> {
    let Ok((fd, sz, _)) = vfs_open(vfs_ep, path) else {
        return None;
    };
    let take = (sz as usize).min(buf.len());
    if take == 0 {
        let _ = vfs_close(vfs_ep, fd);
        return None;
    }
    let shm = shm_create(4096);
    if shm < 0 {
        let _ = vfs_close(vfs_ep, fd);
        return None;
    }
    let shm_cap = shm as u32;
    let res = vfs_read_shm(vfs_ep, fd, take as u32, shm_cap);
    let _ = vfs_close(vfs_ep, fd);
    let Ok(n) = res else {
        let _ = cap_close(shm_cap);
        return None;
    };
    let va = shm_map(shm_cap, 0, SHM_MAP_READ);
    if va < 0 {
        let _ = cap_close(shm_cap);
        return None;
    }
    let got = (n as usize).min(take);
    unsafe {
        core::ptr::copy_nonoverlapping(va as usize as *const u8, buf.as_mut_ptr(), got);
    }
    let _ = shm_unmap(va as usize);
    let _ = cap_close(shm_cap);
    Some(got)
}

fn put_u32(dst: &mut [u8], value: u32) -> usize {
    let mut tmp = [0u8; 10];
    let mut n = value;
    let mut i = 0;
    if n == 0 {
        dst[0] = b'0';
        return 1;
    }
    while n > 0 && i < tmp.len() {
        tmp[i] = b'0' + (n % 10) as u8;
        i += 1;
        n /= 10;
    }
    for j in 0..i {
        dst[j] = tmp[i - 1 - j];
    }
    i
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start() -> ! {
    let Some(fed_ep) = wait_for_service(FED_SVC_NAME, 3000) else {
        print("[race] RACE_FAIL no federation\n");
        exit(1);
    };
    let Some(vfs_ep) = wait_for_service("veltrix.vfs", 2000) else {
        print("[race] RACE_FAIL no vfs\n");
        exit(2);
    };
    let mut job = [0u8; 80];
    let Some(n) = read_job(vfs_ep, "/data/domain_race", &mut job) else {
        print("[race] RACE_FAIL no job\n");
        exit(3);
    };
    let parent = core::str::from_utf8(&job[..n]).unwrap_or("").trim_ascii();
    let mut name = [0u8; 16];
    name[0] = b'r';
    let nlen = 1 + put_u32(&mut name[1..], getpid());
    let mut req = [0u8; 160];
    req[..nlen].copy_from_slice(&name[..nlen]);
    let mid = b"|public|temporary|1|";
    req[nlen..nlen + mid.len()].copy_from_slice(mid);
    let mut at = nlen + mid.len();
    req[at..at + parent.len()].copy_from_slice(parent.as_bytes());
    at += parent.len();
    let tail = b"|race-secret";
    req[at..at + tail.len()].copy_from_slice(tail);
    let req = &req[..at + tail.len()];
    let mut resp = [0u8; 80];
    for _ in 0..50 {
        match fed_call_shm(fed_ep, FED_OP_DOMAIN_CREATE, req, &mut resp) {
            Ok(_) => {
                print("[race] RACE_OK\n");
                exit(0);
            }
            Err(E_PERM) => sleep_ms(30),
            Err(E_NOSPC) => {
                print("[race] RACE_NOSPC\n");
                exit(0);
            }
            Err(_) => {
                print("[race] RACE_FAIL\n");
                exit(4);
            }
        }
    }
    print("[race] RACE_FAIL timed out\n");
    exit(5);
}
