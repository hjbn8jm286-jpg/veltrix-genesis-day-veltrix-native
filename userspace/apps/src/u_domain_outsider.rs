#![no_std]
#![no_main]

//! Discovers a domain id from `/data/domain_outsider.job` with only status capability.
//! A private domain must be indistinguishable from a missing one.

use libveltrix::*;

fn read_job(vfs_ep: u32, buf: &mut [u8]) -> Option<usize> {
    let Ok((fd, sz, _)) = vfs_open(vfs_ep, "/data/domain_outsider.job") else {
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

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start() -> ! {
    let Some(fed_ep) = wait_for_service(FED_SVC_NAME, 3000) else {
        print("[domain] OUTSIDER_FAIL no federation\n");
        exit(1);
    };
    let Some(vfs_ep) = wait_for_service("veltrix.vfs", 2000) else {
        print("[domain] OUTSIDER_FAIL no vfs\n");
        exit(2);
    };
    let mut job = [0u8; 80];
    let Some(n) = read_job(vfs_ep, &mut job) else {
        print("[domain] OUTSIDER_FAIL no job\n");
        exit(3);
    };
    let id = core::str::from_utf8(&job[..n]).unwrap_or("").trim_ascii();
    let mut resp = [0u8; 128];
    for _ in 0..50 {
        match fed_call_shm(fed_ep, FED_OP_DOMAIN_DISCOVER, id.as_bytes(), &mut resp) {
            Err(E_PERM) => sleep_ms(50),
            Err(E_NOTFOUND) => {
                print("[domain] OUTSIDER_HIDDEN\n");
                exit(0);
            }
            Ok(_) => {
                print("[domain] OUTSIDER_FAIL private domain was visible\n");
                exit(4);
            }
            Err(_) => {
                print("[domain] OUTSIDER_FAIL unexpected\n");
                exit(5);
            }
        }
    }
    print("[domain] OUTSIDER_FAIL timed out\n");
    exit(6);
}
