#![no_std]
#![no_main]

//! Creates one private child domain as principal `u_domain_child`.
//! The parent id is read from `/data/domain_job`. Domain-create capability is
//! granted by the shell after this process starts.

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

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start() -> ! {
    let Some(fed_ep) = wait_for_service(FED_SVC_NAME, 3000) else {
        print("[domain] CHILD_FAIL no federation\n");
        exit(1);
    };
    let Some(vfs_ep) = wait_for_service("veltrix.vfs", 2000) else {
        print("[domain] CHILD_FAIL no vfs\n");
        exit(2);
    };
    let mut job = [0u8; 80];
    let Some(n) = read_job(vfs_ep, "/data/domain_job", &mut job) else {
        print("[domain] CHILD_FAIL no job\n");
        exit(3);
    };
    let parent = core::str::from_utf8(&job[..n]).unwrap_or("").trim_ascii();
    if parent.is_empty() {
        print("[domain] CHILD_FAIL empty parent\n");
        exit(4);
    }
    let mut req = [0u8; 160];
    let prefix = b"private-child|private|temporary|30|";
    let suffix = b"|child-secret";
    if prefix.len() + parent.len() + suffix.len() > req.len() {
        print("[domain] CHILD_FAIL parent too long\n");
        exit(5);
    }
    req[..prefix.len()].copy_from_slice(prefix);
    req[prefix.len()..prefix.len() + parent.len()].copy_from_slice(parent.as_bytes());
    let end = prefix.len() + parent.len();
    req[end..end + suffix.len()].copy_from_slice(suffix);
    let req = &req[..end + suffix.len()];
    let mut resp = [0u8; 128];
    for _ in 0..50 {
        match fed_call_shm(fed_ep, FED_OP_DOMAIN_CREATE, req, &mut resp) {
            Ok(got) => {
                print("[domain] CHILD_OK ");
                let text = core::str::from_utf8(&resp[..got]).unwrap_or("");
                print(text);
                print("\n");
                exit(0);
            }
            Err(E_PERM) => sleep_ms(50),
            Err(_) => {
                print("[domain] CHILD_FAIL create\n");
                exit(6);
            }
        }
    }
    print("[domain] CHILD_FAIL timed out waiting for capability\n");
    exit(7);
}
