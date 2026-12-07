#![no_std]
#![no_main]

//! EL0 Prisma check. Creates /data/prisma.prsm on first launch and only
//! verifies it afterwards, including across a reboot. This is not Native V-ID.

extern crate alloc;

use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use libveltrix::heap::CoalescingHeap;
use libveltrix::*;
use prisma_core::portable::{self, Input};
use prisma_core::seal::{OpenPolicy, KDF_DEPLOY_CANDIDATE};
use prisma_core::{Error, Result};

static SMALL: CoalescingHeap<{ 256 * 1024 }> = CoalescingHeap::new();

struct HybridAlloc;

unsafe impl GlobalAlloc for HybridAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() > 64 * 1024 {
            if layout.align() > 4096 {
                return core::ptr::null_mut();
            }
            let len = (layout.size() + 4095) & !4095;
            let va = anon_map(len);
            if va <= 0 {
                return core::ptr::null_mut();
            }
            return va as *mut u8;
        }
        SMALL.alloc(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if layout.size() > 64 * 1024 {
            let len = (layout.size() + 4095) & !4095;
            core::ptr::write_bytes(ptr, 0, layout.size());
            let _ = anon_unmap(ptr as usize, len);
            return;
        }
        SMALL.dealloc(ptr, layout);
    }
}

#[global_allocator]
static ALLOC: HybridAlloc = HybridAlloc;

const PASSWORD: &[u8] = b"kdf2-guest";
const PATH: &str = "/data/guest-kdf2.prsm";
const AUTH: &str = "/data/guest-kdf2.prsm.auth";

#[no_mangle]
pub extern "C" fn _start() -> ! {
    if check().is_ok() {
        print("[prisma] OK\n");
        exit(0);
    }
    print("[prisma] FAIL\n");
    exit(1);
}

fn check() -> Result<()> {
    let Some(vfs) = wait_for_service("veltrix.vfs", 8000) else {
        return Err(Error::Io(alloc::string::String::from("vfs")));
    };
    let (bytes, auth) = match (read_file(vfs, PATH), read_file(vfs, AUTH)) {
        (Some(existing), Some(auth)) => (existing, auth),
        _ => {
            let made = portable::create(
                PASSWORD,
                &[
                    Input { partition: "public", name: "public.txt", bytes: b"public-fact" },
                    Input { partition: "private", name: "private.txt", bytes: b"kdf2-secret" },
                    Input { partition: "restricted", name: "team.txt", bytes: b"restricted-fact" },
                ],
                KDF_DEPLOY_CANDIDATE,
                OpenPolicy::DEPLOY,
                &mut guest_fill,
            )?;
            if vfs_write_file(vfs, PATH, &made.container) < 0 || vfs_write_file(vfs, AUTH, &made.auth) < 0 {
                return Err(Error::Io(alloc::string::String::from("write")));
            }
            let _ = vfs_sync(vfs);
            let stored = read_file(vfs, PATH).ok_or(Error::Io(alloc::string::String::from("reread")))?;
            let stored_auth = read_file(vfs, AUTH).ok_or(Error::Io(alloc::string::String::from("reread-auth")))?;
            if stored != made.container || stored_auth != made.auth {
                return Err(Error::Integrity);
            }
            (stored, stored_auth)
        }
    };
    let private_bytes = portable::read_named(&bytes, PASSWORD, "owner", "private", "private.txt", OpenPolicy::DEPLOY, &auth)?;
    if private_bytes.as_slice() != b"kdf2-secret" {
        return Err(Error::Integrity);
    }
    match portable::read_named(&bytes, b"wrong-password", "owner", "private", "private.txt", OpenPolicy::DEPLOY, &auth) {
        Err(_) => {}
        Ok(_) => return Err(Error::Integrity),
    }
    match portable::read_named(&bytes, PASSWORD, "outsider", "private", "private.txt", OpenPolicy::DEPLOY, &auth) {
        Err(Error::Denied) => {}
        _ => return Err(Error::Integrity),
    }
    if let Some(hosted) = read_file(vfs, "/data/host-kdf2.prsm") {
        let host_auth = read_file(vfs, "/data/host-kdf2.prsm.auth").ok_or(Error::Denied)?;
        let got = portable::read_named(&hosted, b"host-kdf2-pw", "owner", "private", "host.txt", OpenPolicy::DEPLOY, &host_auth)?;
        if got.as_slice() != b"from-host-kdf2" {
            return Err(Error::Integrity);
        }
        print("[prisma] host-kdf2-ok\n");
    }
    guest_vid_check()?;
    print("[prisma] kdf2-ok\n");
    Ok(())
}

fn guest_vid_check() -> Result<()> {
    let mut seed = [0u8; 32];
    guest_fill(&mut seed)?;
    let key = prisma_core::VidKey::from_seed(seed);
    let mut registry = prisma_core::VidRegistry::default();
    let id = registry.enroll(&key.public_key(), "owner")?;
    let container = [9u8; 16];
    let challenge = [8u8; 16];
    let signature = key.sign(&container, &challenge, 1, "private", "read", "owner", 1)?;
    let grants = [prisma_core::Grant {
        subject: "owner".into(),
        partition: "private".into(),
        rights: prisma_core::ADMIN,
    }];
    registry.authorize(
        &grants,
        &id,
        &signature,
        &container,
        &challenge,
        1,
        "private",
        "read",
        1,
        prisma_core::READ,
    )?;
    registry.revoke(&id)?;
    match registry.authorize(
        &grants,
        &id,
        &signature,
        &container,
        &challenge,
        1,
        "private",
        "read",
        1,
        prisma_core::READ,
    ) {
        Err(Error::Identity) => {
            print("[vid] pop-ok\n");
            Ok(())
        }
        _ => Err(Error::Integrity),
    }
}

fn guest_fill(buf: &mut [u8]) -> Result<()> {
    if getrandom(buf) == buf.len() as i64 {
        Ok(())
    } else {
        Err(Error::Random)
    }
}

fn read_file(vfs: u32, path: &str) -> Option<Vec<u8>> {
    let (size, _, _) = vfs_stat(vfs, path).ok()?;
    if size == 0 || size > 1024 * 1024 {
        return None;
    }
    let (fd, _, _) = vfs_open(vfs, path).ok()?;
    let shm_sz = (size as usize + 4095) & !4095;
    let shm = shm_create(shm_sz);
    if shm <= 0 {
        let _ = vfs_close(vfs, fd);
        return None;
    }
    let shm_cap = shm as u32;
    let read = vfs_read_shm(vfs, fd, size, shm_cap);
    let _ = vfs_close(vfs, fd);
    let Ok(n) = read else {
        let _ = cap_close(shm_cap);
        return None;
    };
    if n == 0 {
        let _ = cap_close(shm_cap);
        return None;
    }
    let va = shm_map(shm_cap, 0, SHM_MAP_READ);
    if va <= 0 {
        let _ = cap_close(shm_cap);
        return None;
    }
    let mut out = Vec::new();
    unsafe {
        let src = core::slice::from_raw_parts(va as usize as *const u8, n as usize);
        out.extend_from_slice(src);
    }
    let _ = shm_unmap(va as usize);
    let _ = cap_close(shm_cap);
    Some(out)
}
