#![no_std]
#![no_main]

//! EL0 Prisma check. Creates /data/prisma.prsm on first launch and only
//! verifies it afterwards, including across a reboot. This is not Native V-ID.

extern crate alloc;

use alloc::vec::Vec;
use libveltrix::heap::CoalescingHeap;
use libveltrix::*;
use prisma_core::portable::{self, Input};
use prisma_core::seal::{OpenPolicy, KDF_DEPLOY_CANDIDATE, KDF_TEST_ONLY};
use prisma_core::{Error, Result};

#[global_allocator]
static HEAP: CoalescingHeap<{ 256 * 1024 }> = CoalescingHeap::new();

const PASSWORD: &[u8] = b"guest-prisma-pw";
const PATH: &str = "/data/prisma.prsm";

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
    let bytes = match read_file(vfs, PATH) {
        Some(existing) => existing,
        None => {
            let made = portable::create(
                PASSWORD,
                &[
                    Input { partition: "public", name: "public.txt", bytes: b"public-fact" },
                    Input { partition: "private", name: "private.txt", bytes: b"private-fact" },
                    Input { partition: "restricted", name: "team.txt", bytes: b"restricted-fact" },
                ],
                KDF_TEST_ONLY,
                OpenPolicy::TEST,
                &mut guest_fill,
            )?;
            if vfs_write_file(vfs, PATH, &made) < 0 {
                return Err(Error::Io(alloc::string::String::from("write")));
            }
            let _ = vfs_sync(vfs);
            let stored = read_file(vfs, PATH).ok_or(Error::Io(alloc::string::String::from("reread")))?;
            if stored != made {
                return Err(Error::Integrity);
            }
            stored
        }
    };
    let private_bytes = portable::read_named(&bytes, PASSWORD, "owner", "private", "private.txt", OpenPolicy::TEST)?;
    if private_bytes.as_slice() != b"private-fact" {
        return Err(Error::Integrity);
    }
    let public_bytes = portable::read_named(&bytes, PASSWORD, "owner", "public", "public.txt", OpenPolicy::TEST)?;
    if public_bytes.as_slice() != b"public-fact" {
        return Err(Error::Integrity);
    }
    let restricted = portable::read_named(&bytes, PASSWORD, "owner", "restricted", "team.txt", OpenPolicy::TEST)?;
    if restricted.as_slice() != b"restricted-fact" {
        return Err(Error::Integrity);
    }
    match portable::read_named(&bytes, PASSWORD, "outsider", "private", "private.txt", OpenPolicy::TEST) {
        Err(Error::Denied) => {}
        _ => return Err(Error::Integrity),
    }
    if let Some(hosted) = read_file(vfs, "/data/host-test.prsm") {
        let got = portable::read_named(&hosted, b"host-test-pw", "owner", "public", "host.txt", OpenPolicy::TEST)?;
        if got.as_slice() != b"from-host" {
            return Err(Error::Integrity);
        }
        print("[prisma] host-test-ok\n");
    }
    if let Some(deployed) = read_file(vfs, "/data/host-deploy.prsm") {
        if portable::header_kdf(&deployed)? != KDF_DEPLOY_CANDIDATE {
            return Err(Error::Integrity);
        }
        print("[prisma] deploy-rejected\n");
    }
    Ok(())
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
