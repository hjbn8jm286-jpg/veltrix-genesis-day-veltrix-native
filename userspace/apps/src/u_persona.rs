#![no_std]
#![no_main]

//! EL0 persona runtime. Four entity records, one process. Not a model.

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use libveltrix::heap::CoalescingHeap;
use libveltrix::*;
use persona_core::scenario::{resume_denies_revoked_grant, run_loop, SavedLoop};
use prisma_core::{Error, Result};

static HEAP: CoalescingHeap<{ 256 * 1024 }> = CoalescingHeap::new();

struct Alloc;
unsafe impl GlobalAlloc for Alloc {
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
        HEAP.alloc(layout)
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if layout.size() > 64 * 1024 {
            let len = (layout.size() + 4095) & !4095;
            core::ptr::write_bytes(ptr, 0, layout.size());
            let _ = anon_unmap(ptr as usize, len);
            return;
        }
        HEAP.dealloc(ptr, layout)
    }
}
#[global_allocator]
static GLOBAL: Alloc = Alloc;

const STATE: &str = "/data/persona.state";

#[no_mangle]
pub extern "C" fn _start() -> ! {
    if check().is_ok() {
        print("[persona] OK\n");
        exit(0);
    }
    print("[persona] FAIL\n");
    exit(1);
}

fn check() -> Result<()> {
    let Some(vfs) = wait_for_service("veltrix.vfs", 8000) else {
        return Err(Error::Io(alloc::string::String::from("vfs")));
    };
    if let Some(saved) = read_state(vfs) {
        resume_denies_revoked_grant(&saved).map_err(|_| Error::Integrity)?;
        print("[persona] resume-ok\n");
        return Ok(());
    }
    let saved = run_loop(getpid(), &mut guest_fill).map_err(|_| Error::Integrity)?;
    if vfs_write_file(vfs, STATE, &encode(&saved)) < 0 {
        return Err(Error::Io(alloc::string::String::from("write")));
    }
    let _ = vfs_sync(vfs);
    print("[persona] loop-ok\n");
    Ok(())
}

fn encode(saved: &SavedLoop) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"PSTATE1");
    out.extend_from_slice(&saved.report.engineering);
    out.extend_from_slice(&saved.report.file_entity);
    out.extend_from_slice(&saved.report.service);
    out.extend_from_slice(&saved.report.contract);
    out.extend_from_slice(&saved.revoked_generation.to_le_bytes());
    out.extend_from_slice(&(saved.report.evidence.len() as u32).to_le_bytes());
    out.extend_from_slice(&saved.report.evidence);
    out
}

fn read_state(vfs: u32) -> Option<SavedLoop> {
    let bytes = read_file(vfs, STATE)?;
    if bytes.len() < 7 + 64 + 8 + 4 || &bytes[..7] != b"PSTATE1" {
        return None;
    }
    let mut at = 7;
    let engineering = take16(&bytes, &mut at)?;
    let file_entity = take16(&bytes, &mut at)?;
    let service = take16(&bytes, &mut at)?;
    let contract = take16(&bytes, &mut at)?;
    if at + 12 > bytes.len() {
        return None;
    }
    let revoked_generation = u64::from_le_bytes(bytes[at..at + 8].try_into().ok()?);
    at += 8;
    let len = u32::from_le_bytes(bytes[at..at + 4].try_into().ok()?) as usize;
    at += 4;
    if at + len != bytes.len() {
        return None;
    }
    Some(SavedLoop {
        report: persona_core::scenario::LoopReport {
            engineering,
            file_entity,
            service,
            contract,
            evidence: bytes[at..].to_vec(),
            revoked: true,
            slept: true,
        },
        revoked_generation,
    })
}

fn take16(bytes: &[u8], at: &mut usize) -> Option<[u8; 16]> {
    if *at + 16 > bytes.len() {
        return None;
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&bytes[*at..*at + 16]);
    *at += 16;
    Some(out)
}

fn guest_fill(buf: &mut [u8]) -> Result<()> {
    if getrandom(buf) == buf.len() as i64 { Ok(()) } else { Err(Error::Random) }
}

fn read_file(vfs: u32, path: &str) -> Option<Vec<u8>> {
    let (size, _, _) = vfs_stat(vfs, path).ok()?;
    if size == 0 || size > 64 * 1024 {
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
    let va = shm_map(shm_cap, 0, SHM_MAP_READ);
    if va <= 0 {
        let _ = cap_close(shm_cap);
        return None;
    }
    let mut out = vec![0u8; n as usize];
    unsafe { core::ptr::copy_nonoverlapping(va as *const u8, out.as_mut_ptr(), out.len()); }
    let _ = shm_unmap(va as usize);
    let _ = cap_close(shm_cap);
    Some(out)
}
