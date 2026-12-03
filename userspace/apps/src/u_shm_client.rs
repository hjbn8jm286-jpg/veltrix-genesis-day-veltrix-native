#![no_std]
#![no_main]

//! Foundation F05 — V-SHM comprehensive verification client.

use libveltrix::*;

const SHM_LEN: usize = 64 * 1024; // 64 KiB = 16 pages

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let Some(srv) = wait_for_service("veltrix.shmtest", 2000) else {
        print("[user:shm] FAIL no shmtest svc\n");
        exit(1);
    };

    // 1. Unauthorized SHM mapping checks
    if shm_map(99, 0, SHM_MAP_READ) != E_BADCAP {
        print("[user:shm] FAIL bad cap map\n");
        exit(2);
    }
    if shm_map(srv, 0, SHM_MAP_READ) != E_BADCAP {
        print("[user:shm] FAIL non-shm cap map\n");
        exit(3);
    }

    // 2. Create 64 KiB SHM & verify metadata + invalid VA hint rejection
    let shm = shm_create(SHM_LEN);
    if shm < 0 {
        print("[user:shm] FAIL shm_create\n");
        exit(4);
    }
    let shm_cap = shm as u32;

    if shm_map(shm_cap, 0x4000_0000, SHM_MAP_READ) != E_INVAL {
        print("[user:shm] FAIL kernel va hint accepted\n");
        exit(5);
    }

    let mut info = ShmInfo::empty();
    if shm_info(shm_cap, &mut info) != E_OK || info.num_pages != 16 {
        print("[user:shm] FAIL shm_info\n");
        exit(6);
    }

    // 3. Map RW & fill 64 KiB deterministic pattern
    let va = shm_map(shm_cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
    if va < 0 {
        print("[user:shm] FAIL shm_map RW\n");
        exit(7);
    }
    let slice = unsafe { core::slice::from_raw_parts_mut(va as *mut u8, SHM_LEN) };
    for i in 0..SHM_LEN {
        slice[i] = ((i & 0xff) as u8) ^ 0x5A;
    }

    // 4. Zero-copy transfer across processes (RW cap)
    let mut req = IpcMsg::empty();
    req.tag = 1;
    req.cap = shm_cap;
    let mut rep = IpcMsg::empty();
    if ipc_call(srv, &req, &mut rep) != E_OK || rep.as_bytes() != b"SHM_RW_OK" {
        print("[user:shm] FAIL zero-copy RW\n");
        exit(8);
    }
    // Verify peer's in-place zero-copy writes directly in our mapping
    for i in 0..SHM_LEN {
        let expect = !(((i & 0xff) as u8) ^ 0x5A);
        if slice[i] != expect {
            print("[user:shm] FAIL zero-copy verify mismatch\n");
            exit(9);
        }
    }

    // 5. Derive RO cap & verify amplification fails + peer RO enforcement works
    let ro_cap_r = cap_derive(shm_cap, RIGHT_SHM_READ | RIGHT_GRANT);
    if ro_cap_r < 0 {
        print("[user:shm] FAIL cap_derive RO\n");
        exit(10);
    }
    let ro_cap = ro_cap_r as u32;
    if cap_derive(ro_cap, RIGHT_SHM_READ | RIGHT_SHM_WRITE) != E_PERM {
        print("[user:shm] FAIL RO amplification allowed\n");
        exit(11);
    }

    let mut req2 = IpcMsg::empty();
    req2.tag = 2;
    req2.cap = ro_cap;
    let mut rep2 = IpcMsg::empty();
    if ipc_call(srv, &req2, &mut rep2) != E_OK || rep2.as_bytes() != b"SHM_RO_OK" {
        print("[user:shm] FAIL RO enforcement\n");
        exit(12);
    }

    // 6. Trigger hardware RO write fault in peer -> must return E_PIPE and reclaim peer's mapping!
    let mut req3 = IpcMsg::empty();
    req3.tag = 3;
    req3.cap = ro_cap;
    let mut rep3 = IpcMsg::empty();
    let rc3 = ipc_call(srv, &req3, &mut rep3);
    if rc3 != E_PIPE {
        print("[user:shm] FAIL expected E_PIPE on RO fault, got ");
        print_i64(rc3);
        print("\n");
        exit(13);
    }

    // 7. Unmap & close our own handles (double-unmap must fail)
    if shm_unmap(va as usize) != E_OK {
        print("[user:shm] FAIL shm_unmap\n");
        exit(14);
    }
    if shm_unmap(va as usize) != E_NOTFOUND {
        print("[user:shm] FAIL double shm_unmap\n");
        exit(15);
    }
    let _ = cap_close(ro_cap);
    let _ = cap_close(shm_cap);
    let _ = cap_close(srv);

    print("[user:shm] ALL_PASS 64KiB zero-copy + RO isolation + crash reclamation\n");
    exit(0)
}
