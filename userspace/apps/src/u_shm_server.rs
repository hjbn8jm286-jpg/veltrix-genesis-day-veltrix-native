#![no_std]
#![no_main]

//! Foundation F05 — V-SHM test peer service (`"veltrix.shmtest"`).

use libveltrix::*;

const SHM_LEN: usize = 64 * 1024; // 64 KiB = 16 pages

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let ep = ep_create();
    if ep < 0 || svc_register("veltrix.shmtest", ep as u32) != E_OK {
        print("[shm:srv] FAIL register\n");
        exit(1);
    }
    let ep_cap = ep as u32;
    print("[shm:srv] online\n");

    loop {
        let mut req = IpcMsg::empty();
        let rcap = ipc_recv(ep_cap, &mut req);
        if rcap < 0 {
            exit(2);
        }
        let rep = match req.tag {
            1 => {
                // Zero-copy 64 KiB RW verification & transform
                let cap = req.cap;
                let va = shm_map(cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
                if va < 0 {
                    IpcMsg::from_bytes(1, b"ERR_MAP")
                } else {
                    let slice = unsafe { core::slice::from_raw_parts_mut(va as *mut u8, SHM_LEN) };
                    let mut ok = true;
                    for i in 0..SHM_LEN {
                        let expect = ((i & 0xff) as u8) ^ 0x5A;
                        if slice[i] != expect {
                            ok = false;
                            break;
                        }
                        slice[i] = !expect;
                    }
                    let _ = shm_unmap(va as usize);
                    let _ = cap_close(cap);
                    if ok {
                        IpcMsg::from_bytes(0, b"SHM_RW_OK")
                    } else {
                        IpcMsg::from_bytes(2, b"ERR_DATA")
                    }
                }
            }
            2 => {
                // RO capability enforcement: RW map MUST fail with E_PERM; RO map reads intact
                let cap = req.cap;
                let bad_rw = shm_map(cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
                let ro_va = shm_map(cap, 0, SHM_MAP_READ);
                let mut ok = bad_rw == E_PERM && ro_va > 0;
                if ro_va > 0 {
                    let slice = unsafe { core::slice::from_raw_parts(ro_va as *const u8, SHM_LEN) };
                    for i in 0..SHM_LEN {
                        let expect = !(((i & 0xff) as u8) ^ 0x5A);
                        if slice[i] != expect {
                            ok = false;
                            break;
                        }
                    }
                    let _ = shm_unmap(ro_va as usize);
                }
                let _ = cap_close(cap);
                if ok {
                    IpcMsg::from_bytes(0, b"SHM_RO_OK")
                } else {
                    IpcMsg::from_bytes(3, b"ERR_RO")
                }
            }
            3 => {
                // Hardware RO write fault: maps RO and attempts EL0 store -> must fault & isolate!
                let cap = req.cap;
                let ro_va = shm_map(cap, 0, SHM_MAP_READ);
                if ro_va > 0 {
                    print("[shm:srv] triggering EL0 RO-SHM write fault\n");
                    unsafe {
                        core::ptr::write_volatile(ro_va as *mut u8, 0xFF);
                    }
                    print("[shm:srv] BREACH wrote to RO SHM!\n");
                }
                let _ = cap_close(cap);
                IpcMsg::from_bytes(9, b"BREACH")
            }
            _ => IpcMsg::from_bytes(E_NOSYS as u64, b"NOSYS"),
        };
        if rcap > 0 {
            let _ = ipc_reply(rcap as u32, &rep);
        }
    }
}
