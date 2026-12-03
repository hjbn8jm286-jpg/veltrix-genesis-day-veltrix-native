#![no_std]
#![no_main]

//! Foundation Security Hardening Suite (EL0):
//! - Handle invalidation & ABA generation reuse protection
//! - IPC queue exhaustion (`E_AGAIN`) & clean drain
//! - ReplyCap double-use rejection (`E_BADCAP`)
//! - Service abnormal crash & blocked caller cleanup (`E_PIPE`)
//! - User pointer cross-page boundary tests (`E_FAULT` on mapped->unmapped & RO write)
//! - Unauthorized console read rejection (`E_PERM`)

use libveltrix::*;

#[no_mangle]
pub extern "C" fn _start() -> ! {
    // 1. Unauthorized console read (process does NOT hold ConsoleAuthority)
    let mut cbuf = [0u8; 8];
    if console_read(&mut cbuf, false) != E_PERM {
        print("[user:sec] FAIL unauthorized console_read\n");
        exit(1);
    }

    // 2. Handle invalidation & closed-cap reuse
    let ep1 = ep_create();
    if ep1 < 0 {
        print("[user:sec] FAIL ep_create\n");
        exit(2);
    }
    let ep1_cap = ep1 as u32;
    let derived = cap_derive(ep1_cap, RIGHT_SEND);
    if derived < 0 {
        print("[user:sec] FAIL cap_derive\n");
        exit(3);
    }
    let drv_cap = derived as u32;
    if cap_close(drv_cap) != E_OK {
        print("[user:sec] FAIL cap_close\n");
        exit(4);
    }
    // Reusing closed handle MUST fail E_BADCAP
    if cap_close(drv_cap) != E_BADCAP {
        print("[user:sec] FAIL double close not rejected\n");
        exit(5);
    }
    let dummy = IpcMsg::from_bytes(1, b"x");
    if ipc_send(drv_cap, &dummy) != E_BADCAP {
        print("[user:sec] FAIL send on closed handle\n");
        exit(6);
    }

    // 3. IPC queue exhaustion (EP_QUEUE_CAP = 8) & FIFO drain
    for i in 0..8u64 {
        let m = IpcMsg::from_bytes(100 + i, b"q");
        let rc = ipc_send(ep1_cap, &m);
        if rc != E_OK {
            print("[user:sec] FAIL queue fill at ");
            print_u64(i);
            print("\n");
            exit(7);
        }
    }
    // 9th send MUST return E_AGAIN
    let overflow = IpcMsg::from_bytes(999, b"over");
    if ipc_send(ep1_cap, &overflow) != E_AGAIN {
        print("[user:sec] FAIL queue exhaustion did not return E_AGAIN\n");
        exit(8);
    }
    // Drain all 8 and verify exact FIFO order
    for i in 0..8u64 {
        let mut out = IpcMsg::empty();
        if ipc_recv(ep1_cap, &mut out) != 0 || out.tag != 100 + i {
            print("[user:sec] FAIL queue drain mismatch\n");
            exit(9);
        }
    }

    // 4. Cross-page boundary user pointer tests (1-page SHM followed by unmapped guard page)
    let shm = shm_create(4096);
    if shm < 0 {
        print("[user:sec] FAIL shm_create for page boundary\n");
        exit(10);
    }
    let shm_cap = shm as u32;
    let va_rw = shm_map(shm_cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
    if va_rw < 0 {
        print("[user:sec] FAIL shm_map RW\n");
        exit(11);
    }
    let base = va_rw as usize;
    // Buffer starting at byte 4090 of length 16 straddles into unmapped page base+4096 -> MUST E_FAULT!
    if write_raw(base + 4090, 16) != E_FAULT {
        print("[user:sec] FAIL cross-page SYS_WRITE accepted\n");
        exit(12);
    }
    // IpcMsg (72 bytes) at base+4080 straddles into unmapped page -> MUST E_FAULT!
    if syscall2(SYS_IPC_SEND, ep1_cap as u64, (base + 4080) as u64) != E_FAULT {
        print("[user:sec] FAIL cross-page SYS_IPC_SEND accepted\n");
        exit(13);
    }
    if syscall2(SYS_IPC_RECV, ep1_cap as u64, (base + 4080) as u64) != E_FAULT {
        print("[user:sec] FAIL cross-page SYS_IPC_RECV accepted\n");
        exit(14);
    }
    // Map same SHM read-only at a second VA -> passing RO VA as recv output MUST E_FAULT!
    let ro_cap = cap_derive(shm_cap, RIGHT_SHM_READ) as u32;
    let va_ro = shm_map(ro_cap, 0, SHM_MAP_READ);
    if va_ro < 0 {
        print("[user:sec] FAIL shm_map RO\n");
        exit(15);
    }
    if syscall2(SYS_IPC_RECV, ep1_cap as u64, va_ro as u64) != E_FAULT {
        print("[user:sec] FAIL RO output ptr accepted by SYS_IPC_RECV\n");
        exit(16);
    }
    let _ = shm_unmap(va_ro as usize);
    let _ = shm_unmap(base);
    let _ = cap_close(ro_cap);
    let _ = cap_close(shm_cap);
    let _ = cap_close(ep1_cap);

    // 5. ReplyCap double-use & abnormal crash cleanup via veltrix.secpeer
    if let Some(peer) = wait_for_service("veltrix.secpeer", 2000) {
        let req1 = IpcMsg::from_bytes(1, b"check_reply");
        let mut rep1 = IpcMsg::empty();
        if ipc_call(peer, &req1, &mut rep1) != E_OK || rep1.as_bytes() != b"ONCE" {
            print("[user:sec] FAIL secpeer reply\n");
            exit(17);
        }
        // Trigger peer crash mid-request -> MUST wake with E_PIPE
        let req2 = IpcMsg::from_bytes(2, b"crash");
        let mut rep2 = IpcMsg::empty();
        if ipc_call(peer, &req2, &mut rep2) != E_PIPE {
            print("[user:sec] FAIL secpeer crash did not return E_PIPE\n");
            exit(18);
        }
        // Calling dead endpoint handle afterwards MUST still return E_PIPE (generation check)
        if ipc_call(peer, &req1, &mut rep1) != E_PIPE {
            print("[user:sec] FAIL stale peer handle did not return E_PIPE\n");
            exit(19);
        }
        let _ = cap_close(peer);
    } else {
        print("[user:sec] FAIL no secpeer\n");
        exit(20);
    }

    print("[user:sec] ALL_PASS handle_reuse + queue_exhaust + reply_once + cross_page + epipe\n");
    exit(0)
}
