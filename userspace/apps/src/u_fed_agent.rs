#![no_std]
#![no_main]

//! Phase 6.1 Non-V-Mail Native App / AI Agent Federation Client (`/bin/u_fed_agent`).
//!
//! Proves `svc_federation` (`"veltrix.federation"`) is a system-wide communication service:
//! 1. Default-deny before grant: `CLAIM_ADMIN`, `CONFIG`, `SEND_HPKE`, `INBOX_SEARCH`, `STATS`
//!    all fail closed with `E_PERM`.
//! 2. Kernel-enforced VFS namespace ACL: `/data/fed/state.bin` returns `E_PERM` to non-owner PIDs.
//! 3. If `/data/fed_agent.job` exists (`recipient|subject|body`), waits up to 3s for scoped
//!    grant (`FED_CAP_SEND | FED_CAP_DIR`, quota=1), verifies:
//!    - `FED_OP_CONTACT_LIST` succeeds (`FED_CAP_DIR`)
//!    - `FED_OP_INBOX_SEARCH` and `FED_OP_CONFIG` remain denied `E_PERM` (capability isolation!)
//!    - 1st `FED_OP_SEND_HPKE` succeeds (real HPKE E2EE over TLS 1.3 via `svc_federation`)
//!    - 2nd `FED_OP_SEND_HPKE` fails `E_PERM` (quota=1 exhausted!)

use libveltrix::*;

fn read_job(vfs_ep: u32, buf: &mut [u8; 256]) -> Option<usize> {
    let Ok((fd, sz, _)) = vfs_open(vfs_ep, "/data/fed_agent.job") else {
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
        print("[u_fed_agent] FAIL svc_federation missing\n");
        exit(1);
    };
    let Some(vfs_ep) = wait_for_service("veltrix.vfs", 2000) else {
        let _ = cap_close(fed_ep);
        print("[u_fed_agent] FAIL vfs missing\n");
        exit(2);
    };

    // 1. Public metadata status must work
    if fed_status(fed_ep).is_err() {
        print("[u_fed_agent] FAIL fed_status\n");
        exit(3);
    }

    // 2. Default-deny privilege isolation checks before any grant
    let mut resp = [0u8; 512];
    if fed_claim_admin(fed_ep) != E_PERM {
        print("[u_fed_agent] FAIL claim_admin not denied\n");
        exit(4);
    }
    if fed_call_shm(fed_ep, FED_OP_CONFIG, b"10.0.2.2|18443|vos-peer.local|d|t", &mut resp) != Err(E_PERM) {
        print("[u_fed_agent] FAIL op_config not denied\n");
        exit(5);
    }
    if fed_call_shm(fed_ep, FED_OP_SEND_HPKE, b"HPKE|bob|s|b", &mut resp) != Err(E_PERM) {
        print("[u_fed_agent] FAIL op_send not denied\n");
        exit(6);
    }
    if fed_call_shm(fed_ep, FED_OP_INBOX_SEARCH, b"", &mut resp) != Err(E_PERM) {
        print("[u_fed_agent] FAIL op_search not denied\n");
        exit(7);
    }
    if fed_call_shm(fed_ep, FED_OP_STATS, b"", &mut resp) != Err(E_PERM) {
        print("[u_fed_agent] FAIL op_stats not denied\n");
        exit(8);
    }

    // 3. Kernel-verified VFS private namespace ACL check
    match vfs_open(vfs_ep, "/data/fed/state.bin") {
        Err(E_PERM) => {}
        Ok((fd, _, _)) => {
            let _ = vfs_close(vfs_ep, fd);
            print("[u_fed_agent] FAIL vfs /data/fed ACL breach\n");
            exit(9);
        }
        Err(_) => {}
    }

    print("[u_fed_agent] PASS default_deny_isolation_and_vfs_acl pid=");
    print_u64(getpid() as u64);
    print("\n");

    // 4. Optional scoped multi-app job if `/data/fed_agent.job` exists (`recipient|subject|body`)
    let mut jbuf = [0u8; 256];
    if let Some(jlen) = read_job(vfs_ep, &mut jbuf) {
        let job_str = core::str::from_utf8(&jbuf[..jlen]).unwrap_or("").trim();
        if !job_str.is_empty() {
            let mut granted = false;
            for _ in 0..60 {
                if fed_call_shm(fed_ep, FED_OP_STATS, b"", &mut resp).is_ok() {
                    granted = true;
                    break;
                }
                sleep_ms(50);
            }
            if !granted {
                print("[u_fed_agent] FAIL timed out waiting for scoped grant\n");
                exit(10);
            }

            // Authorized: contact list (FED_CAP_DIR)
            if fed_call_shm(fed_ep, FED_OP_CONTACT_LIST, b"", &mut resp).is_err() {
                print("[u_fed_agent] FAIL granted contact_list failed\n");
                exit(11);
            }
            // Still denied: inbox search (no FED_CAP_RECV) & config/revoke (no FED_CAP_ADMIN)
            if fed_call_shm(fed_ep, FED_OP_INBOX_SEARCH, b"", &mut resp) != Err(E_PERM)
                || fed_call_shm(fed_ep, FED_OP_CONFIG, b"x", &mut resp) != Err(E_PERM)
                || fed_call_shm(fed_ep, FED_OP_REVOKE_SELF, b"", &mut resp) != Err(E_PERM)
            {
                print("[u_fed_agent] FAIL capability isolation bypass\n");
                exit(12);
            }

            // Send 1 allowed HPKE message via svc_federation (quota = 1)
            let mut msg_buf = [0u8; 320];
            let prefix = b"HPKE|";
            msg_buf[..prefix.len()].copy_from_slice(prefix);
            let jb = job_str.as_bytes();
            let cp = jb.len().min(msg_buf.len() - prefix.len());
            msg_buf[prefix.len()..prefix.len() + cp].copy_from_slice(&jb[..cp]);
            let mlen = prefix.len() + cp;

            match fed_call_shm(fed_ep, FED_OP_SEND_HPKE, &msg_buf[..mlen], &mut resp) {
                Ok(n) => {
                    print("[u_fed_agent] send_1=");
                    if let Ok(s) = core::str::from_utf8(&resp[..n]) {
                        print(s);
                    }
                    print("\n");
                }
                Err(e) => {
                    print("[u_fed_agent] FAIL granted send_1 err=");
                    print_i64(e);
                    print("\n");
                    exit(13);
                }
            }

            // 2nd send MUST fail E_PERM due to quota=1 exhaustion
            if fed_call_shm(fed_ep, FED_OP_SEND_HPKE, &msg_buf[..mlen], &mut resp) != Err(E_PERM) {
                print("[u_fed_agent] FAIL quota=1 not enforced\n");
                exit(14);
            }

            print("[u_fed_agent] PASS multi_app_scoped_grant_and_quota\n");
        }
    }

    let _ = cap_close(vfs_ep);
    let _ = cap_close(fed_ep);
    exit(0)
}
