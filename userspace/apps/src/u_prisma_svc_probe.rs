#![no_std]
#![no_main]

//! Probe client for `veltrix.prisma` abi_rev=4 (baseline CREATE/READ/REPLACE/VERIFY).

use libveltrix as ux;

const OP_PING: u64 = 1;
const OP_CREATE: u64 = 2;
const OP_OPEN_READ: u64 = 3;
const OP_REPLACE: u64 = 4;
const OP_VERIFY: u64 = 8;
const OP_STAT: u64 = 10;
const ABI_REV: u8 = 4;
const OUT_OFF: usize = 2048;

fn fill_req(
    va: usize,
    path: &[u8],
    password: &[u8],
    partition: &[u8],
    name: &[u8],
    payload: &[u8],
    subject: &[u8],
) {
    unsafe {
        let p = va as *mut u8;
        core::ptr::write_bytes(p, 0, 4096);
        core::ptr::copy_nonoverlapping(b"PRSM".as_ptr(), p, 4);
        *p.add(4) = ABI_REV;
        *p.add(5) = 0;
        let lens = [
            path.len() as u16,
            password.len() as u16,
            partition.len() as u16,
            name.len() as u16,
            payload.len() as u16,
            subject.len() as u16,
        ];
        for (i, len) in lens.iter().enumerate() {
            let b = len.to_le_bytes();
            *p.add(6 + i * 2) = b[0];
            *p.add(7 + i * 2) = b[1];
        }
        let mut off = 18usize;
        for part in [path, password, partition, name, payload, subject] {
            core::ptr::copy_nonoverlapping(part.as_ptr(), p.add(off), part.len());
            off += part.len();
        }
    }
}

fn call_shm(
    ep: u32,
    tag: u64,
    path: &[u8],
    password: &[u8],
    payload: &[u8],
    subject: &[u8],
    expect_body: Option<&[u8]>,
) -> Result<ux::IpcMsg, i64> {
    let shm = ux::shm_create(4096);
    if shm <= 0 {
        return Err(shm);
    }
    let shm_cap = shm as u32;
    let va = ux::shm_map(shm_cap, 0, ux::SHM_MAP_READ | ux::SHM_MAP_WRITE);
    if va <= 0 {
        let _ = ux::cap_close(shm_cap);
        return Err(va);
    }
    fill_req(
        va as usize,
        path,
        password,
        b"private",
        b"private.txt",
        payload,
        subject,
    );
    let xfer = ux::cap_derive(shm_cap, ux::RIGHT_SHM_READ | ux::RIGHT_SHM_WRITE | ux::RIGHT_GRANT);
    if xfer <= 0 {
        let _ = ux::shm_unmap(va as usize);
        let _ = ux::cap_close(shm_cap);
        return Err(xfer);
    }
    let mut req = ux::IpcMsg::from_bytes(tag, &[]);
    req.cap = xfer as u32;
    let mut rep = ux::IpcMsg::empty();
    let rc = ux::ipc_call(ep, &req, &mut rep);
    let body = if rc >= 0 && tag == OP_OPEN_READ && rep.as_bytes().starts_with(b"OK") {
        if let Some(expect) = expect_body {
            let b = rep.as_bytes();
            if b.len() < 8 {
                let _ = ux::shm_unmap(va as usize);
                let _ = ux::cap_close(shm_cap);
                return Err(-100);
            }
            let n = u32::from_le_bytes([b[4], b[5], b[6], b[7]]) as usize;
            let n = n.min(128);
            let mut got = [0u8; 128];
            unsafe {
                core::ptr::copy_nonoverlapping((va as usize + OUT_OFF) as *const u8, got.as_mut_ptr(), n);
            }
            if &got[..n] != expect {
                let _ = ux::shm_unmap(va as usize);
                let _ = ux::cap_close(shm_cap);
                return Err(-101);
            }
        }
        Ok(rep)
    } else if rc >= 0 {
        Ok(rep)
    } else {
        Err(rc)
    };
    let _ = ux::shm_unmap(va as usize);
    let _ = ux::cap_close(shm_cap);
    body
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(_arg0: u64, _arg1: u64) -> ! {
    let Some(ep) = ux::wait_for_service("veltrix.prisma", 5000) else {
        ux::print("[prisma-svc-probe] FAIL lookup\n");
        ux::exit(1);
    };

    let ping = {
        let req = ux::IpcMsg::from_bytes(OP_PING, &[]);
        let mut rep = ux::IpcMsg::empty();
        if ux::ipc_call(ep, &req, &mut rep) < 0 {
            ux::print("[prisma-svc-probe] FAIL ping\n");
            ux::exit(2);
        }
        rep
    };
    let pb = ping.as_bytes();
    if pb.len() < 7 || &pb[..6] != b"PRISMA" || pb[6] != ABI_REV {
        ux::print("[prisma-svc-probe] FAIL ping-body\n");
        ux::exit(2);
    }
    ux::print("[prisma-svc-probe] ping-ok\n");

    {
        let req = ux::IpcMsg::from_bytes(OP_STAT, &[]);
        let mut rep = ux::IpcMsg::empty();
        if ux::ipc_call(ep, &req, &mut rep) < 0 || rep.as_bytes() != b"online" {
            ux::print("[prisma-svc-probe] FAIL stat\n");
            ux::exit(3);
        }
        ux::print("[prisma-svc-probe] stat-ok\n");
    }

    let path = b"/data/svc-prisma-shm.prsm";
    let password = b"shm-kdf2-password-1";
    let subject = b"owner";

    // REPLACE before CREATE must miss
    match call_shm(ep, OP_REPLACE, path, password, &[], subject, None) {
        Ok(m) if m.as_bytes() == b"E_MISSING" => ux::print("[prisma-svc-probe] replace-miss-ok\n"),
        _ => {
            ux::print("[prisma-svc-probe] FAIL replace-miss\n");
            ux::exit(4);
        }
    }

    match call_shm(ep, OP_CREATE, path, password, &[], subject, None) {
        Ok(m) if m.as_bytes() == b"OK" => ux::print("[prisma-svc-probe] create-ok\n"),
        _ => {
            ux::print("[prisma-svc-probe] FAIL create\n");
            ux::exit(5);
        }
    }

    match call_shm(
        ep,
        OP_OPEN_READ,
        path,
        password,
        &[],
        subject,
        Some(b"svc-private-secret"),
    ) {
        Ok(_) => ux::print("[prisma-svc-probe] read-ok\n"),
        Err(_) => {
            ux::print("[prisma-svc-probe] FAIL read\n");
            ux::exit(6);
        }
    }

    // outsider subject must deny
    match call_shm(ep, OP_OPEN_READ, path, password, &[], b"outsider", None) {
        Ok(m) if m.as_bytes() == b"E_READ" => ux::print("[prisma-svc-probe] neg-subject-ok\n"),
        _ => {
            ux::print("[prisma-svc-probe] FAIL neg-subject\n");
            ux::exit(7);
        }
    }

    let new_body = b"svc-replaced-secret";
    match call_shm(ep, OP_REPLACE, path, password, new_body, subject, None) {
        Ok(m) if m.as_bytes() == b"OK" => ux::print("[prisma-svc-probe] replace-ok\n"),
        _ => {
            ux::print("[prisma-svc-probe] FAIL replace\n");
            ux::exit(8);
        }
    }

    match call_shm(ep, OP_OPEN_READ, path, password, &[], subject, Some(new_body)) {
        Ok(_) => ux::print("[prisma-svc-probe] read-replaced-ok\n"),
        Err(_) => {
            ux::print("[prisma-svc-probe] FAIL read-replaced\n");
            ux::exit(9);
        }
    }

    match call_shm(ep, OP_VERIFY, path, password, &[], subject, None) {
        Ok(m) if m.as_bytes() == b"OK" => ux::print("[prisma-svc-probe] verify-ok\n"),
        _ => {
            ux::print("[prisma-svc-probe] FAIL verify\n");
            ux::exit(10);
        }
    }

    {
        let req = ux::IpcMsg::from_bytes(OP_CREATE, &[]);
        let mut rep = ux::IpcMsg::empty();
        let rc = ux::ipc_call(ep, &req, &mut rep);
        if rc < 0 || rep.as_bytes() != b"E_BADCAP" {
            ux::print("[prisma-svc-probe] FAIL neg-badcap\n");
            ux::exit(11);
        }
        ux::print("[prisma-svc-probe] neg-badcap-ok\n");
    }

    ux::print("[prisma-svc-probe] OK\n");
    ux::exit(0);
}
