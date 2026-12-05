#![no_std]
#![no_main]

//! External Third-Party / SDK Demo App (`sdk_horizon_demo`).
//! Built outside `userspace/` against `VOS Native SDK 0.3.0-horizon` (`libveltrix::sdk`),
//! packaged with `scripts/mkvpk.py` as an Ed25519-signed `.vpk`, installed over HTTP or V-FS
//! without rebuilding `bootfs.img`, and tested across v1 -> v2 upgrade -> v1 rollback while
//! preserving persistent `/data/ad/sdk_horizon_demo.dat`.

use libveltrix::sdk::{vaudit, vdrive, vid, VOS_SDK_VERSION};
use libveltrix::*;

const DEMO_VER: &str = match option_env!("VPK_DEMO_VER") {
    Some(v) => v,
    None => "1",
};

fn parse_runs(data: &[u8]) -> u64 {
    let s = core::str::from_utf8(data).unwrap_or("");
    for line in s.split('\n') {
        if let Some(val) = line.strip_prefix("runs=") {
            let mut n = 0u64;
            for &b in val.trim().as_bytes() {
                if b.is_ascii_digit() {
                    n = n * 10 + (b - b'0') as u64;
                }
            }
            return n;
        }
    }
    0
}

fn push_u64(dst: &mut [u8], pos: &mut usize, mut v: u64) {
    let mut tmp = [0u8; 20];
    let mut n = 0usize;
    if v == 0 {
        tmp[0] = b'0';
        n = 1;
    } else {
        while v > 0 && n < 20 {
            tmp[n] = b'0' + (v % 10) as u8;
            v /= 10;
            n += 1;
        }
        tmp[..n].reverse();
    }
    let take = n.min(dst.len() - *pos);
    dst[*pos..*pos + take].copy_from_slice(&tmp[..take]);
    *pos += take;
}

fn push_str(dst: &mut [u8], pos: &mut usize, s: &str) {
    let b = s.as_bytes();
    let take = b.len().min(dst.len() - *pos);
    dst[*pos..*pos + take].copy_from_slice(&b[..take]);
    *pos += take;
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let dat_path = "/data/ad/sdk_horizon_demo.dat";
    let mut runs = 0u64;
    if let Some(vfs) = vdrive::open_service() {
        let mut buf = [0u8; 96];
        if let Ok((fd, sz, _)) = vfs_open(vfs, dat_path) {
            let take = (sz as usize).min(buf.len());
            if take > 0 {
                let shm = shm_create(4096);
                if shm > 0 {
                    if let Ok(cnt) = vfs_read_shm(vfs, fd, take as u32, shm as u32) {
                        let va = shm_map(shm as u32, 0, SHM_MAP_READ);
                        if va > 0 {
                            let got = (cnt as usize).min(buf.len());
                            unsafe {
                                core::ptr::copy_nonoverlapping(va as usize as *const u8, buf.as_mut_ptr(), got);
                            }
                            runs = parse_runs(&buf[..got]);
                            let _ = shm_unmap(va as usize);
                        }
                    }
                    let _ = cap_close(shm as u32);
                }
            }
            let _ = vfs_close(vfs, fd);
        }
        runs += 1;
        let mut out = [0u8; 96];
        let mut pos = 0usize;
        push_str(&mut out, &mut pos, "runs=");
        push_u64(&mut out, &mut pos, runs);
        push_str(&mut out, &mut pos, "\nlast_v=");
        push_str(&mut out, &mut pos, DEMO_VER);
        push_str(&mut out, &mut pos, "\n");
        let _ = vfs_unlink(vfs, dat_path);
        let _ = vfs_write_file(vfs, dat_path, &out[..pos]);
        let _ = vdrive::sync_all(vfs);
        let _ = cap_close(vfs);
    } else {
        runs = 1;
    }

    let _ = vaudit::record(LOG_LEVEL_INFO, "sdk_horizon_demo executed cleanly");
    print("[sdk_horizon_demo] ver=");
    print(DEMO_VER);
    print(" runs=");
    print_u64(runs);
    print(" sdk=");
    print(VOS_SDK_VERSION);
    print(" pid=");
    print_u64(vid::pid() as u64);
    print("\n");
    exit(0)
}
