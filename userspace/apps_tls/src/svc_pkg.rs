#![no_std]
#![no_main]

//! Veltrix OS 0.3.0 Native App Package Manager Service (`"veltrix.pkg"`, format `VPK1`).
//! - Verifies SHA-256 + Ed25519 signature against read-only `/boot/vpk_trust.pub`.
//! - Validates ELF64 AArch64 W^X segments & declared dependencies.
//! - Installs/upgrades/rolls back/uninstalls native user apps into `/data/app/<id>/`
//!   while preserving `/data/ad/<id>.dat` appdata across upgrades & rollbacks —
//!   WITHOUT rebuilding `bootfs.img` or rebooting the kernel.

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};
use ed25519_dalek::{Signature, VerifyingKey};
use libveltrix::heap::CoalescingHeap;
use libveltrix::*;
use sha2::{Digest, Sha256};

#[global_allocator]
static HEAP: CoalescingHeap<{ 384 * 1024 }> = CoalescingHeap::new();

const MAX_PKGS: usize = 16;
const VPK_HDR_LEN: usize = 224;
const REG_PATH: &str = "/data/apps/reg.bin";
const REC_SIZE: usize = 112;

#[derive(Clone, Copy)]
struct PkgRecord {
    used: bool,
    has_prev: bool,
    version: u32,
    prev_version: u32,
    perm_mask: u32,
    elf_len: u32,
    res_len: u32,
    id: [u8; 24],
    id_len: usize,
    deps: [u8; 32],
    deps_len: usize,
    sha256: [u8; 32],
}

impl PkgRecord {
    const fn empty() -> Self {
        Self {
            used: false,
            has_prev: false,
            version: 0,
            prev_version: 0,
            perm_mask: 0,
            elf_len: 0,
            res_len: 0,
            id: [0; 24],
            id_len: 0,
            deps: [0; 32],
            deps_len: 0,
            sha256: [0; 32],
        }
    }

    fn id_str(&self) -> &str {
        core::str::from_utf8(&self.id[..self.id_len]).unwrap_or("")
    }

    fn encode(&self, dst: &mut [u8]) {
        dst.fill(0);
        dst[0] = self.used as u8;
        dst[1] = self.has_prev as u8;
        dst[2] = self.id_len as u8;
        dst[3] = self.deps_len as u8;
        dst[4..8].copy_from_slice(&self.version.to_le_bytes());
        dst[8..12].copy_from_slice(&self.prev_version.to_le_bytes());
        dst[12..16].copy_from_slice(&self.perm_mask.to_le_bytes());
        dst[16..20].copy_from_slice(&self.elf_len.to_le_bytes());
        dst[20..24].copy_from_slice(&self.res_len.to_le_bytes());
        dst[24..48].copy_from_slice(&self.id);
        dst[48..80].copy_from_slice(&self.deps);
        dst[80..112].copy_from_slice(&self.sha256);
    }

    fn decode(src: &[u8]) -> Self {
        let mut r = Self::empty();
        if src.len() < REC_SIZE || src[0] == 0 {
            return r;
        }
        r.used = true;
        r.has_prev = src[1] != 0;
        r.id_len = (src[2] as usize).min(24);
        r.deps_len = (src[3] as usize).min(32);
        r.version = u32::from_le_bytes([src[4], src[5], src[6], src[7]]);
        r.prev_version = u32::from_le_bytes([src[8], src[9], src[10], src[11]]);
        r.perm_mask = u32::from_le_bytes([src[12], src[13], src[14], src[15]]);
        r.elf_len = u32::from_le_bytes([src[16], src[17], src[18], src[19]]);
        r.res_len = u32::from_le_bytes([src[20], src[21], src[22], src[23]]);
        r.id.copy_from_slice(&src[24..48]);
        r.deps.copy_from_slice(&src[48..80]);
        r.sha256.copy_from_slice(&src[80..112]);
        r
    }
}

struct ParsedVpk<'a> {
    app_id: &'a str,
    version: u32,
    perm_mask: u32,
    deps: &'a str,
    sha256: [u8; 32],
    elf: &'a [u8],
    res: &'a [u8],
}

fn cstr_end(b: &[u8]) -> &[u8] {
    let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    &b[..n]
}

fn valid_app_id(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 18 {
        return false;
    }
    b.iter()
        .all(|&c| (b'a'..=b'z').contains(&c) || (b'0'..=b'9').contains(&c) || c == b'_' || c == b'-')
}

fn validate_elf64_wx(elf: &[u8]) -> bool {
    if elf.len() < 64 || &elf[0..4] != b"\x7fELF" {
        return false;
    }
    if elf[4] != 2 || elf[5] != 1 {
        return false;
    }
    let e_type = u16::from_le_bytes([elf[16], elf[17]]);
    let e_machine = u16::from_le_bytes([elf[18], elf[19]]);
    let e_entry = u64::from_le_bytes(elf[24..32].try_into().unwrap());
    let e_phoff = u64::from_le_bytes(elf[32..40].try_into().unwrap()) as usize;
    let e_phentsize = u16::from_le_bytes([elf[54], elf[55]]) as usize;
    let e_phnum = u16::from_le_bytes([elf[56], elf[57]]) as usize;

    if e_type != 2 || e_machine != 183 || e_phentsize < 56 || e_phnum == 0 || e_phnum > 16 {
        return false;
    }
    if e_entry < 0x40_0000 || e_entry >= 0x8000_0000 {
        return false;
    }
    let Some(end) = e_phoff.checked_add(e_phentsize * e_phnum) else {
        return false;
    };
    if end > elf.len() {
        return false;
    }

    let mut loads = 0usize;
    for i in 0..e_phnum {
        let off = e_phoff + i * e_phentsize;
        let p_type = u32::from_le_bytes(elf[off..off + 4].try_into().unwrap());
        let p_flags = u32::from_le_bytes(elf[off + 4..off + 8].try_into().unwrap());
        let p_offset = u64::from_le_bytes(elf[off + 8..off + 16].try_into().unwrap());
        let p_vaddr = u64::from_le_bytes(elf[off + 16..off + 24].try_into().unwrap());
        let p_filesz = u64::from_le_bytes(elf[off + 32..off + 40].try_into().unwrap());
        let p_memsz = u64::from_le_bytes(elf[off + 40..off + 48].try_into().unwrap());
        if p_type == 1 {
            loads += 1;
            // Strict W^X: PF_W (2) + PF_X (1) forbidden together
            if (p_flags & 3) == 3 {
                return false;
            }
            if p_filesz > p_memsz || p_vaddr < 0x40_0000 || p_vaddr.saturating_add(p_memsz) > 0x8000_0000 {
                return false;
            }
            if p_offset.saturating_add(p_filesz) > elf.len() as u64 {
                return false;
            }
        }
    }
    loads > 0
}

fn verify_vpk<'a>(raw: &'a [u8], trust_pub: &[u8; 32]) -> Result<ParsedVpk<'a>, i64> {
    if raw.len() < VPK_HDR_LEN || &raw[0..4] != &VPK_MAGIC {
        return Err(E_INVAL);
    }
    let fmt_ver = u16::from_le_bytes([raw[4], raw[5]]);
    if fmt_ver != 1 {
        return Err(E_INVAL);
    }
    let version = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
    let perm_mask = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
    let app_id = core::str::from_utf8(cstr_end(&raw[16..48])).map_err(|_| E_INVAL)?;
    if !valid_app_id(app_id) {
        return Err(E_INVAL);
    }
    let deps = core::str::from_utf8(cstr_end(&raw[48..80])).map_err(|_| E_INVAL)?;
    let elf_len = u32::from_le_bytes([raw[80], raw[81], raw[82], raw[83]]) as usize;
    let res_len = u32::from_le_bytes([raw[84], raw[85], raw[86], raw[87]]) as usize;
    let mut expected_sha = [0u8; 32];
    expected_sha.copy_from_slice(&raw[88..120]);
    if &raw[120..152] != trust_pub {
        return Err(E_PERM);
    }
    let total_expected = VPK_HDR_LEN.checked_add(elf_len).and_then(|v| v.checked_add(res_len)).ok_or(E_INVAL)?;
    if total_expected != raw.len() || elf_len < 64 || elf_len > 1024 * 1024 {
        return Err(E_INVAL);
    }

    let elf = &raw[VPK_HDR_LEN..VPK_HDR_LEN + elf_len];
    let res = &raw[VPK_HDR_LEN + elf_len..total_expected];

    // 1. Verify SHA-256 over (head_88 || elf || res)
    let mut hasher = Sha256::new();
    hasher.update(&raw[0..88]);
    hasher.update(elf);
    hasher.update(res);
    let calc = hasher.finalize();
    if calc.as_slice() != &expected_sha {
        return Err(E_PERM);
    }

    // 2. Verify Ed25519 signature over (head_160 || elf || res)
    let vk = VerifyingKey::from_bytes(trust_pub).map_err(|_| E_PERM)?;
    let sig_bytes: [u8; 64] = raw[160..224].try_into().map_err(|_| E_INVAL)?;
    let sig = Signature::from_bytes(&sig_bytes);
    let mut signed_msg = Vec::with_capacity(160 + elf.len() + res.len());
    signed_msg.extend_from_slice(&raw[0..160]);
    signed_msg.extend_from_slice(elf);
    signed_msg.extend_from_slice(res);
    vk.verify_strict(&signed_msg, &sig).map_err(|_| E_PERM)?;

    // 3. Verify ELF64 AArch64 W^X
    if !validate_elf64_wx(elf) {
        return Err(E_INVAL);
    }

    Ok(ParsedVpk {
        app_id,
        version,
        perm_mask,
        deps,
        sha256: expected_sha,
        elf,
        res,
    })
}

fn read_vfs_all(vfs_ep: u32, path: &str) -> Result<Vec<u8>, i64> {
    let (fd, size_u32, _) = vfs_open(vfs_ep, path)?;
    let size = size_u32 as usize;
    if size > 1536 * 1024 {
        let _ = vfs_close(vfs_ep, fd);
        return Err(E_INVAL);
    }
    if size == 0 {
        let _ = vfs_close(vfs_ep, fd);
        return Ok(Vec::new());
    }
    let shm_sz = (size + 4095) & !4095;
    let shm = shm_create(shm_sz);
    if shm <= 0 {
        let _ = vfs_close(vfs_ep, fd);
        return Err(E_NOMEM);
    }
    let shm_cap = shm as u32;
    let res = vfs_read_shm(vfs_ep, fd, size as u32, shm_cap);
    let _ = vfs_close(vfs_ep, fd);
    let got = match res {
        Ok(n) => (n as usize).min(size),
        Err(e) => {
            let _ = cap_close(shm_cap);
            return Err(e);
        }
    };
    let va = shm_map(shm_cap, 0, SHM_MAP_READ);
    if va <= 0 {
        let _ = cap_close(shm_cap);
        return Err(E_FAULT);
    }
    let mut out = vec![0u8; got];
    unsafe {
        core::ptr::copy_nonoverlapping(va as usize as *const u8, out.as_mut_ptr(), got);
    }
    let _ = shm_unmap(va as usize);
    let _ = cap_close(shm_cap);
    Ok(out)
}

fn write_vfs_replace(vfs_ep: u32, path: &str, data: &[u8]) -> i64 {
    let _ = vfs_unlink(vfs_ep, path);
    let rc = vfs_write_file(vfs_ep, path, data);
    if rc < 0 { rc } else { E_OK }
}

struct PkgState {
    vfs_ep: u32,
    init_ep: u32,
    log_ep: u32,
    trust_pub: [u8; 32],
    has_trust: bool,
    recs: [PkgRecord; MAX_PKGS],
}

impl PkgState {
    const fn new() -> Self {
        Self {
            vfs_ep: 0,
            init_ep: 0,
            log_ep: 0,
            trust_pub: [0; 32],
            has_trust: false,
            recs: [PkgRecord::empty(); MAX_PKGS],
        }
    }

    fn audit(&self, level: u8, msg: &str) {
        if self.log_ep != 0 {
            let _ = syslog(self.log_ep, level, msg);
        }
    }

    fn load_registry(&mut self) {
        if self.vfs_ep == 0 {
            return;
        }
        let _ = vfs_mkdir(self.vfs_ep, "/data/app");
        let _ = vfs_mkdir(self.vfs_ep, "/data/apps");
        let _ = vfs_mkdir(self.vfs_ep, "/data/ad");
        let _ = vfs_mkdir(self.vfs_ep, "/data/inbox");
        if let Ok(buf) = read_vfs_all(self.vfs_ep, REG_PATH) {
            for i in 0..MAX_PKGS {
                let off = i * REC_SIZE;
                if off + REC_SIZE <= buf.len() {
                    self.recs[i] = PkgRecord::decode(&buf[off..off + REC_SIZE]);
                }
            }
        }
    }

    fn save_registry(&self) -> i64 {
        if self.vfs_ep == 0 {
            return E_NOTFOUND;
        }
        let mut buf = vec![0u8; MAX_PKGS * REC_SIZE];
        for i in 0..MAX_PKGS {
            self.recs[i].encode(&mut buf[i * REC_SIZE..(i + 1) * REC_SIZE]);
        }
        let rc = write_vfs_replace(self.vfs_ep, REG_PATH, &buf);
        let _ = vfs_sync(self.vfs_ep);
        rc
    }

    fn find_slot(&self, id: &str) -> Option<usize> {
        (0..MAX_PKGS).find(|&i| self.recs[i].used && self.recs[i].id_str() == id)
    }

    fn check_deps(&self, deps: &str) -> bool {
        if deps.is_empty() {
            return true;
        }
        for dep in deps.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
            if dep.starts_with("veltrix.") {
                let rc = svc_lookup(dep);
                if rc <= 0 {
                    return false;
                }
                let _ = cap_close(rc as u32);
            } else if self.find_slot(dep).is_none() {
                return false;
            }
        }
        true
    }

    fn install_vpk(&mut self, raw: &[u8]) -> Result<(u32, u32), i64> {
        if !self.has_trust {
            return Err(E_PERM);
        }
        let parsed = verify_vpk(raw, &self.trust_pub)?;
        if !self.check_deps(parsed.deps) {
            self.audit(2, "vpk dependency unmet");
            return Err(E_NOTFOUND);
        }

        let dir = format!("/data/app/{}", parsed.app_id);
        let _ = vfs_mkdir(self.vfs_ep, &dir);
        let cur_path = format!("/data/app/{}/cur.elf", parsed.app_id);
        let prv_path = format!("/data/app/{}/prv.elf", parsed.app_id);
        let res_path = format!("/data/app/{}/res.bin", parsed.app_id);
        let prs_path = format!("/data/app/{}/prs.bin", parsed.app_id);
        let dat_path = format!("/data/ad/{}.dat", parsed.app_id);

        let existing = self.find_slot(parsed.app_id);
        let mut upgraded = 0u32;
        let slot = if let Some(s) = existing {
            // Preserve previous version for rollback
            if let Ok(old_elf) = read_vfs_all(self.vfs_ep, &cur_path) {
                let _ = write_vfs_replace(self.vfs_ep, &prv_path, &old_elf);
            }
            if let Ok(old_res) = read_vfs_all(self.vfs_ep, &res_path) {
                if !old_res.is_empty() {
                    let _ = write_vfs_replace(self.vfs_ep, &prs_path, &old_res);
                }
            }
            self.recs[s].prev_version = self.recs[s].version;
            self.recs[s].has_prev = true;
            upgraded = 1;
            s
        } else {
            let Some(free_s) = (0..MAX_PKGS).find(|&i| !self.recs[i].used) else {
                return Err(E_NOSPC);
            };
            self.recs[free_s] = PkgRecord::empty();
            free_s
        };

        if write_vfs_replace(self.vfs_ep, &cur_path, parsed.elf) != E_OK {
            return Err(E_IO);
        }
        if !parsed.res.is_empty() {
            let _ = write_vfs_replace(self.vfs_ep, &res_path, parsed.res);
        } else {
            let _ = vfs_unlink(self.vfs_ep, &res_path);
        }

        // Initialize appdata ONLY if missing (never overwrite across upgrades!)
        if vfs_stat(self.vfs_ep, &dat_path).is_err() {
            let init_dat = format!("runs=0\ninstalled_v={}\n", parsed.version);
            let _ = vfs_write_file(self.vfs_ep, &dat_path, init_dat.as_bytes());
        }

        let r = &mut self.recs[slot];
        r.used = true;
        r.version = parsed.version;
        r.perm_mask = parsed.perm_mask;
        r.elf_len = parsed.elf.len() as u32;
        r.res_len = parsed.res.len() as u32;
        let idb = parsed.app_id.as_bytes();
        r.id.fill(0);
        r.id[..idb.len()].copy_from_slice(idb);
        r.id_len = idb.len();
        let db = parsed.deps.as_bytes();
        r.deps.fill(0);
        r.deps[..db.len()].copy_from_slice(db);
        r.deps_len = db.len();
        r.sha256 = parsed.sha256;

        let _ = self.save_registry();
        self.audit(
            1,
            if upgraded == 1 {
                "vpk upgraded native app (rollback ready)"
            } else {
                "vpk installed signed native app"
            },
        );
        Ok((parsed.version, upgraded))
    }

    fn rollback_pkg(&mut self, app_id: &str) -> Result<u32, i64> {
        let Some(slot) = self.find_slot(app_id) else {
            return Err(E_NOTFOUND);
        };
        if !self.recs[slot].has_prev {
            return Err(E_NOTFOUND);
        }
        let cur_path = format!("/data/app/{}/cur.elf", app_id);
        let prv_path = format!("/data/app/{}/prv.elf", app_id);
        let res_path = format!("/data/app/{}/res.bin", app_id);
        let prs_path = format!("/data/app/{}/prs.bin", app_id);

        let prev_elf = read_vfs_all(self.vfs_ep, &prv_path)?;
        if !validate_elf64_wx(&prev_elf) {
            return Err(E_INVAL);
        }
        if write_vfs_replace(self.vfs_ep, &cur_path, &prev_elf) != E_OK {
            return Err(E_IO);
        }
        if let Ok(prev_res) = read_vfs_all(self.vfs_ep, &prs_path) {
            let _ = write_vfs_replace(self.vfs_ep, &res_path, &prev_res);
        } else {
            let _ = vfs_unlink(self.vfs_ep, &res_path);
        }
        let _ = vfs_unlink(self.vfs_ep, &prv_path);
        let _ = vfs_unlink(self.vfs_ep, &prs_path);

        let restored_ver = self.recs[slot].prev_version;
        self.recs[slot].version = restored_ver;
        self.recs[slot].prev_version = 0;
        self.recs[slot].has_prev = false;
        self.recs[slot].elf_len = prev_elf.len() as u32;
        let _ = self.save_registry();
        self.audit(1, "vpk rolled back app to previous version");
        Ok(restored_ver)
    }

    fn uninstall_pkg(&mut self, app_id: &str) -> i64 {
        let Some(slot) = self.find_slot(app_id) else {
            return E_NOTFOUND;
        };
        for f in ["cur.elf", "prv.elf", "res.bin", "prs.bin"] {
            let p = format!("/data/app/{}/{}", app_id, f);
            let _ = vfs_unlink(self.vfs_ep, &p);
        }
        self.recs[slot] = PkgRecord::empty();
        let _ = self.save_registry();
        self.audit(1, "vpk uninstalled app");
        E_OK
    }

    fn launch_pkg(&self, app_id: &str) -> Result<u32, i64> {
        let Some(slot) = self.find_slot(app_id) else {
            return Err(E_NOTFOUND);
        };
        let deps = core::str::from_utf8(&self.recs[slot].deps[..self.recs[slot].deps_len]).unwrap_or("");
        if !self.check_deps(deps) {
            return Err(E_NOTFOUND);
        }
        if self.init_ep == 0 {
            return Err(E_NOTFOUND);
        }
        let cur_path = format!("/data/app/{}/cur.elf", app_id);
        let mut req = IpcMsg::from_bytes(INIT_OP_SPAWN_ELF, cur_path.as_bytes());
        req.tag = INIT_OP_SPAWN_ELF;
        let mut rep = IpcMsg::empty();
        let rc = ipc_call(self.init_ep, &req, &mut rep);
        if rc != E_OK {
            return Err(rc);
        }
        if rep.tag != 0 || rep.len < 4 {
            return Err(rep.tag as i64);
        }
        let pid = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]);
        Ok(pid)
    }
}

struct SyncPkg(UnsafeCell<PkgState>);
unsafe impl Sync for SyncPkg {}
static PKG_STATE: SyncPkg = SyncPkg(UnsafeCell::new(PkgState::new()));
static INIT_DONE: AtomicBool = AtomicBool::new(false);

fn state_mut() -> &'static mut PkgState {
    INIT_DONE.store(true, Ordering::Release);
    unsafe { &mut *PKG_STATE.0.get() }
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let ep = ep_create();
    if ep < 0 || svc_register(PKG_SVC_NAME, ep as u32) != E_OK {
        print("[svc:pkg] FATAL: failed to register veltrix.pkg\n");
        exit(1);
    }
    let st = state_mut();
    st.vfs_ep = wait_for_service("veltrix.vfs", 3000).unwrap_or(0);
    st.init_ep = wait_for_service("veltrix.init", 3000).unwrap_or(0);
    st.log_ep = wait_for_service("veltrix.log", 1000).unwrap_or(0);

    if st.vfs_ep != 0 {
        if let Ok(pk) = read_vfs_all(st.vfs_ep, "/boot/vpk_trust.pub") {
            if pk.len() == 32 {
                st.trust_pub.copy_from_slice(&pk);
                st.has_trust = true;
            }
        }
        st.load_registry();
    }
    print("[svc:pkg] online (VPK1 Ed25519+SHA256 package manager ready)\n");

    loop {
        let mut req = IpcMsg::empty();
        let rc = ipc_recv(ep as u32, &mut req);
        if rc < 0 {
            continue;
        }
        let reply_cap = if rc > 0 { Some(rc as u32) } else { None };
        let mut rep = IpcMsg::empty();

        match req.tag {
            VPK_OP_LIST => {
                if req.cap != CAP_NONE {
                    let _ = cap_close(req.cap);
                }
                if req.len < 4 {
                    rep.tag = E_INVAL as u64;
                } else {
                    let want_idx = u32::from_le_bytes([req.data[0], req.data[1], req.data[2], req.data[3]]) as usize;
                    let mut seen = 0usize;
                    let mut found = None;
                    for i in 0..MAX_PKGS {
                        if st.recs[i].used {
                            if seen == want_idx {
                                found = Some(&st.recs[i]);
                                break;
                            }
                            seen += 1;
                        }
                    }
                    if let Some(r) = found {
                        rep.tag = 0;
                        let nl = r.id_len.min(20);
                        rep.data[0..4].copy_from_slice(&r.version.to_le_bytes());
                        rep.data[4..8].copy_from_slice(&(nl as u32).to_le_bytes());
                        rep.data[8..8 + nl].copy_from_slice(&r.id[..nl]);
                        rep.data[28..32].copy_from_slice(&r.perm_mask.to_le_bytes());
                        rep.data[32..36].copy_from_slice(&(r.has_prev as u32).to_le_bytes());
                        rep.data[36..40].copy_from_slice(&r.elf_len.to_le_bytes());
                        rep.len = 40;
                    } else {
                        rep.tag = E_NOTFOUND as u64;
                    }
                }
            }
            VPK_OP_VERIFY | VPK_OP_INSTALL_SHM => {
                let cap_in = req.cap;
                if cap_in == CAP_NONE || req.len < 4 {
                    if cap_in != CAP_NONE {
                        let _ = cap_close(cap_in);
                    }
                    rep.tag = E_INVAL as u64;
                } else {
                    let sz = u32::from_le_bytes([req.data[0], req.data[1], req.data[2], req.data[3]]) as usize;
                    if sz < VPK_HDR_LEN || sz > 1280 * 1024 {
                        let _ = cap_close(cap_in);
                        rep.tag = E_INVAL as u64;
                    } else {
                        let va = shm_map(cap_in, 0, SHM_MAP_READ);
                        if va <= 0 {
                            let _ = cap_close(cap_in);
                            rep.tag = E_FAULT as u64;
                        } else {
                            let raw = unsafe { core::slice::from_raw_parts(va as usize as *const u8, sz) };
                            if req.tag == VPK_OP_VERIFY {
                                if !st.has_trust {
                                    rep.tag = E_PERM as u64;
                                } else {
                                    match verify_vpk(raw, &st.trust_pub) {
                                        Ok(p) => {
                                            rep.tag = 0;
                                            let nl = p.app_id.len().min(20);
                                            rep.data[0..4].copy_from_slice(&p.version.to_le_bytes());
                                            rep.data[4..8].copy_from_slice(&p.perm_mask.to_le_bytes());
                                            rep.data[8..12].copy_from_slice(&(nl as u32).to_le_bytes());
                                            rep.data[12..12 + nl].copy_from_slice(&p.app_id.as_bytes()[..nl]);
                                            rep.len = (12 + nl) as u32;
                                        }
                                        Err(e) => rep.tag = e as u64,
                                    }
                                }
                            } else {
                                match st.install_vpk(raw) {
                                    Ok((ver, upg)) => {
                                        rep.tag = 0;
                                        rep.data[0..4].copy_from_slice(&ver.to_le_bytes());
                                        rep.data[4..8].copy_from_slice(&upg.to_le_bytes());
                                        rep.len = 8;
                                    }
                                    Err(e) => rep.tag = e as u64,
                                }
                            }
                            let _ = shm_unmap(va as usize);
                            let _ = cap_close(cap_in);
                        }
                    }
                }
            }
            VPK_OP_ROLLBACK => {
                if req.cap != CAP_NONE {
                    let _ = cap_close(req.cap);
                }
                let id = core::str::from_utf8(req.as_bytes()).unwrap_or("");
                match st.rollback_pkg(id) {
                    Ok(ver) => {
                        rep.tag = 0;
                        rep.data[0..4].copy_from_slice(&ver.to_le_bytes());
                        rep.len = 4;
                    }
                    Err(e) => rep.tag = e as u64,
                }
            }
            VPK_OP_UNINSTALL => {
                if req.cap != CAP_NONE {
                    let _ = cap_close(req.cap);
                }
                let id = core::str::from_utf8(req.as_bytes()).unwrap_or("");
                let r = st.uninstall_pkg(id);
                rep.tag = if r == E_OK { 0 } else { r as u64 };
            }
            VPK_OP_LAUNCH => {
                if req.cap != CAP_NONE {
                    let _ = cap_close(req.cap);
                }
                let id = core::str::from_utf8(req.as_bytes()).unwrap_or("");
                match st.launch_pkg(id) {
                    Ok(pid) => {
                        rep.tag = 0;
                        rep.data[0..4].copy_from_slice(&pid.to_le_bytes());
                        rep.len = 4;
                    }
                    Err(e) => rep.tag = e as u64,
                }
            }
            VPK_OP_INFO => {
                if req.cap != CAP_NONE {
                    let _ = cap_close(req.cap);
                }
                let id = core::str::from_utf8(req.as_bytes()).unwrap_or("");
                if let Some(s) = st.find_slot(id) {
                    let r = &st.recs[s];
                    rep.tag = 0;
                    rep.data[0..4].copy_from_slice(&r.version.to_le_bytes());
                    rep.data[4..8].copy_from_slice(&r.prev_version.to_le_bytes());
                    rep.data[8..12].copy_from_slice(&r.perm_mask.to_le_bytes());
                    rep.data[12..16].copy_from_slice(&(r.has_prev as u32).to_le_bytes());
                    rep.data[16..20].copy_from_slice(&r.elf_len.to_le_bytes());
                    rep.data[20..24].copy_from_slice(&r.res_len.to_le_bytes());
                    rep.data[24..32].copy_from_slice(&r.sha256[..8]);
                    rep.len = 32;
                } else {
                    rep.tag = E_NOTFOUND as u64;
                }
            }
            _ => {
                if req.cap != CAP_NONE {
                    let _ = cap_close(req.cap);
                }
                rep.tag = E_NOSYS as u64;
            }
        }

        if let Some(rcap) = reply_cap {
            let _ = ipc_reply(rcap, &rep);
        }
    }
}

#[allow(dead_code)]
fn _unused(_s: String) {}
