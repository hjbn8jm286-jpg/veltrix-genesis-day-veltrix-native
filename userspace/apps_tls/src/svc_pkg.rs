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

mod pkg_transaction;

const MAX_PKGS: usize = 16;
const VPK_HDR_LEN: usize = 224;
const REG_PATH: &str = "/data/apps/reg.bin";
const REC_SIZE: usize = 112;
const PREV_SIZE: usize = REC_SIZE + 64;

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
    let mut signed_msg = Vec::new();
    signed_msg
        .try_reserve_exact(160 + elf.len() + res.len())
        .map_err(|_| E_NOMEM)?;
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
        Ok(n) if n as usize == size => size,
        Ok(_) => {
            let _ = cap_close(shm_cap);
            return Err(E_IO);
        }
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
    let mut out = Vec::new();
    if out.try_reserve_exact(got).is_err() {
        let _ = shm_unmap(va as usize);
        let _ = cap_close(shm_cap);
        return Err(E_NOMEM);
    }
    out.resize(got, 0);
    unsafe {
        core::ptr::copy_nonoverlapping(va as usize as *const u8, out.as_mut_ptr(), got);
    }
    let _ = shm_unmap(va as usize);
    let _ = cap_close(shm_cap);
    Ok(out)
}

struct PkgState {
    vfs_ep: u32,
    init_ep: u32,
    log_ep: u32,
    trust_pub: [u8; 32],
    has_trust: bool,
    needs_recovery: bool,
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
            needs_recovery: true,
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
        self.needs_recovery = true;
        if pkg_transaction::recover(self.vfs_ep).is_err() {
            return;
        }
        match read_vfs_all(self.vfs_ep, REG_PATH) {
            Ok(buf) if buf.len() == MAX_PKGS * REC_SIZE => {
                for (r, data) in self.recs.iter_mut().zip(buf.chunks_exact(REC_SIZE)) {
                    *r = PkgRecord::decode(data);
                    // Legacy builds retained only prev_version, not previous
                    // permissions/dependencies/digest. Do not invent metadata.
                    if r.used && r.has_prev {
                        let p = format!("/data/app/{}/old.rec", r.id_str());
                        match vfs_stat(self.vfs_ep, &p) {
                            Err(E_NOTFOUND) => {
                                r.has_prev = false;
                                r.prev_version = 0;
                            }
                            Ok((n, _, _)) if n as usize == PREV_SIZE => (),
                            _ => return,
                        }
                    }
                }
            }
            Err(E_NOTFOUND) => self.recs.fill(PkgRecord::empty()),
            _ => return,
        }
        self.needs_recovery = false;
    }

    fn transaction(
        &mut self,
        id: &str,
        slot: usize,
        apply: impl FnOnce(&mut Self) -> Result<(), i64>,
    ) -> Result<(), i64> {
        let previous = self.recs[slot];
        self.needs_recovery = true;
        let run = (|| {
            pkg_transaction::prepare(self.vfs_ep, id)?;
            apply(self)?;
            let mut buf = vec![0u8; MAX_PKGS * REC_SIZE];
            for (r, dst) in self.recs.iter().zip(buf.chunks_exact_mut(REC_SIZE)) {
                r.encode(dst);
            }
            pkg_transaction::write(self.vfs_ep, REG_PATH, &buf)?;
            pkg_transaction::finish(self.vfs_ep)
        })();
        if let Err(e) = run {
            self.recs[slot] = previous;
            self.load_registry();
            return Err(e);
        }
        self.needs_recovery = false;
        Ok(())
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

        let id = parsed.app_id;
        let dir = format!("/data/app/{}", id);
        let cur = format!("{}/cur.elf", dir);
        let res = format!("{}/res.bin", dir);
        let existing = self.find_slot(id);
        let slot = existing
            .or_else(|| self.recs.iter().position(|r| !r.used))
            .ok_or(E_NOSPC)?;
        self.transaction(id, slot, |st| {
            let ep = st.vfs_ep;
            match vfs_mkdir(ep,&dir) {
                E_OK | E_EXISTS => (),
                e => return Err(e),
            }
            let mut r = PkgRecord::empty();
            if existing.is_some() {
                let mut old = st.recs[slot];
                let old_elf = read_vfs_all(ep, &cur)?;
                if old_elf.len() != old.elf_len as usize {
                    return Err(E_IO);
                }
                let mut record = [0u8; PREV_SIZE];
                record[REC_SIZE..REC_SIZE + 32].copy_from_slice(&Sha256::digest(&old_elf));
                pkg_transaction::write(ep, &format!("{}/prv.elf", dir), &old_elf)?;
                drop(old_elf);
                let prs = format!("{}/prs.bin", dir);
                if old.res_len > 0 {
                    let data = read_vfs_all(ep, &res)?;
                    if data.len() != old.res_len as usize {
                        return Err(E_IO);
                    }
                    record[REC_SIZE + 32..].copy_from_slice(&Sha256::digest(&data));
                    pkg_transaction::write(ep, &prs, &data)?;
                } else {
                    pkg_transaction::remove(ep, &prs)?;
                }
                old.has_prev = false;
                old.prev_version = 0;
                old.encode(&mut record[..REC_SIZE]);
                pkg_transaction::write(ep, &format!("{}/old.rec", dir), &record)?;
                r.has_prev = true;
                r.prev_version = old.version;
            }
            pkg_transaction::write(ep, &cur, parsed.elf)?;
            if parsed.res.is_empty() {
                pkg_transaction::remove(ep, &res)?;
            } else {
                pkg_transaction::write(ep, &res, parsed.res)?;
            }
            let dat = format!("/data/ad/{}.dat", id);
            match vfs_stat(ep, &dat) {
                Ok(_) => (),
                Err(E_NOTFOUND) => pkg_transaction::write(
                    ep,
                    &dat,
                    format!("runs=0\ninstalled_v={}\n", parsed.version).as_bytes(),
                )?,
                Err(e) => return Err(e),
            }
            r.used = true;
            r.version = parsed.version;
            r.perm_mask = parsed.perm_mask;
            r.elf_len = parsed.elf.len() as u32;
            r.res_len = parsed.res.len() as u32;
            r.id_len = id.len();
            r.id[..id.len()].copy_from_slice(id.as_bytes());
            r.deps_len = parsed.deps.len();
            r.deps[..r.deps_len].copy_from_slice(parsed.deps.as_bytes());
            r.sha256 = parsed.sha256;
            st.recs[slot] = r;
            Ok(())
        })?;
        self.audit(
            1,
            if existing.is_some() {
                "vpk upgraded native app (rollback ready)"
            } else {
                "vpk installed signed native app"
            },
        );
        Ok((parsed.version, existing.is_some() as u32))
    }

    fn rollback_pkg(&mut self, id: &str) -> Result<u32, i64> {
        let slot = self.find_slot(id).ok_or(E_NOTFOUND)?;
        if !self.recs[slot].has_prev {
            return Err(E_NOTFOUND);
        }
        let dir = format!("/data/app/{}", id);
        let meta_path = format!("{}/old.rec", dir);
        let meta = read_vfs_all(self.vfs_ep, &meta_path)?;
        if meta.len() != PREV_SIZE {
            return Err(E_IO);
        }
        let old = PkgRecord::decode(&meta);
        if !old.used
            || old.id_str() != id
            || old.version != self.recs[slot].prev_version
            || old.has_prev
        {
            return Err(E_IO);
        }
        self.transaction(id, slot, |st| {
            let ep = st.vfs_ep;
            let prev = format!("{}/prv.elf", dir);
            let bytes = read_vfs_all(ep, &prev)?;
            if bytes.len() != old.elf_len as usize
                || !validate_elf64_wx(&bytes)
                || Sha256::digest(&bytes).as_slice() != &meta[REC_SIZE..REC_SIZE + 32]
            {
                return Err(E_IO);
            }
            pkg_transaction::write(ep, &format!("{}/cur.elf", dir), &bytes)?;
            drop(bytes);
            let res = format!("{}/res.bin", dir);
            let prs = format!("{}/prs.bin", dir);
            if old.res_len == 0 {
                pkg_transaction::remove(ep, &res)?;
            } else {
                let data = read_vfs_all(ep, &prs)?;
                if data.len() != old.res_len as usize
                    || Sha256::digest(&data).as_slice() != &meta[REC_SIZE + 32..]
                {
                    return Err(E_IO);
                }
                pkg_transaction::write(ep, &res, &data)?;
            }
            for p in [&prev, &prs, &meta_path] {
                pkg_transaction::remove(ep, p)?;
            }
            st.recs[slot] = old;
            Ok(())
        })?;
        self.audit(1, "vpk rolled back app to previous version");
        Ok(old.version)
    }

    fn uninstall_pkg(&mut self, id: &str) -> i64 {
        let Some(slot) = self.find_slot(id) else {
            return E_NOTFOUND;
        };
        match self.transaction(id, slot, |st| {
            for name in ["cur.elf", "res.bin", "prv.elf", "prs.bin", "old.rec"] {
                pkg_transaction::remove(st.vfs_ep, &format!("/data/app/{}/{}", id, name))?;
            }
            pkg_transaction::remove_empty_directory(st.vfs_ep,id)?;
            st.recs[slot] = PkgRecord::empty();
            Ok(())
        }) {
            Ok(()) => {
                self.audit(1, "vpk uninstalled app");
                E_OK
            }
            Err(e) => e,
        }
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
    if ep < 0 {
        print("[svc:pkg] FATAL: failed to create endpoint\n");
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
    // Publish the service only after the journal has been replayed. A shell
    // that waits for this name then sees a prompt that means recovery finished.
    if st.needs_recovery {
        print("[svc:pkg] recovery incomplete; installs refused until the journal replays\n");
    } else {
        print("[svc:pkg] online (VPK1 Ed25519+SHA256 package manager ready)\n");
    }
    if svc_register(PKG_SVC_NAME, ep as u32) != E_OK {
        print("[svc:pkg] FATAL: failed to register veltrix.pkg\n");
        exit(1);
    }

    loop {
        let mut req = IpcMsg::empty();
        let rc = ipc_recv(ep as u32, &mut req);
        if rc < 0 {
            continue;
        }
        let reply_cap = if rc > 0 { Some(rc as u32) } else { None };
        let mut rep = IpcMsg::empty();

        if st.needs_recovery {
            st.load_registry();
        }
        if st.needs_recovery {
            if req.cap != CAP_NONE {
                let _ = cap_close(req.cap);
            }
            rep.tag = E_IO as u64;
            if let Some(rcap) = reply_cap {
                let _ = ipc_reply(rcap, &rep);
            }
            continue;
        }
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
                        let mut info = ShmInfo::empty();
                        let va = if shm_info(cap_in, &mut info) == E_OK
                            && sz <= info.size_bytes as usize
                        {
                            shm_map(cap_in, 0, SHM_MAP_READ)
                        } else {
                            E_INVAL
                        };
                        if va <= 0 {
                            let _ = cap_close(cap_in);
                            rep.tag = E_FAULT as u64;
                        } else {
                            let raw = unsafe {
                                core::slice::from_raw_parts(va as usize as *const u8, sz)
                            };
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
