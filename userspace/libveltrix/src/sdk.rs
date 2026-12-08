#![allow(dead_code)]

//! VOS Native SDK 0.3.0 (`libveltrix::sdk`)
//! Formal, versioned native EL0 API facade organizing all Veltrix OS system services.
//! Clearly marks each subsystem's maturity: `Native`, `Experimental`, or `Unimplemented`.

use crate::*;

pub const VOS_SDK_VERSION: &str = "0.3.0-horizon";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SdkMaturity {
    Native,
    Experimental,
    Unimplemented,
}

#[derive(Clone, Copy)]
pub struct SdkModuleMeta {
    pub name: &'static str,
    pub service: &'static str,
    pub maturity: SdkMaturity,
    pub summary: &'static str,
}

pub const SDK_CATALOG: &[SdkModuleMeta] = &[
    SdkModuleMeta {
        name: "V-ID",
        service: "kernel:sysinfo",
        maturity: SdkMaturity::Native,
        summary: "Process PID, service identity & Ed25519 device identity probes",
    },
    SdkModuleMeta {
        name: "V-IPC",
        service: "kernel:nexus",
        maturity: SdkMaturity::Native,
        summary: "Capability-gated synchronous IPC endpoints & zero-copy V-SHM",
    },
    SdkModuleMeta {
        name: "V-Event",
        service: "veltrix.wm",
        maturity: SdkMaturity::Native,
        summary: "Input, resize, focus, wheel & theme event queues",
    },
    SdkModuleMeta {
        name: "V-Permission",
        service: "kernel:cspace+vfs",
        maturity: SdkMaturity::Native,
        summary: "Capability rights (READ/WRITE/MAP/AUDIO/NET) + VFS namespace ACLs",
    },
    SdkModuleMeta {
        name: "V-Audit",
        service: "veltrix.log",
        maturity: SdkMaturity::Native,
        summary: "Persistent system audit logging & VTX hash-chained journal",
    },
    SdkModuleMeta {
        name: "V-Drive",
        service: "veltrix.vfs",
        maturity: SdkMaturity::Native,
        summary: "VFS0 boot RO + VFSW persistent VirtIO block storage",
    },
    SdkModuleMeta {
        name: "V-Vault",
        service: "veltrix.vmail / veltrix.aurum",
        maturity: SdkMaturity::Native,
        summary: "Authenticated AEAD / Olm sealed user & app namespaces",
    },
    SdkModuleMeta {
        name: "V-Package",
        service: "veltrix.pkg",
        maturity: SdkMaturity::Native,
        summary: "VPK1 Ed25519-signed app packages: install/upgrade/rollback without bootfs rebuild",
    },
    SdkModuleMeta {
        name: "V-Theme",
        service: "veltrix.wm",
        maturity: SdkMaturity::Native,
        summary: "Shared Dark/Light design tokens & live WM_EVT_THEME_CHANGED broadcast",
    },
    SdkModuleMeta {
        name: "V-Federation",
        service: "veltrix.federation",
        maturity: SdkMaturity::Native,
        summary: "Signed node discovery, Treaty policies & cross-VM encrypted relay",
    },
    SdkModuleMeta {
        name: "Native UI Toolkit",
        service: "libveltrix::ui + veltrix.wm",
        maturity: SdkMaturity::Native,
        summary: "Shared VFN1 AA CJK/Latin font, Pinyin IME, widgets, clipboard & FilePicker",
    },
    SdkModuleMeta {
        name: "Native Media SDK",
        service: "veltrix.media",
        maturity: SdkMaturity::Experimental,
        summary: "VirtIO-Sound PCM, compositor RGB565 frames, bounded UDP preview; camera_hw=0",
    },
    SdkModuleMeta {
        name: "AURUM IV Olm",
        service: "veltrix.aurum",
        maturity: SdkMaturity::Native,
        summary: "Matrix Olm v3 3DH + Double Ratchet + V-Vault AES256-CBC+HMAC + 1yr Liber Memoriae (clearance=false)",
    },
    SdkModuleMeta {
        name: "V-Mail Group MLS",
        service: "veltrix.vmail",
        maturity: SdkMaturity::Unimplemented,
        summary: "Explicitly returns E_NOSYS until full TreeKEM MLS is verified",
    },
];

pub mod vid {
    use super::*;
    pub fn pid() -> u32 {
        getpid()
    }
    /// Kernel-registered owner, refreshed after service restarts.
    pub fn service_owner(name: &[u8]) -> Option<u32> {
        for slot in 0..48 {
            let mut info = SvcInfo::empty();
            if sysinfo_service(slot, &mut info) == E_OK && info.used != 0
                && info.name.get(..info.name_len as usize) == Some(name)
            {
                return Some(info.owner_pid);
            }
        }
        None
    }

    pub fn version(out: &mut VersionInfo) -> i64 {
        sysinfo_version(out)
    }
    pub fn uptime() -> u64 {
        uptime_ms()
    }
}

pub mod vipc {
    use super::*;
    pub fn lookup(name: &str) -> Option<u32> {
        let rc = svc_lookup(name);
        if rc > 0 { Some(rc as u32) } else { None }
    }
    pub fn wait(name: &str, timeout_ms: u64) -> Option<u32> {
        wait_for_service(name, timeout_ms)
    }
}

/// Typed view of the existing window manager event queue. Poll on the GUI thread.
pub mod vevent {
    use super::*;
    use crate::ui::NativeWindow;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Event {
        Key { code: i32, pressed: bool, scan_code: u32, modifiers: u32 },
        PointerDown { x: i32, y: i32, button: u32 },
        PointerUp { x: i32, y: i32, button: u32 },
        PointerMove { x: i32, y: i32 },
        Scroll { x: i32, y: i32, delta_y: i32 },
        Resize { width: i32, height: i32 },
        Focus(bool),
        ThemeChanged { dark: bool },
        CloseRequested,
        Unknown { kind: u32, a: i32, b: i32, c: u32, d: u32 },
    }

    impl From<(u32, i32, i32, u32, u32)> for Event {
        fn from((kind, a, b, c, d): (u32, i32, i32, u32, u32)) -> Self {
            match kind {
                WM_EVT_KEY => Self::Key { code: a, pressed: b != 0, scan_code: c, modifiers: d },
                WM_EVT_MOUSE_DOWN => Self::PointerDown { x: a, y: b, button: c },
                WM_EVT_MOUSE_UP => Self::PointerUp { x: a, y: b, button: c },
                WM_EVT_MOUSE_MOVE => Self::PointerMove { x: a, y: b },
                WM_EVT_MOUSE_WHEEL => Self::Scroll { x: c as i32, y: b, delta_y: a },
                WM_EVT_RESIZE => Self::Resize { width: a, height: b },
                WM_EVT_FOCUS => Self::Focus(a != 0),
                WM_EVT_THEME_CHANGED => Self::ThemeChanged { dark: a != 0 },
                WM_EVT_CLOSE_REQ => Self::CloseRequested,
                _ => Self::Unknown { kind, a, b, c, d },
            }
        }
    }

    pub fn poll(window: &mut NativeWindow) -> Option<Event> {
        window.poll_event_managed().map(Event::from)
    }
}

pub mod vpermission {
    use super::*;
    /// Map a capability only if the complete requested frame fits.
    pub fn map_buffer(cap: u32, required_bytes: usize, flags: u32) -> i64 {
        let mut info = ShmInfo::empty();
        let rc = shm_info(cap, &mut info);
        if rc != E_OK { return rc; }
        if required_bytes == 0 || required_bytes as u64 > info.size_bytes { return E_INVAL; }
        shm_map(cap, 0, flags)
    }

    pub fn read_buffer(cap: u32, destination: &mut [u8]) -> i64 {
        let va = map_buffer(cap, destination.len().max(1), SHM_MAP_READ);
        if va <= 0 { return va; }
        // The mapped capability grants read access to the whole destination length.
        let source = unsafe { core::slice::from_raw_parts(va as usize as *const u8, destination.len()) };
        destination.copy_from_slice(source);
        shm_unmap(va as usize)
    }

    pub fn write_buffer(cap: u32, source: &[u8]) -> i64 {
        let va = map_buffer(cap, source.len().max(1), SHM_MAP_READ | SHM_MAP_WRITE);
        if va <= 0 { return va; }
        let destination = unsafe { core::slice::from_raw_parts_mut(va as usize as *mut u8, source.len()) };
        destination.copy_from_slice(source);
        shm_unmap(va as usize)
    }

    pub fn grant_read_only_shm(shm_cap: u32) -> Result<u32, i64> {
        let rc = cap_derive(shm_cap, RIGHT_SHM_READ | RIGHT_GRANT);
        if rc > 0 { Ok(rc as u32) } else { Err(rc) }
    }
    pub fn drop_cap(cap: u32) {
        let _ = cap_close(cap);
    }
}

pub mod vaudit {
    use super::*;
    pub fn record(level: u8, msg: &str) -> i64 {
        let rc = svc_lookup("veltrix.log");
        if rc <= 0 {
            return E_NOTFOUND;
        }
        let ep = rc as u32;
        let res = syslog(ep, level, msg);
        let _ = cap_close(ep);
        res
    }
}

pub mod vdrive {
    use super::*;
    pub fn open_service() -> Option<u32> {
        let rc = svc_lookup("veltrix.vfs");
        if rc > 0 { Some(rc as u32) } else { None }
    }
    pub fn sync_all(vfs_ep: u32) -> i64 {
        vfs_sync(vfs_ep)
    }
}

pub mod vtheme {
    pub use crate::ui::{wm_get_theme, wm_set_theme, ThemeMode, ThemeTokens};
}

pub mod vpackage {
    use super::*;

    #[derive(Clone, Copy)]
    pub struct PkgListEntry {
        pub version: u32,
        pub perm_mask: u32,
        pub has_prev: bool,
        pub elf_len: u32,
        pub id: [u8; 24],
        pub id_len: usize,
    }

    impl PkgListEntry {
        pub fn id_str(&self) -> &str {
            core::str::from_utf8(&self.id[..self.id_len]).unwrap_or("")
        }
    }

    #[derive(Clone, Copy)]
    pub struct PkgInfo {
        pub version: u32,
        pub prev_version: u32,
        pub perm_mask: u32,
        pub has_prev: bool,
        pub elf_len: u32,
        pub res_len: u32,
        pub sha256_prefix: [u8; 8],
    }

    pub fn open_service() -> Option<u32> {
        let rc = svc_lookup(PKG_SVC_NAME);
        if rc > 0 { Some(rc as u32) } else { None }
    }

    pub fn list_slot(pkg_ep: u32, slot: u32) -> Result<(u32, [u8; 32], usize), i64> {
        let e = list_slot_ex(pkg_ep, slot)?;
        let mut id = [0u8; 32];
        id[..e.id_len].copy_from_slice(&e.id[..e.id_len]);
        Ok((e.version, id, e.id_len))
    }

    pub fn list_slot_ex(pkg_ep: u32, slot: u32) -> Result<PkgListEntry, i64> {
        let mut req = IpcMsg::empty();
        req.tag = VPK_OP_LIST;
        req.data[0..4].copy_from_slice(&slot.to_le_bytes());
        req.len = 4;
        let mut rep = IpcMsg::empty();
        let rc = ipc_call(pkg_ep, &req, &mut rep);
        if rc != E_OK {
            return Err(rc);
        }
        if rep.tag != 0 {
            return Err(rep.tag as i64);
        }
        let ver = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]);
        let nlen = (u32::from_le_bytes([rep.data[4], rep.data[5], rep.data[6], rep.data[7]]) as usize).min(20);
        let mut id = [0u8; 24];
        id[..nlen].copy_from_slice(&rep.data[8..8 + nlen]);
        let perm_mask = if rep.len >= 32 {
            u32::from_le_bytes([rep.data[28], rep.data[29], rep.data[30], rep.data[31]])
        } else {
            0
        };
        let has_prev = rep.len >= 36 && u32::from_le_bytes([rep.data[32], rep.data[33], rep.data[34], rep.data[35]]) != 0;
        let elf_len = if rep.len >= 40 {
            u32::from_le_bytes([rep.data[36], rep.data[37], rep.data[38], rep.data[39]])
        } else {
            0
        };
        Ok(PkgListEntry {
            version: ver,
            perm_mask,
            has_prev,
            elf_len,
            id,
            id_len: nlen,
        })
    }

    pub fn verify_shm(pkg_ep: u32, shm_cap: u32, size: usize) -> Result<(u32, u32, [u8; 20], usize), i64> {
        let mut req = IpcMsg::empty();
        req.tag = VPK_OP_VERIFY;
        req.cap = shm_cap;
        req.data[0..4].copy_from_slice(&(size as u32).to_le_bytes());
        req.len = 4;
        let mut rep = IpcMsg::empty();
        let rc = ipc_call(pkg_ep, &req, &mut rep);
        if rc != E_OK {
            return Err(rc);
        }
        if rep.tag != 0 {
            return Err(rep.tag as i64);
        }
        let ver = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]);
        let perm = u32::from_le_bytes([rep.data[4], rep.data[5], rep.data[6], rep.data[7]]);
        let nl = (u32::from_le_bytes([rep.data[8], rep.data[9], rep.data[10], rep.data[11]]) as usize).min(20);
        let mut id = [0u8; 20];
        id[..nl].copy_from_slice(&rep.data[12..12 + nl]);
        Ok((ver, perm, id, nl))
    }

    pub fn install_shm(pkg_ep: u32, shm_cap: u32, size: usize) -> Result<(u32, bool), i64> {
        let mut req = IpcMsg::empty();
        req.tag = VPK_OP_INSTALL_SHM;
        req.cap = shm_cap;
        req.data[0..4].copy_from_slice(&(size as u32).to_le_bytes());
        req.len = 4;
        let mut rep = IpcMsg::empty();
        let rc = ipc_call(pkg_ep, &req, &mut rep);
        if rc != E_OK {
            return Err(rc);
        }
        if rep.tag != 0 {
            return Err(rep.tag as i64);
        }
        let ver = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]);
        let upgraded = u32::from_le_bytes([rep.data[4], rep.data[5], rep.data[6], rep.data[7]]) != 0;
        Ok((ver, upgraded))
    }

    pub fn install_from_vfs(pkg_ep: u32, vfs_ep: u32, path: &str) -> Result<(u32, bool), i64> {
        let (fd, size_u32, _) = vfs_open(vfs_ep, path)?;
        let size = size_u32 as usize;
        if size < 224 || size > 1280 * 1024 {
            let _ = vfs_close(vfs_ep, fd);
            return Err(E_INVAL);
        }
        let shm_sz = (size + 4095) & !4095;
        let shm = shm_create(shm_sz);
        if shm <= 0 {
            let _ = vfs_close(vfs_ep, fd);
            return Err(E_NOMEM);
        }
        let shm_cap = shm as u32;
        let read_rc = vfs_read_shm(vfs_ep, fd, size_u32, shm_cap);
        let _ = vfs_close(vfs_ep, fd);
        if let Err(e) = read_rc {
            let _ = cap_close(shm_cap);
            return Err(e);
        }
        let ro_cap = cap_derive(shm_cap, RIGHT_SHM_READ | RIGHT_GRANT);
        let res = if ro_cap > 0 {
            install_shm(pkg_ep, ro_cap as u32, size)
        } else {
            Err(ro_cap)
        };
        let _ = cap_close(shm_cap);
        res
    }

    pub fn rollback(pkg_ep: u32, app_id: &str) -> Result<u32, i64> {
        let req = IpcMsg::from_bytes(VPK_OP_ROLLBACK, app_id.as_bytes());
        let mut rep = IpcMsg::empty();
        let rc = ipc_call(pkg_ep, &req, &mut rep);
        if rc != E_OK {
            return Err(rc);
        }
        if rep.tag != 0 {
            return Err(rep.tag as i64);
        }
        Ok(u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]))
    }

    pub fn uninstall(pkg_ep: u32, app_id: &str) -> i64 {
        let req = IpcMsg::from_bytes(VPK_OP_UNINSTALL, app_id.as_bytes());
        let mut rep = IpcMsg::empty();
        let rc = ipc_call(pkg_ep, &req, &mut rep);
        if rc != E_OK { rc } else { rep.tag as i64 }
    }

    pub fn launch(pkg_ep: u32, app_id: &str) -> Result<u32, i64> {
        let req = IpcMsg::from_bytes(VPK_OP_LAUNCH, app_id.as_bytes());
        let mut rep = IpcMsg::empty();
        let rc = ipc_call(pkg_ep, &req, &mut rep);
        if rc != E_OK {
            return Err(rc);
        }
        if rep.tag != 0 {
            return Err(rep.tag as i64);
        }
        Ok(u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]))
    }

    pub fn info(pkg_ep: u32, app_id: &str) -> Result<PkgInfo, i64> {
        let req = IpcMsg::from_bytes(VPK_OP_INFO, app_id.as_bytes());
        let mut rep = IpcMsg::empty();
        let rc = ipc_call(pkg_ep, &req, &mut rep);
        if rc != E_OK {
            return Err(rc);
        }
        if rep.tag != 0 || rep.len < 32 {
            return Err(if rep.tag != 0 { rep.tag as i64 } else { E_INVAL });
        }
        let mut sha = [0u8; 8];
        sha.copy_from_slice(&rep.data[24..32]);
        Ok(PkgInfo {
            version: u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]),
            prev_version: u32::from_le_bytes([rep.data[4], rep.data[5], rep.data[6], rep.data[7]]),
            perm_mask: u32::from_le_bytes([rep.data[8], rep.data[9], rep.data[10], rep.data[11]]),
            has_prev: u32::from_le_bytes([rep.data[12], rep.data[13], rep.data[14], rep.data[15]]) != 0,
            elf_len: u32::from_le_bytes([rep.data[16], rep.data[17], rep.data[18], rep.data[19]]),
            res_len: u32::from_le_bytes([rep.data[20], rep.data[21], rep.data[22], rep.data[23]]),
            sha256_prefix: sha,
        })
    }

    fn parse_http_status_and_clen(hdr: &[u8]) -> (u16, Option<usize>) {
        let mut status = 0u16;
        if let Some(sp) = hdr.iter().position(|&b| b == b' ') {
            let mut val = 0u16;
            let mut idx = sp + 1;
            while idx < hdr.len() && hdr[idx].is_ascii_digit() {
                val = val.saturating_mul(10).saturating_add((hdr[idx] - b'0') as u16);
                idx += 1;
            }
            status = val;
        }
        let mut clen = None;
        let needle = b"content-length:";
        for i in 0..hdr.len() {
            if i + needle.len() <= hdr.len() {
                let mut m = true;
                for j in 0..needle.len() {
                    if hdr[i + j].to_ascii_lowercase() != needle[j] {
                        m = false;
                        break;
                    }
                }
                if m {
                    let mut p = i + needle.len();
                    while p < hdr.len() && (hdr[p] == b' ' || hdr[p] == b'\t') {
                        p += 1;
                    }
                    let mut v = 0usize;
                    let mut any = false;
                    while p < hdr.len() && hdr[p].is_ascii_digit() {
                        any = true;
                        v = v.saturating_mul(10).saturating_add((hdr[p] - b'0') as usize);
                        p += 1;
                    }
                    if any {
                        clen = Some(v);
                        break;
                    }
                }
            }
        }
        (status, clen)
    }

    /// Fetch raw payload via HTTP/1.0 over `svc_net` TCP V-SHM sockets into a freshly allocated V-SHM object.
    /// Caller owns returned `out_shm_cap` (`cap_close` when done).
    pub fn http_fetch_to_shm(
        net_ep: u32,
        ip: [u8; 4],
        port: u16,
        uri: &str,
        max_bytes: usize,
    ) -> Result<(u32, usize, u16), i64> {
        let out_sz = ((max_bytes.max(4096)) + 4095) & !4095;
        let out_shm = shm_create(out_sz);
        if out_shm <= 0 {
            return Err(E_NOMEM);
        }
        let out_cap = out_shm as u32;
        let out_va = shm_map(out_cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
        if out_va <= 0 {
            let _ = cap_close(out_cap);
            return Err(E_FAULT);
        }
        let chunk_shm = shm_create(NET_SHM_MAX_TRANSFER);
        if chunk_shm <= 0 {
            let _ = shm_unmap(out_va as usize);
            let _ = cap_close(out_cap);
            return Err(E_NOMEM);
        }
        let chunk_cap = chunk_shm as u32;
        let chunk_va = shm_map(chunk_cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
        if chunk_va <= 0 {
            let _ = cap_close(chunk_cap);
            let _ = shm_unmap(out_va as usize);
            let _ = cap_close(out_cap);
            return Err(E_FAULT);
        }

        let sock = match net_sock_create(net_ep, NET_PROTO_TCP) {
            Ok(h) => h,
            Err(e) => {
                let _ = shm_unmap(chunk_va as usize);
                let _ = cap_close(chunk_cap);
                let _ = shm_unmap(out_va as usize);
                let _ = cap_close(out_cap);
                return Err(e);
            }
        };

        let cleanup = |sock_h: u64, c_va: usize, c_cap: u32, o_va: usize, o_cap: u32, drop_out: bool| {
            let _ = net_sock_close(net_ep, sock_h);
            let _ = shm_unmap(c_va);
            let _ = cap_close(c_cap);
            let _ = shm_unmap(o_va);
            if drop_out {
                let _ = cap_close(o_cap);
            }
        };

        if let Err(e) = net_tcp_connect(net_ep, sock, ip, port, 4000).pipe_err() {
            cleanup(sock, chunk_va as usize, chunk_cap, out_va as usize, out_cap, true);
            return Err(e);
        }

        // Format HTTP/1.0 GET request into chunk_va
        let mut req_buf = [0u8; 256];
        let mut rlen = 0usize;
        let p1 = b"GET ";
        req_buf[rlen..rlen + p1.len()].copy_from_slice(p1);
        rlen += p1.len();
        let ub = uri.as_bytes();
        let take_u = ub.len().min(160);
        req_buf[rlen..rlen + take_u].copy_from_slice(&ub[..take_u]);
        rlen += take_u;
        let p2 = b" HTTP/1.0\r\nHost: veltrix\r\nConnection: close\r\n\r\n";
        req_buf[rlen..rlen + p2.len()].copy_from_slice(p2);
        rlen += p2.len();

        unsafe {
            core::ptr::copy_nonoverlapping(req_buf.as_ptr(), chunk_va as usize as *mut u8, rlen);
        }
        if let Err(e) = net_tcp_send_shm(net_ep, sock, chunk_cap, 0, rlen as u32, 2000) {
            cleanup(sock, chunk_va as usize, chunk_cap, out_va as usize, out_cap, true);
            return Err(e);
        }

        let mut hdr_buf = [0u8; 2048];
        let mut hdr_len = 0usize;
        let mut hdr_done = false;
        let mut status = 0u16;
        let mut expected_clen: Option<usize> = None;
        let mut body_len = 0usize;

        loop {
            match net_tcp_recv_shm(net_ep, sock, chunk_cap, 0, 32768, 4000) {
                Ok(0) => break,
                Ok(n) => {
                    let got = n as usize;
                    let src = unsafe { core::slice::from_raw_parts(chunk_va as usize as *const u8, got) };
                    if !hdr_done {
                        let space = hdr_buf.len() - hdr_len;
                        let copy_h = got.min(space);
                        hdr_buf[hdr_len..hdr_len + copy_h].copy_from_slice(&src[..copy_h]);
                        hdr_len += copy_h;
                        if let Some(pos) = hdr_buf[..hdr_len].windows(4).position(|w| w == b"\r\n\r\n") {
                            let (st, cl) = parse_http_status_and_clen(&hdr_buf[..pos]);
                            status = st;
                            expected_clen = cl;
                            hdr_done = true;
                            if status < 200 || status >= 300 {
                                cleanup(sock, chunk_va as usize, chunk_cap, out_va as usize, out_cap, true);
                                return Err(if status == 404 { E_NOTFOUND } else { E_IO });
                            }
                            let rem_h = &hdr_buf[pos + 4..hdr_len];
                            let take1 = rem_h.len().min(out_sz - body_len);
                            unsafe {
                                core::ptr::copy_nonoverlapping(
                                    rem_h.as_ptr(),
                                    (out_va as usize + body_len) as *mut u8,
                                    take1,
                                );
                            }
                            body_len += take1;
                            if copy_h < got {
                                let rem_s = &src[copy_h..];
                                let take2 = rem_s.len().min(out_sz - body_len);
                                unsafe {
                                    core::ptr::copy_nonoverlapping(
                                        rem_s.as_ptr(),
                                        (out_va as usize + body_len) as *mut u8,
                                        take2,
                                    );
                                }
                                body_len += take2;
                            }
                        } else if hdr_len == hdr_buf.len() {
                            cleanup(sock, chunk_va as usize, chunk_cap, out_va as usize, out_cap, true);
                            return Err(E_INVAL);
                        }
                    } else {
                        let take = got.min(out_sz - body_len);
                        unsafe {
                            core::ptr::copy_nonoverlapping(
                                src.as_ptr(),
                                (out_va as usize + body_len) as *mut u8,
                                take,
                            );
                        }
                        body_len += take;
                    }
                    if let Some(cl) = expected_clen {
                        if body_len >= cl {
                            break;
                        }
                    }
                    if body_len >= out_sz {
                        break;
                    }
                }
                Err(_) => break,
            }
        }

        cleanup(sock, chunk_va as usize, chunk_cap, out_va as usize, out_cap, !hdr_done || body_len == 0);
        if !hdr_done || body_len == 0 {
            return Err(E_IO);
        }
        Ok((out_cap, body_len, status))
    }

    trait PipeErr {
        fn pipe_err(self) -> Result<(), i64>;
    }
    impl PipeErr for i64 {
        fn pipe_err(self) -> Result<(), i64> {
            if self == E_OK { Ok(()) } else { Err(self) }
        }
    }
}

pub mod vmedia {
    use super::*;
    pub fn open_service() -> Option<u32> {
        let rc = svc_lookup(MEDIA_SVC_NAME);
        if rc > 0 { Some(rc as u32) } else { None }
    }
    pub fn grant_perm(media_ep: u32, allow: bool, private_call: bool) -> i64 {
        let mut req = IpcMsg::empty();
        req.tag = MEDIA_OP_AUDIO_PERM;
        req.data[0] = if allow { 1 } else { 0 };
        req.data[1] = if private_call { 1 } else { 0 };
        req.len = 2;
        let mut rep = IpcMsg::empty();
        let rc = ipc_call(media_ep, &req, &mut rep);
        if rc != E_OK { rc } else { rep.tag as i64 }
    }
    pub fn play_tone(media_ep: u32, freq_hz: u32, duration_ms: u32) -> i64 {
        let mut req = IpcMsg::empty();
        req.tag = MEDIA_OP_PLAY_TONE;
        req.data[0..4].copy_from_slice(&freq_hz.to_le_bytes());
        req.data[4..8].copy_from_slice(&duration_ms.to_le_bytes());
        req.len = 8;
        let mut rep = IpcMsg::empty();
        let rc = ipc_call(media_ep, &req, &mut rep);
        if rc != E_OK { rc } else { rep.tag as i64 }
    }
}

pub mod vaurum {
    use super::*;
    pub fn open_service() -> Option<u32> {
        let rc = svc_lookup(AURUM_SVC_NAME);
        if rc > 0 { Some(rc as u32) } else { None }
    }
    pub fn status(aurum_ep: u32) -> Result<AurumStatus, i64> {
        aurum_status(aurum_ep)
    }
    pub fn call(aurum_ep: u32, op: u64, req: &[u8], out: &mut [u8]) -> Result<usize, i64> {
        aurum_call_shm(aurum_ep, op, req, out)
    }
}

pub mod vfederation {
    use super::*;
    pub fn open_service() -> Option<u32> {
        let rc = svc_lookup(FED_SVC_NAME);
        if rc > 0 { Some(rc as u32) } else { None }
    }
    pub fn status(fed_ep: u32) -> Result<FedStatus, i64> {
        fed_status(fed_ep)
    }
    pub fn discover(fed_ep: u32, target: &[u8], out: &mut [u8]) -> Result<usize, i64> {
        fed_call_shm(fed_ep, FED_OP_DISCOVER, target, out)
    }
    pub fn node_list(fed_ep: u32, out: &mut [u8]) -> Result<usize, i64> {
        fed_call_shm(fed_ep, FED_OP_NODE_LIST, b"", out)
    }

    /// U2 FOEDERATIO — V-Mail consumer of FOEDUS domain ops (does not reimplement authority).
    pub fn domain_create(fed_ep: u32, req: &[u8], out: &mut [u8]) -> Result<usize, i64> {
        fed_call_shm(fed_ep, FED_OP_DOMAIN_CREATE, req, out)
    }
    pub fn domain_discover(fed_ep: u32, req: &[u8], out: &mut [u8]) -> Result<usize, i64> {
        fed_call_shm(fed_ep, FED_OP_DOMAIN_DISCOVER, req, out)
    }
    pub fn domain_read(fed_ep: u32, req: &[u8], out: &mut [u8]) -> Result<usize, i64> {
        fed_call_shm(fed_ep, FED_OP_DOMAIN_READ, req, out)
    }
    pub fn domain_member(fed_ep: u32, req: &[u8], out: &mut [u8]) -> Result<usize, i64> {
        fed_call_shm(fed_ep, FED_OP_DOMAIN_MEMBER, req, out)
    }
    pub fn domain_children(fed_ep: u32, req: &[u8], out: &mut [u8]) -> Result<usize, i64> {
        fed_call_shm(fed_ep, FED_OP_DOMAIN_CHILDREN, req, out)
    }
    pub fn domain_restrict(fed_ep: u32, req: &[u8], out: &mut [u8]) -> Result<usize, i64> {
        fed_call_shm(fed_ep, FED_OP_DOMAIN_RESTRICT, req, out)
    }
    pub fn domain_treaty(fed_ep: u32, req: &[u8], out: &mut [u8]) -> Result<usize, i64> {
        fed_call_shm(fed_ep, FED_OP_DOMAIN_TREATY, req, out)
    }
}

/// U2/U4 mail-facing policy enums (INTERFACE_ONLY until FOEDUS/SBA live gates).
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum VmailSbaGateState {
    Open = 0,
    Restricted = 1,
    Closed = 2,
    Unknown = 255,
}

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum VmailDomainVisibility {
    Public = 0,
    Restricted = 1,
    Private = 2,
}

/// U3/U4 typed notice kinds carried inside ordinary mail (content ≠ execute).
pub mod vmail_notice {
    use super::*;
    pub const KIND_NONE: u16 = 0;
    pub const KIND_MEETING_INVITE: u16 = 1; // V-Lens
    pub const KIND_TASK_REF: u16 = 2; // VHub
    pub const KIND_FORUM_NOTICE: u16 = 3; // FORGE
    pub const KIND_REVISION_NOTICE: u16 = 4; // Evolutio
    pub const KIND_PRISMA_LETTER: u16 = 5; // Prisma letter ref
    pub const KIND_VTX_METER_HINT: u16 = 6; // optional metering hint
    pub const KIND_ENTITY_STRUCTURED: u16 = 7; // entity UER/Persona

    /// Live resolve always E_NOSYS until paired product pins a callable contract.
    pub fn live_resolve(_kind: u16) -> i64 {
        E_NOSYS
    }
}

/// U5 Application Fabric module IDs for mail workbench (host-bridge candidate).
pub mod vmail_fabric {
    pub const MOD_INBOX: u32 = 1;
    pub const MOD_LIST: u32 = 2;
    pub const MOD_READER: u32 = 3;
    pub const MOD_COMPOSE: u32 = 4;
    pub const MOD_THREADS: u32 = 5;
    pub const MOD_ATTACHMENTS: u32 = 6;
    pub const MOD_CONTACTS: u32 = 7;
    pub const MOD_DOMAINS: u32 = 8;
    pub const MOD_ENTITY: u32 = 9;
    pub const MOD_NOTICES: u32 = 10;
    pub const MOD_DELIVERY: u32 = 11;
    pub const MOD_AUDIT: u32 = 12;
}

pub mod vvtx {
    use super::*;
    pub fn open_service() -> Option<u32> {
        let rc = svc_lookup(VTX_SERVICE_NAME);
        if rc > 0 { Some(rc as u32) } else { None }
    }
    pub fn status(vtx_ep: u32) -> Result<VtxServiceStatus, i64> {
        vtx_status(vtx_ep)
    }
    pub fn meter_sync(vtx_ep: u32, account: &[u8], cpu: u64, mem_kib: u64, disk_kib: u64, net_kib: u64) -> Result<VtxIpcResp, i64> {
        vtx_meter_sync(vtx_ep, account, cpu, mem_kib, disk_kib, net_kib)
    }
}

pub mod vgroup_mls {
    use super::*;
    /// Explicitly unimplemented in Horizon 0.3.0 — never fakes group MLS.
    pub fn create_group(_name: &str) -> i64 {
        E_NOSYS
    }
}
