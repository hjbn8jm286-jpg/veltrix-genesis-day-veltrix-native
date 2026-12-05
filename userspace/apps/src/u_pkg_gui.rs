#![no_std]
#![no_main]

//! VOS Horizon 0.3.0 Native Package Manager GUI (`u_pkg_gui`)
//! Uses `NativeWindow` + `libveltrix::ui` + `libveltrix::sdk::vpackage` (`"veltrix.pkg"`).
//! Installs, upgrades, verifies, launches, rolls back & uninstalls Ed25519-signed `.vpk` apps
//! from V-FS (`/data`, `/data/inbox`, etc.) or over VirtIO-Net HTTP without rebuilding bootfs.

use core::cell::UnsafeCell;
use libveltrix::font::{draw_text_utf8, draw_u64_utf8};
use libveltrix::heap::CoalescingHeap;
use libveltrix::sdk::vpackage::{self, PkgInfo, PkgListEntry};
use libveltrix::ui::{
    draw_badge, draw_button, draw_button_icon, draw_icon, FilePicker, ModalDialog, NativeWindow,
    Rect, TextField, UiIcon,
};
use libveltrix::*;

#[global_allocator]
static HEAP: CoalescingHeap<{ 16 * 1024 }> = CoalescingHeap::new();

const MAX_LIST: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ActiveField {
    None,
    Ip,
    Port,
    Uri,
}

struct PkgGuiState {
    pkg_ep: u32,
    vfs_ep: u32,
    net_ep: u32,
    items: [PkgListEntry; MAX_LIST],
    count: usize,
    sel: usize,
    sel_info: Option<PkgInfo>,
    appdata: [u8; 96],
    appdata_len: usize,

    ip_field: TextField<24>,
    port_field: TextField<8>,
    uri_field: TextField<48>,
    active_field: ActiveField,

    picker: FilePicker,
    modal: ModalDialog,
    pending_uninstall: bool,

    status: [u8; 88],
    status_len: usize,
    status_ok: bool,
    dirty: bool,
}

impl PkgGuiState {
    const fn new() -> Self {
        Self {
            pkg_ep: 0,
            vfs_ep: 0,
            net_ep: 0,
            items: [PkgListEntry {
                version: 0,
                perm_mask: 0,
                has_prev: false,
                elf_len: 0,
                id: [0; 24],
                id_len: 0,
            }; MAX_LIST],
            count: 0,
            sel: 0,
            sel_info: None,
            appdata: [0; 96],
            appdata_len: 0,
            ip_field: TextField::new(false, false),
            port_field: TextField::new(false, false),
            uri_field: TextField::new(false, false),
            active_field: ActiveField::None,
            picker: FilePicker::new(),
            modal: ModalDialog::new(),
            pending_uninstall: false,
            status: [0; 88],
            status_len: 0,
            status_ok: true,
            dirty: true,
        }
    }

    fn set_status(&mut self, ok: bool, msg: &str) {
        let b = msg.as_bytes();
        let n = b.len().min(88);
        self.status[..n].copy_from_slice(&b[..n]);
        self.status_len = n;
        self.status_ok = ok;
        self.dirty = true;
    }

    fn refresh(&mut self) {
        self.count = 0;
        self.sel_info = None;
        self.appdata_len = 0;
        if self.pkg_ep == 0 {
            return;
        }
        let mut slot = 0u32;
        while self.count < MAX_LIST {
            match vpackage::list_slot_ex(self.pkg_ep, slot) {
                Ok(e) => {
                    self.items[self.count] = e;
                    self.count += 1;
                    slot += 1;
                }
                Err(_) => break,
            }
        }
        if self.count > 0 {
            self.sel = self.sel.min(self.count - 1);
            self.load_selected_details();
        }
        self.dirty = true;
    }

    fn load_selected_details(&mut self) {
        self.sel_info = None;
        self.appdata_len = 0;
        if self.sel >= self.count || self.pkg_ep == 0 {
            return;
        }
        let id = self.items[self.sel];
        if let Ok(info) = vpackage::info(self.pkg_ep, id.id_str()) {
            self.sel_info = Some(info);
        }
        if self.vfs_ep != 0 {
            let mut pbuf = [0u8; 36];
            let pfx = b"/data/ad/";
            pbuf[..pfx.len()].copy_from_slice(pfx);
            let idb = &id.id[..id.id_len.min(18)];
            pbuf[pfx.len()..pfx.len() + idb.len()].copy_from_slice(idb);
            let sfx = b".dat";
            let tot = pfx.len() + idb.len() + sfx.len();
            pbuf[pfx.len() + idb.len()..tot].copy_from_slice(sfx);
            if let Ok(path) = core::str::from_utf8(&pbuf[..tot]) {
                if let Ok((fd, sz, _)) = vfs_open(self.vfs_ep, path) {
                    let take = (sz as usize).min(96);
                    if take > 0 {
                        let shm = shm_create(4096);
                        if shm > 0 {
                            if let Ok(cnt) = vfs_read_shm(self.vfs_ep, fd, take as u32, shm as u32) {
                                let va = shm_map(shm as u32, 0, SHM_MAP_READ);
                                if va > 0 {
                                    let got = (cnt as usize).min(96);
                                    unsafe {
                                        core::ptr::copy_nonoverlapping(va as usize as *const u8, self.appdata.as_mut_ptr(), got);
                                    }
                                    self.appdata_len = got;
                                    let _ = shm_unmap(va as usize);
                                }
                            }
                            let _ = cap_close(shm as u32);
                        }
                    }
                    let _ = vfs_close(self.vfs_ep, fd);
                }
            }
        }
    }

    fn do_install_path(&mut self, path: &str) {
        if self.pkg_ep == 0 || self.vfs_ep == 0 {
            self.set_status(false, "veltrix.pkg or veltrix.vfs unavailable");
            return;
        }
        match vpackage::install_from_vfs(self.pkg_ep, self.vfs_ep, path) {
            Ok((ver, upg)) => {
                self.refresh();
                self.set_status(
                    true,
                    if upg {
                        "VPK verified & upgraded (previous version saved for rollback)"
                    } else if ver > 0 {
                        "VPK Ed25519 signature verified & installed!"
                    } else {
                        "VPK installed"
                    },
                );
            }
            Err(e) => {
                if e == E_PERM {
                    self.set_status(false, "REJECTED: Ed25519 signature or SHA-256 verification failed!");
                } else if e == E_NOTFOUND {
                    self.set_status(false, "Install failed: file or dependency not found");
                } else {
                    self.set_status(false, "Install failed (invalid VPK1 or ELF64 W^X violation)");
                }
            }
        }
    }

    fn do_http_pull(&mut self) {
        if self.pkg_ep == 0 || self.net_ep == 0 {
            self.set_status(false, "veltrix.pkg or veltrix.net offline");
            return;
        }
        let Some(ip) = parse_ipv4(self.ip_field.as_str()) else {
            self.set_status(false, "Invalid IPv4 address");
            return;
        };
        let Some(port) = parse_u16(self.port_field.as_str()) else {
            self.set_status(false, "Invalid TCP port");
            return;
        };
        let mut uri_buf = [0u8; 48];
        let uri_len = self.uri_field.len.min(48);
        uri_buf[..uri_len].copy_from_slice(&self.uri_field.buf[..uri_len]);
        let uri = core::str::from_utf8(&uri_buf[..uri_len]).unwrap_or("");
        if !uri.starts_with('/') {
            self.set_status(false, "URI must start with '/'");
            return;
        }
        self.set_status(true, "Fetching signed .vpk over VirtIO-Net HTTP...");
        match vpackage::http_fetch_to_shm(self.net_ep, ip, port, uri, 512 * 1024) {
            Ok((shm_cap, body_len, _status)) => {
                let ro = cap_derive(shm_cap, RIGHT_SHM_READ | RIGHT_GRANT);
                let _ = cap_close(shm_cap);
                if ro <= 0 {
                    self.set_status(false, "Failed to derive RO V-SHM handle");
                    return;
                }
                match vpackage::install_shm(self.pkg_ep, ro as u32, body_len) {
                    Ok((_ver, upg)) => {
                        self.refresh();
                        self.set_status(
                            true,
                            if upg {
                                "HTTP pull: VPK verified & upgraded!"
                            } else {
                                "HTTP pull: VPK Ed25519 verified & installed!"
                            },
                        );
                    }
                    Err(e) => {
                        self.set_status(
                            false,
                            if e == E_PERM {
                                "HTTP pull REJECTED: Ed25519 signature or SHA-256 invalid!"
                            } else {
                                "HTTP pull rejected: invalid VPK1 package"
                            },
                        );
                    }
                }
            }
            Err(_) => {
                self.set_status(false, "HTTP download failed (check server IP/port/URI)");
            }
        }
    }

    fn do_launch(&mut self) {
        if self.sel >= self.count || self.pkg_ep == 0 {
            return;
        }
        let ent = self.items[self.sel];
        match vpackage::launch(self.pkg_ep, ent.id_str()) {
            Ok(_) => {
                sleep_ms(120);
                self.load_selected_details();
                self.set_status(true, "Launched app ELF64 in isolated EL0 process");
            }
            Err(_) => self.set_status(false, "Launch failed (check dependencies)"),
        }
    }

    fn do_rollback(&mut self) {
        if self.sel >= self.count || self.pkg_ep == 0 {
            return;
        }
        let ent = self.items[self.sel];
        match vpackage::rollback(self.pkg_ep, ent.id_str()) {
            Ok(_) => {
                self.refresh();
                self.set_status(true, "Rolled back to previous signed version (appdata kept)");
            }
            Err(_) => self.set_status(false, "No previous version cached for rollback"),
        }
    }

    fn do_uninstall_confirmed(&mut self) {
        if self.sel >= self.count || self.pkg_ep == 0 {
            return;
        }
        let ent = self.items[self.sel];
        if vpackage::uninstall(self.pkg_ep, ent.id_str()) == E_OK {
            self.refresh();
            self.set_status(true, "Package uninstalled");
        } else {
            self.set_status(false, "Uninstall failed");
        }
    }

    fn handle_click(&mut self, nw: &mut NativeWindow, px: i32, py: i32) {
        let cw = nw.width();
        let ch = nw.height();

        if self.modal.open {
            if let Some(ok) = self.modal.handle_click(cw, ch, px, py) {
                if ok && self.pending_uninstall {
                    self.do_uninstall_confirmed();
                }
                self.pending_uninstall = false;
                self.dirty = true;
            }
            return;
        }

        if self.picker.open {
            if let Some(ok) = self.picker.handle_click(self.vfs_ep, cw, ch, px, py) {
                if ok {
                    let mut p = [0u8; 64];
                    let n = self.picker.chosen_len.min(64);
                    p[..n].copy_from_slice(&self.picker.chosen[..n]);
                    if let Ok(path) = core::str::from_utf8(&p[..n]) {
                        self.do_install_path(path);
                    }
                }
                self.dirty = true;
            } else {
                self.dirty = true;
            }
            return;
        }

        // Top toolbar
        if py >= 10 && py <= 38 {
            if Rect::new(cw - 320, 10, 88, 28).contains(px, py) {
                self.refresh();
                return;
            }
            if Rect::new(cw - 224, 10, 112, 28).contains(px, py) {
                if self.vfs_ep != 0 {
                    self.picker.open_dir(self.vfs_ep, "/data");
                    self.dirty = true;
                }
                return;
            }
            if Rect::new(cw - 104, 10, 92, 28).contains(px, py) {
                nw.running = false;
                return;
            }
        }

        // Left list
        let list_x = 12;
        let list_y = 52;
        let list_w = 246;
        let list_h = ch - 140;
        if Rect::new(list_x, list_y, list_w, list_h).contains(px, py) {
            let row = ((py - list_y - 28) / 28) as usize;
            if py >= list_y + 28 && row < self.count {
                self.sel = row;
                self.load_selected_details();
                self.dirty = true;
            }
            return;
        }

        // Right action buttons
        let rx = 270;
        let rw = cw - rx - 12;
        let act_y = list_y + list_h - 40;
        if py >= act_y && py <= act_y + 30 && self.sel < self.count {
            let bw = (rw - 32) / 3;
            if Rect::new(rx + 8, act_y, bw, 30).contains(px, py) {
                self.do_launch();
                return;
            }
            if Rect::new(rx + 16 + bw, act_y, bw, 30).contains(px, py) {
                self.do_rollback();
                return;
            }
            if Rect::new(rx + 24 + bw * 2, act_y, bw, 30).contains(px, py) {
                self.pending_uninstall = true;
                self.modal.show("Confirm Uninstall", "Remove package binaries from /data/app?", "Uninstall", Some("Cancel"));
                self.dirty = true;
                return;
            }
        }

        // HTTP Pull strip (bottom above status bar)
        let hy = ch - 78;
        if py >= hy && py <= hy + 30 {
            if Rect::new(36, hy, 120, 28).contains(px, py) {
                self.active_field = ActiveField::Ip;
                self.dirty = true;
                return;
            }
            if Rect::new(200, hy, 64, 28).contains(px, py) {
                self.active_field = ActiveField::Port;
                self.dirty = true;
                return;
            }
            let uri_w = (cw - 420).max(110);
            if Rect::new(300, hy, uri_w, 28).contains(px, py) {
                self.active_field = ActiveField::Uri;
                self.dirty = true;
                return;
            }
            if Rect::new(308 + uri_w, hy, 100, 28).contains(px, py) {
                self.do_http_pull();
                return;
            }
        }
        self.active_field = ActiveField::None;
        self.dirty = true;
    }

    fn render(&mut self, nw: &mut NativeWindow) {
        let t = nw.theme;
        let cw = nw.width();
        let ch = nw.height();
        let font_opt = nw.font.as_font();
        let font = font_opt.as_ref();
        let wm_w = nw.wm.width;
        let wm_h = nw.wm.height;
        let wm_fmt = nw.wm.pixel_format;
        let mut c = libveltrix::gfx::Canvas::new(nw.wm.pixels_mut(), wm_w, wm_h, wm_w, wm_fmt);

        c.fill_rect(0, 0, cw, ch, t.bg2);

        // Top Bar
        c.fill_rect(0, 0, cw, 44, t.surface);
        c.fill_rect(0, 43, cw, 1, t.border);
        draw_icon(&mut c, UiIcon::Package, 12, 14, t.accent);
        draw_text_utf8(&mut c, font, 34, 14, cw - 330, "VPK1 App Manager · Native Ed25519", t.accent);
        draw_button_icon(&mut c, font, Rect::new(cw - 320, 10, 88, 28), UiIcon::Check, "Refresh", t.surface2, t.border, t.fg, t.ok);
        draw_button_icon(&mut c, font, Rect::new(cw - 224, 10, 112, 28), UiIcon::Folder, "Install VPK", t.accent, t.accent, t.on_accent, t.on_accent);
        draw_button(&mut c, font, Rect::new(cw - 104, 10, 92, 28), "Close", t.surface2, t.bad, t.bad);

        // Left Installed List
        let list_x = 12;
        let list_y = 52;
        let list_w = 246;
        let list_h = ch - 140;
        c.fill_card(list_x, list_y, list_w, list_h, t.surface, t.border);
        draw_text_utf8(&mut c, font, list_x + 10, list_y + 7, list_x + list_w - 10, "INSTALLED PACKAGES", t.muted);
        c.fill_rect(list_x + 8, list_y + 24, list_w - 16, 1, t.border);

        if self.count == 0 {
            draw_text_utf8(&mut c, font, list_x + 14, list_y + 40, list_x + list_w - 14, "(none installed)", t.muted);
        }
        for i in 0..self.count {
            let ry = list_y + 28 + (i as i32) * 28;
            if ry + 24 > list_y + list_h - 4 {
                break;
            }
            if i == self.sel {
                c.fill_rect(list_x + 6, ry, list_w - 12, 24, t.selection);
            }
            draw_text_utf8(&mut c, font, list_x + 12, ry + 4, list_x + list_w - 86, self.items[i].id_str(), t.fg);
            let mut vbuf = [b'v', b'0', 0, 0, 0, 0];
            let v = self.items[i].version;
            if v >= 10 {
                vbuf[1] = b'0' + ((v / 10) % 10) as u8;
                vbuf[2] = b'0' + (v % 10) as u8;
                let vs = core::str::from_utf8(&vbuf[..3]).unwrap_or("v?");
                draw_badge(&mut c, font, list_x + list_w - 78, ry + 3, vs, t.surface2, t.accent, t.accent);
            } else {
                vbuf[1] = b'0' + (v % 10) as u8;
                let vs = core::str::from_utf8(&vbuf[..2]).unwrap_or("v?");
                draw_badge(&mut c, font, list_x + list_w - 78, ry + 3, vs, t.surface2, t.accent, t.accent);
            }
            if self.items[i].has_prev {
                draw_badge(&mut c, font, list_x + list_w - 42, ry + 3, "RB", t.surface2, t.ok, t.ok);
            }
        }

        // Right Details Card
        let rx = 270;
        let rw = cw - rx - 12;
        c.fill_card(rx, list_y, rw, list_h, t.surface, t.border);
        if self.sel < self.count {
            let e = self.items[self.sel];
            draw_text_utf8(&mut c, font, rx + 14, list_y + 10, rx + rw - 14, e.id_str(), t.accent);
            c.fill_rect(rx + 12, list_y + 32, rw - 24, 1, t.border);

            draw_text_utf8(&mut c, font, rx + 14, list_y + 44, rx + 150, "Current Ver:", t.muted);
            draw_u64_utf8(&mut c, font, rx + 152, list_y + 44, rx + rw - 14, e.version as u64, t.fg);

            if let Some(info) = self.sel_info {
                draw_text_utf8(&mut c, font, rx + 14, list_y + 68, rx + 150, "Rollback Ver:", t.muted);
                if info.has_prev {
                    draw_u64_utf8(&mut c, font, rx + 152, list_y + 68, rx + rw - 14, info.prev_version as u64, t.ok);
                } else {
                    draw_text_utf8(&mut c, font, rx + 152, list_y + 68, rx + rw - 14, "None", t.muted);
                }
                draw_text_utf8(&mut c, font, rx + 14, list_y + 92, rx + 150, "ELF64 Bytes :", t.muted);
                draw_u64_utf8(&mut c, font, rx + 152, list_y + 92, rx + rw - 14, info.elf_len as u64, t.fg);

                draw_text_utf8(&mut c, font, rx + 14, list_y + 116, rx + 150, "Perm Mask   :", t.muted);
                draw_u64_utf8(&mut c, font, rx + 152, list_y + 116, rx + rw - 14, info.perm_mask as u64, t.fg);

                draw_text_utf8(&mut c, font, rx + 14, list_y + 140, rx + 150, "Trust Anchor:", t.muted);
                draw_badge(&mut c, font, rx + 152, list_y + 138, "Ed25519 + SHA256 VERIFIED", t.surface2, t.ok, t.ok);
            }

            draw_text_utf8(&mut c, font, rx + 14, list_y + 170, rx + rw - 14, "AppData (/data/ad/<id>.dat):", t.accent2);
            c.fill_card(rx + 12, list_y + 190, rw - 24, (list_h - 240).max(34), t.bg, t.border);
            if self.appdata_len > 0 {
                let s = core::str::from_utf8(&self.appdata[..self.appdata_len]).unwrap_or("");
                draw_text_utf8(&mut c, font, rx + 20, list_y + 198, rx + rw - 20, s, t.fg);
            } else {
                draw_text_utf8(&mut c, font, rx + 20, list_y + 198, rx + rw - 20, "(empty)", t.muted);
            }

            let act_y = list_y + list_h - 40;
            let bw = (rw - 32) / 3;
            draw_button(&mut c, font, Rect::new(rx + 8, act_y, bw, 30), "Launch App", t.ok, t.ok, t.on_accent);
            draw_button(&mut c, font, Rect::new(rx + 16 + bw, act_y, bw, 30), "Rollback", t.surface2, t.warn, t.warn);
            draw_button(&mut c, font, Rect::new(rx + 24 + bw * 2, act_y, bw, 30), "Uninstall", t.surface2, t.bad, t.bad);
        } else {
            draw_text_utf8(&mut c, font, rx + 20, list_y + 44, rx + rw - 20, "Install a signed .vpk package from V-FS or HTTP below.", t.muted);
        }

        // HTTP Pull Bar
        let hy = ch - 78;
        draw_text_utf8(&mut c, font, 12, hy + 6, 36, "IP", t.muted);
        self.ip_field.draw(&mut c, font, &t, Rect::new(36, hy, 120, 28), self.active_field == ActiveField::Ip, "10.0.2.2", None);
        draw_text_utf8(&mut c, font, 162, hy + 6, 200, "Port", t.muted);
        self.port_field.draw(&mut c, font, &t, Rect::new(200, hy, 64, 28), self.active_field == ActiveField::Port, "8088", None);
        draw_text_utf8(&mut c, font, 270, hy + 6, 300, "URI", t.muted);
        let uri_w = (cw - 420).max(110);
        self.uri_field.draw(&mut c, font, &t, Rect::new(300, hy, uri_w, 28), self.active_field == ActiveField::Uri, "/demo.vpk", None);
        draw_button(&mut c, font, Rect::new(308 + uri_w, hy, 100, 28), "HTTP Pull", t.accent2, t.accent2, t.on_accent);

        // Status Bar
        c.fill_rect(0, ch - 32, cw, 32, t.bg);
        c.fill_rect(0, ch - 32, cw, 1, t.border);
        let st = core::str::from_utf8(&self.status[..self.status_len]).unwrap_or("Ready");
        draw_text_utf8(&mut c, font, 12, ch - 23, cw - 12, st, if self.status_ok { t.ok } else { t.bad });

        self.picker.draw(&mut c, font, &t);
        self.modal.draw(&mut c, font, &t);
        let _ = nw.wm.present();
    }
}

fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut idx = 0usize;
    for part in s.split('.') {
        if idx >= 4 || part.is_empty() {
            return None;
        }
        let mut v = 0u32;
        for &b in part.as_bytes() {
            if !b.is_ascii_digit() {
                return None;
            }
            v = v * 10 + (b - b'0') as u32;
            if v > 255 {
                return None;
            }
        }
        out[idx] = v as u8;
        idx += 1;
    }
    if idx == 4 { Some(out) } else { None }
}

fn parse_u16(s: &str) -> Option<u16> {
    if s.is_empty() {
        return None;
    }
    let mut v = 0u32;
    for &b in s.as_bytes() {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v * 10 + (b - b'0') as u32;
        if v > 65535 {
            return None;
        }
    }
    if v > 0 { Some(v as u16) } else { None }
}

struct SyncState(UnsafeCell<PkgGuiState>);
unsafe impl Sync for SyncState {}
static ST: SyncState = SyncState(UnsafeCell::new(PkgGuiState::new()));

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let mut nw = match NativeWindow::open("VPK App Manager [native]", 660, 460) {
        Ok(w) => w,
        Err(_) => exit(1),
    };
    let st = unsafe { &mut *ST.0.get() };
    st.pkg_ep = wait_for_service(PKG_SVC_NAME, 1500).unwrap_or(0);
    st.vfs_ep = wait_for_service("veltrix.vfs", 1500).unwrap_or(0);
    st.net_ep = wait_for_service("veltrix.net", 500).unwrap_or(0);
    st.ip_field.set_text("10.0.2.2");
    st.port_field.set_text("8088");
    st.uri_field.set_text("/sdk_horizon_demo_v1.vpk");

    if st.pkg_ep != 0 {
        st.set_status(true, "Connected to veltrix.pkg (Ed25519 trust pinned)");
        st.refresh();
    } else {
        st.set_status(false, "veltrix.pkg service offline");
    }

    while nw.running {
        while let Some((kind, a, b, c_mod, _d)) = nw.poll_event_managed() {
            match kind {
                WM_EVT_RESIZE | WM_EVT_THEME_CHANGED => st.dirty = true,
                WM_EVT_MOUSE_DOWN => st.handle_click(&mut nw, a, b),
                WM_EVT_KEY => {
                    if b == 1 {
                        let wm_ep = nw.wm.wm_ep;
                        match st.active_field {
                            ActiveField::Ip => {
                                st.ip_field.handle_key(a, c_mod, wm_ep, None);
                                st.dirty = true;
                            }
                            ActiveField::Port => {
                                st.port_field.handle_key(a, c_mod, wm_ep, None);
                                st.dirty = true;
                            }
                            ActiveField::Uri => {
                                if st.uri_field.handle_key(a, c_mod, wm_ep, None) {
                                    st.do_http_pull();
                                }
                                st.dirty = true;
                            }
                            ActiveField::None => {}
                        }
                    }
                }
                _ => {}
            }
        }
        if st.dirty {
            st.render(&mut nw);
            st.dirty = false;
        }
        sleep_ms(16);
    }

    if st.pkg_ep != 0 {
        let _ = cap_close(st.pkg_ep);
    }
    if st.vfs_ep != 0 {
        let _ = cap_close(st.vfs_ep);
    }
    if st.net_ep != 0 {
        let _ = cap_close(st.net_ep);
    }
    nw.close();
    exit(0)
}
