#![no_std]
#![no_main]

//! VOS Horizon 0.3.0 Virtual Disk Installer & System Recovery Tool (`u_installer`)
//! Strictly scoped to QEMU virtual block volumes (`VFS0` read-only boot + `VFSW` writable `/data`).
//! NEVER touches host MacBook partitions, Apple SIP, or physical firmware settings.

use core::cell::UnsafeCell;
use libveltrix::font::{draw_text_utf8, draw_u64_utf8};
use libveltrix::heap::CoalescingHeap;
use libveltrix::ui::{
    draw_badge, draw_button, draw_icon, ModalDialog, NativeWindow, Rect, UiIcon,
};
use libveltrix::*;

#[global_allocator]
static HEAP: CoalescingHeap<{ 16 * 1024 }> = CoalescingHeap::new();

const SNAPSHOT_PATH: &str = "/data/backup/sys_snapshot.vdb";
const CONF_PATH: &str = "/data/etc/horizon.conf";
const REG_PATH: &str = "/data/apps/reg.bin";
const SNAP_MAGIC: [u8; 4] = *b"VSBK";

#[derive(Clone, Copy, PartialEq, Eq)]
enum PendingOp {
    None,
    Restore,
}

struct InstallerState {
    vfs_ep: u32,
    mem: MemInfo,
    boot_ok: bool,
    data_ok: bool,
    conf_ok: bool,
    snap_ok: bool,
    snap_crc_ok: bool,
    snap_size: u32,
    ver_str: [u8; 64],
    ver_len: usize,

    modal: ModalDialog,
    pending: PendingOp,

    status: [u8; 88],
    status_len: usize,
    status_ok: bool,
    dirty: bool,
}

impl InstallerState {
    const fn new() -> Self {
        Self {
            vfs_ep: 0,
            mem: MemInfo::empty(),
            boot_ok: false,
            data_ok: false,
            conf_ok: false,
            snap_ok: false,
            snap_crc_ok: false,
            snap_size: 0,
            ver_str: [0; 64],
            ver_len: 0,
            modal: ModalDialog::new(),
            pending: PendingOp::None,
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
        let _ = sysinfo_mem(&mut self.mem);
        self.boot_ok = false;
        self.data_ok = false;
        self.conf_ok = false;
        self.snap_ok = false;
        self.snap_crc_ok = false;
        self.snap_size = 0;
        self.ver_len = 0;
        if self.vfs_ep == 0 {
            return;
        }
        let vn = read_small_vfs(self.vfs_ep, "/boot/version.txt", &mut self.ver_str);
        if vn > 0 {
            self.boot_ok = true;
            self.ver_len = vn;
        }
        self.data_ok = vfs_volume_info(self.vfs_ep)
            .map(|(_, _, ok, bad, _)| ok && !bad)
            .unwrap_or(false);
        self.conf_ok = vfs_stat(self.vfs_ep, CONF_PATH).is_ok();
        if let Ok((sz, _fl, _crc)) = vfs_stat(self.vfs_ep, SNAPSHOT_PATH) {
            self.snap_ok = true;
            self.snap_size = sz;
            self.snap_crc_ok = self.verify_snapshot_inner().is_ok();
        }
        self.dirty = true;
    }

    fn init_layout(&mut self) {
        if self.vfs_ep == 0 {
            return;
        }
        for d in ["/data/etc", "/data/app", "/data/apps", "/data/ad", "/data/inbox", "/data/backup"] {
            let _ = vfs_mkdir(self.vfs_ep, d);
        }
        if vfs_stat(self.vfs_ep, CONF_PATH).is_err() {
            let cfg = b"os=veltrix-0.3.0-horizon\ndisk_scope=virtio-virtual-only\n";
            let _ = vfs_write_file(self.vfs_ep, CONF_PATH, cfg);
        }
        let _ = vfs_sync(self.vfs_ep);
        self.refresh();
        self.set_status(true, "Initialized /data virtual disk layout & horizon.conf");
    }

    fn read_small(&self, path: &str, out: &mut [u8]) -> usize {
        read_small_vfs(self.vfs_ep, path, out)
    }

    fn create_snapshot(&mut self) {
        if self.vfs_ep == 0 {
            return;
        }
        let _ = vfs_mkdir(self.vfs_ep, "/data/backup");
        let mut conf = [0u8; 256];
        let conf_n = self.read_small(CONF_PATH, &mut conf);
        let mut reg = [0u8; 2048];
        let reg_n = self.read_small(REG_PATH, &mut reg);

        let mut buf = [0u8; 2400];
        buf[0..4].copy_from_slice(&SNAP_MAGIC);
        buf[4..8].copy_from_slice(&1u32.to_le_bytes());
        buf[8..12].copy_from_slice(&(conf_n as u32).to_le_bytes());
        buf[12..16].copy_from_slice(&(reg_n as u32).to_le_bytes());
        let mut pos = 20usize;
        buf[pos..pos + conf_n].copy_from_slice(&conf[..conf_n]);
        pos += conf_n;
        buf[pos..pos + reg_n].copy_from_slice(&reg[..reg_n]);
        pos += reg_n;
        let crc = crc32(&buf[0..16]) ^ crc32(&buf[20..pos]);
        buf[16..20].copy_from_slice(&crc.to_le_bytes());

        let _ = vfs_unlink(self.vfs_ep, SNAPSHOT_PATH);
        let rc = vfs_write_file(self.vfs_ep, SNAPSHOT_PATH, &buf[..pos]);
        let _ = vfs_sync(self.vfs_ep);
        self.refresh();
        if rc >= 0 {
            self.set_status(true, "System snapshot backed up to /data/backup/sys_snapshot.vdb");
        } else {
            self.set_status(false, "Snapshot write failed");
        }
    }

    fn verify_snapshot_inner(&self) -> Result<(usize, usize, [u8; 2400]), i64> {
        let mut buf = [0u8; 2400];
        let n = self.read_small(SNAPSHOT_PATH, &mut buf);
        if n < 20 || &buf[0..4] != &SNAP_MAGIC {
            return Err(E_INVAL);
        }
        let ver = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let conf_n = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]) as usize;
        let reg_n = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]) as usize;
        let stored_crc = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]);
        if ver != 1 || 20 + conf_n + reg_n != n {
            return Err(E_INVAL);
        }
        let calc = crc32(&buf[0..16]) ^ crc32(&buf[20..n]);
        if calc != stored_crc {
            return Err(E_PERM);
        }
        Ok((conf_n, reg_n, buf))
    }

    fn verify_snapshot(&mut self) {
        match self.verify_snapshot_inner() {
            Ok(_) => {
                self.snap_crc_ok = true;
                self.set_status(true, "Snapshot CRC32 & format verified clean");
            }
            Err(_) => {
                self.snap_crc_ok = false;
                self.set_status(false, "No valid system snapshot found");
            }
        }
        self.dirty = true;
    }

    fn restore_snapshot(&mut self) {
        let Ok((conf_n, reg_n, buf)) = self.verify_snapshot_inner() else {
            self.set_status(false, "Restore aborted: snapshot missing or CRC mismatch");
            return;
        };
        let _ = vfs_mkdir(self.vfs_ep, "/data/etc");
        let _ = vfs_mkdir(self.vfs_ep, "/data/apps");
        if conf_n > 0 {
            let _ = vfs_unlink(self.vfs_ep, CONF_PATH);
            let _ = vfs_write_file(self.vfs_ep, CONF_PATH, &buf[20..20 + conf_n]);
        }
        if reg_n > 0 {
            let _ = vfs_unlink(self.vfs_ep, REG_PATH);
            let _ = vfs_write_file(self.vfs_ep, REG_PATH, &buf[20 + conf_n..20 + conf_n + reg_n]);
        }
        let _ = vfs_sync(self.vfs_ep);
        self.refresh();
        self.set_status(true, "Restored config + package registry from snapshot");
    }

    fn check_disk_rw(&mut self) {
        if self.vfs_ep == 0 {
            return;
        }
        let _ = vfs_mkdir(self.vfs_ep, "/data/backup");
        let p = "/data/backup/_chk.tmp";
        let pat = b"VFSW_INTEGRITY_OK_030";
        let _ = vfs_unlink(self.vfs_ep, p);
        let wrc = vfs_write_file(self.vfs_ep, p, pat);
        let _ = vfs_sync(self.vfs_ep);
        let mut rd = [0u8; 32];
        let n = self.read_small(p, &mut rd);
        let _ = vfs_unlink(self.vfs_ep, p);
        let _ = vfs_sync(self.vfs_ep);
        if wrc >= 0 && n == pat.len() && &rd[..n] == pat {
            self.set_status(true, "VFSW VirtIO-Blk1 write/sync/read integrity PASSED");
        } else {
            self.set_status(false, "VFSW write/read check failed");
        }
    }

    fn handle_click(&mut self, nw: &mut NativeWindow, px: i32, py: i32) {
        let cw = nw.width();
        let ch = nw.height();
        if self.modal.open {
            if let Some(ok) = self.modal.handle_click(cw, ch, px, py) {
                if ok && self.pending == PendingOp::Restore {
                    self.restore_snapshot();
                }
                self.pending = PendingOp::None;
                self.dirty = true;
            }
            return;
        }

        if Rect::new(cw - 188, 10, 84, 28).contains(px, py) {
            self.refresh();
            return;
        }
        if Rect::new(cw - 96, 10, 84, 28).contains(px, py) {
            nw.running = false;
            return;
        }

        let rx = cw / 2 + 8;
        let rw = cw - rx - 14;
        if px >= rx + 12 && px <= rx + rw - 12 {
            if py >= 122 && py <= 156 {
                self.init_layout();
            } else if py >= 166 && py <= 200 {
                self.create_snapshot();
            } else if py >= 210 && py <= 244 {
                self.verify_snapshot();
            } else if py >= 254 && py <= 288 {
                self.pending = PendingOp::Restore;
                self.modal.show("Restore Snapshot", "Overwrite horizon.conf and pkg registry from snapshot?", "Restore", Some("Cancel"));
                self.dirty = true;
            } else if py >= 298 && py <= 332 {
                self.check_disk_rw();
            }
        }
    }

    fn render(&self, nw: &mut NativeWindow) {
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
        c.fill_rect(0, 0, cw, 44, t.surface);
        c.fill_rect(0, 43, cw, 1, t.border);
        draw_icon(&mut c, UiIcon::Shield, 12, 14, t.accent);
        draw_text_utf8(&mut c, font, 34, 14, cw - 200, "VOS System Installer & Disk Recovery", t.accent);
        draw_button(&mut c, font, Rect::new(cw - 188, 10, 84, 28), "Refresh", t.surface2, t.border, t.fg);
        draw_button(&mut c, font, Rect::new(cw - 96, 10, 84, 28), "Close", t.surface2, t.bad, t.bad);

        // Safety scope banner
        c.fill_card(14, 52, cw - 28, 30, t.surface, t.warn);
        draw_text_utf8(&mut c, font, 24, 59, cw - 24, "SCOPE: Virtual Disks Only (VFS0 + VFSW) — Host MacBook / SIP Untouched", t.warn);

        // Left Disk Status Card
        let lw = cw / 2 - 20;
        let card_h = ch - 134;
        c.fill_card(14, 90, lw, card_h, t.surface, t.border);
        draw_text_utf8(&mut c, font, 26, 100, 14 + lw - 12, "VIRTUAL VOLUMES & RECOVERY", t.accent);
        c.fill_rect(24, 122, lw - 20, 1, t.border);

        draw_text_utf8(&mut c, font, 26, 134, 150, "VFS0 Boot RO:", t.muted);
        let b_col = if self.boot_ok { t.ok } else { t.bad };
        draw_badge(&mut c, font, 160, 132, if self.boot_ok { "MOUNTED" } else { "OFFLINE" }, t.surface2, b_col, b_col);

        draw_text_utf8(&mut c, font, 26, 164, 150, "VFSW Data RW:", t.muted);
        let d_col = if self.data_ok { t.ok } else { t.bad };
        draw_badge(&mut c, font, 160, 162, if self.data_ok { "MOUNTED" } else { "OFFLINE" }, t.surface2, d_col, d_col);

        draw_text_utf8(&mut c, font, 26, 194, 150, "horizon.conf:", t.muted);
        let c_col = if self.conf_ok { t.ok } else { t.warn };
        draw_badge(&mut c, font, 160, 192, if self.conf_ok { "PRESENT" } else { "MISSING" }, t.surface2, c_col, c_col);

        draw_text_utf8(&mut c, font, 26, 224, 150, "Snapshot VDB:", t.muted);
        let s_col = if self.snap_crc_ok { t.ok } else { t.warn };
        draw_badge(&mut c, font, 160, 222, if self.snap_crc_ok { "CRC OK" } else if self.snap_ok { "INVALID" } else { "NONE" }, t.surface2, s_col, s_col);

        draw_text_utf8(&mut c, font, 26, 254, 150, "Snap Bytes  :", t.muted);
        draw_u64_utf8(&mut c, font, 160, 254, 14 + lw - 12, self.snap_size as u64, t.fg);

        draw_text_utf8(&mut c, font, 26, 286, 14 + lw - 12, "Boot Version (/boot/version.txt):", t.muted);
        let vs = core::str::from_utf8(&self.ver_str[..self.ver_len]).unwrap_or("");
        draw_text_utf8(&mut c, font, 26, 306, 14 + lw - 12, vs, t.fg);

        // Right Actions Card
        let rx = cw / 2 + 8;
        let rw = cw - rx - 14;
        c.fill_card(rx, 90, rw, card_h, t.surface, t.border);
        draw_text_utf8(&mut c, font, rx + 12, 100, rx + rw - 12, "MAINTENANCE & RECOVERY ACTIONS", t.accent2);

        draw_button(&mut c, font, Rect::new(rx + 12, 122, rw - 24, 34), "1. Init / Repair /data Layout", t.surface2, t.accent, t.fg);
        draw_button(&mut c, font, Rect::new(rx + 12, 166, rw - 24, 34), "2. Create Backup Snapshot", t.surface2, t.ok, t.ok);
        draw_button(&mut c, font, Rect::new(rx + 12, 210, rw - 24, 34), "3. Verify Snapshot CRC32", t.surface2, t.border, t.fg);
        draw_button(&mut c, font, Rect::new(rx + 12, 254, rw - 24, 34), "4. Restore System Snapshot", t.surface2, t.warn, t.warn);
        draw_button(&mut c, font, Rect::new(rx + 12, 298, rw - 24, 34), "5. Check VFSW R/W Integrity", t.surface2, t.accent2, t.accent2);

        c.fill_rect(0, ch - 32, cw, 32, t.bg);
        c.fill_rect(0, ch - 32, cw, 1, t.border);
        let st = core::str::from_utf8(&self.status[..self.status_len]).unwrap_or("Ready");
        draw_text_utf8(&mut c, font, 12, ch - 23, cw - 12, st, if self.status_ok { t.ok } else { t.bad });

        self.modal.draw(&mut c, font, &t);
        let _ = nw.wm.present();
    }
}

fn read_small_vfs(vfs_ep: u32, path: &str, out: &mut [u8]) -> usize {
    if vfs_ep == 0 || out.is_empty() {
        return 0;
    }
    let Ok((fd, _, _)) = vfs_open(vfs_ep, path) else {
        return 0;
    };
    let shm = shm_create(4096);
    if shm <= 0 {
        let _ = vfs_close(vfs_ep, fd);
        return 0;
    }
    let n = vfs_read_shm(vfs_ep, fd, out.len().min(4096) as u32, shm as u32);
    let _ = vfs_close(vfs_ep, fd);
    let mut got = 0usize;
    if let Ok(cnt) = n {
        if cnt > 0 {
            let va = shm_map(shm as u32, 0, SHM_MAP_READ);
            if va > 0 {
                got = (cnt as usize).min(out.len());
                unsafe {
                    core::ptr::copy_nonoverlapping(va as usize as *const u8, out.as_mut_ptr(), got);
                }
                let _ = shm_unmap(va as usize);
            }
        }
    }
    let _ = cap_close(shm as u32);
    got
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let m = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & m);
        }
    }
    !crc
}

struct SyncState(UnsafeCell<InstallerState>);
unsafe impl Sync for SyncState {}
static ST: SyncState = SyncState(UnsafeCell::new(InstallerState::new()));

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let mut nw = match NativeWindow::open("System Installer [native]", 620, 420) {
        Ok(w) => w,
        Err(_) => exit(1),
    };
    let st = unsafe { &mut *ST.0.get() };
    st.vfs_ep = wait_for_service("veltrix.vfs", 1500).unwrap_or(0);
    st.set_status(st.vfs_ep != 0, if st.vfs_ep != 0 {
        "Connected to veltrix.vfs (Virtual Disk VFS0 + VFSW scope only)"
    } else {
        "veltrix.vfs offline"
    });
    st.refresh();

    while nw.running {
        while let Some((kind, a, b, _c, _d)) = nw.poll_event_managed() {
            match kind {
                WM_EVT_RESIZE | WM_EVT_THEME_CHANGED => st.dirty = true,
                WM_EVT_MOUSE_DOWN => st.handle_click(&mut nw, a, b),
                _ => {}
            }
        }
        if st.dirty {
            st.render(&mut nw);
            st.dirty = false;
        }
        sleep_ms(16);
    }

    if st.vfs_ep != 0 {
        let _ = cap_close(st.vfs_ep);
    }
    nw.close();
    exit(0)
}
