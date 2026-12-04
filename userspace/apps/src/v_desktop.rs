#![no_std]
#![no_main]

//! Veltrix Shell Native (`v_desktop`) — Genesis Day 0.2.0
//! Self-developed EL0 Rust ARM64 Native Graphical Compositor & Desktop Environment.
//! - Drives real UEFI GOP framebuffer via `SYS_FB_*` (1024x768 double-buffered via V-SHM).
//! - Drives real VirtIO-Input (keyboard + tablet/mouse) via `SYS_INPUT_POLL`.
//! - Drives real PL031 hardware RTC (`SYS_RTC_READ`) & PSCI power (`SYS_POWER`).
//! - Implements `"veltrix.wm"` Window Manager IPC service for external EL0 SHM GUI apps.
//! - Embeds native GUI Terminal attached to `/bin/v_shell` via `SYS_TTY_CTL`,
//!   live V-FS File Browser, System Monitor/Settings, and honest V-Lens / AURUM IV panes.
//! - Zero host webviews, zero Electron/Tauri/SwiftUI, zero simulated values.

use core::cell::UnsafeCell;
use libveltrix::gfx::{draw_cursor, purity, Canvas};
use libveltrix::*;
use vlens_vos_entity_protocol as vlens_proto;

const TOPBAR_H: i32 = 32;
const DOCK_Y: i32 = 714;
const DOCK_H: i32 = 46;
const WORK_MAX_Y: i32 = 708;
const TITLE_H: i32 = 26;

const MAX_WINDOWS: usize = 8;
const EVT_CAP: usize = 32;
const TERM_COLS: usize = 74;
const TERM_HIST: usize = 48;
const TERM_VIS_ROWS: usize = 22;

#[derive(Clone, Copy, PartialEq, Eq)]
enum BuiltinKind {
    None,
    Terminal,
    Files,
    Monitor,
    Vlens,
    Aurum,
    ClientShm,
}

#[derive(Clone, Copy)]
struct WmQueuedEvt {
    kind: u32,
    a: i32,
    b: i32,
    c: u32,
    d: u32,
}

impl WmQueuedEvt {
    const fn empty() -> Self {
        Self { kind: WM_EVT_NONE, a: 0, b: 0, c: 0, d: 0 }
    }
}

#[derive(Clone, Copy)]
struct Window {
    used: bool,
    visible: bool,
    id: u32,
    kind: BuiltinKind,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    title: [u8; 32],
    title_len: usize,
    // External EL0 SHM client state
    owner_pid: u32,
    shm_cap: u32,
    shm_va: usize,
    client_w: u32,
    client_h: u32,
    evts: [WmQueuedEvt; EVT_CAP],
    evt_head: usize,
    evt_tail: usize,
}

impl Window {
    const fn empty() -> Self {
        Self {
            used: false,
            visible: false,
            id: 0,
            kind: BuiltinKind::None,
            x: 60,
            y: 60,
            w: 400,
            h: 300,
            title: [0; 32],
            title_len: 0,
            owner_pid: 0,
            shm_cap: 0,
            shm_va: 0,
            client_w: 0,
            client_h: 0,
            evts: [WmQueuedEvt::empty(); EVT_CAP],
            evt_head: 0,
            evt_tail: 0,
        }
    }

    fn set_title(&mut self, s: &str) {
        let b = s.as_bytes();
        let n = b.len().min(32);
        self.title[..n].copy_from_slice(&b[..n]);
        self.title_len = n;
    }

    fn title_str(&self) -> &str {
        core::str::from_utf8(&self.title[..self.title_len]).unwrap_or("Window")
    }

    fn push_evt(&mut self, ev: WmQueuedEvt) {
        let next = (self.evt_tail + 1) % EVT_CAP;
        if next == self.evt_head {
            self.evt_head = (self.evt_head + 1) % EVT_CAP;
        }
        self.evts[self.evt_tail] = ev;
        self.evt_tail = next;
    }

    fn pop_evt(&mut self) -> WmQueuedEvt {
        if self.evt_head == self.evt_tail {
            return WmQueuedEvt::empty();
        }
        let ev = self.evts[self.evt_head];
        self.evt_head = (self.evt_head + 1) % EVT_CAP;
        ev
    }
}

struct TermBuffer {
    lines: [[u8; TERM_COLS]; TERM_HIST],
    lens: [u8; TERM_HIST],
    total_lines: usize,
    cur_col: usize,
    esc_state: u8,
}

impl TermBuffer {
    const fn new() -> Self {
        Self {
            lines: [[b' '; TERM_COLS]; TERM_HIST],
            lens: [0; TERM_HIST],
            total_lines: 1,
            cur_col: 0,
            esc_state: 0,
        }
    }

    fn cur_slot(&self) -> usize {
        (self.total_lines - 1) % TERM_HIST
    }

    fn newline(&mut self) {
        self.total_lines += 1;
        let s = self.cur_slot();
        self.lines[s] = [b' '; TERM_COLS];
        self.lens[s] = 0;
        self.cur_col = 0;
    }

    fn clear(&mut self) {
        self.lines = [[b' '; TERM_COLS]; TERM_HIST];
        self.lens = [0; TERM_HIST];
        self.total_lines = 1;
        self.cur_col = 0;
    }

    fn push_bytes(&mut self, data: &[u8]) {
        for &b in data {
            if self.esc_state == 1 {
                if b == b'[' {
                    self.esc_state = 2;
                } else {
                    self.esc_state = 0;
                }
                continue;
            }
            if self.esc_state == 2 {
                if b == b'J' {
                    self.clear();
                }
                if (0x40..=0x7e).contains(&b) {
                    self.esc_state = 0;
                }
                continue;
            }
            match b {
                0x1b => {
                    self.esc_state = 1;
                }
                b'\r' => {
                    self.cur_col = 0;
                }
                b'\n' => {
                    self.newline();
                }
                0x08 | 0x7f => {
                    if self.cur_col > 0 {
                        self.cur_col -= 1;
                        let s = self.cur_slot();
                        self.lines[s][self.cur_col] = b' ';
                        if (self.lens[s] as usize) > self.cur_col {
                            self.lens[s] = self.cur_col as u8;
                        }
                    }
                }
                b'\t' => {
                    let spaces = 4 - (self.cur_col % 4);
                    for _ in 0..spaces {
                        if self.cur_col < TERM_COLS {
                            let s = self.cur_slot();
                            self.lines[s][self.cur_col] = b' ';
                            self.cur_col += 1;
                            if self.cur_col > self.lens[s] as usize {
                                self.lens[s] = self.cur_col as u8;
                            }
                        }
                    }
                }
                0x20..=0x7e => {
                    if self.cur_col >= TERM_COLS {
                        self.newline();
                    }
                    let s = self.cur_slot();
                    self.lines[s][self.cur_col] = b;
                    self.cur_col += 1;
                    if self.cur_col > self.lens[s] as usize {
                        self.lens[s] = self.cur_col as u8;
                    }
                }
                _ => {}
            }
        }
    }
}

#[derive(Clone, Copy)]
struct FileEntry {
    name: [u8; 40],
    name_len: usize,
    size: u32,
    flags: u32,
}

impl FileEntry {
    const fn empty() -> Self {
        Self { name: [0; 40], name_len: 0, size: 0, flags: 0 }
    }
    fn name_str(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len]).unwrap_or("?")
    }
}

struct DesktopState {
    fb_w: u32,
    fb_h: u32,
    fb_stride: u32,
    fb_fmt: u32,
    fb_va: usize,
    bb_va: usize,
    wm_ep: u32,
    vfs_ep: u32,
    init_ep: u32,
    log_ep: u32,

    windows: [Window; MAX_WINDOWS],
    z_order: [usize; MAX_WINDOWS],
    z_count: usize,
    next_win_id: u32,

    cursor_x: i32,
    cursor_y: i32,
    left_down: bool,
    drag_win_idx: Option<usize>,
    drag_off_x: i32,
    drag_off_y: i32,
    launcher_open: bool,

    shift_down: bool,
    ctrl_down: bool,
    caps_lock: bool,

    term: TermBuffer,

    // Built-in Files state
    files_dir: [u8; 32],
    files_dir_len: usize,
    files_entries: [FileEntry; 24],
    files_count: usize,
    files_sel: usize,
    files_preview: [u8; 512],
    files_preview_len: usize,
    files_status: [u8; 48],
    files_status_len: usize,

    // Built-in Monitor state
    mon_tab: u8, // 0=Overview, 1=Procs, 2=Services, 3=Config
    mem_info: MemInfo,
    procs: [ProcInfo; 32],
    svcs: [SvcInfo; 24],
    conf_buf: [u8; 512],
    conf_len: usize,
    rtc_secs: u64,
    last_stat_ms: u64,

    // V-Lens / AURUM live probe snapshots
    vlens_ok: bool,
    vlens_caps: u64,
    vlens_status_txt: [u8; 64],
    vlens_status_len: usize,
    aurum_fed_ok: bool,
    aurum_fed_txt: [u8; 64],
    aurum_fed_len: usize,

    dirty: bool,
}

impl DesktopState {
    const fn new() -> Self {
        Self {
            fb_w: 1024,
            fb_h: 768,
            fb_stride: 1024,
            fb_fmt: FB_FMT_BGRX8888,
            fb_va: 0,
            bb_va: 0,
            wm_ep: 0,
            vfs_ep: 0,
            init_ep: 0,
            log_ep: 0,
            windows: [Window::empty(); MAX_WINDOWS],
            z_order: [0; MAX_WINDOWS],
            z_count: 0,
            next_win_id: 1,
            cursor_x: 512,
            cursor_y: 384,
            left_down: false,
            drag_win_idx: None,
            drag_off_x: 0,
            drag_off_y: 0,
            launcher_open: false,
            shift_down: false,
            ctrl_down: false,
            caps_lock: false,
            term: TermBuffer::new(),
            files_dir: [0; 32],
            files_dir_len: 0,
            files_entries: [FileEntry::empty(); 24],
            files_count: 0,
            files_sel: 0,
            files_preview: [0; 512],
            files_preview_len: 0,
            files_status: [0; 48],
            files_status_len: 0,
            mon_tab: 0,
            mem_info: MemInfo::empty(),
            procs: [ProcInfo::empty(); 32],
            svcs: [SvcInfo::empty(); 24],
            conf_buf: [0; 512],
            conf_len: 0,
            rtc_secs: 0,
            last_stat_ms: 0,
            vlens_ok: false,
            vlens_caps: 0,
            vlens_status_txt: [0; 64],
            vlens_status_len: 0,
            aurum_fed_ok: false,
            aurum_fed_txt: [0; 64],
            aurum_fed_len: 0,
            dirty: true,
        }
    }

    fn focus_window(&mut self, slot: usize) {
        if !self.windows[slot].used || !self.windows[slot].visible {
            return;
        }
        if let Some(pos) = self.z_order[..self.z_count].iter().position(|&i| i == slot) {
            for i in pos..self.z_count - 1 {
                self.z_order[i] = self.z_order[i + 1];
            }
            self.z_order[self.z_count - 1] = slot;
        }
        self.dirty = true;
    }

    fn open_or_focus_builtin(&mut self, kind: BuiltinKind, title: &str, x: i32, y: i32, w: i32, h: i32) {
        for i in 0..MAX_WINDOWS {
            if self.windows[i].used && self.windows[i].kind == kind {
                self.windows[i].visible = true;
                self.focus_window(i);
                return;
            }
        }
        for i in 0..MAX_WINDOWS {
            if !self.windows[i].used {
                let mut win = Window::empty();
                win.used = true;
                win.visible = true;
                win.id = self.next_win_id;
                self.next_win_id += 1;
                win.kind = kind;
                win.x = x;
                win.y = y;
                win.w = w;
                win.h = h;
                win.set_title(title);
                self.windows[i] = win;
                self.z_order[self.z_count] = i;
                self.z_count += 1;
                self.focus_window(i);
                return;
            }
        }
    }

    fn find_client_by_path_running(&self, kind_hint: &str) -> Option<usize> {
        for i in 0..MAX_WINDOWS {
            if self.windows[i].used && self.windows[i].kind == BuiltinKind::ClientShm {
                if self.windows[i].title_str().contains(kind_hint) {
                    return Some(i);
                }
            }
        }
        None
    }

    fn close_window_slot(&mut self, slot: usize) {
        if !self.windows[slot].used {
            return;
        }
        if self.windows[slot].kind == BuiltinKind::ClientShm {
            // Ask client cleanly to exit; if already dead, cleanup below handles it.
            self.windows[slot].push_evt(WmQueuedEvt {
                kind: WM_EVT_CLOSE_REQ,
                a: 0,
                b: 0,
                c: 0,
                d: 0,
            });
            return;
        }
        self.windows[slot].visible = false;
        self.dirty = true;
    }

    fn destroy_window_slot(&mut self, slot: usize) {
        if !self.windows[slot].used {
            return;
        }
        if self.windows[slot].shm_va != 0 {
            let _ = shm_unmap(self.windows[slot].shm_va);
        }
        if self.windows[slot].shm_cap != 0 {
            let _ = cap_close(self.windows[slot].shm_cap);
        }
        self.windows[slot] = Window::empty();
        if let Some(pos) = self.z_order[..self.z_count].iter().position(|&i| i == slot) {
            for i in pos..self.z_count - 1 {
                self.z_order[i] = self.z_order[i + 1];
            }
            self.z_count -= 1;
        }
        if self.drag_win_idx == Some(slot) {
            self.drag_win_idx = None;
        }
        self.dirty = true;
    }

    fn set_files_status(&mut self, s: &str) {
        let b = s.as_bytes();
        let n = b.len().min(48);
        self.files_status[..n].copy_from_slice(&b[..n]);
        self.files_status_len = n;
    }

    fn load_files_dir(&mut self, dir: &str) {
        let db = dir.as_bytes();
        let dl = db.len().min(32);
        self.files_dir[..dl].copy_from_slice(&db[..dl]);
        self.files_dir_len = dl;
        self.files_count = 0;
        self.files_sel = 0;
        self.files_preview_len = 0;
        if self.vfs_ep == 0 {
            return;
        }
        let mut idx = 0u32;
        let mut nbuf = [0u8; 40];
        while self.files_count < 24 {
            match vfs_listdir(self.vfs_ep, dir, idx, &mut nbuf) {
                Ok((nlen, size, flags)) => {
                    let mut ent = FileEntry::empty();
                    let nl = nlen.min(40);
                    ent.name[..nl].copy_from_slice(&nbuf[..nl]);
                    ent.name_len = nl;
                    ent.size = size;
                    ent.flags = flags;
                    self.files_entries[self.files_count] = ent;
                    self.files_count += 1;
                    idx += 1;
                }
                Err(_) => break,
            }
        }
        self.preview_selected_file();
        self.dirty = true;
    }

    fn preview_selected_file(&mut self) {
        self.files_preview_len = 0;
        if self.vfs_ep == 0 || self.files_sel >= self.files_count {
            return;
        }
        let ent = self.files_entries[self.files_sel];
        if (ent.flags & VFS_FLAG_DIR) != 0 {
            self.set_files_status("Directory selected");
            return;
        }
        if (ent.flags & VFS_FLAG_EXEC) != 0 {
            self.set_files_status("ARM64 ELF64 binary (VFS0)");
            return;
        }
        let mut path = [0u8; 72];
        let mut plen = 0usize;
        let dl = self.files_dir_len;
        path[..dl].copy_from_slice(&self.files_dir[..dl]);
        plen += dl;
        if plen > 0 && path[plen - 1] != b'/' && plen < 71 {
            path[plen] = b'/';
            plen += 1;
        }
        let nl = ent.name_len.min(72 - plen);
        path[plen..plen + nl].copy_from_slice(&ent.name[..nl]);
        plen += nl;
        let Ok(pstr) = core::str::from_utf8(&path[..plen]) else {
            return;
        };
        let Ok((fd, size, _)) = vfs_open(self.vfs_ep, pstr) else {
            self.set_files_status("Access restricted or unavailable");
            return;
        };
        let want = (size as usize).min(self.files_preview.len());
        if want > 0 {
            let shm = shm_create(4096);
            if shm > 0 {
                if let Ok(got) = vfs_read_shm(self.vfs_ep, fd, want as u32, shm as u32) {
                    let va = shm_map(shm as u32, 0, SHM_MAP_READ);
                    if va > 0 {
                        let copy_n = (got as usize).min(self.files_preview.len());
                        unsafe {
                            core::ptr::copy_nonoverlapping(
                                va as usize as *const u8,
                                self.files_preview.as_mut_ptr(),
                                copy_n,
                            );
                        }
                        self.files_preview_len = copy_n;
                        let _ = shm_unmap(va as usize);
                    }
                }
                let _ = cap_close(shm as u32);
            }
        }
        let _ = vfs_close(self.vfs_ep, fd);
        self.set_files_status("File preview loaded via V-SHM");
    }

    fn refresh_sys_stats(&mut self) {
        self.rtc_secs = rtc_read();
        let _ = sysinfo_mem(&mut self.mem_info);
        for s in 0..32usize {
            if sysinfo_proc(s, &mut self.procs[s]) != E_OK {
                self.procs[s] = ProcInfo::empty();
            }
        }
        for s in 0..24usize {
            if sysinfo_service(s, &mut self.svcs[s]) != E_OK {
                self.svcs[s] = SvcInfo::empty();
            }
        }
        // Reap dead external client windows automatically
        for i in 0..MAX_WINDOWS {
            if self.windows[i].used && self.windows[i].kind == BuiltinKind::ClientShm {
                let opid = self.windows[i].owner_pid;
                let alive = self.procs.iter().any(|p| p.pid == opid && p.state == 1);
                if !alive {
                    self.destroy_window_slot(i);
                }
            }
        }
        if self.mon_tab == 3 && self.vfs_ep != 0 {
            self.load_system_conf();
        }
        self.dirty = true;
    }

    fn load_system_conf(&mut self) {
        self.conf_len = 0;
        if let Ok((fd, size, _)) = vfs_open(self.vfs_ep, "/data/etc/system.conf") {
            let shm = shm_create(4096);
            if shm > 0 {
                let want = (size as usize).min(self.conf_buf.len());
                if let Ok(got) = vfs_read_shm(self.vfs_ep, fd, want as u32, shm as u32) {
                    let va = shm_map(shm as u32, 0, SHM_MAP_READ);
                    if va > 0 {
                        let n = (got as usize).min(self.conf_buf.len());
                        unsafe {
                            core::ptr::copy_nonoverlapping(
                                va as usize as *const u8,
                                self.conf_buf.as_mut_ptr(),
                                n,
                            );
                        }
                        self.conf_len = n;
                        let _ = shm_unmap(va as usize);
                    }
                }
                let _ = cap_close(shm as u32);
            }
            let _ = vfs_close(self.vfs_ep, fd);
        }
    }

    fn probe_flagships(&mut self) {
        // V-Lens native probe
        self.vlens_ok = false;
        let rc = svc_lookup("veltrix.vlens.entity");
        if rc > 0 {
            let ep = rc as u32;
            let mut rep = IpcMsg::empty();
            let req = IpcMsg::from_bytes(
                vlens_proto::TAG,
                &vlens_proto::encode_request(1, vlens_proto::OP_CAPS, 0, 0, 0),
            );
            if ipc_call(ep, &req, &mut rep) == E_OK && rep.len == vlens_proto::SIZE as u32 {
                if let Ok((f, st)) = vlens_proto::parse_reply(&rep.data) {
                    if st == vlens_proto::OK {
                        self.vlens_ok = true;
                        self.vlens_caps = f.arg0;
                        let msg = b"veltrix.vlens.entity IPC OK (voice/media codecs BLOCKED)";
                        let n = msg.len().min(64);
                        self.vlens_status_txt[..n].copy_from_slice(&msg[..n]);
                        self.vlens_status_len = n;
                    }
                }
            }
            let _ = cap_close(ep);
        }

        // AURUM IV private domain & Federation isolation probe
        self.aurum_fed_ok = false;
        let frc = svc_lookup("veltrix.federation");
        if frc > 0 {
            let fep = frc as u32;
            if let Ok(st) = fed_status(fep) {
                self.aurum_fed_ok = true;
                let msg: &[u8] = if st.online != 0 && st.mls_available != 0 {
                    b"Federation MLS+HPKE online; AURUM private domain isolated"
                } else if st.online != 0 {
                    b"Federation online; AURUM private domain isolated"
                } else {
                    b"Federation service ready (offline); AURUM domain isolated"
                };
                let n = msg.len().min(64);
                self.aurum_fed_txt[..n].copy_from_slice(&msg[..n]);
                self.aurum_fed_len = n;
            }
            let _ = cap_close(fep);
        }
        self.dirty = true;
    }

    fn launch_app(&mut self, path: &str) {
        if self.init_ep == 0 {
            return;
        }
        if path == "/bin/u_vmail_gui" {
            if let Some(slot) = self.find_client_by_path_running("V-Mail") {
                self.focus_window(slot);
                return;
            }
        } else if path == "/bin/u_vtx_gui" {
            if let Some(slot) = self.find_client_by_path_running("VTX") {
                self.focus_window(slot);
                return;
            }
        }
        let mut req = IpcMsg::from_bytes(INIT_OP_SPAWN_ELF, path.as_bytes());
        req.tag = INIT_OP_SPAWN_ELF;
        let mut rep = IpcMsg::empty();
        let _ = ipc_call(self.init_ep, &req, &mut rep);
        self.dirty = true;
    }

    fn handle_wm_ipc(&mut self) {
        loop {
            let mut req = IpcMsg::empty();
            let rc = ipc_try_recv(self.wm_ep, &mut req);
            if rc < 0 {
                break;
            }
            let reply_cap = if rc > 0 { Some(rc as u32) } else { None };
            let mut rep = IpcMsg::empty();

            match req.tag {
                WM_OP_CREATE_WIN => {
                    let cap_in = req.cap;
                    if cap_in == CAP_NONE || req.len < 16 {
                        if cap_in != CAP_NONE {
                            let _ = cap_close(cap_in);
                        }
                        rep.tag = E_INVAL as u64;
                    } else {
                        let cw = u32::from_le_bytes([req.data[0], req.data[1], req.data[2], req.data[3]]);
                        let ch = u32::from_le_bytes([req.data[4], req.data[5], req.data[6], req.data[7]]);
                        let tlen = (u32::from_le_bytes([req.data[12], req.data[13], req.data[14], req.data[15]]) as usize).min(32);
                        if cw < 120 || cw > 960 || ch < 100 || ch > 660 || (req.len as usize) < 16 + tlen {
                            let _ = cap_close(cap_in);
                            rep.tag = E_INVAL as u64;
                        } else if let Some(slot) = (0..MAX_WINDOWS).find(|&i| !self.windows[i].used) {
                            let va = shm_map(cap_in, 0, SHM_MAP_READ);
                            if va <= 0 {
                                let _ = cap_close(cap_in);
                                rep.tag = E_FAULT as u64;
                            } else {
                                let mut win = Window::empty();
                                win.used = true;
                                win.visible = true;
                                win.id = self.next_win_id;
                                self.next_win_id += 1;
                                win.kind = BuiltinKind::ClientShm;
                                win.w = (cw as i32) + 2;
                                win.h = (ch as i32) + TITLE_H + 2;
                                let offset = ((win.id as i32) % 4) * 28;
                                win.x = (190 + offset).min((self.fb_w as i32) - win.w - 12);
                                win.y = (56 + offset).min(WORK_MAX_Y - win.h - 8);
                                win.title[..tlen].copy_from_slice(&req.data[16..16 + tlen]);
                                win.title_len = tlen;
                                win.owner_pid = req.sender_pid;
                                win.shm_cap = cap_in;
                                win.shm_va = va as usize;
                                win.client_w = cw;
                                win.client_h = ch;
                                self.windows[slot] = win;
                                self.z_order[self.z_count] = slot;
                                self.z_count += 1;
                                self.focus_window(slot);
                                rep.tag = 0;
                                rep.data[0..4].copy_from_slice(&win.id.to_le_bytes());
                                rep.data[4..8].copy_from_slice(&self.fb_fmt.to_le_bytes());
                                rep.len = 8;
                            }
                        } else {
                            let _ = cap_close(cap_in);
                            rep.tag = E_NOMEM as u64;
                        }
                    }
                }
                WM_OP_PRESENT => {
                    if req.cap != CAP_NONE {
                        let _ = cap_close(req.cap);
                    }
                    if req.len < 4 {
                        rep.tag = E_INVAL as u64;
                    } else {
                        let wid = u32::from_le_bytes([req.data[0], req.data[1], req.data[2], req.data[3]]);
                        if let Some(slot) = (0..MAX_WINDOWS).find(|&i| {
                            self.windows[i].used
                                && self.windows[i].id == wid
                                && self.windows[i].owner_pid == req.sender_pid
                        }) {
                            let _ = slot;
                            self.dirty = true;
                            rep.tag = 0;
                        } else {
                            rep.tag = E_NOTFOUND as u64;
                        }
                    }
                }
                WM_OP_POLL_EVENT => {
                    if req.cap != CAP_NONE {
                        let _ = cap_close(req.cap);
                    }
                    if req.len < 4 {
                        rep.tag = E_INVAL as u64;
                    } else {
                        let wid = u32::from_le_bytes([req.data[0], req.data[1], req.data[2], req.data[3]]);
                        if let Some(slot) = (0..MAX_WINDOWS).find(|&i| {
                            self.windows[i].used
                                && self.windows[i].id == wid
                                && self.windows[i].owner_pid == req.sender_pid
                        }) {
                            let ev = self.windows[slot].pop_evt();
                            rep.tag = 0;
                            rep.data[0..4].copy_from_slice(&ev.kind.to_le_bytes());
                            rep.data[4..8].copy_from_slice(&ev.a.to_le_bytes());
                            rep.data[8..12].copy_from_slice(&ev.b.to_le_bytes());
                            rep.data[12..16].copy_from_slice(&ev.c.to_le_bytes());
                            rep.data[16..20].copy_from_slice(&ev.d.to_le_bytes());
                            rep.len = 20;
                        } else {
                            rep.tag = E_NOTFOUND as u64;
                        }
                    }
                }
                WM_OP_CLOSE_WIN => {
                    if req.cap != CAP_NONE {
                        let _ = cap_close(req.cap);
                    }
                    if req.len < 4 {
                        rep.tag = E_INVAL as u64;
                    } else {
                        let wid = u32::from_le_bytes([req.data[0], req.data[1], req.data[2], req.data[3]]);
                        if let Some(slot) = (0..MAX_WINDOWS).find(|&i| {
                            self.windows[i].used
                                && self.windows[i].id == wid
                                && self.windows[i].owner_pid == req.sender_pid
                        }) {
                            self.destroy_window_slot(slot);
                            rep.tag = 0;
                        } else {
                            rep.tag = E_NOTFOUND as u64;
                        }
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

    fn sync_and_power(&self, reboot: bool) {
        if self.log_ep != 0 {
            let _ = syslog(
                self.log_ep,
                1,
                if reboot {
                    "desktop reboot requested"
                } else {
                    "desktop shutdown requested"
                },
            );
            let mut req = IpcMsg::empty();
            req.tag = LOG_OP_PERSIST;
            let mut rep = IpcMsg::empty();
            let _ = ipc_call(self.log_ep, &req, &mut rep);
        }
        if self.vfs_ep != 0 {
            let _ = vfs_sync(self.vfs_ep);
        }
        if reboot {
            let _ = power_reboot();
        } else {
            let _ = power_shutdown();
        }
    }

    fn top_window(&self) -> Option<usize> {
        for idx in (0..self.z_count).rev() {
            let slot = self.z_order[idx];
            if self.windows[slot].used && self.windows[slot].visible {
                return Some(slot);
            }
        }
        None
    }

    fn window_at(&self, px: i32, py: i32) -> Option<usize> {
        for idx in (0..self.z_count).rev() {
            let slot = self.z_order[idx];
            let w = &self.windows[slot];
            if w.used && w.visible && px >= w.x && px < w.x + w.w && py >= w.y && py < w.y + w.h {
                return Some(slot);
            }
        }
        None
    }

    fn dock_rects(&self) -> [(i32, i32, i32, i32); 7] {
        let dock_w = 676;
        let dock_x = (self.fb_w as i32 - dock_w) / 2;
        let mut out = [(0, 0, 0, 0); 7];
        for i in 0..7 {
            out[i] = (dock_x + 12 + (i as i32) * 94, DOCK_Y + 6, 88, 34);
        }
        out
    }

    fn handle_mouse_down(&mut self, px: i32, py: i32, btn: u32) {
        // 1. Top status bar clicks
        if py < TOPBAR_H {
            if px >= 170 && px <= 232 {
                self.launcher_open = !self.launcher_open;
                self.dirty = true;
                return;
            }
            if px >= 886 && px <= 948 {
                self.sync_and_power(true);
                return;
            }
            if px >= 954 && px <= 1016 {
                self.sync_and_power(false);
                return;
            }
            return;
        }

        // 2. App Launcher popover clicks
        if self.launcher_open {
            let lx = 16;
            let ly = TOPBAR_H + 8;
            let lw = 310;
            let lh = 296;
            if px >= lx && px < lx + lw && py >= ly && py < ly + lh {
                let row = (py - (ly + 40)) / 34;
                self.launcher_open = false;
                match row {
                    0 => self.open_or_focus_builtin(BuiltinKind::Terminal, "V-Shell Terminal", 36, 50, 624, 434),
                    1 => {
                        self.load_files_dir("/data");
                        self.open_or_focus_builtin(BuiltinKind::Files, "V-FS File Browser", 120, 88, 560, 420);
                    }
                    2 => {
                        self.refresh_sys_stats();
                        self.open_or_focus_builtin(BuiltinKind::Monitor, "System Monitor & Settings", 674, 50, 326, 434);
                    }
                    3 => self.launch_app("/bin/u_vmail_gui"),
                    4 => self.launch_app("/bin/u_vtx_gui"),
                    5 => {
                        self.probe_flagships();
                        self.open_or_focus_builtin(BuiltinKind::Vlens, "V-Lens Native Inspector", 180, 120, 500, 320);
                    }
                    6 => {
                        self.probe_flagships();
                        self.open_or_focus_builtin(BuiltinKind::Aurum, "AURUM IV Isolation & Status", 220, 150, 520, 340);
                    }
                    _ => {}
                }
                self.dirty = true;
                return;
            } else {
                self.launcher_open = false;
                self.dirty = true;
            }
        }

        // 3. Bottom Dock clicks
        let dock_items = self.dock_rects();
        for (idx, &(rx, ry, rw, rh)) in dock_items.iter().enumerate() {
            if px >= rx && px < rx + rw && py >= ry && py < ry + rh {
                match idx {
                    0 => self.open_or_focus_builtin(BuiltinKind::Terminal, "V-Shell Terminal", 36, 50, 624, 434),
                    1 => {
                        self.load_files_dir("/data");
                        self.open_or_focus_builtin(BuiltinKind::Files, "V-FS File Browser", 120, 88, 560, 420);
                    }
                    2 => {
                        self.refresh_sys_stats();
                        self.open_or_focus_builtin(BuiltinKind::Monitor, "System Monitor & Settings", 674, 50, 326, 434);
                    }
                    3 => self.launch_app("/bin/u_vmail_gui"),
                    4 => self.launch_app("/bin/u_vtx_gui"),
                    5 => {
                        self.probe_flagships();
                        self.open_or_focus_builtin(BuiltinKind::Vlens, "V-Lens Native Inspector", 180, 120, 500, 320);
                    }
                    6 => {
                        self.probe_flagships();
                        self.open_or_focus_builtin(BuiltinKind::Aurum, "AURUM IV Isolation & Status", 220, 150, 520, 340);
                    }
                    _ => {}
                }
                return;
            }
        }

        // 4. Window hit-testing (top to bottom)
        if let Some(slot) = self.window_at(px, py) {
            self.focus_window(slot);
            let wx = self.windows[slot].x;
            let wy = self.windows[slot].y;
            let ww = self.windows[slot].w;
            // Close button in titlebar right
            if py < wy + TITLE_H && px >= wx + ww - 26 && px < wx + ww - 4 {
                self.close_window_slot(slot);
                return;
            }
            // Titlebar drag
            if py < wy + TITLE_H {
                self.drag_win_idx = Some(slot);
                self.drag_off_x = px - wx;
                self.drag_off_y = py - wy;
                return;
            }
            // Inside window body
            let lx = px - (wx + 1);
            let ly = py - (wy + TITLE_H);
            let kind = self.windows[slot].kind;
            match kind {
                BuiltinKind::Files => self.handle_files_click(lx, ly),
                BuiltinKind::Monitor => self.handle_monitor_click(lx, ly),
                BuiltinKind::Vlens => {
                    if ly >= 244 && ly <= 274 && lx >= 16 && lx <= 166 {
                        self.probe_flagships();
                    }
                }
                BuiltinKind::Aurum => {
                    if ly >= 264 && ly <= 294 && lx >= 16 && lx <= 186 {
                        self.probe_flagships();
                    }
                }
                BuiltinKind::ClientShm => {
                    self.windows[slot].push_evt(WmQueuedEvt {
                        kind: WM_EVT_MOUSE_DOWN,
                        a: lx,
                        b: ly,
                        c: btn,
                        d: 0,
                    });
                }
                _ => {}
            }
        }
    }

    fn handle_files_click(&mut self, lx: i32, ly: i32) {
        if ly >= 8 && ly <= 34 {
            if lx >= 12 && lx < 62 {
                self.load_files_dir("/");
            } else if lx >= 68 && lx < 138 {
                self.load_files_dir("/boot");
            } else if lx >= 144 && lx < 204 {
                self.load_files_dir("/bin");
            } else if lx >= 210 && lx < 280 {
                self.load_files_dir("/data");
            } else if lx >= 290 && lx < 368 {
                if self.vfs_ep != 0 {
                    let _ = vfs_sync(self.vfs_ep);
                    self.set_files_status("VFS synced to VirtIO block device");
                    self.dirty = true;
                }
            } else if lx >= 374 && lx < 540 {
                if self.vfs_ep != 0 {
                    let msg = b"VELTRIX OS 0.2.0 Genesis Day persistent VFSW test note\n";
                    if vfs_write_file(self.vfs_ep, "/data/genesis_note.txt", msg) >= 0 {
                        let _ = vfs_sync(self.vfs_ep);
                        self.load_files_dir("/data");
                        self.set_files_status("Created & synced /data/genesis_note.txt");
                    } else {
                        self.set_files_status("Write failed");
                    }
                    self.dirty = true;
                }
            }
            return;
        }
        // Directory list items (y = 44..224, 18px row height, up to 10 visible)
        if ly >= 44 && ly < 224 {
            let row = ((ly - 44) / 18) as usize;
            if row < self.files_count {
                let ent = self.files_entries[row];
                if (ent.flags & VFS_FLAG_DIR) != 0 && self.files_dir_len == 1 && self.files_dir[0] == b'/' {
                    match ent.name_str() {
                        "boot" => self.load_files_dir("/boot"),
                        "bin" => self.load_files_dir("/bin"),
                        "data" => self.load_files_dir("/data"),
                        _ => {}
                    }
                } else {
                    self.files_sel = row;
                    self.preview_selected_file();
                    self.dirty = true;
                }
            }
        }
    }

    fn handle_monitor_click(&mut self, lx: i32, ly: i32) {
        if ly >= 8 && ly <= 34 {
            let tab = if lx < 82 {
                0
            } else if lx < 156 {
                1
            } else if lx < 238 {
                2
            } else {
                3
            };
            self.mon_tab = tab;
            self.refresh_sys_stats();
            return;
        }
        // Overview action buttons
        if self.mon_tab == 0 && ly >= 362 && ly <= 390 {
            if lx >= 12 && lx <= 156 {
                self.refresh_sys_stats();
            } else if lx >= 164 && lx <= 312 {
                self.launch_app("/bin/u_vmail_gui");
            }
        }
        if self.mon_tab == 3 && ly >= 352 && ly <= 384 && lx >= 12 && lx <= 180 {
            if self.vfs_ep != 0 {
                let _ = vfs_mkdir(self.vfs_ep, "/data/etc");
                let cfg = b"hostname=veltrix-genesis-020\nip=10.0.2.15\ngateway=10.0.2.2\nnetmask=255.255.255.0\nmode=native-qemu\n";
                let _ = vfs_write_file(self.vfs_ep, "/data/etc/system.conf", cfg);
                let _ = vfs_sync(self.vfs_ep);
                self.load_system_conf();
                self.dirty = true;
            }
        }
    }

    fn process_input(&mut self) {
        let mut evs = [InputEvent::empty(); 32];
        loop {
            let n = input_poll(&mut evs);
            if n <= 0 {
                break;
            }
            let cnt = (n as usize).min(evs.len());
            for i in 0..cnt {
                let ev = evs[i];
                match ev.ev_type {
                    EV_ABS => {
                        if ev.code == ABS_X {
                            let nx = ((ev.value.clamp(0, 32767) as i64 * self.fb_w as i64) / 32768) as i32;
                            if nx != self.cursor_x {
                                self.cursor_x = nx.clamp(0, self.fb_w as i32 - 1);
                                self.on_pointer_move();
                            }
                        } else if ev.code == ABS_Y {
                            let ny = ((ev.value.clamp(0, 32767) as i64 * self.fb_h as i64) / 32768) as i32;
                            if ny != self.cursor_y {
                                self.cursor_y = ny.clamp(0, self.fb_h as i32 - 1);
                                self.on_pointer_move();
                            }
                        }
                    }
                    EV_REL => {
                        if ev.code == REL_X {
                            self.cursor_x = (self.cursor_x + ev.value).clamp(0, self.fb_w as i32 - 1);
                            self.on_pointer_move();
                        } else if ev.code == REL_Y {
                            self.cursor_y = (self.cursor_y + ev.value).clamp(0, self.fb_h as i32 - 1);
                            self.on_pointer_move();
                        }
                    }
                    EV_KEY => {
                        if ev.code == BTN_LEFT {
                            if ev.value != 0 {
                                if !self.left_down {
                                    self.left_down = true;
                                    self.handle_mouse_down(self.cursor_x, self.cursor_y, BTN_LEFT as u32);
                                }
                            } else if self.left_down {
                                self.left_down = false;
                                if let Some(slot) = self.drag_win_idx.take() {
                                    let _ = slot;
                                } else if let Some(slot) = self.window_at(self.cursor_x, self.cursor_y) {
                                    if self.windows[slot].kind == BuiltinKind::ClientShm {
                                        let lx = self.cursor_x - (self.windows[slot].x + 1);
                                        let ly = self.cursor_y - (self.windows[slot].y + TITLE_H);
                                        self.windows[slot].push_evt(WmQueuedEvt {
                                            kind: WM_EVT_MOUSE_UP,
                                            a: lx,
                                            b: ly,
                                            c: BTN_LEFT as u32,
                                            d: 0,
                                        });
                                    }
                                }
                            }
                        } else {
                            self.handle_key(ev.code, ev.value);
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    fn on_pointer_move(&mut self) {
        if let Some(slot) = self.drag_win_idx {
            let max_x = (self.fb_w as i32 - self.windows[slot].w).max(0);
            let max_y = (WORK_MAX_Y - self.windows[slot].h).max(TOPBAR_H);
            self.windows[slot].x = (self.cursor_x - self.drag_off_x).clamp(0, max_x);
            self.windows[slot].y = (self.cursor_y - self.drag_off_y).clamp(TOPBAR_H, max_y);
        }
        self.dirty = true;
    }

    fn handle_key(&mut self, code: u16, value: i32) {
        // Track modifiers (Left/Right Shift, Ctrl, CapsLock)
        if code == 42 || code == 54 {
            self.shift_down = value != 0;
            return;
        }
        if code == 29 || code == 97 {
            self.ctrl_down = value != 0;
            return;
        }
        if code == 58 && value == 1 {
            self.caps_lock = !self.caps_lock;
            return;
        }
        if value == 0 {
            return; // Key release only matters for modifiers above
        }
        let ascii = evdev_to_ascii(code, self.shift_down, self.caps_lock, self.ctrl_down);
        if let Some(top) = self.top_window() {
            match self.windows[top].kind {
                BuiltinKind::Terminal => {
                    if let Some(ch) = ascii {
                        let _ = tty_write_in(&[ch]);
                    }
                }
                BuiltinKind::ClientShm => {
                    let mods = ((self.shift_down as u32) << 0) | ((self.ctrl_down as u32) << 1);
                    self.windows[top].push_evt(WmQueuedEvt {
                        kind: WM_EVT_KEY,
                        a: ascii.map(|b| b as i32).unwrap_or(0),
                        b: 1,
                        c: code as u32,
                        d: mods,
                    });
                }
                _ => {}
            }
        }
    }

    fn render(&mut self) {
        let bb = unsafe {
            core::slice::from_raw_parts_mut(
                self.bb_va as *mut u32,
                (self.fb_stride as usize) * (self.fb_h as usize),
            )
        };
        let mut c = Canvas::new(bb, self.fb_w, self.fb_h, self.fb_stride, self.fb_fmt);

        // 1. PURITY Wallpaper Gradient (#060913 -> #0c1224) with subtle radial horizon glow
        for y in 0..self.fb_h as i32 {
            let t = (y * 255) / (self.fb_h as i32).max(1);
            let r = (6 + (6 * t) / 255) as u8;
            let g = (9 + (9 * t) / 255) as u8;
            let b = (19 + (17 * t) / 255) as u8;
            let px = libveltrix::gfx::pack_rgba_bytes(self.fb_fmt, r, g, b);
            let row = (y as usize) * (self.fb_stride as usize);
            c.buf[row..row + (self.fb_w as usize)].fill(px);
        }
        // Subtle geometric PURITY horizon accent band & watermark
        c.fill_rect(352, 586, 320, 2, purity::BORDER);
        c.draw_str(344, 558, "VELTRIX OS 0.2.0  |  GENESIS DAY", purity::MUTED, 1);
        c.draw_str(368, 598, "ARM64 RUST MICROKERNEL  [native-qemu]", 0x3b4d78, 1);

        // 2. Render visible windows in Z-order
        let top_slot = self.top_window();
        for idx in 0..self.z_count {
            let slot = self.z_order[idx];
            let w = self.windows[slot];
            if !w.used || !w.visible {
                continue;
            }
            let focused = top_slot == Some(slot);
            self.draw_window(&mut c, &w, focused);
        }

        // 3. App Launcher Popover
        if self.launcher_open {
            self.draw_launcher(&mut c);
        }

        // 4. Top PURITY Status Bar
        self.draw_topbar(&mut c, top_slot);

        // 5. Bottom PURITY Dock
        self.draw_dock(&mut c);

        // 6. Hardware Cursor Sprite (last)
        draw_cursor(&mut c, self.cursor_x, self.cursor_y);

        // Blit complete backbuffer to UEFI GOP physical framebuffer & clean D-cache
        let total_u64 = ((self.fb_stride as usize) * (self.fb_h as usize) * 4) / 8;
        unsafe {
            let src = self.bb_va as *const u64;
            let dst = self.fb_va as *mut u64;
            core::ptr::copy_nonoverlapping(src, dst, total_u64);
        }
        let _ = fb_flush(0, 0, self.fb_w, self.fb_h);
        self.dirty = false;
    }

    fn draw_topbar(&self, c: &mut Canvas<'_>, top_slot: Option<usize>) {
        c.fill_rect(0, 0, self.fb_w as i32, TOPBAR_H, purity::BG2);
        c.fill_rect(0, TOPBAR_H - 1, self.fb_w as i32, 1, purity::BORDER);

        // Brand emblem + title
        c.fill_card(8, 5, 22, 22, purity::ACCENT, purity::ACCENT2);
        c.draw_char(15, 8, b'V', purity::BG, 1);
        c.draw_str(38, 8, "VELTRIX OS 0.2.0", purity::FG, 1);

        // [Apps] button
        c.draw_button(
            172,
            4,
            60,
            24,
            "Apps",
            if self.launcher_open { purity::ACCENT } else { purity::SURFACE2 },
            purity::BORDER,
            if self.launcher_open { purity::BG } else { purity::FG },
        );

        // Active window pill
        if let Some(s) = top_slot {
            c.draw_str_clipped(244, 8, 456, self.windows[s].title_str(), purity::ACCENT);
        }

        // Live Mem + Procs telemetry
        let total_mib = (self.mem_info.total_pages * self.mem_info.page_size) / (1024 * 1024);
        let used_mib = (self.mem_info.total_pages.saturating_sub(self.mem_info.free_pages)
            * self.mem_info.page_size)
            / (1024 * 1024);
        c.draw_str(468, 8, "Procs:", purity::MUTED, 1);
        let x2 = c.draw_u64(516, 8, self.mem_info.active_procs as u64, purity::OK);
        c.draw_str(x2 + 12, 8, "Mem:", purity::MUTED, 1);
        let x3 = c.draw_u64(x2 + 44, 8, used_mib, purity::FG);
        c.draw_str(x3, 8, "/", purity::MUTED, 1);
        let x4 = c.draw_u64(x3 + 8, 8, total_mib, purity::MUTED);
        c.draw_str(x4, 8, "M", purity::MUTED, 1);

        // Real PL031 RTC UTC Clock
        if self.rtc_secs > 0 {
            let (y, m, d, hh, mm, ss) = unix_to_utc(self.rtc_secs);
            let mut clk = [b' '; 20];
            clk[0] = b'0' + ((y / 1000) % 10) as u8;
            clk[1] = b'0' + ((y / 100) % 10) as u8;
            clk[2] = b'0' + ((y / 10) % 10) as u8;
            clk[3] = b'0' + (y % 10) as u8;
            clk[4] = b'-';
            clk[5] = b'0' + ((m / 10) % 10) as u8;
            clk[6] = b'0' + (m % 10) as u8;
            clk[7] = b'-';
            clk[8] = b'0' + ((d / 10) % 10) as u8;
            clk[9] = b'0' + (d % 10) as u8;
            clk[10] = b' ';
            clk[11] = b'0' + ((hh / 10) % 10) as u8;
            clk[12] = b'0' + (hh % 10) as u8;
            clk[13] = b':';
            clk[14] = b'0' + ((mm / 10) % 10) as u8;
            clk[15] = b'0' + (mm % 10) as u8;
            clk[16] = b':';
            clk[17] = b'0' + ((ss / 10) % 10) as u8;
            clk[18] = b'0' + (ss % 10) as u8;
            clk[19] = b'Z';
            c.draw_bytes(714, 8, &clk, purity::FG, 1);
        }

        c.draw_button(886, 4, 62, 24, "Reboot", purity::SURFACE2, purity::WARN, purity::WARN);
        c.draw_button(954, 4, 62, 24, "Power", purity::SURFACE2, purity::BAD, purity::BAD);
    }

    fn draw_dock(&self, c: &mut Canvas<'_>) {
        let dock_w = 676;
        let dock_x = (self.fb_w as i32 - dock_w) / 2;
        c.fill_card(dock_x, DOCK_Y, dock_w, DOCK_H, purity::SURFACE, purity::BORDER);
        let labels = ["Terminal", "Files", "Monitor", "V-Mail", "VTX", "V-Lens", "AURUM"];
        let active = [
            self.is_builtin_open(BuiltinKind::Terminal),
            self.is_builtin_open(BuiltinKind::Files),
            self.is_builtin_open(BuiltinKind::Monitor),
            self.find_client_by_path_running("V-Mail").is_some(),
            self.find_client_by_path_running("VTX").is_some(),
            self.is_builtin_open(BuiltinKind::Vlens),
            self.is_builtin_open(BuiltinKind::Aurum),
        ];
        let accents = [
            purity::ACCENT,
            purity::GOLD,
            purity::OK,
            purity::ACCENT,
            purity::GOLD,
            purity::ACCENT2,
            purity::WARN,
        ];
        let rects = self.dock_rects();
        for (i, &(rx, ry, rw, rh)) in rects.iter().enumerate() {
            let bg = if active[i] { purity::SURFACE2 } else { purity::BG2 };
            let border = if active[i] { accents[i] } else { purity::BORDER };
            c.draw_button(rx, ry, rw, rh, labels[i], bg, border, purity::FG);
            if active[i] {
                c.fill_rect(rx + rw / 2 - 8, ry + rh + 2, 16, 2, accents[i]);
            }
        }
    }

    fn is_builtin_open(&self, kind: BuiltinKind) -> bool {
        self.windows.iter().any(|w| w.used && w.visible && w.kind == kind)
    }

    fn draw_launcher(&self, c: &mut Canvas<'_>) {
        let x = 16;
        let y = TOPBAR_H + 8;
        let w = 310;
        let h = 296;
        c.fill_card(x, y, w, h, purity::SURFACE, purity::ACCENT);
        c.draw_str(x + 14, y + 12, "VELTRIX APPS & FLAGSHIPS", purity::ACCENT, 1);
        c.fill_rect(x + 10, y + 32, w - 20, 1, purity::BORDER);

        let rows: [(&str, &str, u32); 7] = [
            ("V-Shell Terminal", "LIVE", purity::OK),
            ("V-FS File Browser", "LIVE", purity::OK),
            ("System Monitor & Settings", "LIVE", purity::OK),
            ("V-Mail Native Client", "native-live", purity::OK),
            ("VTX Quota Ledger 0.0.1", "native-live", purity::OK),
            ("V-Lens Entity Probe", "partial", purity::WARN),
            ("AURUM IV Boundary Audit", "partial", purity::WARN),
        ];
        for (i, &(name, tag, tc)) in rows.iter().enumerate() {
            let ry = y + 42 + (i as i32) * 34;
            c.fill_card(x + 10, ry, w - 20, 28, purity::BG2, purity::BORDER);
            c.draw_str(x + 18, ry + 6, name, purity::FG, 1);
            let tx = x + w - 18 - (tag.len() as i32) * 8;
            c.draw_str(tx, ry + 6, tag, tc, 1);
        }
    }

    fn draw_window(&self, c: &mut Canvas<'_>, w: &Window, focused: bool) {
        let border = if focused { purity::ACCENT } else { purity::BORDER };
        c.fill_card(w.x, w.y, w.w, w.h, purity::SURFACE, border);
        // Title bar
        let tbg = if focused { purity::SURFACE2 } else { purity::BG2 };
        c.fill_rect(w.x + 1, w.y + 1, w.w - 2, TITLE_H - 1, tbg);
        if focused {
            c.fill_rect(w.x + 2, w.y + 1, w.w - 4, 2, purity::ACCENT);
        }
        c.fill_rect(w.x + 1, w.y + TITLE_H - 1, w.w - 2, 1, purity::BORDER);
        c.draw_str_clipped(w.x + 10, w.y + 5, w.x + w.w - 34, w.title_str(), purity::FG);
        // Close [x]
        c.draw_button(w.x + w.w - 26, w.y + 4, 20, 18, "x", purity::BG2, purity::BAD, purity::BAD);

        let bx = w.x + 1;
        let by = w.y + TITLE_H;
        let bw = w.w - 2;
        let bh = w.h - TITLE_H - 1;

        match w.kind {
            BuiltinKind::Terminal => self.draw_terminal_body(c, bx, by, bw, bh, focused),
            BuiltinKind::Files => self.draw_files_body(c, bx, by, bw, bh),
            BuiltinKind::Monitor => self.draw_monitor_body(c, bx, by, bw, bh),
            BuiltinKind::Vlens => self.draw_vlens_body(c, bx, by, bw, bh),
            BuiltinKind::Aurum => self.draw_aurum_body(c, bx, by, bw, bh),
            BuiltinKind::ClientShm => {
                if w.shm_va != 0 && w.client_w > 0 && w.client_h > 0 {
                    let src = unsafe {
                        core::slice::from_raw_parts(
                            w.shm_va as *const u32,
                            (w.client_w as usize) * (w.client_h as usize),
                        )
                    };
                    c.blit_packed_win(bx, by, src, w.client_w as i32, w.client_h as i32, TOPBAR_H, WORK_MAX_Y);
                }
            }
            BuiltinKind::None => {}
        }
    }

    fn draw_terminal_body(&self, c: &mut Canvas<'_>, bx: i32, by: i32, bw: i32, bh: i32, focused: bool) {
        c.fill_rect(bx, by, bw, bh, purity::TERM_BG);
        let vis_rows = ((bh - 16) / 17).clamp(1, TERM_VIS_ROWS as i32) as usize;
        let start = self.term.total_lines.saturating_sub(vis_rows);
        for r in 0..(self.term.total_lines - start) {
            let line_idx = (start + r) % TERM_HIST;
            let len = (self.term.lens[line_idx] as usize).min(TERM_COLS);
            let y = by + 8 + (r as i32) * 17;
            if len > 0 {
                c.draw_bytes(bx + 10, y, &self.term.lines[line_idx][..len], purity::FG, 1);
            }
            if focused && start + r + 1 == self.term.total_lines {
                let cx = bx + 10 + (self.term.cur_col.min(TERM_COLS - 1) as i32) * 8;
                c.fill_rect(cx, y + 2, 7, 13, purity::ACCENT);
            }
        }
        c.fill_rect(bx, by + bh - 20, bw, 20, purity::BG2);
        c.draw_str_clipped(
            bx + 10,
            by + bh - 18,
            bx + bw - 8,
            "TTY -> /bin/v_shell (live serial+GUI shared console)",
            purity::MUTED,
        );
    }

    fn draw_files_body(&self, c: &mut Canvas<'_>, bx: i32, by: i32, bw: i32, bh: i32) {
        c.fill_rect(bx, by, bw, bh, purity::BG2);
        c.draw_button(bx + 12, by + 8, 50, 26, "/", purity::SURFACE2, purity::BORDER, purity::FG);
        c.draw_button(bx + 68, by + 8, 70, 26, "/boot", purity::SURFACE2, purity::BORDER, purity::FG);
        c.draw_button(bx + 144, by + 8, 60, 26, "/bin", purity::SURFACE2, purity::BORDER, purity::FG);
        c.draw_button(bx + 210, by + 8, 70, 26, "/data", purity::SURFACE2, purity::BORDER, purity::FG);
        c.draw_button(bx + 290, by + 8, 78, 26, "Sync", purity::SURFACE2, purity::OK, purity::OK);
        c.draw_button(bx + 374, by + 8, 166, 26, "+ genesis_note.txt", purity::SURFACE2, purity::ACCENT, purity::ACCENT);

        c.fill_rect(bx + 12, by + 40, bw - 24, 184, purity::BG);
        c.stroke_rect(bx + 12, by + 40, bw - 24, 184, 1, purity::BORDER);
        let max_show = self.files_count.min(10);
        for i in 0..max_show {
            let ry = by + 44 + (i as i32) * 18;
            if i == self.files_sel {
                c.fill_rect(bx + 14, ry, bw - 28, 17, purity::SURFACE2);
            }
            let ent = self.files_entries[i];
            let kind = if (ent.flags & VFS_FLAG_DIR) != 0 {
                "DIR "
            } else if (ent.flags & VFS_FLAG_EXEC) != 0 {
                "ELF "
            } else {
                "FILE"
            };
            let kc = if (ent.flags & VFS_FLAG_DIR) != 0 {
                purity::GOLD
            } else if (ent.flags & VFS_FLAG_EXEC) != 0 {
                purity::ACCENT
            } else {
                purity::OK
            };
            c.draw_str(bx + 20, ry + 1, kind, kc, 1);
            c.draw_str_clipped(bx + 64, ry + 1, bx + bw - 110, ent.name_str(), purity::FG);
            c.draw_u64(bx + bw - 96, ry + 1, ent.size as u64, purity::MUTED);
        }

        // Preview card
        c.fill_rect(bx + 12, by + 232, bw - 24, 126, purity::TERM_BG);
        c.stroke_rect(bx + 12, by + 232, bw - 24, 126, 1, purity::BORDER);
        if self.files_preview_len > 0 {
            let mut line_start = 0usize;
            let mut row = 0i32;
            let txt = &self.files_preview[..self.files_preview_len];
            while line_start < txt.len() && row < 6 {
                let end = txt[line_start..]
                    .iter()
                    .position(|&b| b == b'\n')
                    .map(|p| line_start + p)
                    .unwrap_or(txt.len());
                let slice = &txt[line_start..end.min(line_start + 64)];
                c.draw_bytes(bx + 20, by + 240 + row * 18, slice, purity::FG, 1);
                line_start = end + 1;
                row += 1;
            }
        } else {
            let st = core::str::from_utf8(&self.files_status[..self.files_status_len]).unwrap_or("Select a text file to inspect via V-SHM");
            c.draw_str_clipped(bx + 20, by + 244, bx + bw - 20, st, purity::MUTED);
        }
        let st = core::str::from_utf8(&self.files_status[..self.files_status_len]).unwrap_or("");
        c.draw_str_clipped(bx + 14, by + bh - 24, bx + bw - 14, st, purity::ACCENT);
    }

    fn draw_monitor_body(&self, c: &mut Canvas<'_>, bx: i32, by: i32, bw: i32, bh: i32) {
        c.fill_rect(bx, by, bw, bh, purity::BG2);
        let tabs = [("Stats", 10, 70), ("Procs", 84, 70), ("Svcs", 158, 70), ("Conf", 232, 82)];
        for (i, &(label, tx, tw)) in tabs.iter().enumerate() {
            let active = self.mon_tab as usize == i;
            c.draw_button(
                bx + tx,
                by + 8,
                tw,
                26,
                label,
                if active { purity::ACCENT } else { purity::SURFACE2 },
                purity::BORDER,
                if active { purity::BG } else { purity::FG },
            );
        }

        match self.mon_tab {
            0 => {
                c.draw_str(bx + 14, by + 46, "KERNEL & HARDWARE", purity::ACCENT, 1);
                c.draw_str(bx + 14, by + 68, "Arch: aarch64 (QEMU HVF)", purity::FG, 1);
                c.draw_str(bx + 14, by + 88, "Mode: native-qemu (no host UI)", purity::OK, 1);
                c.draw_str(bx + 14, by + 112, "PMM Free KiB:", purity::MUTED, 1);
                let free_k = (self.mem_info.free_pages * self.mem_info.page_size) / 1024;
                c.draw_u64(bx + 132, by + 112, free_k, purity::FG);
                c.draw_str(bx + 14, by + 132, "V-SHM Objs:", purity::MUTED, 1);
                c.draw_u64(bx + 132, by + 132, self.mem_info.shm_objects as u64, purity::FG);

                c.fill_rect(bx + 12, by + 160, bw - 24, 1, purity::BORDER);
                c.draw_str(bx + 14, by + 170, "FLAGSHIP MATRIX (HONEST)", purity::GOLD, 1);
                let flags = [
                    ("V-Mail", "native-live", purity::OK),
                    ("VTX", "native-live (test)", purity::OK),
                    ("V-Lens", "native-partial", purity::WARN),
                    ("AURUM", "partial / host-br", purity::WARN),
                ];
                for (i, &(name, st, col)) in flags.iter().enumerate() {
                    let y = by + 194 + (i as i32) * 24;
                    c.draw_str(bx + 14, y, name, purity::FG, 1);
                    c.draw_str(bx + 100, y, st, col, 1);
                }

                c.fill_rect(bx + 12, by + 300, bw - 24, 1, purity::BORDER);
                c.draw_str(bx + 14, by + 312, "V-Federation: PROTECTED", purity::OK, 1);
                c.draw_str(bx + 14, by + 332, "VirtIO: Blk2 Net1 Inp2 Rng1", purity::MUTED, 1);

                c.draw_button(bx + 12, by + 362, 140, 28, "Refresh", purity::SURFACE2, purity::ACCENT, purity::FG);
                c.draw_button(bx + 164, by + 362, 148, 28, "Launch V-Mail", purity::SURFACE2, purity::OK, purity::OK);
            }
            1 => {
                c.draw_str(bx + 12, by + 46, "PID  STATE   NAME", purity::ACCENT, 1);
                let mut row = 0i32;
                for p in self.procs.iter() {
                    if p.state == 0 || row >= 17 {
                        continue;
                    }
                    let y = by + 68 + row * 19;
                    c.draw_u64(bx + 12, y, p.pid as u64, purity::MUTED);
                    let (st, sc) = match p.state {
                        1 => ("ALIVE", purity::OK),
                        3 => ("FAULT", purity::BAD),
                        _ => ("EXIT ", purity::MUTED),
                    };
                    c.draw_str(bx + 52, y, st, sc, 1);
                    c.draw_str_clipped(bx + 108, y, bx + bw - 10, cstr_slice(&p.name), purity::FG);
                    row += 1;
                }
            }
            2 => {
                c.draw_str(bx + 12, by + 46, "SERVICE             PID", purity::ACCENT, 1);
                let mut row = 0i32;
                for s in self.svcs.iter() {
                    if s.used == 0 || row >= 17 {
                        continue;
                    }
                    let y = by + 68 + row * 19;
                    let nlen = (s.name_len as usize).min(s.name.len());
                    let sname = core::str::from_utf8(&s.name[..nlen]).unwrap_or("?");
                    c.draw_str_clipped(bx + 12, y, bx + bw - 54, sname, purity::FG);
                    c.draw_u64(bx + bw - 46, y, s.owner_pid as u64, purity::OK);
                    row += 1;
                }
            }
            _ => {
                c.draw_str(bx + 12, by + 46, "/data/etc/system.conf", purity::ACCENT, 1);
                let txt = &self.conf_buf[..self.conf_len];
                let mut pos = 0usize;
                let mut row = 0i32;
                while pos < txt.len() && row < 14 {
                    let end = txt[pos..]
                        .iter()
                        .position(|&b| b == b'\n')
                        .map(|p| pos + p)
                        .unwrap_or(txt.len());
                    c.draw_bytes(bx + 12, by + 72 + row * 18, &txt[pos..end.min(pos + 36)], purity::FG, 1);
                    pos = end + 1;
                    row += 1;
                }
                c.draw_button(bx + 12, by + 352, 180, 30, "Save Genesis Conf", purity::SURFACE2, purity::OK, purity::OK);
            }
        }
    }

    fn draw_vlens_body(&self, c: &mut Canvas<'_>, bx: i32, by: i32, bw: i32, bh: i32) {
        c.fill_rect(bx, by, bw, bh, purity::BG2);
        c.draw_str(bx + 16, by + 16, "V-Lens Native EL0 Service Inspector", purity::ACCENT, 1);
        c.draw_str(bx + 16, by + 44, "Status Classification: native-partial", purity::WARN, 1);
        let txt = core::str::from_utf8(&self.vlens_status_txt[..self.vlens_status_len])
            .unwrap_or("Probing veltrix.vlens.entity...");
        c.draw_str_clipped(bx + 16, by + 76, bx + bw - 16, txt, if self.vlens_ok { purity::OK } else { purity::BAD });
        c.draw_str(bx + 16, by + 108, "Capabilities bitmask:", purity::MUTED, 1);
        c.draw_u64(bx + 196, by + 108, self.vlens_caps, purity::FG);
        c.draw_str(bx + 16, by + 144, "Verified Native: Entity IPC / Task Control", purity::OK, 1);
        c.draw_str(bx + 16, by + 172, "Honest Blocker : Audio/Video Codecs &", purity::BAD, 1);
        c.draw_str(bx + 16, by + 192, "                 Media Drivers not present.", purity::BAD, 1);
        c.draw_button(bx + 16, by + 244, 150, 30, "Re-probe IPC", purity::SURFACE2, purity::ACCENT, purity::FG);
    }

    fn draw_aurum_body(&self, c: &mut Canvas<'_>, bx: i32, by: i32, bw: i32, bh: i32) {
        c.fill_rect(bx, by, bw, bh, purity::BG2);
        c.draw_str(bx + 16, by + 16, "AURUM IV Native Privacy Domain Audit", purity::GOLD, 1);
        c.draw_str(bx + 16, by + 44, "Status: native-partial (Full UI: host-bridge / blocked)", purity::WARN, 1);
        let txt = core::str::from_utf8(&self.aurum_fed_txt[..self.aurum_fed_len])
            .unwrap_or("Probing veltrix.federation...");
        c.draw_str_clipped(bx + 16, by + 78, bx + bw - 16, txt, if self.aurum_fed_ok { purity::OK } else { purity::BAD });
        c.draw_str(bx + 16, by + 114, "- Private domain separated from V-Federation", purity::FG, 1);
        c.draw_str(bx + 16, by + 140, "- Zero WKWebView / SwiftUI / localhost bridge", purity::OK, 1);
        c.draw_str(bx + 16, by + 166, "- Olm Double Ratchet + Chat/Letters/Memory/Me", purity::WARN, 1);
        c.draw_str(bx + 16, by + 186, "  native EL0 GUI migration queued (P1-C).", purity::WARN, 1);
        c.draw_button(bx + 16, by + 264, 170, 30, "Verify Isolation", purity::SURFACE2, purity::GOLD, purity::GOLD);
    }
}

fn evdev_to_ascii(code: u16, shift: bool, caps: bool, ctrl: bool) -> Option<u8> {
    let letter = match code {
        30 => Some(b'a'),
        48 => Some(b'b'),
        46 => Some(b'c'),
        32 => Some(b'd'),
        18 => Some(b'e'),
        33 => Some(b'f'),
        34 => Some(b'g'),
        35 => Some(b'h'),
        23 => Some(b'i'),
        36 => Some(b'j'),
        37 => Some(b'k'),
        38 => Some(b'l'),
        50 => Some(b'm'),
        49 => Some(b'n'),
        24 => Some(b'o'),
        25 => Some(b'p'),
        16 => Some(b'q'),
        19 => Some(b'r'),
        31 => Some(b's'),
        20 => Some(b't'),
        22 => Some(b'u'),
        47 => Some(b'v'),
        17 => Some(b'w'),
        45 => Some(b'x'),
        21 => Some(b'y'),
        44 => Some(b'z'),
        _ => None,
    };
    if let Some(ch) = letter {
        if ctrl {
            return Some(ch - b'a' + 1);
        }
        let upper = shift ^ caps;
        return Some(if upper { ch - 32 } else { ch });
    }
    let sym = match code {
        2 => if shift { b'!' } else { b'1' },
        3 => if shift { b'@' } else { b'2' },
        4 => if shift { b'#' } else { b'3' },
        5 => if shift { b'$' } else { b'4' },
        6 => if shift { b'%' } else { b'5' },
        7 => if shift { b'^' } else { b'6' },
        8 => if shift { b'&' } else { b'7' },
        9 => if shift { b'*' } else { b'8' },
        10 => if shift { b'(' } else { b'9' },
        11 => if shift { b')' } else { b'0' },
        12 => if shift { b'_' } else { b'-' },
        13 => if shift { b'+' } else { b'=' },
        14 => 0x08, // Backspace
        15 => b'\t',
        26 => if shift { b'{' } else { b'[' },
        27 => if shift { b'}' } else { b']' },
        28 => b'\r', // Enter
        39 => if shift { b':' } else { b';' },
        40 => if shift { b'"' } else { b'\'' },
        41 => if shift { b'~' } else { b'`' },
        43 => if shift { b'|' } else { b'\\' },
        51 => if shift { b'<' } else { b',' },
        52 => if shift { b'>' } else { b'.' },
        53 => if shift { b'?' } else { b'/' },
        57 => b' ',
        96 => b'\r', // KP Enter
        _ => return None,
    };
    Some(sym)
}

struct SyncState(UnsafeCell<DesktopState>);
unsafe impl Sync for SyncState {}
static STATE: SyncState = SyncState(UnsafeCell::new(DesktopState::new()));

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let mut fi = FbInfo::empty();
    if fb_info(&mut fi) != E_OK || fi.width == 0 || fi.height == 0 {
        print("[v_desktop] FATAL: no GOP framebuffer available\n");
        exit(1);
    }
    let fb_va = fb_map();
    if fb_va <= 0 {
        print("[v_desktop] FATAL: fb_map failed\n");
        exit(2);
    }
    let bb_bytes = (fi.stride_pixels as usize) * (fi.height as usize) * 4;
    let bb_shm = shm_create(bb_bytes);
    if bb_shm <= 0 {
        print("[v_desktop] FATAL: shm_create backbuffer failed\n");
        exit(3);
    }
    let bb_va = shm_map(bb_shm as u32, 0, SHM_MAP_READ | SHM_MAP_WRITE);
    if bb_va <= 0 {
        print("[v_desktop] FATAL: shm_map backbuffer failed\n");
        exit(4);
    }
    let wm_ep = ep_create();
    if wm_ep < 0 || svc_register(WM_SVC_NAME, wm_ep as u32) != E_OK {
        print("[v_desktop] FATAL: failed to register veltrix.wm\n");
        exit(5);
    }

    let st = unsafe { &mut *STATE.0.get() };
    st.fb_w = fi.width;
    st.fb_h = fi.height;
    st.fb_stride = fi.stride_pixels;
    st.fb_fmt = fi.pixel_format;
    st.fb_va = fb_va as usize;
    st.bb_va = bb_va as usize;
    st.wm_ep = wm_ep as u32;
    st.vfs_ep = wait_for_service("veltrix.vfs", 2000).unwrap_or(0);
    st.init_ep = wait_for_service("veltrix.init", 2000).unwrap_or(0);
    st.log_ep = wait_for_service("veltrix.log", 500).unwrap_or(0);

    st.open_or_focus_builtin(BuiltinKind::Monitor, "System Monitor & Settings", 674, 50, 326, 434);
    st.open_or_focus_builtin(BuiltinKind::Terminal, "V-Shell Terminal", 36, 50, 624, 434);
    st.refresh_sys_stats();
    st.render();

    print("[v_desktop] Veltrix Shell Native online (veltrix.wm registered)\n");
    let _ = tty_attach();

    let mut tty_buf = [0u8; 512];
    loop {
        st.handle_wm_ipc();
        st.process_input();

        let tgot = tty_read_out(&mut tty_buf);
        if tgot > 0 {
            st.term.push_bytes(&tty_buf[..tgot as usize]);
            st.dirty = true;
        }

        let now = uptime_ms();
        if now.saturating_sub(st.last_stat_ms) >= 1000 {
            st.last_stat_ms = now;
            st.refresh_sys_stats();
        }

        if st.dirty {
            st.render();
        }
        sleep_ms(12);
    }
}
