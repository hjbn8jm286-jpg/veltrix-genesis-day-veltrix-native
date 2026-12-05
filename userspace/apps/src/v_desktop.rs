#![no_std]
#![no_main]

//! Veltrix Shell Native (`v_desktop`) — Horizon 0.3.0
//! Self-developed EL0 Rust ARM64 Native Graphical Compositor & Desktop Environment.
//! - Resolution-adaptive layout (`1280x800`, `1024x768`, `1280x720`, `800x600`) over UEFI GOP + V-SHM double-buffering.
//! - Shared RO `VFN1` anti-aliased Latin + CJK font engine, Dark/Light ThemeTokens, Pinyin IME.
//! - Full window management: move, corner/edge resize, minimize, maximize/restore, Z-order focus,
//!   `Alt+Tab` App Switcher, `Alt+F4`, `Ctrl+Alt+T`, `Ctrl+Space` IME toggle, wheel events.
//! - System-wide Clipboard, Notification Center + Toast banners, Context Menus, ANR Watchdog + Force Quit,
//!   Compositor Screen Capture (`WM_OP_SCREEN_CAPTURE`), and unified Settings app.

use core::cell::UnsafeCell;
use libveltrix::font::{draw_text_utf8, draw_u64_utf8, measure_text_utf8, MappedFont, VfnFont};
use libveltrix::gfx::{draw_cursor, Canvas};
use libveltrix::ime::{ImeKeyResult, PinyinIme};
use libveltrix::sdk::vmedia;
use libveltrix::ui::{
    draw_badge, draw_button, draw_button_icon, draw_ime_popup, draw_progress, draw_scrollbar,
    draw_tab_bar, draw_toggle, ContextMenu, Rect, ScrollState, ThemeTokens, UiIcon,
};
use libveltrix::*;

fn accepts_window_buffer(cap: u32, w: u32, h: u32) -> bool {
    let mut info = ShmInfo::empty();
    shm_info(cap, &mut info) == E_OK
        && (info.rights & RIGHT_SHM_READ) != 0
        && window_buffer::fits_mapping(w, h, info.size_bytes)
}

const TOPBAR_H: i32 = 34;
const DOCK_H: i32 = 52;
const TITLE_H: i32 = 28;
const MAX_WINDOWS: usize = 12;
const EVT_CAP: usize = 48;
const TERM_COLS: usize = 88;
const TERM_HIST: usize = 128;
const MAX_NOTIFS: usize = 8;

#[derive(Clone, Copy, PartialEq, Eq)]
enum BuiltinKind {
    None,
    Terminal,
    Files,
    Monitor,
    Settings,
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
    minimized: bool,
    maximized: bool,
    id: u32,
    kind: BuiltinKind,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    saved_x: i32,
    saved_y: i32,
    saved_w: i32,
    saved_h: i32,
    title: [u8; 36],
    title_len: usize,
    owner_pid: u32,
    shm_cap: u32,
    shm_va: usize,
    client_w: u32,
    client_h: u32,
    last_hb_ms: u64,
    last_input_ms: u64,
    anr_flagged: bool,
    evts: [WmQueuedEvt; EVT_CAP],
    evt_head: usize,
    evt_tail: usize,
}

impl Window {
    const fn empty() -> Self {
        Self {
            used: false,
            visible: false,
            minimized: false,
            maximized: false,
            id: 0,
            kind: BuiltinKind::None,
            x: 60,
            y: 60,
            w: 480,
            h: 340,
            saved_x: 60,
            saved_y: 60,
            saved_w: 480,
            saved_h: 340,
            title: [0; 36],
            title_len: 0,
            owner_pid: 0,
            shm_cap: 0,
            shm_va: 0,
            client_w: 0,
            client_h: 0,
            last_hb_ms: 0,
            last_input_ms: 0,
            anr_flagged: false,
            evts: [WmQueuedEvt::empty(); EVT_CAP],
            evt_head: 0,
            evt_tail: 0,
        }
    }

    fn set_title(&mut self, s: &str) {
        let b = s.as_bytes();
        let n = b.len().min(36);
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
    scroll_back: usize,
}

impl TermBuffer {
    const fn new() -> Self {
        Self {
            lines: [[b' '; TERM_COLS]; TERM_HIST],
            lens: [0; TERM_HIST],
            total_lines: 1,
            cur_col: 0,
            esc_state: 0,
            scroll_back: 0,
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
        self.scroll_back = 0;
    }

    fn clear(&mut self) {
        self.lines = [[b' '; TERM_COLS]; TERM_HIST];
        self.lens = [0; TERM_HIST];
        self.total_lines = 1;
        self.cur_col = 0;
        self.scroll_back = 0;
    }

    fn push_bytes(&mut self, data: &[u8]) {
        for &b in data {
            if self.esc_state == 1 {
                self.esc_state = if b == b'[' { 2 } else { 0 };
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
                0x1b => self.esc_state = 1,
                b'\r' => self.cur_col = 0,
                b'\n' => self.newline(),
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
                0x20..=0xff => {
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

#[derive(Clone, Copy)]
struct Notification {
    used: bool,
    level: u32,
    ts_ms: u64,
    title: [u8; 24],
    title_len: usize,
    body: [u8; 48],
    body_len: usize,
}

impl Notification {
    const fn empty() -> Self {
        Self {
            used: false,
            level: 0,
            ts_ms: 0,
            title: [0; 24],
            title_len: 0,
            body: [0; 48],
            body_len: 0,
        }
    }
    fn title_str(&self) -> &str {
        core::str::from_utf8(&self.title[..self.title_len]).unwrap_or("")
    }
    fn body_str(&self) -> &str {
        core::str::from_utf8(&self.body[..self.body_len]).unwrap_or("")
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

    theme: ThemeTokens,
    font: MappedFont,
    ime: PinyinIme,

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
    resize_win_idx: Option<usize>,
    resize_start_x: i32,
    resize_start_y: i32,
    resize_orig_w: i32,
    resize_orig_h: i32,
    last_resize_evt_ms: u64,

    launcher_open: bool,
    notif_open: bool,
    alt_tab_active: bool,
    alt_tab_idx: usize,
    ctx_menu: ContextMenu,
    ctx_target: u8, // 0=desktop, 1=term, 2=files

    shift_down: bool,
    ctrl_down: bool,
    alt_down: bool,
    super_down: bool,
    caps_lock: bool,

    clipboard: [u8; 4096],
    clipboard_len: usize,

    notifs: [Notification; MAX_NOTIFS],
    notif_unread: u32,
    toast_until_ms: u64,

    term: TermBuffer,

    files_dir: [u8; 32],
    files_dir_len: usize,
    files_entries: [FileEntry; 32],
    files_count: usize,
    files_scroll: ScrollState,
    files_preview: [u8; 512],
    files_preview_len: usize,
    files_status: [u8; 56],
    files_status_len: usize,

    mon_tab: usize,
    set_tab: usize,
    mem_info: MemInfo,
    heap_info: HeapInfo,
    kstats: KernelStatsInfo,
    procs: [ProcInfo; 64],
    svcs: [SvcInfo; 48],
    conf_buf: [u8; 512],
    conf_len: usize,
    rtc_secs: u64,
    last_stat_ms: u64,
    audio_status: [u8; 48],
    audio_status_len: usize,

    dirty: bool,
}

impl DesktopState {
    const fn new() -> Self {
        Self {
            fb_w: 1280,
            fb_h: 800,
            fb_stride: 1280,
            fb_fmt: FB_FMT_BGRX8888,
            fb_va: 0,
            bb_va: 0,
            wm_ep: 0,
            vfs_ep: 0,
            init_ep: 0,
            log_ep: 0,
            theme: ThemeTokens::dark(),
            font: MappedFont::empty(),
            ime: PinyinIme::new(),
            windows: [Window::empty(); MAX_WINDOWS],
            z_order: [0; MAX_WINDOWS],
            z_count: 0,
            next_win_id: 1,
            cursor_x: 640,
            cursor_y: 400,
            left_down: false,
            drag_win_idx: None,
            drag_off_x: 0,
            drag_off_y: 0,
            resize_win_idx: None,
            resize_start_x: 0,
            resize_start_y: 0,
            resize_orig_w: 0,
            resize_orig_h: 0,
            last_resize_evt_ms: 0,
            launcher_open: false,
            notif_open: false,
            alt_tab_active: false,
            alt_tab_idx: 0,
            ctx_menu: ContextMenu::new(),
            ctx_target: 0,
            shift_down: false,
            ctrl_down: false,
            alt_down: false,
            super_down: false,
            caps_lock: false,
            clipboard: [0; 4096],
            clipboard_len: 0,
            notifs: [Notification::empty(); MAX_NOTIFS],
            notif_unread: 0,
            toast_until_ms: 0,
            term: TermBuffer::new(),
            files_dir: [0; 32],
            files_dir_len: 0,
            files_entries: [FileEntry::empty(); 32],
            files_count: 0,
            files_scroll: ScrollState::new(),
            files_preview: [0; 512],
            files_preview_len: 0,
            files_status: [0; 56],
            files_status_len: 0,
            mon_tab: 0,
            set_tab: 0,
            mem_info: MemInfo::empty(),
            heap_info: HeapInfo::empty(),
            kstats: KernelStatsInfo::empty(),
            procs: [ProcInfo::empty(); 64],
            svcs: [SvcInfo::empty(); 48],
            conf_buf: [0; 512],
            conf_len: 0,
            rtc_secs: 0,
            last_stat_ms: 0,
            audio_status: [0; 48],
            audio_status_len: 0,
            dirty: true,
        }
    }

    #[inline]
    fn dock_y(&self) -> i32 {
        (self.fb_h as i32) - DOCK_H - 6
    }

    #[inline]
    fn work_max_y(&self) -> i32 {
        self.dock_y() - 6
    }

    fn vfn(&self) -> Option<VfnFont<'_>> {
        self.font.as_font()
    }

    fn push_notif(&mut self, level: u32, title: &str, body: &str) {
        for i in (1..MAX_NOTIFS).rev() {
            self.notifs[i] = self.notifs[i - 1];
        }
        let mut n = Notification::empty();
        n.used = true;
        n.level = level;
        n.ts_ms = uptime_ms();
        let tb = title.as_bytes();
        n.title_len = tb.len().min(24);
        n.title[..n.title_len].copy_from_slice(&tb[..n.title_len]);
        let bb = body.as_bytes();
        n.body_len = bb.len().min(48);
        n.body[..n.body_len].copy_from_slice(&bb[..n.body_len]);
        self.notifs[0] = n;
        self.notif_unread = self.notif_unread.saturating_add(1).min(99);
        self.toast_until_ms = n.ts_ms + 3800;
        self.dirty = true;
    }

    fn focus_window(&mut self, slot: usize) {
        if !self.windows[slot].used {
            return;
        }
        let prev_top = self.top_window();
        self.windows[slot].visible = true;
        self.windows[slot].minimized = false;
        if let Some(pos) = self.z_order[..self.z_count].iter().position(|&i| i == slot) {
            for i in pos..self.z_count - 1 {
                self.z_order[i] = self.z_order[i + 1];
            }
            self.z_order[self.z_count - 1] = slot;
        }
        if prev_top != Some(slot) {
            if let Some(old) = prev_top {
                if self.windows[old].used && self.windows[old].kind == BuiltinKind::ClientShm {
                    self.windows[old].push_evt(WmQueuedEvt { kind: WM_EVT_FOCUS, a: 0, b: 0, c: 0, d: 0 });
                }
            }
            if self.windows[slot].kind == BuiltinKind::ClientShm {
                self.windows[slot].push_evt(WmQueuedEvt { kind: WM_EVT_FOCUS, a: 1, b: 0, c: 0, d: 0 });
            }
        }
        self.dirty = true;
    }

    fn toggle_minimize(&mut self, slot: usize) {
        if !self.windows[slot].used {
            return;
        }
        if self.windows[slot].minimized {
            self.focus_window(slot);
        } else {
            self.windows[slot].minimized = true;
            if self.windows[slot].kind == BuiltinKind::ClientShm {
                self.windows[slot].push_evt(WmQueuedEvt { kind: WM_EVT_FOCUS, a: 0, b: 0, c: 0, d: 0 });
            }
            self.dirty = true;
        }
    }

    fn toggle_maximize(&mut self, slot: usize) {
        if !self.windows[slot].used {
            return;
        }
        let work_h = (self.work_max_y() - TOPBAR_H).max(200);
        if self.windows[slot].maximized {
            self.windows[slot].x = self.windows[slot].saved_x;
            self.windows[slot].y = self.windows[slot].saved_y;
            self.windows[slot].w = self.windows[slot].saved_w;
            self.windows[slot].h = self.windows[slot].saved_h;
            self.windows[slot].maximized = false;
        } else {
            self.windows[slot].saved_x = self.windows[slot].x;
            self.windows[slot].saved_y = self.windows[slot].y;
            self.windows[slot].saved_w = self.windows[slot].w;
            self.windows[slot].saved_h = self.windows[slot].h;
            self.windows[slot].x = 4;
            self.windows[slot].y = TOPBAR_H + 2;
            self.windows[slot].w = (self.fb_w as i32 - 8).max(320);
            self.windows[slot].h = (work_h - 4).max(200);
            self.windows[slot].maximized = true;
        }
        if self.windows[slot].kind == BuiltinKind::ClientShm {
            let cw = (self.windows[slot].w - 2).max(220);
            let ch = (self.windows[slot].h - TITLE_H - 2).max(160);
            self.windows[slot].push_evt(WmQueuedEvt {
                kind: WM_EVT_RESIZE,
                a: cw,
                b: ch,
                c: 0,
                d: 0,
            });
        }
        self.dirty = true;
    }

    fn open_or_focus_builtin(&mut self, kind: BuiltinKind, title: &str, x: i32, y: i32, w: i32, h: i32) {
        for i in 0..MAX_WINDOWS {
            if self.windows[i].used && self.windows[i].kind == kind {
                self.windows[i].visible = true;
                self.windows[i].minimized = false;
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
                let max_w = (self.fb_w as i32 - 16).max(280);
                let max_h = (self.work_max_y() - TOPBAR_H - 12).max(200);
                win.w = w.min(max_w);
                win.h = h.min(max_h);
                win.x = x.clamp(4, (self.fb_w as i32 - win.w - 4).max(4));
                win.y = y.clamp(TOPBAR_H + 4, (self.work_max_y() - win.h - 4).max(TOPBAR_H + 4));
                win.set_title(title);
                self.windows[i] = win;
                self.z_order[self.z_count] = i;
                self.z_count += 1;
                self.focus_window(i);
                return;
            }
        }
    }

    fn find_client_by_title(&self, hint: &str) -> Option<usize> {
        for i in 0..MAX_WINDOWS {
            if self.windows[i].used && self.windows[i].kind == BuiltinKind::ClientShm {
                if self.windows[i].title_str().contains(hint) {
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

    fn force_quit_slot(&mut self, slot: usize) {
        if !self.windows[slot].used || self.windows[slot].kind != BuiltinKind::ClientShm {
            return;
        }
        let pid = self.windows[slot].owner_pid;
        if self.init_ep != 0 && pid > 2 {
            let mut req = IpcMsg::empty();
            req.tag = INIT_OP_KILL_PID;
            req.data[0..4].copy_from_slice(&pid.to_le_bytes());
            req.len = 4;
            let mut rep = IpcMsg::empty();
            let _ = ipc_call(self.init_ep, &req, &mut rep);
        }
        self.destroy_window_slot(slot);
        self.push_notif(2, "App Terminated", "Force-quit unresponsive window");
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
        if self.resize_win_idx == Some(slot) {
            self.resize_win_idx = None;
        }
        self.dirty = true;
    }

    fn toggle_theme(&mut self) {
        self.theme = ThemeTokens::from_dark(!self.theme.dark);
        let dark_u32 = self.theme.dark as i32;
        for i in 0..MAX_WINDOWS {
            if self.windows[i].used && self.windows[i].kind == BuiltinKind::ClientShm {
                self.windows[i].push_evt(WmQueuedEvt {
                    kind: WM_EVT_THEME_CHANGED,
                    a: dark_u32,
                    b: 0,
                    c: 0,
                    d: 0,
                });
            }
        }
        self.dirty = true;
    }

    fn set_files_status(&mut self, s: &str) {
        let b = s.as_bytes();
        let n = b.len().min(56);
        self.files_status[..n].copy_from_slice(&b[..n]);
        self.files_status_len = n;
    }

    fn load_files_dir(&mut self, dir: &str) {
        let db = dir.as_bytes();
        let dl = db.len().min(32);
        self.files_dir[..dl].copy_from_slice(&db[..dl]);
        self.files_dir_len = dl;
        self.files_count = 0;
        self.files_scroll = ScrollState::new();
        self.files_preview_len = 0;
        if self.vfs_ep == 0 {
            return;
        }
        let mut idx = 0u32;
        let mut nbuf = [0u8; 40];
        while self.files_count < 32 {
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

    fn selected_file_path(&self, out: &mut [u8; 72]) -> usize {
        if self.files_scroll.selected >= self.files_count {
            return 0;
        }
        let ent = self.files_entries[self.files_scroll.selected];
        let mut plen = 0usize;
        let dl = self.files_dir_len.min(32);
        out[..dl].copy_from_slice(&self.files_dir[..dl]);
        plen += dl;
        if plen > 0 && out[plen - 1] != b'/' && plen < 71 {
            out[plen] = b'/';
            plen += 1;
        }
        let nl = ent.name_len.min(72 - plen);
        out[plen..plen + nl].copy_from_slice(&ent.name[..nl]);
        plen + nl
    }

    fn preview_selected_file(&mut self) {
        self.files_preview_len = 0;
        if self.vfs_ep == 0 || self.files_scroll.selected >= self.files_count {
            return;
        }
        let ent = self.files_entries[self.files_scroll.selected];
        if (ent.flags & VFS_FLAG_DIR) != 0 {
            self.set_files_status("Directory selected");
            return;
        }
        if (ent.flags & VFS_FLAG_EXEC) != 0 {
            self.set_files_status("ARM64 ELF64 binary (VFS0)");
            return;
        }
        let mut path = [0u8; 72];
        let plen = self.selected_file_path(&mut path);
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
        self.set_files_status("File loaded via V-SHM zero-copy");
    }

    fn refresh_sys_stats(&mut self) {
        let now = uptime_ms();
        self.rtc_secs = rtc_read();
        let _ = sysinfo_mem(&mut self.mem_info);
        let _ = sysinfo_heap(&mut self.heap_info);
        let _ = sysinfo_kernel_stats(&mut self.kstats);
        for s in 0..64usize {
            if sysinfo_proc(s, &mut self.procs[s]) != E_OK {
                self.procs[s] = ProcInfo::empty();
            }
        }
        for s in 0..48usize {
            if sysinfo_service(s, &mut self.svcs[s]) != E_OK {
                self.svcs[s] = SvcInfo::empty();
            }
        }
        // Reap dead external client windows + check ANR (> 5000ms after input with no heartbeat/poll)
        for i in 0..MAX_WINDOWS {
            if self.windows[i].used && self.windows[i].kind == BuiltinKind::ClientShm {
                let opid = self.windows[i].owner_pid;
                let alive = self.procs.iter().any(|p| p.pid == opid && p.state == 1);
                if !alive {
                    self.destroy_window_slot(i);
                    continue;
                }
                if self.windows[i].last_input_ms > self.windows[i].last_hb_ms
                    && now.saturating_sub(self.windows[i].last_hb_ms) > 5000
                {
                    if !self.windows[i].anr_flagged {
                        self.windows[i].anr_flagged = true;
                        self.push_notif(2, "Window ANR", "Client not responding");
                    }
                }
            }
        }
        if (self.mon_tab == 3 || self.set_tab == 2) && self.vfs_ep != 0 {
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

    fn launch_app(&mut self, path: &str) {
        if self.init_ep == 0 {
            return;
        }
        let hint = match path {
            "/bin/u_vmail_gui" => Some("V-Mail"),
            "/bin/u_vtx_gui" => Some("VTX"),
            "/bin/u_aurum_gui" => Some("AURUM"),
            "/bin/u_vlens_gui" => Some("V-Lens"),
            "/bin/u_pkg_gui" => Some("App Manager"),
            "/bin/u_installer" => Some("Installer"),
            _ => None,
        };
        if let Some(h) = hint {
            if let Some(slot) = self.find_client_by_title(h) {
                self.focus_window(slot);
                return;
            }
        }
        let mut req = IpcMsg::from_bytes(INIT_OP_SPAWN_ELF, path.as_bytes());
        req.tag = INIT_OP_SPAWN_ELF;
        let mut rep = IpcMsg::empty();
        let rc = ipc_call(self.init_ep, &req, &mut rep);
        if rc != E_OK || rep.tag != 0 {
            self.push_notif(1, "Launch Status", "App binary not yet installed");
        }
        self.dirty = true;
    }

    fn handle_wm_ipc(&mut self) {
        let now = uptime_ms();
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
                        let tlen = (u32::from_le_bytes([req.data[12], req.data[13], req.data[14], req.data[15]]) as usize).min(36);
                        if cw < 120 || cw > 1260 || ch < 100 || ch > 760 || (req.len as usize) < 16 + tlen || !accepts_window_buffer(cap_in, cw, ch) {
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
                                let offset = ((win.id as i32) % 5) * 26;
                                win.x = (120 + offset).clamp(6, (self.fb_w as i32 - win.w - 8).max(6));
                                win.y = (46 + offset).clamp(TOPBAR_H + 4, (self.work_max_y() - win.h - 6).max(TOPBAR_H + 4));
                                win.title[..tlen].copy_from_slice(&req.data[16..16 + tlen]);
                                win.title_len = tlen;
                                win.owner_pid = req.sender_pid;
                                win.shm_cap = cap_in;
                                win.shm_va = va as usize;
                                win.client_w = cw;
                                win.client_h = ch;
                                win.last_hb_ms = now;
                                win.last_input_ms = now;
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
                WM_OP_SET_WIN_SHM => {
                    let cap_in = req.cap;
                    if cap_in == CAP_NONE || req.len < 12 {
                        if cap_in != CAP_NONE {
                            let _ = cap_close(cap_in);
                        }
                        rep.tag = E_INVAL as u64;
                    } else {
                        let wid = u32::from_le_bytes([req.data[0], req.data[1], req.data[2], req.data[3]]);
                        let cw = u32::from_le_bytes([req.data[4], req.data[5], req.data[6], req.data[7]]);
                        let ch = u32::from_le_bytes([req.data[8], req.data[9], req.data[10], req.data[11]]);
                        if cw < 120 || cw > 1260 || ch < 100 || ch > 760 || !accepts_window_buffer(cap_in, cw, ch) {
                            let _ = cap_close(cap_in);
                            rep.tag = E_INVAL as u64;
                        } else if let Some(slot) = self.find_owned_win(wid, req.sender_pid) {
                            let va = shm_map(cap_in, 0, SHM_MAP_READ);
                            if va <= 0 {
                                let _ = cap_close(cap_in);
                                rep.tag = E_FAULT as u64;
                            } else {
                                if self.windows[slot].shm_va != 0 {
                                    let _ = shm_unmap(self.windows[slot].shm_va);
                                }
                                if self.windows[slot].shm_cap != 0 {
                                    let _ = cap_close(self.windows[slot].shm_cap);
                                }
                                self.windows[slot].shm_cap = cap_in;
                                self.windows[slot].shm_va = va as usize;
                                self.windows[slot].client_w = cw;
                                self.windows[slot].client_h = ch;
                                self.windows[slot].w = (cw as i32) + 2;
                                self.windows[slot].h = (ch as i32) + TITLE_H + 2;
                                self.windows[slot].last_hb_ms = now;
                                self.windows[slot].anr_flagged = false;
                                self.dirty = true;
                                rep.tag = 0;
                            }
                        } else {
                            let _ = cap_close(cap_in);
                            rep.tag = E_NOTFOUND as u64;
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
                        if let Some(slot) = self.find_owned_win(wid, req.sender_pid) {
                            self.windows[slot].last_hb_ms = now;
                            self.windows[slot].anr_flagged = false;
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
                        if let Some(slot) = self.find_owned_win(wid, req.sender_pid) {
                            self.windows[slot].last_hb_ms = now;
                            self.windows[slot].anr_flagged = false;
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
                        if let Some(slot) = self.find_owned_win(wid, req.sender_pid) {
                            self.destroy_window_slot(slot);
                            rep.tag = 0;
                        } else {
                            rep.tag = E_NOTFOUND as u64;
                        }
                    }
                }
                WM_OP_LAUNCH_APP => {
                    if req.cap != CAP_NONE {
                        let _ = cap_close(req.cap);
                    }
                    if let Ok(path) = core::str::from_utf8(req.as_bytes()) {
                        self.launch_app(path);
                        rep.tag = 0;
                    } else {
                        rep.tag = E_INVAL as u64;
                    }
                }
                WM_OP_HEARTBEAT => {
                    if req.cap != CAP_NONE {
                        let _ = cap_close(req.cap);
                    }
                    if req.len >= 4 {
                        let wid = u32::from_le_bytes([req.data[0], req.data[1], req.data[2], req.data[3]]);
                        if let Some(slot) = self.find_owned_win(wid, req.sender_pid) {
                            self.windows[slot].last_hb_ms = now;
                            self.windows[slot].anr_flagged = false;
                            rep.tag = 0;
                        } else {
                            rep.tag = E_NOTFOUND as u64;
                        }
                    } else {
                        rep.tag = E_INVAL as u64;
                    }
                }
                WM_OP_NOTIFY => {
                    if req.cap != CAP_NONE {
                        let _ = cap_close(req.cap);
                    }
                    if req.len >= 12 {
                        let lvl = u32::from_le_bytes([req.data[0], req.data[1], req.data[2], req.data[3]]);
                        let tl = (u32::from_le_bytes([req.data[4], req.data[5], req.data[6], req.data[7]]) as usize).min(16);
                        let bl = (u32::from_le_bytes([req.data[8], req.data[9], req.data[10], req.data[11]]) as usize).min(20);
                        if 12 + tl + bl <= req.len as usize {
                            let t = core::str::from_utf8(&req.data[12..12 + tl]).unwrap_or("Notice");
                            let b = core::str::from_utf8(&req.data[12 + tl..12 + tl + bl]).unwrap_or("");
                            self.push_notif(lvl, t, b);
                            rep.tag = 0;
                        } else {
                            rep.tag = E_INVAL as u64;
                        }
                    } else {
                        rep.tag = E_INVAL as u64;
                    }
                }
                WM_OP_CLIPBOARD_SET => {
                    if req.len < 4 {
                        if req.cap != CAP_NONE {
                            let _ = cap_close(req.cap);
                        }
                        rep.tag = E_INVAL as u64;
                    } else {
                        let n = (u32::from_le_bytes([req.data[0], req.data[1], req.data[2], req.data[3]]) as usize).min(4096);
                        if req.cap != CAP_NONE {
                            let va = shm_map(req.cap, 0, SHM_MAP_READ);
                            if va > 0 {
                                unsafe {
                                    core::ptr::copy_nonoverlapping(va as usize as *const u8, self.clipboard.as_mut_ptr(), n);
                                }
                                let _ = shm_unmap(va as usize);
                                self.clipboard_len = n;
                                rep.tag = 0;
                            } else {
                                rep.tag = E_FAULT as u64;
                            }
                            let _ = cap_close(req.cap);
                        } else {
                            let take = n.min(44).min((req.len as usize).saturating_sub(4));
                            self.clipboard[..take].copy_from_slice(&req.data[4..4 + take]);
                            self.clipboard_len = take;
                            rep.tag = 0;
                        }
                    }
                }
                WM_OP_CLIPBOARD_GET => {
                    if req.len < 4 {
                        if req.cap != CAP_NONE {
                            let _ = cap_close(req.cap);
                        }
                        rep.tag = E_INVAL as u64;
                    } else {
                        let max_n = u32::from_le_bytes([req.data[0], req.data[1], req.data[2], req.data[3]]) as usize;
                        let n = self.clipboard_len.min(max_n);
                        if req.cap != CAP_NONE {
                            let va = shm_map(req.cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
                            if va > 0 {
                                unsafe {
                                    core::ptr::copy_nonoverlapping(self.clipboard.as_ptr(), va as usize as *mut u8, n.min(4096));
                                }
                                let _ = shm_unmap(va as usize);
                                rep.tag = 0;
                                rep.data[0..4].copy_from_slice(&(n as u32).to_le_bytes());
                                rep.len = 4;
                            } else {
                                rep.tag = E_FAULT as u64;
                            }
                            let _ = cap_close(req.cap);
                        } else {
                            let copy = n.min(44);
                            rep.tag = 0;
                            rep.data[0..4].copy_from_slice(&(copy as u32).to_le_bytes());
                            rep.data[4..4 + copy].copy_from_slice(&self.clipboard[..copy]);
                            rep.len = (4 + copy) as u32;
                        }
                    }
                }
                WM_OP_GET_THEME => {
                    if req.cap != CAP_NONE {
                        let _ = cap_close(req.cap);
                    }
                    rep.tag = 0;
                    rep.data[0..4].copy_from_slice(&(self.theme.dark as u32).to_le_bytes());
                    rep.data[4..8].copy_from_slice(&self.fb_w.to_le_bytes());
                    rep.data[8..12].copy_from_slice(&self.fb_h.to_le_bytes());
                    rep.len = 12;
                }
                WM_OP_SET_THEME => {
                    if req.cap != CAP_NONE {
                        let _ = cap_close(req.cap);
                    }
                    if req.len >= 4 {
                        let dark = u32::from_le_bytes([req.data[0], req.data[1], req.data[2], req.data[3]]) != 0;
                        if dark != self.theme.dark {
                            self.toggle_theme();
                        }
                        rep.tag = 0;
                    } else {
                        rep.tag = E_INVAL as u64;
                    }
                }
                WM_OP_GET_FONT_SHM => {
                    if req.cap != CAP_NONE {
                        let _ = cap_close(req.cap);
                    }
                    if self.font.shm_cap != 0 && self.font.size > 0 {
                        let ro = cap_derive(self.font.shm_cap, RIGHT_SHM_READ | RIGHT_GRANT);
                        if ro > 0 {
                            rep.tag = 0;
                            rep.cap = ro as u32;
                            rep.data[0..4].copy_from_slice(&(self.font.size as u32).to_le_bytes());
                            rep.len = 4;
                        } else {
                            rep.tag = E_PERM as u64;
                        }
                    } else {
                        rep.tag = E_NOTFOUND as u64;
                    }
                }
                WM_OP_SCREEN_CAPTURE => {
                    let cap_in = req.cap;
                    if cap_in == CAP_NONE || req.len < 8 {
                        if cap_in != CAP_NONE {
                            let _ = cap_close(cap_in);
                        }
                        rep.tag = E_INVAL as u64;
                    } else if libveltrix::sdk::vid::service_owner(MEDIA_SVC_NAME.as_bytes()) != Some(req.sender_pid) {
                        let _ = cap_close(cap_in);
                        rep.tag = E_PERM as u64;
                    } else {
                        let rw = u32::from_le_bytes([req.data[0], req.data[1], req.data[2], req.data[3]]).clamp(64, 640);
                        let rh = u32::from_le_bytes([req.data[4], req.data[5], req.data[6], req.data[7]]).clamp(48, 400);
                        let va = libveltrix::sdk::vpermission::map_buffer(cap_in, (rw * rh * 2) as usize, SHM_MAP_READ | SHM_MAP_WRITE);
                        if va <= 0 {
                            rep.tag = E_FAULT as u64;
                        } else {
                            let bb = unsafe {
                                core::slice::from_raw_parts(
                                    self.bb_va as *const u32,
                                    (self.fb_stride as usize) * (self.fb_h as usize),
                                )
                            };
                            let dst = unsafe {
                                core::slice::from_raw_parts_mut(va as usize as *mut u16, (rw as usize) * (rh as usize))
                            };
                            for y in 0..rh {
                                let sy = (y * self.fb_h) / rh;
                                for x in 0..rw {
                                    let sx = (x * self.fb_w) / rw;
                                    let px = bb[(sy as usize) * (self.fb_stride as usize) + (sx as usize)];
                                    let (r, g, b) = if self.fb_fmt == FB_FMT_RGBX8888 {
                                        (px & 0xff, (px >> 8) & 0xff, (px >> 16) & 0xff)
                                    } else {
                                        ((px >> 16) & 0xff, (px >> 8) & 0xff, px & 0xff)
                                    };
                                    let rgb565 = (((r >> 3) as u16) << 11)
                                        | (((g >> 2) as u16) << 5)
                                        | ((b >> 3) as u16);
                                    dst[(y as usize) * (rw as usize) + (x as usize)] = rgb565;
                                }
                            }
                            let _ = shm_unmap(va as usize);
                            let byte_len = rw * rh * 2;
                            rep.tag = 0;
                            rep.data[0..4].copy_from_slice(&rw.to_le_bytes());
                            rep.data[4..8].copy_from_slice(&rh.to_le_bytes());
                            rep.data[8..12].copy_from_slice(&byte_len.to_le_bytes());
                            rep.len = 12;
                        }
                        let _ = cap_close(cap_in);
                    }
                }
                WM_OP_WIN_ACTION => {
                    if req.cap != CAP_NONE {
                        let _ = cap_close(req.cap);
                    }
                    if req.len < 8 {
                        rep.tag = E_INVAL as u64;
                    } else {
                        let wid = u32::from_le_bytes([req.data[0], req.data[1], req.data[2], req.data[3]]);
                        let act = u32::from_le_bytes([req.data[4], req.data[5], req.data[6], req.data[7]]);
                        if let Some(slot) = self.find_owned_win(wid, req.sender_pid) {
                            match act {
                                WM_WIN_ACT_MINIMIZE => self.toggle_minimize(slot),
                                WM_WIN_ACT_MAXIMIZE => self.toggle_maximize(slot),
                                WM_WIN_ACT_FOCUS => self.focus_window(slot),
                                WM_WIN_ACT_CLOSE => self.close_window_slot(slot),
                                _ => {}
                            }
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

    fn find_owned_win(&self, wid: u32, pid: u32) -> Option<usize> {
        (0..MAX_WINDOWS).find(|&i| {
            self.windows[i].used
                && self.windows[i].id == wid
                && self.windows[i].owner_pid == pid
        })
    }

    fn sync_and_power(&self, reboot: bool) {
        if self.log_ep != 0 {
            let _ = syslog(
                self.log_ep,
                1,
                if reboot { "desktop reboot requested" } else { "desktop shutdown requested" },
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
            if self.windows[slot].used && self.windows[slot].visible && !self.windows[slot].minimized {
                return Some(slot);
            }
        }
        None
    }

    fn window_at(&self, px: i32, py: i32) -> Option<usize> {
        for idx in (0..self.z_count).rev() {
            let slot = self.z_order[idx];
            let w = &self.windows[slot];
            if w.used && w.visible && !w.minimized && px >= w.x && px < w.x + w.w && py >= w.y && py < w.y + w.h {
                return Some(slot);
            }
        }
        None
    }

    fn dock_rects(&self) -> [(i32, i32, i32, i32); 8] {
        let count = 8i32;
        let max_dock_w = (self.fb_w as i32 - 20).min(780);
        let gap = 6i32;
        let pad = 10i32;
        let btn_w = ((max_dock_w - pad * 2 - gap * (count - 1)) / count).clamp(64, 92);
        let dock_w = pad * 2 + btn_w * count + gap * (count - 1);
        let dock_x = (self.fb_w as i32 - dock_w) / 2;
        let dy = self.dock_y() + 6;
        let mut out = [(0, 0, 0, 0); 8];
        for i in 0..8 {
            out[i] = (dock_x + pad + (i as i32) * (btn_w + gap), dy, btn_w, 38);
        }
        out
    }

    // Dynamic top bar button rects
    fn topbar_rects(&self) -> (Rect, Rect, Rect, Rect, Rect, Rect) {
        let w = self.fb_w as i32;
        let apps = Rect::new(158, 5, 62, 24);
        let ime_btn = Rect::new(226, 5, 52, 24);
        let power = Rect::new(w - 64, 5, 56, 24);
        let reboot = Rect::new(w - 126, 5, 56, 24);
        let theme_btn = Rect::new(w - 160, 5, 28, 24);
        let bell_btn = Rect::new(w - 196, 5, 30, 24);
        (apps, ime_btn, bell_btn, theme_btn, reboot, power)
    }

    fn handle_mouse_down(&mut self, px: i32, py: i32, btn: u32) {
        // Right-click context menu selection or dismissal
        if self.ctx_menu.open {
            if btn == BTN_LEFT as u32 {
                if let Some(choice) = self.ctx_menu.hit(px, py) {
                    self.ctx_menu.close();
                    self.exec_ctx_choice(choice);
                    self.dirty = true;
                    return;
                }
            }
            self.ctx_menu.close();
            self.dirty = true;
        }

        // 1. Top status bar
        if py < TOPBAR_H {
            let (apps_r, ime_r, bell_r, theme_r, reboot_r, power_r) = self.topbar_rects();
            if apps_r.contains(px, py) {
                self.launcher_open = !self.launcher_open;
                self.notif_open = false;
                self.dirty = true;
                return;
            }
            if ime_r.contains(px, py) {
                self.ime.toggle();
                self.dirty = true;
                return;
            }
            if bell_r.contains(px, py) {
                self.notif_open = !self.notif_open;
                self.launcher_open = false;
                if self.notif_open {
                    self.notif_unread = 0;
                }
                self.dirty = true;
                return;
            }
            if theme_r.contains(px, py) {
                self.toggle_theme();
                return;
            }
            if reboot_r.contains(px, py) {
                self.sync_and_power(true);
                return;
            }
            if power_r.contains(px, py) {
                self.sync_and_power(false);
                return;
            }
            return;
        }

        // Notification drawer clicks
        if self.notif_open {
            let nw = 300;
            let nx = (self.fb_w as i32 - nw - 12).max(8);
            let ny = TOPBAR_H + 6;
            let nh = 260;
            if Rect::new(nx, ny, nw, nh).contains(px, py) {
                if Rect::new(nx + nw - 76, ny + 8, 64, 22).contains(px, py) {
                    self.notifs = [Notification::empty(); MAX_NOTIFS];
                    self.notif_unread = 0;
                    self.dirty = true;
                }
                return;
            }
            self.notif_open = false;
            self.dirty = true;
        }

        // 2. App Launcher Popover
        if self.launcher_open {
            let lx = 14;
            let ly = TOPBAR_H + 8;
            let lw = 330;
            let lh = 390;
            if Rect::new(lx, ly, lw, lh).contains(px, py) {
                let row = (py - (ly + 38)) / 34;
                self.launcher_open = false;
                match row {
                    0 => self.open_or_focus_builtin(BuiltinKind::Terminal, "V-Shell Terminal", 28, 48, 650, 440),
                    1 => {
                        self.load_files_dir("/data");
                        self.open_or_focus_builtin(BuiltinKind::Files, "V-FS File Browser", 110, 76, 580, 440);
                    }
                    2 => {
                        self.refresh_sys_stats();
                        self.open_or_focus_builtin(BuiltinKind::Monitor, "System Monitor", 700, 48, 360, 440);
                    }
                    3 => {
                        self.refresh_sys_stats();
                        self.open_or_focus_builtin(BuiltinKind::Settings, "System Settings", 220, 88, 560, 420);
                    }
                    4 => self.launch_app("/bin/u_vmail_gui"),
                    5 => self.launch_app("/bin/u_vtx_gui"),
                    6 => self.launch_app("/bin/u_aurum_gui"),
                    7 => self.launch_app("/bin/u_vlens_gui"),
                    8 => self.launch_app("/bin/u_pkg_gui"),
                    9 => self.launch_app("/bin/u_installer"),
                    _ => {}
                }
                self.dirty = true;
                return;
            }
            self.launcher_open = false;
            self.dirty = true;
        }

        // 3. Bottom Dock
        let dock_items = self.dock_rects();
        for (idx, &(rx, ry, rw, rh)) in dock_items.iter().enumerate() {
            if Rect::new(rx, ry, rw, rh).contains(px, py) {
                match idx {
                    0 => self.open_or_focus_builtin(BuiltinKind::Terminal, "V-Shell Terminal", 28, 48, 650, 440),
                    1 => {
                        self.load_files_dir("/data");
                        self.open_or_focus_builtin(BuiltinKind::Files, "V-FS File Browser", 110, 76, 580, 440);
                    }
                    2 => {
                        self.refresh_sys_stats();
                        self.open_or_focus_builtin(BuiltinKind::Monitor, "System Monitor", 700, 48, 360, 440);
                    }
                    3 => self.launch_app("/bin/u_vmail_gui"),
                    4 => self.launch_app("/bin/u_vtx_gui"),
                    5 => self.launch_app("/bin/u_aurum_gui"),
                    6 => self.launch_app("/bin/u_vlens_gui"),
                    7 => {
                        self.refresh_sys_stats();
                        self.open_or_focus_builtin(BuiltinKind::Settings, "System Settings", 220, 88, 560, 420);
                    }
                    _ => {}
                }
                return;
            }
        }

        // 4. Window hit-testing
        if let Some(slot) = self.window_at(px, py) {
            self.focus_window(slot);
            let wx = self.windows[slot].x;
            let wy = self.windows[slot].y;
            let ww = self.windows[slot].w;
            let wh = self.windows[slot].h;

            // Titlebar controls: [_] [[]] [x] and optional [Kill] if ANR
            if py < wy + TITLE_H {
                let close_r = Rect::new(wx + ww - 26, wy + 5, 20, 18);
                let max_r = Rect::new(wx + ww - 50, wy + 5, 20, 18);
                let min_r = Rect::new(wx + ww - 74, wy + 5, 20, 18);
                if close_r.contains(px, py) {
                    self.close_window_slot(slot);
                    return;
                }
                if max_r.contains(px, py) {
                    self.toggle_maximize(slot);
                    return;
                }
                if min_r.contains(px, py) {
                    self.toggle_minimize(slot);
                    return;
                }
                if self.windows[slot].anr_flagged {
                    let fq_r = Rect::new(wx + ww - 150, wy + 5, 70, 18);
                    if fq_r.contains(px, py) {
                        self.force_quit_slot(slot);
                        return;
                    }
                }
                if !self.windows[slot].maximized && btn == BTN_LEFT as u32 {
                    self.drag_win_idx = Some(slot);
                    self.drag_off_x = px - wx;
                    self.drag_off_y = py - wy;
                }
                return;
            }

            // Bottom-right corner resize grip (16x16)
            if btn == BTN_LEFT as u32
                && !self.windows[slot].maximized
                && px >= wx + ww - 16
                && py >= wy + wh - 16
            {
                self.resize_win_idx = Some(slot);
                self.resize_start_x = px;
                self.resize_start_y = py;
                self.resize_orig_w = ww;
                self.resize_orig_h = wh;
                return;
            }

            let lx = px - (wx + 1);
            let ly = py - (wy + TITLE_H);
            let kind = self.windows[slot].kind;

            if btn == BTN_RIGHT as u32 {
                if kind == BuiltinKind::Terminal {
                    self.ctx_target = 1;
                    self.ctx_menu.show(px, py, &["Paste Clipboard", "Toggle IME (EN/中)", "Clear Terminal"]);
                    self.dirty = true;
                    return;
                } else if kind == BuiltinKind::Files {
                    self.ctx_target = 2;
                    self.ctx_menu.show(px, py, &["Copy Selected Path", "Sync VFS to Disk", "Refresh Directory"]);
                    self.dirty = true;
                    return;
                }
            }

            match kind {
                BuiltinKind::Files => self.handle_files_click(slot, lx, ly),
                BuiltinKind::Monitor => self.handle_monitor_click(lx, ly),
                BuiltinKind::Settings => self.handle_settings_click(lx, ly),
                BuiltinKind::ClientShm => {
                    self.windows[slot].last_input_ms = uptime_ms();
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
            return;
        }

        // Right-click on wallpaper -> desktop context menu
        if btn == BTN_RIGHT as u32 {
            self.ctx_target = 0;
            self.ctx_menu.show(
                px,
                py,
                &["New Terminal", "Open File Browser", "Toggle Dark/Light", "System Settings", "Launch VPK Manager"],
            );
            self.dirty = true;
        }
    }

    fn exec_ctx_choice(&mut self, idx: usize) {
        match self.ctx_target {
            0 => match idx {
                0 => self.open_or_focus_builtin(BuiltinKind::Terminal, "V-Shell Terminal", 28, 48, 650, 440),
                1 => {
                    self.load_files_dir("/data");
                    self.open_or_focus_builtin(BuiltinKind::Files, "V-FS File Browser", 110, 76, 580, 440);
                }
                2 => self.toggle_theme(),
                3 => {
                    self.refresh_sys_stats();
                    self.open_or_focus_builtin(BuiltinKind::Settings, "System Settings", 220, 88, 560, 420);
                }
                4 => self.launch_app("/bin/u_pkg_gui"),
                _ => {}
            },
            1 => match idx {
                0 => {
                    if self.clipboard_len > 0 {
                        let _ = tty_write_in(&self.clipboard[..self.clipboard_len.min(256)]);
                    }
                }
                1 => self.ime.toggle(),
                2 => {
                    self.term.clear();
                    let _ = tty_write_in(b"clear\n");
                }
                _ => {}
            },
            2 => match idx {
                0 => {
                    let mut p = [0u8; 72];
                    let n = self.selected_file_path(&mut p);
                    if n > 0 {
                        self.clipboard[..n].copy_from_slice(&p[..n]);
                        self.clipboard_len = n;
                        self.set_files_status("Path copied to system clipboard");
                    }
                }
                1 => {
                    if self.vfs_ep != 0 {
                        let _ = vfs_sync(self.vfs_ep);
                        self.set_files_status("VFS synced to VirtIO block device");
                    }
                }
                2 => {
                    let mut d = [0u8; 32];
                    let dl = self.files_dir_len;
                    d[..dl].copy_from_slice(&self.files_dir[..dl]);
                    if let Ok(ds) = core::str::from_utf8(&d[..dl]) {
                        self.load_files_dir(ds);
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }

    fn handle_files_click(&mut self, slot: usize, lx: i32, ly: i32) {
        let bw = self.windows[slot].w - 2;
        if ly >= 8 && ly <= 34 {
            if lx >= 12 && lx < 58 {
                self.load_files_dir("/");
            } else if lx >= 64 && lx < 126 {
                self.load_files_dir("/boot");
            } else if lx >= 132 && lx < 188 {
                self.load_files_dir("/bin");
            } else if lx >= 194 && lx < 256 {
                self.load_files_dir("/data");
            } else if lx >= 262 && lx < 342 {
                self.load_files_dir("/data/inbox");
            } else if lx >= 350 && lx < 424 {
                if self.vfs_ep != 0 {
                    let _ = vfs_sync(self.vfs_ep);
                    self.set_files_status("VFS synced to VirtIO block device");
                    self.dirty = true;
                }
            } else if lx >= 430 && lx < (bw - 10) {
                if self.vfs_ep != 0 {
                    let msg = b"VELTRIX OS 0.3.0 Horizon persistent VFSW test note\n";
                    if vfs_write_file(self.vfs_ep, "/data/genesis_note.txt", msg) >= 0 {
                        let _ = vfs_sync(self.vfs_ep);
                        self.load_files_dir("/data");
                        self.set_files_status("Saved & synced /data/genesis_note.txt");
                    } else {
                        self.set_files_status("Write failed");
                    }
                    self.dirty = true;
                }
            }
            return;
        }
        let bh = self.windows[slot].h - TITLE_H - 2;
        let list_h = (bh - 200).max(110);
        if ly >= 42 && ly < 42 + list_h {
            let row = ((ly - 42 + self.files_scroll.offset) / 20) as usize;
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
                    self.files_scroll.selected = row;
                    self.preview_selected_file();
                    self.dirty = true;
                }
            }
        }
    }

    fn handle_monitor_click(&mut self, lx: i32, ly: i32) {
        if ly >= 8 && ly <= 36 {
            let tab = if lx < 82 { 0 } else if lx < 156 { 1 } else if lx < 230 { 2 } else { 3 };
            self.mon_tab = tab;
            self.refresh_sys_stats();
            return;
        }
        if self.mon_tab == 0 && ly >= 352 && ly <= 382 {
            if lx >= 12 && lx <= 156 {
                self.refresh_sys_stats();
            } else if lx >= 164 && lx <= 316 {
                self.launch_app("/bin/u_vmail_gui");
            }
        }
        if self.mon_tab == 3 && ly >= 346 && ly <= 376 && lx >= 12 && lx <= 196 {
            self.save_system_conf();
        }
    }

    fn handle_settings_click(&mut self, lx: i32, ly: i32) {
        if ly >= 10 && ly <= 38 {
            if lx >= 14 && lx < 140 {
                self.set_tab = 0;
            } else if lx >= 146 && lx < 272 {
                self.set_tab = 1;
            } else if lx >= 278 && lx < 410 {
                self.set_tab = 2;
            }
            self.dirty = true;
            return;
        }
        match self.set_tab {
            0 => {
                // Dark/Light toggle
                if ly >= 78 && ly <= 104 && lx >= 20 && lx <= 260 {
                    self.toggle_theme();
                }
                // IME toggle
                if ly >= 198 && ly <= 224 && lx >= 20 && lx <= 260 {
                    self.ime.toggle();
                    self.dirty = true;
                }
            }
            1 => {
                // Audio chime test via veltrix.media
                if ly >= 140 && ly <= 170 && lx >= 20 && lx <= 180 {
                    if let Some(ep) = vmedia::open_service() {
                        let rc = vmedia::play_tone(ep, 660, 120);
                        let _ = cap_close(ep);
                        let msg = if rc == E_OK {
                            b"Played 660Hz PCM chime via virtio-sound" as &[u8]
                        } else {
                            b"veltrix.media rejected or no device"
                        };
                        let n = msg.len().min(48);
                        self.audio_status[..n].copy_from_slice(&msg[..n]);
                        self.audio_status_len = n;
                    } else {
                        let msg = b"veltrix.media service offline";
                        self.audio_status[..msg.len()].copy_from_slice(msg);
                        self.audio_status_len = msg.len();
                    }
                    self.dirty = true;
                }
            }
            2 => {
                if ly >= 210 && ly <= 240 && lx >= 20 && lx <= 180 {
                    self.save_system_conf();
                    self.push_notif(0, "Settings", "Saved system.conf");
                } else if ly >= 210 && ly <= 240 && lx >= 192 && lx <= 350 {
                    self.launch_app("/bin/u_installer");
                }
            }
            _ => {}
        }
    }

    fn save_system_conf(&mut self) {
        if self.vfs_ep != 0 {
            let _ = vfs_mkdir(self.vfs_ep, "/data/etc");
            let cfg = if self.theme.dark {
                b"hostname=veltrix-horizon-030\ntheme=dark\nip=10.0.2.15\ngateway=10.0.2.2\nmode=native-qemu\n" as &[u8]
            } else {
                b"hostname=veltrix-horizon-030\ntheme=light\nip=10.0.2.15\ngateway=10.0.2.2\nmode=native-qemu\n" as &[u8]
            };
            let _ = vfs_write_file(self.vfs_ep, "/data/etc/system.conf", cfg);
            let _ = vfs_sync(self.vfs_ep);
            self.load_system_conf();
            self.dirty = true;
        }
    }

    fn process_input(&mut self) {
        let mut evs = [InputEvent::empty(); 48];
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
                        } else if ev.code == REL_WHEEL {
                            self.on_mouse_wheel(ev.value);
                        }
                    }
                    EV_KEY => {
                        if ev.code == BTN_LEFT || ev.code == BTN_RIGHT {
                            if ev.value != 0 {
                                if ev.code == BTN_LEFT {
                                    if !self.left_down {
                                        self.left_down = true;
                                        self.handle_mouse_down(self.cursor_x, self.cursor_y, ev.code as u32);
                                    }
                                } else {
                                    self.handle_mouse_down(self.cursor_x, self.cursor_y, ev.code as u32);
                                }
                            } else if ev.code == BTN_LEFT && self.left_down {
                                self.left_down = false;
                                if let Some(slot) = self.resize_win_idx.take() {
                                    if self.windows[slot].kind == BuiltinKind::ClientShm {
                                        let cw = (self.windows[slot].w - 2).max(220);
                                        let ch = (self.windows[slot].h - TITLE_H - 2).max(160);
                                        self.windows[slot].push_evt(WmQueuedEvt {
                                            kind: WM_EVT_RESIZE,
                                            a: cw,
                                            b: ch,
                                            c: 0,
                                            d: 0,
                                        });
                                    }
                                } else if self.drag_win_idx.take().is_some() {
                                    // Drag completed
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
            let max_y = (self.work_max_y() - self.windows[slot].h).max(TOPBAR_H);
            self.windows[slot].x = (self.cursor_x - self.drag_off_x).clamp(0, max_x);
            self.windows[slot].y = (self.cursor_y - self.drag_off_y).clamp(TOPBAR_H, max_y);
        } else if let Some(slot) = self.resize_win_idx {
            let max_w = (self.fb_w as i32 - self.windows[slot].x - 4).max(260);
            let max_h = (self.work_max_y() - self.windows[slot].y - 4).max(190);
            let nw = (self.resize_orig_w + (self.cursor_x - self.resize_start_x)).clamp(260, max_w);
            let nh = (self.resize_orig_h + (self.cursor_y - self.resize_start_y)).clamp(190, max_h);
            self.windows[slot].w = nw;
            self.windows[slot].h = nh;
            let now = uptime_ms();
            if self.windows[slot].kind == BuiltinKind::ClientShm
                && now.saturating_sub(self.last_resize_evt_ms) >= 90
            {
                self.last_resize_evt_ms = now;
                self.windows[slot].push_evt(WmQueuedEvt {
                    kind: WM_EVT_RESIZE,
                    a: (nw - 2).max(220),
                    b: (nh - TITLE_H - 2).max(160),
                    c: 0,
                    d: 0,
                });
            }
        }
        self.dirty = true;
    }

    fn on_mouse_wheel(&mut self, delta: i32) {
        if let Some(slot) = self.window_at(self.cursor_x, self.cursor_y) {
            let lx = self.cursor_x - (self.windows[slot].x + 1);
            let ly = self.cursor_y - (self.windows[slot].y + TITLE_H);
            match self.windows[slot].kind {
                BuiltinKind::Terminal => {
                    if delta > 0 {
                        let max_sb = self.term.total_lines.saturating_sub(10).min(TERM_HIST - 10);
                        self.term.scroll_back = (self.term.scroll_back + 2).min(max_sb);
                    } else {
                        self.term.scroll_back = self.term.scroll_back.saturating_sub(2);
                    }
                    self.dirty = true;
                }
                BuiltinKind::Files => {
                    let bh = self.windows[slot].h - TITLE_H - 2;
                    let list_h = (bh - 200).max(110);
                    let content_h = (self.files_count as i32) * 20;
                    self.files_scroll.wheel(delta, 24, list_h, content_h);
                    self.dirty = true;
                }
                BuiltinKind::ClientShm => {
                    self.windows[slot].push_evt(WmQueuedEvt {
                        kind: WM_EVT_MOUSE_WHEEL,
                        a: delta,
                        b: ly,
                        c: lx as u32,
                        d: 0,
                    });
                }
                _ => {}
            }
        }
    }

    fn handle_key(&mut self, code: u16, value: i32) {
        if code == 42 || code == 54 {
            self.shift_down = value != 0;
            return;
        }
        if code == 29 || code == 97 {
            self.ctrl_down = value != 0;
            return;
        }
        if code == 56 || code == 100 {
            self.alt_down = value != 0;
            if !self.alt_down && self.alt_tab_active {
                self.alt_tab_active = false;
                if self.alt_tab_idx < self.z_count {
                    let slot = self.z_order[self.z_count - 1 - self.alt_tab_idx];
                    self.focus_window(slot);
                }
                self.dirty = true;
            }
            return;
        }
        if code == 125 || code == 126 {
            self.super_down = value != 0;
            if value == 1 {
                self.launcher_open = !self.launcher_open;
                self.dirty = true;
            }
            return;
        }
        if code == 58 && value == 1 {
            self.caps_lock = !self.caps_lock;
            return;
        }
        if value == 0 {
            return;
        }

        // System-level shortcuts
        if self.alt_down && code == 15 {
            // Alt+Tab App Switcher
            if self.z_count > 0 {
                if !self.alt_tab_active {
                    self.alt_tab_active = true;
                    self.alt_tab_idx = if self.z_count > 1 { 1 } else { 0 };
                } else {
                    self.alt_tab_idx = (self.alt_tab_idx + 1) % self.z_count;
                }
                self.dirty = true;
            }
            return;
        }
        if self.alt_down && code == 62 {
            // Alt+F4 Close top window
            if let Some(top) = self.top_window() {
                self.close_window_slot(top);
            }
            return;
        }
        if self.ctrl_down && self.alt_down && code == 20 {
            // Ctrl+Alt+T Open Terminal
            self.open_or_focus_builtin(BuiltinKind::Terminal, "V-Shell Terminal", 28, 48, 650, 440);
            return;
        }
        if self.ctrl_down && code == 57 {
            // Ctrl+Space global IME toggle
            self.ime.toggle();
            self.dirty = true;
            // Also notify focused client window so its TextField IME stays synced
            if let Some(top) = self.top_window() {
                if self.windows[top].kind == BuiltinKind::ClientShm {
                    self.windows[top].push_evt(WmQueuedEvt {
                        kind: WM_EVT_KEY,
                        a: b' ' as i32,
                        b: 1,
                        c: code as u32,
                        d: WM_KEY_MOD_CTRL,
                    });
                }
            }
            return;
        }

        let key_val = evdev_to_key(code, self.shift_down, self.caps_lock, self.ctrl_down);
        let mods = (self.shift_down as u32)
            | ((self.ctrl_down as u32) << 1)
            | ((self.alt_down as u32) << 2);

        if let Some(top) = self.top_window() {
            match self.windows[top].kind {
                BuiltinKind::Terminal => {
                    if let Some(kv) = key_val {
                        if kv == WM_KEY_UP {
                            let _ = tty_write_in(b"\x1b[A");
                        } else if kv == WM_KEY_DOWN {
                            let _ = tty_write_in(b"\x1b[B");
                        } else if kv == WM_KEY_RIGHT {
                            let _ = tty_write_in(b"\x1b[C");
                        } else if kv == WM_KEY_LEFT {
                            let _ = tty_write_in(b"\x1b[D");
                        } else if kv > 0 && kv < 0x80 {
                            match self.ime.process_key(kv, mods) {
                                ImeKeyResult::Consumed => {
                                    self.dirty = true;
                                }
                                ImeKeyResult::Commit(txt) => {
                                    let _ = tty_write_in(txt.as_bytes());
                                    self.dirty = true;
                                }
                                ImeKeyResult::CommitOwned(arr, n) => {
                                    let _ = tty_write_in(&arr[..n]);
                                    self.dirty = true;
                                }
                                ImeKeyResult::Ignored => {
                                    let _ = tty_write_in(&[kv as u8]);
                                }
                            }
                        }
                    }
                }
                BuiltinKind::ClientShm => {
                    self.windows[top].last_input_ms = uptime_ms();
                    self.windows[top].push_evt(WmQueuedEvt {
                        kind: WM_EVT_KEY,
                        a: key_val.unwrap_or(0),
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
        let t = self.theme;
        let font_opt = self.vfn();
        let font = font_opt.as_ref();

        // 1. Procedural Horizon Wallpaper (adapts cleanly to Dark & Light modes)
        let fh = (self.fb_h as i32).max(1);
        for y in 0..fh {
            let p = (y * 255) / fh;
            let (r, g, b) = if t.dark {
                // Deep twilight slate -> horizon indigo glow
                let r = (8 + (16 * p) / 255) as u8;
                let g = (12 + (22 * p) / 255) as u8;
                let b = (24 + (42 * p) / 255) as u8;
                (r, g, b)
            } else {
                // Crisp daylight mist -> horizon sky
                let r = (224 + (20 * p) / 255) as u8;
                let g = (232 + (15 * p) / 255) as u8;
                let b = (245 + (8 * p) / 255) as u8;
                (r, g, b)
            };
            let px = libveltrix::gfx::pack_rgba_bytes(self.fb_fmt, r, g, b);
            let row = (y as usize) * (self.fb_stride as usize);
            c.buf[row..row + (self.fb_w as usize)].fill(px);
        }
        // Subtle architectural horizon line & brand mark
        let hy = (self.fb_h as i32 * 78) / 100;
        let hw = 360.min(self.fb_w as i32 - 40);
        let hx = (self.fb_w as i32 - hw) / 2;
        c.fill_rect(hx, hy, hw, 1, t.border);
        let title_w = measure_text_utf8(font, "VELTRIX OS 0.3.0  ·  HORIZON");
        draw_text_utf8(&mut c, font, (self.fb_w as i32 - title_w) / 2, hy - 22, self.fb_w as i32 - 20, "VELTRIX OS 0.3.0  ·  HORIZON", t.muted);

        // 2. Visible Windows in Z-order
        let top_slot = self.top_window();
        for idx in 0..self.z_count {
            let slot = self.z_order[idx];
            let w = self.windows[slot];
            if !w.used || !w.visible || w.minimized {
                continue;
            }
            let focused = top_slot == Some(slot);
            self.draw_window(&mut c, font, &w, focused);
        }

        // 3. Overlays: Launcher, Notification Drawer, Toast, Alt+Tab Switcher, Context Menu
        if self.launcher_open {
            self.draw_launcher(&mut c, font);
        }
        if self.notif_open {
            self.draw_notif_drawer(&mut c, font);
        } else if uptime_ms() < self.toast_until_ms && self.notifs[0].used {
            let n = &self.notifs[0];
            let tx = (self.fb_w as i32 - 304).max(8);
            let ty = (self.work_max_y() - 60).max(TOPBAR_H + 8);
            c.fill_card(tx, ty, 290, 52, t.surface, t.accent);
            draw_text_utf8(&mut c, font, tx + 10, ty + 7, tx + 280, n.title_str(), t.accent);
            draw_text_utf8(&mut c, font, tx + 10, ty + 27, tx + 280, n.body_str(), t.fg);
        }
        if self.alt_tab_active {
            self.draw_alt_tab(&mut c, font);
        }
        if self.ctx_menu.open {
            self.ctx_menu.draw(&mut c, font, &t);
        }

        // 4. Top Bar & Bottom Dock
        self.draw_topbar(&mut c, font, top_slot);
        self.draw_dock(&mut c, font);

        // 5. Cursor sprite
        draw_cursor(&mut c, self.cursor_x, self.cursor_y);

        // 6. Flip double-buffer to GOP physical framebuffer
        let total_u64 = ((self.fb_stride as usize) * (self.fb_h as usize) * 4) / 8;
        unsafe {
            let src = self.bb_va as *const u64;
            let dst = self.fb_va as *mut u64;
            core::ptr::copy_nonoverlapping(src, dst, total_u64);
        }
        let _ = fb_flush(0, 0, self.fb_w, self.fb_h);
        self.dirty = false;
    }

    fn draw_topbar(&self, c: &mut Canvas<'_>, font: Option<&VfnFont<'_>>, top_slot: Option<usize>) {
        let t = self.theme;
        let w = self.fb_w as i32;
        c.fill_rect(0, 0, w, TOPBAR_H, t.title_bg);
        c.fill_rect(0, TOPBAR_H - 1, w, 1, t.border);

        // Brand emblem
        c.fill_card(8, 5, 24, 24, t.accent, t.accent2);
        draw_text_utf8(c, font, 15, 9, 32, "V", t.on_accent);
        draw_text_utf8(c, font, 38, 9, 154, "VELTRIX 0.3", t.fg);

        let (apps_r, ime_r, bell_r, theme_r, reboot_r, power_r) = self.topbar_rects();
        draw_button_icon(
            c,
            font,
            apps_r,
            UiIcon::Apps,
            "Apps",
            if self.launcher_open { t.accent } else { t.surface2 },
            t.border,
            if self.launcher_open { t.on_accent } else { t.fg },
            if self.launcher_open { t.on_accent } else { t.accent },
        );
        draw_button(
            c,
            font,
            ime_r,
            if self.ime.enabled { "中文" } else { "EN" },
            if self.ime.enabled { t.gold } else { t.surface2 },
            t.border,
            if self.ime.enabled { t.on_accent } else { t.fg },
        );

        // Active window title
        let active_max_x = (w - 490).max(310);
        if let Some(s) = top_slot {
            if active_max_x > 292 {
                draw_text_utf8(c, font, 290, 9, active_max_x, self.windows[s].title_str(), t.accent);
            }
        }

        // Mem + Procs summary on right
        let total_mib = (self.mem_info.total_pages * self.mem_info.page_size) / (1024 * 1024);
        let used_mib = (self.mem_info.total_pages.saturating_sub(self.mem_info.free_pages)
            * self.mem_info.page_size)
            / (1024 * 1024);
        let stat_x = (w - 492).max(290);
        if stat_x + 150 < bell_r.x {
            let mut sx = draw_text_utf8(c, font, stat_x, 9, stat_x + 48, "Procs:", t.muted);
            sx = draw_u64_utf8(c, font, sx + 4, 9, sx + 40, self.mem_info.active_procs as u64, t.ok);
            sx = draw_text_utf8(c, font, sx + 10, 9, sx + 48, "Mem:", t.muted);
            sx = draw_u64_utf8(c, font, sx + 4, 9, sx + 50, used_mib, t.fg);
            sx = draw_text_utf8(c, font, sx + 1, 9, sx + 12, "/", t.muted);
            sx = draw_u64_utf8(c, font, sx + 1, 9, sx + 50, total_mib, t.muted);
            let _ = draw_text_utf8(c, font, sx + 1, 9, sx + 18, "M", t.muted);
        }

        // RTC UTC clock
        if self.rtc_secs > 0 && w >= 920 {
            let (_, _, _, hh, mm, ss) = unix_to_utc(self.rtc_secs);
            let mut clk = [b' '; 9];
            clk[0] = b'0' + ((hh / 10) % 10) as u8;
            clk[1] = b'0' + (hh % 10) as u8;
            clk[2] = b':';
            clk[3] = b'0' + ((mm / 10) % 10) as u8;
            clk[4] = b'0' + (mm % 10) as u8;
            clk[5] = b':';
            clk[6] = b'0' + ((ss / 10) % 10) as u8;
            clk[7] = b'0' + (ss % 10) as u8;
            clk[8] = b'Z';
            if let Ok(cs) = core::str::from_utf8(&clk) {
                draw_text_utf8(c, font, w - 280, 9, bell_r.x - 8, cs, t.fg);
            }
        }

        c.fill_card(bell_r.x, bell_r.y, bell_r.w, bell_r.h, t.surface2, t.border);
        libveltrix::ui::draw_icon(c, UiIcon::Bell, bell_r.x + 8, bell_r.y + 5, if self.notif_unread > 0 { t.gold } else { t.fg });
        if self.notif_unread > 0 {
            c.fill_rect(bell_r.x + bell_r.w - 8, bell_r.y + 3, 5, 5, t.bad);
        }

        c.fill_card(theme_r.x, theme_r.y, theme_r.w, theme_r.h, t.surface2, t.border);
        libveltrix::ui::draw_icon(
            c,
            if t.dark { UiIcon::Sun } else { UiIcon::Moon },
            theme_r.x + 7,
            theme_r.y + 5,
            t.gold,
        );

        draw_button(c, font, reboot_r, "Reboot", t.surface2, t.warn, t.warn);
        draw_button(c, font, power_r, "Power", t.surface2, t.bad, t.bad);
    }

    fn draw_dock(&self, c: &mut Canvas<'_>, font: Option<&VfnFont<'_>>) {
        let t = self.theme;
        let rects = self.dock_rects();
        let dock_x = rects[0].0 - 10;
        let dock_w = (rects[7].0 + rects[7].2 + 10) - dock_x;
        c.fill_card(dock_x, self.dock_y(), dock_w, DOCK_H, t.surface, t.border);

        let items: [(&str, UiIcon, bool, u32); 8] = [
            ("Term", UiIcon::Terminal, self.is_builtin_active(BuiltinKind::Terminal), t.accent),
            ("Files", UiIcon::Folder, self.is_builtin_active(BuiltinKind::Files), t.gold),
            ("Mon", UiIcon::Shield, self.is_builtin_active(BuiltinKind::Monitor), t.ok),
            ("V-Mail", UiIcon::Mail, self.find_client_by_title("V-Mail").is_some(), t.accent),
            ("VTX", UiIcon::Coins, self.find_client_by_title("VTX").is_some(), t.gold),
            ("AURUM", UiIcon::Lock, self.find_client_by_title("AURUM").is_some(), t.warn),
            ("V-Lens", UiIcon::Video, self.find_client_by_title("V-Lens").is_some(), t.accent2),
            ("Settings", UiIcon::Settings, self.is_builtin_active(BuiltinKind::Settings), t.muted),
        ];
        for (i, &(rx, ry, rw, rh)) in rects.iter().enumerate() {
            let (label, icon, active, acc) = items[i];
            let bg = if active { t.surface2 } else { t.bg2 };
            let bd = if active { acc } else { t.border };
            draw_button_icon(c, font, Rect::new(rx, ry, rw, rh), icon, label, bg, bd, t.fg, acc);
            if active {
                c.fill_rect(rx + rw / 2 - 10, ry + rh + 2, 20, 2, acc);
            }
        }
    }

    fn is_builtin_active(&self, kind: BuiltinKind) -> bool {
        self.windows.iter().any(|w| w.used && w.visible && w.kind == kind)
    }

    fn draw_launcher(&self, c: &mut Canvas<'_>, font: Option<&VfnFont<'_>>) {
        let t = self.theme;
        let x = 14;
        let y = TOPBAR_H + 8;
        let w = 330;
        let h = 390;
        c.fill_card(x, y, w, h, t.surface, t.accent);
        draw_text_utf8(c, font, x + 14, y + 10, x + w - 14, "VELTRIX HORIZON · APPS", t.accent);
        c.fill_rect(x + 10, y + 32, w - 20, 1, t.border);

        let rows: [(&str, UiIcon, &str, u32); 10] = [
            ("V-Shell Terminal", UiIcon::Terminal, "LIVE", t.ok),
            ("V-FS File Browser", UiIcon::Folder, "LIVE", t.ok),
            ("System Monitor", UiIcon::Shield, "LIVE", t.ok),
            ("System Settings", UiIcon::Settings, "LIVE", t.ok),
            ("V-Mail Native Client", UiIcon::Mail, "native", t.ok),
            ("VTX Resource Ledger", UiIcon::Coins, "native", t.ok),
            ("AURUM IV Private", UiIcon::Lock, "EL0", t.gold),
            ("V-Lens Meeting & Media", UiIcon::Video, "EL0", t.accent2),
            ("VPK Package Manager", UiIcon::Package, "EL0", t.accent),
            ("System Installer & Disk", UiIcon::Shield, "EL0", t.warn),
        ];
        for (i, &(name, icon, tag, tc)) in rows.iter().enumerate() {
            let ry = y + 38 + (i as i32) * 34;
            c.fill_card(x + 10, ry, w - 20, 28, t.bg2, t.border);
            libveltrix::ui::draw_icon(c, icon, x + 18, ry + 7, tc);
            draw_text_utf8(c, font, x + 40, ry + 6, x + w - 70, name, t.fg);
            let tw = measure_text_utf8(font, tag);
            draw_text_utf8(c, font, x + w - 18 - tw, ry + 6, x + w - 14, tag, tc);
        }
    }

    fn draw_notif_drawer(&self, c: &mut Canvas<'_>, font: Option<&VfnFont<'_>>) {
        let t = self.theme;
        let nw = 300;
        let nx = (self.fb_w as i32 - nw - 12).max(8);
        let ny = TOPBAR_H + 6;
        let nh = 260;
        c.fill_card(nx, ny, nw, nh, t.surface, t.accent);
        draw_text_utf8(c, font, nx + 12, ny + 10, nx + nw - 84, "Notifications", t.accent);
        draw_button(c, font, Rect::new(nx + nw - 76, ny + 8, 64, 22), "Clear", t.surface2, t.border, t.fg);
        c.fill_rect(nx + 10, ny + 34, nw - 20, 1, t.border);

        let mut shown = 0i32;
        for n in &self.notifs {
            if !n.used || shown >= 4 {
                continue;
            }
            let ry = ny + 42 + shown * 52;
            let bd = if n.level >= 2 { t.bad } else { t.border };
            c.fill_card(nx + 10, ry, nw - 20, 46, t.bg2, bd);
            draw_text_utf8(c, font, nx + 18, ry + 5, nx + nw - 18, n.title_str(), t.accent);
            draw_text_utf8(c, font, nx + 18, ry + 24, nx + nw - 18, n.body_str(), t.fg);
            shown += 1;
        }
        if shown == 0 {
            draw_text_utf8(c, font, nx + 18, ny + 60, nx + nw - 18, "No notifications", t.muted);
        }
    }

    fn draw_alt_tab(&self, c: &mut Canvas<'_>, font: Option<&VfnFont<'_>>) {
        let t = self.theme;
        let w = 420.min(self.fb_w as i32 - 32);
        let rows = self.z_count.min(6);
        let h = 52 + (rows as i32) * 34;
        let x = (self.fb_w as i32 - w) / 2;
        let y = (self.fb_h as i32 - h) / 2;
        c.fill_rect_alpha(0, 0, self.fb_w as i32, self.fb_h as i32, 0x000000, 120);
        c.fill_card(x, y, w, h, t.surface, t.accent);
        draw_text_utf8(c, font, x + 14, y + 10, x + w - 14, "App Switcher (Alt+Tab)", t.accent);
        for i in 0..rows {
            let slot = self.z_order[self.z_count - 1 - i];
            let win = &self.windows[slot];
            let sel = i == self.alt_tab_idx;
            let ry = y + 40 + (i as i32) * 34;
            c.fill_card(x + 12, ry, w - 24, 28, if sel { t.selection } else { t.bg2 }, if sel { t.accent } else { t.border });
            draw_text_utf8(c, font, x + 22, ry + 6, x + w - 80, win.title_str(), t.fg);
            if win.minimized {
                draw_text_utf8(c, font, x + w - 64, ry + 6, x + w - 16, "[Min]", t.muted);
            }
        }
    }

    fn draw_window(&self, c: &mut Canvas<'_>, font: Option<&VfnFont<'_>>, w: &Window, focused: bool) {
        let t = self.theme;
        let border = if w.anr_flagged {
            t.bad
        } else if focused {
            t.accent
        } else {
            t.border
        };
        c.fill_card(w.x, w.y, w.w, w.h, t.surface, border);
        let tbg = if focused { t.surface2 } else { t.title_bg };
        c.fill_rect(w.x + 1, w.y + 1, w.w - 2, TITLE_H - 1, tbg);
        if focused {
            c.fill_rect(w.x + 2, w.y + 1, w.w - 4, 2, if w.anr_flagged { t.bad } else { t.accent });
        }
        c.fill_rect(w.x + 1, w.y + TITLE_H - 1, w.w - 2, 1, t.border);

        let title_right = if w.anr_flagged { w.x + w.w - 156 } else { w.x + w.w - 82 };
        let next_x = draw_text_utf8(c, font, w.x + 10, w.y + 6, title_right, w.title_str(), t.fg);
        if w.anr_flagged {
            let _ = draw_text_utf8(c, font, next_x + 6, w.y + 6, title_right, "[ANR]", t.bad);
            draw_button(c, font, Rect::new(w.x + w.w - 150, w.y + 5, 70, 18), "Kill", t.bad, t.bad, t.on_accent);
        }

        // Minimize / Maximize / Close controls
        let min_r = Rect::new(w.x + w.w - 74, w.y + 5, 20, 18);
        let max_r = Rect::new(w.x + w.w - 50, w.y + 5, 20, 18);
        let cls_r = Rect::new(w.x + w.w - 26, w.y + 5, 20, 18);
        c.fill_card(min_r.x, min_r.y, min_r.w, min_r.h, t.bg2, t.border);
        libveltrix::ui::draw_icon(c, UiIcon::Minimize, min_r.x + 3, min_r.y + 2, t.muted);
        c.fill_card(max_r.x, max_r.y, max_r.w, max_r.h, t.bg2, t.border);
        libveltrix::ui::draw_icon(c, UiIcon::Maximize, max_r.x + 3, max_r.y + 2, t.accent);
        c.fill_card(cls_r.x, cls_r.y, cls_r.w, cls_r.h, t.bg2, t.bad);
        libveltrix::ui::draw_icon(c, UiIcon::Close, cls_r.x + 3, cls_r.y + 2, t.bad);

        let bx = w.x + 1;
        let by = w.y + TITLE_H;
        let bw = w.w - 2;
        let bh = w.h - TITLE_H - 1;

        match w.kind {
            BuiltinKind::Terminal => self.draw_terminal_body(c, font, bx, by, bw, bh, focused),
            BuiltinKind::Files => self.draw_files_body(c, font, bx, by, bw, bh),
            BuiltinKind::Monitor => self.draw_monitor_body(c, font, bx, by, bw, bh),
            BuiltinKind::Settings => self.draw_settings_body(c, font, bx, by, bw, bh),
            BuiltinKind::ClientShm => {
                if w.shm_va != 0 && w.client_w > 0 && w.client_h > 0 {
                    let src = unsafe {
                        core::slice::from_raw_parts(
                            w.shm_va as *const u32,
                            (w.client_w as usize) * (w.client_h as usize),
                        )
                    };
                    let clip_w = bw.min(w.client_w as i32);
                    let clip_h = bh.min(w.client_h as i32);
                    if clip_w > 0 && clip_h > 0 {
                        c.blit_packed_win(bx, by, src, w.client_w as i32, clip_h, TOPBAR_H, self.work_max_y());
                    }
                }
            }
            BuiltinKind::None => {}
        }

        // Resize grip indicator (bottom-right corner)
        if !w.maximized {
            for d in 0..3 {
                c.fill_rect(w.x + w.w - 5 - d * 3, w.y + w.h - 4, 2, 2, t.muted);
                c.fill_rect(w.x + w.w - 4, w.y + w.h - 5 - d * 3, 2, 2, t.muted);
            }
        }
    }

    fn draw_terminal_body(&self, c: &mut Canvas<'_>, font: Option<&VfnFont<'_>>, bx: i32, by: i32, bw: i32, bh: i32, focused: bool) {
        let t = self.theme;
        c.fill_rect(bx, by, bw, bh, t.term_bg);
        let vis_rows = ((bh - 28) / 18).max(1) as usize;
        let end_line = self.term.total_lines.saturating_sub(self.term.scroll_back);
        let start = end_line.saturating_sub(vis_rows);
        let mut cursor_x = bx + 10;
        let mut cursor_y = by + 8;

        for r in 0..(end_line - start) {
            let line_idx = (start + r) % TERM_HIST;
            let len = (self.term.lens[line_idx] as usize).min(TERM_COLS);
            let y = by + 8 + (r as i32) * 18;
            if len > 0 {
                let s = core::str::from_utf8(&self.term.lines[line_idx][..len]).unwrap_or("");
                draw_text_utf8(c, font, bx + 10, y, bx + bw - 14, s, 0xedf2fc);
            }
            if focused && self.term.scroll_back == 0 && start + r + 1 == self.term.total_lines {
                let prefix_len = self.term.cur_col.min(len);
                let prefix = core::str::from_utf8(&self.term.lines[line_idx][..prefix_len]).unwrap_or("");
                cursor_x = bx + 10 + measure_text_utf8(font, prefix);
                cursor_y = y;
                c.fill_rect(cursor_x.min(bx + bw - 16), y + 2, 7, 14, t.accent);
            }
        }
        if self.term.total_lines > vis_rows {
            let track = Rect::new(bx + bw - 10, by + 4, 8, bh - 28);
            let max_off = (self.term.total_lines - vis_rows) as i32 * 18;
            let cur_off = (self.term.total_lines - self.term.scroll_back - vis_rows).max(0) as i32 * 18;
            draw_scrollbar(c, &t, track, cur_off, vis_rows as i32 * 18, max_off + vis_rows as i32 * 18);
        }
        if focused && self.ime.enabled && self.ime.preedit_len > 0 {
            draw_ime_popup(c, font, &t, &self.ime, cursor_x, cursor_y + 18);
        }
        c.fill_rect(bx, by + bh - 22, bw, 22, t.title_bg);
        draw_text_utf8(
            c,
            font,
            bx + 10,
            by + bh - 19,
            bx + bw - 10,
            if self.ime.enabled {
                "TTY -> /bin/v_shell  |  IME: 中文拼音 (Ctrl+Space切换)"
            } else {
                "TTY -> /bin/v_shell  |  Scroll: Wheel | Paste: Right-Click | IME: Ctrl+Space"
            },
            t.muted,
        );
    }

    fn draw_files_body(&self, c: &mut Canvas<'_>, font: Option<&VfnFont<'_>>, bx: i32, by: i32, bw: i32, bh: i32) {
        let t = self.theme;
        c.fill_rect(bx, by, bw, bh, t.bg2);
        draw_button(c, font, Rect::new(bx + 12, by + 8, 46, 26), "/", t.surface2, t.border, t.fg);
        draw_button(c, font, Rect::new(bx + 64, by + 8, 62, 26), "/boot", t.surface2, t.border, t.fg);
        draw_button(c, font, Rect::new(bx + 132, by + 8, 56, 26), "/bin", t.surface2, t.border, t.fg);
        draw_button(c, font, Rect::new(bx + 194, by + 8, 62, 26), "/data", t.surface2, t.border, t.fg);
        draw_button(c, font, Rect::new(bx + 262, by + 8, 80, 26), "/inbox", t.surface2, t.border, t.fg);
        draw_button(c, font, Rect::new(bx + 350, by + 8, 74, 26), "Sync", t.surface2, t.ok, t.ok);
        if bw > 450 {
            draw_button(c, font, Rect::new(bx + 430, by + 8, bw - 442, 26), "+ note.txt", t.surface2, t.accent, t.accent);
        }

        let list_h = (bh - 200).max(110);
        c.fill_rect(bx + 12, by + 40, bw - 24, list_h, t.surface);
        c.stroke_rect(bx + 12, by + 40, bw - 24, list_h, 1, t.border);

        let vis_rows = (list_h / 20).max(1) as usize;
        let first_row = (self.files_scroll.offset / 20).max(0) as usize;
        for vr in 0..vis_rows {
            let idx = first_row + vr;
            if idx >= self.files_count {
                break;
            }
            let ry = by + 42 + (vr as i32) * 20;
            if idx == self.files_scroll.selected {
                c.fill_rect(bx + 14, ry, bw - 38, 19, t.selection);
            }
            let ent = self.files_entries[idx];
            let (icon, kc) = if (ent.flags & VFS_FLAG_DIR) != 0 {
                (UiIcon::Folder, t.gold)
            } else if (ent.flags & VFS_FLAG_EXEC) != 0 {
                (UiIcon::Package, t.accent)
            } else {
                (UiIcon::File, t.ok)
            };
            libveltrix::ui::draw_icon(c, icon, bx + 20, ry + 2, kc);
            draw_text_utf8(c, font, bx + 42, ry + 1, bx + bw - 108, ent.name_str(), t.fg);
            draw_u64_utf8(c, font, bx + bw - 96, ry + 1, bx + bw - 26, ent.size as u64, t.muted);
        }
        draw_scrollbar(c, &t, Rect::new(bx + bw - 22, by + 42, 8, list_h - 4), self.files_scroll.offset, list_h, (self.files_count as i32) * 20);

        let py = by + 48 + list_h;
        let ph = (bh - list_h - 76).max(64);
        c.fill_rect(bx + 12, py, bw - 24, ph, t.term_bg);
        c.stroke_rect(bx + 12, py, bw - 24, ph, 1, t.border);
        if self.files_preview_len > 0 {
            let mut pos = 0usize;
            let mut row = 0i32;
            let max_rows = (ph - 12) / 18;
            let txt = &self.files_preview[..self.files_preview_len];
            while pos < txt.len() && row < max_rows {
                let end = txt[pos..].iter().position(|&b| b == b'\n').map(|p| pos + p).unwrap_or(txt.len());
                let slice = core::str::from_utf8(&txt[pos..end.min(pos + 72)]).unwrap_or("");
                draw_text_utf8(c, font, bx + 20, py + 6 + row * 18, bx + bw - 20, slice, 0xedf2fc);
                pos = end + 1;
                row += 1;
            }
        } else {
            let st = core::str::from_utf8(&self.files_status[..self.files_status_len]).unwrap_or("Select a file to preview");
            draw_text_utf8(c, font, bx + 20, py + 12, bx + bw - 20, st, t.muted);
        }
        let st = core::str::from_utf8(&self.files_status[..self.files_status_len]).unwrap_or("");
        draw_text_utf8(c, font, bx + 14, by + bh - 22, bx + bw - 14, st, t.accent);
    }

    fn draw_monitor_body(&self, c: &mut Canvas<'_>, font: Option<&VfnFont<'_>>, bx: i32, by: i32, bw: i32, bh: i32) {
        let t = self.theme;
        c.fill_rect(bx, by, bw, bh, t.bg2);
        draw_tab_bar(c, font, &t, bx + 10, by + 8, &[("Stats", 68), ("Procs", 68), ("Svcs", 68), ("Conf", 68)], self.mon_tab);

        match self.mon_tab {
            0 => {
                draw_text_utf8(c, font, bx + 14, by + 48, bx + bw - 14, "KERNEL & HEAP (HORIZON 0.3.0)", t.accent);
                let mut x = draw_text_utf8(c, font, bx + 14, by + 72, bx + 150, "PMM Free KiB:", t.muted);
                let free_k = (self.mem_info.free_pages * self.mem_info.page_size) / 1024;
                draw_u64_utf8(c, font, x + 6, by + 72, bx + bw - 14, free_k, t.fg);

                x = draw_text_utf8(c, font, bx + 14, by + 94, bx + 150, "Kernel Heap:", t.muted);
                x = draw_u64_utf8(c, font, x + 6, by + 94, bx + bw - 14, self.heap_info.live_bytes / 1024, t.ok);
                x = draw_text_utf8(c, font, x + 2, by + 94, x + 30, "/", t.muted);
                let x2 = draw_u64_utf8(c, font, x + 2, by + 94, bx + bw - 14, (self.heap_info.pages_held * 4096) / 1024, t.fg);
                let _ = draw_text_utf8(c, font, x2 + 2, by + 94, x2 + 40, "KiB", t.muted);

                x = draw_text_utf8(c, font, bx + 14, by + 116, bx + 150, "PT Alloc/Free:", t.muted);
                x = draw_u64_utf8(c, font, x + 6, by + 116, bx + bw - 14, self.kstats.pt_pages_alloc, t.fg);
                x = draw_text_utf8(c, font, x + 2, by + 116, x + 20, "/", t.muted);
                draw_u64_utf8(c, font, x + 2, by + 116, bx + bw - 14, self.kstats.pt_pages_reclaimed, t.ok);

                draw_text_utf8(c, font, bx + 14, by + 138, bx + bw - 14, "SMP: 1 core UP (honest audit)", t.warn);

                let used_pct = if self.mem_info.total_pages > 0 {
                    (((self.mem_info.total_pages - self.mem_info.free_pages) * 100) / self.mem_info.total_pages) as u32
                } else { 0 };
                draw_progress(c, &t, Rect::new(bx + 14, by + 164, bw - 28, 12), used_pct, t.accent);

                c.fill_rect(bx + 12, by + 186, bw - 24, 1, t.border);
                draw_text_utf8(c, font, bx + 14, by + 196, bx + bw - 14, "FLAGSHIP MATRIX", t.gold);
                let flags = [
                    ("V-Mail", "native", t.ok),
                    ("VTX", "native (test)", t.ok),
                    ("AURUM IV", "EL0 migrating", t.gold),
                    ("V-Lens", "audio+media", t.accent2),
                ];
                for (i, &(name, st, col)) in flags.iter().enumerate() {
                    let y = by + 220 + (i as i32) * 24;
                    draw_text_utf8(c, font, bx + 14, y, bx + 120, name, t.fg);
                    let _ = draw_badge(c, font, bx + 120, y - 2, st, t.surface2, col, col);
                }

                draw_button(c, font, Rect::new(bx + 12, by + 352, 138, 28), "Refresh", t.surface2, t.accent, t.fg);
                draw_button(c, font, Rect::new(bx + 162, by + 352, 148, 28), "Launch V-Mail", t.surface2, t.ok, t.ok);
            }
            1 => {
                draw_text_utf8(c, font, bx + 12, by + 48, bx + bw - 12, "PID  STATE   NAME", t.accent);
                let mut row = 0i32;
                let max_r = ((bh - 76) / 19).max(1);
                for p in self.procs.iter() {
                    if p.state == 0 || row >= max_r {
                        continue;
                    }
                    let y = by + 70 + row * 19;
                    draw_u64_utf8(c, font, bx + 12, y, bx + 48, p.pid as u64, t.muted);
                    let (st, sc) = match p.state {
                        1 => ("ALIVE", t.ok),
                        3 => ("FAULT", t.bad),
                        _ => ("EXIT", t.muted),
                    };
                    draw_text_utf8(c, font, bx + 52, y, bx + 104, st, sc);
                    draw_text_utf8(c, font, bx + 108, y, bx + bw - 10, cstr_slice(&p.name), t.fg);
                    row += 1;
                }
            }
            2 => {
                draw_text_utf8(c, font, bx + 12, by + 48, bx + bw - 12, "SERVICE             PID", t.accent);
                let mut row = 0i32;
                let max_r = ((bh - 76) / 19).max(1);
                for s in self.svcs.iter() {
                    if s.used == 0 || row >= max_r {
                        continue;
                    }
                    let y = by + 70 + row * 19;
                    let nlen = (s.name_len as usize).min(s.name.len());
                    let sname = core::str::from_utf8(&s.name[..nlen]).unwrap_or("?");
                    draw_text_utf8(c, font, bx + 12, y, bx + bw - 54, sname, t.fg);
                    draw_u64_utf8(c, font, bx + bw - 46, y, bx + bw - 8, s.owner_pid as u64, t.ok);
                    row += 1;
                }
            }
            _ => {
                draw_text_utf8(c, font, bx + 12, by + 48, bx + bw - 12, "/data/etc/system.conf", t.accent);
                let txt = &self.conf_buf[..self.conf_len];
                let mut pos = 0usize;
                let mut row = 0i32;
                while pos < txt.len() && row < 13 {
                    let end = txt[pos..].iter().position(|&b| b == b'\n').map(|p| pos + p).unwrap_or(txt.len());
                    let line = core::str::from_utf8(&txt[pos..end.min(pos + 40)]).unwrap_or("");
                    draw_text_utf8(c, font, bx + 12, by + 72 + row * 18, bx + bw - 12, line, t.fg);
                    pos = end + 1;
                    row += 1;
                }
                draw_button(c, font, Rect::new(bx + 12, by + 346, 184, 30), "Save Horizon Conf", t.surface2, t.ok, t.ok);
            }
        }
    }

    fn draw_settings_body(&self, c: &mut Canvas<'_>, font: Option<&VfnFont<'_>>, bx: i32, by: i32, bw: i32, bh: i32) {
        let t = self.theme;
        c.fill_rect(bx, by, bw, bh, t.bg2);
        draw_tab_bar(c, font, &t, bx + 14, by + 10, &[("Display & IME", 126), ("Audio & Net", 126), ("System & Disk", 132)], self.set_tab);
        c.fill_rect(bx + 12, by + 46, bw - 24, 1, t.border);

        match self.set_tab {
            0 => {
                draw_text_utf8(c, font, bx + 20, by + 56, bx + bw - 20, "Appearance & Theme", t.accent);
                draw_toggle(c, font, &t, bx + 20, by + 82, t.dark, "Dark Horizon Mode (ThemeTokens)");
                draw_text_utf8(c, font, bx + 20, by + 118, bx + 180, "GOP Resolution:", t.muted);
                let x1 = draw_u64_utf8(c, font, bx + 182, by + 118, bx + 240, self.fb_w as u64, t.fg);
                let _ = draw_text_utf8(c, font, x1 + 2, by + 118, x1 + 20, "x", t.muted);
                draw_u64_utf8(c, font, x1 + 14, by + 118, bx + 320, self.fb_h as u64, t.fg);
                draw_text_utf8(c, font, bx + 20, by + 144, bx + bw - 20, "Font Engine: VFN1 Anti-Aliased (3893 glyphs, CJK+Latin)", t.ok);
                c.fill_rect(bx + 14, by + 174, bw - 28, 1, t.border);
                draw_text_utf8(c, font, bx + 20, by + 184, bx + bw - 20, "中文输入法 (Pinyin IME · Ctrl+Space)", t.accent);
                draw_toggle(c, font, &t, bx + 20, by + 208, self.ime.enabled, "Enable Simplified Chinese Pinyin IME");
            }
            1 => {
                draw_text_utf8(c, font, bx + 20, by + 58, bx + bw - 20, "Audio Hardware (VirtIO-Sound)", t.accent);
                draw_text_utf8(c, font, bx + 20, by + 84, bx + bw - 20, "Driver: virtio-sound MMIO (device_id=25)", t.fg);
                draw_text_utf8(c, font, bx + 20, by + 108, bx + bw - 20, "Network: VirtIO-Net SLIRP 10.0.2.15/24 -> GW 10.0.2.2", t.ok);
                draw_button(c, font, Rect::new(bx + 20, by + 140, 160, 30), "Test Audio Chime", t.surface2, t.accent, t.fg);
                let ast = core::str::from_utf8(&self.audio_status[..self.audio_status_len]).unwrap_or("Click Test Audio Chime to probe veltrix.media");
                draw_text_utf8(c, font, bx + 20, by + 186, bx + bw - 20, ast, t.muted);
            }
            _ => {
                draw_text_utf8(c, font, bx + 20, by + 58, bx + bw - 20, "Veltrix OS 0.3.0 — HORIZON (ARM64 Rust Microkernel)", t.accent);
                draw_text_utf8(c, font, bx + 20, by + 86, bx + bw - 20, "Virtual Disk Safety: Only authorized QEMU disk images touched.", t.ok);
                draw_text_utf8(c, font, bx + 20, by + 112, bx + bw - 20, "Host MacBook boot partition & SIP strictly untouched.", t.ok);
                draw_text_utf8(c, font, bx + 20, by + 142, bx + bw - 20, "Apps & Packages: VPK1 hot-install to /data/apps (no bootfs rebuild)", t.fg);
                draw_button(c, font, Rect::new(bx + 20, by + 210, 160, 30), "Save system.conf", t.surface2, t.ok, t.ok);
                draw_button(c, font, Rect::new(bx + 192, by + 210, 160, 30), "Open Disk Installer", t.surface2, t.accent, t.fg);
            }
        }
    }
}

fn evdev_to_key(code: u16, shift: bool, caps: bool, ctrl: bool) -> Option<i32> {
    match code {
        103 => return Some(WM_KEY_UP),
        108 => return Some(WM_KEY_DOWN),
        105 => return Some(WM_KEY_LEFT),
        106 => return Some(WM_KEY_RIGHT),
        102 => return Some(WM_KEY_HOME),
        107 => return Some(WM_KEY_END),
        104 => return Some(WM_KEY_PGUP),
        109 => return Some(WM_KEY_PGDN),
        111 => return Some(WM_KEY_DELETE),
        _ => {}
    }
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
            return Some((ch - b'a' + 1) as i32);
        }
        let upper = shift ^ caps;
        return Some(if upper { ch - 32 } else { ch } as i32);
    }
    let sym = match code {
        1 => 0x1b,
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
        14 => 0x08,
        15 => b'\t',
        26 => if shift { b'{' } else { b'[' },
        27 => if shift { b'}' } else { b']' },
        28 => b'\r',
        39 => if shift { b':' } else { b';' },
        40 => if shift { b'"' } else { b'\'' },
        41 => if shift { b'~' } else { b'`' },
        43 => if shift { b'|' } else { b'\\' },
        51 => if shift { b'<' } else { b',' },
        52 => if shift { b'>' } else { b'.' },
        53 => if shift { b'?' } else { b'/' },
        57 => b' ',
        96 => b'\r',
        _ => return None,
    };
    Some(sym as i32)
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
    st.cursor_x = (fi.width as i32) / 2;
    st.cursor_y = (fi.height as i32) / 2;
    st.wm_ep = wm_ep as u32;
    st.vfs_ep = wait_for_service("veltrix.vfs", 2000).unwrap_or(0);
    st.init_ep = wait_for_service("veltrix.init", 2000).unwrap_or(0);
    st.log_ep = wait_for_service("veltrix.log", 500).unwrap_or(0);

    if let Some(mf) = MappedFont::load_from_vfs(st.vfs_ep) {
        st.font = mf;
        print("[v_desktop] VFN1 AA Latin+CJK font loaded into shared SHM\n");
    } else {
        print("[v_desktop] WARN: /boot/fonts/vos_ui16.vfn missing, using 8x16 fallback\n");
    }

    // Read theme preference from /data/etc/system.conf if persisted
    if st.vfs_ep != 0 {
        st.load_system_conf();
        if let Ok(cfg) = core::str::from_utf8(&st.conf_buf[..st.conf_len]) {
            if cfg.contains("theme=light") {
                st.theme = ThemeTokens::light();
            }
        }
    }

    let term_w = ((fi.width as i32) * 58 / 100).clamp(520, 760);
    let mon_w = ((fi.width as i32) - term_w - 64).clamp(320, 440);
    let win_h = ((fi.height as i32) - 140).clamp(360, 520);
    st.open_or_focus_builtin(BuiltinKind::Monitor, "System Monitor", term_w + 42, 48, mon_w, win_h);
    st.open_or_focus_builtin(BuiltinKind::Terminal, "V-Shell Terminal", 24, 48, term_w, win_h);
    st.refresh_sys_stats();
    st.push_notif(0, "Veltrix Horizon", "0.3.0 Native Compositor online");
    st.render();

    print("[v_desktop] Veltrix Horizon 0.3.0 online (veltrix.wm registered)\n");
    if let Some(fed_ep) = wait_for_service(FED_SVC_NAME, 200) {
        let mut fbuf = [0u8; 256];
        let _ = fed_call_shm(fed_ep, FED_OP_NODE_LIST, &[], &mut fbuf);
        let _ = cap_close(fed_ep);
    }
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
