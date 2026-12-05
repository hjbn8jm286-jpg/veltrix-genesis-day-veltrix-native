#![allow(dead_code)]

//! VOS Native UI Toolkit (`libveltrix::ui`) — Horizon 0.3.0
//! Reusable `#![no_std]` widget, theme, icon, clipboard, IME, dialog, and window runtime
//! shared across `v_desktop` and all native EL0 applications.

use crate::font::{draw_text_utf8, measure_text_utf8, MappedFont, VfnFont};
use crate::gfx::Canvas;
use crate::ime::{ImeKeyResult, PinyinIme, IME_PAGE_SIZE};
use crate::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

impl Rect {
    pub const fn new(x: i32, y: i32, w: i32, h: i32) -> Self {
        Self { x, y, w, h }
    }

    #[inline]
    pub fn contains(&self, px: i32, py: i32) -> bool {
        px >= self.x && px < self.x + self.w && py >= self.y && py < self.y + self.h
    }

    pub fn inset(&self, d: i32) -> Self {
        Self {
            x: self.x + d,
            y: self.y + d,
            w: (self.w - 2 * d).max(0),
            h: (self.h - 2 * d).max(0),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ThemeMode {
    Dark = 1,
    Light = 0,
}

#[derive(Clone, Copy)]
pub struct ThemeTokens {
    pub dark: bool,
    pub bg: u32,
    pub bg2: u32,
    pub surface: u32,
    pub surface2: u32,
    pub hover: u32,
    pub border: u32,
    pub border_focus: u32,
    pub fg: u32,
    pub muted: u32,
    pub accent: u32,
    pub accent2: u32,
    pub gold: u32,
    pub ok: u32,
    pub warn: u32,
    pub bad: u32,
    pub term_bg: u32,
    pub title_bg: u32,
    pub selection: u32,
    pub on_accent: u32,
}

impl ThemeTokens {
    pub const fn dark() -> Self {
        Self {
            dark: true,
            bg: 0x090d16,
            bg2: 0x0f1626,
            surface: 0x151e33,
            surface2: 0x1d2944,
            hover: 0x243456,
            border: 0x2b3c61,
            border_focus: 0x5da4ff,
            fg: 0xedf2fc,
            muted: 0x8ea2c7,
            accent: 0x5da4ff,
            accent2: 0xa78bfa,
            gold: 0xf5c451,
            ok: 0x34d399,
            warn: 0xfbbf24,
            bad: 0xf87171,
            term_bg: 0x070b14,
            title_bg: 0x172138,
            selection: 0x294b7d,
            on_accent: 0x07101f,
        }
    }

    pub const fn light() -> Self {
        Self {
            dark: false,
            bg: 0xeef2f7,
            bg2: 0xf7f9fc,
            surface: 0xffffff,
            surface2: 0xe5ebf5,
            hover: 0xd8e2f0,
            border: 0xc5d1e3,
            border_focus: 0x2563eb,
            fg: 0x141d2e,
            muted: 0x5c6d87,
            accent: 0x2563eb,
            accent2: 0x7c3aed,
            gold: 0xd97706,
            ok: 0x059669,
            warn: 0xd97706,
            bad: 0xdc2626,
            term_bg: 0x101726,
            title_bg: 0xf0f4fa,
            selection: 0xc7dcff,
            on_accent: 0xffffff,
        }
    }

    pub const fn from_dark(dark: bool) -> Self {
        if dark {
            Self::dark()
        } else {
            Self::light()
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum UiIcon {
    Apps,
    Terminal,
    Folder,
    File,
    Mail,
    Coins,
    Shield,
    Video,
    Settings,
    Package,
    Bell,
    Lock,
    Send,
    Search,
    Check,
    Warn,
    Close,
    Minimize,
    Maximize,
    Refresh,
    Sun,
    Moon,
}

/// Crisp geometric vector-style 14x14 icons rendered purely in native Rust.
pub fn draw_icon(c: &mut Canvas<'_>, icon: UiIcon, x: i32, y: i32, color: u32) {
    match icon {
        UiIcon::Apps => {
            for r in 0..2 {
                for k in 0..2 {
                    c.fill_rect(x + 2 + k * 6, y + 2 + r * 6, 4, 4, color);
                }
            }
        }
        UiIcon::Terminal => {
            c.stroke_rect(x + 1, y + 2, 12, 10, 1, color);
            c.fill_rect(x + 3, y + 4, 2, 2, color);
            c.fill_rect(x + 5, y + 6, 2, 2, color);
            c.fill_rect(x + 3, y + 8, 2, 2, color);
            c.fill_rect(x + 8, y + 8, 3, 2, color);
        }
        UiIcon::Folder => {
            c.fill_rect(x + 1, y + 2, 5, 2, color);
            c.fill_rect(x + 1, y + 4, 12, 8, color);
            c.fill_rect(x + 2, y + 5, 10, 6, color ^ 0x141414);
        }
        UiIcon::File => {
            c.stroke_rect(x + 2, y + 1, 10, 12, 1, color);
            c.fill_rect(x + 4, y + 4, 6, 1, color);
            c.fill_rect(x + 4, y + 7, 6, 1, color);
            c.fill_rect(x + 4, y + 10, 4, 1, color);
        }
        UiIcon::Mail => {
            c.stroke_rect(x + 1, y + 3, 12, 8, 1, color);
            c.put_px(x + 2, y + 4, color);
            c.put_px(x + 3, y + 5, color);
            c.put_px(x + 4, y + 6, color);
            c.fill_rect(x + 5, y + 7, 4, 1, color);
            c.put_px(x + 9, y + 6, color);
            c.put_px(x + 10, y + 5, color);
            c.put_px(x + 11, y + 4, color);
        }
        UiIcon::Coins => {
            c.stroke_rect(x + 2, y + 2, 8, 8, 1, color);
            c.stroke_rect(x + 5, y + 5, 7, 7, 1, color);
            c.fill_rect(x + 5, y + 5, 2, 2, color);
        }
        UiIcon::Shield => {
            c.fill_rect(x + 2, y + 2, 10, 2, color);
            c.fill_rect(x + 2, y + 4, 1, 5, color);
            c.fill_rect(x + 11, y + 4, 1, 5, color);
            c.fill_rect(x + 3, y + 9, 8, 1, color);
            c.fill_rect(x + 5, y + 10, 4, 2, color);
            c.fill_rect(x + 6, y + 12, 2, 1, color);
            c.fill_rect(x + 6, y + 5, 2, 3, color);
        }
        UiIcon::Video => {
            c.stroke_rect(x + 1, y + 3, 8, 8, 1, color);
            c.fill_rect(x + 10, y + 5, 2, 4, color);
            c.fill_rect(x + 12, y + 4, 1, 6, color);
        }
        UiIcon::Settings => {
            c.stroke_rect(x + 4, y + 4, 6, 6, 1, color);
            c.fill_rect(x + 6, y + 1, 2, 2, color);
            c.fill_rect(x + 6, y + 11, 2, 2, color);
            c.fill_rect(x + 1, y + 6, 2, 2, color);
            c.fill_rect(x + 11, y + 6, 2, 2, color);
        }
        UiIcon::Package => {
            c.stroke_rect(x + 2, y + 2, 10, 10, 1, color);
            c.fill_rect(x + 2, y + 6, 10, 1, color);
            c.fill_rect(x + 6, y + 2, 2, 4, color);
        }
        UiIcon::Bell => {
            c.fill_rect(x + 5, y + 2, 4, 2, color);
            c.fill_rect(x + 3, y + 4, 8, 5, color);
            c.fill_rect(x + 2, y + 9, 10, 2, color);
            c.fill_rect(x + 6, y + 11, 2, 2, color);
        }
        UiIcon::Lock => {
            c.stroke_rect(x + 4, y + 2, 6, 5, 1, color);
            c.fill_rect(x + 2, y + 6, 10, 6, color);
        }
        UiIcon::Send => {
            c.fill_rect(x + 2, y + 3, 4, 2, color);
            c.fill_rect(x + 6, y + 5, 5, 2, color);
            c.fill_rect(x + 10, y + 6, 2, 2, color);
            c.fill_rect(x + 6, y + 7, 5, 2, color);
            c.fill_rect(x + 2, y + 9, 4, 2, color);
        }
        UiIcon::Search => {
            c.stroke_rect(x + 2, y + 2, 7, 7, 1, color);
            c.put_px(x + 9, y + 9, color);
            c.put_px(x + 10, y + 10, color);
            c.put_px(x + 11, y + 11, color);
        }
        UiIcon::Check => {
            c.fill_rect(x + 2, y + 7, 2, 2, color);
            c.fill_rect(x + 4, y + 9, 2, 2, color);
            c.fill_rect(x + 6, y + 7, 2, 2, color);
            c.fill_rect(x + 8, y + 5, 2, 2, color);
            c.fill_rect(x + 10, y + 3, 2, 2, color);
        }
        UiIcon::Warn => {
            c.fill_rect(x + 6, y + 2, 2, 7, color);
            c.fill_rect(x + 6, y + 10, 2, 2, color);
        }
        UiIcon::Close => {
            for d in 0..8 {
                c.put_px(x + 3 + d, y + 3 + d, color);
                c.put_px(x + 10 - d, y + 3 + d, color);
            }
        }
        UiIcon::Minimize => {
            c.fill_rect(x + 3, y + 10, 8, 2, color);
        }
        UiIcon::Maximize => {
            c.stroke_rect(x + 3, y + 3, 8, 8, 1, color);
            c.fill_rect(x + 3, y + 3, 8, 2, color);
        }
        UiIcon::Refresh => {
            c.stroke_rect(x + 3, y + 3, 8, 8, 1, color);
            c.fill_rect(x + 9, y + 2, 3, 3, color);
        }
        UiIcon::Sun => {
            c.fill_rect(x + 5, y + 5, 4, 4, color);
            c.fill_rect(x + 6, y + 2, 2, 2, color);
            c.fill_rect(x + 6, y + 10, 2, 2, color);
            c.fill_rect(x + 2, y + 6, 2, 2, color);
            c.fill_rect(x + 10, y + 6, 2, 2, color);
        }
        UiIcon::Moon => {
            c.fill_rect(x + 4, y + 3, 5, 2, color);
            c.fill_rect(x + 3, y + 5, 4, 4, color);
            c.fill_rect(x + 4, y + 9, 6, 2, color);
        }
    }
}

pub fn draw_card(c: &mut Canvas<'_>, r: Rect, bg: u32, border: u32) {
    c.fill_card(r.x, r.y, r.w, r.h, bg, border);
}

pub fn draw_button(
    c: &mut Canvas<'_>,
    font: Option<&VfnFont<'_>>,
    r: Rect,
    label: &str,
    bg: u32,
    border: u32,
    fg: u32,
) {
    c.fill_card(r.x, r.y, r.w, r.h, bg, border);
    let tw = measure_text_utf8(font, label);
    let tx = r.x + ((r.w - tw) / 2).max(6);
    let ty = r.y + ((r.h - 16) / 2).max(2);
    draw_text_utf8(c, font, tx, ty, r.x + r.w - 4, label, fg);
}

pub fn draw_button_icon(
    c: &mut Canvas<'_>,
    font: Option<&VfnFont<'_>>,
    r: Rect,
    icon: UiIcon,
    label: &str,
    bg: u32,
    border: u32,
    fg: u32,
    icon_color: u32,
) {
    c.fill_card(r.x, r.y, r.w, r.h, bg, border);
    draw_icon(c, icon, r.x + 7, r.y + ((r.h - 14) / 2).max(2), icon_color);
    draw_text_utf8(
        c,
        font,
        r.x + 24,
        r.y + ((r.h - 16) / 2).max(2),
        r.x + r.w - 4,
        label,
        fg,
    );
}

pub fn draw_badge(
    c: &mut Canvas<'_>,
    font: Option<&VfnFont<'_>>,
    x: i32,
    y: i32,
    label: &str,
    bg: u32,
    border: u32,
    fg: u32,
) -> i32 {
    let tw = measure_text_utf8(font, label);
    let w = tw + 14;
    c.fill_card(x, y, w, 20, bg, border);
    draw_text_utf8(c, font, x + 7, y + 2, x + w - 4, label, fg);
    w
}

pub fn draw_tab_bar(
    c: &mut Canvas<'_>,
    font: Option<&VfnFont<'_>>,
    theme: &ThemeTokens,
    x: i32,
    y: i32,
    tabs: &[(&str, i32)],
    active: usize,
) {
    let mut cx = x;
    for (i, &(label, w)) in tabs.iter().enumerate() {
        let on = i == active;
        let bg = if on { theme.accent } else { theme.surface2 };
        let fg = if on { theme.on_accent } else { theme.fg };
        let bd = if on { theme.accent } else { theme.border };
        draw_button(c, font, Rect::new(cx, y, w, 28), label, bg, bd, fg);
        cx += w + 6;
    }
}

pub fn draw_toggle(
    c: &mut Canvas<'_>,
    font: Option<&VfnFont<'_>>,
    theme: &ThemeTokens,
    x: i32,
    y: i32,
    on: bool,
    label: &str,
) {
    let track_bg = if on { theme.ok } else { theme.surface2 };
    c.fill_card(x, y + 2, 36, 18, track_bg, theme.border);
    let kx = if on { x + 20 } else { x + 2 };
    c.fill_card(kx, y + 4, 14, 14, theme.fg, theme.border);
    if !label.is_empty() {
        draw_text_utf8(c, font, x + 44, y + 2, x + 260, label, theme.fg);
    }
}

pub fn draw_progress(
    c: &mut Canvas<'_>,
    theme: &ThemeTokens,
    r: Rect,
    pct: u32,
    fill_color: u32,
) {
    c.fill_card(r.x, r.y, r.w, r.h, theme.bg2, theme.border);
    let clamped = pct.min(100) as i32;
    let fw = ((r.w - 4) * clamped) / 100;
    if fw > 0 {
        c.fill_rect(r.x + 2, r.y + 2, fw, (r.h - 4).max(2), fill_color);
    }
}

pub fn draw_scrollbar(
    c: &mut Canvas<'_>,
    theme: &ThemeTokens,
    track: Rect,
    offset: i32,
    view_h: i32,
    content_h: i32,
) {
    if content_h <= view_h || track.h < 12 {
        return;
    }
    c.fill_rect(track.x, track.y, track.w, track.h, theme.bg);
    let thumb_h = ((track.h * view_h) / content_h.max(1)).clamp(16, track.h);
    let max_off = (content_h - view_h).max(1);
    let max_ty = (track.h - thumb_h).max(1);
    let ty = track.y + (offset.clamp(0, max_off) * max_ty) / max_off;
    c.fill_card(track.x + 1, ty, (track.w - 2).max(4), thumb_h, theme.border_focus, theme.border);
}

#[derive(Clone, Copy)]
pub struct ScrollState {
    pub offset: i32,
    pub selected: usize,
}

impl ScrollState {
    pub const fn new() -> Self {
        Self {
            offset: 0,
            selected: 0,
        }
    }

    pub fn wheel(&mut self, delta: i32, step: i32, view_h: i32, content_h: i32) {
        let max_off = (content_h - view_h).max(0);
        // Evdev REL_WHEEL > 0 scrolls up (decreases offset)
        self.offset = (self.offset - delta * step).clamp(0, max_off);
    }

    pub fn clamp(&mut self, view_h: i32, content_h: i32) {
        let max_off = (content_h - view_h).max(0);
        self.offset = self.offset.clamp(0, max_off);
    }
}

// ---- Compositor Clipboard & System Service Helpers ----

pub fn wm_clipboard_set(wm_ep: u32, text: &[u8]) -> i64 {
    if wm_ep == 0 {
        return E_NOTFOUND;
    }
    let len = text.len().min(4096);
    if len <= 44 {
        let mut req = IpcMsg::empty();
        req.tag = WM_OP_CLIPBOARD_SET;
        req.data[0..4].copy_from_slice(&(len as u32).to_le_bytes());
        req.data[4..4 + len].copy_from_slice(&text[..len]);
        req.len = (4 + len) as u32;
        let mut rep = IpcMsg::empty();
        let rc = ipc_call(wm_ep, &req, &mut rep);
        return if rc < 0 { rc } else { rep.tag as i64 };
    }
    let shm = shm_create(len.max(4096));
    if shm <= 0 {
        return E_NOMEM;
    }
    let shm_cap = shm as u32;
    let va = shm_map(shm_cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
    if va <= 0 {
        let _ = cap_close(shm_cap);
        return E_FAULT;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(text.as_ptr(), va as usize as *mut u8, len);
    }
    let _ = shm_unmap(va as usize);
    let ro = cap_derive(shm_cap, RIGHT_SHM_READ | RIGHT_GRANT);
    let _ = cap_close(shm_cap);
    if ro <= 0 {
        return E_PERM;
    }
    let mut req = IpcMsg::empty();
    req.tag = WM_OP_CLIPBOARD_SET;
    req.cap = ro as u32;
    req.data[0..4].copy_from_slice(&(len as u32).to_le_bytes());
    req.len = 4;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(wm_ep, &req, &mut rep);
    let _ = cap_close(ro as u32);
    if rc < 0 { rc } else { rep.tag as i64 }
}

pub fn wm_clipboard_get(wm_ep: u32, out: &mut [u8]) -> usize {
    if wm_ep == 0 || out.is_empty() {
        return 0;
    }
    if out.len() <= 44 {
        let mut req = IpcMsg::empty();
        req.tag = WM_OP_CLIPBOARD_GET;
        req.data[0..4].copy_from_slice(&(out.len() as u32).to_le_bytes());
        req.len = 4;
        let mut rep = IpcMsg::empty();
        if ipc_call(wm_ep, &req, &mut rep) == E_OK && rep.tag == 0 && rep.len >= 4 {
            let n = (u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]])
                as usize)
                .min(out.len())
                .min(44);
            out[..n].copy_from_slice(&rep.data[4..4 + n]);
            return n;
        }
        return 0;
    }
    let shm = shm_create(4096);
    if shm <= 0 {
        return 0;
    }
    let shm_cap = shm as u32;
    let mut req = IpcMsg::empty();
    req.tag = WM_OP_CLIPBOARD_GET;
    req.cap = shm_cap;
    req.data[0..4].copy_from_slice(&(out.len().min(4096) as u32).to_le_bytes());
    req.len = 4;
    let mut rep = IpcMsg::empty();
    let mut copied = 0usize;
    if ipc_call(wm_ep, &req, &mut rep) == E_OK && rep.tag == 0 && rep.len >= 4 {
        let n = (u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]) as usize)
            .min(out.len())
            .min(4096);
        if n > 0 {
            let va = shm_map(shm_cap, 0, SHM_MAP_READ);
            if va > 0 {
                unsafe {
                    core::ptr::copy_nonoverlapping(va as usize as *const u8, out.as_mut_ptr(), n);
                }
                let _ = shm_unmap(va as usize);
                copied = n;
            }
        }
    }
    let _ = cap_close(shm_cap);
    copied
}

pub fn wm_notify(wm_ep: u32, level: u32, title: &str, body: &str) -> i64 {
    if wm_ep == 0 {
        return E_NOTFOUND;
    }
    let tb = title.as_bytes();
    let bb = body.as_bytes();
    let tlen = tb.len().min(16);
    let blen = bb.len().min(20);
    let mut req = IpcMsg::empty();
    req.tag = WM_OP_NOTIFY;
    req.data[0..4].copy_from_slice(&level.to_le_bytes());
    req.data[4..8].copy_from_slice(&(tlen as u32).to_le_bytes());
    req.data[8..12].copy_from_slice(&(blen as u32).to_le_bytes());
    req.data[12..12 + tlen].copy_from_slice(&tb[..tlen]);
    req.data[12 + tlen..12 + tlen + blen].copy_from_slice(&bb[..blen]);
    req.len = (12 + tlen + blen) as u32;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(wm_ep, &req, &mut rep);
    if rc < 0 { rc } else { rep.tag as i64 }
}

pub fn wm_get_theme(wm_ep: u32) -> (bool, u32, u32) {
    if wm_ep == 0 {
        return (true, 1024, 768);
    }
    let mut req = IpcMsg::empty();
    req.tag = WM_OP_GET_THEME;
    let mut rep = IpcMsg::empty();
    if ipc_call(wm_ep, &req, &mut rep) == E_OK && rep.tag == 0 && rep.len >= 12 {
        let dark = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]) != 0;
        let w = u32::from_le_bytes([rep.data[4], rep.data[5], rep.data[6], rep.data[7]]);
        let h = u32::from_le_bytes([rep.data[8], rep.data[9], rep.data[10], rep.data[11]]);
        (dark, w, h)
    } else {
        (true, 1024, 768)
    }
}

pub fn wm_set_theme(wm_ep: u32, dark: bool) -> i64 {
    if wm_ep == 0 {
        return E_NOTFOUND;
    }
    let mut req = IpcMsg::empty();
    req.tag = WM_OP_SET_THEME;
    req.data[0..4].copy_from_slice(&(dark as u32).to_le_bytes());
    req.len = 4;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(wm_ep, &req, &mut rep);
    if rc < 0 { rc } else { rep.tag as i64 }
}

// ---- Reusable UTF-8 / CJK / IME / Selection / Clipboard TextField ----

#[derive(Clone, Copy)]
pub struct TextField<const N: usize> {
    pub buf: [u8; N],
    pub len: usize,
    pub cursor: usize,
    pub sel_anchor: Option<usize>,
    pub scroll_x: i32,
    pub masked: bool,
    pub multiline: bool,
}

impl<const N: usize> TextField<N> {
    pub const fn new(masked: bool, multiline: bool) -> Self {
        Self {
            buf: [0; N],
            len: 0,
            cursor: 0,
            sel_anchor: None,
            scroll_x: 0,
            masked,
            multiline,
        }
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }

    pub fn set_text(&mut self, s: &str) {
        let b = s.as_bytes();
        let mut n = b.len().min(N);
        while n > 0 && !core::str::from_utf8(&b[..n]).is_ok() {
            n -= 1;
        }
        self.buf[..n].copy_from_slice(&b[..n]);
        self.len = n;
        self.cursor = n;
        self.sel_anchor = None;
        self.scroll_x = 0;
    }

    pub fn clear(&mut self) {
        self.len = 0;
        self.cursor = 0;
        self.sel_anchor = None;
        self.scroll_x = 0;
    }

    pub fn selection_range(&self) -> Option<(usize, usize)> {
        let a = self.sel_anchor?;
        if a == self.cursor {
            None
        } else if a < self.cursor {
            Some((a.min(self.len), self.cursor.min(self.len)))
        } else {
            Some((self.cursor.min(self.len), a.min(self.len)))
        }
    }

    pub fn delete_selection(&mut self) -> bool {
        let Some((s, e)) = self.selection_range() else {
            return false;
        };
        let tail = self.len - e;
        for i in 0..tail {
            self.buf[s + i] = self.buf[e + i];
        }
        self.len -= e - s;
        self.cursor = s;
        self.sel_anchor = None;
        true
    }

    pub fn insert_str(&mut self, s: &str) {
        let _ = self.delete_selection();
        let b = s.as_bytes();
        if b.is_empty() || self.len + b.len() > N {
            return;
        }
        let pos = self.cursor.min(self.len);
        for i in (pos..self.len).rev() {
            self.buf[i + b.len()] = self.buf[i];
        }
        self.buf[pos..pos + b.len()].copy_from_slice(b);
        self.len += b.len();
        self.cursor = pos + b.len();
        self.sel_anchor = None;
    }

    fn prev_char_boundary(&self, idx: usize) -> usize {
        if idx == 0 {
            return 0;
        }
        let mut i = idx.saturating_sub(1).min(self.len);
        while i > 0 && (self.buf[i] & 0xC0) == 0x80 {
            i -= 1;
        }
        i
    }

    fn next_char_boundary(&self, idx: usize) -> usize {
        if idx >= self.len {
            return self.len;
        }
        let mut i = idx + 1;
        while i < self.len && (self.buf[i] & 0xC0) == 0x80 {
            i += 1;
        }
        i
    }

    /// Returns `true` if Enter was pressed in single-line mode (submit signal).
    pub fn handle_key(
        &mut self,
        key: i32,
        mods: u32,
        wm_ep: u32,
        mut ime: Option<&mut PinyinIme>,
    ) -> bool {
        let ctrl = (mods & WM_KEY_MOD_CTRL) != 0;
        let shift = (mods & WM_KEY_MOD_SHIFT) != 0;

        // 1. Optional Pinyin IME preedit handling
        if let Some(ref mut engine) = ime {
            match engine.process_key(key, mods) {
                ImeKeyResult::Consumed => return false,
                ImeKeyResult::Commit(txt) => {
                    self.insert_str(txt);
                    return false;
                }
                ImeKeyResult::CommitOwned(arr, n) => {
                    if let Ok(s) = core::str::from_utf8(&arr[..n]) {
                        self.insert_str(s);
                    }
                    return false;
                }
                ImeKeyResult::Ignored => {}
            }
        }

        // 2. Clipboard & selection shortcuts
        if ctrl {
            match key {
                1 | 97 | 65 => {
                    // Ctrl+A
                    self.sel_anchor = Some(0);
                    self.cursor = self.len;
                    return false;
                }
                3 | 99 | 67 => {
                    // Ctrl+C
                    if let Some((s, e)) = self.selection_range() {
                        if !self.masked {
                            let _ = wm_clipboard_set(wm_ep, &self.buf[s..e]);
                        }
                    }
                    return false;
                }
                24 | 120 | 88 => {
                    // Ctrl+X
                    if let Some((s, e)) = self.selection_range() {
                        if !self.masked {
                            let _ = wm_clipboard_set(wm_ep, &self.buf[s..e]);
                            let _ = self.delete_selection();
                        }
                    }
                    return false;
                }
                22 | 118 | 86 => {
                    // Ctrl+V
                    let mut clip = [0u8; 256];
                    let got = wm_clipboard_get(wm_ep, &mut clip);
                    if got > 0 {
                        if let Ok(s) = core::str::from_utf8(&clip[..got]) {
                            self.insert_str(s);
                        }
                    }
                    return false;
                }
                _ => return false,
            }
        }

        // 3. Navigation & editing
        match key {
            WM_KEY_LEFT => {
                if shift && self.sel_anchor.is_none() {
                    self.sel_anchor = Some(self.cursor);
                } else if !shift {
                    self.sel_anchor = None;
                }
                self.cursor = self.prev_char_boundary(self.cursor);
            }
            WM_KEY_RIGHT => {
                if shift && self.sel_anchor.is_none() {
                    self.sel_anchor = Some(self.cursor);
                } else if !shift {
                    self.sel_anchor = None;
                }
                self.cursor = self.next_char_boundary(self.cursor);
            }
            WM_KEY_HOME => {
                if shift && self.sel_anchor.is_none() {
                    self.sel_anchor = Some(self.cursor);
                } else if !shift {
                    self.sel_anchor = None;
                }
                self.cursor = 0;
            }
            WM_KEY_END => {
                if shift && self.sel_anchor.is_none() {
                    self.sel_anchor = Some(self.cursor);
                } else if !shift {
                    self.sel_anchor = None;
                }
                self.cursor = self.len;
            }
            0x08 | 0x7f => {
                if !self.delete_selection() && self.cursor > 0 {
                    let prev = self.prev_char_boundary(self.cursor);
                    let diff = self.cursor - prev;
                    for i in self.cursor..self.len {
                        self.buf[i - diff] = self.buf[i];
                    }
                    self.len -= diff;
                    self.cursor = prev;
                }
            }
            WM_KEY_DELETE => {
                if !self.delete_selection() && self.cursor < self.len {
                    let next = self.next_char_boundary(self.cursor);
                    let diff = next - self.cursor;
                    for i in next..self.len {
                        self.buf[i - diff] = self.buf[i];
                    }
                    self.len -= diff;
                }
            }
            0x0a | 0x0d => {
                if self.multiline {
                    self.insert_str("\n");
                } else {
                    return true;
                }
            }
            k if k >= 0x20 && k < 0x7f => {
                let ch = [k as u8];
                if let Ok(s) = core::str::from_utf8(&ch) {
                    self.insert_str(s);
                }
            }
            _ => {}
        }
        false
    }

    pub fn handle_click(&mut self, font: Option<&VfnFont<'_>>, r: Rect, px: i32) {
        if !r.contains(px, r.y + r.h / 2) {
            return;
        }
        let rel_x = px - (r.x + 8) + self.scroll_x;
        let s = self.as_str();
        let mut cx = 0i32;
        let mut chosen = self.len;
        for (idx, ch) in s.char_indices() {
            let adv = if self.masked {
                measure_text_utf8(font, "*")
            } else if let Some(f) = font {
                f.char_advance(ch)
            } else {
                8
            };
            if cx + adv / 2 >= rel_x {
                chosen = idx;
                break;
            }
            cx += adv;
        }
        self.cursor = chosen;
        self.sel_anchor = None;
    }

    pub fn draw(
        &mut self,
        c: &mut Canvas<'_>,
        font: Option<&VfnFont<'_>>,
        theme: &ThemeTokens,
        r: Rect,
        focused: bool,
        placeholder: &str,
        ime: Option<&PinyinIme>,
    ) {
        let bd = if focused { theme.border_focus } else { theme.border };
        c.fill_card(r.x, r.y, r.w, r.h, theme.bg2, bd);

        if self.len == 0 && !placeholder.is_empty() && !focused {
            draw_text_utf8(c, font, r.x + 8, r.y + ((r.h - 16) / 2).max(4), r.x + r.w - 8, placeholder, theme.muted);
            return;
        }

        if self.multiline {
            let line_h = 18;
            let max_w = (r.w - 16).max(32);
            let mut x = r.x + 8;
            let mut y = r.y + 6;
            let s = self.as_str();
            let sel = self.selection_range();
            let mut cur_x = x;
            let mut cur_y = y;

            for (idx, ch) in s.char_indices() {
                if ch == '\n' {
                    if idx == self.cursor {
                        cur_x = x;
                        cur_y = y;
                    }
                    x = r.x + 8;
                    y += line_h;
                    if y + line_h > r.y + r.h - 4 {
                        break;
                    }
                    continue;
                }
                let adv = if let Some(f) = font { f.char_advance(ch) } else { 8 };
                if x - (r.x + 8) + adv > max_w {
                    x = r.x + 8;
                    y += line_h;
                    if y + line_h > r.y + r.h - 4 {
                        break;
                    }
                }
                if let Some((sa, sb)) = sel {
                    if idx >= sa && idx < sb {
                        c.fill_rect(x, y, adv, 16, theme.selection);
                    }
                }
                if idx == self.cursor {
                    cur_x = x;
                    cur_y = y;
                }
                let mut tmp = [0u8; 4];
                let cs = ch.encode_utf8(&mut tmp);
                draw_text_utf8(c, font, x, y, r.x + r.w - 6, cs, theme.fg);
                x += adv;
            }
            if self.cursor >= self.len {
                cur_x = x;
                cur_y = y;
            }
            if focused && cur_y + 15 <= r.y + r.h - 2 {
                c.fill_rect(cur_x, cur_y + 1, 2, 14, theme.accent);
            }
            if focused {
                if let Some(engine) = ime {
                    draw_ime_popup(c, font, theme, engine, cur_x, cur_y + 18);
                }
            }
            return;
        }

        // Single-line scrolling & selection
        let text_y = r.y + ((r.h - 16) / 2).max(2);
        let vis_w = (r.w - 16).max(16);
        let prefix = &self.as_str()[..self.cursor.min(self.len)];
        let cursor_px = if self.masked {
            (prefix.chars().count() as i32) * 8
        } else {
            measure_text_utf8(font, prefix)
        };
        if cursor_px - self.scroll_x > vis_w - 6 {
            self.scroll_x = cursor_px - vis_w + 6;
        } else if cursor_px - self.scroll_x < 0 {
            self.scroll_x = cursor_px;
        }

        let mut x = r.x + 8 - self.scroll_x;
        let sel = self.selection_range();
        for (idx, ch) in self.as_str().char_indices() {
            let adv = if self.masked {
                8
            } else if let Some(f) = font {
                f.char_advance(ch)
            } else {
                8
            };
            if x + adv > r.x + 6 && x < r.x + r.w - 6 {
                if let Some((sa, sb)) = sel {
                    if idx >= sa && idx < sb {
                        c.fill_rect(x.max(r.x + 4), text_y, adv, 16, theme.selection);
                    }
                }
                if self.masked {
                    draw_text_utf8(c, font, x, text_y, r.x + r.w - 6, "*", theme.fg);
                } else {
                    let mut tmp = [0u8; 4];
                    let cs = ch.encode_utf8(&mut tmp);
                    if let Some(f) = font {
                        f.draw_str_clipped(c, x, text_y, cs, theme.fg, r.x + 6, r.y + 2, r.x + r.w - 6, r.y + r.h - 2);
                    } else {
                        draw_text_utf8(c, None, x, text_y, r.x + r.w - 6, cs, theme.fg);
                    }
                }
            }
            x += adv;
        }
        if focused {
            let cx = (r.x + 8 + cursor_px - self.scroll_x).clamp(r.x + 6, r.x + r.w - 8);
            c.fill_rect(cx, text_y + 1, 2, 14, theme.accent);
            if let Some(engine) = ime {
                draw_ime_popup(c, font, theme, engine, cx, r.y + r.h + 2);
            }
        }
    }
}

pub fn draw_ime_popup(
    c: &mut Canvas<'_>,
    font: Option<&VfnFont<'_>>,
    theme: &ThemeTokens,
    ime: &PinyinIme,
    anchor_x: i32,
    anchor_y: i32,
) {
    if !ime.enabled || ime.preedit_len == 0 {
        return;
    }
    let w = 246;
    let h = 44;
    let x = anchor_x.clamp(4, (c.width - w - 4).max(4));
    let y = if anchor_y + h > c.height {
        (anchor_y - h - 22).max(4)
    } else {
        anchor_y
    };
    c.fill_card(x, y, w, h, theme.surface, theme.accent);
    draw_text_utf8(c, font, x + 8, y + 3, x + w - 8, ime.preedit_str(), theme.accent);
    let mut cands = [""; IME_PAGE_SIZE];
    let n = ime.current_candidates(&mut cands);
    let mut cx = x + 8;
    for i in 0..n {
        let mut lbl = [b' '; 16];
        lbl[0] = b'1' + (i as u8);
        lbl[1] = b'.';
        let cb = cands[i].as_bytes();
        let copy = cb.len().min(13);
        lbl[2..2 + copy].copy_from_slice(&cb[..copy]);
        let s = core::str::from_utf8(&lbl[..2 + copy]).unwrap_or("");
        let col = if i == 0 { theme.gold } else { theme.fg };
        let next_x = draw_text_utf8(c, font, cx, y + 22, x + w - 6, s, col);
        cx = next_x + 8;
    }
}

// ---- Context Menu, Modal Dialog, and Native V-FS File Picker ----

#[derive(Clone, Copy)]
pub struct ContextMenu {
    pub open: bool,
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub labels: [[u8; 24]; 6],
    pub lens: [usize; 6],
    pub count: usize,
}

impl ContextMenu {
    pub const fn new() -> Self {
        Self {
            open: false,
            x: 0,
            y: 0,
            w: 168,
            labels: [[0; 24]; 6],
            lens: [0; 6],
            count: 0,
        }
    }

    pub fn show(&mut self, x: i32, y: i32, items: &[&str]) {
        self.open = true;
        self.x = x;
        self.y = y;
        self.count = items.len().min(6);
        for i in 0..self.count {
            let b = items[i].as_bytes();
            let n = b.len().min(24);
            self.labels[i][..n].copy_from_slice(&b[..n]);
            self.lens[i] = n;
        }
    }

    pub fn close(&mut self) {
        self.open = false;
    }

    pub fn hit(&self, px: i32, py: i32) -> Option<usize> {
        if !self.open || self.count == 0 {
            return None;
        }
        let h = (self.count as i32) * 26 + 8;
        if px >= self.x && px < self.x + self.w && py >= self.y && py < self.y + h {
            let row = (py - self.y - 4) / 26;
            if row >= 0 && (row as usize) < self.count {
                return Some(row as usize);
            }
        }
        None
    }

    pub fn draw(&self, c: &mut Canvas<'_>, font: Option<&VfnFont<'_>>, theme: &ThemeTokens) {
        if !self.open || self.count == 0 {
            return;
        }
        let h = (self.count as i32) * 26 + 8;
        let rx = self.x.clamp(4, (c.width - self.w - 4).max(4));
        let ry = self.y.clamp(4, (c.height - h - 4).max(4));
        c.fill_card(rx, ry, self.w, h, theme.surface, theme.accent);
        for i in 0..self.count {
            let s = core::str::from_utf8(&self.labels[i][..self.lens[i]]).unwrap_or("");
            draw_text_utf8(c, font, rx + 12, ry + 7 + (i as i32) * 26, rx + self.w - 8, s, theme.fg);
        }
    }
}

#[derive(Clone, Copy)]
pub struct ModalDialog {
    pub open: bool,
    pub title: [u8; 40],
    pub title_len: usize,
    pub body: [u8; 128],
    pub body_len: usize,
    pub ok_label: [u8; 16],
    pub ok_len: usize,
    pub cancel_label: [u8; 16],
    pub cancel_len: usize,
    pub has_cancel: bool,
}

impl ModalDialog {
    pub const fn new() -> Self {
        Self {
            open: false,
            title: [0; 40],
            title_len: 0,
            body: [0; 128],
            body_len: 0,
            ok_label: [0; 16],
            ok_len: 0,
            cancel_label: [0; 16],
            cancel_len: 0,
            has_cancel: false,
        }
    }

    pub fn show(&mut self, title: &str, body: &str, ok: &str, cancel: Option<&str>) {
        self.open = true;
        let tb = title.as_bytes();
        self.title_len = tb.len().min(40);
        self.title[..self.title_len].copy_from_slice(&tb[..self.title_len]);
        let bb = body.as_bytes();
        self.body_len = bb.len().min(128);
        self.body[..self.body_len].copy_from_slice(&bb[..self.body_len]);
        let ob = ok.as_bytes();
        self.ok_len = ob.len().min(16);
        self.ok_label[..self.ok_len].copy_from_slice(&ob[..self.ok_len]);
        if let Some(cl) = cancel {
            let cb = cl.as_bytes();
            self.cancel_len = cb.len().min(16);
            self.cancel_label[..self.cancel_len].copy_from_slice(&cb[..self.cancel_len]);
            self.has_cancel = true;
        } else {
            self.has_cancel = false;
        }
    }

    fn bounds(&self, cw: i32, ch: i32) -> Rect {
        let w = 360.min(cw - 24).max(200);
        let h = 152;
        Rect::new((cw - w) / 2, (ch - h) / 2, w, h)
    }

    /// Returns `Some(true)` on OK, `Some(false)` on Cancel/backdrop close, `None` otherwise.
    pub fn handle_click(&mut self, cw: i32, ch: i32, px: i32, py: i32) -> Option<bool> {
        if !self.open {
            return None;
        }
        let r = self.bounds(cw, ch);
        let ok_r = Rect::new(r.x + r.w - 96, r.y + r.h - 38, 84, 28);
        if ok_r.contains(px, py) {
            self.open = false;
            return Some(true);
        }
        if self.has_cancel {
            let can_r = Rect::new(r.x + r.w - 190, r.y + r.h - 38, 84, 28);
            if can_r.contains(px, py) {
                self.open = false;
                return Some(false);
            }
        }
        if !r.contains(px, py) {
            self.open = false;
            return Some(false);
        }
        None
    }

    pub fn draw(&self, c: &mut Canvas<'_>, font: Option<&VfnFont<'_>>, theme: &ThemeTokens) {
        if !self.open {
            return;
        }
        c.fill_rect_alpha(0, 0, c.width, c.height, 0x000000, 140);
        let r = self.bounds(c.width, c.height);
        c.fill_card(r.x, r.y, r.w, r.h, theme.surface, theme.accent);
        let title = core::str::from_utf8(&self.title[..self.title_len]).unwrap_or("Dialog");
        let body = core::str::from_utf8(&self.body[..self.body_len]).unwrap_or("");
        let ok = core::str::from_utf8(&self.ok_label[..self.ok_len]).unwrap_or("OK");
        draw_text_utf8(c, font, r.x + 14, r.y + 12, r.x + r.w - 14, title, theme.accent);
        c.fill_rect(r.x + 12, r.y + 34, r.w - 24, 1, theme.border);
        draw_text_utf8(c, font, r.x + 14, r.y + 46, r.x + r.w - 14, body, theme.fg);

        let ok_r = Rect::new(r.x + r.w - 96, r.y + r.h - 38, 84, 28);
        draw_button(c, font, ok_r, ok, theme.accent, theme.accent, theme.on_accent);
        if self.has_cancel {
            let can = core::str::from_utf8(&self.cancel_label[..self.cancel_len]).unwrap_or("Cancel");
            let can_r = Rect::new(r.x + r.w - 190, r.y + r.h - 38, 84, 28);
            draw_button(c, font, can_r, can, theme.surface2, theme.border, theme.fg);
        }
    }
}

#[derive(Clone, Copy)]
pub struct FilePickerEntry {
    pub name: [u8; 36],
    pub name_len: usize,
    pub size: u32,
    pub flags: u32,
}

impl FilePickerEntry {
    pub const fn empty() -> Self {
        Self {
            name: [0; 36],
            name_len: 0,
            size: 0,
            flags: 0,
        }
    }
    pub fn name_str(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len]).unwrap_or("?")
    }
}

pub struct FilePicker {
    pub open: bool,
    pub dir: [u8; 32],
    pub dir_len: usize,
    pub entries: [FilePickerEntry; 24],
    pub count: usize,
    pub sel: usize,
    pub chosen: [u8; 64],
    pub chosen_len: usize,
}

impl FilePicker {
    pub const fn new() -> Self {
        Self {
            open: false,
            dir: [0; 32],
            dir_len: 0,
            entries: [FilePickerEntry::empty(); 24],
            count: 0,
            sel: 0,
            chosen: [0; 64],
            chosen_len: 0,
        }
    }

    pub fn open_dir(&mut self, vfs_ep: u32, dir: &str) {
        self.open = true;
        self.load_dir(vfs_ep, dir);
    }

    pub fn load_dir(&mut self, vfs_ep: u32, dir: &str) {
        let b = dir.as_bytes();
        let n = b.len().min(32);
        self.dir[..n].copy_from_slice(&b[..n]);
        self.dir_len = n;
        self.count = 0;
        self.sel = 0;
        if vfs_ep == 0 {
            return;
        }
        let mut idx = 0u32;
        let mut nb = [0u8; 40];
        while self.count < 24 {
            match vfs_listdir(vfs_ep, dir, idx, &mut nb) {
                Ok((nl, size, flags)) => {
                    let mut ent = FilePickerEntry::empty();
                    let l = nl.min(36);
                    ent.name[..l].copy_from_slice(&nb[..l]);
                    ent.name_len = l;
                    ent.size = size;
                    ent.flags = flags;
                    self.entries[self.count] = ent;
                    self.count += 1;
                    idx += 1;
                }
                Err(_) => break,
            }
        }
    }

    pub fn chosen_str(&self) -> &str {
        core::str::from_utf8(&self.chosen[..self.chosen_len]).unwrap_or("")
    }

    /// Returns `Some(true)` if a file was picked (`chosen_str()`), `Some(false)` if cancelled.
    pub fn handle_click(&mut self, vfs_ep: u32, cw: i32, ch: i32, px: i32, py: i32) -> Option<bool> {
        if !self.open {
            return None;
        }
        let w = 400.min(cw - 24).max(240);
        let h = 280.min(ch - 24).max(200);
        let r = Rect::new((cw - w) / 2, (ch - h) / 2, w, h);

        // Quick dir pills
        if py >= r.y + 36 && py <= r.y + 62 {
            let dirs = ["/", "/boot", "/bin", "/data"];
            let mut bx = r.x + 12;
            for d in dirs {
                if px >= bx && px < bx + 58 {
                    self.load_dir(vfs_ep, d);
                    return None;
                }
                bx += 64;
            }
        }
        // List items
        let list_y = r.y + 68;
        let list_h = h - 114;
        if px >= r.x + 12 && px < r.x + r.w - 12 && py >= list_y && py < list_y + list_h {
            let row = ((py - list_y) / 19) as usize;
            if row < self.count {
                self.sel = row;
                let ent = self.entries[row];
                if (ent.flags & VFS_FLAG_DIR) != 0 && self.dir_len == 1 && self.dir[0] == b'/' {
                    match ent.name_str() {
                        "boot" => self.load_dir(vfs_ep, "/boot"),
                        "bin" => self.load_dir(vfs_ep, "/bin"),
                        "data" => self.load_dir(vfs_ep, "/data"),
                        _ => {}
                    }
                }
            }
            return None;
        }
        // Buttons
        let ok_r = Rect::new(r.x + r.w - 94, r.y + r.h - 36, 82, 26);
        let can_r = Rect::new(r.x + r.w - 184, r.y + r.h - 36, 82, 26);
        if ok_r.contains(px, py) && self.sel < self.count {
            let ent = self.entries[self.sel];
            let mut p = 0usize;
            self.chosen[..self.dir_len].copy_from_slice(&self.dir[..self.dir_len]);
            p += self.dir_len;
            if p > 0 && self.chosen[p - 1] != b'/' && p < 63 {
                self.chosen[p] = b'/';
                p += 1;
            }
            let nl = ent.name_len.min(64 - p);
            self.chosen[p..p + nl].copy_from_slice(&ent.name[..nl]);
            self.chosen_len = p + nl;
            self.open = false;
            return Some(true);
        }
        if can_r.contains(px, py) || !r.contains(px, py) {
            self.open = false;
            return Some(false);
        }
        None
    }

    pub fn draw(&self, c: &mut Canvas<'_>, font: Option<&VfnFont<'_>>, theme: &ThemeTokens) {
        if !self.open {
            return;
        }
        c.fill_rect_alpha(0, 0, c.width, c.height, 0x000000, 140);
        let w = 400.min(c.width - 24).max(240);
        let h = 280.min(c.height - 24).max(200);
        let r = Rect::new((c.width - w) / 2, (c.height - h) / 2, w, h);
        c.fill_card(r.x, r.y, r.w, r.h, theme.surface, theme.accent);
        draw_text_utf8(c, font, r.x + 14, r.y + 10, r.x + r.w - 14, "Native V-FS File Picker", theme.accent);
        let dirs = ["/", "/boot", "/bin", "/data"];
        let mut bx = r.x + 12;
        for d in dirs {
            let cur = core::str::from_utf8(&self.dir[..self.dir_len]).unwrap_or("") == d;
            draw_button(
                c,
                font,
                Rect::new(bx, r.y + 36, 58, 24),
                d,
                if cur { theme.accent } else { theme.surface2 },
                theme.border,
                if cur { theme.on_accent } else { theme.fg },
            );
            bx += 64;
        }
        let list_y = r.y + 68;
        let list_h = h - 114;
        c.fill_rect(r.x + 12, list_y, r.w - 24, list_h, theme.bg2);
        c.stroke_rect(r.x + 12, list_y, r.w - 24, list_h, 1, theme.border);
        let max_rows = (list_h / 19).max(1) as usize;
        for i in 0..self.count.min(max_rows) {
            let ry = list_y + 2 + (i as i32) * 19;
            if i == self.sel {
                c.fill_rect(r.x + 14, ry, r.w - 28, 18, theme.selection);
            }
            let ent = self.entries[i];
            draw_text_utf8(c, font, r.x + 20, ry + 1, r.x + r.w - 86, ent.name_str(), theme.fg);
        }
        draw_button(c, font, Rect::new(r.x + r.w - 184, r.y + r.h - 36, 82, 26), "Cancel", theme.surface2, theme.border, theme.fg);
        draw_button(c, font, Rect::new(r.x + r.w - 94, r.y + r.h - 36, 82, 26), "Select", theme.accent, theme.accent, theme.on_accent);
    }
}

// ---- High-level NativeWindow wrapping WmWindow + Resize + Font + Theme + Heartbeat ----

pub struct NativeWindow {
    pub wm: WmWindow,
    pub font: MappedFont,
    pub theme: ThemeTokens,
    pub ime: PinyinIme,
    pub last_hb_ms: u64,
    pub running: bool,
}

impl NativeWindow {
    pub fn open(title: &str, width: u32, height: u32) -> Result<Self, i64> {
        let wm = WmWindow::create(title, width, height)?;
        let (dark, _, _) = wm_get_theme(wm.wm_ep);
        let mut font = MappedFont::load_from_wm(wm.wm_ep).unwrap_or_else(MappedFont::empty);
        if font.va == 0 {
            if let Some(vfs) = wait_for_service("veltrix.vfs", 300) {
                if let Some(mf) = MappedFont::load_from_vfs(vfs) {
                    font = mf;
                }
                let _ = cap_close(vfs);
            }
        }
        Ok(Self {
            wm,
            font,
            theme: ThemeTokens::from_dark(dark),
            ime: PinyinIme::new(),
            last_hb_ms: uptime_ms(),
            running: true,
        })
    }

    pub fn width(&self) -> i32 {
        self.wm.width as i32
    }

    pub fn height(&self) -> i32 {
        self.wm.height as i32
    }

    pub fn canvas(&mut self) -> Canvas<'_> {
        let w = self.wm.width;
        let h = self.wm.height;
        let fmt = self.wm.pixel_format;
        Canvas::new(self.wm.pixels_mut(), w, h, w, fmt)
    }

    pub fn vfn(&self) -> Option<VfnFont<'_>> {
        self.font.as_font()
    }

    pub fn heartbeat_if_due(&mut self) {
        let now = uptime_ms();
        if now.saturating_sub(self.last_hb_ms) >= 900 {
            self.last_hb_ms = now;
            let mut req = IpcMsg::empty();
            req.tag = WM_OP_HEARTBEAT;
            req.data[0..4].copy_from_slice(&self.wm.win_id.to_le_bytes());
            req.len = 4;
            let mut rep = IpcMsg::empty();
            let _ = ipc_call(self.wm.wm_ep, &req, &mut rep);
        }
    }

    pub fn resize_backing(&mut self, new_w: u32, new_h: u32) -> bool {
        let cw = new_w.clamp(220, 1240);
        let ch = new_h.clamp(160, 760);
        let Some(bytes) = crate::window_buffer::byte_len(cw, ch) else { return false; };
        let new_shm = shm_create(bytes);
        if new_shm <= 0 {
            return false;
        }
        let shm_cap = new_shm as u32;
        let new_va = shm_map(shm_cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
        if new_va <= 0 {
            let _ = cap_close(shm_cap);
            return false;
        }
        let ro = cap_derive(shm_cap, RIGHT_SHM_READ | RIGHT_GRANT);
        if ro <= 0 {
            let _ = shm_unmap(new_va as usize);
            let _ = cap_close(shm_cap);
            return false;
        }
        let mut req = IpcMsg::empty();
        req.tag = WM_OP_SET_WIN_SHM;
        req.cap = ro as u32;
        req.data[0..4].copy_from_slice(&self.wm.win_id.to_le_bytes());
        req.data[4..8].copy_from_slice(&cw.to_le_bytes());
        req.data[8..12].copy_from_slice(&ch.to_le_bytes());
        req.len = 12;
        let mut rep = IpcMsg::empty();
        let rc = ipc_call(self.wm.wm_ep, &req, &mut rep);
        let _ = cap_close(ro as u32);
        if rc != E_OK || rep.tag != 0 {
            let _ = shm_unmap(new_va as usize);
            let _ = cap_close(shm_cap);
            return false;
        }
        let _ = shm_unmap(self.wm.buf_va);
        let _ = cap_close(self.wm.shm_cap);
        self.wm.shm_cap = shm_cap;
        self.wm.buf_va = new_va as usize;
        self.wm.mapped_pixels = bytes / core::mem::size_of::<u32>();
        self.wm.width = cw;
        self.wm.height = ch;
        true
    }

    /// Polls one WM event and automatically handles `WM_EVT_CLOSE_REQ`, `WM_EVT_RESIZE`,
    /// and `WM_EVT_THEME_CHANGED` before returning the raw event.
    pub fn poll_event_managed(&mut self) -> Option<(u32, i32, i32, u32, u32)> {
        self.heartbeat_if_due();
        let ev = self.wm.poll_event()?;
        match ev.0 {
            WM_EVT_CLOSE_REQ => {
                self.running = false;
                Some(ev)
            }
            WM_EVT_RESIZE => {
                let nw = ev.1.max(220) as u32;
                let nh = ev.2.max(160) as u32;
                let _ = self.resize_backing(nw, nh);
                Some(ev)
            }
            WM_EVT_THEME_CHANGED => {
                self.theme = ThemeTokens::from_dark(ev.1 != 0);
                Some(ev)
            }
            _ => Some(ev),
        }
    }

    pub fn close(mut self) {
        self.font.close();
        self.wm.close();
    }
}
