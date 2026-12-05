#![no_std]
#![no_main]

//! AURUM IV Native EL0 Desktop Application (`u_aurum_gui`) — Horizon 0.3.0
//! Full 4-tab native interface built on `NativeWindow` + `libveltrix::ui` (`ThemeTokens`,
//! shared `VfnFont` AA CJK/Latin, `PinyinIme`, `TextField`, `ScrollState`, clipboard, resize, heartbeat):
//!   1. Chat    — Real Matrix Olm v3 Double Ratchet encrypted 1:1 messaging + Federation/UDP relay + Private Call media isolation
//!   2. Letters — V-Mail Private (`aurum://`) long-form encrypted letters (isolated from public V-Mail)
//!   3. Memory  — Shared memories + 1-year `LIBER MEMORIAE` unlock gate + unconditional personal data export
//!   4. Me      — Independent V-ID, Safety Number, 1:1 binding/unbinding, `aurum://` domain, Olm & V-Vault audit (`production_clearance=false`)

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use libveltrix::font::{draw_text_utf8, draw_u64_utf8};
use libveltrix::heap::CoalescingHeap;
use libveltrix::ui::{
    draw_badge, draw_button, draw_icon, draw_tab_bar, NativeWindow, Rect, ScrollState, TextField,
    UiIcon,
};
use libveltrix::*;

#[global_allocator]
static HEAP: CoalescingHeap<{ 128 * 1024 }> = CoalescingHeap::new();

#[derive(Clone, Copy, PartialEq, Eq)]
enum AurumTab {
    Chat = 0,
    Letters = 1,
    Memory = 2,
    Me = 3,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FocusId {
    None,
    ChatInput,
    ChatTarget,
    LetterInput,
    MemTitle,
    MemBody,
    MeName,
    MeBindStr,
    MeAlias,
}

trait ActiveTextMut {
    fn handle_key(
        &mut self,
        key: i32,
        mods: u32,
        wm_ep: u32,
        ime: Option<&mut libveltrix::ime::PinyinIme>,
    ) -> bool;
}

impl<const N: usize> ActiveTextMut for TextField<N> {
    fn handle_key(
        &mut self,
        key: i32,
        mods: u32,
        wm_ep: u32,
        ime: Option<&mut libveltrix::ime::PinyinIme>,
    ) -> bool {
        TextField::handle_key(self, key, mods, wm_ep, ime)
    }
}

struct AurumGui {
    aurum_ep: u32,
    media_ep: u32,
    tab: AurumTab,
    focus: FocusId,
    status: AurumStatus,

    v_id: String,
    display_name: String,
    peer_vid: String,
    peer_name: String,
    domain: String,
    alias: String,
    safety: String,
    session_id: String,
    private_self: String,
    ed_b64: String,
    curve_b64: String,
    prekey_bundle: String,
    book_line: String,

    chats: Vec<String>,
    letters: Vec<String>,
    memories: Vec<String>,
    scroll: ScrollState,

    chat_field: TextField<192>,
    target_field: TextField<64>,
    letter_field: TextField<256>,
    mem_title: TextField<48>,
    mem_body: TextField<192>,
    me_name: TextField<32>,
    me_bind: TextField<256>,
    me_alias: TextField<32>,

    call_active: bool,
    toast: String,
    toast_ok: bool,
    last_poll_ms: u64,
    dirty: bool,
}

impl AurumGui {
    fn new() -> Self {
        let mut s = Self {
            aurum_ep: 0,
            media_ep: 0,
            tab: AurumTab::Chat,
            focus: FocusId::ChatInput,
            status: AurumStatus::empty(),
            v_id: String::new(),
            display_name: String::new(),
            peer_vid: String::new(),
            peer_name: String::new(),
            domain: String::from("aurum://unbound"),
            alias: String::from("-"),
            safety: String::from("UNBOUND"),
            session_id: String::from("none"),
            private_self: String::from("unbound@aurum.private"),
            ed_b64: String::new(),
            curve_b64: String::new(),
            prekey_bundle: String::new(),
            book_line: String::from("BOOK|status=UNBOUND|unlocked=false"),
            chats: Vec::new(),
            letters: Vec::new(),
            memories: Vec::new(),
            scroll: ScrollState::new(),
            chat_field: TextField::new(false, false),
            target_field: TextField::new(false, false),
            letter_field: TextField::new(false, true),
            mem_title: TextField::new(false, false),
            mem_body: TextField::new(false, true),
            me_name: TextField::new(false, false),
            me_bind: TextField::new(false, false),
            me_alias: TextField::new(false, false),
            call_active: false,
            toast: String::from("AURUM IV Native (Olm v3 + V-Vault, clearance=false)"),
            toast_ok: true,
            last_poll_ms: 0,
            dirty: true,
        };
        s.me_name.set_text("AURUM Self");
        s.target_field.set_text("10.0.2.15:18555");
        s
    }

    fn shm_call(&self, op: u64, payload: &str) -> Result<String, i64> {
        if self.aurum_ep == 0 {
            return Err(E_NOTFOUND);
        }
        let pb = payload.as_bytes();
        let req_len = pb.len().min(AURUM_SHM_MAX);
        let max_out = AURUM_SHM_MAX;
        let shm = shm_create(max_out);
        if shm < 0 {
            return Err(shm);
        }
        let cap = shm as u32;
        let va = shm_map(cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
        if va < 0 {
            let _ = cap_close(cap);
            return Err(va);
        }
        if req_len > 0 {
            unsafe {
                core::ptr::copy_nonoverlapping(pb.as_ptr(), va as usize as *mut u8, req_len);
            }
        }
        let _ = shm_unmap(va as usize);

        let mut msg = IpcMsg::empty();
        msg.tag = op;
        msg.cap = cap;
        msg.data[0..4].copy_from_slice(&(req_len as u32).to_le_bytes());
        msg.data[4..8].copy_from_slice(&(max_out as u32).to_le_bytes());
        msg.len = 8;
        let mut rep = IpcMsg::empty();
        let rc = ipc_call(self.aurum_ep, &msg, &mut rep);
        if rc != E_OK || rep.tag != 0 {
            let _ = cap_close(cap);
            return Err(if rc != E_OK { rc } else { rep.tag as i64 });
        }
        let out_len = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]) as usize;
        let va2 = shm_map(cap, 0, SHM_MAP_READ);
        if va2 < 0 {
            let _ = cap_close(cap);
            return Err(va2);
        }
        let take = out_len.min(max_out);
        let mut out = vec![0u8; take];
        if take > 0 {
            unsafe {
                core::ptr::copy_nonoverlapping(va2 as usize as *const u8, out.as_mut_ptr(), take);
            }
        }
        let _ = shm_unmap(va2 as usize);
        let _ = cap_close(cap);
        Ok(String::from_utf8_lossy(&out).into_owned())
    }

    fn claim_and_refresh(&mut self) {
        if self.aurum_ep == 0 {
            return;
        }
        let req = IpcMsg::from_bytes(AURUM_OP_CLAIM_OWNER, &[]);
        let mut rep = IpcMsg::empty();
        let _ = ipc_call(self.aurum_ep, &req, &mut rep);
        self.refresh();
    }

    fn refresh(&mut self) {
        if self.aurum_ep == 0 {
            return;
        }
        let mut req = IpcMsg::empty();
        req.tag = AURUM_OP_STATUS;
        let mut rep = IpcMsg::empty();
        if ipc_call(self.aurum_ep, &req, &mut rep) == E_OK && rep.tag == 0 && (rep.len as usize) >= AurumStatus::SIZE {
            unsafe {
                core::ptr::copy_nonoverlapping(
                    rep.data.as_ptr(),
                    (&mut self.status as *mut AurumStatus) as *mut u8,
                    AurumStatus::SIZE,
                );
            }
        }
        if let Ok(info) = self.shm_call(AURUM_OP_VERIFY_BINDING, "") {
            for kv in info.split('|').skip(1) {
                if let Some((k, v)) = kv.split_once('=') {
                    match k {
                        "vid" => self.v_id = String::from(v),
                        "name" => self.display_name = String::from(v),
                        "peer_vid" => self.peer_vid = String::from(v),
                        "peer_name" => self.peer_name = String::from(v),
                        "domain" => self.domain = String::from(v),
                        "alias" => self.alias = String::from(v),
                        "safety" => self.safety = String::from(v),
                        "session_id" => self.session_id = String::from(v),
                        "ed" => self.ed_b64 = String::from(v),
                        "curve" => self.curve_b64 = String::from(v),
                        "private_self" => self.private_self = String::from(v),
                        _ => {}
                    }
                }
            }
        }
        if let Ok(c) = self.shm_call(AURUM_OP_CHAT_LIST, "") {
            self.chats = if c == "(empty)" {
                Vec::new()
            } else {
                c.lines().map(String::from).collect()
            };
        }
        if let Ok(l) = self.shm_call(AURUM_OP_LETTER_LIST, "") {
            self.letters = if l == "(empty)" {
                Vec::new()
            } else {
                l.lines().map(String::from).collect()
            };
        }
        if let Ok(m) = self.shm_call(AURUM_OP_MEMORY_LIST, "") {
            self.memories = if m == "(empty)" {
                Vec::new()
            } else {
                m.lines().map(String::from).collect()
            };
        }
        if let Ok(b) = self.shm_call(AURUM_OP_BOOK_STATUS, "") {
            self.book_line = b;
        }
        self.dirty = true;
    }

    fn set_toast(&mut self, ok: bool, msg: String) {
        self.toast = msg;
        self.toast_ok = ok;
        self.dirty = true;
    }

    fn active_field_mut(&mut self) -> Option<&mut dyn ActiveTextMut> {
        match self.focus {
            FocusId::ChatInput => Some(&mut self.chat_field),
            FocusId::ChatTarget => Some(&mut self.target_field),
            FocusId::LetterInput => Some(&mut self.letter_field),
            FocusId::MemTitle => Some(&mut self.mem_title),
            FocusId::MemBody => Some(&mut self.mem_body),
            FocusId::MeName => Some(&mut self.me_name),
            FocusId::MeBindStr => Some(&mut self.me_bind),
            FocusId::MeAlias => Some(&mut self.me_alias),
            FocusId::None => None,
        }
    }

    fn do_init_id(&mut self) {
        let name = self.me_name.as_str().trim();
        let arg = if name.is_empty() {
            String::from("|AURUM Self")
        } else {
            format!("|{name}")
        };
        match self.shm_call(AURUM_OP_INIT_ID, &arg) {
            Ok(resp) => {
                self.prekey_bundle = resp;
                self.set_toast(true, String::from("Olm v3 Identity + OTKs initialized in V-Vault"));
                self.refresh();
            }
            Err(e) => self.set_toast(false, format!("Init failed ({e})")),
        }
    }

    fn do_gen_prekey(&mut self) {
        match self.shm_call(AURUM_OP_OLM_PREKEY, "") {
            Ok(resp) => {
                self.prekey_bundle = resp;
                self.set_toast(true, String::from("Signed PreKey generated (Olm OTK ready)"));
                self.refresh();
            }
            Err(e) => self.set_toast(false, format!("PreKey err ({e})")),
        }
    }

    fn do_bind(&mut self) {
        let spec = self.me_bind.as_str().trim();
        if spec.is_empty() {
            self.set_toast(false, String::from("Enter peer: peer_vid|name|ed|curve|otk|-"));
            return;
        }
        match self.shm_call(AURUM_OP_BIND, spec) {
            Ok(_) => {
                self.set_toast(true, String::from("1:1 Unique Binding + Olm 3DH Session established"));
                self.refresh();
            }
            Err(E_BUSY) => self.set_toast(false, String::from("Rejected: 1:1 Unique Binding already active")),
            Err(E_PERM) => self.set_toast(false, String::from("Rejected: Retired domain cannot be reused")),
            Err(e) => self.set_toast(false, format!("Bind error ({e})")),
        }
    }

    fn do_unbind(&mut self) {
        match self.shm_call(AURUM_OP_UNBIND, "") {
            Ok(r) => {
                self.set_toast(true, r);
                self.refresh();
            }
            Err(e) => self.set_toast(false, format!("Unbind error ({e})")),
        }
    }

    fn do_send_chat(&mut self, via_net: bool) {
        let txt = String::from(self.chat_field.as_str().trim());
        if txt.is_empty() {
            return;
        }
        let res = if via_net {
            let tgt = self.target_field.as_str().trim();
            self.shm_call(AURUM_OP_NET_SEND, &format!("{tgt}|chat|{txt}"))
        } else {
            self.shm_call(AURUM_OP_CHAT_SEND, &txt)
        };
        match res {
            Ok(r) => {
                self.chat_field.clear();
                let preview: String = r.chars().take(42).collect();
                self.set_toast(true, format!("Olm Encrypted: {preview}..."));
                self.refresh();
            }
            Err(e) => self.set_toast(false, format!("Send failed ({e}) — bind peer first")),
        }
    }

    fn do_send_letter(&mut self) {
        let txt = String::from(self.letter_field.as_str().trim());
        if txt.is_empty() {
            return;
        }
        match self.shm_call(AURUM_OP_LETTER_SEND, &txt) {
            Ok(_) => {
                self.letter_field.clear();
                self.set_toast(true, String::from("Private V-Mail letter sealed via Olm v3"));
                self.refresh();
            }
            Err(e) => self.set_toast(false, format!("Letter failed ({e}) — bind peer first")),
        }
    }

    fn do_add_memory(&mut self) {
        let title = String::from(self.mem_title.as_str().trim());
        let body = String::from(self.mem_body.as_str().trim());
        if body.is_empty() {
            self.set_toast(false, String::from("Memory body required"));
            return;
        }
        let t = if title.is_empty() { "Moment" } else { title.as_str() };
        match self.shm_call(AURUM_OP_MEMORY_ADD, &format!("{t}|{body}")) {
            Ok(r) => {
                self.mem_title.clear();
                self.mem_body.clear();
                self.set_toast(true, r);
                self.refresh();
            }
            Err(e) => self.set_toast(false, format!("Memory failed ({e})")),
        }
    }

    fn do_compile_book(&mut self) {
        match self.shm_call(AURUM_OP_BOOK_COMPILE, "") {
            Ok(r) => self.set_toast(true, r),
            Err(E_PERM) => self.set_toast(false, String::from("LIBER MEMORIAE locked until 365 days bound")),
            Err(e) => self.set_toast(false, format!("Book err ({e})")),
        }
    }

    fn do_export_data(&mut self) {
        match self.shm_call(AURUM_OP_EXPORT_DATA, "save") {
            Ok(_) => self.set_toast(true, String::from("Personal export saved to /data/aurum_export.txt")),
            Err(e) => self.set_toast(false, format!("Export failed ({e})")),
        }
    }

    fn do_toggle_call_media(&mut self) {
        if self.media_ep == 0 {
            let rc = svc_lookup(MEDIA_SVC_NAME);
            if rc > 0 {
                self.media_ep = rc as u32;
            }
        }
        if self.media_ep == 0 {
            self.set_toast(false, String::from("veltrix.media offline"));
            return;
        }
        if self.status.bound == 0 {
            self.set_toast(false, String::from("Bind unique peer first for Private Call"));
            return;
        }
        let mut req = IpcMsg::empty();
        req.tag = MEDIA_OP_AUDIO_PERM;
        req.data[0] = if !self.call_active { 1 } else { 0 };
        req.data[1] = 1; // private_call flag -> blocks V-Lens capture while active
        req.len = 2;
        let mut rep = IpcMsg::empty();
        if ipc_call(self.media_ep, &req, &mut rep) == E_OK && rep.tag == 0 {
            self.call_active = !self.call_active;
            if self.call_active {
                let _ = libveltrix::sdk::vmedia::play_tone(self.media_ep, 528, 160);
                self.set_toast(true, String::from("AURUM Private Call ACTIVE (isolated from V-Lens)"));
            } else {
                self.set_toast(true, String::from("AURUM Private Call ended"));
            }
        } else {
            self.set_toast(false, String::from("Media permission rejected"));
        }
    }

    fn handle_click(&mut self, nw: &mut NativeWindow, x: i32, y: i32) {
        let cw = nw.width();
        let ch = nw.height();

        if Rect::new(cw - 84, 10, 72, 26).contains(x, y) {
            nw.running = false;
            return;
        }

        // Tab bar at y=48..76, tabs widths (130, 140, 140, 110) gap 6
        if y >= 48 && y <= 76 {
            let widths = [130, 140, 140, 110];
            let mut cx = 16;
            for (i, &w) in widths.iter().enumerate() {
                if x >= cx && x < cx + w {
                    self.tab = match i {
                        0 => AurumTab::Chat,
                        1 => AurumTab::Letters,
                        2 => AurumTab::Memory,
                        _ => AurumTab::Me,
                    };
                    self.scroll.offset = 0;
                    self.focus = match self.tab {
                        AurumTab::Chat => FocusId::ChatInput,
                        AurumTab::Letters => FocusId::LetterInput,
                        AurumTab::Memory => FocusId::MemBody,
                        AurumTab::Me => FocusId::MeBindStr,
                    };
                    self.dirty = true;
                    return;
                }
                cx += w + 6;
            }
        }

        match self.tab {
            AurumTab::Chat => {
                if Rect::new(16, 86, cw - 250, 26).contains(x, y) {
                    self.focus = FocusId::ChatTarget;
                } else if Rect::new(cw - 226, 86, 102, 26).contains(x, y) {
                    let _ = self.shm_call(AURUM_OP_FED_POLL, "");
                    self.refresh();
                } else if Rect::new(cw - 118, 86, 102, 26).contains(x, y) {
                    self.do_toggle_call_media();
                } else if Rect::new(16, ch - 76, cw - 200, 32).contains(x, y) {
                    self.focus = FocusId::ChatInput;
                } else if Rect::new(cw - 176, ch - 76, 80, 32).contains(x, y) {
                    self.do_send_chat(false);
                } else if Rect::new(cw - 90, ch - 76, 74, 32).contains(x, y) {
                    self.do_send_chat(true);
                }
            }
            AurumTab::Letters => {
                if Rect::new(16, ch - 108, cw - 130, 64).contains(x, y) {
                    self.focus = FocusId::LetterInput;
                } else if Rect::new(cw - 106, ch - 108, 90, 64).contains(x, y) {
                    self.do_send_letter();
                }
            }
            AurumTab::Memory => {
                if Rect::new(16, 92, 240, 28).contains(x, y) {
                    self.do_compile_book();
                } else if Rect::new(266, 92, 160, 28).contains(x, y) {
                    self.do_export_data();
                } else if Rect::new(16, ch - 112, 200, 28).contains(x, y) {
                    self.focus = FocusId::MemTitle;
                } else if Rect::new(16, ch - 78, cw - 126, 34).contains(x, y) {
                    self.focus = FocusId::MemBody;
                } else if Rect::new(cw - 102, ch - 78, 86, 34).contains(x, y) {
                    self.do_add_memory();
                }
            }
            AurumTab::Me => {
                if Rect::new(16, 122, 200, 28).contains(x, y) {
                    self.focus = FocusId::MeName;
                } else if Rect::new(224, 122, 118, 28).contains(x, y) {
                    self.do_init_id();
                } else if Rect::new(350, 122, 126, 28).contains(x, y) {
                    self.do_gen_prekey();
                } else if Rect::new(16, 194, cw - 130, 28).contains(x, y) {
                    self.focus = FocusId::MeBindStr;
                } else if Rect::new(cw - 106, 194, 90, 28).contains(x, y) {
                    self.do_bind();
                } else if Rect::new(16, 232, 200, 28).contains(x, y) {
                    self.focus = FocusId::MeAlias;
                } else if Rect::new(224, 232, 118, 28).contains(x, y) {
                    let al = String::from(self.me_alias.as_str());
                    if let Ok(r) = self.shm_call(AURUM_OP_DOMAIN_ALIAS, &al) {
                        self.set_toast(true, r);
                        self.refresh();
                    }
                } else if Rect::new(350, 232, 126, 28).contains(x, y) {
                    self.do_unbind();
                }
            }
        }
        self.dirty = true;
    }

    fn render(&mut self, nw: &mut NativeWindow) {
        let t = nw.theme;
        let cw = nw.width();
        let ch = nw.height();
        let font_opt = nw.font.as_font();
        let font = font_opt.as_ref();
        let (wm_w, wm_h, wm_fmt) = (nw.wm.width, nw.wm.height, nw.wm.pixel_format);
        let mut c = libveltrix::gfx::Canvas::new(nw.wm.pixels_mut(), wm_w, wm_h, wm_w, wm_fmt);
        c.fill_rect(0, 0, cw, ch, t.bg2);

        // Top Header
        c.fill_rect(0, 0, cw, 42, t.surface);
        c.fill_rect(0, 41, cw, 1, t.border);
        draw_icon(&mut c, UiIcon::Lock, 12, 14, t.accent);
        draw_text_utf8(&mut c, font, 34, 13, 140, "AURUM IV", t.fg);
        let badge_txt = if self.status.bound != 0 { "OLM E2EE BOUND" } else { "UNBOUND" };
        let badge_fg = if self.status.bound != 0 { t.ok } else { t.muted };
        draw_badge(&mut c, font, 128, 11, badge_txt, t.surface2, t.border, badge_fg);
        draw_badge(&mut c, font, cw - 216, 11, "clearance=false", t.surface2, t.border, t.warn);
        draw_button(&mut c, font, Rect::new(cw - 84, 8, 72, 26), "Close", t.surface2, t.bad, t.bad);

        let tabs = [
            ("Chat 对话", 130),
            ("Letters 书信", 140),
            ("Memory 记忆", 140),
            ("Me 我", 110),
        ];
        draw_tab_bar(&mut c, font, &t, 16, 48, &tabs, self.tab as usize);

        let ime_ptr: *const _ = &nw.ime;
        let ime_ref = unsafe { &*ime_ptr };

        match self.tab {
            AurumTab::Chat => {
                self.target_field.draw(
                    &mut c,
                    font,
                    &t,
                    Rect::new(16, 86, cw - 250, 26),
                    self.focus == FocusId::ChatTarget,
                    "Peer IP:port (10.0.2.15:18555)",
                    None,
                );
                draw_button(&mut c, font, Rect::new(cw - 226, 86, 102, 26), "Fed Poll", t.surface2, t.border, t.fg);
                draw_button(
                    &mut c,
                    font,
                    Rect::new(cw - 118, 86, 102, 26),
                    if self.call_active { "End Call" } else { "Priv Call" },
                    if self.call_active { t.ok } else { t.surface2 },
                    t.border,
                    if self.call_active { t.on_accent } else { t.fg },
                );

                let box_r = Rect::new(16, 120, cw - 32, ch - 206);
                c.fill_card(box_r.x, box_r.y, box_r.w, box_r.h, t.surface, t.border);
                if self.chats.is_empty() {
                    draw_text_utf8(
                        &mut c,
                        font,
                        box_r.x + 14,
                        box_r.y + 18,
                        box_r.x + box_r.w - 14,
                        "No Olm Double Ratchet messages yet. Bind 1:1 peer in Me tab.",
                        t.muted,
                    );
                } else {
                    let skip = (self.scroll.offset / 22).max(0) as usize;
                    let mut y = box_r.y + 10;
                    for line in self.chats.iter().skip(skip) {
                        if y + 20 > box_r.y + box_r.h - 8 {
                            break;
                        }
                        let col = if line.contains(" YOU]") { t.accent } else { t.fg };
                        draw_text_utf8(&mut c, font, box_r.x + 10, y, box_r.x + box_r.w - 10, line, col);
                        y += 22;
                    }
                }

                self.chat_field.draw(
                    &mut c,
                    font,
                    &t,
                    Rect::new(16, ch - 76, cw - 200, 32),
                    self.focus == FocusId::ChatInput,
                    "Type private message (Ctrl+Space Pinyin IME)...",
                    Some(ime_ref),
                );
                draw_button(&mut c, font, Rect::new(cw - 176, ch - 76, 80, 32), "Seal", t.accent, t.accent, t.on_accent);
                draw_button(&mut c, font, Rect::new(cw - 90, ch - 76, 74, 32), "Net", t.surface2, t.border, t.fg);
            }
            AurumTab::Letters => {
                draw_text_utf8(
                    &mut c,
                    font,
                    16,
                    86,
                    cw - 16,
                    &format!("V-Mail Private Domain: {} (Isolated from Public V-Mail)", self.private_self),
                    t.muted,
                );
                let box_r = Rect::new(16, 110, cw - 32, ch - 226);
                c.fill_card(box_r.x, box_r.y, box_r.w, box_r.h, t.surface, t.border);
                let mut y = box_r.y + 10;
                if self.letters.is_empty() {
                    draw_text_utf8(
                        &mut c,
                        font,
                        box_r.x + 14,
                        box_r.y + 18,
                        box_r.x + box_r.w - 14,
                        "No private letters yet. Seal a long-form letter below.",
                        t.muted,
                    );
                } else {
                    let skip = (self.scroll.offset / 22).max(0) as usize;
                    for line in self.letters.iter().skip(skip) {
                        if y + 20 > box_r.y + box_r.h - 8 {
                            break;
                        }
                        draw_text_utf8(&mut c, font, box_r.x + 10, y, box_r.x + box_r.w - 10, line, t.fg);
                        y += 22;
                    }
                }
                self.letter_field.draw(
                    &mut c,
                    font,
                    &t,
                    Rect::new(16, ch - 108, cw - 130, 64),
                    self.focus == FocusId::LetterInput,
                    "Write private aurum:// letter...",
                    Some(ime_ref),
                );
                draw_button(&mut c, font, Rect::new(cw - 106, ch - 108, 90, 64), "Send Letter", t.accent, t.accent, t.on_accent);
            }
            AurumTab::Memory => {
                draw_button(&mut c, font, Rect::new(16, 92, 240, 28), "Compile LIBER MEMORIAE (1yr)", t.surface2, t.border, t.fg);
                draw_button(&mut c, font, Rect::new(266, 92, 160, 28), "Export Personal Data", t.accent, t.accent, t.on_accent);
                draw_text_utf8(&mut c, font, 16, 128, cw - 16, &self.book_line, t.muted);

                let box_r = Rect::new(16, 152, cw - 32, ch - 274);
                c.fill_card(box_r.x, box_r.y, box_r.w, box_r.h, t.surface, t.border);
                let mut y = box_r.y + 10;
                let skip = (self.scroll.offset / 22).max(0) as usize;
                for m in self.memories.iter().skip(skip) {
                    if y + 20 > box_r.y + box_r.h - 8 {
                        break;
                    }
                    draw_text_utf8(&mut c, font, box_r.x + 10, y, box_r.x + box_r.w - 10, m, t.fg);
                    y += 22;
                }
                self.mem_title.draw(
                    &mut c,
                    font,
                    &t,
                    Rect::new(16, ch - 112, 200, 28),
                    self.focus == FocusId::MemTitle,
                    "Memory title",
                    Some(ime_ref),
                );
                self.mem_body.draw(
                    &mut c,
                    font,
                    &t,
                    Rect::new(16, ch - 78, cw - 126, 34),
                    self.focus == FocusId::MemBody,
                    "Record shared memory...",
                    Some(ime_ref),
                );
                draw_button(&mut c, font, Rect::new(cw - 102, ch - 78, 86, 34), "Save", t.accent, t.accent, t.on_accent);
            }
            AurumTab::Me => {
                draw_text_utf8(
                    &mut c,
                    font,
                    16,
                    88,
                    cw - 16,
                    &format!("V-ID: {}  |  Domain: {}  |  Safety: {}", self.v_id, self.domain, self.safety),
                    t.fg,
                );
                self.me_name.draw(
                    &mut c,
                    font,
                    &t,
                    Rect::new(16, 122, 200, 28),
                    self.focus == FocusId::MeName,
                    "Display Name",
                    Some(ime_ref),
                );
                draw_button(&mut c, font, Rect::new(224, 122, 118, 28), "Init Olm ID", t.accent, t.accent, t.on_accent);
                draw_button(&mut c, font, Rect::new(350, 122, 126, 28), "New PreKey", t.surface2, t.border, t.fg);

                draw_text_utf8(
                    &mut c,
                    font,
                    16,
                    162,
                    cw - 16,
                    "1:1 Unique Binding (peer_vid|name|ed_b64|curve_b64|otk_b64|-):",
                    t.muted,
                );
                self.me_bind.draw(
                    &mut c,
                    font,
                    &t,
                    Rect::new(16, 194, cw - 130, 28),
                    self.focus == FocusId::MeBindStr,
                    "Paste peer bundle...",
                    None,
                );
                draw_button(&mut c, font, Rect::new(cw - 106, 194, 90, 28), "Bind 1:1", t.accent, t.accent, t.on_accent);

                self.me_alias.draw(
                    &mut c,
                    font,
                    &t,
                    Rect::new(16, 232, 200, 28),
                    self.focus == FocusId::MeAlias,
                    "Domain alias",
                    Some(ime_ref),
                );
                draw_button(&mut c, font, Rect::new(224, 232, 118, 28), "Set Alias", t.surface2, t.border, t.fg);
                draw_button(&mut c, font, Rect::new(350, 232, 126, 28), "Unbind/Retire", t.surface2, t.bad, t.bad);

                c.fill_card(16, 274, cw - 32, (ch - 322).max(160), t.surface, t.border);
                draw_text_utf8(&mut c, font, 28, 284, cw - 28, &format!("Peer: {} ({})", self.peer_name, self.peer_vid), t.fg);
                draw_text_utf8(&mut c, font, 28, 306, cw - 28, &format!("Olm Session ID: {}", self.session_id), t.accent);
                draw_text_utf8(&mut c, font, 28, 328, cw - 28, &format!("Curve25519 IK: {}", self.curve_b64), t.muted);
                draw_text_utf8(&mut c, font, 28, 350, cw - 28, &format!("Ed25519 PK:    {}", self.ed_b64), t.muted);
                draw_text_utf8(&mut c, font, 28, 372, cw - 28, &format!("PreKey Bundle: {}", self.prekey_bundle), t.muted);
                draw_text_utf8(&mut c, font, 28, 396, cw - 28, "Olm Ratchet TX / RX / OTK Pool / Vault Writes / Retired:", t.muted);
                draw_u64_utf8(&mut c, font, 28, 418, cw, self.status.olm_ratchet_tx as u64, t.fg);
                draw_u64_utf8(&mut c, font, 98, 418, cw, self.status.olm_ratchet_rx as u64, t.fg);
                draw_u64_utf8(&mut c, font, 168, 418, cw, self.status.olm_otk_count as u64, t.fg);
                draw_u64_utf8(&mut c, font, 238, 418, cw, self.status.vault_persisted as u64, t.fg);
                draw_u64_utf8(&mut c, font, 308, 418, cw, self.status.retired_domains as u64, t.warn);
                draw_text_utf8(
                    &mut c,
                    font,
                    28,
                    442,
                    cw - 28,
                    "Vault: /data/aurum/vault.bin (AES-256-CBC+HMAC-SHA256) | production_clearance=false",
                    t.warn,
                );
            }
        }

        // Bottom Status Bar
        c.fill_rect(0, ch - 34, cw, 34, t.bg);
        c.fill_rect(0, ch - 34, cw, 1, t.border);
        let scol = if self.toast_ok { t.ok } else { t.bad };
        draw_text_utf8(&mut c, font, 14, ch - 24, cw - 14, &self.toast, scol);
        let _ = nw.wm.present();
    }
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start() -> ! {
    let Ok(mut nw) = NativeWindow::open("AURUM IV Native (Olm v3)", 780, 520) else {
        exit(1);
    };
    let mut app = AurumGui::new();
    if let Some(ep) = wait_for_service(AURUM_SVC_NAME, 2500) {
        app.aurum_ep = ep;
        app.claim_and_refresh();
    } else {
        app.set_toast(false, String::from("veltrix.aurum offline"));
    }

    while nw.running {
        while let Some((kind, a, b, _c, d)) = nw.poll_event_managed() {
            match kind {
                WM_EVT_RESIZE | WM_EVT_THEME_CHANGED => app.dirty = true,
                WM_EVT_MOUSE_DOWN => app.handle_click(&mut nw, a, b),
                WM_EVT_MOUSE_WHEEL => {
                    app.scroll.wheel(a, 22, 260, (app.chats.len().max(app.letters.len()).max(app.memories.len()) as i32) * 22);
                    app.dirty = true;
                }
                WM_EVT_KEY => {
                    if b != 0 {
                        let wm_ep = nw.wm.wm_ep;
                        let ime_ptr: *mut _ = &mut nw.ime;
                        let handled = unsafe {
                            if let Some(f) = app.active_field_mut() {
                                f.handle_key(a, d, wm_ep, Some(&mut *ime_ptr))
                            } else {
                                false
                            }
                        };
                        if handled && app.focus == FocusId::ChatInput {
                            app.do_send_chat(false);
                        }
                        app.dirty = true;
                    }
                }
                _ => {}
            }
        }
        let now = uptime_ms();
        if now.saturating_sub(app.last_poll_ms) >= 1500 {
            app.last_poll_ms = now;
            app.refresh();
        }
        if app.dirty {
            app.dirty = false;
            app.render(&mut nw);
        }
        sleep_ms(16);
    }
    if app.aurum_ep != 0 {
        let _ = cap_close(app.aurum_ep);
    }
    if app.media_ep != 0 {
        let _ = cap_close(app.media_ep);
    }
    nw.close();
    exit(0);
}
