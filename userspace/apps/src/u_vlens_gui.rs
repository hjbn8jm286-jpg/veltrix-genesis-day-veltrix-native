#![no_std]
#![no_main]

//! V-Lens 0.0.6 CONGRESSUS — Native Federated Meeting Workbench (`u_vlens_gui`)
//! Built on `NativeWindow` + `libveltrix::ui` (v_desktop GOP framebuffer, NO web shell):
//!   1. Congressus Meeting: Current RSFA Federation Domain, 3 Participant Channels
//!      (Human Chair, Market Bots with independent EL0 PIDs via `veltrix.init`, Plugin Entity),
//!      V-Agent Passport revocation, VTX Meeting/Bot budget bars (`live_market=0`), Resolution & Tasks.
//!   2. Bridge & Gate: Veltrix Bridge SBA Autonomous Gate toggle (`OPEN`/`CLOSED`), Task Sub-Domains,
//!      and collapsible Technical Diagnostics (default collapsed for clean meeting UI).
//!   3. Native Media: Preserved VirtIO-Sound PCM TX/RX + live compositor RGB565 Screen Capture
//!      (`camera_hw_present = 0` honestly reported).
//!   4. Privacy & Audit: AURUM IV hard isolation (`E_PERM` when AURUM call active) & honest V-Audit.

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use libveltrix::font::{draw_text_utf8, draw_u64_utf8};
use libveltrix::heap::CoalescingHeap;
use libveltrix::ui::{
    draw_badge, draw_button, draw_icon, draw_progress, draw_tab_bar, NativeWindow, Rect, UiIcon,
};
use libveltrix::*;
use vlens_vos_entity_protocol as proto;

#[global_allocator]
static HEAP: CoalescingHeap<{ 96 * 1024 }> = CoalescingHeap::new();

#[derive(Clone, Copy, PartialEq, Eq)]
enum VlensTab {
    Congressus = 0,
    Bridge = 1,
    Media = 2,
    Audit = 3,
}

#[derive(Clone)]
struct MarketBotSlot {
    name: &'static str,
    funding: &'static str,
    bin_path: &'static str,
    entity_hash: u64,
    last_pid: u32,
    exit_code: i32,
    tasks_done: u32,
    budget_used: u32,
    budget_cap: u32,
    passport_active: bool,
}

struct VlensCongressusGui {
    tab: VlensTab,
    media_ep: u32,
    entity_ep: u32,
    init_ep: u32,
    vtx_ep: u32,
    log_ep: u32,

    // Native media state
    audio_perm: bool,
    audio_info: AudioInfo,
    cam_hw: u32,
    priv_call_active: bool,
    eavesdrop_denies: u32,
    mic_rms: u32,
    cap_w: u32,
    cap_h: u32,
    cap_rgb565: Vec<u16>,

    // Congressus 0.0.6 federated meeting state
    bots: [MarketBotSlot; 2],
    resolution_approved: bool,
    bridge_gate_open: bool,
    show_diag: bool,
    meeting_tasks: u32,
    subdomains_active: u32,
    meeting_budget_used: u32,
    meeting_budget_cap: u32,
    req_id: u64,
    toast: String,
    toast_ok: bool,
    last_poll_ms: u64,
    dirty: bool,
}

impl VlensCongressusGui {
    fn new() -> Self {
        Self {
            tab: VlensTab::Congressus,
            media_ep: 0,
            entity_ep: 0,
            init_ep: 0,
            vtx_ep: 0,
            log_ep: 0,
            audio_perm: false,
            audio_info: AudioInfo::empty(),
            cam_hw: 0,
            priv_call_active: false,
            eavesdrop_denies: 0,
            mic_rms: 0,
            cap_w: 0,
            cap_h: 0,
            cap_rgb565: Vec::new(),
            bots: [
                MarketBotSlot {
                    name: "Architect-Bot",
                    funding: "Self-Funded",
                    bin_path: "/bin/u_worker_a",
                    entity_hash: 0x434F_4E47_0001_0001,
                    last_pid: 0,
                    exit_code: 0,
                    tasks_done: 0,
                    budget_used: 0,
                    budget_cap: 500,
                    passport_active: true,
                },
                MarketBotSlot {
                    name: "Auditor-Bot",
                    funding: "Budgeted",
                    bin_path: "/bin/u_worker_b",
                    entity_hash: 0x434F_4E47_0001_0002,
                    last_pid: 0,
                    exit_code: 0,
                    tasks_done: 0,
                    budget_used: 0,
                    budget_cap: 55,
                    passport_active: true,
                },
            ],
            resolution_approved: false,
            bridge_gate_open: true,
            show_diag: false,
            meeting_tasks: 0,
            subdomains_active: 1,
            meeting_budget_used: 0,
            meeting_budget_cap: 1000,
            req_id: 1,
            toast: String::from("V-Lens 0.0.6 CONGRESSUS ready (RSFA Domain + 3 Channels + VTX live_market=0)"),
            toast_ok: true,
            last_poll_ms: 0,
            dirty: true,
        }
    }

    fn set_toast(&mut self, ok: bool, msg: String) {
        self.toast = msg;
        self.toast_ok = ok;
        self.dirty = true;
    }

    fn entity_call(&mut self, op: u32, a0: u64, a1: u64, a2: u64) -> Result<proto::Frame, i32> {
        if self.entity_ep == 0 {
            return Err(proto::UNSUPPORTED);
        }
        let id = self.req_id;
        self.req_id += 1;
        let bytes = proto::encode_request(id, op, a0, a1, a2);
        let msg = IpcMsg::from_bytes(proto::TAG, &bytes);
        let mut rep = IpcMsg::empty();
        if ipc_call(self.entity_ep, &msg, &mut rep) != E_OK {
            return Err(proto::INVALID);
        }
        let (frame, st) = proto::parse_reply(&rep.data[..rep.len as usize])?;
        if st == proto::OK { Ok(frame) } else { Err(st) }
    }

    fn refresh(&mut self) {
        if self.media_ep != 0 {
            let mut req = IpcMsg::empty();
            req.tag = MEDIA_OP_CAPS;
            let mut rep = IpcMsg::empty();
            if ipc_call(self.media_ep, &req, &mut rep) == E_OK && rep.tag == 0 && rep.len >= 28 {
                self.cam_hw = u32::from_le_bytes([rep.data[16], rep.data[17], rep.data[18], rep.data[19]]);
                self.priv_call_active = u32::from_le_bytes([rep.data[20], rep.data[21], rep.data[22], rep.data[23]]) != 0;
                self.eavesdrop_denies = u32::from_le_bytes([rep.data[24], rep.data[25], rep.data[26], rep.data[27]]);
            }
            let mut sreq = IpcMsg::empty();
            sreq.tag = MEDIA_OP_AUDIO_STATUS;
            let mut srep = IpcMsg::empty();
            if ipc_call(self.media_ep, &sreq, &mut srep) == E_OK && srep.tag == 0 {
                let sz = core::mem::size_of::<AudioInfo>();
                if (srep.len as usize) >= sz {
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            srep.data.as_ptr(),
                            (&mut self.audio_info as *mut AudioInfo) as *mut u8,
                            sz,
                        );
                    }
                }
            }
        }
        self.dirty = true;
    }

    fn do_toggle_audio_perm(&mut self) {
        if self.media_ep == 0 {
            return;
        }
        let mut req = IpcMsg::empty();
        req.tag = MEDIA_OP_AUDIO_PERM;
        req.data[0] = if !self.audio_perm { 1 } else { 0 };
        req.data[1] = 0;
        req.len = 2;
        let mut rep = IpcMsg::empty();
        if ipc_call(self.media_ep, &req, &mut rep) == E_OK && rep.tag == 0 {
            self.audio_perm = !self.audio_perm;
            self.set_toast(true, format!("V-Lens Audio/Screen perm={}", self.audio_perm));
        } else {
            self.set_toast(false, String::from("Audio permission denied (AURUM Private Call active?)"));
        }
    }

    fn do_play_tone(&mut self) {
        if self.media_ep == 0 {
            return;
        }
        let rc = libveltrix::sdk::vmedia::play_tone(self.media_ep, 440, 40);
        if rc == E_OK {
            self.set_toast(true, String::from("Played 440Hz PCM via VirtIO-Sound"));
            self.refresh();
        } else if rc == E_PERM {
            self.set_toast(false, String::from("E_PERM: Grant Audio perm or end AURUM Private Call"));
        } else {
            self.set_toast(false, format!("Play tone err ({rc})"));
        }
    }

    fn do_mic_test(&mut self) {
        if self.media_ep == 0 {
            return;
        }
        let mut req = IpcMsg::empty();
        req.tag = MEDIA_OP_MIC_TEST;
        let mut rep = IpcMsg::empty();
        if ipc_call(self.media_ep, &req, &mut rep) == E_OK && rep.tag == 0 && rep.len >= 16 {
            let rx_n = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]);
            self.mic_rms = u32::from_le_bytes([rep.data[4], rep.data[5], rep.data[6], rep.data[7]]);
            self.set_toast(true, format!("VirtIO-Sound RX={}B rms={}", rx_n, self.mic_rms));
            self.refresh();
        } else {
            self.set_toast(false, String::from("Mic capture denied (E_PERM) — grant Audio perm first"));
        }
    }

    fn do_screen_capture(&mut self) {
        if self.media_ep == 0 {
            return;
        }
        let rw = 160u32;
        let rh = 90u32;
        let bytes = (rw * rh * 2) as usize;
        let shm = shm_create(bytes);
        if shm <= 0 {
            return;
        }
        let cap = shm as u32;
        let mut req = IpcMsg::empty();
        req.tag = MEDIA_OP_CAPTURE_SCREEN;
        req.cap = cap;
        req.data[0..4].copy_from_slice(&rw.to_le_bytes());
        req.data[4..8].copy_from_slice(&rh.to_le_bytes());
        req.len = 8;
        let mut rep = IpcMsg::empty();
        let rc = ipc_call(self.media_ep, &req, &mut rep);
        if rc == E_OK && rep.tag == 0 && rep.len >= 12 {
            let va = shm_map(cap, 0, SHM_MAP_READ);
            if va > 0 {
                let cnt = (rw * rh) as usize;
                self.cap_rgb565.resize(cnt, 0);
                unsafe {
                    core::ptr::copy_nonoverlapping(va as usize as *const u16, self.cap_rgb565.as_mut_ptr(), cnt);
                }
                let _ = shm_unmap(va as usize);
                self.cap_w = rw;
                self.cap_h = rh;
                self.set_toast(true, String::from("Captured live compositor RGB565 frame (160x90)"));
            }
        } else {
            self.set_toast(false, String::from("Screen capture denied (grant perm or AURUM locked)"));
        }
        let _ = cap_close(cap);
    }

    fn do_run_congressus_loop(&mut self) {
        if !self.resolution_approved {
            self.set_toast(false, String::from("Governance gate: Approve Meeting Resolution first"));
            return;
        }
        if !self.bridge_gate_open {
            self.set_toast(false, String::from("Bridge SBA Gate is CLOSED — dispatch blocked"));
            return;
        }
        let mut ran = 0u32;
        for i in 0..self.bots.len() {
            if !self.bots[i].passport_active {
                continue;
            }
            if self.bots[i].budget_used + 15 > self.bots[i].budget_cap {
                self.set_toast(false, format!("{} budget cap reached (no auto-topup)", self.bots[i].name));
                return;
            }
            let hash = self.bots[i].entity_hash;
            let _ = self.entity_call(proto::OP_ENTITY_REGISTER, hash, 0, 0);
            let _ = self.entity_call(proto::OP_AGENT_SPAWN, hash, (i + 1) as u64, 0);
            if self.init_ep != 0 {
                let mut req = IpcMsg::from_bytes(INIT_OP_RUN_ELF, self.bots[i].bin_path.as_bytes());
                req.tag = INIT_OP_RUN_ELF;
                let mut rep = IpcMsg::empty();
                if ipc_call(self.init_ep, &req, &mut rep) == E_OK && rep.tag == 0 && rep.len >= 8 {
                    self.bots[i].last_pid = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]);
                    self.bots[i].exit_code = i32::from_le_bytes([rep.data[4], rep.data[5], rep.data[6], rep.data[7]]);
                    self.bots[i].tasks_done += 1;
                    self.bots[i].budget_used += 15;
                    self.meeting_budget_used += 15;
                    ran += 1;
                }
            }
            let _ = self.entity_call(proto::OP_TASK_DELEGATE, hash, 0x888, (i + 1) as u64);
            let _ = self.entity_call(proto::OP_TASK_REPORT, hash, 0x888, 1);
        }
        self.meeting_tasks += 1;
        self.subdomains_active = 2;
        if self.log_ep != 0 {
            let _ = syslog(self.log_ep, LOG_LEVEL_INFO, "[vlens-congressus] el0_federated_task_closed");
        }
        if self.vtx_ep != 0 && vtx_auth(self.vtx_ep, b"gui-node", b"vtx-gui-test-tok").is_ok() {
            let idem = format!("cg-{}", self.meeting_tasks);
            let _ = vtx_consume(self.vtx_ep, b"VTX_TEST_QUOTA", 10, idem.as_bytes());
        }
        self.set_toast(
            true,
            format!("Congressus Loop #{}: {} EL0 Bots (PIDs {}, {}) + VTX + V-Audit",
                self.meeting_tasks, ran, self.bots[0].last_pid, self.bots[1].last_pid),
        );
    }

    fn do_revoke_auditor_passport(&mut self) {
        self.bots[1].passport_active = !self.bots[1].passport_active;
        let st = if self.bots[1].passport_active { "RE-ISSUED" } else { "REVOKED (base V-ID preserved)" };
        if self.log_ep != 0 {
            let _ = syslog(self.log_ep, LOG_LEVEL_INFO, "[vlens-congressus] passport_status_changed");
        }
        self.set_toast(true, format!("Auditor-Bot Meeting Passport: {}", st));
    }

    fn handle_click(&mut self, nw: &mut NativeWindow, x: i32, y: i32) {
        let cw = nw.width();
        if Rect::new(cw - 84, 8, 72, 26).contains(x, y) {
            nw.running = false;
            return;
        }
        if y >= 48 && y <= 76 {
            let widths = [165, 145, 130, 140];
            let mut cx = 16;
            for (i, &w) in widths.iter().enumerate() {
                if x >= cx && x < cx + w {
                    self.tab = match i {
                        0 => VlensTab::Congressus,
                        1 => VlensTab::Bridge,
                        2 => VlensTab::Media,
                        _ => VlensTab::Audit,
                    };
                    self.dirty = true;
                    return;
                }
                cx += w + 6;
            }
        }
        match self.tab {
            VlensTab::Congressus => {
                if Rect::new(16, 96, 170, 28).contains(x, y) {
                    self.resolution_approved = !self.resolution_approved;
                    self.set_toast(true, format!("Resolution Approved = {}", self.resolution_approved));
                } else if Rect::new(196, 96, 195, 28).contains(x, y) {
                    self.do_run_congressus_loop();
                } else if Rect::new(401, 96, 170, 28).contains(x, y) {
                    self.do_revoke_auditor_passport();
                }
            }
            VlensTab::Bridge => {
                if Rect::new(16, 96, 185, 28).contains(x, y) {
                    self.bridge_gate_open = !self.bridge_gate_open;
                    if self.log_ep != 0 {
                        let _ = syslog(self.log_ep, LOG_LEVEL_INFO, "[vlens-congressus] bridge_gate_toggled");
                    }
                    self.set_toast(
                        self.bridge_gate_open,
                        if self.bridge_gate_open {
                            String::from("Bridge SBA Gate: OPEN (restricted_exec)")
                        } else {
                            String::from("Bridge SBA Gate: CLOSED (new dispatches blocked)")
                        },
                    );
                } else if Rect::new(212, 96, 190, 28).contains(x, y) {
                    self.show_diag = !self.show_diag;
                    self.dirty = true;
                }
            }
            VlensTab::Media => {
                if Rect::new(16, 94, 150, 28).contains(x, y) {
                    self.do_toggle_audio_perm();
                } else if Rect::new(176, 94, 120, 28).contains(x, y) {
                    self.do_play_tone();
                } else if Rect::new(306, 94, 120, 28).contains(x, y) {
                    self.do_mic_test();
                } else if Rect::new(436, 94, 148, 28).contains(x, y) {
                    self.do_screen_capture();
                }
            }
            VlensTab::Audit => {
                if Rect::new(16, 94, 150, 28).contains(x, y) {
                    self.refresh();
                }
            }
        }
        self.dirty = true;
    }

    fn render(&self, nw: &mut NativeWindow) {
        let t = nw.theme;
        let cw = nw.width();
        let ch = nw.height();
        let font_opt = nw.font.as_font();
        let font = font_opt.as_ref();
        let (wm_w, wm_h, wm_fmt) = (nw.wm.width, nw.wm.height, nw.wm.pixel_format);
        let mut c = libveltrix::gfx::Canvas::new(nw.wm.pixels_mut(), wm_w, wm_h, wm_w, wm_fmt);
        c.fill_rect(0, 0, cw, ch, t.bg2);

        c.fill_rect(0, 0, cw, 42, t.surface);
        c.fill_rect(0, 41, cw, 1, t.border);
        draw_icon(&mut c, UiIcon::Video, 12, 14, t.accent2);
        draw_text_utf8(&mut c, font, 34, 13, 220, "V-Lens CONGRESSUS 0.0.6", t.fg);
        draw_badge(&mut c, font, 232, 11, "RSFA + VTX + Bridge SBA", t.surface2, t.border, t.accent);
        draw_button(&mut c, font, Rect::new(cw - 84, 8, 72, 26), "Close", t.surface2, t.bad, t.bad);

        let tabs = [
            ("Congressus", 165),
            ("Bridge & Gate", 145),
            ("Native Media", 130),
            ("Privacy & Audit", 140),
        ];
        draw_tab_bar(&mut c, font, &t, 16, 48, &tabs, self.tab as usize);

        match self.tab {
            VlensTab::Congressus => {
                draw_button(
                    &mut c, font, Rect::new(16, 96, 170, 28),
                    if self.resolution_approved { "Resolution: APPROVED" } else { "Approve Resolution" },
                    if self.resolution_approved { t.ok } else { t.surface2 }, t.border,
                    if self.resolution_approved { t.on_accent } else { t.fg },
                );
                draw_button(
                    &mut c, font, Rect::new(196, 96, 195, 28),
                    "Run EL0 Congress Loop", t.accent, t.accent, t.on_accent,
                );
                draw_button(
                    &mut c, font, Rect::new(401, 96, 170, 28),
                    if self.bots[1].passport_active { "Revoke Auditor PP" } else { "Reissue Auditor PP" },
                    t.surface2, t.warn, t.warn,
                );

                // Domain & 3-Channel summary card
                c.fill_card(16, 134, cw - 32, 74, t.surface, t.border);
                draw_text_utf8(
                    &mut c, font, 26, 144, cw - 26,
                    &format!("Domain: veltrix-public/mtg-congressus  |  Sub-Domains: {}  |  Bridge: {}",
                        self.subdomains_active, if self.bridge_gate_open { "OPEN" } else { "CLOSED" }),
                    t.fg,
                );
                draw_text_utf8(
                    &mut c, font, 26, 168, cw - 26,
                    "Channels: [Human] Alice (Chair)  |  [Plugin Entity] V-Mail-Entity (Reused)  |  [Market Bots] 2 EL0",
                    t.muted,
                );
                let pct = ((self.meeting_budget_used * 100) / self.meeting_budget_cap).min(100);
                draw_text_utf8(&mut c, font, 26, 188, 220, &format!("VTX Meeting Budget: {}/{}", self.meeting_budget_used, self.meeting_budget_cap), t.accent);
                draw_progress(&mut c, &t, Rect::new(240, 190, 220, 12), pct, t.ok);

                // Market Bot independent EL0 slots
                let mut y = 218;
                for bot in &self.bots {
                    c.fill_card(16, y, cw - 32, 68, t.surface, t.border);
                    draw_text_utf8(
                        &mut c, font, 26, y + 10, cw - 26,
                        &format!("{} [{}]  |  Passport: {}  |  Budget: {}/{}",
                            bot.name, bot.funding,
                            if bot.passport_active { "ACTIVE" } else { "REVOKED" },
                            bot.budget_used, bot.budget_cap),
                        if bot.passport_active { t.fg } else { t.warn },
                    );
                    draw_text_utf8(
                        &mut c, font, 26, y + 36, cw - 26,
                        &format!("Binary: {}  |  EL0 PID: {}  |  Exit: {}  |  Tasks: {}",
                            bot.bin_path, bot.last_pid, bot.exit_code, bot.tasks_done),
                        t.accent,
                    );
                    y += 76;
                }
                draw_text_utf8(&mut c, font, 16, y + 4, 340, "Closed Federated Resolutions (V-Audit + VTX):", t.muted);
                draw_u64_utf8(&mut c, font, 355, y + 4, cw, self.meeting_tasks as u64, t.ok);
            }
            VlensTab::Bridge => {
                draw_button(
                    &mut c, font, Rect::new(16, 96, 185, 28),
                    if self.bridge_gate_open { "Close Bridge Gate" } else { "Open Bridge Gate" },
                    if self.bridge_gate_open { t.ok } else { t.bad }, t.border, t.on_accent,
                );
                draw_button(
                    &mut c, font, Rect::new(212, 96, 190, 28),
                    if self.show_diag { "Hide Diagnostics" } else { "Show Diagnostics" },
                    t.surface2, t.border, t.fg,
                );
                c.fill_card(16, 136, cw - 32, 110, t.surface, t.border);
                draw_text_utf8(
                    &mut c, font, 26, 148, cw - 26,
                    &format!("Veltrix Bridge SBA Gate: {}  (Mode: restricted_exec)",
                        if self.bridge_gate_open { "OPEN" } else { "CLOSED" }),
                    if self.bridge_gate_open { t.ok } else { t.bad },
                );
                draw_text_utf8(
                    &mut c, font, 26, 174, cw - 26,
                    "Control Authority: Inner Domain Chair ONLY (External VMs cannot escalate permissions).",
                    t.fg,
                );
                draw_text_utf8(
                    &mut c, font, 26, 200, cw - 26,
                    "6-VM Target Fleet: Ubuntu / Fedora / Arch / Debian / Windows / macOS via Bridge SBA.",
                    t.muted,
                );
                if self.show_diag {
                    c.fill_card(16, 258, cw - 32, 110, t.surface, t.border);
                    draw_text_utf8(&mut c, font, 26, 270, cw - 26, "Technical Diagnostics (Expanded):", t.accent);
                    draw_text_utf8(
                        &mut c, font, 26, 296, cw - 26,
                        &format!("IPC Endpoints: entity={} init={} vtx={} media={} log={}",
                            self.entity_ep, self.init_ep, self.vtx_ep, self.media_ep, self.log_ep),
                        t.fg,
                    );
                    draw_text_utf8(
                        &mut c, font, 26, 322, cw - 26,
                        "Execution Layer: native_gui_partial (QEMU ARM64 GOP, zero web-shell).",
                        t.muted,
                    );
                }
            }
            VlensTab::Media => {
                draw_button(
                    &mut c, font, Rect::new(16, 94, 150, 28),
                    if self.audio_perm { "Perm: GRANTED" } else { "Grant Media Perm" },
                    if self.audio_perm { t.ok } else { t.surface2 }, t.border,
                    if self.audio_perm { t.on_accent } else { t.fg },
                );
                draw_button(&mut c, font, Rect::new(176, 94, 120, 28), "Play 440Hz", t.surface2, t.border, t.fg);
                draw_button(&mut c, font, Rect::new(306, 94, 120, 28), "Mic RX Test", t.surface2, t.border, t.fg);
                draw_button(&mut c, font, Rect::new(436, 94, 148, 28), "Capture Screen", t.accent, t.accent, t.on_accent);

                c.fill_card(16, 134, cw - 32, 92, t.surface, t.border);
                draw_text_utf8(
                    &mut c, font, 28, 144, cw - 28,
                    &format!(
                        "VirtIO-Sound present={}  rate={}Hz {}ch {}bit  TX={}B  RX={}B",
                        self.audio_info.present, self.audio_info.sample_rate,
                        self.audio_info.channels, self.audio_info.bits,
                        self.audio_info.tx_bytes, self.audio_info.rx_bytes
                    ),
                    t.fg,
                );
                draw_text_utf8(
                    &mut c, font, 28, 168, cw - 28,
                    &format!("Camera Hardware: present={} (Honest: QEMU virt has no webcam; Screen Capture active)", self.cam_hw),
                    t.warn,
                );
                draw_text_utf8(&mut c, font, 28, 192, 160, "Mic Level:", t.muted);
                draw_progress(&mut c, &t, Rect::new(165, 194, 240, 14), (self.mic_rms / 100).min(100), t.ok);

                c.fill_card(16, 236, 336, 198, t.surface, t.border);
                if self.cap_w > 0 && self.cap_h > 0 && self.cap_rgb565.len() == (self.cap_w * self.cap_h) as usize {
                    for py in 0..self.cap_h as i32 {
                        for px in 0..self.cap_w as i32 {
                            let rgb565 = self.cap_rgb565[(py as usize) * (self.cap_w as usize) + (px as usize)];
                            let r = ((rgb565 >> 11) & 0x1f) << 3;
                            let g = ((rgb565 >> 5) & 0x3f) << 2;
                            let b = (rgb565 & 0x1f) << 3;
                            let col = ((r as u32) << 16) | ((g as u32) << 8) | (b as u32);
                            c.fill_rect(24 + px * 2, 244 + py * 2, 2, 2, col);
                        }
                    }
                } else {
                    draw_text_utf8(&mut c, font, 32, 324, 340, "Click 'Capture Screen' for live RGB565 feed", t.muted);
                }
            }
            VlensTab::Audit => {
                draw_button(&mut c, font, Rect::new(16, 94, 150, 28), "Refresh Audit", t.surface2, t.border, t.fg);
                c.fill_card(16, 134, cw - 32, 180, t.surface, t.border);
                draw_text_utf8(
                    &mut c, font, 28, 146, cw - 28,
                    &format!("AURUM IV Private Call Hard Isolation Active: {}", self.priv_call_active),
                    if self.priv_call_active { t.warn } else { t.ok },
                );
                draw_text_utf8(
                    &mut c, font, 28, 174, cw - 28,
                    &format!("Eavesdrop / Unauthorized Media Denies (E_PERM): {}", self.eavesdrop_denies),
                    t.fg,
                );
                draw_text_utf8(
                    &mut c, font, 28, 202, cw - 28,
                    "AURUM Policy: Market Bots, Plugins, Forge & V-Memory strictly forbidden.",
                    t.muted,
                );
                draw_text_utf8(
                    &mut c, font, 28, 230, cw - 28,
                    "V-Audit Honesty: SHA-256 hash chain = tamper-evident (immutable=false).",
                    t.accent,
                );
                draw_text_utf8(
                    &mut c, font, 28, 258, cw - 28,
                    "Economy Boundary: VTX live_market=0 (internal integer accounting only).",
                    t.muted,
                );
            }
        }

        c.fill_rect(0, ch - 34, cw, 34, t.bg);
        c.fill_rect(0, ch - 34, cw, 1, t.border);
        draw_text_utf8(&mut c, font, 14, ch - 24, cw - 14, &self.toast, if self.toast_ok { t.ok } else { t.bad });
        let _ = nw.wm.present();
    }
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start() -> ! {
    let Ok(mut nw) = NativeWindow::open("V-Lens CONGRESSUS 0.0.6", 740, 500) else {
        exit(1);
    };
    let mut app = VlensCongressusGui::new();
    app.media_ep = wait_for_service(MEDIA_SVC_NAME, 1500).unwrap_or(0);
    app.entity_ep = wait_for_service("veltrix.vlens.entity", 1000).unwrap_or(0);
    app.init_ep = wait_for_service("veltrix.init", 1000).unwrap_or(0);
    app.vtx_ep = wait_for_service(VTX_SERVICE_NAME, 500).unwrap_or(0);
    app.log_ep = wait_for_service("veltrix.log", 500).unwrap_or(0);
    app.refresh();

    while nw.running {
        while let Some((kind, a, b, _c, _d)) = nw.poll_event_managed() {
            match kind {
                WM_EVT_RESIZE | WM_EVT_THEME_CHANGED => app.dirty = true,
                WM_EVT_MOUSE_DOWN => app.handle_click(&mut nw, a, b),
                _ => {}
            }
        }
        let now = uptime_ms();
        if now.saturating_sub(app.last_poll_ms) >= 2000 {
            app.last_poll_ms = now;
            app.refresh();
        }
        if app.dirty {
            app.dirty = false;
            app.render(&mut nw);
        }
        sleep_ms(16);
    }

    for ep in [app.media_ep, app.entity_ep, app.init_ep, app.vtx_ep, app.log_ep] {
        if ep != 0 {
            let _ = cap_close(ep);
        }
    }
    nw.close();
    exit(0);
}
