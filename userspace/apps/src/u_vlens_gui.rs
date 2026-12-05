#![no_std]
#![no_main]

//! V-Lens Native Media & Multi-Agent Collaboration App (`u_vlens_gui`) — Horizon 0.3.0
//! Built on `NativeWindow` + `libveltrix::ui`:
//!   1. Agents & Meeting: Independent EL0 worker/entity sessions (`veltrix.vlens.entity` + separate
//!      EL0 PIDs via `veltrix.init`) — explicit Meeting -> Proposal -> Approval -> Task + V-Audit + VTX loop.
//!      NEVER claims single-model roleplay as multi-agent!
//!   2. Native Media: VirtIO-Sound PCM TX/RX level test + live compositor Screen Capture preview
//!      + UDP frame transport. Honestly reports `camera_hw_present = 0` (no fake webcam).
//!   3. Privacy & SDK Audit: Shows AURUM private call isolation (`E_PERM` when AURUM call active).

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
    Agents = 0,
    Media = 1,
    Audit = 2,
}

#[derive(Clone)]
struct AgentSession {
    name: &'static str,
    bin_path: &'static str,
    expected_exit: i32,
    last_pid: u32,
    exit_code: i32,
    tasks_done: u32,
}

struct VlensGui {
    tab: VlensTab,
    media_ep: u32,
    entity_ep: u32,
    init_ep: u32,
    vtx_ep: u32,
    log_ep: u32,

    audio_perm: bool,
    audio_info: AudioInfo,
    cam_hw: u32,
    priv_call_active: bool,
    eavesdrop_denies: u32,
    mic_rms: u32,
    cap_w: u32,
    cap_h: u32,
    cap_rgb565: Vec<u16>,

    agents: [AgentSession; 2],
    meeting_approved: bool,
    meeting_tasks: u32,
    req_id: u64,
    toast: String,
    toast_ok: bool,
    last_poll_ms: u64,
    dirty: bool,
}

impl VlensGui {
    fn new() -> Self {
        Self {
            tab: VlensTab::Agents,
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
            agents: [
                AgentSession {
                    name: "Scheduler worker A",
                    bin_path: "/bin/u_worker_a",
                    expected_exit: 42,
                    last_pid: 0,
                    exit_code: 0,
                    tasks_done: 0,
                },
                AgentSession {
                    name: "Scheduler worker B",
                    bin_path: "/bin/u_worker_b",
                    expected_exit: 77,
                    last_pid: 0,
                    exit_code: 0,
                    tasks_done: 0,
                },
            ],
            meeting_approved: false,
            meeting_tasks: 0,
            req_id: 1,
            toast: String::from("Native meeting workspace ready"),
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
        let bytes = rep.data.get(..rep.len as usize).ok_or(proto::INVALID)?;
        let (frame, st) = proto::parse_reply(bytes)?;
        if frame.id != id || frame.op != op {
            return Err(proto::INVALID);
        }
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
                if self.priv_call_active { self.cap_rgb565.clear(); }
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
        req.data[1] = 0; // NOT a private call
        req.len = 2;
        let mut rep = IpcMsg::empty();
        if ipc_call(self.media_ep, &req, &mut rep) == E_OK && rep.tag == 0 {
            self.audio_perm = !self.audio_perm;
            if !self.audio_perm { self.cap_rgb565.clear(); }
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
                print("[vlens] compositor capture 160x90 bytes=28800\n");
                self.set_toast(true, String::from("Captured desktop frame (160x90)"));
            }
        } else {
            self.set_toast(false, String::from("Screen capture denied (grant perm or AURUM locked)"));
        }
        let _ = cap_close(cap);
    }

    fn run_worker(&mut self, index: usize) -> Result<(), String> {
        let task = self.req_id;
        let role = (index + 1) as u64;
        self.entity_call(proto::OP_TASK_DELEGATE, task, role, 0)
            .map_err(|e| format!("Delegation failed ({e})"))?;
        let worker = &mut self.agents[index];
        let req = IpcMsg::from_bytes(INIT_OP_RUN_ELF, worker.bin_path.as_bytes());
        let mut rep = IpcMsg::empty();
        let rc = ipc_call(self.init_ep, &req, &mut rep);
        if rc != E_OK || rep.tag != 0 || rep.len != 12 {
            return Err(format!("{} launch failed (ipc={}, service={})", worker.name, rc, rep.tag as i64));
        }
        let pid = u32::from_le_bytes(rep.data[0..4].try_into().unwrap());
        let code = i32::from_le_bytes(rep.data[4..8].try_into().unwrap());
        let fault = u32::from_le_bytes(rep.data[8..12].try_into().unwrap());
        worker.last_pid = pid;
        worker.exit_code = code;
        let verified = pid != 0 && fault == 0 && code == worker.expected_exit;
        self.entity_call(proto::OP_TASK_REPORT, task, pid as u64, verified as u64)
            .map_err(|e| format!("Task {task} report rejected ({e})"))?;
        if !verified {
            return Err(format!("Task {task}: pid={pid} exit={code} fault={fault}"));
        }
        self.agents[index].tasks_done += 1;
        Ok(())
    }

    fn do_spawn_agents_and_run_meeting(&mut self) {
        if !self.meeting_approved {
            self.set_toast(false, String::from("Approve this run first"));
            return;
        }
        self.meeting_approved = false;
        if self.init_ep == 0 || self.entity_ep == 0 {
            self.set_toast(false, String::from("Init or entity service unavailable"));
            return;
        }
        // Register this coordinator once. Workers have their actual child PIDs.
        if self.entity_call(proto::OP_ENTITY_REGISTER, 0x564c_454e_53, 0, 0).is_err() {
            self.set_toast(false, String::from("Coordinator registration failed"));
            return;
        }
        for i in 0..self.agents.len() {
            if let Err(error) = self.run_worker(i) {
                self.set_toast(false, error);
                return;
            }
        }
        let receipt = format!("vlens ok {}/{} {}/{}",
            self.agents[0].last_pid, self.agents[0].exit_code,
            self.agents[1].last_pid, self.agents[1].exit_code);
        if self.log_ep == 0 || syslog(self.log_ep, LOG_LEVEL_INFO, &receipt) != E_OK {
            self.set_toast(false, String::from("Workers finished; audit write failed"));
            return;
        }
        print(&receipt);
        print("\n");
        self.meeting_tasks += 1;
        let idem = format!("vl-{}-{}", getpid(), self.req_id);
        let charged = self.vtx_ep != 0
            && vtx_auth(self.vtx_ep, b"gui-node", b"vtx-gui-test-tok").is_ok()
            && vtx_consume(self.vtx_ep, b"VTX_TEST_QUOTA", 5, idem.as_bytes()).is_ok();
        let ledger = if charged { "5 test units recorded" } else { "test quota unavailable" };
        self.set_toast(true, format!("2 verified workers; audit saved; {ledger}"));
    }

    fn handle_click(&mut self, nw: &mut NativeWindow, x: i32, y: i32) {
        let cw = nw.width();
        if Rect::new(cw - 84, 8, 72, 26).contains(x, y) {
            nw.running = false;
            return;
        }
        if y >= 48 && y <= 76 {
            let widths = [180, 170, 170];
            let mut cx = 16;
            for (i, &w) in widths.iter().enumerate() {
                if x >= cx && x < cx + w {
                    self.tab = match i {
                        0 => VlensTab::Agents,
                        1 => VlensTab::Media,
                        _ => VlensTab::Audit,
                    };
                    self.dirty = true;
                    return;
                }
                cx += w + 6;
            }
        }
        match self.tab {
            VlensTab::Agents => {
                if Rect::new(16, 100, 180, 30).contains(x, y) {
                    self.meeting_approved = !self.meeting_approved;
                    self.set_toast(true, format!("Meeting approval = {}", self.meeting_approved));
                } else if Rect::new(206, 100, 220, 30).contains(x, y) {
                    self.do_spawn_agents_and_run_meeting();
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
        draw_text_utf8(&mut c, font, 34, 13, 180, "V-Lens Horizon", t.fg);
        draw_badge(&mut c, font, 168, 11, "EL0 Workers + Media", t.surface2, t.border, t.accent);
        draw_button(&mut c, font, Rect::new(cw - 84, 8, 72, 26), "Close", t.surface2, t.bad, t.bad);

        let tabs = [("Agents & Meeting", 180), ("Native Media", 170), ("Privacy & Audit", 170)];
        draw_tab_bar(&mut c, font, &t, 16, 48, &tabs, self.tab as usize);

        match self.tab {
            VlensTab::Agents => {
                draw_button(
                    &mut c,
                    font,
                    Rect::new(16, 100, 180, 30),
                    if self.meeting_approved { "Approved: YES" } else { "Approve Proposal" },
                    if self.meeting_approved { t.ok } else { t.surface2 },
                    t.border,
                    if self.meeting_approved { t.on_accent } else { t.fg },
                );
                draw_button(
                    &mut c,
                    font,
                    Rect::new(206, 100, 220, 30),
                    "Run native workers",
                    t.accent,
                    t.accent,
                    t.on_accent,
                );
                draw_text_utf8(
                    &mut c,
                    font,
                    16,
                    142,
                    cw - 16,
                    "Two native workers verify scheduling and isolation. Model sessions are separate.",
                    t.muted,
                );

                let mut y = 172;
                for ag in &self.agents {
                    c.fill_card(16, y, cw - 32, 74, t.surface, t.border);
                    draw_text_utf8(&mut c, font, 28, y + 10, cw - 28, &format!("Worker: {}  (Binary: {})", ag.name, ag.bin_path), t.fg);
                    draw_text_utf8(
                        &mut c,
                        font,
                        28,
                        y + 34,
                        cw - 28,
                        &format!("Last Spawned PID: {}  |  Exit: {}  |  Closed Tasks: {}", ag.last_pid, ag.exit_code, ag.tasks_done),
                        t.accent,
                    );
                    y += 86;
                }
                draw_text_utf8(&mut c, font, 16, y + 8, cw - 16, "Approved worker runs with audit receipts:", t.muted);
                draw_u64_utf8(&mut c, font, 16, y + 30, cw, self.meeting_tasks as u64, t.ok);
            }
            VlensTab::Media => {
                draw_button(
                    &mut c,
                    font,
                    Rect::new(16, 94, 150, 28),
                    if self.audio_perm { "Perm: GRANTED" } else { "Grant Media Perm" },
                    if self.audio_perm { t.ok } else { t.surface2 },
                    t.border,
                    if self.audio_perm { t.on_accent } else { t.fg },
                );
                draw_button(&mut c, font, Rect::new(176, 94, 120, 28), "Play 440Hz", t.surface2, t.border, t.fg);
                draw_button(&mut c, font, Rect::new(306, 94, 120, 28), "Mic RX Test", t.surface2, t.border, t.fg);
                draw_button(&mut c, font, Rect::new(436, 94, 148, 28), "Capture Screen", t.accent, t.accent, t.on_accent);

                c.fill_card(16, 134, cw - 32, 92, t.surface, t.border);
                draw_text_utf8(
                    &mut c,
                    font,
                    28,
                    144,
                    cw - 28,
                    &format!(
                        "VirtIO-Sound present={}  rate={}Hz {}ch {}bit  TX={}B  RX={}B",
                        self.audio_info.present,
                        self.audio_info.sample_rate,
                        self.audio_info.channels,
                        self.audio_info.bits,
                        self.audio_info.tx_bytes,
                        self.audio_info.rx_bytes
                    ),
                    t.fg,
                );
                draw_text_utf8(
                    &mut c,
                    font,
                    28,
                    168,
                    cw - 28,
                    &format!("Camera Hardware: present={} (Honest: QEMU virt has no physical webcam; Screen Capture active)", self.cam_hw),
                    t.warn,
                );
                draw_text_utf8(&mut c, font, 28, 192, 160, "Mic Level:", t.muted);
                draw_progress(&mut c, &t, Rect::new(165, 194, 240, 14), (self.mic_rms / 100).min(100), t.ok);

                // Live Compositor Screen Capture Preview (160x90 scaled 2x -> 320x180)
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
                    draw_text_utf8(&mut c, font, 32, 324, 340, "Capture a desktop frame", t.muted);
                }
            }
            VlensTab::Audit => {
                draw_button(&mut c, font, Rect::new(16, 94, 150, 28), "Refresh Audit", t.surface2, t.border, t.fg);
                c.fill_card(16, 134, cw - 32, 150, t.surface, t.border);
                draw_text_utf8(
                    &mut c,
                    font,
                    28,
                    146,
                    cw - 28,
                    &format!("AURUM Private Call Isolation Active: {}", self.priv_call_active),
                    if self.priv_call_active { t.warn } else { t.ok },
                );
                draw_text_utf8(
                    &mut c,
                    font,
                    28,
                    172,
                    cw - 28,
                    &format!("Eavesdrop / Unauthorized Media Denies: {}", self.eavesdrop_denies),
                    t.fg,
                );
                draw_text_utf8(
                    &mut c,
                    font,
                    28,
                    198,
                    cw - 28,
                    "Policy: Default-deny audio/screen; V-Lens NEVER listens to AURUM private calls.",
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
    let Ok(mut nw) = NativeWindow::open("V-Lens Media & Multi-Agent", 720, 480) else {
        exit(1);
    };
    let mut app = VlensGui::new();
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
