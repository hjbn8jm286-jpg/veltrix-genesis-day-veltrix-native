#![no_std]
#![no_main]

//! VTX Quota Ledger & System Metering GUI (`u_vtx_gui`) — Horizon 0.3.0
//! Uses `NativeWindow` + `libveltrix::ui` (`ThemeTokens`, shared `VfnFont`, resize, heartbeat)
//! + `"veltrix.vtx"` IPC + live kernel `SYS_SYSINFO` telemetry.
//! Strictly respects security boundaries: `VTX-TEST-ISOLATED`, `live_market_enabled = 0`.

use core::cell::UnsafeCell;
use libveltrix::font::{draw_text_utf8, draw_u64_utf8};
use libveltrix::heap::CoalescingHeap;
use libveltrix::ui::{draw_badge, draw_button, draw_icon, NativeWindow, Rect, UiIcon};
use libveltrix::*;

#[global_allocator]
static HEAP: CoalescingHeap<{ 16 * 1024 }> = CoalescingHeap::new();

struct VtxGuiState {
    vtx_ep: u32,
    st: VtxServiceStatus,
    mem: MemInfo,
    kstats: KernelStatsInfo,
    avail: u64,
    frozen: u64,
    verified_ok: bool,
    authed: bool,
    budget_limit: u64,
    metered_spent: u64,
    cpu: Option<VtxCpuSample>,
    op_seq: u64,
    msg: [u8; 72],
    msg_len: usize,
    msg_ok: bool,
    last_poll_ms: u64,
    dirty: bool,
}

impl VtxGuiState {
    const fn new() -> Self {
        Self {
            vtx_ep: 0,
            st: VtxServiceStatus::empty(),
            mem: MemInfo::empty(),
            kstats: KernelStatsInfo::empty(),
            avail: 0,
            frozen: 0,
            verified_ok: false,
            authed: false,
            budget_limit: 5000,
            metered_spent: 0,
            cpu: None,
            op_seq: 1,
            msg: [0; 72],
            msg_len: 0,
            msg_ok: true,
            last_poll_ms: 0,
            dirty: true,
        }
    }

    fn set_msg(&mut self, ok: bool, s: &str) {
        let b = s.as_bytes();
        let n = b.len().min(72);
        self.msg[..n].copy_from_slice(&b[..n]);
        self.msg_len = n;
        self.msg_ok = ok;
        self.dirty = true;
    }

    fn refresh(&mut self) {
        let _ = sysinfo_mem(&mut self.mem);
        let _ = sysinfo_kernel_stats(&mut self.kstats);
        if self.vtx_ep != 0 {
            self.cpu = vtx_caller_cpu(self.vtx_ep).ok();
            if let Ok(s) = vtx_status(self.vtx_ep) {
                self.st = s;
            }
            if let Ok(b) = vtx_balance(self.vtx_ep, b"gui-node", b"VTX_TEST_QUOTA") {
                self.avail = b.available;
                self.frozen = b.frozen;
            }
            if let Ok(rl) = vtx_resource_log(self.vtx_ep, b"gui-node") {
                self.metered_spent = rl.total;
                if rl.frozen > 0 {
                    self.budget_limit = rl.frozen;
                }
            }
        }
        self.dirty = true;
    }

    fn sample_cpu(&mut self) {
        self.refresh();
        match self.cpu {
            Some(_) => self.set_msg(true, "This app: scheduler CPU ticks. Other per-app usage unavailable."),
            None => self.set_msg(false, "Caller CPU counters unavailable"),
        }
    }

    fn next_idem(&mut self, tag: &str) -> ([u8; 24], usize) {
        let mut out = [0u8; 24];
        let tb = tag.as_bytes();
        let tn = tb.len().min(12);
        out[..tn].copy_from_slice(&tb[..tn]);
        let mut v = self.op_seq;
        self.op_seq += 1;
        let mut digits = [0u8; 10];
        let mut dn = 0usize;
        if v == 0 {
            digits[0] = b'0';
            dn = 1;
        } else {
            while v > 0 && dn < 10 {
                digits[dn] = b'0' + (v % 10) as u8;
                v /= 10;
                dn += 1;
            }
            digits[..dn].reverse();
        }
        out[tn..tn + dn].copy_from_slice(&digits[..dn]);
        (out, tn + dn)
    }

    fn init_test_ledger(&mut self) {
        if self.vtx_ep == 0 {
            return;
        }
        if vtx_auth(self.vtx_ep, b"treasury", b"Vtx-Test-Root-001").is_ok() {
            let _ = vtx_register_asset(
                self.vtx_ep,
                b"VTX_TEST_QUOTA",
                b"quota",
                1_000_000,
                VTX_ASSET_FLAG_ISOLATED_TEST,
            );
            let _ = vtx_create_account(self.vtx_ep, b"gui-node", VTX_ROLE_STANDARD, b"vtx-gui-test-tok");
            self.authed = true;
            if self.op_seq == 0 {
                self.op_seq = uptime_ms().max(1);
            }
            self.set_msg(true, "Isolated test treasury + gui-node & VTX_TEST_QUOTA ready");
        } else {
            self.set_msg(false, "Treasury auth failed");
        }
        self.refresh();
    }

    fn do_mint(&mut self) {
        if !self.authed {
            self.init_test_ledger();
        }
        if vtx_auth(self.vtx_ep, b"treasury", b"Vtx-Test-Root-001").is_err() {
            self.set_msg(false, "Treasury auth failed");
            return;
        }
        let (idem, ilen) = self.next_idem("gmint-");
        match vtx_mint(self.vtx_ep, b"gui-node", b"VTX_TEST_QUOTA", 100, &idem[..ilen]) {
            Ok(_) => self.set_msg(true, "Minted +100 VTX_TEST_QUOTA (double-entry ledger)"),
            Err(_) => self.set_msg(false, "Mint failed (check auth/supply)"),
        }
        self.refresh();
    }

    fn do_consume(&mut self) {
        if !self.authed {
            self.init_test_ledger();
        }
        if vtx_auth(self.vtx_ep, b"gui-node", b"vtx-gui-test-tok").is_err() {
            self.set_msg(false, "gui-node auth failed");
            return;
        }
        let (idem, ilen) = self.next_idem("gcons-");
        match vtx_consume(self.vtx_ep, b"VTX_TEST_QUOTA", 10, &idem[..ilen]) {
            Ok(_) => self.set_msg(true, "Consumed 10 VTX_TEST_QUOTA compute quotas"),
            Err(_) => self.set_msg(false, "Consume failed (mint quotas first)"),
        }
        self.refresh();
    }

    fn do_verify(&mut self) {
        if self.vtx_ep == 0 {
            return;
        }
        match vtx_verify(self.vtx_ep) {
            Ok(_) => {
                self.verified_ok = true;
                self.set_msg(true, "Conservation + SHA-256 audit hash chain VERIFIED");
            }
            Err(_) => {
                self.verified_ok = false;
                self.set_msg(false, "Verification failed");
            }
        }
        self.refresh();
    }

    fn handle_click(&mut self, nw: &mut NativeWindow, x: i32, y: i32) {
        let cw = nw.width();
        let ch = nw.height();
        let ay = ch - 82;
        if y >= ay && y <= ay + 34 {
            let bw = (cw - 68) / 5;
            if x >= 16 && x <= 16 + bw {
                self.init_test_ledger();
            } else if x >= 24 + bw && x <= 24 + bw * 2 {
                self.do_mint();
            } else if x >= 32 + bw * 2 && x <= 32 + bw * 3 {
                self.do_consume();
            } else if x >= 40 + bw * 3 && x <= 40 + bw * 4 {
                self.sample_cpu();
            } else if x >= 48 + bw * 4 && x <= cw - 16 {
                self.do_verify();
            }
        } else if Rect::new(cw - 84, 10, 72, 28).contains(x, y) {
            nw.running = false;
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

        // Top Bar
        c.fill_rect(0, 0, cw, 46, t.surface);
        c.fill_rect(0, 45, cw, 1, t.border);
        draw_icon(&mut c, UiIcon::Coins, 14, 15, t.gold);
        draw_text_utf8(&mut c, font, 36, 15, cw - 180, "VTX Resource Economy · Horizon", t.gold);
        draw_badge(&mut c, font, cw - 178, 13, "native-live", t.surface2, t.ok, t.ok);
        draw_button(&mut c, font, Rect::new(cw - 84, 10, 72, 28), "Close", t.surface2, t.bad, t.bad);

        // Safety boundary banner
        c.fill_card(16, 56, cw - 32, 32, t.surface, t.warn);
        draw_text_utf8(&mut c, font, 26, 64, cw - 24, "BOUNDARY: VTX-TEST-ISOLATED | live_market=0 (NO real funds / resale)", t.warn);

        let card_w = (cw - 44) / 2;
        let card_h = (ch - 190).max(150);

        // Left: Live Resource Telemetry
        c.fill_card(16, 98, card_w, card_h, t.surface, t.border);
        draw_text_utf8(&mut c, font, 28, 108, 16 + card_w - 12, "LIVE KERNEL & SYSTEM TELEMETRY", t.accent);
        c.fill_rect(26, 130, card_w - 20, 1, t.border);

        draw_text_utf8(&mut c, font, 28, 142, 165, "Active Procs:", t.muted);
        draw_u64_utf8(&mut c, font, 170, 142, 16 + card_w - 10, self.mem.active_procs as u64, t.fg);

        let used_k = (self.mem.total_pages.saturating_sub(self.mem.free_pages) * self.mem.page_size) / 1024;
        draw_text_utf8(&mut c, font, 28, 168, 165, "Mem Used KiB:", t.muted);
        draw_u64_utf8(&mut c, font, 170, 168, 16 + card_w - 10, used_k, t.fg);

        draw_text_utf8(&mut c, font, 28, 194, 165, "SHM / PT Pgs:", t.muted);
        draw_u64_utf8(&mut c, font, 170, 194, 16 + card_w - 10, self.mem.shm_objects as u64, t.fg);

        draw_text_utf8(&mut c, font, 28, 220, 165, "IPC Calls   :", t.muted);
        draw_u64_utf8(&mut c, font, 170, 220, 16 + card_w - 10, self.kstats.ipc_calls, t.accent2);

        draw_text_utf8(&mut c, font, 28, 246, 165, "App CPU ticks:", t.muted);
        if let Some(sample) = self.cpu {
            draw_u64_utf8(&mut c, font, 170, 246, 16 + card_w - 10, sample.run_ticks, t.ok);
        } else {
            draw_text_utf8(&mut c, font, 170, 246, 16 + card_w - 10, "Unavailable", t.muted);
        }
        draw_text_utf8(&mut c, font, 28, 272, 165, "System uptime:", t.muted);
        draw_u64_utf8(&mut c, font, 170, 272, 16 + card_w - 10, uptime_ms(), t.fg);

        // Right: Double-entry Ledger Card
        let rx = 28 + card_w;
        c.fill_card(rx, 98, card_w, card_h, t.surface, t.border);
        draw_text_utf8(&mut c, font, rx + 12, 108, rx + card_w - 12, "INTEGER DOUBLE-ENTRY LEDGER", t.gold);
        c.fill_rect(rx + 10, 130, card_w - 20, 1, t.border);

        draw_text_utf8(&mut c, font, rx + 12, 142, rx + 125, "Accounts :", t.muted);
        draw_u64_utf8(&mut c, font, rx + 130, 142, rx + card_w - 10, self.st.account_count as u64, t.fg);

        draw_text_utf8(&mut c, font, rx + 12, 168, rx + 125, "Audit Seq:", t.muted);
        draw_u64_utf8(&mut c, font, rx + 130, 168, rx + card_w - 10, self.st.audit_seq, t.fg);

        draw_text_utf8(&mut c, font, rx + 12, 194, rx + 125, "Quota Bal:", t.muted);
        draw_u64_utf8(&mut c, font, rx + 130, 194, rx + card_w - 10, self.avail, t.ok);

        draw_text_utf8(&mut c, font, rx + 12, 220, rx + 125, "Test spent:", t.muted);
        draw_u64_utf8(&mut c, font, rx + 130, 220, rx + card_w - 10, self.metered_spent, t.accent2);

        draw_text_utf8(&mut c, font, rx + 12, 246, rx + 125, "BudgetCap:", t.muted);
        draw_u64_utf8(&mut c, font, rx + 130, 246, rx + card_w - 10, self.budget_limit, t.fg);

        draw_text_utf8(&mut c, font, rx + 12, 272, rx + 125, "Chain OK :", t.muted);
        draw_badge(
            &mut c,
            font,
            rx + 130,
            270,
            if self.verified_ok { "VERIFIED" } else { "CHECK" },
            t.surface2,
            if self.verified_ok { t.ok } else { t.accent },
            if self.verified_ok { t.ok } else { t.accent },
        );

        // Action Buttons
        let ay = ch - 82;
        let bw = (cw - 68) / 5;
        draw_button(&mut c, font, Rect::new(16, ay, bw, 34), "Init Test", t.surface2, t.accent, t.fg);
        draw_button(&mut c, font, Rect::new(24 + bw, ay, bw, 34), "Mint +100", t.surface2, t.ok, t.ok);
        draw_button(&mut c, font, Rect::new(32 + bw * 2, ay, bw, 34), "Consume -10", t.surface2, t.warn, t.warn);
        draw_button(&mut c, font, Rect::new(40 + bw * 3, ay, bw, 34), "Sample CPU", t.accent, t.accent, t.on_accent);
        draw_button(&mut c, font, Rect::new(48 + bw * 4, ay, cw - 64 - bw * 4, 34), "Verify", t.surface2, t.gold, t.gold);

        // Bottom Status Bar
        c.fill_rect(0, ch - 34, cw, 34, t.bg);
        c.fill_rect(0, ch - 34, cw, 1, t.border);
        let s = core::str::from_utf8(&self.msg[..self.msg_len]).unwrap_or("Ready");
        draw_text_utf8(&mut c, font, 14, ch - 24, cw - 14, s, if self.msg_ok { t.ok } else { t.bad });
        let _ = nw.wm.present();
    }
}

struct SyncState(UnsafeCell<VtxGuiState>);
unsafe impl Sync for SyncState {}
static ST: SyncState = SyncState(UnsafeCell::new(VtxGuiState::new()));

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let mut nw = match NativeWindow::open("VTX Ledger [native]", 600, 420) {
        Ok(w) => w,
        Err(_) => exit(1),
    };
    let st = unsafe { &mut *ST.0.get() };
    st.vtx_ep = wait_for_service(VTX_SERVICE_NAME, 2000).unwrap_or(0);
    st.set_msg(st.vtx_ep != 0, if st.vtx_ep != 0 {
        "Connected to veltrix.vtx (isolated test quota ledger)"
    } else {
        "veltrix.vtx service unavailable"
    });
    st.refresh();

    while nw.running {
        use libveltrix::sdk::vevent::{poll, Event};
        while let Some(event) = poll(&mut nw) {
            match event {
                Event::Resize { .. } | Event::ThemeChanged { .. } => st.dirty = true,
                Event::PointerDown { x, y, .. } => st.handle_click(&mut nw, x, y),
                _ => {}
            }
        }
        let now = uptime_ms();
        if now.saturating_sub(st.last_poll_ms) >= 1500 {
            st.last_poll_ms = now;
            st.refresh();
        }
        if st.dirty {
            st.render(&mut nw);
            st.dirty = false;
        }
        sleep_ms(16);
    }

    if st.vtx_ep != 0 {
        let _ = cap_close(st.vtx_ep);
    }
    nw.close();
    exit(0)
}
