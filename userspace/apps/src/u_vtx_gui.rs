#![no_std]
#![no_main]

//! VTX Isolated Quota Ledger & System Metering GUI (`u_vtx_gui`) — Genesis Day 0.2.0
//! Independent EL0 ARM64 client using `"veltrix.wm"` (V-SHM window) + `"veltrix.vtx"` IPC
//! + live kernel `SYS_SYSINFO` telemetry.
//! Strictly respects security boundaries: `VTX-TEST-ISOLATED`, `live_market_enabled = 0`.

use core::cell::UnsafeCell;
use libveltrix::gfx::{purity, Canvas};
use libveltrix::*;

const WIN_W: u32 = 560;
const WIN_H: u32 = 400;

struct VtxGuiState {
    vtx_ep: u32,
    st: VtxServiceStatus,
    mem: MemInfo,
    avail: u64,
    frozen: u64,
    verified_ok: bool,
    authed: bool,
    op_seq: u64,
    msg: [u8; 64],
    msg_len: usize,
    msg_ok: bool,
    last_poll_ms: u64,
    dirty: bool,
    running: bool,
}

impl VtxGuiState {
    const fn new() -> Self {
        Self {
            vtx_ep: 0,
            st: VtxServiceStatus::empty(),
            mem: MemInfo::empty(),
            avail: 0,
            frozen: 0,
            verified_ok: false,
            authed: false,
            op_seq: 1,
            msg: [0; 64],
            msg_len: 0,
            msg_ok: true,
            last_poll_ms: 0,
            dirty: true,
            running: true,
        }
    }

    fn set_msg(&mut self, ok: bool, s: &str) {
        let b = s.as_bytes();
        let n = b.len().min(64);
        self.msg[..n].copy_from_slice(&b[..n]);
        self.msg_len = n;
        self.msg_ok = ok;
        self.dirty = true;
    }

    fn refresh(&mut self) {
        let _ = sysinfo_mem(&mut self.mem);
        if self.vtx_ep != 0 {
            if let Ok(s) = vtx_status(self.vtx_ep) {
                self.st = s;
            }
            if let Ok(b) = vtx_balance(self.vtx_ep, b"gui-node", b"VTX_TEST_QUOTA") {
                self.avail = b.available;
                self.frozen = b.frozen;
            }
        }
        self.dirty = true;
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

    fn handle_click(&mut self, x: i32, y: i32) {
        if y >= 278 && y <= 314 {
            if x >= 20 && x <= 146 {
                self.init_test_ledger();
            } else if x >= 156 && x <= 282 {
                self.do_mint();
            } else if x >= 292 && x <= 426 {
                self.do_consume();
            } else if x >= 436 && x <= 540 {
                self.do_verify();
            }
        } else if y >= 14 && y <= 44 && x >= 480 && x <= 546 {
            self.running = false;
        }
    }

    fn render(&self, win: &mut WmWindow) {
        let fmt = win.pixel_format;
        let mut c = Canvas::new(win.pixels_mut(), WIN_W, WIN_H, WIN_W, fmt);
        c.fill_rect(0, 0, WIN_W as i32, WIN_H as i32, purity::BG2);

        c.fill_rect(0, 0, WIN_W as i32, 52, purity::SURFACE);
        c.fill_rect(0, 51, WIN_W as i32, 1, purity::BORDER);
        c.draw_str(16, 18, "VTX GENESIS 0.0.1 QUOTA & METER", purity::GOLD, 1);
        c.draw_str(308, 18, "[native-live]", purity::OK, 1);
        c.draw_button(480, 14, 66, 30, "Quit", purity::SURFACE2, purity::BAD, purity::BAD);

        // Safety boundary banner
        c.fill_card(18, 66, 524, 34, purity::SURFACE, purity::WARN);
        c.draw_str(28, 76, "BOUNDARY: VTX-TEST-ISOLATED | live_market=0 (NO real funds)", purity::WARN, 1);

        // Live Resource Telemetry
        c.fill_card(18, 112, 254, 150, purity::SURFACE, purity::BORDER);
        c.draw_str(30, 124, "SYSTEM TELEMETRY (LIVE)", purity::ACCENT, 1);
        c.draw_str(30, 150, "Active Procs:", purity::MUTED, 1);
        c.draw_u64(160, 150, self.mem.active_procs as u64, purity::FG);
        let used_k = (self.mem.total_pages.saturating_sub(self.mem.free_pages) * self.mem.page_size) / 1024;
        c.draw_str(30, 174, "Mem Used KiB:", purity::MUTED, 1);
        c.draw_u64(160, 174, used_k, purity::FG);
        c.draw_str(30, 198, "SHM Objects :", purity::MUTED, 1);
        c.draw_u64(160, 198, self.mem.shm_objects as u64, purity::FG);
        c.draw_str(30, 222, "Uptime ms   :", purity::MUTED, 1);
        c.draw_u64(160, 222, uptime_ms(), purity::OK);

        // Double-entry Ledger Card
        c.fill_card(286, 112, 256, 150, purity::SURFACE, purity::BORDER);
        c.draw_str(298, 124, "INTEGER DOUBLE-ENTRY", purity::GOLD, 1);
        c.draw_str(298, 150, "Accounts :", purity::MUTED, 1);
        c.draw_u64(408, 150, self.st.account_count as u64, purity::FG);
        c.draw_str(298, 174, "Audit Seq:", purity::MUTED, 1);
        c.draw_u64(408, 174, self.st.audit_seq, purity::FG);
        c.draw_str(298, 198, "Quota Bal:", purity::MUTED, 1);
        c.draw_u64(408, 198, self.avail, purity::OK);
        c.draw_str(298, 222, "Chain OK :", purity::MUTED, 1);
        c.draw_str(408, 222, if self.verified_ok { "VERIFIED" } else { "CHECK" }, purity::ACCENT, 1);

        // Actions
        c.draw_button(20, 278, 126, 36, "Init Test", purity::SURFACE2, purity::ACCENT, purity::FG);
        c.draw_button(156, 278, 126, 36, "Mint +100", purity::SURFACE2, purity::OK, purity::OK);
        c.draw_button(292, 278, 134, 36, "Consume -10", purity::SURFACE2, purity::WARN, purity::WARN);
        c.draw_button(436, 278, 104, 36, "Verify", purity::SURFACE2, purity::GOLD, purity::GOLD);

        c.fill_rect(0, (WIN_H - 36) as i32, WIN_W as i32, 36, purity::BG);
        c.fill_rect(0, (WIN_H - 36) as i32, WIN_W as i32, 1, purity::BORDER);
        let s = core::str::from_utf8(&self.msg[..self.msg_len]).unwrap_or("Ready");
        c.draw_str_clipped(16, (WIN_H - 26) as i32, (WIN_W - 16) as i32, s, if self.msg_ok { purity::OK } else { purity::BAD });
        let _ = win.present();
    }
}

struct SyncState(UnsafeCell<VtxGuiState>);
unsafe impl Sync for SyncState {}
static ST: SyncState = SyncState(UnsafeCell::new(VtxGuiState::new()));

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let mut win = match WmWindow::create("VTX Ledger [native-live]", WIN_W, WIN_H) {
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

    while st.running {
        while let Some((kind, a, b, _c, _d)) = win.poll_event() {
            match kind {
                WM_EVT_CLOSE_REQ => st.running = false,
                WM_EVT_MOUSE_DOWN => st.handle_click(a, b),
                _ => {}
            }
        }
        let now = uptime_ms();
        if now.saturating_sub(st.last_poll_ms) >= 1500 {
            st.last_poll_ms = now;
            st.refresh();
        }
        if st.dirty {
            st.render(&mut win);
            st.dirty = false;
        }
        sleep_ms(16);
    }

    if st.vtx_ep != 0 {
        let _ = cap_close(st.vtx_ep);
    }
    win.close();
    exit(0)
}
