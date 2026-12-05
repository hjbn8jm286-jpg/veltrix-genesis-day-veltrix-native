#![no_std]
#![no_main]

//! Federation and Bridge control. Every refresh calls veltrix.federation.
//! Diagnostics stay folded until the operator opens them.

use core::cell::UnsafeCell;
use libveltrix::font::{draw_text_utf8, draw_u64_utf8};
use libveltrix::heap::CoalescingHeap;
use libveltrix::ui::{draw_button, NativeWindow, Rect};
use libveltrix::*;

#[global_allocator]
static HEAP: CoalescingHeap<{ 16 * 1024 }> = CoalescingHeap::new();

struct FedGui {
    fed_ep: u32,
    line: [u8; 160],
    line_len: usize,
    ok: bool,
    diag: bool,
    dirty: bool,
    last_poll_ms: u64,
}

impl FedGui {
    const fn new() -> Self {
        Self {
            fed_ep: 0,
            line: [0; 160],
            line_len: 0,
            ok: false,
            diag: false,
            dirty: true,
            last_poll_ms: 0,
        }
    }

    fn set_line(&mut self, ok: bool, text: &str) {
        let bytes = text.as_bytes();
        let n = bytes.len().min(self.line.len());
        self.line[..n].copy_from_slice(&bytes[..n]);
        self.line_len = n;
        self.ok = ok;
        self.dirty = true;
    }

    fn connect(&mut self) {
        self.fed_ep = wait_for_service(FED_SVC_NAME, 2000).unwrap_or(0);
        if self.fed_ep == 0 {
            self.set_line(false, "veltrix.federation missing");
            print("[fed-gui] service-missing\n");
            return;
        }
        for _ in 0..40 {
            self.refresh();
            if self.ok {
                return;
            }
            sleep_ms(25);
        }
        print("[fed-gui] discover-failed\n");
    }

    fn refresh(&mut self) {
        if self.fed_ep == 0 {
            return;
        }
        let mut resp = [0u8; 512];
        match fed_call_shm(self.fed_ep, FED_OP_DOMAIN_DISCOVER, b"", &mut resp) {
            Ok(n) => {
                let n = n.min(self.line.len());
                self.line[..n].copy_from_slice(&resp[..n]);
                self.line_len = n;
                self.ok = true;
                self.dirty = true;
                if n == 0 {
                    print("[fed-gui] catalog-empty\n");
                } else if let Ok(text) = core::str::from_utf8(&resp[..n]) {
                    print("[fed-gui] ");
                    print(text);
                    print("\n");
                }
            }
            Err(_) => {
                self.set_line(false, "discover failed");
            }
        }
    }

    fn click(&mut self, nw: &mut NativeWindow, x: i32, y: i32) {
        let cw = nw.width();
        let ch = nw.height();
        if Rect::new(cw - 84, 10, 72, 28).contains(x, y) {
            nw.running = false;
            return;
        }
        let ay = ch - 78;
        if y >= ay && y <= ay + 34 {
            if x < cw / 2 {
                self.refresh();
            } else {
                self.diag = !self.diag;
                self.dirty = true;
            }
        }
    }

    fn render(&self, nw: &mut NativeWindow) {
        let t = nw.theme;
        let cw = nw.width();
        let ch = nw.height();
        let font = nw.font.as_font();
        let font = font.as_ref();
        let wm_w = nw.wm.width;
        let wm_h = nw.wm.height;
        let wm_fmt = nw.wm.pixel_format;
        let mut c = libveltrix::gfx::Canvas::new(nw.wm.pixels_mut(), wm_w, wm_h, wm_w, wm_fmt);
        c.fill_rect(0, 0, cw, ch, t.bg2);
        c.fill_rect(0, 0, cw, 46, t.surface);
        c.fill_rect(0, 45, cw, 1, t.border);
        draw_text_utf8(&mut c, font, 16, 15, cw - 110, "Federation & Bridge", t.fg);
        draw_button(&mut c, font, Rect::new(cw - 84, 10, 72, 28), "Close", t.surface2, t.bad, t.bad);
        c.fill_card(16, 58, cw - 32, 36, t.surface, t.warn);
        draw_text_utf8(&mut c, font, 26, 68, cw - 40, "component  production_clearance=false  live_market=0", t.warn);
        c.fill_card(16, 106, cw - 32, ch - 200, t.surface, t.border);
        draw_text_utf8(&mut c, font, 28, 118, cw - 40, "Public catalog from veltrix.federation", t.accent);
        let shown = core::str::from_utf8(&self.line[..self.line_len]).unwrap_or("catalog unavailable");
        let shown = if shown.is_empty() { "no public domains" } else { shown };
        draw_text_utf8(&mut c, font, 28, 150, cw - 40, shown, if self.ok { t.ok } else { t.bad });
        if self.diag {
            draw_text_utf8(&mut c, font, 28, 186, 160, "service endpoint", t.muted);
            draw_u64_utf8(&mut c, font, 190, 186, cw - 40, self.fed_ep as u64, t.fg);
            draw_text_utf8(&mut c, font, 28, 212, 160, "uptime ms", t.muted);
            draw_u64_utf8(&mut c, font, 190, 212, cw - 40, uptime_ms(), t.fg);
        } else {
            draw_text_utf8(&mut c, font, 28, 186, cw - 40, "diagnostics folded", t.muted);
        }
        let ay = ch - 78;
        let bw = (cw - 48) / 2;
        draw_button(&mut c, font, Rect::new(16, ay, bw, 34), "Refresh", t.surface2, t.accent, t.fg);
        draw_button(&mut c, font, Rect::new(24 + bw, ay, cw - 40 - bw, 34), "Diagnostics", t.surface2, t.muted, t.fg);
        let _ = nw.wm.present();
    }
}

struct SyncState(UnsafeCell<FedGui>);
unsafe impl Sync for SyncState {}
static ST: SyncState = SyncState(UnsafeCell::new(FedGui::new()));

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let mut nw = match NativeWindow::open("Federation Bridge", 640, 400) {
        Ok(w) => w,
        Err(_) => {
            print("[fed-gui] window-failed\n");
            exit(1);
        }
    };
    let st = unsafe { &mut *ST.0.get() };
    st.connect();
    while nw.running {
        use libveltrix::sdk::vevent::{poll, Event};
        while let Some(event) = poll(&mut nw) {
            match event {
                Event::Resize { .. } | Event::ThemeChanged { .. } => st.dirty = true,
                Event::PointerDown { x, y, .. } => st.click(&mut nw, x, y),
                _ => {}
            }
        }
        let now = uptime_ms();
        if now.saturating_sub(st.last_poll_ms) >= 2000 {
            st.last_poll_ms = now;
            st.refresh();
        }
        if st.dirty {
            st.render(&mut nw);
            st.dirty = false;
        }
        sleep_ms(16);
    }
    if st.fed_ep != 0 {
        let _ = cap_close(st.fed_ep);
    }
    nw.close();
    exit(0)
}
