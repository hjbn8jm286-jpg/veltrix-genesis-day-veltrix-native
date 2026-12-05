#![no_std]
#![no_main]

//! Veltrix Native Media SDK Service (`"veltrix.media"`) — Horizon 0.3.0
//! Exposes real hardware & compositor media capabilities over Nexus IPC + V-SHM:
//! - VirtIO-Sound PCM TX/RX (`SYS_AUDIO_INFO` / `SYS_AUDIO_CTL` / `SYS_AUDIO_WRITE` / `SYS_AUDIO_READ`)
//! - Live compositor Screen Capture via `"veltrix.wm"` (`WM_OP_SCREEN_CAPTURE`, RGB565)
//! - RGB565 frame buffer submission / polling + real VirtIO-Net UDP media frame transport (`VMF1`)
//! - Strict privacy & permission isolation:
//!   * Explicit per-PID permission required (`MEDIA_OP_AUDIO_PERM`)
//!   * When AURUM IV sets `private_call = 1`, other PIDs (e.g. V-Lens) are blocked with `E_PERM`
//!     so V-Lens CANNOT eavesdrop on private communication by default!
//! - Honest hardware declaration: `camera_hw_present = 0` (QEMU virt has no physical webcam).

use libveltrix::*;

const MAX_PERM_PIDS: usize = 16;
const MAX_FRAME_BYTES: usize = 160 * 90 * 2; // 28,800 bytes RGB565

static mut PCM_BUF: [u8; 8192] = [0; 8192];
static mut FRAME_BUF: [u8; MAX_FRAME_BYTES] = [0; MAX_FRAME_BYTES];

struct MediaState {
    wm_ep: u32,
    net_ep: u32,
    permitted_pids: [u32; MAX_PERM_PIDS],
    private_call_pid: u32,
    capture_pid: u32,
    eavesdrop_denies: u32,
    frame_w: u32,
    frame_h: u32,
    frame_bytes: u32,
    frame_seq: u32,
}

impl MediaState {
    const fn new() -> Self {
        Self {
            wm_ep: 0,
            net_ep: 0,
            permitted_pids: [0; MAX_PERM_PIDS],
            private_call_pid: 0,
            capture_pid: 0,
            eavesdrop_denies: 0,
            frame_w: 0,
            frame_h: 0,
            frame_bytes: 0,
            frame_seq: 0,
        }
    }

    fn pid_alive(pid: u32) -> bool {
        if pid == 0 {
            return false;
        }
        for slot in 0..64usize {
            let mut pi = ProcInfo::empty();
            if sysinfo_proc(slot, &mut pi) == E_OK && pi.pid == pid && pi.state == 1 {
                return true;
            }
        }
        false
    }

    fn stop_capture(&mut self) -> i64 {
        if self.capture_pid == 0 { return E_OK; }
        let rc = audio_ctl(AUDIO_CTL_STOP_RX);
        if rc == E_OK { self.capture_pid = 0; }
        rc
    }

    fn sweep_dead(&mut self) {
        if self.capture_pid != 0 && !Self::pid_alive(self.capture_pid) {
            let _ = self.stop_capture();
        }
        if self.private_call_pid != 0 && !Self::pid_alive(self.private_call_pid) {
            self.end_private_call();
        }
        for p in &mut self.permitted_pids {
            if *p != 0 && !Self::pid_alive(*p) {
                *p = 0;
            }
        }
    }

    fn has_perm(&mut self, pid: u32) -> bool {
        self.sweep_dead();
        if self.private_call_pid != 0 && pid != self.private_call_pid {
            self.eavesdrop_denies += 1;
            return false;
        }
        self.permitted_pids.iter().any(|&p| p == pid)
    }

    fn forget_frame(&mut self) {
        self.frame_bytes = 0;
        self.frame_w = 0;
        self.frame_h = 0;
        unsafe { (*core::ptr::addr_of_mut!(FRAME_BUF)).fill(0) };
    }

    fn end_private_call(&mut self) {
        self.forget_frame();
        self.private_call_pid = 0;
    }

    fn set_perm(&mut self, pid: u32, allow: bool, priv_call: bool) -> i64 {
        self.sweep_dead();
        if pid == 0 { return E_PERM; }
        if !allow {
            if self.capture_pid == pid {
                let rc = self.stop_capture();
                if rc != E_OK { return rc; }
            }
            if self.private_call_pid == pid {
                self.end_private_call();
            }
            for p in &mut self.permitted_pids {
                if *p == pid { *p = 0; }
            }
            return E_OK;
        }
        if self.private_call_pid != 0 && self.private_call_pid != pid { return E_BUSY; }
        if priv_call && self.capture_pid != 0 && self.capture_pid != pid {
            let rc = self.stop_capture();
            if rc != E_OK { return rc; }
        }
        if !self.permitted_pids.contains(&pid) {
            let Some(slot) = self.permitted_pids.iter_mut().find(|p| **p == 0) else {
                return E_NOMEM;
            };
            *slot = pid;
        }
        if priv_call && self.private_call_pid != pid {
            self.forget_frame();
            self.private_call_pid = pid;
        }
        E_OK
    }

    fn ensure_wm(&mut self) -> Option<u32> {
        if self.wm_ep == 0 {
            let rc = svc_lookup(WM_SVC_NAME);
            if rc > 0 {
                self.wm_ep = rc as u32;
            }
        }
        if self.wm_ep != 0 { Some(self.wm_ep) } else { None }
    }

    fn ensure_net(&mut self) -> Option<u32> {
        if self.net_ep == 0 {
            let rc = svc_lookup("veltrix.net");
            if rc > 0 {
                self.net_ep = rc as u32;
            }
        }
        if self.net_ep != 0 { Some(self.net_ep) } else { None }
    }
}

fn wr_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start() -> ! {
    print("[svc_media] starting pid=");
    print_u64(getpid() as u64);
    print("\n");

    let ep = ep_create();
    if ep < 0 || svc_register(MEDIA_SVC_NAME, ep as u32) != E_OK {
        print("[svc_media] FATAL: register failed\n");
        exit(1);
    }
    let ep_cap = ep as u32;
    let mut st = MediaState::new();
    let _ = audio_ctl(AUDIO_CTL_PREPARE);
    print("[svc_media] online (VirtIO-Sound + ScreenCapture RGB565 + UDP media; camera_hw=0)\n");

    loop {
        let mut req = IpcMsg::empty();
        let rcap = ipc_recv(ep_cap, &mut req);
        if rcap < 0 {
            exit(2);
        }
        let pid = req.sender_pid;
        let mut rep = IpcMsg::empty();

        match req.tag {
            MEDIA_OP_CAPS => {
                if req.cap != CAP_NONE {
                    let _ = cap_close(req.cap);
                }
                st.sweep_dead();
                let mut ai = AudioInfo::empty();
                let _ = audio_info(&mut ai);
                let has_wm = st.ensure_wm().is_some();
                rep.tag = 0;
                wr_u32(&mut rep.data, 0, ai.present);
                wr_u32(&mut rep.data, 4, ai.sample_rate);
                wr_u32(&mut rep.data, 8, (ai.channels as u32) | ((ai.bits as u32) << 16));
                wr_u32(&mut rep.data, 12, if has_wm { 1 } else { 0 });
                wr_u32(&mut rep.data, 16, 0); // Honest: camera_hw_present = 0 on QEMU virt
                wr_u32(&mut rep.data, 20, if st.private_call_pid != 0 { 1 } else { 0 });
                wr_u32(&mut rep.data, 24, st.eavesdrop_denies);
                wr_u32(&mut rep.data, 28, st.frame_seq);
                rep.len = 32;
            }
            MEDIA_OP_AUDIO_STATUS => {
                if req.cap != CAP_NONE {
                    let _ = cap_close(req.cap);
                }
                let mut ai = AudioInfo::empty();
                let rc = audio_info(&mut ai);
                if rc == E_OK {
                    rep.tag = 0;
                    rep.len = core::mem::size_of::<AudioInfo>() as u32;
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            (&ai as *const AudioInfo) as *const u8,
                            rep.data.as_mut_ptr(),
                            core::mem::size_of::<AudioInfo>(),
                        );
                    }
                } else {
                    rep.tag = rc as u64;
                }
            }
            MEDIA_OP_AUDIO_PERM => {
                if req.cap != CAP_NONE {
                    let _ = cap_close(req.cap);
                }
                let allow = req.data[0] != 0;
                let priv_call = req.len >= 2 && req.data[1] != 0;
                let rc = st.set_perm(pid, allow, priv_call);
                rep.tag = if rc == E_OK { 0 } else { rc as u64 };
            }
            MEDIA_OP_PLAY_TONE => {
                if req.cap != CAP_NONE {
                    let _ = cap_close(req.cap);
                }
                if !st.has_perm(pid) {
                    rep.tag = E_PERM as u64;
                } else {
                    let freq = u32::from_le_bytes([req.data[0], req.data[1], req.data[2], req.data[3]]).clamp(80, 2000);
                    let dur_ms = u32::from_le_bytes([req.data[4], req.data[5], req.data[6], req.data[7]]).clamp(20, 40);
                    let samples = ((48_000u32 * dur_ms) / 1000).min(2000) as usize;
                    let half_period = (48_000 / (freq * 2)).max(1) as usize;
                    let buf = unsafe { &mut *core::ptr::addr_of_mut!(PCM_BUF) };
                    for i in 0..samples {
                        let v: i16 = if (i / half_period) % 2 == 0 { 6000 } else { -6000 };
                        let lb = v.to_le_bytes();
                        let off = i * 4;
                        if off + 4 <= buf.len() {
                            buf[off] = lb[0];
                            buf[off + 1] = lb[1];
                            buf[off + 2] = lb[0];
                            buf[off + 3] = lb[1];
                        }
                    }
                    let _ = audio_ctl(AUDIO_CTL_PREPARE);
                    let _ = audio_ctl(AUDIO_CTL_START_TX);
                    let wrote = audio_write(&buf[..samples * 4]);
                    let _ = audio_ctl(AUDIO_CTL_STOP_TX);
                    if wrote >= 0 {
                        rep.tag = 0;
                        wr_u32(&mut rep.data, 0, wrote as u32);
                        rep.len = 4;
                    } else {
                        rep.tag = wrote as u64;
                    }
                }
            }
            MEDIA_OP_PLAY_PCM_SHM => {
                if req.cap == CAP_NONE || req.len < 4 {
                    if req.cap != CAP_NONE {
                        let _ = cap_close(req.cap);
                    }
                    rep.tag = E_INVAL as u64;
                } else if !st.has_perm(pid) {
                    let _ = cap_close(req.cap);
                    rep.tag = E_PERM as u64;
                } else {
                    let len = (u32::from_le_bytes([req.data[0], req.data[1], req.data[2], req.data[3]]) as usize).min(8192);
                    let va = libveltrix::sdk::vpermission::map_buffer(req.cap, len, SHM_MAP_READ);
                    if va < 0 {
                        let _ = cap_close(req.cap);
                        rep.tag = va as u64;
                    } else {
                        let buf = unsafe { &mut *core::ptr::addr_of_mut!(PCM_BUF) };
                        unsafe {
                            core::ptr::copy_nonoverlapping(va as usize as *const u8, buf.as_mut_ptr(), len);
                        }
                        let _ = shm_unmap(va as usize);
                        let _ = cap_close(req.cap);
                        let _ = audio_ctl(AUDIO_CTL_PREPARE);
                        let _ = audio_ctl(AUDIO_CTL_START_TX);
                        let wrote = audio_write(&buf[..len]);
                        let _ = audio_ctl(AUDIO_CTL_STOP_TX);
                        rep.tag = if wrote >= 0 { 0 } else { wrote as u64 };
                    }
                }
            }
            MEDIA_OP_CAP_START | MEDIA_OP_CAP_STOP | MEDIA_OP_MIC_TEST => {
                if req.cap != CAP_NONE { let _ = cap_close(req.cap); }
                let rc = if !st.has_perm(pid) {
                    E_PERM
                } else if st.capture_pid != 0 && st.capture_pid != pid {
                    E_BUSY
                } else if req.tag == MEDIA_OP_CAP_STOP {
                    st.stop_capture()
                } else {
                    let already_active = st.capture_pid == pid;
                    let start = if already_active { E_OK } else { audio_ctl(AUDIO_CTL_START_RX) };
                    if start != E_OK { start } else {
                        st.capture_pid = pid;
                        if req.tag == MEDIA_OP_CAP_START { E_OK } else {
                            let mut rx = [0u8; 1024];
                            let got = audio_read(&mut rx);
                            let stop = if already_active { E_OK } else { st.stop_capture() };
                            if got < 0 { got } else if stop != E_OK { stop } else if got as usize > rx.len() {
                                E_IO
                            } else {
                                let samples = rx[..got as usize].chunks_exact(2);
                                let count = samples.len();
                                let energy: u64 = samples.map(|s| {
                                    let value = i16::from_le_bytes([s[0], s[1]]) as i64;
                                    (value * value) as u64
                                }).sum();
                                let rms = energy.checked_div(count as u64).unwrap_or(0).isqrt();
                                let mut ai = AudioInfo::empty();
                                let _ = audio_info(&mut ai);
                                wr_u32(&mut rep.data, 0, got as u32);
                                wr_u32(&mut rep.data, 4, rms as u32);
                                wr_u32(&mut rep.data, 8, ai.tx_bytes as u32);
                                wr_u32(&mut rep.data, 12, ai.rx_bytes as u32);
                                rep.len = 16;
                                E_OK
                            }
                        }
                    }
                };
                rep.tag = rc as u64;
            }
            MEDIA_OP_CAPTURE_SCREEN => {
                if req.cap == CAP_NONE || req.len < 8 {
                    if req.cap != CAP_NONE {
                        let _ = cap_close(req.cap);
                    }
                    rep.tag = E_INVAL as u64;
                } else if !st.has_perm(pid) {
                    let _ = cap_close(req.cap);
                    rep.tag = E_PERM as u64;
                } else if let Some(wm) = st.ensure_wm() {
                    let rw = u32::from_le_bytes([req.data[0], req.data[1], req.data[2], req.data[3]]).clamp(64, 160);
                    let rh = u32::from_le_bytes([req.data[4], req.data[5], req.data[6], req.data[7]]).clamp(48, 90);
                    let mut wreq = IpcMsg::empty();
                    wreq.tag = WM_OP_SCREEN_CAPTURE;
                    wreq.cap = req.cap;
                    wr_u32(&mut wreq.data, 0, rw);
                    wr_u32(&mut wreq.data, 4, rh);
                    wreq.len = 8;
                    let mut wrep = IpcMsg::empty();
                    let rc = ipc_call(wm, &wreq, &mut wrep);
                    if rc == E_OK && wrep.tag == 0 && wrep.len >= 12 {
                        let out_bytes = u32::from_le_bytes([wrep.data[8], wrep.data[9], wrep.data[10], wrep.data[11]]) as usize;
                        let va = libveltrix::sdk::vpermission::map_buffer(req.cap, out_bytes, SHM_MAP_READ);
                        if va > 0 {
                            let fbuf = unsafe { &mut *core::ptr::addr_of_mut!(FRAME_BUF) };
                            let take = out_bytes.min(MAX_FRAME_BYTES);
                            unsafe {
                                core::ptr::copy_nonoverlapping(va as usize as *const u8, fbuf.as_mut_ptr(), take);
                            }
                            let _ = shm_unmap(va as usize);
                            st.frame_w = rw;
                            st.frame_h = rh;
                            st.frame_bytes = take as u32;
                            st.frame_seq = st.frame_seq.wrapping_add(1);
                        }
                        rep.tag = 0;
                        rep.data[..12].copy_from_slice(&wrep.data[..12]);
                        rep.len = 12;
                    } else {
                        rep.tag = if rc != E_OK { rc as u64 } else { wrep.tag };
                    }
                    let _ = cap_close(req.cap);
                } else {
                    let _ = cap_close(req.cap);
                    rep.tag = E_NOTFOUND as u64;
                }
            }
            MEDIA_OP_FRAME_SUBMIT => {
                if req.cap == CAP_NONE || req.len < 12 {
                    if req.cap != CAP_NONE {
                        let _ = cap_close(req.cap);
                    }
                    rep.tag = E_INVAL as u64;
                } else if !st.has_perm(pid) {
                    let _ = cap_close(req.cap);
                    rep.tag = E_PERM as u64;
                } else {
                    let w = u32::from_le_bytes([req.data[0], req.data[1], req.data[2], req.data[3]]);
                    let h = u32::from_le_bytes([req.data[4], req.data[5], req.data[6], req.data[7]]);
                    let bytes = u32::from_le_bytes(req.data[8..12].try_into().unwrap()) as usize;
                    let expected = w.checked_mul(h).and_then(|pixels| pixels.checked_mul(2));
                    let va = if bytes > MAX_FRAME_BYTES || expected != Some(bytes as u32) {
                        E_INVAL
                    } else {
                        libveltrix::sdk::vpermission::map_buffer(req.cap, bytes, SHM_MAP_READ)
                    };
                    if va > 0 {
                        let fbuf = unsafe { &mut *core::ptr::addr_of_mut!(FRAME_BUF) };
                        unsafe {
                            core::ptr::copy_nonoverlapping(va as usize as *const u8, fbuf.as_mut_ptr(), bytes);
                        }
                        let _ = shm_unmap(va as usize);
                        st.frame_w = w;
                        st.frame_h = h;
                        st.frame_bytes = bytes as u32;
                        st.frame_seq = st.frame_seq.wrapping_add(1);
                        rep.tag = 0;
                        wr_u32(&mut rep.data, 0, st.frame_seq);
                        rep.len = 4;
                    } else {
                        rep.tag = va as u64;
                    }
                    let _ = cap_close(req.cap);
                }
            }
            MEDIA_OP_FRAME_POLL => {
                if req.cap == CAP_NONE {
                    rep.tag = E_INVAL as u64;
                } else if !st.has_perm(pid) {
                    let _ = cap_close(req.cap);
                    rep.tag = E_PERM as u64;
                } else if st.frame_bytes == 0 {
                    let _ = cap_close(req.cap);
                    rep.tag = E_AGAIN as u64;
                } else {
                    let va = libveltrix::sdk::vpermission::map_buffer(req.cap, st.frame_bytes as usize, SHM_MAP_READ | SHM_MAP_WRITE);
                    if va > 0 {
                        let fbuf = unsafe { &*core::ptr::addr_of!(FRAME_BUF) };
                        let take = (st.frame_bytes as usize).min(MAX_FRAME_BYTES);
                        unsafe {
                            core::ptr::copy_nonoverlapping(fbuf.as_ptr(), va as usize as *mut u8, take);
                        }
                        let _ = shm_unmap(va as usize);
                        rep.tag = 0;
                        wr_u32(&mut rep.data, 0, st.frame_w);
                        wr_u32(&mut rep.data, 4, st.frame_h);
                        wr_u32(&mut rep.data, 8, take as u32);
                        wr_u32(&mut rep.data, 12, st.frame_seq);
                        rep.len = 16;
                    } else {
                        rep.tag = va as u64;
                    }
                    let _ = cap_close(req.cap);
                }
            }
            MEDIA_OP_NET_FRAME_SEND => {
                if req.cap != CAP_NONE {
                    let _ = cap_close(req.cap);
                }
                if !st.has_perm(pid) || st.private_call_pid != 0 || st.frame_bytes == 0 {
                    rep.tag = E_PERM as u64;
                } else if req.len < 6 {
                    rep.tag = E_INVAL as u64;
                } else if let Some(net) = st.ensure_net() {
                    let ip = [req.data[0], req.data[1], req.data[2], req.data[3]];
                    let port = u16::from_le_bytes([req.data[4], req.data[5]]);
                    if let Ok(sock) = net_sock_create(net, NET_PROTO_UDP) {
                        let _ = net_sock_bind(net, sock, [0, 0, 0, 0], 0);
                        let shm = shm_create(4096);
                        if shm > 0 {
                            let cap = shm as u32;
                            let va = shm_map(cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
                            if va > 0 {
                                let fbuf = unsafe { &*core::ptr::addr_of!(FRAME_BUF) };
                                let payload = (st.frame_bytes as usize).min(1200);
                                let dst = unsafe { core::slice::from_raw_parts_mut(va as usize as *mut u8, 12 + payload) };
                                dst[0..4].copy_from_slice(b"VMF1");
                                dst[4..8].copy_from_slice(&st.frame_seq.to_le_bytes());
                                dst[8..10].copy_from_slice(&(st.frame_w as u16).to_le_bytes());
                                dst[10..12].copy_from_slice(&(st.frame_h as u16).to_le_bytes());
                                dst[12..12 + payload].copy_from_slice(&fbuf[..payload]);
                                let _ = shm_unmap(va as usize);
                                match net_udp_send_shm(net, sock, ip, port, cap, 0, (12 + payload) as u32) {
                                    Ok(sent) => {
                                        rep.tag = 0;
                                        wr_u32(&mut rep.data, 0, sent);
                                        rep.len = 4;
                                    }
                                    Err(e) => rep.tag = e as u64,
                                }
                            }
                            let _ = cap_close(cap);
                        }
                        let _ = net_sock_close(net, sock);
                    } else {
                        rep.tag = E_IO as u64;
                    }
                } else {
                    rep.tag = E_NOTFOUND as u64;
                }
            }
            MEDIA_OP_NET_FRAME_RECV => {
                if req.cap != CAP_NONE {
                    let _ = cap_close(req.cap);
                }
                if !st.has_perm(pid) || st.private_call_pid != 0 || req.len < 2 {
                    rep.tag = E_PERM as u64;
                } else if let Some(net) = st.ensure_net() {
                    let port = u16::from_le_bytes([req.data[0], req.data[1]]);
                    if let Ok(sock) = net_sock_create(net, NET_PROTO_UDP) {
                        let _ = net_sock_bind(net, sock, [0, 0, 0, 0], port);
                        let shm = shm_create(4096);
                        if shm > 0 {
                            let cap = shm as u32;
                            match net_udp_recv_shm(net, sock, cap, 0, 1400, 1500) {
                                Ok((_, _, len, _)) if len >= 12 => {
                                    let va = shm_map(cap, 0, SHM_MAP_READ);
                                    if va > 0 {
                                        let src = unsafe { core::slice::from_raw_parts(va as usize as *const u8, len as usize) };
                                        if &src[0..4] == b"VMF1" {
                                            let seq = u32::from_le_bytes([src[4], src[5], src[6], src[7]]);
                                            rep.tag = 0;
                                            wr_u32(&mut rep.data, 0, seq);
                                            wr_u32(&mut rep.data, 4, len - 12);
                                            rep.len = 8;
                                        } else {
                                            rep.tag = E_INVAL as u64;
                                        }
                                        let _ = shm_unmap(va as usize);
                                    }
                                }
                                Ok(_) => rep.tag = E_INVAL as u64,
                                Err(e) => rep.tag = e as u64,
                            }
                            let _ = cap_close(cap);
                        }
                        let _ = net_sock_close(net, sock);
                    }
                } else {
                    rep.tag = E_NOTFOUND as u64;
                }
            }
            _ => {
                if req.cap != CAP_NONE {
                    let _ = cap_close(req.cap);
                }
                rep.tag = E_NOSYS as u64;
            }
        }

        if rcap > 0 {
            let _ = ipc_reply(rcap as u32, &rep);
        }
    }
}
