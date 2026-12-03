#![no_std]
#![no_main]

//! Awakening 0.1.0 — Isolated EL0 System Log & Diagnostics Center ("veltrix.log").
//! Maintains a ring buffer of structured timestamped events and persists to `/data/var/syslog.log`.

use libveltrix::*;

const RING_CAP: usize = 32;

#[derive(Clone, Copy)]
struct LogEntry {
    valid: bool,
    uptime_ms: u64,
    pid: u32,
    level: u8,
    len: usize,
    text: [u8; 48],
}

impl LogEntry {
    const fn empty() -> Self {
        Self {
            valid: false,
            uptime_ms: 0,
            pid: 0,
            level: 0,
            len: 0,
            text: [0; 48],
        }
    }
}

fn push_bytes(dst: &mut [u8], pos: &mut usize, src: &[u8]) {
    for &b in src {
        if *pos < dst.len() {
            dst[*pos] = b;
            *pos += 1;
        }
    }
}

fn push_u64(dst: &mut [u8], pos: &mut usize, mut v: u64) {
    if v == 0 {
        push_bytes(dst, pos, b"0");
        return;
    }
    let mut tmp = [0u8; 20];
    let mut n = 0usize;
    while v > 0 {
        tmp[n] = b'0' + (v % 10) as u8;
        v /= 10;
        n += 1;
    }
    while n > 0 {
        n -= 1;
        if *pos < dst.len() {
            dst[*pos] = tmp[n];
            *pos += 1;
        }
    }
}

fn eq_ascii_ignore_case(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    for i in 0..a.len() {
        let ca = if a[i].is_ascii_uppercase() { a[i] + 32 } else { a[i] };
        let cb = if b[i].is_ascii_uppercase() { b[i] + 32 } else { b[i] };
        if ca != cb {
            return false;
        }
    }
    true
}

fn sanitize_and_redact(text: &mut [u8; 48], tlen: usize) -> usize {
    // 1) Neutralize all C0/DEL/C1/non-ASCII control bytes (`< 0x20` or `>= 0x7f`).
    let mut i = 0usize;
    while i < tlen {
        let b = text[i];
        if b < 0x20 || b >= 0x7f {
            text[i] = b'?';
        }
        i += 1;
    }
    // 2) Redact any accidental credential/key fragments (`password=...`, `passphrase=...`,
    //    `secret=...`, `token=...`, `privkey=...`, `BEGIN PRIVATE`).
    const KEYS: [&[u8]; 6] = [
        b"password=",
        b"passphrase=",
        b"secret=",
        b"token=",
        b"privkey=",
        b"begin private",
    ];
    let mut len = tlen;
    let mut pos = 0usize;
    while pos < len {
        let mut matched_end = None;
        for pat in KEYS.iter() {
            if pos + pat.len() <= len && eq_ascii_ignore_case(&text[pos..pos + pat.len()], pat) {
                matched_end = Some(pos + pat.len());
                break;
            }
        }
        if let Some(vstart) = matched_end {
            let mut vend = vstart;
            while vend < len && text[vend] != b' ' {
                vend += 1;
            }
            const REDACT: &[u8] = b"[REDACTED]";
            let tail_len = len - vend;
            let new_len = (vstart + REDACT.len() + tail_len).min(47);
            let copy_tail = new_len.saturating_sub(vstart + REDACT.len());
            if copy_tail > 0 && vstart + REDACT.len() != vend {
                let mut tmp = [0u8; 48];
                tmp[..copy_tail].copy_from_slice(&text[vend..vend + copy_tail]);
                text[vstart + REDACT.len()..vstart + REDACT.len() + copy_tail]
                    .copy_from_slice(&tmp[..copy_tail]);
            }
            let rlen = REDACT.len().min(47 - vstart);
            text[vstart..vstart + rlen].copy_from_slice(&REDACT[..rlen]);
            len = new_len;
            pos = vstart + rlen;
        } else {
            pos += 1;
        }
    }
    len
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(_a0: u64, _a1: u64) -> ! {
    let ep = ep_create();
    if ep <= 0 || svc_register("veltrix.log", ep as u32) != E_OK {
        print("[svc:log] FAIL register veltrix.log\n");
        exit(1);
    }
    let ep_cap = ep as u32;
    let vfs_ep = wait_for_service("veltrix.vfs", 2000);

    let mut ring = [LogEntry::empty(); RING_CAP];
    let mut head = 1usize;
    let mut total = 1u64;
    let mut n_info = 1u64;
    let mut n_warn = 0u64;
    let mut n_err = 0u64;

    // Record own boot entry
    ring[0] = LogEntry {
        valid: true,
        uptime_ms: uptime_ms(),
        pid: getpid(),
        level: LOG_LEVEL_INFO,
        len: 28,
        text: {
            let mut b = [0u8; 48];
            b[..28].copy_from_slice(b"svc_log online (Awakening 0)");
            b
        },
    };

    print("[svc:log] online pid=");
    print_u64(getpid() as u64);
    print("\n");

    let mut req = IpcMsg::empty();
    let mut burst_sec = u64::MAX;
    let mut burst = 0u32;
    loop {
        let r = ipc_recv(ep_cap, &mut req);
        if r < 0 {
            exit(0);
        }
        let reply_cap = r as u32;
        if reply_cap == 0 {
            continue;
        }

        let mut rep = IpcMsg::empty();
        match req.tag {
            LOG_OP_WRITE => {
                if req.len >= 2 {
                    let lvl = req.data[0];
                    let raw_len = ((req.len as usize) - 1).min(47);
                    let mut text = [0u8; 48];
                    text[..raw_len].copy_from_slice(&req.data[1..1 + raw_len]);
                    // Neutralize control bytes (< 0x20, >= 0x7f) and redact credential patterns.
                    // The ring itself is the retention cap; a burst above 20/s is dropped.
                    let tlen = sanitize_and_redact(&mut text, raw_len);
                    let sec = uptime_ms() / 1000;
                    if sec == burst_sec {
                        burst += 1;
                        if burst > 20 {
                            rep.tag = E_AGAIN as u64;
                            let _ = ipc_reply(reply_cap, &rep);
                            continue;
                        }
                    } else {
                        burst_sec = sec;
                        burst = 1;
                    }
                    ring[head % RING_CAP] = LogEntry {
                        valid: true,
                        uptime_ms: uptime_ms(),
                        pid: req.sender_pid,
                        level: lvl,
                        len: tlen,
                        text,
                    };
                    head = head.wrapping_add(1);
                    total += 1;
                    match lvl {
                        LOG_LEVEL_WARN => n_warn += 1,
                        LOG_LEVEL_ERR => n_err += 1,
                        _ => n_info += 1,
                    }
                    rep.tag = 0;
                } else {
                    rep.tag = E_INVAL as u64;
                }
            }
            LOG_OP_DUMP_SHM => {
                if req.cap == CAP_NONE {
                    rep.tag = E_INVAL as u64;
                } else {
                    let va = shm_map(req.cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
                    if va > 0 {
                        let out = unsafe { core::slice::from_raw_parts_mut(va as usize as *mut u8, 4096) };
                        let mut pos = 0usize;
                        let start = if head > RING_CAP { head - RING_CAP } else { 0 };
                        for i in start..head {
                            let e = &ring[i % RING_CAP];
                            if !e.valid {
                                continue;
                            }
                            push_bytes(out, &mut pos, b"[");
                            push_u64(out, &mut pos, e.uptime_ms);
                            push_bytes(out, &mut pos, b"ms][");
                            match e.level {
                                LOG_LEVEL_WARN => push_bytes(out, &mut pos, b"WARN"),
                                LOG_LEVEL_ERR => push_bytes(out, &mut pos, b"ERR "),
                                _ => push_bytes(out, &mut pos, b"INFO"),
                            }
                            push_bytes(out, &mut pos, b"][pid=");
                            push_u64(out, &mut pos, e.pid as u64);
                            push_bytes(out, &mut pos, b"] ");
                            push_bytes(out, &mut pos, &e.text[..e.len]);
                            push_bytes(out, &mut pos, b"\n");
                        }
                        let _ = shm_unmap(va as usize);
                        rep.tag = 0;
                        rep.data[0..4].copy_from_slice(&(pos as u32).to_le_bytes());
                        rep.len = 4;
                    } else {
                        rep.tag = E_PERM as u64;
                    }
                    let _ = cap_close(req.cap);
                }
            }
            LOG_OP_STATS => {
                let mut out = [0u8; 48];
                let mut pos = 0usize;
                push_bytes(&mut out, &mut pos, b"total=");
                push_u64(&mut out, &mut pos, total);
                push_bytes(&mut out, &mut pos, b" info=");
                push_u64(&mut out, &mut pos, n_info);
                push_bytes(&mut out, &mut pos, b" warn=");
                push_u64(&mut out, &mut pos, n_warn);
                push_bytes(&mut out, &mut pos, b" err=");
                push_u64(&mut out, &mut pos, n_err);
                rep = IpcMsg::from_bytes(0, &out[..pos]);
            }
            LOG_OP_PERSIST => {
                if let Some(vfs) = vfs_ep {
                    let _ = vfs_mkdir(vfs, "/data/var");
                    let mut buf = [0u8; 2048];
                    let mut pos = 0usize;
                    let start = if head > RING_CAP { head - RING_CAP } else { 0 };
                    for i in start..head {
                        let e = &ring[i % RING_CAP];
                        if !e.valid {
                            continue;
                        }
                        push_bytes(&mut buf, &mut pos, b"[");
                        push_u64(&mut buf, &mut pos, e.uptime_ms);
                        push_bytes(&mut buf, &mut pos, b"ms] ");
                        push_bytes(&mut buf, &mut pos, &e.text[..e.len]);
                        push_bytes(&mut buf, &mut pos, b"\n");
                    }
                    let rc = vfs_write_file(vfs, "/data/var/syslog.log", &buf[..pos]);
                    let _ = vfs_sync(vfs);
                    rep.tag = if rc >= 0 { 0 } else { rc as u64 };
                    rep.data[0..4].copy_from_slice(&(pos as u32).to_le_bytes());
                    rep.len = 4;
                } else {
                    rep.tag = E_NOTFOUND as u64;
                }
            }
            _ => {
                if req.cap != CAP_NONE {
                    let _ = cap_close(req.cap);
                }
                rep.tag = E_INVAL as u64;
            }
        }
        let _ = ipc_reply(reply_cap, &rep);
    }
}
