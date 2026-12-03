#![no_std]
#![no_main]

//! EL0 TLS 1.3 Client & Adversarial Security Verification (`u_tls_test`).
//! Modes (selected via optional `/data/etc/tls_target.txt`):
//! - Absent or `"loopback"`: verifies in-guest `127.0.0.1:7443/7445` TLS 1.3 + attack rejections.
//! - `"host"`: verifies Host OpenSSL 4.1.1 TLS 1.3 (`10.0.2.2:18443`) + Rogue CA (18444) +
//!             Wrong Hostname (18445) + Expired Cert (18446) + Plaintext Trap (18447) + MITM (18448).
//! - `"2vm:<ip>"`: verifies 2-VM TLS 1.3 roundtrip (`<ip>:7443`) + Spoofed SNI + Wrong CA +
//!                 Plaintext Trap (`<ip>:7445`) + Wire MITM Bit-Flip (`<ip>:7444`) + clean `QUIT`.
//! - Always tests fail-closed refusal FIRST if VirtIO-RNG / CSPRNG is offline (`seeded == 0`).

use libveltrix::heap::CoalescingHeap;
use libveltrix::net_io::VeltrixTcpStream;
use libveltrix::*;
use libveltrix_tls::{
    vos_tls_rng, vos_tls_time, RustlsError, TlsClientParams, TlsError, TlsIoErr, TlsStream,
    TlsTransport, VeltrixTlsTransport,
};

#[global_allocator]
static HEAP: CoalescingHeap<{ 256 * 1024 }> = CoalescingHeap::new();

static CA_ED25519: &[u8] = include_bytes!("../../../crates/tls/testdata/ca_ed25519.der");
static CA_P256: &[u8] = include_bytes!("../../../crates/tls/testdata/ca_p256.der");

struct DummyTransport;
impl TlsTransport for DummyTransport {
    fn send_all(&mut self, _data: &[u8]) -> Result<(), TlsIoErr> {
        Ok(())
    }
    fn recv(&mut self, _buf: &mut [u8]) -> Result<usize, TlsIoErr> {
        Err(TlsIoErr::WouldBlock)
    }
    fn pause_ms(&mut self, ms: u64) {
        sleep_ms(ms);
    }
}

fn parse_ip4(s: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut idx = 0usize;
    for part in s.split('.') {
        if idx >= 4 || part.is_empty() {
            return None;
        }
        let mut val = 0u16;
        for &b in part.as_bytes() {
            if !b.is_ascii_digit() {
                return None;
            }
            val = val * 10 + (b - b'0') as u16;
            if val > 255 {
                return None;
            }
        }
        out[idx] = val as u8;
        idx += 1;
    }
    if idx == 4 { Some(out) } else { None }
}

fn read_target_cfg(buf: &mut [u8; 64]) -> usize {
    let Some(vfs_ep) = wait_for_service("veltrix.vfs", 2000) else {
        return 0;
    };
    let Ok((fd, size, _)) = vfs_open(vfs_ep, "/data/etc/tls_target.txt") else {
        return 0;
    };
    let want = (size as usize).min(buf.len());
    let mut got = 0usize;
    if want > 0 {
        let shm_rc = shm_create(4096);
        if shm_rc > 0 {
            let shm = shm_rc as u32;
            if let Ok(n) = vfs_read_shm(vfs_ep, fd, want as u32, shm) {
                let va = shm_map(shm, 0, SHM_MAP_READ);
                if va > 0 {
                    let copy_n = (n as usize).min(want);
                    unsafe {
                        core::ptr::copy_nonoverlapping(va as *const u8, buf.as_mut_ptr(), copy_n);
                    }
                    got = copy_n;
                    let _ = shm_unmap(va as usize);
                }
            }
            let _ = cap_close(shm);
        }
    }
    let _ = vfs_close(vfs_ep, fd);
    got
}

fn connect_with_retry(net_ep: u32, ip: [u8; 4], port: u16) -> Result<VeltrixTcpStream, i64> {
    let mut last = E_IO;
    for _ in 0..8u32 {
        match VeltrixTcpStream::connect(net_ep, ip, port, 8000) {
            Ok(s) => return Ok(s),
            Err(e) => {
                last = e;
                sleep_ms(120);
            }
        }
    }
    Err(last)
}

fn verify_8k_roundtrip(net_ep: u32, ip: [u8; 4], port: u16, tag: &str) -> bool {
    let tcp = match connect_with_retry(net_ep, ip, port) {
        Ok(s) => s,
        Err(e) => {
            print("[tls:test] FAIL ");
            print(tag);
            print(" tcp_err=");
            print_i64(e);
            print("\n");
            return false;
        }
    };
    let mut tls = match TlsStream::connect_client(
        VeltrixTlsTransport(tcp),
        TlsClientParams {
            trust_anchors_der: &[CA_ED25519],
            client_cert_chain_der: &[],
            client_key_der: None,
            server_name: "vos-peer.local",
            rng_fn: vos_tls_rng,
            time_fn: vos_tls_time,
            handshake_max_spins: 5000,
        },
    ) {
        Ok(s) => s,
        Err(e) => {
            print("[tls:test] FAIL ");
            print(tag);
            print(" hs_err=");
            print_i64(tls_err_code(&e));
            print("\n");
            return false;
        }
    };
    if tls.write_all(b"GET_8K").is_err() {
        print("[tls:test] FAIL write_8k\n");
        return false;
    }
    let mut got = [0u8; 8192];
    let mut off = 0usize;
    while off < got.len() {
        match tls.read(&mut got[off..]) {
            Ok(0) => break,
            Ok(n) => off += n,
            Err(_) => break,
        }
    }
    let _ = tls.close();
    if off != 8192 {
        print("[tls:test] FAIL ");
        print(tag);
        print(" short_read=");
        print_u64(off as u64);
        print("\n");
        return false;
    }
    for (i, &b) in got.iter().enumerate() {
        if b != b'A' + (i % 26) as u8 {
            print("[tls:test] FAIL ");
            print(tag);
            print(" corrupt_byte\n");
            return false;
        }
    }
    print("[tls:test] PASS ");
    print(tag);
    print("\n");
    true
}

fn verify_openssl_http(net_ep: u32, ip: [u8; 4], port: u16) -> bool {
    let tcp = match VeltrixTcpStream::connect(net_ep, ip, port, 8000) {
        Ok(s) => s,
        Err(e) => {
            print("[tls:test] FAIL openssl_tcp err=");
            print_i64(e);
            print("\n");
            return false;
        }
    };
    let mut tls = match TlsStream::connect_client(
        VeltrixTlsTransport(tcp),
        TlsClientParams {
            trust_anchors_der: &[CA_ED25519],
            client_cert_chain_der: &[],
            client_key_der: None,
            server_name: "vos-peer.local",
            rng_fn: vos_tls_rng,
            time_fn: vos_tls_time,
            handshake_max_spins: 5000,
        },
    ) {
        Ok(s) => s,
        Err(e) => {
            print("[tls:test] FAIL openssl_hs err=");
            print_i64(tls_err_code(&e));
            print("\n");
            return false;
        }
    };
    if tls
        .write_all(b"GET / HTTP/1.0\r\nHost: vos-peer.local\r\n\r\n")
        .is_err()
    {
        print("[tls:test] FAIL openssl_write\n");
        return false;
    }
    let mut resp = [0u8; 4096];
    let mut off = 0usize;
    while off < resp.len() {
        match tls.read(&mut resp[off..]) {
            Ok(0) => break,
            Ok(n) => off += n,
            Err(_) => break,
        }
    }
    let _ = tls.close();
    let txt = core::str::from_utf8(&resp[..off]).unwrap_or("");
    let ok = txt.contains("HTTP/1.0 200 ok") && txt.contains("TLSv1.3");
    if ok {
        print("[tls:test] PASS openssl_tls13_interop bytes=");
        print_u64(off as u64);
        print("\n");
    } else {
        print("[tls:test] FAIL openssl_resp_check bytes=");
        print_u64(off as u64);
        print("\n");
    }
    ok
}

fn verify_must_reject(
    net_ep: u32,
    ip: [u8; 4],
    port: u16,
    sni: &str,
    ca: &[u8],
    tag: &str,
) -> bool {
    let tcp = match VeltrixTcpStream::connect(net_ep, ip, port, 8000) {
        Ok(s) => s,
        Err(e) => {
            print("[tls:test] FAIL ");
            print(tag);
            print(" tcp_err=");
            print_i64(e);
            print("\n");
            return false;
        }
    };
    let res = TlsStream::connect_client(
        VeltrixTlsTransport(tcp),
        TlsClientParams {
            trust_anchors_der: &[ca],
            client_cert_chain_der: &[],
            client_key_der: None,
            server_name: sni,
            rng_fn: vos_tls_rng,
            time_fn: vos_tls_time,
            handshake_max_spins: 3000,
        },
    );
    match res {
        Err(e) => {
            print("[tls:test] PASS ");
            print(tag);
            print(" err=");
            print_i64(tls_err_code(&e));
            print("\n");
            true
        }
        Ok(mut tls) => {
            let _ = tls.write_all(b"GET / HTTP/1.0\r\n\r\n");
            let mut buf = [0u8; 256];
            let r = tls.read(&mut buf);
            let _ = tls.close();
            if r.is_err() {
                print("[tls:test] PASS ");
                print(tag);
                print(" post_hs_rejected\n");
                true
            } else {
                print("[tls:test] FAIL ");
                print(tag);
                print(" unexpectedly_accepted\n");
                false
            }
        }
    }
}

fn send_quit(net_ep: u32, ip: [u8; 4], port: u16) -> bool {
    let Ok(tcp) = VeltrixTcpStream::connect(net_ep, ip, port, 8000) else {
        return false;
    };
    let Ok(mut tls) = TlsStream::connect_client(
        VeltrixTlsTransport(tcp),
        TlsClientParams {
            trust_anchors_der: &[CA_ED25519],
            client_cert_chain_der: &[],
            client_key_der: None,
            server_name: "vos-peer.local",
            rng_fn: vos_tls_rng,
            time_fn: vos_tls_time,
            handshake_max_spins: 5000,
        },
    ) else {
        return false;
    };
    let _ = tls.write_all(b"QUIT");
    let mut b = [0u8; 32];
    let n = tls.read(&mut b).unwrap_or(0);
    let _ = tls.close();
    n > 0 && b[..n].starts_with(b"BYE_TLS13")
}

fn tls_err_code(e: &TlsError) -> i64 {
    match e {
        TlsError::EmptyTrustStore => -1,
        TlsError::InvalidServerName => -2,
        TlsError::InvalidConfig(_) => -3,
        TlsError::HandshakeTimeout => -6,
        TlsError::ReadTimeout => -7,
        TlsError::UnexpectedEof => -8,
        TlsError::Closed => -9,
        TlsError::Transport(c) => -100 + *c,
        TlsError::Rustls(RustlsError::FailedToGetRandomBytes) => -20,
        TlsError::Rustls(_) => -30,
    }
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let mut rinfo = RngInfo::empty();
    let _ = rng_info(&mut rinfo);

    let Some(net_ep) = wait_for_service("veltrix.net", 5000) else {
        print("[tls:test] ERR no veltrix.net\n");
        exit(1);
    };

    if rinfo.seeded == 0 {
        let tls_res = TlsStream::connect_client(
            DummyTransport,
            TlsClientParams {
                trust_anchors_der: &[CA_ED25519],
                client_cert_chain_der: &[],
                client_key_der: None,
                server_name: "vos-peer.local",
                rng_fn: vos_tls_rng,
                time_fn: vos_tls_time,
                handshake_max_spins: 100,
            },
        );
        let tls_refused = matches!(
            tls_res,
            Err(TlsError::Rustls(RustlsError::FailedToGetRandomBytes))
        );
        let sock_refused = net_sock_create(net_ep, NET_PROTO_TCP) == Err(E_NOTFOUND);
        if tls_refused && sock_refused {
            print("[tls:test] PASS no_rng_tls_refused\n");
            print("[tls:test] PASS no_rng_sock_refused\n");
            print("[tls:test] NO_RNG_PASS\n");
            exit(0);
        } else {
            print("[tls:test] FAIL no_rng_not_refused\n");
            exit(1);
        }
    }

    let mut cfg_buf = [0u8; 64];
    let cfg_len = read_target_cfg(&mut cfg_buf);
    let cfg = core::str::from_utf8(&cfg_buf[..cfg_len])
        .unwrap_or("")
        .trim();

    let mut ok = true;
    if let Some(ip_str) = cfg.strip_prefix("2vm:") {
        let Some(peer) = parse_ip4(ip_str.trim()) else {
            print("[tls:test] FAIL bad_2vm_ip\n");
            exit(1);
        };
        ok &= verify_8k_roundtrip(net_ep, peer, 7443, "two_vm_tls13_8k");
        ok &= verify_must_reject(net_ep, peer, 7443, "spoofed.evil.local", CA_ED25519, "two_vm_reject_spoofed_sni");
        ok &= verify_must_reject(net_ep, peer, 7443, "vos-peer.local", CA_P256, "two_vm_reject_wrong_ca");
        ok &= verify_must_reject(net_ep, peer, 7445, "vos-peer.local", CA_ED25519, "two_vm_reject_plaintext_trap");
        ok &= verify_must_reject(net_ep, peer, 7444, "vos-peer.local", CA_ED25519, "two_vm_reject_mitm_wire");
        ok &= send_quit(net_ep, peer, 7443);
        let (live, peak, _, _) = HEAP.stats();
        if live == 0 {
            print("[tls:test] PASS zero_heap_leak peak=");
            print_u64(peak as u64);
            print("\n");
        } else {
            print("[tls:test] FAIL heap_leak=");
            print_u64(live as u64);
            print("\n");
            ok = false;
        }
        if ok {
            print("[tls:test] TLS_2VM_ALL_PASS\n");
            exit(0);
        }
        exit(1);
    } else if cfg == "host" {
        let host = [10, 0, 2, 2];
        ok &= verify_openssl_http(net_ep, host, 18443);
        ok &= verify_must_reject(net_ep, host, 18444, "vos-peer.local", CA_ED25519, "reject_rogue_ca");
        ok &= verify_must_reject(net_ep, host, 18445, "vos-peer.local", CA_ED25519, "reject_wrong_hostname");
        ok &= verify_must_reject(net_ep, host, 18446, "vos-peer.local", CA_ED25519, "reject_expired_cert");
        ok &= verify_must_reject(net_ep, host, 18447, "vos-peer.local", CA_ED25519, "reject_plaintext_downgrade");
        ok &= verify_must_reject(net_ep, host, 18448, "vos-peer.local", CA_ED25519, "reject_mitm_tamper");
        let (live, peak, _, _) = HEAP.stats();
        if live == 0 {
            print("[tls:test] PASS zero_heap_leak peak=");
            print_u64(peak as u64);
            print("\n");
        } else {
            ok = false;
        }
        if ok {
            print("[tls:test] TLS_HOST_ALL_PASS\n");
            exit(0);
        }
        exit(1);
    } else {
        let lo = [127, 0, 0, 1];
        ok &= verify_8k_roundtrip(net_ep, lo, 7443, "loopback_tls13_8k");
        ok &= verify_must_reject(net_ep, lo, 7443, "spoofed.evil.local", CA_ED25519, "reject_spoofed_sni");
        ok &= verify_must_reject(net_ep, lo, 7443, "vos-peer.local", CA_P256, "reject_wrong_ca");
        ok &= verify_must_reject(net_ep, lo, 7445, "vos-peer.local", CA_ED25519, "reject_plaintext_downgrade");
        ok &= send_quit(net_ep, lo, 7443);
        let (live, peak, _, _) = HEAP.stats();
        if live == 0 {
            print("[tls:test] PASS zero_heap_leak peak=");
            print_u64(peak as u64);
            print("\n");
        } else {
            ok = false;
        }
        if ok {
            print("[tls:test] TLS_LOOPBACK_ALL_PASS\n");
            exit(0);
        }
        exit(1);
    }
}
