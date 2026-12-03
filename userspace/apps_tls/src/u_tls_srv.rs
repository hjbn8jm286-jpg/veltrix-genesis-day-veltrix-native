#![no_std]
#![no_main]

//! EL0 TLS 1.3 Server (`u_tls_srv`) over `svc_net` V-SHM TCP + VirtIO-RNG CSPRNG.
//! - Port 7443: Real TLS 1.3 server (`SRV_ED25519`).
//! - Port 7444: Real TLS 1.3 server (used for 2-VM wire-level MITM bit-flip verification)
//!   or plaintext trap check (`7445` sends plaintext HTTP downgrade trap).

use libveltrix::heap::CoalescingHeap;
use libveltrix::net_io::VeltrixTcpStream;
use libveltrix::*;
use libveltrix_tls::{vos_tls_rng, vos_tls_time, TlsServerParams, TlsStream, VeltrixTlsTransport};

#[global_allocator]
static HEAP: CoalescingHeap<{ 256 * 1024 }> = CoalescingHeap::new();

static SRV_ED25519: &[u8] = include_bytes!("../../../crates/tls/testdata/srv_ed25519.der");
static SRV_ED25519_KEY: &[u8] = include_bytes!("../../../crates/tls/testdata/srv_ed25519.key.der");

fn listen_port(net_ep: u32, port: u16) -> Result<u64, i64> {
    let h = net_sock_create(net_ep, NET_PROTO_TCP)?;
    if let Err(e) = net_sock_bind(net_ep, h, [0, 0, 0, 0], port) {
        let _ = net_sock_close(net_ep, h);
        return Err(e);
    }
    let rc = net_tcp_listen(net_ep, h, 4);
    if rc != E_OK {
        let _ = net_sock_close(net_ep, h);
        return Err(rc);
    }
    Ok(h)
}

fn serve_tls_conn(stream: VeltrixTcpStream) -> bool {
    let mut tls = match TlsStream::accept_server(
        VeltrixTlsTransport(stream),
        TlsServerParams {
            cert_chain_der: &[SRV_ED25519],
            key_der: SRV_ED25519_KEY,
            client_auth_cas_der: &[],
            rng_fn: vos_tls_rng,
            time_fn: vos_tls_time,
            handshake_max_spins: 4000,
        },
    ) {
        Ok(s) => s,
        Err(_) => {
            print("[tls:srv] REJECT handshake_failed\n");
            return false;
        }
    };

    let mut req = [0u8; 64];
    let n = match tls.read(&mut req) {
        Ok(n) => n,
        Err(_) => {
            print("[tls:srv] REJECT read_failed\n");
            return false;
        }
    };
    let cmd = &req[..n];
    if cmd.starts_with(b"QUIT") {
        let _ = tls.write_all(b"BYE_TLS13\n");
        let _ = tls.close();
        return true;
    }

    if cmd.starts_with(b"GET_8K") {
        let mut pat = [0u8; 8192];
        let mut i = 0usize;
        while i < pat.len() {
            pat[i] = b'A' + (i % 26) as u8;
            i += 1;
        }
        if tls.write_all(&pat).is_err() {
            print("[tls:srv] ERR write_8k\n");
            return false;
        }
    } else {
        let _ = tls.write_all(b"VELTRIX_TLS13_SRV_OK\n");
    }
    let _ = tls.close();
    false
}

fn serve_trap_conn(mut stream: VeltrixTcpStream) {
    let mut buf = [0u8; 256];
    let _ = stream.raw_recv(&mut buf, 500);
    let _ = stream.raw_send_all(b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\nPLAINTEXT_TRAP");
    let _ = stream.shutdown_write();
    sleep_ms(30);
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let Some(net_ep) = wait_for_service("veltrix.net", 5000) else {
        print("[tls:srv] ERR no veltrix.net\n");
        exit(1);
    };

    let lh_main = match listen_port(net_ep, 7443) {
        Ok(h) => h,
        Err(e) => {
            print("[tls:srv] FAIL_CLOSED listen 7443 err=");
            print_i64(e);
            print("\n");
            exit(if e == E_NOTFOUND { 0 } else { 1 });
        }
    };
    let lh_mitm = listen_port(net_ep, 7444).ok();
    let lh_trap = listen_port(net_ep, 7445).ok();
    print("[tls:srv] listening 0.0.0.0:7443\n");

    let mut served = 0u32;
    let mut should_quit = false;
    for _ in 0..3000u32 {
        if let Ok((stream, _ip, _port)) = VeltrixTcpStream::accept(net_ep, lh_main, 80) {
            let quit = serve_tls_conn(stream);
            served += 1;
            let (live, peak, _, _) = HEAP.stats();
            print("[tls:srv] PASS served_tls13 count=");
            print_u64(served as u64);
            print(" heap_live=");
            print_u64(live as u64);
            print(" heap_peak=");
            print_u64(peak as u64);
            print("\n");
            if quit {
                should_quit = true;
                break;
            }
        }
        if let Some(h2) = lh_mitm {
            if let Ok((stream, _, _)) = VeltrixTcpStream::accept(net_ep, h2, 20) {
                let _ = serve_tls_conn(stream);
            }
        }
        if let Some(h3) = lh_trap {
            if let Ok((stream, _, _)) = VeltrixTcpStream::accept(net_ep, h3, 20) {
                serve_trap_conn(stream);
            }
        }
    }

    let _ = net_sock_close(net_ep, lh_main);
    if let Some(h2) = lh_mitm {
        let _ = net_sock_close(net_ep, h2);
    }
    if let Some(h3) = lh_trap {
        let _ = net_sock_close(net_ep, h3);
    }

    let (live, _, _, _) = HEAP.stats();
    if should_quit && live == 0 {
        print("[tls:srv] PASS server_clean_exit\n");
        exit(0);
    }
    print("[tls:srv] exit served=");
    print_u64(served as u64);
    print(" live=");
    print_u64(live as u64);
    print("\n");
    exit(if live == 0 { 0 } else { 1 });
}
