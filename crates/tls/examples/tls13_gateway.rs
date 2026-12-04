//! Real TLS 1.3 Ed25519 Edge Terminator (`veltrix-tls` + `rustls`).
//!
//! Terminates pure TLS 1.3 (`TLS13_CHACHA20_POLY1305_SHA256` / `TLS13_AES_128_GCM_SHA256`,
//! Ed25519 X.509 certificate for `vos-peer.local`) from VOS QEMU (`10.0.2.2:<listen>`) and
//! forwards the decrypted HTTP/1.1 request to the local Federation node listener on `127.0.0.1:<upstream>`.
//! Pure transport relay — zero mocking, zero protocol alteration.

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::pki_types::PrivateKeyDer;
use veltrix_tls::{
    GetRandomFailed, TlsIoErr, TlsServerParams, TlsStream, TlsTransport,
};

static SRV_CERT: &[u8] = include_bytes!("../testdata/srv_ed25519.der");
static SRV_KEY: &[u8] = include_bytes!("../testdata/srv_ed25519.key.der");

fn host_rng(out: &mut [u8]) -> Result<(), GetRandomFailed> {
    let mut f = std::fs::File::open("/dev/urandom").map_err(|_| GetRandomFailed)?;
    f.read_exact(out).map_err(|_| GetRandomFailed)
}

fn host_time() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

struct StdTcpTransport(TcpStream);

impl TlsTransport for StdTcpTransport {
    fn recv(&mut self, buf: &mut [u8]) -> Result<usize, TlsIoErr> {
        match self.0.read(buf) {
            Ok(n) => Ok(n),
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) =>
            {
                Err(TlsIoErr::WouldBlock)
            }
            Err(_) => Err(TlsIoErr::Transport(-5)),
        }
    }

    fn send_all(&mut self, buf: &[u8]) -> Result<(), TlsIoErr> {
        let mut off = 0;
        while off < buf.len() {
            match self.0.write(&buf[off..]) {
                Ok(0) => return Err(TlsIoErr::Transport(-32)),
                Ok(n) => off += n,
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                    ) =>
                {
                    thread::sleep(Duration::from_millis(1));
                }
                Err(_) => return Err(TlsIoErr::Transport(-5)),
            }
        }
        Ok(())
    }

    fn pause_ms(&mut self, ms: u64) {
        thread::sleep(Duration::from_millis(ms));
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
}

fn parse_content_length(hdr: &[u8]) -> usize {
    let Ok(s) = std::str::from_utf8(hdr) else {
        return 0;
    };
    for line in s.split("\r\n") {
        let mut it = line.splitn(2, ':');
        if let (Some(k), Some(v)) = (it.next(), it.next()) {
            if k.trim().eq_ignore_ascii_case("content-length") {
                if let Ok(n) = v.trim().parse::<usize>() {
                    return n;
                }
            }
        }
    }
    0
}

fn handle_conn(
    client: TcpStream,
    upstream_addr: String,
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
) {
    let _ = client.set_read_timeout(Some(Duration::from_millis(20)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(10)));
    let _ = client.set_nodelay(true);

    let chain = [cert_der.as_slice()];
    let params = TlsServerParams {
        cert_chain_der: &chain,
        key_der: key_der.as_slice(),
        client_auth_cas_der: &[],
        rng_fn: host_rng,
        time_fn: host_time,
        handshake_max_spins: 4000,
    };

    let mut tls = match TlsStream::accept_server(StdTcpTransport(client), params) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("[tls13_gateway] tls accept err: {e:?}");
            return;
        }
    };

    let mut req_buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let mut expected_total: Option<usize> = None;
    let mut idle_timeouts = 0u32;

    for _ in 0..1000 {
        if let Some(tot) = expected_total {
            if req_buf.len() >= tot {
                break;
            }
        }
        match tls.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                idle_timeouts = 0;
                req_buf.extend_from_slice(&chunk[..n]);
                if expected_total.is_none() {
                    if let Some(hend) = find_header_end(&req_buf) {
                        let clen = parse_content_length(&req_buf[..hend]);
                        expected_total = Some(hend + clen);
                    }
                }
            }
            Err(veltrix_tls::TlsError::ReadTimeout) => {
                idle_timeouts += 1;
                if idle_timeouts >= 8 {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    if req_buf.is_empty() {
        let _ = tls.close();
        return;
    }

    let mut up = match TcpStream::connect(&upstream_addr) {
        Ok(s) => s,
        Err(_) => {
            let err_resp = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = tls.write_all(err_resp);
            let _ = tls.close();
            return;
        }
    };
    let _ = up.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = up.set_write_timeout(Some(Duration::from_secs(10)));
    let _ = up.set_nodelay(true);

    if up.write_all(&req_buf).is_err() {
        let err_resp = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let _ = tls.write_all(err_resp);
        let _ = tls.close();
        return;
    }

    let mut resp_buf = Vec::with_capacity(8192);
    let _ = up.read_to_end(&mut resp_buf);
    if !resp_buf.is_empty() {
        let _ = tls.write_all(&resp_buf);
    }
    let _ = tls.close();
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut listen = String::from("127.0.0.1:18443");
    let mut upstream = String::from("127.0.0.1:18780");
    let mut cert_path: Option<String> = None;
    let mut key_path: Option<String> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--listen" if i + 1 < args.len() => {
                listen = args[i + 1].clone();
                i += 2;
            }
            "--upstream" if i + 1 < args.len() => {
                upstream = args[i + 1].clone();
                i += 2;
            }
            "--cert" if i + 1 < args.len() => {
                cert_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--key" if i + 1 < args.len() => {
                key_path = Some(args[i + 1].clone());
                i += 2;
            }
            _ => i += 1,
        }
    }

    let cert_der = match cert_path {
        Some(p) => std::fs::read(&p).expect("read --cert"),
        None => SRV_CERT.to_vec(),
    };
    let key_der = match key_path {
        Some(p) => std::fs::read(&p).expect("read --key"),
        None => SRV_KEY.to_vec(),
    };
    let _ = PrivateKeyDer::try_from(key_der.as_slice()).expect("valid DER private key");

    let listener = TcpListener::bind(&listen).expect("bind tls13_gateway");
    println!("[tls13_gateway] listening={listen} upstream={upstream} tls=1.3");

    for incoming in listener.incoming() {
        if let Ok(stream) = incoming {
            let up = upstream.clone();
            let c = cert_der.clone();
            let k = key_der.clone();
            thread::spawn(move || handle_conn(stream, up, c, k));
        }
    }
}
