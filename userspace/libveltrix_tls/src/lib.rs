#![no_std]

//! EL0 TLS 1.3 transport glue binding `libveltrix::net_io::VeltrixTcpStream`,
//! `SYS_GETRANDOM`, and monotonic VOS uptime to `veltrix_tls`.

use libveltrix::net_io::VeltrixTcpStream;
use libveltrix::*;
pub use veltrix_tls::*;

pub struct VeltrixTlsTransport(pub VeltrixTcpStream);

impl TlsTransport for VeltrixTlsTransport {
    fn send_all(&mut self, data: &[u8]) -> Result<(), TlsIoErr> {
        self.0.raw_send_all(data).map_err(TlsIoErr::Transport)
    }

    fn recv(&mut self, buf: &mut [u8]) -> Result<usize, TlsIoErr> {
        match self.0.raw_recv(buf, 20) {
            Ok(n) => Ok(n),
            Err(E_TIMEOUT) | Err(E_AGAIN) => Err(TlsIoErr::WouldBlock),
            Err(e) => Err(TlsIoErr::Transport(e)),
        }
    }

    fn pause_ms(&mut self, ms: u64) {
        sleep_ms(ms);
    }
}

/// Fail-closed CSPRNG adapter over `SYS_GETRANDOM` (which returns byte count `> 0` on
/// success, or `< 0` e.g. `E_NOTFOUND` when hardware entropy is absent).
pub fn vos_tls_rng(out: &mut [u8]) -> Result<(), GetRandomFailed> {
    let mut off = 0usize;
    while off < out.len() {
        let take = (out.len() - off).min(256);
        let rc = getrandom(&mut out[off..off + take]);
        if rc != take as i64 {
            return Err(GetRandomFailed);
        }
        off += take;
    }
    Ok(())
}

/// Monotonic wall-clock epoch aligned to 2026-12-04 UTC + `uptime_ms() / 1000`.
pub fn vos_tls_time() -> Option<u64> {
    Some(1_796_342_400u64 + (uptime_ms() / 1000))
}
