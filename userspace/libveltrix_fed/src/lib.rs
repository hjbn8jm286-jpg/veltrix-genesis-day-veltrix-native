#![no_std]

//! VOS EL0 Federation SDK glue binding `SYS_GETRANDOM` and `libveltrix-tls` (`rustls 1.3`)
//! to `veltrix-federation-sdk` (`BoundaryCheckedClient`, VCP envelopes, and native HPKE).

extern crate alloc;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use libveltrix::*;
use libveltrix_tls::{
    vos_tls_rng, vos_tls_time, TlsClientParams, TlsError, TlsStream, VeltrixTlsTransport,
};
pub use veltrix_federation_sdk::*;

/// Fail-closed hardware CSPRNG function compatible with `NativeHpkeEndpoint` (`SYS_GETRANDOM`).
pub fn vos_fed_rng(out: &mut [u8]) -> Result<(), SdkError> {
    let mut off = 0usize;
    while off < out.len() {
        let take = (out.len() - off).min(256);
        let rc = getrandom(&mut out[off..off + take]);
        if rc != take as i64 {
            return Err(SdkError::EntropyUnavailable);
        }
        off += take;
    }
    Ok(())
}

/// `EntropySource` implementation backed by kernel `SYS_GETRANDOM` (VirtIO-RNG seeded ChaCha20).
#[derive(Debug, Default, Clone, Copy)]
pub struct VeltrixEntropy;

impl EntropySource for VeltrixEntropy {
    fn is_seeded(&self) -> bool {
        let mut probe = [0u8; 1];
        getrandom(&mut probe) == 1
    }

    fn fill_random(&mut self, out: &mut [u8]) -> Result<(), SdkError> {
        vos_fed_rng(out)
    }
}

/// TLS 1.3 HTTP/1.1 Federation control-plane transport over VOS `VeltrixTcpStream` + `rustls`.
///
/// Refuses non-HTTPS base URLs, refuses plaintext downgrade, and enforces CA pinning + SNI
/// (plus optional mTLS client certificate).
pub struct VeltrixFedTlsTransport {
    base_url: String,
    host: String,
    ip: [u8; 4],
    port: u16,
    trust_anchors_der: &'static [&'static [u8]],
    client_cert_chain_der: &'static [&'static [u8]],
    client_key_der: Option<&'static [u8]>,
}

impl VeltrixFedTlsTransport {
    pub fn new(
        base_url: &str,
        ip: [u8; 4],
        trust_anchors_der: &'static [&'static [u8]],
    ) -> Result<Self, SdkError> {
        if trust_anchors_der.is_empty() {
            return Err(SdkError::SecurityBoundaryViolation(
                "empty_tls_trust_anchors",
            ));
        }
        let rest = base_url
            .strip_prefix("https://")
            .ok_or(SdkError::SecurityBoundaryViolation(
                "federation_transport_requires_https_tls13",
            ))?;
        let authority = rest.split('/').next().unwrap_or("");
        let (host, port) = match authority.split_once(':') {
            Some((h, p)) => {
                let port = p.parse::<u16>().map_err(|_| SdkError::InvalidField("port"))?;
                (h, port)
            }
            None => (authority, 443),
        };
        if host.is_empty() {
            return Err(SdkError::InvalidField("host"));
        }
        Ok(Self {
            base_url: base_url.to_string(),
            host: host.to_string(),
            ip,
            port,
            trust_anchors_der,
            client_cert_chain_der: &[],
            client_key_der: None,
        })
    }

    pub fn with_mtls(
        mut self,
        client_cert_chain_der: &'static [&'static [u8]],
        client_key_der: &'static [u8],
    ) -> Self {
        self.client_cert_chain_der = client_cert_chain_der;
        self.client_key_der = Some(client_key_der);
        self
    }
}

impl contracts::FederationTransport for VeltrixFedTlsTransport {
    fn endpoint_base_url(&self) -> &str {
        &self.base_url
    }

    fn request_json(
        &mut self,
        method: &str,
        path: &str,
        bearer_token: Option<&str>,
        body_json: Option<&str>,
    ) -> Result<(u16, String), SdkError> {
        if !VeltrixEntropy.is_seeded() {
            return Err(SdkError::EntropyUnavailable);
        }
        let net_ep = wait_for_service("veltrix.net", 200)
            .ok_or(SdkError::TransportError(E_NOTFOUND))?;
        let res = self.request_json_with_net(net_ep, method, path, bearer_token, body_json);
        let _ = cap_close(net_ep);
        res
    }
}

impl VeltrixFedTlsTransport {
    fn request_json_with_net(
        &mut self,
        net_ep: u32,
        method: &str,
        path: &str,
        bearer_token: Option<&str>,
        body_json: Option<&str>,
    ) -> Result<(u16, String), SdkError> {
        let tcp = libveltrix::net_io::VeltrixTcpStream::connect(net_ep, self.ip, self.port, 5000)
            .map_err(SdkError::TransportError)?;
        let params = TlsClientParams {
            trust_anchors_der: self.trust_anchors_der,
            client_cert_chain_der: self.client_cert_chain_der,
            client_key_der: self.client_key_der,
            server_name: &self.host,
            rng_fn: vos_tls_rng,
            time_fn: vos_tls_time,
            handshake_max_spins: 2500,
        };
        let mut tls =
            TlsStream::connect_client(VeltrixTlsTransport(tcp), params).map_err(|e| match e {
                TlsError::EmptyTrustStore => {
                    SdkError::SecurityBoundaryViolation("empty_tls_trust_anchors")
                }
                TlsError::Transport(rc) => SdkError::TransportError(rc),
                _ => SdkError::SecurityBoundaryViolation("tls13_handshake_failed"),
            })?;

        let body = body_json.unwrap_or("");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
            self.host,
            body.len()
        );
        if let Some(tok) = bearer_token {
            req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
        }
        req.push_str("\r\n");
        req.push_str(body);

        if tls.write_all(req.as_bytes()).is_err() {
            let _ = tls.close();
            return Err(SdkError::TransportError(E_IO));
        }

        let mut resp = Vec::new();
        let mut buf = [0u8; 1024];
        let mut expected_total: Option<usize> = None;
        loop {
            match tls.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if resp.len() + n > 64 * 1024 {
                        let _ = tls.close();
                        return Err(SdkError::PayloadTooLarge);
                    }
                    resp.extend_from_slice(&buf[..n]);
                    if expected_total.is_none() {
                        if let Some(pos) = resp.windows(4).position(|w| w == b"\r\n\r\n") {
                            if let Ok(head_str) = core::str::from_utf8(&resp[..pos]) {
                                for line in head_str.lines() {
                                    if let Some((k, v)) = line.split_once(':') {
                                        if k.eq_ignore_ascii_case("content-length") {
                                            if let Ok(cl) = v.trim().parse::<usize>() {
                                                expected_total = Some(pos + 4 + cl);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if let Some(tot) = expected_total {
                        if resp.len() >= tot {
                            break;
                        }
                    }
                }
                Err(_) => break,
            }
        }
        let _ = tls.close();
        let text =
            core::str::from_utf8(&resp).map_err(|_| SdkError::InvalidField("http_utf8"))?;
        let (head, resp_body) = text
            .split_once("\r\n\r\n")
            .ok_or(SdkError::InvalidField("http_framing"))?;
        let status_line = head.lines().next().unwrap_or("");
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or(SdkError::InvalidField("http_status"))?;
        Ok((status, resp_body.to_string()))
    }
}
