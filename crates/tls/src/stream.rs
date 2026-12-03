//! `no_std` synchronous TLS 1.3 Client & Server stream driver over `rustls::unbuffered`.
//!
//! Security guarantees:
//! - Strictly TLS 1.3 (`TLS13_CHACHA20_POLY1305_SHA256`, `TLS13_AES_128_GCM_SHA256`).
//! - Strictly requires non-empty `RootCertStore` (trust anchors) for client verification.
//! - Strictly verifies X.509 certificate chains, SAN hostname/IP, validity period (`TimeProvider`),
//!   and `CertificateVerify` via `rustls-webpki`.
//! - Never falls back to plaintext upon TLS handshake, certificate, or record decryption errors.
//! - Zeroizes staging buffers on drop.

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use rustls::client::{UnbufferedClientConnection, WebPkiServerVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::{UnbufferedServerConnection, WebPkiClientVerifier};
use rustls::unbuffered::{
    AppDataRecord, ConnectionState, EncodeError, EncryptError, InsufficientSizeError,
    UnbufferedStatus, WriteTraffic,
};
use rustls::{
    CipherSuite, ClientConfig, Error as RustlsError, ProtocolVersion, RootCertStore, ServerConfig,
};
use zeroize::Zeroize;

use crate::provider::{RngFn, TimeFn, VeltrixTimeProvider, veltrix_crypto_provider};

/// Underlying stream I/O error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsIoErr {
    /// No data available right now (non-blocking / short timeout); retry until deadline.
    WouldBlock,
    /// Underlying transport error code (e.g. VOS `E_PIPE`, `E_CONNREFUSED`).
    Transport(i64),
}

/// Abstract byte-stream transport (implemented by V-SHM TCP on VOS or in-memory test pipes).
pub trait TlsTransport {
    fn recv(&mut self, buf: &mut [u8]) -> Result<usize, TlsIoErr>;
    fn send_all(&mut self, buf: &[u8]) -> Result<(), TlsIoErr>;
    /// Optional cooperative pause when `WouldBlock` occurs (e.g. `sleep_ms(1)` on VOS).
    fn pause_ms(&mut self, _ms: u64) {}
}

#[derive(Debug)]
pub enum TlsError {
    EmptyTrustStore,
    InvalidServerName,
    InvalidConfig(RustlsError),
    Rustls(RustlsError),
    Transport(i64),
    UnexpectedEof,
    HandshakeTimeout,
    ReadTimeout,
    Closed,
}

pub struct TlsClientParams<'a> {
    pub trust_anchors_der: &'a [&'a [u8]],
    pub client_cert_chain_der: &'a [&'a [u8]],
    pub client_key_der: Option<&'a [u8]>,
    pub server_name: &'a str,
    pub rng_fn: RngFn,
    pub time_fn: TimeFn,
    pub handshake_max_spins: u32,
}

pub struct TlsServerParams<'a> {
    pub cert_chain_der: &'a [&'a [u8]],
    pub key_der: &'a [u8],
    /// Optional client CA trust anchors; when non-empty, requires valid client certificate (mTLS).
    pub client_auth_cas_der: &'a [&'a [u8]],
    pub rng_fn: RngFn,
    pub time_fn: TimeFn,
    pub handshake_max_spins: u32,
}

enum ConnInner {
    Client(UnbufferedClientConnection),
    Server(UnbufferedServerConnection),
}

pub struct TlsStream<T: TlsTransport> {
    transport: T,
    conn: ConnInner,
    in_buf: Vec<u8>,
    out_buf: Vec<u8>,
    rx_plain: VecDeque<u8>,
    peer_closed: bool,
    local_closed: bool,
    max_wait_spins: u32,
}

impl<T: TlsTransport> Drop for TlsStream<T> {
    fn drop(&mut self) {
        self.in_buf.zeroize();
        self.out_buf.zeroize();
        for b in self.rx_plain.iter_mut() {
            *b = 0;
        }
    }
}

enum StepOut {
    NeedMoreInput,
    AppDataDrained,
    ReadyToWrite,
    PeerClosed,
    Closed,
}

fn parse_private_key(der: &[u8]) -> Result<PrivateKeyDer<'static>, TlsError> {
    PrivateKeyDer::try_from(der.to_vec())
        .map_err(|_| TlsError::InvalidConfig(RustlsError::General("invalid private key DER".into())))
}

impl<T: TlsTransport> TlsStream<T> {
    /// Perform a full authenticated TLS 1.3 Client handshake before returning `Ok(TlsStream)`.
    /// Rejects empty trust stores, untrusted certs, expired certs, hostname mismatches,
    /// MITM tampering, and missing entropy — never falls back to plaintext.
    pub fn connect_client(transport: T, params: TlsClientParams<'_>) -> Result<Self, TlsError> {
        if params.trust_anchors_der.is_empty() {
            return Err(TlsError::EmptyTrustStore);
        }
        let server_name = ServerName::try_from(params.server_name)
            .map_err(|_| TlsError::InvalidServerName)?
            .to_owned();

        let provider = veltrix_crypto_provider(params.rng_fn);
        let time_prov = Arc::new(VeltrixTimeProvider(params.time_fn));

        let mut roots = RootCertStore::empty();
        for ca in params.trust_anchors_der {
            roots
                .add(CertificateDer::from_slice(ca).into_owned())
                .map_err(TlsError::InvalidConfig)?;
        }
        let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
            .build()
            .map_err(|e| TlsError::InvalidConfig(RustlsError::General(alloc::format!("{e}"))))?;

        let builder = ClientConfig::builder_with_details(provider, time_prov)
            .with_safe_default_protocol_versions()
            .map_err(TlsError::InvalidConfig)?
            .dangerous()
            .with_custom_certificate_verifier(verifier);

        let cfg = if let Some(key_der) = params.client_key_der {
            let chain: Vec<CertificateDer<'static>> = params
                .client_cert_chain_der
                .iter()
                .map(|c| CertificateDer::from_slice(c).into_owned())
                .collect();
            let key = parse_private_key(key_der)?;
            builder
                .with_client_auth_cert(chain, key)
                .map_err(TlsError::InvalidConfig)?
        } else {
            builder.with_no_client_auth()
        };

        let conn = UnbufferedClientConnection::new(Arc::new(cfg), server_name)
            .map_err(TlsError::Rustls)?;

        let mut stream = Self {
            transport,
            conn: ConnInner::Client(conn),
            in_buf: Vec::with_capacity(4096),
            out_buf: Vec::new(),
            rx_plain: VecDeque::new(),
            peer_closed: false,
            local_closed: false,
            max_wait_spins: params.handshake_max_spins.max(200),
        };
        stream.drive_handshake()?;
        Ok(stream)
    }

    /// Perform a full TLS 1.3 Server handshake before returning `Ok(TlsStream)`.
    pub fn accept_server(transport: T, params: TlsServerParams<'_>) -> Result<Self, TlsError> {
        let provider = veltrix_crypto_provider(params.rng_fn);
        let time_prov = Arc::new(VeltrixTimeProvider(params.time_fn));

        let base = ServerConfig::builder_with_details(provider.clone(), time_prov)
            .with_safe_default_protocol_versions()
            .map_err(TlsError::InvalidConfig)?;

        let with_auth = if params.client_auth_cas_der.is_empty() {
            base.with_no_client_auth()
        } else {
            let mut roots = RootCertStore::empty();
            for ca in params.client_auth_cas_der {
                roots
                    .add(CertificateDer::from_slice(ca).into_owned())
                    .map_err(TlsError::InvalidConfig)?;
            }
            let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .map_err(|e| TlsError::InvalidConfig(RustlsError::General(alloc::format!("{e}"))))?;
            base.with_client_cert_verifier(verifier)
        };

        let chain: Vec<CertificateDer<'static>> = params
            .cert_chain_der
            .iter()
            .map(|c| CertificateDer::from_slice(c).into_owned())
            .collect();
        let key = parse_private_key(params.key_der)?;
        let cfg = with_auth
            .with_single_cert(chain, key)
            .map_err(TlsError::InvalidConfig)?;

        let conn = UnbufferedServerConnection::new(Arc::new(cfg)).map_err(TlsError::Rustls)?;
        let mut stream = Self {
            transport,
            conn: ConnInner::Server(conn),
            in_buf: Vec::with_capacity(4096),
            out_buf: Vec::new(),
            rx_plain: VecDeque::new(),
            peer_closed: false,
            local_closed: false,
            max_wait_spins: params.handshake_max_spins.max(200),
        };
        stream.drive_handshake()?;
        Ok(stream)
    }

    pub fn negotiated_suite(&self) -> Option<CipherSuite> {
        match &self.conn {
            ConnInner::Client(c) => c.negotiated_cipher_suite().map(|s| s.suite()),
            ConnInner::Server(s) => s.negotiated_cipher_suite().map(|s| s.suite()),
        }
    }

    pub fn protocol_version(&self) -> Option<ProtocolVersion> {
        match &self.conn {
            ConnInner::Client(c) => c.protocol_version(),
            ConnInner::Server(s) => s.protocol_version(),
        }
    }

    pub fn into_inner(self) -> T {
        // Safety: we only return `transport` when caller explicitly unwraps post-close.
        // Instead, read fields out safely via ManuallyDrop.
        let mut me = core::mem::ManuallyDrop::new(self);
        me.in_buf.zeroize();
        me.out_buf.zeroize();
        for b in me.rx_plain.iter_mut() {
            *b = 0;
        }
        unsafe { core::ptr::read(&me.transport) }
    }

    fn flush_out(&mut self) -> Result<(), TlsError> {
        if !self.out_buf.is_empty() {
            self.transport
                .send_all(&self.out_buf)
                .map_err(|e| match e {
                    TlsIoErr::WouldBlock => TlsError::Transport(-11),
                    TlsIoErr::Transport(code) => TlsError::Transport(code),
                })?;
            self.out_buf.clear();
        }
        Ok(())
    }

    fn recv_more(&mut self, spins_left: &mut u32) -> Result<(), TlsError> {
        let mut tmp = [0u8; 2048];
        loop {
            match self.transport.recv(&mut tmp) {
                Ok(0) => return Err(TlsError::UnexpectedEof),
                Ok(n) => {
                    self.in_buf.extend_from_slice(&tmp[..n]);
                    return Ok(());
                }
                Err(TlsIoErr::WouldBlock) => {
                    if *spins_left == 0 {
                        return Err(TlsError::HandshakeTimeout);
                    }
                    *spins_left -= 1;
                    self.transport.pause_ms(2);
                }
                Err(TlsIoErr::Transport(code)) => return Err(TlsError::Transport(code)),
            }
        }
    }

    fn handle_state<'c, 'i, D>(
        state: Result<ConnectionState<'c, 'i, D>, RustlsError>,
        out_buf: &mut Vec<u8>,
        rx_plain: &mut VecDeque<u8>,
        transport: &mut T,
        peer_closed: &mut bool,
    ) -> Result<StepOut, TlsError> {
        let st = state.map_err(TlsError::Rustls)?;
        match st {
            ConnectionState::EncodeTlsData(mut enc) => {
                let mut scratch = vec![0u8; 4096];
                loop {
                    match enc.encode(&mut scratch) {
                        Ok(n) => {
                            out_buf.extend_from_slice(&scratch[..n]);
                            break;
                        }
                        Err(EncodeError::InsufficientSize(InsufficientSizeError { required_size })) => {
                            if required_size > 65536 {
                                return Err(TlsError::Rustls(RustlsError::General(
                                    "oversized TLS encode record".into(),
                                )));
                            }
                            scratch.resize(required_size, 0);
                        }
                        Err(e) => return Err(TlsError::Rustls(RustlsError::General(alloc::format!("{e}")))),
                    }
                }
                Ok(StepOut::AppDataDrained)
            }
            ConnectionState::TransmitTlsData(tx) => {
                if !out_buf.is_empty() {
                    transport
                        .send_all(out_buf)
                        .map_err(|e| match e {
                            TlsIoErr::WouldBlock => TlsError::Transport(-11),
                            TlsIoErr::Transport(code) => TlsError::Transport(code),
                        })?;
                    out_buf.clear();
                }
                tx.done();
                Ok(StepOut::AppDataDrained)
            }
            ConnectionState::BlockedHandshake => Ok(StepOut::NeedMoreInput),
            ConnectionState::WriteTraffic(_) => Ok(StepOut::ReadyToWrite),
            ConnectionState::ReadTraffic(mut rt) => {
                while let Some(rec) = rt.next_record() {
                    let AppDataRecord { payload, .. } = rec.map_err(TlsError::Rustls)?;
                    rx_plain.extend(payload.iter().copied());
                }
                Ok(StepOut::AppDataDrained)
            }
            ConnectionState::PeerClosed => {
                *peer_closed = true;
                Ok(StepOut::PeerClosed)
            }
            ConnectionState::Closed => {
                *peer_closed = true;
                Ok(StepOut::Closed)
            }
            _ => Ok(StepOut::NeedMoreInput),
        }
    }

    fn process_once(&mut self) -> Result<StepOut, TlsError> {
        let (discard, step) = match &mut self.conn {
            ConnInner::Client(c) => {
                let UnbufferedStatus { discard, state } = c.process_tls_records(&mut self.in_buf);
                let r = Self::handle_state(
                    state,
                    &mut self.out_buf,
                    &mut self.rx_plain,
                    &mut self.transport,
                    &mut self.peer_closed,
                );
                (discard, r)
            }
            ConnInner::Server(s) => {
                let UnbufferedStatus { discard, state } = s.process_tls_records(&mut self.in_buf);
                let r = Self::handle_state(
                    state,
                    &mut self.out_buf,
                    &mut self.rx_plain,
                    &mut self.transport,
                    &mut self.peer_closed,
                );
                (discard, r)
            }
        };
        if discard > 0 {
            let d = discard.min(self.in_buf.len());
            self.in_buf.drain(..d);
        }
        if step.is_err() {
            // Try flushing any pending TLS fatal alert best-effort, then propagate error!
            let _ = self.flush_out();
        }
        step
    }

    fn is_handshake_done(&self) -> bool {
        self.negotiated_suite().is_some()
    }

    fn drive_handshake(&mut self) -> Result<(), TlsError> {
        let mut spins = self.max_wait_spins;
        for _ in 0..512u32 {
            match self.process_once()? {
                StepOut::ReadyToWrite => {
                    self.flush_out()?;
                    return Ok(());
                }
                StepOut::AppDataDrained => {
                    // Keep pumping queued handshake records / early appdata until WriteTraffic
                    // or BlockedHandshake.
                }
                StepOut::NeedMoreInput => {
                    self.flush_out()?;
                    self.recv_more(&mut spins)?;
                }
                StepOut::PeerClosed | StepOut::Closed => {
                    self.flush_out()?;
                    if self.is_handshake_done() {
                        return Ok(());
                    }
                    return Err(TlsError::UnexpectedEof);
                }
            }
        }
        Err(TlsError::HandshakeTimeout)
    }

    fn encrypt_and_send<D>(
        mut wt: WriteTraffic<'_, D>,
        chunk: &[u8],
        transport: &mut T,
    ) -> Result<(), TlsError> {
        let mut enc_buf = vec![0u8; chunk.len() + 256];
        let n = loop {
            match wt.encrypt(chunk, &mut enc_buf) {
                Ok(n) => break n,
                Err(EncryptError::InsufficientSize(InsufficientSizeError { required_size })) => {
                    if required_size > 32768 {
                        return Err(TlsError::Rustls(RustlsError::General(
                            "oversized encrypt record".into(),
                        )));
                    }
                    enc_buf.resize(required_size, 0);
                }
                Err(EncryptError::EncryptExhausted) => {
                    return Err(TlsError::Rustls(RustlsError::General(
                        "TLS record encrypter exhausted".into(),
                    )));
                }
            }
        };
        let res = transport.send_all(&enc_buf[..n]).map_err(|e| match e {
            TlsIoErr::WouldBlock => TlsError::Transport(-11),
            TlsIoErr::Transport(code) => TlsError::Transport(code),
        });
        enc_buf.zeroize();
        res
    }

    /// Encrypt and transmit all bytes in `data` over the authenticated TLS 1.3 session.
    pub fn write_all(&mut self, data: &[u8]) -> Result<(), TlsError> {
        if self.local_closed {
            return Err(TlsError::Closed);
        }
        let mut off = 0usize;
        let mut spins = self.max_wait_spins;
        while off < data.len() {
            let chunk_len = (data.len() - off).min(4096);
            let chunk = &data[off..off + chunk_len];
            let (discard, outcome) = match &mut self.conn {
                ConnInner::Client(c) => {
                    let UnbufferedStatus { discard, state } = c.process_tls_records(&mut self.in_buf);
                    match state.map_err(TlsError::Rustls)? {
                        ConnectionState::WriteTraffic(wt) => {
                            let res = Self::encrypt_and_send(wt, chunk, &mut self.transport);
                            (discard, res.map(|()| true))
                        }
                        other => {
                            let r = Self::handle_state(
                                Ok(other),
                                &mut self.out_buf,
                                &mut self.rx_plain,
                                &mut self.transport,
                                &mut self.peer_closed,
                            );
                            (discard, r.map(|_| false))
                        }
                    }
                }
                ConnInner::Server(s) => {
                    let UnbufferedStatus { discard, state } = s.process_tls_records(&mut self.in_buf);
                    match state.map_err(TlsError::Rustls)? {
                        ConnectionState::WriteTraffic(wt) => {
                            let res = Self::encrypt_and_send(wt, chunk, &mut self.transport);
                            (discard, res.map(|()| true))
                        }
                        other => {
                            let r = Self::handle_state(
                                Ok(other),
                                &mut self.out_buf,
                                &mut self.rx_plain,
                                &mut self.transport,
                                &mut self.peer_closed,
                            );
                            (discard, r.map(|_| false))
                        }
                    }
                }
            };
            if discard > 0 {
                let d = discard.min(self.in_buf.len());
                self.in_buf.drain(..d);
            }
            match outcome? {
                true => off += chunk_len,
                false => {
                    self.flush_out()?;
                    if self.local_closed {
                        return Err(TlsError::Closed);
                    }
                    if spins == 0 {
                        return Err(TlsError::ReadTimeout);
                    }
                    spins -= 1;
                }
            }
        }
        Ok(())
    }

    /// Read decrypted application bytes into `out`.
    /// Returns `Ok(0)` only after peer sends authenticated TLS `close_notify`.
    pub fn read(&mut self, out: &mut [u8]) -> Result<usize, TlsError> {
        if out.is_empty() {
            return Ok(0);
        }
        if !self.rx_plain.is_empty() {
            return Ok(self.drain_plain(out));
        }
        if self.peer_closed {
            return Ok(0);
        }

        let mut spins = self.max_wait_spins;
        for _ in 0..2048u32 {
            match self.process_once()? {
                StepOut::AppDataDrained => {
                    self.flush_out()?;
                    if !self.rx_plain.is_empty() {
                        return Ok(self.drain_plain(out));
                    }
                }
                StepOut::PeerClosed | StepOut::Closed => {
                    self.flush_out()?;
                    if !self.rx_plain.is_empty() {
                        return Ok(self.drain_plain(out));
                    }
                    return Ok(0);
                }
                StepOut::ReadyToWrite | StepOut::NeedMoreInput => {
                    self.flush_out()?;
                    match self.recv_more(&mut spins) {
                        Ok(()) => {}
                        Err(TlsError::HandshakeTimeout) => return Err(TlsError::ReadTimeout),
                        Err(e) => return Err(e),
                    }
                }
            }
        }
        Err(TlsError::ReadTimeout)
    }

    /// Send authenticated TLS `close_notify` alert to peer.
    pub fn close(&mut self) -> Result<(), TlsError> {
        if self.local_closed {
            return Ok(());
        }
        self.local_closed = true;
        let mut alert_buf = [0u8; 256];
        for _ in 0..16 {
            let (discard, done, sent_n) = match &mut self.conn {
                ConnInner::Client(c) => {
                    let UnbufferedStatus { discard, state } = c.process_tls_records(&mut self.in_buf);
                    match state.map_err(TlsError::Rustls)? {
                        ConnectionState::WriteTraffic(mut wt) => {
                            let n = wt
                                .queue_close_notify(&mut alert_buf)
                                .map_err(|e| TlsError::Rustls(RustlsError::General(alloc::format!("{e:?}"))))?;
                            (discard, true, n)
                        }
                        ConnectionState::Closed | ConnectionState::PeerClosed => (discard, true, 0),
                        other => {
                            let _ = Self::handle_state(
                                Ok(other),
                                &mut self.out_buf,
                                &mut self.rx_plain,
                                &mut self.transport,
                                &mut self.peer_closed,
                            )?;
                            (discard, false, 0)
                        }
                    }
                }
                ConnInner::Server(s) => {
                    let UnbufferedStatus { discard, state } = s.process_tls_records(&mut self.in_buf);
                    match state.map_err(TlsError::Rustls)? {
                        ConnectionState::WriteTraffic(mut wt) => {
                            let n = wt
                                .queue_close_notify(&mut alert_buf)
                                .map_err(|e| TlsError::Rustls(RustlsError::General(alloc::format!("{e:?}"))))?;
                            (discard, true, n)
                        }
                        ConnectionState::Closed | ConnectionState::PeerClosed => (discard, true, 0),
                        other => {
                            let _ = Self::handle_state(
                                Ok(other),
                                &mut self.out_buf,
                                &mut self.rx_plain,
                                &mut self.transport,
                                &mut self.peer_closed,
                            )?;
                            (discard, false, 0)
                        }
                    }
                }
            };
            if discard > 0 {
                let d = discard.min(self.in_buf.len());
                self.in_buf.drain(..d);
            }
            self.flush_out()?;
            if sent_n > 0 {
                self.transport
                    .send_all(&alert_buf[..sent_n])
                    .map_err(|e| match e {
                        TlsIoErr::WouldBlock => TlsError::Transport(-11),
                        TlsIoErr::Transport(code) => TlsError::Transport(code),
                    })?;
            }
            if done {
                return Ok(());
            }
        }
        Ok(())
    }

    fn drain_plain(&mut self, out: &mut [u8]) -> usize {
        let take = out.len().min(self.rx_plain.len());
        for dst in out[..take].iter_mut() {
            if let Some(b) = self.rx_plain.pop_front() {
                *dst = b;
            }
        }
        take
    }
}
