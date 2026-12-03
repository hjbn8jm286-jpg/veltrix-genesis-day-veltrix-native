#![cfg_attr(not(test), no_std)]

//! Veltrix OS `no_std` TLS 1.3 transport crate (`rustls` + `rustls-webpki` + RustCrypto).

extern crate alloc;

pub mod provider;
pub mod stream;

pub use provider::{RngFn, TimeFn, veltrix_crypto_provider};
pub use rustls::crypto::GetRandomFailed;
pub use rustls::{CipherSuite, Error as RustlsError, ProtocolVersion};
pub use stream::{TlsClientParams, TlsError, TlsIoErr, TlsServerParams, TlsStream, TlsTransport};

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use alloc::collections::VecDeque;
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicU64, Ordering};
    use rustls::Error as RustlsError;
    use std::sync::Mutex;

    static CA_ED25519: &[u8] = include_bytes!("../testdata/ca_ed25519.der");
    static SRV_ED25519: &[u8] = include_bytes!("../testdata/srv_ed25519.der");
    static SRV_ED25519_KEY: &[u8] = include_bytes!("../testdata/srv_ed25519.key.der");
    static WRONGHOST_CERT: &[u8] = include_bytes!("../testdata/wronghost.der");
    static WRONGHOST_KEY: &[u8] = include_bytes!("../testdata/wronghost.key.der");
    static ROGUE_CERT: &[u8] = include_bytes!("../testdata/rogue.der");
    static ROGUE_KEY: &[u8] = include_bytes!("../testdata/rogue.key.der");
    static EXPIRED_CERT: &[u8] = include_bytes!("../testdata/expired.der");
    static EXPIRED_KEY: &[u8] = include_bytes!("../testdata/expired.key.der");
    static CA_P256: &[u8] = include_bytes!("../testdata/ca_p256.der");
    static SRV_P256: &[u8] = include_bytes!("../testdata/srv_p256.der");
    static SRV_P256_KEY: &[u8] = include_bytes!("../testdata/srv_p256.key.der");

    struct PipeEnd {
        rx: Arc<Mutex<VecDeque<u8>>>,
        tx: Arc<Mutex<VecDeque<u8>>>,
        tx_closed: Arc<core::sync::atomic::AtomicBool>,
        rx_closed: Arc<core::sync::atomic::AtomicBool>,
        tamper_after_bytes: Option<usize>,
        tx_count: usize,
    }

    fn pipe_pair(tamper_s2c_at: Option<usize>) -> (PipeEnd, PipeEnd) {
        let q_c2s = Arc::new(Mutex::new(VecDeque::new()));
        let q_s2c = Arc::new(Mutex::new(VecDeque::new()));
        let c_closed = Arc::new(core::sync::atomic::AtomicBool::new(false));
        let s_closed = Arc::new(core::sync::atomic::AtomicBool::new(false));
        (
            PipeEnd {
                rx: q_s2c.clone(),
                tx: q_c2s.clone(),
                tx_closed: c_closed.clone(),
                rx_closed: s_closed.clone(),
                tamper_after_bytes: None,
                tx_count: 0,
            },
            PipeEnd {
                rx: q_c2s,
                tx: q_s2c,
                tx_closed: s_closed,
                rx_closed: c_closed,
                tamper_after_bytes: tamper_s2c_at,
                tx_count: 0,
            },
        )
    }

    impl TlsTransport for PipeEnd {
        fn recv(&mut self, buf: &mut [u8]) -> Result<usize, TlsIoErr> {
            let mut q = self.rx.lock().unwrap();
            if q.is_empty() {
                if self.rx_closed.load(Ordering::Acquire) {
                    return Ok(0);
                }
                return Err(TlsIoErr::WouldBlock);
            }
            let take = buf.len().min(q.len());
            for b in &mut buf[..take] {
                *b = q.pop_front().unwrap();
            }
            Ok(take)
        }

        fn send_all(&mut self, buf: &[u8]) -> Result<(), TlsIoErr> {
            let mut q = self.tx.lock().unwrap();
            for &b in buf {
                let mut byte = b;
                if let Some(at) = self.tamper_after_bytes {
                    if self.tx_count == at {
                        byte ^= 0x01; // 1-bit MITM corruption!
                    }
                }
                self.tx_count += 1;
                q.push_back(byte);
            }
            Ok(())
        }

        fn pause_ms(&mut self, ms: u64) {
            std::thread::sleep(std::time::Duration::from_millis(ms.max(1)));
        }
    }

    impl Drop for PipeEnd {
        fn drop(&mut self) {
            self.tx_closed.store(true, Ordering::Release);
        }
    }

    static RNG_STATE: AtomicU64 = AtomicU64::new(0x243F_6A88_85A3_08D3);
    fn test_rng(out: &mut [u8]) -> Result<(), GetRandomFailed> {
        for b in out.iter_mut() {
            let mut x = RNG_STATE.load(Ordering::Relaxed);
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
            RNG_STATE.store(x, Ordering::Relaxed);
            *b = (x >> 24) as u8;
        }
        Ok(())
    }

    fn broken_rng(_out: &mut [u8]) -> Result<(), GetRandomFailed> {
        Err(GetRandomFailed)
    }

    fn test_time_2026() -> Option<u64> {
        Some(1_796_342_400) // 2026-12-04T00:00:00Z
    }

    #[test]
    fn ed25519_tls13_client_server_roundtrip_and_large_payload() {
        let (c_pipe, s_pipe) = pipe_pair(None);
        let srv_handle = std::thread::spawn(move || {
            let mut s = TlsStream::accept_server(
                s_pipe,
                TlsServerParams {
                    cert_chain_der: &[SRV_ED25519],
                    key_der: SRV_ED25519_KEY,
                    client_auth_cas_der: &[],
                    rng_fn: test_rng,
                    time_fn: test_time_2026,
                    handshake_max_spins: 5000,
                },
            )
            .expect("server accept");
            let mut got = Vec::new();
            let mut tmp = [0u8; 1024];
            while got.len() < 12288 {
                let n = s.read(&mut tmp).expect("srv read");
                assert!(n > 0);
                got.extend_from_slice(&tmp[..n]);
            }
            assert_eq!(got.len(), 12288);
            s.write_all(b"ACK_12K_TLS13").expect("srv write");
            s.close().expect("srv close");
            got
        });

        let mut c = TlsStream::connect_client(
            c_pipe,
            TlsClientParams {
                trust_anchors_der: &[CA_ED25519],
                client_cert_chain_der: &[],
                client_key_der: None,
                server_name: "vos-peer.local",
                rng_fn: test_rng,
                time_fn: test_time_2026,
                handshake_max_spins: 5000,
            },
        )
        .expect("client connect");
        assert_eq!(c.protocol_version(), Some(ProtocolVersion::TLSv1_3));

        let payload: Vec<u8> = (0..12288).map(|i| ((i * 131 + 17) & 0xff) as u8).collect();
        c.write_all(&payload).expect("cli write 12k");
        let mut reply = [0u8; 64];
        let rn = c.read(&mut reply).expect("cli read");
        assert_eq!(&reply[..rn], b"ACK_12K_TLS13");
        let eof = c.read(&mut reply).expect("cli eof");
        assert_eq!(eof, 0);
        c.close().expect("cli close");

        let srv_got = srv_handle.join().unwrap();
        assert_eq!(srv_got, payload);
    }

    #[test]
    fn ecdsa_p256_tls13_ip_san_roundtrip() {
        let (c_pipe, s_pipe) = pipe_pair(None);
        let srv = std::thread::spawn(move || {
            let mut s = TlsStream::accept_server(
                s_pipe,
                TlsServerParams {
                    cert_chain_der: &[SRV_P256],
                    key_der: SRV_P256_KEY,
                    client_auth_cas_der: &[],
                    rng_fn: test_rng,
                    time_fn: test_time_2026,
                    handshake_max_spins: 5000,
                },
            )
            .expect("p256 server accept");
            let mut buf = [0u8; 32];
            let n = s.read(&mut buf).unwrap();
            assert_eq!(&buf[..n], b"P256_OK");
            s.write_all(b"P256_ACK").unwrap();
            s.close().unwrap();
        });

        let mut c = TlsStream::connect_client(
            c_pipe,
            TlsClientParams {
                trust_anchors_der: &[CA_P256],
                client_cert_chain_der: &[],
                client_key_der: None,
                server_name: "10.0.2.15",
                rng_fn: test_rng,
                time_fn: test_time_2026,
                handshake_max_spins: 5000,
            },
        )
        .expect("p256 client connect");
        c.write_all(b"P256_OK").unwrap();
        let mut buf = [0u8; 32];
        let n = c.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"P256_ACK");
        c.close().unwrap();
        srv.join().unwrap();
    }

    #[test]
    fn rejects_empty_trust_store() {
        let (c_pipe, _s_pipe) = pipe_pair(None);
        let res = TlsStream::connect_client(
            c_pipe,
            TlsClientParams {
                trust_anchors_der: &[],
                client_cert_chain_der: &[],
                client_key_der: None,
                server_name: "vos-peer.local",
                rng_fn: test_rng,
                time_fn: test_time_2026,
                handshake_max_spins: 500,
            },
        );
        assert!(matches!(res, Err(TlsError::EmptyTrustStore)));
    }

    #[test]
    fn rejects_rogue_ca_untrusted_cert() {
        let (c_pipe, s_pipe) = pipe_pair(None);
        let srv = std::thread::spawn(move || {
            let _ = TlsStream::accept_server(
                s_pipe,
                TlsServerParams {
                    cert_chain_der: &[ROGUE_CERT],
                    key_der: ROGUE_KEY,
                    client_auth_cas_der: &[],
                    rng_fn: test_rng,
                    time_fn: test_time_2026,
                    handshake_max_spins: 2000,
                },
            );
        });
        let res = TlsStream::connect_client(
            c_pipe,
            TlsClientParams {
                trust_anchors_der: &[CA_ED25519],
                client_cert_chain_der: &[],
                client_key_der: None,
                server_name: "vos-peer.local",
                rng_fn: test_rng,
                time_fn: test_time_2026,
                handshake_max_spins: 2000,
            },
        );
        assert!(matches!(res, Err(TlsError::Rustls(RustlsError::InvalidCertificate(_)))));
        srv.join().unwrap();
    }

    #[test]
    fn rejects_wrong_hostname_spoofed_identity() {
        let (c_pipe, s_pipe) = pipe_pair(None);
        let srv = std::thread::spawn(move || {
            let _ = TlsStream::accept_server(
                s_pipe,
                TlsServerParams {
                    cert_chain_der: &[WRONGHOST_CERT],
                    key_der: WRONGHOST_KEY,
                    client_auth_cas_der: &[],
                    rng_fn: test_rng,
                    time_fn: test_time_2026,
                    handshake_max_spins: 2000,
                },
            );
        });
        let res = TlsStream::connect_client(
            c_pipe,
            TlsClientParams {
                trust_anchors_der: &[CA_ED25519],
                client_cert_chain_der: &[],
                client_key_der: None,
                server_name: "vos-peer.local",
                rng_fn: test_rng,
                time_fn: test_time_2026,
                handshake_max_spins: 2000,
            },
        );
        assert!(matches!(res, Err(TlsError::Rustls(RustlsError::InvalidCertificate(_)))));
        srv.join().unwrap();
    }

    #[test]
    fn rejects_expired_certificate() {
        let (c_pipe, s_pipe) = pipe_pair(None);
        let srv = std::thread::spawn(move || {
            let _ = TlsStream::accept_server(
                s_pipe,
                TlsServerParams {
                    cert_chain_der: &[EXPIRED_CERT],
                    key_der: EXPIRED_KEY,
                    client_auth_cas_der: &[],
                    rng_fn: test_rng,
                    time_fn: test_time_2026,
                    handshake_max_spins: 2000,
                },
            );
        });
        let res = TlsStream::connect_client(
            c_pipe,
            TlsClientParams {
                trust_anchors_der: &[CA_ED25519],
                client_cert_chain_der: &[],
                client_key_der: None,
                server_name: "vos-peer.local",
                rng_fn: test_rng,
                time_fn: test_time_2026,
                handshake_max_spins: 2000,
            },
        );
        assert!(matches!(res, Err(TlsError::Rustls(RustlsError::InvalidCertificate(_)))));
        srv.join().unwrap();
    }

    #[test]
    fn rejects_mitm_wire_tampering_and_never_falls_back_to_plaintext() {
        // Flip 1 bit inside server's encrypted TLS handshake flight (byte offset 180)
        let (c_pipe, s_pipe) = pipe_pair(Some(180));
        let srv = std::thread::spawn(move || {
            let _ = TlsStream::accept_server(
                s_pipe,
                TlsServerParams {
                    cert_chain_der: &[SRV_ED25519],
                    key_der: SRV_ED25519_KEY,
                    client_auth_cas_der: &[],
                    rng_fn: test_rng,
                    time_fn: test_time_2026,
                    handshake_max_spins: 2000,
                },
            );
        });
        let res = TlsStream::connect_client(
            c_pipe,
            TlsClientParams {
                trust_anchors_der: &[CA_ED25519],
                client_cert_chain_der: &[],
                client_key_der: None,
                server_name: "vos-peer.local",
                rng_fn: test_rng,
                time_fn: test_time_2026,
                handshake_max_spins: 2000,
            },
        );
        assert!(res.is_err());
        srv.join().unwrap();
    }

    #[test]
    fn rejects_plaintext_server_downgrade() {
        let (c_pipe, mut s_pipe) = pipe_pair(None);
        let srv = std::thread::spawn(move || {
            let mut junk = [0u8; 256];
            let _ = s_pipe.recv(&mut junk);
            let _ = s_pipe.send_all(b"HTTP/1.1 200 OK\r\n\r\nPLAINTEXT_TRAP");
        });
        let res = TlsStream::connect_client(
            c_pipe,
            TlsClientParams {
                trust_anchors_der: &[CA_ED25519],
                client_cert_chain_der: &[],
                client_key_der: None,
                server_name: "vos-peer.local",
                rng_fn: test_rng,
                time_fn: test_time_2026,
                handshake_max_spins: 1000,
            },
        );
        assert!(res.is_err());
        srv.join().unwrap();
    }

    #[test]
    fn refuses_handshake_without_entropy() {
        let (c_pipe, _s_pipe) = pipe_pair(None);
        let res = TlsStream::connect_client(
            c_pipe,
            TlsClientParams {
                trust_anchors_der: &[CA_ED25519],
                client_cert_chain_der: &[],
                client_key_der: None,
                server_name: "vos-peer.local",
                rng_fn: broken_rng,
                time_fn: test_time_2026,
                handshake_max_spins: 500,
            },
        );
        assert!(matches!(res, Err(TlsError::Rustls(RustlsError::FailedToGetRandomBytes))));
    }

    #[test]
    fn rejects_midstream_appdata_tampering() {
        let (c_pipe, s_pipe) = pipe_pair(Some(850)); // tamper inside post-handshake app data
        let srv = std::thread::spawn(move || {
            let mut s = TlsStream::accept_server(
                s_pipe,
                TlsServerParams {
                    cert_chain_der: &[SRV_ED25519],
                    key_der: SRV_ED25519_KEY,
                    client_auth_cas_der: &[],
                    rng_fn: test_rng,
                    time_fn: test_time_2026,
                    handshake_max_spins: 5000,
                },
            )
            .expect("accept");
            let mut r = [0u8; 64];
            let n = s.read(&mut r).unwrap();
            assert_eq!(&r[..n], b"PING");
            let big = [0xABu8; 512];
            let _ = s.write_all(&big);
            let _ = s.close();
        });

        let mut c = TlsStream::connect_client(
            c_pipe,
            TlsClientParams {
                trust_anchors_der: &[CA_ED25519],
                client_cert_chain_der: &[],
                client_key_der: None,
                server_name: "vos-peer.local",
                rng_fn: test_rng,
                time_fn: test_time_2026,
                handshake_max_spins: 5000,
            },
        )
        .expect("connect");
        c.write_all(b"PING").unwrap();
        let mut out = [0u8; 600];
        let err = c.read(&mut out);
        assert!(matches!(err, Err(TlsError::Rustls(RustlsError::DecryptError))));
        srv.join().unwrap();
    }

    #[test]
    fn rejects_when_time_source_unavailable() {
        let (c_pipe, s_pipe) = pipe_pair(None);
        let srv = std::thread::spawn(move || {
            let _ = TlsStream::accept_server(
                s_pipe,
                TlsServerParams {
                    cert_chain_der: &[SRV_ED25519],
                    key_der: SRV_ED25519_KEY,
                    client_auth_cas_der: &[],
                    rng_fn: test_rng,
                    time_fn: test_time_2026,
                    handshake_max_spins: 2000,
                },
            );
        });
        let res = TlsStream::connect_client(
            c_pipe,
            TlsClientParams {
                trust_anchors_der: &[CA_ED25519],
                client_cert_chain_der: &[],
                client_key_der: None,
                server_name: "vos-peer.local",
                rng_fn: test_rng,
                time_fn: || None,
                handshake_max_spins: 2000,
            },
        );
        assert!(matches!(res, Err(TlsError::Rustls(RustlsError::FailedToGetCurrentTime))));
        srv.join().unwrap();
    }
}
