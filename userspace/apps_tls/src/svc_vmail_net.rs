#![no_std]
#![no_main]

//! V-Mail Native TLS 1.3 Peer Transport Daemon (`"veltrix.vmail.net"`).
//! - Fail-closed CSPRNG gate: refuses to start if `SYS_GETRANDOM` hardware entropy is absent.
//! - Listens on `0.0.0.0:7525` (`VMAIL_PEER_DEFAULT_PORT`) over `svc_net` TCP+V-SHM + `rustls` TLS 1.3.
//! - Polls `"veltrix.vmail"` outbox queue, connects over authenticated TLS 1.3 (X.509 CA + SAN),
//!   and retries with persistent backoff across network disconnects.
//! - Zero plaintext fallback on TLS handshake/certificate/AEAD failure.
//! - Metadata-only diagnostics: never logs mailbox names, subjects, bodies, passphrases, or keys.

use core::ptr::{addr_of_mut, write_volatile};
use libveltrix::heap::CoalescingHeap;
use libveltrix::net_io::VeltrixTcpStream;
use libveltrix::*;
use libveltrix_tls::{
    vos_tls_rng, vos_tls_time, TlsClientParams, TlsError, TlsServerParams, TlsStream,
    VeltrixTlsTransport,
};

#[global_allocator]
static HEAP: CoalescingHeap<{ 256 * 1024 }> = CoalescingHeap::new();

static CA_ED25519: &[u8] = include_bytes!("../../../crates/tls/testdata/ca_ed25519.der");
static SRV_ED25519: &[u8] = include_bytes!("../../../crates/tls/testdata/srv_ed25519.der");
static SRV_ED25519_KEY: &[u8] = include_bytes!("../../../crates/tls/testdata/srv_ed25519.key.der");

static mut JOB_BUF: [u8; VMAIL_MAX_PEER_JOB_LEN] = [0; VMAIL_MAX_PEER_JOB_LEN];
static mut RX_BUF: [u8; 8 + VMAIL_MAX_ENVELOPE_LEN] = [0; 8 + VMAIL_MAX_ENVELOPE_LEN];

fn wipe_slice(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { write_volatile(b, 0) };
    }
}

fn tls_read_exact<T: libveltrix_tls::TlsTransport>(
    tls: &mut TlsStream<T>,
    out: &mut [u8],
) -> Result<(), TlsError> {
    let mut off = 0usize;
    while off < out.len() {
        let n = tls.read(&mut out[off..])?;
        if n == 0 {
            return Err(TlsError::UnexpectedEof);
        }
        off += n;
    }
    Ok(())
}

fn tls_err_i64(e: &TlsError) -> i64 {
    match e {
        TlsError::EmptyTrustStore => -1,
        TlsError::InvalidServerName => -2,
        TlsError::InvalidConfig(_) => -3,
        TlsError::HandshakeTimeout => -6,
        TlsError::ReadTimeout => -7,
        TlsError::UnexpectedEof => -31,
        TlsError::Closed => -9,
        TlsError::Transport(c) => *c,
        TlsError::Rustls(_) => -30,
    }
}

fn is_tls_security_failure(e: &TlsError) -> bool {
    matches!(
        e,
        TlsError::Rustls(_)
            | TlsError::EmptyTrustStore
            | TlsError::InvalidServerName
            | TlsError::InvalidConfig(_)
    )
}

fn listen_peer(net_ep: u32) -> Result<u64, i64> {
    let h = net_sock_create(net_ep, NET_PROTO_TCP)?;
    if let Err(e) = net_sock_bind(net_ep, h, [0, 0, 0, 0], VMAIL_PEER_DEFAULT_PORT) {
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

fn serve_inbound(vmail_ep: u32, stream: VeltrixTcpStream, rx_ok: &mut u32, tls_rejects: &mut u32) {
    let mut tls = match TlsStream::accept_server(
        VeltrixTlsTransport(stream),
        TlsServerParams {
            cert_chain_der: &[SRV_ED25519],
            key_der: SRV_ED25519_KEY,
            client_auth_cas_der: &[],
            rng_fn: vos_tls_rng,
            time_fn: vos_tls_time,
            handshake_max_spins: 500,
        },
    ) {
        Ok(s) => s,
        Err(e) => {
            *tls_rejects = tls_rejects.saturating_add(1);
            let ec = tls_err_i64(&e);
            let _ = vmail_peer_tls_reject(vmail_ep, true, ec);
            print("[svc:vmail-net] TLS_REJECT inbound hs err=");
            print_i64(ec);
            print("\n");
            return;
        }
    };

    let mut hdr = [0u8; 8];
    if let Err(e) = tls_read_exact(&mut tls, &mut hdr) {
        *tls_rejects = tls_rejects.saturating_add(1);
        let _ = vmail_peer_tls_reject(vmail_ep, true, tls_err_i64(&e));
        let _ = tls.close();
        return;
    }
    if &hdr[0..4] != b"VMTP" {
        let _ = tls.write_all(b"VMER\xea\xff\xff\xff");
        let _ = tls.close();
        return;
    }
    let elen = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
    if elen < VmailEnvelopeHeader::SIZE || elen > VMAIL_MAX_ENVELOPE_LEN {
        let _ = tls.write_all(b"VMER\xea\xff\xff\xff");
        let _ = tls.close();
        return;
    }
    let rx = unsafe { &mut *addr_of_mut!(RX_BUF) };
    if let Err(e) = tls_read_exact(&mut tls, &mut rx[..elen]) {
        wipe_slice(&mut rx[..elen]);
        *tls_rejects = tls_rejects.saturating_add(1);
        let _ = vmail_peer_tls_reject(vmail_ep, true, tls_err_i64(&e));
        let _ = tls.close();
        return;
    }

    let bytes_rx = (8 + elen) as u32;
    let res = vmail_peer_deliver_inbound(vmail_ep, &rx[..elen], bytes_rx);
    wipe_slice(&mut rx[..elen]);
    match res {
        Ok(msg_id) => {
            let mut rep = [0u8; 8];
            rep[0..4].copy_from_slice(b"VMOK");
            rep[4..8].copy_from_slice(&msg_id.to_le_bytes());
            if tls.write_all(&rep).is_ok() {
                *rx_ok = rx_ok.saturating_add(1);
                print("[svc:vmail-net] RX_TLS ok id=");
                print_u64(msg_id as u64);
                print(" bytes=");
                print_u64(bytes_rx as u64);
                print("\n");
            }
        }
        Err(e) => {
            let mut rep = [0u8; 8];
            rep[0..4].copy_from_slice(b"VMER");
            rep[4..8].copy_from_slice(&(e as i32).to_le_bytes());
            let _ = tls.write_all(&rep);
            print("[svc:vmail-net] RX_TLS deny err=");
            print_i64(e);
            print("\n");
        }
    }
    let _ = tls.close();
}

fn send_outbound_once(
    net_ep: u32,
    vmail_ep: u32,
    tx_ok: &mut u32,
    tls_rejects: &mut u32,
) -> bool {
    let jbuf = unsafe { &mut *addr_of_mut!(JOB_BUF) };
    let (hdr, elen) = match vmail_peer_queue_pull(vmail_ep, jbuf) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let sni_len = (hdr.sni_len as usize).min(VMAIL_MAX_SNI_LEN);
    let sni = core::str::from_utf8(&hdr.sni[..sni_len]).unwrap_or("");
    let job_id = hdr.job_id;
    let env_total = elen.min(VMAIL_MAX_ENVELOPE_LEN);

    let tcp = match VeltrixTcpStream::connect(net_ep, hdr.peer_ip, hdr.peer_port, 1800) {
        Ok(s) => s,
        Err(e) => {
            wipe_slice(&mut jbuf[..VmailPeerJobHeader::SIZE + env_total]);
            let _ = vmail_peer_queue_nack(vmail_ep, job_id, e, false);
            return true;
        }
    };

    let mut tls = match TlsStream::connect_client(
        VeltrixTlsTransport(tcp),
        TlsClientParams {
            trust_anchors_der: &[CA_ED25519],
            client_cert_chain_der: &[],
            client_key_der: None,
            server_name: sni,
            rng_fn: vos_tls_rng,
            time_fn: vos_tls_time,
            handshake_max_spins: 600,
        },
    ) {
        Ok(s) => s,
        Err(e) => {
            wipe_slice(&mut jbuf[..VmailPeerJobHeader::SIZE + env_total]);
            let sec = is_tls_security_failure(&e);
            if sec {
                *tls_rejects = tls_rejects.saturating_add(1);
                print("[svc:vmail-net] TLS_REJECT outbound job=");
                print_u64(job_id as u64);
                print(" err=");
                print_i64(tls_err_i64(&e));
                print("\n");
            }
            let _ = vmail_peer_queue_nack(vmail_ep, job_id, tls_err_i64(&e), sec);
            return true;
        }
    };

    let mut frame_hdr = [0u8; 8];
    frame_hdr[0..4].copy_from_slice(b"VMTP");
    frame_hdr[4..8].copy_from_slice(&(env_total as u32).to_le_bytes());

    // Capture digest + parties + envelope ids before any wipe (durable persist ack).
    let env_slice = &jbuf[VmailPeerJobHeader::SIZE..VmailPeerJobHeader::SIZE + env_total];
    let content_digest = vmail_crypto::sha256(env_slice);
    let mut sender = [0u8; VMAIL_MAX_ID_LEN];
    let mut recipient = [0u8; VMAIL_MAX_ID_LEN];
    let mut envelope_msg_id: u32 = 0;
    let mut envelope_nonce = [0u8; 16];
    if env_total >= VmailEnvelopeHeader::SIZE {
        let mut ehdr = VmailEnvelopeHeader::empty();
        unsafe {
            core::ptr::copy_nonoverlapping(
                env_slice.as_ptr(),
                (&mut ehdr as *mut VmailEnvelopeHeader) as *mut u8,
                VmailEnvelopeHeader::SIZE,
            );
        }
        sender = ehdr.sender;
        recipient = ehdr.recipient;
        envelope_msg_id = ehdr.msg_id;
        envelope_nonce = ehdr.nonce;
    }

    let send_res = tls.write_all(&frame_hdr).and_then(|_| {
        tls.write_all(&jbuf[VmailPeerJobHeader::SIZE..VmailPeerJobHeader::SIZE + env_total])
    });
    wipe_slice(&mut jbuf[..VmailPeerJobHeader::SIZE + env_total]);
    if let Err(e) = send_res {
        let sec = is_tls_security_failure(&e);
        if sec {
            *tls_rejects = tls_rejects.saturating_add(1);
        }
        let _ = tls.close();
        let _ = vmail_peer_queue_nack(vmail_ep, job_id, tls_err_i64(&e), sec);
        return true;
    }

    let mut rep = [0u8; 8];
    if let Err(e) = tls_read_exact(&mut tls, &mut rep) {
        let sec = is_tls_security_failure(&e);
        if sec {
            *tls_rejects = tls_rejects.saturating_add(1);
        }
        let _ = tls.close();
        let _ = vmail_peer_queue_nack(vmail_ep, job_id, tls_err_i64(&e), sec);
        return true;
    }
    let _ = tls.close();

    if &rep[0..4] == b"VMOK" {
        let remote_id = u32::from_le_bytes([rep[4], rep[5], rep[6], rep[7]]);
        let bytes_tx = (8 + env_total) as u32;
        // VMOK ≠ media durable. PEER_QUEUE_ACK → REMOTE_ACCEPTED only.
        // Seal MAC via svc_vmail node secret (never content_digest). Grade ≤ claimable (D3).
        let _ = vmail_peer_queue_ack(vmail_ep, job_id, remote_id, bytes_tx);
        let mut dack = VmailDurableAck::empty();
        dack.proto_ver = VMAIL_DELIVERY_PROTO_V2;
        dack.job_id = job_id;
        dack.remote_msg_id = remote_id;
        dack.content_digest = content_digest;
        dack.sender = sender;
        dack.recipient = recipient;
        dack.durability_grade = VMAIL_NATIVE_CLAIMABLE_DURABILITY;
        dack.persist_tx_id = vmail_crypto::vmail_persist_tx_id(
            VMAIL_DELIVERY_PROTO_V2,
            remote_id,
            envelope_msg_id,
            &envelope_nonce,
            &content_digest,
            id_slice(&sender),
            id_slice(&recipient),
            0, // domain_id: FOEDUS when bound; 0 = local mailbox scope
        );
        let seal_rc = vmail_peer_seal_receipt(vmail_ep, &mut dack);
        if seal_rc != E_OK {
            print("[svc:vmail-net] TX_TLS seal-fail job=");
            print_u64(job_id as u64);
            print(" rc=");
            print_i64(seal_rc);
            print("\n");
            return true;
        }
        let prc = vmail_peer_persist_ack(vmail_ep, &dack);
        if prc == E_OK {
            *tx_ok = tx_ok.saturating_add(1);
            print("[svc:vmail-net] TX_TLS persist job=");
            print_u64(job_id as u64);
            print(" rid=");
            print_u64(remote_id as u64);
            print("\n");
        } else if prc == VMAIL_RC_REMOTE_SYNCED {
            *tx_ok = tx_ok.saturating_add(1);
            print("[svc:vmail-net] TX_TLS synced job=");
            print_u64(job_id as u64);
            print(" rid=");
            print_u64(remote_id as u64);
            print("\n");
        } else {
            print("[svc:vmail-net] TX_TLS accept-no-persist job=");
            print_u64(job_id as u64);
            print(" rc=");
            print_i64(prc);
            print("\n");
        }
    } else if &rep[0..4] == b"VMER" {
        let err = i32::from_le_bytes([rep[4], rep[5], rep[6], rep[7]]) as i64;
        let _ = vmail_peer_queue_nack(vmail_ep, job_id, err, false);
    } else {
        *tls_rejects = tls_rejects.saturating_add(1);
        let _ = vmail_peer_queue_nack(vmail_ep, job_id, E_IO, true);
    }
    true
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let mut rinfo = RngInfo::empty();
    let _ = rng_info(&mut rinfo);
    if rinfo.seeded == 0 {
        print("[svc:vmail-net] FAIL_CLOSED no trusted CSPRNG\n");
        exit(0);
    }

    let Some(net_ep) = wait_for_service("veltrix.net", 4000) else {
        print("[svc:vmail-net] offline: veltrix.net unavailable\n");
        exit(1);
    };
    let Some(vmail_ep) = wait_for_service("veltrix.vmail", 4000) else {
        print("[svc:vmail-net] offline: veltrix.vmail unavailable\n");
        exit(1);
    };

    let ep = ep_create();
    if ep < 0 || svc_register("veltrix.vmail.net", ep as u32) != E_OK {
        print("[svc:vmail-net] FAIL register veltrix.vmail.net\n");
        exit(2);
    }
    let ep_cap = ep as u32;

    // Lazy bind: keep 0 idle TCP sockets when no mailbox/outbox exists yet (clean baseline for
    // net_nstats=0 tests), and bind 0.0.0.0:7525 as soon as a mailbox or outbox job exists.
    let mut lh: Option<u64> = None;
    if let Ok(st) = vmail_status(vmail_ep) {
        if st.box_count > 0 {
            match listen_peer(net_ep) {
                Ok(h) => lh = Some(h),
                Err(e) => {
                    print("[svc:vmail-net] FAIL_CLOSED listen 7525 err=");
                    print_i64(e);
                    print("\n");
                    exit(0);
                }
            }
        }
    }

    print("[svc:vmail-net] online tls13=1 port=7525\n");

    let mut tx_ok = 0u32;
    let mut rx_ok = 0u32;
    let mut tls_rejects = 0u32;
    let mut next_pump_ms = 0u64;
    let mut next_state_ms = 0u64;

    loop {
        // 1) Serve non-blocking IPC control/status requests
        for _ in 0..4 {
            let mut req = IpcMsg::empty();
            let rcap = ipc_try_recv(ep_cap, &mut req);
            if rcap <= 0 {
                break;
            }
            if req.cap != CAP_NONE {
                let _ = cap_close(req.cap);
            }
            let mut rep = IpcMsg::empty();
            match req.tag {
                VMAIL_NET_OP_STATUS => {
                    let (live, peak, _, _) = HEAP.stats();
                    let st = VmailNetDaemonStatus {
                        tls_ready: 1,
                        listen_port: VMAIL_PEER_DEFAULT_PORT as u32,
                        tx_ok,
                        rx_ok,
                        tls_rejects,
                        heap_live: live as u32,
                        heap_peak: peak as u32,
                    };
                    rep.tag = 0;
                    rep.len = VmailNetDaemonStatus::SIZE as u32;
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            (&st as *const VmailNetDaemonStatus) as *const u8,
                            rep.data.as_mut_ptr(),
                            VmailNetDaemonStatus::SIZE,
                        );
                    }
                }
                VMAIL_NET_OP_FLUSH => {
                    next_pump_ms = 0;
                    next_state_ms = 0;
                    rep.tag = 0;
                }
                _ => {
                    rep.tag = E_NOSYS as u64;
                }
            }
            let _ = ipc_reply(rcap as u32, &rep);
        }

        let now = uptime_ms();
        let mut pending = 0u32;
        if lh.is_none() || now >= next_state_ms {
            next_state_ms = now.saturating_add(250);
            let boxes = vmail_status(vmail_ep).map(|s| s.box_count).unwrap_or(0);
            pending = vmail_peer_outbox_stat(vmail_ep).map(|s| s.pending).unwrap_or(0);
            if lh.is_none() && (boxes > 0 || pending > 0) {
                if let Ok(h) = listen_peer(net_ep) {
                    lh = Some(h);
                    print("[svc:vmail-net] listening tls13=1 port=7525\n");
                }
            }
        } else if now >= next_pump_ms {
            pending = vmail_peer_outbox_stat(vmail_ep).map(|s| s.pending).unwrap_or(0);
        }

        // 2) Accept inbound TLS 1.3 peer delivery (short poll so IPC & outbox stay responsive)
        if let Some(listen_h) = lh {
            if let Ok((stream, _ip, _port)) = VeltrixTcpStream::accept(net_ep, listen_h, 35) {
                serve_inbound(vmail_ep, stream, &mut rx_ok, &mut tls_rejects);
            }
        } else {
            sleep_ms(35);
        }

        // 3) Drain ready persistent outbox jobs over authenticated TLS 1.3 (zero SHM when idle)
        if uptime_ms() >= next_pump_ms {
            if pending > 0 {
                if !send_outbound_once(net_ep, vmail_ep, &mut tx_ok, &mut tls_rejects) {
                    next_pump_ms = uptime_ms().saturating_add(80);
                }
            } else {
                next_pump_ms = uptime_ms().saturating_add(80);
            }
        }
    }
}
