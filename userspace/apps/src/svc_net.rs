#![no_std]
#![no_main]

//! Awakening 0.1.0 — Isolated EL0 Userspace TCP/IP Network Service ("veltrix.net").
//! Implements Ethernet II, ARP (with cache), IPv4, ICMP Echo (ping), UDP, and TCP/HTTP client
//! directly over capability-gated VirtIO-Net (`SYS_NET_INFO` / `SYS_NET_TX` / `SYS_NET_RX`).

use libveltrix::*;

const ETH_TYPE_ARP: u16 = 0x0806;
const ETH_TYPE_IPV4: u16 = 0x0800;
const IP_PROTO_ICMP: u8 = 1;
const IP_PROTO_TCP: u8 = 6;
const IP_PROTO_UDP: u8 = 17;

#[derive(Clone, Copy)]
struct ArpEntry {
    valid: bool,
    ip: [u8; 4],
    mac: [u8; 6],
}

impl ArpEntry {
    const fn empty() -> Self {
        Self {
            valid: false,
            ip: [0; 4],
            mac: [0; 6],
        }
    }
}

const UDP_SOCKS: usize = 4;
const UDP_QUEUE: usize = 4;
const UDP_QPAYLOAD: usize = 42;

#[derive(Clone, Copy)]
struct UdpDgram {
    src_ip: [u8; 4],
    src_port: u16,
    len: u8,
    data: [u8; UDP_QPAYLOAD],
}

#[derive(Clone, Copy)]
struct UdpSock {
    used: bool,
    owner: u32,
    port: u16,
    head: u8,
    count: u8,
    q: [UdpDgram; UDP_QUEUE],
}

impl UdpSock {
    const fn empty() -> Self {
        Self {
            used: false,
            owner: 0,
            port: 0,
            head: 0,
            count: 0,
            q: [UdpDgram { src_ip: [0; 4], src_port: 0, len: 0, data: [0; UDP_QPAYLOAD] }; UDP_QUEUE],
        }
    }
}

struct NetStack {
    net_cap: u32,
    mac: [u8; 6],
    ip: [u8; 4],
    gw: [u8; 4],
    mask: [u8; 4],
    arp: [ArpEntry; 8],
    ip_id: u16,
    ephemeral_port: u16,
    pings_ok: u32,
    tcp_ok: u32,
    udp_ok: u32,
    socks: [UdpSock; UDP_SOCKS],
    dgram_rx: u32,
    dgram_tx: u32,
    dgram_drop: u32,
}

impl NetStack {
    fn new(net_cap: u32, mac: [u8; 6]) -> Self {
        Self {
            net_cap,
            mac,
            ip: [10, 0, 2, 15],
            gw: [10, 0, 2, 2],
            mask: [255, 255, 255, 0],
            arp: [ArpEntry::empty(); 8],
            ip_id: 1,
            ephemeral_port: 49152,
            pings_ok: 0,
            tcp_ok: 0,
            udp_ok: 0,
            socks: [UdpSock::empty(); UDP_SOCKS],
            dgram_rx: 0,
            dgram_tx: 0,
            dgram_drop: 0,
        }
    }

    // ---------------- UDP datagram sockets ----------------

    fn sock_bind(&mut self, owner: u32, port: u16) -> Result<u8, i64> {
        if port == 0 {
            return Err(E_INVAL);
        }
        for s in &self.socks {
            if s.used && s.port == port {
                return Err(E_BUSY);
            }
        }
        for (i, s) in self.socks.iter_mut().enumerate() {
            if !s.used {
                *s = UdpSock::empty();
                s.used = true;
                s.owner = owner;
                s.port = port;
                return Ok(i as u8);
            }
        }
        Err(E_NOMEM)
    }

    fn sock_owned(&mut self, owner: u32, id: u8) -> Option<&mut UdpSock> {
        let s = self.socks.get_mut(id as usize)?;
        if s.used && s.owner == owner {
            Some(s)
        } else {
            None
        }
    }

    /// Deliver a datagram into the socket bound to `dport` (drops if none bound / queue full).
    fn deliver_udp(&mut self, src_ip: [u8; 4], src_port: u16, dport: u16, payload: &[u8]) -> bool {
        for s in &mut self.socks {
            if s.used && s.port == dport {
                if (s.count as usize) >= UDP_QUEUE {
                    self.dgram_drop += 1;
                    return false;
                }
                let slot = ((s.head as usize) + (s.count as usize)) % UDP_QUEUE;
                let n = payload.len().min(UDP_QPAYLOAD);
                s.q[slot].src_ip = src_ip;
                s.q[slot].src_port = src_port;
                s.q[slot].len = n as u8;
                s.q[slot].data[..n].copy_from_slice(&payload[..n]);
                s.count += 1;
                self.dgram_rx += 1;
                return true;
            }
        }
        self.dgram_drop += 1;
        false
    }

    fn is_local_dst(&self, ip: [u8; 4]) -> bool {
        ip[0] == 127 || ip == self.ip
    }

    /// Send a datagram from bound socket `id`. Loopback (127/8 or our own IP) never touches the NIC.
    fn sock_sendto(&mut self, id: u8, dst_ip: [u8; 4], dst_port: u16, payload: &[u8]) -> bool {
        let src_port = match self.socks.get(id as usize) {
            Some(s) if s.used => s.port,
            _ => return false,
        };
        if payload.len() > NET_UDP_MAX_PAYLOAD {
            return false;
        }
        if self.is_local_dst(dst_ip) {
            let src = if dst_ip[0] == 127 { [127, 0, 0, 1] } else { self.ip };
            self.dgram_tx += 1;
            return self.deliver_udp(src, src_port, dst_port, payload);
        }
        let Some(dst_mac) = self.resolve_mac(dst_ip) else {
            return false;
        };
        let ulen = 8 + payload.len();
        let mut udp = [0u8; 64];
        udp[0..2].copy_from_slice(&src_port.to_be_bytes());
        udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
        udp[4..6].copy_from_slice(&(ulen as u16).to_be_bytes());
        udp[8..ulen].copy_from_slice(payload);
        let csum = transport_checksum(self.ip, dst_ip, IP_PROTO_UDP, &udp[..ulen]);
        udp[6..8].copy_from_slice(&csum.to_be_bytes());
        let ok = self.send_ipv4(dst_mac, dst_ip, IP_PROTO_UDP, &udp[..ulen]);
        if ok {
            self.dgram_tx += 1;
        }
        ok
    }

    /// Wait up to `timeout_ms` for a datagram on socket `id`, pumping the NIC meanwhile
    /// (answers ARP requests for our IP, answers ICMP echo, demuxes UDP to every bound socket).
    fn sock_recv(&mut self, owner: u32, id: u8, timeout_ms: u64, out: &mut [u8; 48]) -> Option<usize> {
        let deadline = uptime_ms() + timeout_ms;
        let mut rxbuf = [0u8; 1518];
        loop {
            if let Some(s) = self.sock_owned(owner, id) {
                if s.count > 0 {
                    let d = s.q[s.head as usize];
                    s.head = ((s.head as usize + 1) % UDP_QUEUE) as u8;
                    s.count -= 1;
                    out[0..4].copy_from_slice(&d.src_ip);
                    out[4..6].copy_from_slice(&d.src_port.to_be_bytes());
                    let n = d.len as usize;
                    out[6..6 + n].copy_from_slice(&d.data[..n]);
                    return Some(6 + n);
                }
            } else {
                return None;
            }
            if uptime_ms() >= deadline {
                return None;
            }
            let n = net_rx(self.net_cap, &mut rxbuf);
            if n < 14 {
                sleep_ms(2);
                continue;
            }
            self.handle_frame(&rxbuf[..n as usize]);
        }
    }

    /// Generic inbound frame handler used by the datagram pump.
    fn handle_frame(&mut self, f: &[u8]) {
        if f.len() < 14 {
            return;
        }
        let etype = u16::from_be_bytes([f[12], f[13]]);
        if etype == ETH_TYPE_ARP {
            self.handle_arp(f);
            return;
        }
        if etype != ETH_TYPE_IPV4 || f.len() < 14 + 20 {
            return;
        }
        let ihl = ((f[14] & 0x0f) as usize) * 4;
        if ihl < 20 || f.len() < 14 + ihl + 8 {
            return;
        }
        let tot = u16::from_be_bytes([f[16], f[17]]) as usize;
        let end = (14 + tot).min(f.len());
        let mut dst = [0u8; 4];
        let mut src = [0u8; 4];
        dst.copy_from_slice(&f[30..34]);
        src.copy_from_slice(&f[26..30]);
        if dst != self.ip {
            return;
        }
        let off = 14 + ihl;
        match f[23] {
            IP_PROTO_UDP => {
                if end < off + 8 {
                    return;
                }
                let sport = u16::from_be_bytes([f[off], f[off + 1]]);
                let dport = u16::from_be_bytes([f[off + 2], f[off + 3]]);
                let ulen = u16::from_be_bytes([f[off + 4], f[off + 5]]) as usize;
                if ulen < 8 || off + ulen > end {
                    return;
                }
                self.deliver_udp(src, sport, dport, &f[off + 8..off + ulen]);
            }
            IP_PROTO_ICMP => {
                // Answer echo requests so peers can ping us while we are pumping.
                if end >= off + 8 && f[off] == 8 {
                    let mut smac = [0u8; 6];
                    smac.copy_from_slice(&f[6..12]);
                    let mut icmp = [0u8; 64];
                    let n = (end - off).min(64);
                    icmp[..n].copy_from_slice(&f[off..off + n]);
                    icmp[0] = 0;
                    icmp[2] = 0;
                    icmp[3] = 0;
                    let c = internet_checksum(&icmp[..n]);
                    icmp[2..4].copy_from_slice(&c.to_be_bytes());
                    let _ = self.send_ipv4(smac, src, IP_PROTO_ICMP, &icmp[..n]);
                }
            }
            _ => {}
        }
    }

    fn next_hop(&self, dst: [u8; 4]) -> [u8; 4] {
        for i in 0..4 {
            if (dst[i] & self.mask[i]) != (self.ip[i] & self.mask[i]) {
                return self.gw;
            }
        }
        dst
    }

    fn arp_lookup(&self, ip: [u8; 4]) -> Option<[u8; 6]> {
        for e in &self.arp {
            if e.valid && e.ip == ip {
                return Some(e.mac);
            }
        }
        None
    }

    fn arp_insert(&mut self, ip: [u8; 4], mac: [u8; 6]) {
        for e in &mut self.arp {
            if e.valid && e.ip == ip {
                e.mac = mac;
                return;
            }
        }
        for e in &mut self.arp {
            if !e.valid {
                *e = ArpEntry {
                    valid: true,
                    ip,
                    mac,
                };
                return;
            }
        }
        self.arp[0] = ArpEntry {
            valid: true,
            ip,
            mac,
        };
    }

    fn send_arp_request(&self, target_ip: [u8; 4]) {
        let mut frame = [0u8; 42];
        frame[0..6].copy_from_slice(&[0xff; 6]);
        frame[6..12].copy_from_slice(&self.mac);
        frame[12..14].copy_from_slice(&ETH_TYPE_ARP.to_be_bytes());
        // ARP header: HTYPE=1 (Ethernet), PTYPE=0x0800 (IPv4), HLEN=6, PLEN=4, OPER=1 (request)
        frame[14..16].copy_from_slice(&1u16.to_be_bytes());
        frame[16..18].copy_from_slice(&ETH_TYPE_IPV4.to_be_bytes());
        frame[18] = 6;
        frame[19] = 4;
        frame[20..22].copy_from_slice(&1u16.to_be_bytes());
        frame[22..28].copy_from_slice(&self.mac);
        frame[28..32].copy_from_slice(&self.ip);
        frame[32..38].copy_from_slice(&[0; 6]);
        frame[38..42].copy_from_slice(&target_ip);
        let _ = net_tx(self.net_cap, &frame);
    }

    fn send_arp_reply(&self, dst_mac: [u8; 6], dst_ip: [u8; 4]) {
        let mut frame = [0u8; 42];
        frame[0..6].copy_from_slice(&dst_mac);
        frame[6..12].copy_from_slice(&self.mac);
        frame[12..14].copy_from_slice(&ETH_TYPE_ARP.to_be_bytes());
        frame[14..16].copy_from_slice(&1u16.to_be_bytes());
        frame[16..18].copy_from_slice(&ETH_TYPE_IPV4.to_be_bytes());
        frame[18] = 6;
        frame[19] = 4;
        frame[20..22].copy_from_slice(&2u16.to_be_bytes()); // reply
        frame[22..28].copy_from_slice(&self.mac);
        frame[28..32].copy_from_slice(&self.ip);
        frame[32..38].copy_from_slice(&dst_mac);
        frame[38..42].copy_from_slice(&dst_ip);
        let _ = net_tx(self.net_cap, &frame);
    }

    fn handle_arp(&mut self, frame: &[u8]) {
        if frame.len() < 42 {
            return;
        }
        let oper = u16::from_be_bytes([frame[20], frame[21]]);
        let mut smac = [0u8; 6];
        let mut sip = [0u8; 4];
        let mut tip = [0u8; 4];
        smac.copy_from_slice(&frame[22..28]);
        sip.copy_from_slice(&frame[28..32]);
        tip.copy_from_slice(&frame[38..42]);
        self.arp_insert(sip, smac);
        if oper == 1 && tip == self.ip {
            self.send_arp_reply(smac, sip);
        }
    }

    fn resolve_mac(&mut self, dst_ip: [u8; 4]) -> Option<[u8; 6]> {
        let hop = self.next_hop(dst_ip);
        if let Some(m) = self.arp_lookup(hop) {
            return Some(m);
        }
        let mut rxbuf = [0u8; 1518];
        for _attempt in 0..3 {
            self.send_arp_request(hop);
            let deadline = uptime_ms() + 400;
            while uptime_ms() < deadline {
                let n = net_rx(self.net_cap, &mut rxbuf);
                if n >= 14 {
                    let etype = u16::from_be_bytes([rxbuf[12], rxbuf[13]]);
                    if etype == ETH_TYPE_ARP {
                        self.handle_arp(&rxbuf[..n as usize]);
                        if let Some(m) = self.arp_lookup(hop) {
                            return Some(m);
                        }
                    }
                } else {
                    sleep_ms(5);
                }
            }
        }
        None
    }

    fn send_ipv4(&mut self, dst_mac: [u8; 6], dst_ip: [u8; 4], proto: u8, payload: &[u8]) -> bool {
        let total = 14 + 20 + payload.len();
        if total > 1514 {
            return false;
        }
        let mut frame = [0u8; 1514];
        frame[0..6].copy_from_slice(&dst_mac);
        frame[6..12].copy_from_slice(&self.mac);
        frame[12..14].copy_from_slice(&ETH_TYPE_IPV4.to_be_bytes());

        let ip_len = (20 + payload.len()) as u16;
        let id = self.ip_id;
        self.ip_id = self.ip_id.wrapping_add(1);
        frame[14] = 0x45; // IPv4, IHL=5
        frame[15] = 0;
        frame[16..18].copy_from_slice(&ip_len.to_be_bytes());
        frame[18..20].copy_from_slice(&id.to_be_bytes());
        frame[20..22].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
        frame[22] = 64; // TTL
        frame[23] = proto;
        frame[24..26].copy_from_slice(&[0, 0]);
        frame[26..30].copy_from_slice(&self.ip);
        frame[30..34].copy_from_slice(&dst_ip);
        let csum = internet_checksum(&frame[14..34]);
        frame[24..26].copy_from_slice(&csum.to_be_bytes());
        frame[34..34 + payload.len()].copy_from_slice(payload);

        net_tx(self.net_cap, &frame[..total]) > 0
    }

    fn do_ping(&mut self, dst_ip: [u8; 4], seq: u16) -> Option<u64> {
        let dst_mac = self.resolve_mac(dst_ip)?;
        let mut icmp = [0u8; 24];
        icmp[0] = 8; // Echo Request
        icmp[1] = 0;
        icmp[4..6].copy_from_slice(&0x5654u16.to_be_bytes()); // ID "VT"
        icmp[6..8].copy_from_slice(&seq.to_be_bytes());
        icmp[8..24].copy_from_slice(b"VELTRIX_PING_010");
        let csum = internet_checksum(&icmp);
        icmp[2..4].copy_from_slice(&csum.to_be_bytes());

        let t0 = uptime_ms();
        if !self.send_ipv4(dst_mac, dst_ip, IP_PROTO_ICMP, &icmp) {
            return None;
        }

        let mut rxbuf = [0u8; 1518];
        let deadline = t0 + 1500;
        while uptime_ms() < deadline {
            let n = net_rx(self.net_cap, &mut rxbuf);
            if n < 14 {
                sleep_ms(5);
                continue;
            }
            let flen = n as usize;
            let etype = u16::from_be_bytes([rxbuf[12], rxbuf[13]]);
            if etype == ETH_TYPE_ARP {
                self.handle_arp(&rxbuf[..flen]);
                continue;
            }
            if etype == ETH_TYPE_IPV4 && flen >= 14 + 20 + 8 {
                let ihl = ((rxbuf[14] & 0x0f) as usize) * 4;
                if rxbuf[23] == IP_PROTO_ICMP && flen >= 14 + ihl + 8 {
                    let ip_off = 14 + ihl;
                    let r_type = rxbuf[ip_off];
                    let r_id = u16::from_be_bytes([rxbuf[ip_off + 4], rxbuf[ip_off + 5]]);
                    let r_seq = u16::from_be_bytes([rxbuf[ip_off + 6], rxbuf[ip_off + 7]]);
                    if r_type == 0 && r_id == 0x5654 && r_seq == seq {
                        self.pings_ok += 1;
                        return Some(uptime_ms().saturating_sub(t0));
                    }
                }
            }
        }
        None
    }

    fn do_udp_exchange(
        &mut self,
        dst_ip: [u8; 4],
        dst_port: u16,
        payload: &[u8],
        out: &mut [u8],
    ) -> Option<usize> {
        let dst_mac = self.resolve_mac(dst_ip)?;
        let src_port = self.ephemeral_port;
        self.ephemeral_port = self.ephemeral_port.wrapping_add(1).max(49152);

        let ulen = (8 + payload.len()) as u16;
        let mut udp = [0u8; 128];
        if (ulen as usize) > udp.len() {
            return None;
        }
        udp[0..2].copy_from_slice(&src_port.to_be_bytes());
        udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
        udp[4..6].copy_from_slice(&ulen.to_be_bytes());
        udp[6..8].copy_from_slice(&[0, 0]);
        udp[8..8 + payload.len()].copy_from_slice(payload);
        let csum = transport_checksum(self.ip, dst_ip, IP_PROTO_UDP, &udp[..ulen as usize]);
        udp[6..8].copy_from_slice(&csum.to_be_bytes());

        if !self.send_ipv4(dst_mac, dst_ip, IP_PROTO_UDP, &udp[..ulen as usize]) {
            return None;
        }

        let mut rxbuf = [0u8; 1518];
        let deadline = uptime_ms() + 1500;
        while uptime_ms() < deadline {
            let n = net_rx(self.net_cap, &mut rxbuf);
            if n < 14 {
                sleep_ms(5);
                continue;
            }
            let flen = n as usize;
            let etype = u16::from_be_bytes([rxbuf[12], rxbuf[13]]);
            if etype == ETH_TYPE_ARP {
                self.handle_arp(&rxbuf[..flen]);
                continue;
            }
            if etype == ETH_TYPE_IPV4 && flen >= 14 + 20 + 8 {
                let ihl = ((rxbuf[14] & 0x0f) as usize) * 4;
                if rxbuf[23] == IP_PROTO_UDP && flen >= 14 + ihl + 8 {
                    let uoff = 14 + ihl;
                    let r_dport = u16::from_be_bytes([rxbuf[uoff + 2], rxbuf[uoff + 3]]);
                    let r_len = u16::from_be_bytes([rxbuf[uoff + 4], rxbuf[uoff + 5]]) as usize;
                    if r_dport == src_port && r_len >= 8 && uoff + r_len <= flen {
                        let plen = (r_len - 8).min(out.len());
                        out[..plen].copy_from_slice(&rxbuf[uoff + 8..uoff + 8 + plen]);
                        self.udp_ok += 1;
                        return Some(plen);
                    }
                }
            }
        }
        None
    }

    fn send_tcp_seg(
        &mut self,
        dst_mac: [u8; 6],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        data: &[u8],
    ) -> bool {
        let tlen = 20 + data.len();
        if tlen > 1460 {
            return false;
        }
        let mut seg = [0u8; 1460];
        seg[0..2].copy_from_slice(&src_port.to_be_bytes());
        seg[2..4].copy_from_slice(&dst_port.to_be_bytes());
        seg[4..8].copy_from_slice(&seq.to_be_bytes());
        seg[8..12].copy_from_slice(&ack.to_be_bytes());
        seg[12] = 0x50; // data offset = 5 words (20 bytes)
        seg[13] = flags;
        seg[14..16].copy_from_slice(&8192u16.to_be_bytes()); // window
        seg[16..18].copy_from_slice(&[0, 0]);
        seg[18..20].copy_from_slice(&[0, 0]);
        seg[20..20 + data.len()].copy_from_slice(data);
        let csum = transport_checksum(self.ip, dst_ip, IP_PROTO_TCP, &seg[..tlen]);
        seg[16..18].copy_from_slice(&csum.to_be_bytes());
        self.send_ipv4(dst_mac, dst_ip, IP_PROTO_TCP, &seg[..tlen])
    }

    /// Real TCP 3-way handshake + HTTP/1.0 GET + clean FIN close.
    fn do_tcp_http_get(
        &mut self,
        dst_ip: [u8; 4],
        dst_port: u16,
        path: &[u8],
        out: &mut [u8],
    ) -> Option<usize> {
        let dst_mac = self.resolve_mac(dst_ip)?;
        let src_port = self.ephemeral_port;
        self.ephemeral_port = self.ephemeral_port.wrapping_add(1).max(49152);
        let mut my_seq: u32 = 0x1020_3040 ^ (uptime_ms() as u32);
        let mut peer_seq: u32 = 0;

        // 1. Send SYN
        const FIN: u8 = 0x01;
        const SYN: u8 = 0x02;
        const RST: u8 = 0x04;
        const PSH: u8 = 0x08;
        const ACK: u8 = 0x10;

        if !self.send_tcp_seg(dst_mac, dst_ip, src_port, dst_port, my_seq, 0, SYN, &[]) {
            return None;
        }
        my_seq = my_seq.wrapping_add(1);

        let mut rxbuf = [0u8; 1518];
        let mut established = false;
        let deadline = uptime_ms() + 2000;
        while uptime_ms() < deadline {
            let n = net_rx(self.net_cap, &mut rxbuf);
            if n < 14 {
                sleep_ms(5);
                continue;
            }
            let flen = n as usize;
            let etype = u16::from_be_bytes([rxbuf[12], rxbuf[13]]);
            if etype == ETH_TYPE_ARP {
                self.handle_arp(&rxbuf[..flen]);
                continue;
            }
            if etype == ETH_TYPE_IPV4 && flen >= 14 + 20 + 20 {
                let ihl = ((rxbuf[14] & 0x0f) as usize) * 4;
                if rxbuf[23] != IP_PROTO_TCP || flen < 14 + ihl + 20 {
                    continue;
                }
                let toff = 14 + ihl;
                let r_dport = u16::from_be_bytes([rxbuf[toff + 2], rxbuf[toff + 3]]);
                let r_flags = rxbuf[toff + 13];
                if r_dport != src_port {
                    continue;
                }
                if (r_flags & RST) != 0 {
                    return None;
                }
                if (r_flags & (SYN | ACK)) == (SYN | ACK) {
                    let s = u32::from_be_bytes([
                        rxbuf[toff + 4],
                        rxbuf[toff + 5],
                        rxbuf[toff + 6],
                        rxbuf[toff + 7],
                    ]);
                    peer_seq = s.wrapping_add(1);
                    established = true;
                    break;
                }
            }
        }
        if !established {
            return None;
        }

        // 2. Send ACK + HTTP GET request
        let mut req = [0u8; 128];
        let mut rlen = 0usize;
        let p1 = b"GET ";
        req[rlen..rlen + p1.len()].copy_from_slice(p1);
        rlen += p1.len();
        let plen = path.len().min(48);
        req[rlen..rlen + plen].copy_from_slice(&path[..plen]);
        rlen += plen;
        let p2 = b" HTTP/1.0\r\nHost: veltrix\r\nConnection: close\r\n\r\n";
        req[rlen..rlen + p2.len()].copy_from_slice(p2);
        rlen += p2.len();

        let _ = self.send_tcp_seg(
            dst_mac,
            dst_ip,
            src_port,
            dst_port,
            my_seq,
            peer_seq,
            PSH | ACK,
            &req[..rlen],
        );
        my_seq = my_seq.wrapping_add(rlen as u32);

        // 3. Receive TCP payload until peer sends FIN or timeout
        let mut got = 0usize;
        let rx_deadline = uptime_ms() + 2500;
        while uptime_ms() < rx_deadline {
            let n = net_rx(self.net_cap, &mut rxbuf);
            if n < 14 {
                sleep_ms(5);
                continue;
            }
            let flen = n as usize;
            let etype = u16::from_be_bytes([rxbuf[12], rxbuf[13]]);
            if etype == ETH_TYPE_ARP {
                self.handle_arp(&rxbuf[..flen]);
                continue;
            }
            if etype != ETH_TYPE_IPV4 || flen < 14 + 20 + 20 {
                continue;
            }
            let ihl = ((rxbuf[14] & 0x0f) as usize) * 4;
            let ip_total = u16::from_be_bytes([rxbuf[16], rxbuf[17]]) as usize;
            if rxbuf[23] != IP_PROTO_TCP || flen < 14 + ihl + 20 {
                continue;
            }
            let toff = 14 + ihl;
            let r_dport = u16::from_be_bytes([rxbuf[toff + 2], rxbuf[toff + 3]]);
            if r_dport != src_port {
                continue;
            }
            let thl = ((rxbuf[toff + 12] >> 4) as usize) * 4;
            let r_flags = rxbuf[toff + 13];
            let data_off = toff + thl;
            let ip_end = (14 + ip_total).min(flen);
            let seg_data_len = ip_end.saturating_sub(data_off);
            if seg_data_len > 0 {
                let copy_n = seg_data_len.min(out.len().saturating_sub(got));
                out[got..got + copy_n].copy_from_slice(&rxbuf[data_off..data_off + copy_n]);
                got += copy_n;
                peer_seq = peer_seq.wrapping_add(seg_data_len as u32);
                let _ = self.send_tcp_seg(
                    dst_mac, dst_ip, src_port, dst_port, my_seq, peer_seq, ACK, &[],
                );
            }
            if (r_flags & FIN) != 0 {
                peer_seq = peer_seq.wrapping_add(1);
                let _ = self.send_tcp_seg(
                    dst_mac,
                    dst_ip,
                    src_port,
                    dst_port,
                    my_seq,
                    peer_seq,
                    FIN | ACK,
                    &[],
                );
                self.tcp_ok += 1;
                return Some(got);
            }
            if (r_flags & RST) != 0 {
                break;
            }
        }
        if got > 0 {
            self.tcp_ok += 1;
            Some(got)
        } else {
            None
        }
    }
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0usize;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn transport_checksum(src_ip: [u8; 4], dst_ip: [u8; 4], proto: u8, seg: &[u8]) -> u16 {
    let mut sum = 0u32;
    sum += u16::from_be_bytes([src_ip[0], src_ip[1]]) as u32;
    sum += u16::from_be_bytes([src_ip[2], src_ip[3]]) as u32;
    sum += u16::from_be_bytes([dst_ip[0], dst_ip[1]]) as u32;
    sum += u16::from_be_bytes([dst_ip[2], dst_ip[3]]) as u32;
    sum += proto as u32;
    sum += seg.len() as u32;
    let mut i = 0usize;
    while i + 1 < seg.len() {
        sum += u16::from_be_bytes([seg[i], seg[i + 1]]) as u32;
        i += 2;
    }
    if i < seg.len() {
        sum += (seg[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let res = !(sum as u16);
    if res == 0 && proto == IP_PROTO_UDP {
        0xffff
    } else {
        res
    }
}

fn find_net_cap() -> Option<(u32, NetInfo)> {
    for h in 1..32u32 {
        let mut ni = NetInfo::empty();
        if net_info(h, &mut ni) == E_OK {
            return Some((h, ni));
        }
    }
    None
}

fn fmt_ip(ip: [u8; 4], dst: &mut [u8], pos: &mut usize) {
    for i in 0..4 {
        if i > 0 && *pos < dst.len() {
            dst[*pos] = b'.';
            *pos += 1;
        }
        fmt_u64(ip[i] as u64, dst, pos);
    }
}

fn fmt_u64(mut v: u64, dst: &mut [u8], pos: &mut usize) {
    if v == 0 {
        if *pos < dst.len() {
            dst[*pos] = b'0';
            *pos += 1;
        }
        return;
    }
    let mut tmp = [0u8; 20];
    let mut n = 0usize;
    while v > 0 {
        tmp[n] = b'0' + (v % 10) as u8;
        v /= 10;
        n += 1;
    }
    while n > 0 && *pos < dst.len() {
        n -= 1;
        dst[*pos] = tmp[n];
        *pos += 1;
    }
}

fn fmt_str(s: &[u8], dst: &mut [u8], pos: &mut usize) {
    for &b in s {
        if *pos < dst.len() {
            dst[*pos] = b;
            *pos += 1;
        }
    }
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(_a0: u64, _a1: u64) -> ! {
    let Some((net_cap, ni)) = find_net_cap() else {
        print("[svc:net] no VirtIO-Net capability granted — exiting\n");
        exit(1);
    };

    let ep = ep_create();
    if ep <= 0 || svc_register("veltrix.net", ep as u32) != E_OK {
        print("[svc:net] FAIL register veltrix.net\n");
        exit(2);
    }
    let ep_cap = ep as u32;

    let mut stack = NetStack::new(net_cap, ni.mac);
    print("[svc:net] online pid=");
    print_u64(getpid() as u64);
    print(" ip=10.0.2.15 gw=10.0.2.2\n");

    let mut req = IpcMsg::empty();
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
            NET_OP_INFO => {
                let mut cur = NetInfo::empty();
                let _ = net_info(net_cap, &mut cur);
                let mut out = [0u8; 48];
                let mut pos = 0usize;
                fmt_str(b"ip=", &mut out, &mut pos);
                fmt_ip(stack.ip, &mut out, &mut pos);
                fmt_str(b" tx=", &mut out, &mut pos);
                fmt_u64(cur.tx_packets, &mut out, &mut pos);
                fmt_str(b" rx=", &mut out, &mut pos);
                fmt_u64(cur.rx_packets, &mut out, &mut pos);
                fmt_str(b" tcp=", &mut out, &mut pos);
                fmt_u64(stack.tcp_ok as u64, &mut out, &mut pos);
                fmt_str(b" dg=", &mut out, &mut pos);
                fmt_u64(stack.dgram_tx as u64, &mut out, &mut pos);
                fmt_str(b"/", &mut out, &mut pos);
                fmt_u64(stack.dgram_rx as u64, &mut out, &mut pos);
                rep = IpcMsg::from_bytes(0, &out[..pos]);
            }
            NET_OP_PING => {
                if req.len >= 6 {
                    let ip = [req.data[0], req.data[1], req.data[2], req.data[3]];
                    let seq = u16::from_le_bytes([req.data[4], req.data[5]]);
                    if let Some(rtt) = stack.do_ping(ip, seq) {
                        rep.tag = 0;
                        rep.data[0..8].copy_from_slice(&rtt.to_le_bytes());
                        rep.len = 8;
                    } else {
                        rep.tag = E_TIMEOUT as u64;
                    }
                } else {
                    rep.tag = E_INVAL as u64;
                }
            }
            NET_OP_UDP_ECHO => {
                if req.len >= 7 {
                    let ip = [req.data[0], req.data[1], req.data[2], req.data[3]];
                    let port = u16::from_be_bytes([req.data[4], req.data[5]]);
                    let payload = &req.data[6..(req.len as usize).min(48)];
                    let mut out = [0u8; 48];
                    if let Some(n) = stack.do_udp_exchange(ip, port, payload, &mut out) {
                        rep = IpcMsg::from_bytes(0, &out[..n]);
                    } else {
                        rep.tag = E_TIMEOUT as u64;
                    }
                } else {
                    rep.tag = E_INVAL as u64;
                }
            }
            NET_OP_TCP_HTTP => {
                if req.len >= 7 {
                    let ip = [req.data[0], req.data[1], req.data[2], req.data[3]];
                    let port = u16::from_be_bytes([req.data[4], req.data[5]]);
                    let path = &req.data[6..(req.len as usize).min(48)];
                    let mut body = [0u8; 1024];
                    if let Some(n) = stack.do_tcp_http_get(ip, port, path, &mut body) {
                        if req.cap != CAP_NONE {
                            let va = shm_map(req.cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
                            if va > 0 {
                                unsafe {
                                    core::ptr::copy_nonoverlapping(
                                        body.as_ptr(),
                                        va as usize as *mut u8,
                                        n,
                                    );
                                }
                                let _ = shm_unmap(va as usize);
                            }
                            let _ = cap_close(req.cap);
                        }
                        rep.tag = 0;
                        rep.data[0..4].copy_from_slice(&(n as u32).to_le_bytes());
                        let preview = n.min(44);
                        rep.data[4..4 + preview].copy_from_slice(&body[..preview]);
                        rep.len = (4 + preview) as u32;
                    } else {
                        if req.cap != CAP_NONE {
                            let _ = cap_close(req.cap);
                        }
                        rep.tag = E_TIMEOUT as u64;
                    }
                } else {
                    if req.cap != CAP_NONE {
                        let _ = cap_close(req.cap);
                    }
                    rep.tag = E_INVAL as u64;
                }
            }
            NET_OP_ARP_LIST => {
                let mut out = [0u8; 48];
                let mut pos = 0usize;
                for e in &stack.arp {
                    if e.valid {
                        if pos > 0 {
                            fmt_str(b" ", &mut out, &mut pos);
                        }
                        fmt_ip(e.ip, &mut out, &mut pos);
                    }
                }
                rep = IpcMsg::from_bytes(0, &out[..pos]);
            }
            NET_OP_SET_CFG => {
                if req.len >= 12 {
                    stack.ip.copy_from_slice(&req.data[0..4]);
                    stack.gw.copy_from_slice(&req.data[4..8]);
                    stack.mask.copy_from_slice(&req.data[8..12]);
                    rep.tag = 0;
                } else {
                    rep.tag = E_INVAL as u64;
                }
            }
            NET_OP_UDP_BIND => {
                if req.len >= 2 {
                    let port = u16::from_be_bytes([req.data[0], req.data[1]]);
                    match stack.sock_bind(req.sender_pid, port) {
                        Ok(id) => {
                            rep.tag = 0;
                            rep.data[0] = id;
                            rep.len = 1;
                        }
                        Err(e) => rep.tag = e as u64,
                    }
                } else {
                    rep.tag = E_INVAL as u64;
                }
            }
            NET_OP_UDP_SENDTO => {
                if req.len >= 7 {
                    let id = req.data[0];
                    let ip = [req.data[1], req.data[2], req.data[3], req.data[4]];
                    let port = u16::from_be_bytes([req.data[5], req.data[6]]);
                    let plen = (req.len as usize).saturating_sub(7).min(NET_UDP_MAX_PAYLOAD);
                    let mut payload = [0u8; NET_UDP_MAX_PAYLOAD];
                    payload[..plen].copy_from_slice(&req.data[7..7 + plen]);
                    if stack.sock_owned(req.sender_pid, id).is_none() {
                        rep.tag = E_PERM as u64;
                    } else if stack.sock_sendto(id, ip, port, &payload[..plen]) {
                        rep.tag = 0;
                    } else {
                        rep.tag = E_TIMEOUT as u64;
                    }
                } else {
                    rep.tag = E_INVAL as u64;
                }
            }
            NET_OP_UDP_RECV => {
                if req.len >= 3 {
                    let id = req.data[0];
                    let tmo = (u16::from_le_bytes([req.data[1], req.data[2]]) as u64).min(8000);
                    let mut out = [0u8; 48];
                    if stack.sock_owned(req.sender_pid, id).is_none() {
                        rep.tag = E_PERM as u64;
                    } else if let Some(n) = stack.sock_recv(req.sender_pid, id, tmo, &mut out) {
                        rep = IpcMsg::from_bytes(0, &out[..n]);
                    } else {
                        rep.tag = E_TIMEOUT as u64;
                    }
                } else {
                    rep.tag = E_INVAL as u64;
                }
            }
            NET_OP_UDP_CLOSE => {
                if req.len >= 1 {
                    match stack.sock_owned(req.sender_pid, req.data[0]) {
                        Some(s) => {
                            *s = UdpSock::empty();
                            rep.tag = 0;
                        }
                        None => rep.tag = E_PERM as u64,
                    }
                } else {
                    rep.tag = E_INVAL as u64;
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
