//! Deterministic packet construction. The digital twin and the tests build real frames with it, so
//! detection always runs on bytes and never on prepared conclusions.

use crate::{
    packet::{LinkType, RawFrame, TcpSegment},
    quic,
};
use kale_core::{MacAddr, Timestamp};
use std::net::Ipv4Addr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Host {
    pub mac: MacAddr,
    pub ip: Ipv4Addr,
}

fn ethernet(dst: MacAddr, src: MacAddr, ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(14 + payload.len());
    b.extend_from_slice(&dst.0);
    b.extend_from_slice(&src.0);
    b.extend_from_slice(&ethertype.to_be_bytes());
    b.extend_from_slice(payload);
    b
}

fn checksum(parts: &[&[u8]]) -> u16 {
    let mut sum = 0u32;
    let mut carry: Option<u8> = None;
    for byte in parts.iter().flat_map(|p| p.iter().copied()) {
        match carry.take() {
            Some(high) => sum += u32::from(u16::from_be_bytes([high, byte])),
            None => carry = Some(byte),
        }
    }
    if let Some(high) = carry {
        sum += u32::from(high) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn ipv4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, total_len: u16, payload: &[u8]) -> Vec<u8> {
    let mut h = vec![0x45, 0];
    h.extend_from_slice(&total_len.to_be_bytes());
    h.extend_from_slice(&[0, 0, 0x40, 0, 64, proto, 0, 0]);
    h.extend_from_slice(&src.octets());
    h.extend_from_slice(&dst.octets());
    let sum = checksum(&[&h]);
    h[10..12].copy_from_slice(&sum.to_be_bytes());
    h.extend_from_slice(payload);
    h
}

pub fn arp(ts: Timestamp, sender: Host, target: Host, is_reply: bool) -> RawFrame {
    let mut p = vec![0, 1, 8, 0, 6, 4, 0, if is_reply { 2 } else { 1 }];
    p.extend_from_slice(&sender.mac.0);
    p.extend_from_slice(&sender.ip.octets());
    p.extend_from_slice(&if is_reply { target.mac.0 } else { [0; 6] });
    p.extend_from_slice(&target.ip.octets());
    p.extend_from_slice(&[0; 18]);
    let dst = if is_reply { target.mac } else { MacAddr::BROADCAST };
    RawFrame::ethernet(ts, ethernet(dst, sender.mac, 0x0806, &p))
}

pub fn udp(ts: Timestamp, src: Host, dst: Host, ports: (u16, u16), payload: &[u8]) -> RawFrame {
    let len = (8 + payload.len()) as u16;
    let mut u = Vec::with_capacity(usize::from(len));
    u.extend_from_slice(&ports.0.to_be_bytes());
    u.extend_from_slice(&ports.1.to_be_bytes());
    u.extend_from_slice(&len.to_be_bytes());
    u.extend_from_slice(&[0, 0]);
    u.extend_from_slice(payload);
    let sum = checksum(&[&src.ip.octets(), &dst.ip.octets(), &[0, 17], &len.to_be_bytes(), &u]);
    u[6..8].copy_from_slice(&(if sum == 0 { 0xffff } else { sum }).to_be_bytes());
    RawFrame::ethernet(ts, ethernet(dst.mac, src.mac, 0x0800, &ipv4(src.ip, dst.ip, 17, 20 + len, &u)))
}

#[derive(Clone, Copy, Debug)]
pub struct Tcp<'a> {
    pub ports: (u16, u16),
    pub seq: u32,
    pub flags: u8,
    pub payload: &'a [u8],
    /// Payload length on the wire when it is larger than the captured part.
    pub wire_payload: usize,
}

impl<'a> Tcp<'a> {
    pub fn syn(ports: (u16, u16)) -> Self {
        Self { ports, seq: 1, flags: TcpSegment::SYN, payload: &[], wire_payload: 0 }
    }
    pub fn data(ports: (u16, u16), seq: u32, payload: &'a [u8]) -> Self {
        Self { ports, seq, flags: TcpSegment::ACK | TcpSegment::PSH, payload, wire_payload: payload.len() }
    }
    /// A captured header of a large offloaded segment (up to about 64 KB).
    pub fn bulk(ports: (u16, u16), seq: u32, sample: &'a [u8], wire_payload: usize) -> Self {
        Self { wire_payload: wire_payload.clamp(sample.len(), 65_000), ..Self::data(ports, seq, sample) }
    }
}

pub fn tcp(ts: Timestamp, src: Host, dst: Host, t: Tcp<'_>) -> RawFrame {
    let mut s = Vec::with_capacity(20 + t.payload.len());
    s.extend_from_slice(&t.ports.0.to_be_bytes());
    s.extend_from_slice(&t.ports.1.to_be_bytes());
    s.extend_from_slice(&t.seq.to_be_bytes());
    s.extend_from_slice(&[0, 0, 0, 0, 0x50, t.flags, 0xff, 0xff, 0, 0, 0, 0]);
    s.extend_from_slice(t.payload);
    let segment_len = (20 + t.wire_payload) as u16;
    if t.wire_payload == t.payload.len() {
        let sum = checksum(&[&src.ip.octets(), &dst.ip.octets(), &[0, 6], &segment_len.to_be_bytes(), &s]);
        s[16..18].copy_from_slice(&sum.to_be_bytes());
    }
    let ip = ipv4(src.ip, dst.ip, 6, 20 + segment_len, &s);
    let data = ethernet(dst.mac, src.mac, 0x0800, &ip);
    let wire_len = 14 + 20 + u32::from(segment_len);
    RawFrame { ts, link: LinkType::Ethernet, data: data.into(), wire_len }
}

fn dns_name(out: &mut Vec<u8>, name: &str) {
    for label in name.split('.').filter(|l| !l.is_empty()) {
        let label = &label.as_bytes()[..label.len().min(63)];
        out.push(label.len() as u8);
        out.extend_from_slice(label);
    }
    out.push(0);
}

pub fn dns_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut b = Vec::with_capacity(32 + name.len());
    b.extend_from_slice(&id.to_be_bytes());
    b.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    dns_name(&mut b, name);
    b.extend_from_slice(&qtype.to_be_bytes());
    b.extend_from_slice(&[0, 1]);
    b
}

/// An A record answer, or NXDOMAIN when `address` is `None`.
pub fn dns_answer(id: u16, name: &str, address: Option<Ipv4Addr>) -> Vec<u8> {
    let mut b = Vec::with_capacity(48 + name.len());
    b.extend_from_slice(&id.to_be_bytes());
    b.extend_from_slice(&[
        0x81,
        if address.is_some() { 0x80 } else { 0x83 },
        0,
        1,
        0,
        u8::from(address.is_some()),
        0,
        0,
        0,
        0,
    ]);
    dns_name(&mut b, name);
    b.extend_from_slice(&[0, 1, 0, 1]);
    if let Some(address) = address {
        b.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0x01, 0x2c, 0, 4]);
        b.extend_from_slice(&address.octets());
    }
    b
}

/// A DHCP message. `message` is the option 53 value: 1 discover, 2 offer, 3 request, 5 ack.
pub fn dhcp(
    message: u8,
    client: MacAddr,
    assigned: Ipv4Addr,
    server: Option<Ipv4Addr>,
    hostname: Option<&str>,
) -> Vec<u8> {
    let mut b = vec![0u8; 240];
    b[0] = if matches!(message, 2 | 5) { 2 } else { 1 };
    b[1..3].copy_from_slice(&[1, 6]);
    b[16..20].copy_from_slice(&assigned.octets());
    b[28..34].copy_from_slice(&client.0);
    b[236..240].copy_from_slice(&[99, 130, 83, 99]);
    b.extend_from_slice(&[53, 1, message]);
    if let Some(server) = server {
        b.extend_from_slice(&[54, 4]);
        b.extend_from_slice(&server.octets());
        b.extend_from_slice(&[3, 4]);
        b.extend_from_slice(&server.octets());
    }
    if let Some(name) = hostname {
        b.extend_from_slice(&[12, name.len() as u8]);
        b.extend_from_slice(name.as_bytes());
    }
    b.push(255);
    b
}

/// The TLS stack a simulated device runs. Different stacks give different JA4 fingerprints.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsStack {
    /// A current browser: TLS 1.3, HTTP/2, post-quantum key share larger than one segment.
    Browser,
    /// A typical embedded library in vendor firmware.
    Embedded,
    /// An older embedded library limited to TLS 1.2.
    Legacy,
    /// A hand-rolled client that sends no server name.
    Implant,
}

pub fn client_hello(stack: TlsStack, sni: Option<&str>) -> Vec<u8> {
    let (ciphers, extensions, alpn, share): (&[u16], &[u16], &[&str], usize) = match stack {
        TlsStack::Browser => (
            &[
                0x2a2a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
                0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
            ],
            &[
                0x4a4a, 0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0023, 0x0010, 0x0005, 0x000d, 0x0012,
                0x0033, 0x002d, 0x002b, 0x001b, 0x4469,
            ],
            &["h2", "http/1.1"],
            // X25519MLKEM768 and X25519 shares, about the size current browsers send.
            1500,
        ),
        TlsStack::Embedded => (
            &[0x1301, 0x1303, 0xc02b, 0xc02f, 0xc023, 0xc027, 0x009c],
            &[0x0000, 0x000a, 0x000b, 0x000d, 0x0033, 0x002b],
            &[],
            32,
        ),
        TlsStack::Legacy => {
            (&[0xc027, 0xc013, 0x003c, 0x002f, 0x0035], &[0x0000, 0x000a, 0x000b, 0x000d], &[], 0)
        }
        TlsStack::Implant => (&[0x1301, 0x1302, 0x1303, 0x00ff], &[0x002b, 0x000d, 0x0033, 0x000a], &[], 32),
    };
    hello(ciphers, extensions, sni, alpn, share)
}

/// Assembles a ClientHello handshake message with the given cipher and extension order.
pub fn hello(ciphers: &[u16], extensions: &[u16], sni: Option<&str>, alpn: &[&str], share: usize) -> Vec<u8> {
    let list = |values: &[u16]| values.iter().flat_map(|v| v.to_be_bytes()).collect::<Vec<u8>>();
    let sized16 = |body: Vec<u8>| [(body.len() as u16).to_be_bytes().to_vec(), body].concat();
    let mut ext = Vec::new();
    for kind in extensions {
        let body = match kind {
            0x0000 => match sni {
                Some(name) => sized16([vec![0], sized16(name.as_bytes().to_vec())].concat()),
                None => continue,
            },
            0x000a => sized16(list(&[0x11ec, 0x001d, 0x0017, 0x0018])),
            0x000b => vec![1, 0],
            0x000d => sized16(list(&[0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601])),
            0x0010 => sized16(alpn.iter().flat_map(|p| [&[p.len() as u8], p.as_bytes()].concat()).collect()),
            0x002b => vec![4, 0x03, 0x04, 0x03, 0x03],
            0x002d => vec![1, 1],
            0x0033 => sized16([vec![0x00, 0x1d], sized16(vec![0x5a; share])].concat()),
            _ => Vec::new(),
        };
        ext.extend_from_slice(&kind.to_be_bytes());
        ext.extend_from_slice(&sized16(body));
    }
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0x42; 32]);
    body.push(0);
    body.extend_from_slice(&sized16(list(ciphers)));
    body.extend_from_slice(&[1, 0]);
    body.extend_from_slice(&sized16(ext));
    let len = (body.len() as u32).to_be_bytes();
    [&[1, len[1], len[2], len[3]], body.as_slice()].concat()
}

/// Wraps a handshake message in one TLS record.
pub fn tls_record(handshake: &[u8]) -> Vec<u8> {
    let len = (handshake.len() as u16).to_be_bytes();
    [&[0x16, 0x03, 0x01, len[0], len[1]], handshake].concat()
}

/// The UDP payload of a client's first QUIC packet carrying a ClientHello.
pub fn quic_initial(dcid: &[u8], handshake: &[u8]) -> Option<Vec<u8>> {
    let mut frames = vec![0x06, 0x00];
    frames.extend_from_slice(&((handshake.len() as u16) | 0x4000).to_be_bytes());
    frames.extend_from_slice(handshake);
    let padded = frames.len().max(1162);
    frames.resize(padded, 0);
    quic::seal_initial(1, dcid, 0, &frames)
}
