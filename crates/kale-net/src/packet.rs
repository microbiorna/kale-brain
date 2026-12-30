//! Zero-copy parsing of captured frames. Every length is attacker-controlled, so all access goes
//! through checked slicing and a malformed frame simply yields `None`.

use bytes::Bytes;
use kale_core::{MacAddr, Timestamp};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkType {
    Ethernet,
    /// Bare IP packets, for example from a tunnel interface.
    RawIp,
    /// 802.11 frames with a radiotap header, from a monitor-mode interface.
    Radiotap,
}

#[derive(Clone, Debug)]
pub struct RawFrame {
    pub ts: Timestamp,
    pub link: LinkType,
    pub data: Bytes,
    /// Length on the wire. Larger than `data` when the capture was truncated to headers.
    pub wire_len: u32,
}

impl RawFrame {
    pub fn ethernet(ts: Timestamp, data: impl Into<Bytes>) -> Self {
        let data = data.into();
        let wire_len = u32::try_from(data.len()).unwrap_or(u32::MAX);
        Self { ts, link: LinkType::Ethernet, data, wire_len }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArpPacket {
    pub is_reply: bool,
    pub sender_mac: MacAddr,
    pub sender_ip: Ipv4Addr,
    pub target_mac: MacAddr,
    pub target_ip: Ipv4Addr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpSegment<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub flags: u8,
    pub payload: &'a [u8],
}

impl TcpSegment<'_> {
    pub const FIN: u8 = 0x01;
    pub const SYN: u8 = 0x02;
    pub const RST: u8 = 0x04;
    pub const PSH: u8 = 0x08;
    pub const ACK: u8 = 0x10;

    /// First packet of a connection attempt.
    pub fn is_opening(&self) -> bool {
        self.flags & (Self::SYN | Self::ACK) == Self::SYN
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdpDatagram<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: &'a [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport<'a> {
    Tcp(TcpSegment<'a>),
    Udp(UdpDatagram<'a>),
    Other(u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpPacket<'a> {
    pub src: IpAddr,
    pub dst: IpAddr,
    /// Full IP length from the header, independent of capture truncation.
    pub length: u32,
    pub transport: Transport<'a>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Body<'a> {
    Arp(ArpPacket),
    Ip(IpPacket<'a>),
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet<'a> {
    pub src_mac: MacAddr,
    pub dst_mac: MacAddr,
    pub vlan: Option<u16>,
    pub body: Body<'a>,
}

pub(crate) fn be16(b: &[u8], at: usize) -> Option<u16> {
    b.get(at..at + 2).map(|s| u16::from_be_bytes([s[0], s[1]]))
}
pub(crate) fn be32(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at + 4).map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

pub fn parse(frame: &RawFrame) -> Option<Packet<'_>> {
    match frame.link {
        LinkType::Ethernet => parse_ethernet(&frame.data),
        LinkType::RawIp => Some(Packet {
            src_mac: MacAddr::ZERO,
            dst_mac: MacAddr::ZERO,
            vlan: None,
            body: Body::Ip(parse_ip(&frame.data)?),
        }),
        LinkType::Radiotap => None,
    }
}

fn parse_ethernet(data: &[u8]) -> Option<Packet<'_>> {
    let dst_mac = MacAddr::from_slice(data)?;
    let src_mac = MacAddr::from_slice(data.get(6..)?)?;
    let mut ethertype = be16(data, 12)?;
    let mut offset = 14;
    let mut vlan = None;
    // Up to two tags: 802.1Q inside 802.1ad.
    for _ in 0..2 {
        if !matches!(ethertype, 0x8100 | 0x88a8) {
            break;
        }
        vlan = Some(be16(data, offset)? & 0x0fff);
        ethertype = be16(data, offset + 2)?;
        offset += 4;
    }
    let rest = data.get(offset..)?;
    let body = match ethertype {
        0x0806 => Body::Arp(parse_arp(rest)?),
        0x0800 | 0x86dd => Body::Ip(parse_ip(rest)?),
        _ => Body::Other,
    };
    Some(Packet { src_mac, dst_mac, vlan, body })
}

fn parse_arp(b: &[u8]) -> Option<ArpPacket> {
    // Ethernet hardware, IPv4 protocol.
    if b.get(..6)? != [0, 1, 8, 0, 6, 4] {
        return None;
    }
    let ip = |at: usize| be32(b, at).map(Ipv4Addr::from);
    Some(ArpPacket {
        is_reply: be16(b, 6)? == 2,
        sender_mac: MacAddr::from_slice(b.get(8..)?)?,
        sender_ip: ip(14)?,
        target_mac: MacAddr::from_slice(b.get(18..)?)?,
        target_ip: ip(24)?,
    })
}

fn parse_ip(b: &[u8]) -> Option<IpPacket<'_>> {
    match b.first()? >> 4 {
        4 => parse_ipv4(b),
        6 => parse_ipv6(b),
        _ => None,
    }
}

fn parse_ipv4(b: &[u8]) -> Option<IpPacket<'_>> {
    let header = usize::from(b.first()? & 0x0f) * 4;
    if header < 20 {
        return None;
    }
    let length = be16(b, 2)?;
    let fragment_offset = be16(b, 6)? & 0x1fff;
    let proto = *b.get(9)?;
    let src = Ipv4Addr::from(be32(b, 12)?);
    let dst = Ipv4Addr::from(be32(b, 16)?);
    // Captures may be padded (minimum Ethernet size) or truncated (snap length).
    let end = usize::from(length).max(header).min(b.len());
    let payload = b.get(header..end)?;
    // Later fragments have no transport header; reading ports from them would invent traffic.
    let transport =
        if fragment_offset == 0 { parse_transport(proto, payload) } else { Transport::Other(proto) };
    Some(IpPacket { src: src.into(), dst: dst.into(), length: u32::from(length), transport })
}

fn parse_ipv6(b: &[u8]) -> Option<IpPacket<'_>> {
    let payload_len = be16(b, 4)?;
    let mut next = *b.get(6)?;
    let addr =
        |at: usize| -> Option<Ipv6Addr> { Some(<[u8; 16]>::try_from(b.get(at..at + 16)?).ok()?.into()) };
    let (src, dst) = (addr(8)?, addr(24)?);
    let end = (40 + usize::from(payload_len)).min(b.len());
    let mut offset = 40;
    let mut fragment = false;
    // Extension headers, with a bound so a crafted chain cannot keep us busy.
    for _ in 0..8 {
        match next {
            0 | 43 | 60 => {
                let len = (usize::from(*b.get(offset + 1)?) + 1) * 8;
                next = *b.get(offset)?;
                offset += len;
            }
            44 => {
                fragment = be16(b, offset + 2)? & 0xfff8 != 0;
                next = *b.get(offset)?;
                offset += 8;
            }
            _ => break,
        }
    }
    let payload = b.get(offset..end).unwrap_or_default();
    let transport = if fragment { Transport::Other(next) } else { parse_transport(next, payload) };
    Some(IpPacket { src: src.into(), dst: dst.into(), length: 40 + u32::from(payload_len), transport })
}

fn parse_transport(proto: u8, b: &[u8]) -> Transport<'_> {
    match proto {
        6 => parse_tcp(b).map(Transport::Tcp),
        17 => parse_udp(b).map(Transport::Udp),
        _ => None,
    }
    .unwrap_or(Transport::Other(proto))
}

fn parse_tcp(b: &[u8]) -> Option<TcpSegment<'_>> {
    let header = usize::from(b.get(12)? >> 4) * 4;
    if header < 20 {
        return None;
    }
    Some(TcpSegment {
        src_port: be16(b, 0)?,
        dst_port: be16(b, 2)?,
        seq: be32(b, 4)?,
        flags: *b.get(13)?,
        payload: b.get(header..).unwrap_or_default(),
    })
}

fn parse_udp(b: &[u8]) -> Option<UdpDatagram<'_>> {
    let length = usize::from(be16(b, 4)?);
    if length < 8 {
        return None;
    }
    Some(UdpDatagram {
        src_port: be16(b, 0)?,
        dst_port: be16(b, 2)?,
        payload: b.get(8..length.min(b.len()))?,
    })
}

/// Shannon entropy in bits per byte. Close to 8 for encrypted or compressed data.
pub fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for b in data {
        counts[usize::from(*b)] += 1;
    }
    let n = data.len() as f64;
    counts
        .iter()
        .filter(|c| **c > 0)
        .map(|c| {
            let p = f64::from(*c) / n;
            -p * p.log2()
        })
        .sum()
}
