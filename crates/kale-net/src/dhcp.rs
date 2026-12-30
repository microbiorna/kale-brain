//! DHCPv4 parsing: who hands out addresses, and what clients call themselves.

use crate::packet::be32;
use kale_core::MacAddr;
use std::net::Ipv4Addr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageType {
    Discover,
    Offer,
    Request,
    Ack,
    Other(u8),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dhcp {
    pub message: MessageType,
    pub client: MacAddr,
    pub assigned: Option<Ipv4Addr>,
    pub server: Option<Ipv4Addr>,
    pub router: Option<Ipv4Addr>,
    pub hostname: Option<String>,
}

impl Dhcp {
    pub fn is_from_server(&self) -> bool {
        matches!(self.message, MessageType::Offer | MessageType::Ack)
    }
}

pub fn parse(b: &[u8]) -> Option<Dhcp> {
    const MAGIC: [u8; 4] = [99, 130, 83, 99];
    if b.get(236..240)? != MAGIC || b.get(1..3)? != [1, 6] {
        return None;
    }
    let assigned = Ipv4Addr::from(be32(b, 16)?);
    let mut out = Dhcp {
        message: MessageType::Other(0),
        client: MacAddr::from_slice(b.get(28..)?)?,
        assigned: (!assigned.is_unspecified()).then_some(assigned),
        server: None,
        router: None,
        hostname: None,
    };
    let mut at = 240;
    loop {
        let code = *b.get(at)?;
        match code {
            0 => {
                at += 1;
                continue;
            }
            255 => break,
            _ => {}
        }
        let len = usize::from(*b.get(at + 1)?);
        let value = b.get(at + 2..at + 2 + len)?;
        match code {
            53 => {
                out.message = match value.first()? {
                    1 => MessageType::Discover,
                    2 => MessageType::Offer,
                    3 => MessageType::Request,
                    5 => MessageType::Ack,
                    other => MessageType::Other(*other),
                }
            }
            54 => out.server = be32(value, 0).map(Ipv4Addr::from),
            3 => out.router = be32(value, 0).map(Ipv4Addr::from),
            12 => {
                let name: String =
                    value.iter().filter(|c| c.is_ascii_graphic()).take(63).map(|c| char::from(*c)).collect();
                out.hostname = (!name.is_empty()).then_some(name);
            }
            _ => {}
        }
        at += 2 + len;
    }
    Some(out)
}
