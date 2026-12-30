//! DNS message parsing (RFC 1035), enough for passive observation.

use crate::{
    net::registrable_domain,
    packet::{be16, be32},
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Question {
    pub name: String,
    pub qtype: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecordData {
    Address(IpAddr),
    Alias(String),
    Other(u16),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    pub name: String,
    pub ttl: u32,
    pub data: RecordData,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub id: u16,
    pub is_response: bool,
    /// The answer did not fit into one packet.
    pub truncated: bool,
    pub rcode: u8,
    pub questions: Vec<Question>,
    pub answers: Vec<Answer>,
    /// Who is responsible for the name, when there is no record to give.
    pub authority: Vec<Answer>,
}

impl Message {
    pub const NXDOMAIN: u8 = 3;

    /// Whether the name exists, as far as this answer tells. "There is no record of this type"
    /// names the start of the zone and means yes. A referral names servers to ask next, which proves
    /// something only if they are the servers of this very domain.
    pub fn exists(&self) -> Option<bool> {
        let domain = registrable_domain(&self.questions.first()?.name);
        let refers = |a: &Answer| a.data == RecordData::Other(TYPE_NS);
        match self.rcode {
            Self::NXDOMAIN => Some(false),
            0 if self.truncated || !self.answers.is_empty() => Some(true),
            0 if self.authority.iter().any(refers) => self
                .authority
                .iter()
                .any(|a| refers(a) && registrable_domain(&a.name) == domain)
                .then_some(true),
            0 => Some(true),
            _ => None,
        }
    }
}

pub const TYPE_NS: u16 = 2;
pub const TYPE_NULL: u16 = 10;
pub const TYPE_TXT: u16 = 16;

pub fn parse(b: &[u8]) -> Option<Message> {
    let id = be16(b, 0)?;
    let flags = be16(b, 2)?;
    let (questions, answers, authority) = (be16(b, 4)?, be16(b, 6)?, be16(b, 8)?);
    // One question in practice. More than a few means this is not DNS.
    if questions > 4 || flags & 0x7800 != 0 {
        return None;
    }
    let mut at = 12;
    let mut out = Message {
        id,
        is_response: flags & 0x8000 != 0,
        truncated: flags & 0x0200 != 0,
        rcode: (flags & 0x000f) as u8,
        questions: Vec::new(),
        answers: Vec::new(),
        authority: Vec::new(),
    };
    for _ in 0..questions {
        let (name, next) = read_name(b, at)?;
        out.questions.push(Question { name, qtype: be16(b, next)? });
        at = next + 4;
    }
    for i in 0..answers.saturating_add(authority).min(64) {
        // A truncated capture may cut the answer section; keep what was complete.
        let Some((answer, next)) = read_answer(b, at) else { break };
        if i < answers {
            out.answers.push(answer)
        } else {
            out.authority.push(answer)
        }
        at = next;
    }
    Some(out)
}

fn read_answer(b: &[u8], at: usize) -> Option<(Answer, usize)> {
    let (name, at) = read_name(b, at)?;
    let rtype = be16(b, at)?;
    let ttl = be32(b, at + 4)?;
    let len = usize::from(be16(b, at + 8)?);
    let start = at + 10;
    let rdata = b.get(start..start + len)?;
    let data = match (rtype, len) {
        (1, 4) => RecordData::Address(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]).into()),
        (28, 16) => RecordData::Address(Ipv6Addr::from(<[u8; 16]>::try_from(rdata).ok()?).into()),
        (5, _) => RecordData::Alias(read_name(b, start)?.0),
        _ => RecordData::Other(rtype),
    };
    Some((Answer { name, ttl, data }, start + len))
}

/// Reads a possibly compressed name. Returns the lower-case name and the offset after it.
fn read_name(b: &[u8], start: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut at = start;
    let mut after = None;
    let mut limit = start;
    loop {
        let len = usize::from(*b.get(at)?);
        match len {
            0 => {
                at += 1;
                break;
            }
            1..=63 => {
                let label = b.get(at + 1..at + 1 + len)?;
                if !name.is_empty() {
                    name.push('.');
                }
                name.extend(label.iter().map(|c| match c {
                    b'!'..=b'~' if *c != b'.' => char::from(c.to_ascii_lowercase()),
                    _ => '?',
                }));
                if name.len() > 253 {
                    return None;
                }
                at += 1 + len;
            }
            192..=255 => {
                let target = usize::from(be16(b, at)? & 0x3fff);
                after.get_or_insert(at + 2);
                // Pointers must go strictly backwards, which rules out loops.
                if target >= limit {
                    return None;
                }
                limit = target;
                at = target;
            }
            _ => return None,
        }
    }
    Some((name, after.unwrap_or(at)))
}
