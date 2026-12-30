//! TLS ClientHello parsing and the JA4 client fingerprint.
//!
//! JA4 is the open (BSD-3-Clause) TLS client fingerprint published by FoxIO. It is stable across
//! extension reordering, which browsers now do on purpose, and identifies the TLS stack of a
//! device rather than the device itself.

use crate::packet::be16;
use sha2::{Digest, Sha256};
use std::fmt::Write as _;

/// Largest ClientHello worth buffering. Post-quantum key shares push real ones to about 2 KB.
pub const MAX_HELLO: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Carrier {
    Tcp,
    Quic,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientHello {
    pub sni: Option<String>,
    pub alpn: Vec<Vec<u8>>,
    pub version: u16,
    pub ciphers: Vec<u16>,
    pub extensions: Vec<u16>,
    pub signature_algorithms: Vec<u16>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Scan {
    Complete(ClientHello),
    /// Looks like a ClientHello so far, more bytes are needed.
    Incomplete,
    NotTls,
}

/// GREASE values (RFC 8701) are random noise and must not influence the fingerprint.
fn is_grease(v: u16) -> bool {
    v & 0x0f0f == 0x0a0a && v >> 8 == v & 0xff
}

/// Reads a ClientHello from the start of a TCP stream, across TLS records.
pub fn scan_stream(stream: &[u8]) -> Scan {
    let mut handshake = Vec::new();
    let mut at = 0;
    loop {
        let Some(header) = stream.get(at..at + 5) else {
            let started = stream.get(at).is_none_or(|b| *b == 0x16);
            return if started { Scan::Incomplete } else { Scan::NotTls };
        };
        let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        if header[0] != 0x16 || header[1] != 3 || len == 0 || len > MAX_HELLO + 256 {
            return Scan::NotTls;
        }
        let end = (at + 5 + len).min(stream.len());
        handshake.extend_from_slice(&stream[at + 5..end]);
        match scan_handshake(&handshake) {
            Scan::Incomplete if end == at + 5 + len => at = end,
            other => return other,
        }
    }
}

/// Reads a ClientHello handshake message, as carried by TLS records or QUIC CRYPTO frames.
pub fn scan_handshake(b: &[u8]) -> Scan {
    match b.first() {
        None => return Scan::Incomplete,
        Some(1) => {}
        Some(_) => return Scan::NotTls,
    }
    let Some(len) = b.get(1..4).map(|l| usize::from(l[0]) << 16 | usize::from(l[1]) << 8 | usize::from(l[2]))
    else {
        return Scan::Incomplete;
    };
    if len > MAX_HELLO {
        return Scan::NotTls;
    }
    match b.get(4..4 + len) {
        None => Scan::Incomplete,
        Some(body) => parse_hello(body).map_or(Scan::NotTls, Scan::Complete),
    }
}

fn parse_hello(b: &[u8]) -> Option<ClientHello> {
    let legacy_version = be16(b, 0)?;
    let mut at = 34;
    at += 1 + usize::from(*b.get(at)?);
    let cipher_len = usize::from(be16(b, at)?);
    let ciphers = b.get(at + 2..at + 2 + cipher_len)?;
    at += 2 + cipher_len;
    at += 1 + usize::from(*b.get(at)?);
    let mut hello = ClientHello {
        sni: None,
        alpn: Vec::new(),
        version: legacy_version,
        ciphers: read_u16s(ciphers),
        extensions: Vec::new(),
        signature_algorithms: Vec::new(),
    };
    // Very old clients send no extensions at all.
    let Some(total) = be16(b, at) else { return Some(hello) };
    let extensions = b.get(at + 2..at + 2 + usize::from(total))?;
    let mut at = 0;
    while at < extensions.len() {
        let kind = be16(extensions, at)?;
        let len = usize::from(be16(extensions, at + 2)?);
        let data = extensions.get(at + 4..at + 4 + len)?;
        at += 4 + len;
        hello.extensions.push(kind);
        match kind {
            0x0000 => hello.sni = read_sni(data),
            0x000d => hello.signature_algorithms = read_u16s(data.get(2..).unwrap_or_default()),
            0x0010 => hello.alpn = read_alpn(data.get(2..).unwrap_or_default()),
            0x002b => {
                let offered = read_u16s(data.get(1..).unwrap_or_default());
                if let Some(best) = offered.into_iter().filter(|v| !is_grease(*v)).max() {
                    hello.version = best;
                }
            }
            _ => {}
        }
    }
    Some(hello)
}

fn read_u16s(b: &[u8]) -> Vec<u16> {
    b.as_chunks::<2>().0.iter().map(|c| u16::from_be_bytes(*c)).collect()
}

fn read_sni(b: &[u8]) -> Option<String> {
    // List length, entry type 0 (host name), name length, name.
    if *b.get(2)? != 0 {
        return None;
    }
    let len = usize::from(be16(b, 3)?);
    let name = b.get(5..5 + len)?;
    let clean = !name.is_empty() && name.iter().all(|c| c.is_ascii_alphanumeric() || b"-._".contains(c));
    clean.then(|| String::from_utf8_lossy(name).to_ascii_lowercase())
}

fn read_alpn(mut b: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while let Some((len, rest)) = b.split_first() {
        let Some(value) = rest.get(..usize::from(*len)) else { break };
        out.push(value.to_vec());
        b = &rest[value.len()..];
    }
    out
}

impl ClientHello {
    pub fn ja4(&self, carrier: Carrier) -> String {
        let mut ciphers: Vec<u16> = self.ciphers.iter().copied().filter(|c| !is_grease(*c)).collect();
        let extensions: Vec<u16> = self.extensions.iter().copied().filter(|e| !is_grease(*e)).collect();
        let version = match self.version {
            0x0304 => "13",
            0x0303 => "12",
            0x0302 => "11",
            0x0301 => "10",
            0x0300 => "s3",
            0x0002 => "s2",
            0xfeff => "d1",
            0xfefd => "d2",
            0xfefc => "d3",
            _ => "00",
        };
        let mut out = String::with_capacity(36);
        let _ = write!(
            out,
            "{}{version}{}{:02}{:02}{}",
            if carrier == Carrier::Quic { 'q' } else { 't' },
            if self.extensions.contains(&0) { 'd' } else { 'i' },
            ciphers.len().min(99),
            extensions.len().min(99),
            alpn_tag(self.alpn.first()),
        );
        ciphers.sort_unstable();
        let mut hashed: Vec<u16> = extensions.into_iter().filter(|e| !matches!(e, 0x0000 | 0x0010)).collect();
        hashed.sort_unstable();
        let mut tail = hex_list(&hashed);
        let algorithms: Vec<u16> =
            self.signature_algorithms.iter().copied().filter(|a| !is_grease(*a)).collect();
        if !algorithms.is_empty() {
            tail.push('_');
            tail.push_str(&hex_list(&algorithms));
        }
        let _ = write!(
            out,
            "_{}_{}",
            short_hash(&hex_list(&ciphers), ciphers.is_empty()),
            short_hash(&tail, hashed.is_empty())
        );
        out
    }
}

fn alpn_tag(first: Option<&Vec<u8>>) -> String {
    match first.map(Vec::as_slice) {
        None | Some([]) => "00".to_owned(),
        Some(value) => {
            let (head, tail) = (value[0], value[value.len() - 1]);
            if head.is_ascii_alphanumeric() && tail.is_ascii_alphanumeric() {
                format!("{}{}", char::from(head), char::from(tail))
            } else {
                format!("{:x}{:x}", head >> 4, tail & 0x0f)
            }
        }
    }
}

fn hex_list(values: &[u16]) -> String {
    values.iter().map(|v| format!("{v:04x}")).collect::<Vec<_>>().join(",")
}

fn short_hash(text: &str, empty: bool) -> String {
    if empty { "000000000000".to_owned() } else { hex::encode(&Sha256::digest(text.as_bytes())[..6]) }
}
