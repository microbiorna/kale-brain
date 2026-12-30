//! QUIC Initial packets (RFC 9001, RFC 9369). Their protection keys are derived from public header
//! fields, so a passive observer can read the ClientHello inside and learn the server name and
//! fingerprint of HTTP/3 traffic as well.

use crate::packet::be32;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes_gcm::{Aes128Gcm, aead::Aead};
use hkdf::Hkdf;
use sha2::Sha256;

const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc,
    0xbb, 0x7f, 0x0a,
];
const SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9,
    0xbd, 0x2e, 0xd9,
];
const V1: u32 = 1;
const V2: u32 = 0x6b33_43cf;

pub struct InitialKeys {
    pub key: [u8; 16],
    pub iv: [u8; 12],
    pub hp: [u8; 16],
}

/// Client Initial keys for a destination connection id.
pub fn client_keys(version: u32, dcid: &[u8]) -> Option<InitialKeys> {
    let (salt, prefix) = match version {
        V1 => (&SALT_V1, "quic"),
        V2 => (&SALT_V2, "quicv2"),
        _ => return None,
    };
    let initial = Hkdf::<Sha256>::new(Some(salt), dcid);
    let mut secret = [0u8; 32];
    expand_label(&initial, "client in", &mut secret)?;
    let client = Hkdf::<Sha256>::from_prk(&secret).ok()?;
    let mut keys = InitialKeys { key: [0; 16], iv: [0; 12], hp: [0; 16] };
    expand_label(&client, &format!("{prefix} key"), &mut keys.key)?;
    expand_label(&client, &format!("{prefix} iv"), &mut keys.iv)?;
    expand_label(&client, &format!("{prefix} hp"), &mut keys.hp)?;
    Some(keys)
}

fn expand_label(hkdf: &Hkdf<Sha256>, label: &str, out: &mut [u8]) -> Option<()> {
    let mut info = Vec::with_capacity(20);
    info.extend_from_slice(&u16::try_from(out.len()).ok()?.to_be_bytes());
    info.push(u8::try_from(6 + label.len()).ok()?);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label.as_bytes());
    info.push(0);
    hkdf.expand(&info, out).ok()
}

/// Header protection mask for a 16-byte ciphertext sample.
fn mask(hp: &[u8; 16], sample: &[u8]) -> Option<[u8; 5]> {
    let mut block: aes::Block = <[u8; 16]>::try_from(sample).ok()?.into();
    aes::Aes128::new(&(*hp).into()).encrypt_block(&mut block);
    Some([block[0], block[1], block[2], block[3], block[4]])
}

fn nonce(iv: &[u8; 12], packet_number: u32) -> [u8; 12] {
    let mut out = *iv;
    for (slot, byte) in out[8..].iter_mut().zip(packet_number.to_be_bytes()) {
        *slot ^= byte;
    }
    out
}

fn varint(b: &[u8], at: &mut usize) -> Option<u64> {
    let first = *b.get(*at)?;
    let len = 1usize << (first >> 6);
    let bytes = b.get(*at..*at + len)?;
    *at += len;
    Some(bytes[1..].iter().fold(u64::from(first & 0x3f), |acc, b| acc << 8 | u64::from(*b)))
}

fn varint_usize(b: &[u8], at: &mut usize) -> Option<usize> {
    usize::try_from(varint(b, at)?).ok().filter(|v| *v <= 65_535)
}

/// A piece of the client's CRYPTO stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CryptoChunk {
    pub offset: usize,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Initial {
    pub dcid: Vec<u8>,
    pub chunks: Vec<CryptoChunk>,
}

/// Decrypts every client Initial packet in a UDP datagram. `original_dcid` overrides the
/// connection id used for key derivation once the server has chosen its own.
pub fn open_initials(datagram: &[u8], original_dcid: Option<&[u8]>) -> Option<Initial> {
    let mut rest = datagram;
    let mut out: Option<Initial> = None;
    // Coalesced packets: a datagram may hold several.
    for _ in 0..4 {
        let Some((dcid, chunks, consumed)) = open_one(rest, original_dcid) else { break };
        out.get_or_insert_with(|| Initial { dcid, chunks: Vec::new() }).chunks.extend(chunks);
        rest = rest.get(consumed..).unwrap_or_default();
    }
    out
}

fn open_one(b: &[u8], original_dcid: Option<&[u8]>) -> Option<(Vec<u8>, Vec<CryptoChunk>, usize)> {
    let first = *b.first()?;
    // Long header with the fixed bit.
    if first & 0xc0 != 0xc0 {
        return None;
    }
    let version = be32(b, 1)?;
    let kind = (first >> 4) & 0x03;
    if !matches!((version, kind), (V1, 0) | (V2, 1)) {
        return None;
    }
    let mut at = 5;
    let connection_id = |at: &mut usize| -> Option<&[u8]> {
        let len = usize::from(*b.get(*at)?);
        let id = b.get(*at + 1..*at + 1 + len).filter(|_| len <= 20)?;
        *at += 1 + len;
        Some(id)
    };
    let dcid = connection_id(&mut at)?;
    connection_id(&mut at)?;
    let token = varint_usize(b, &mut at)?;
    at = at.checked_add(token)?;
    let length = varint_usize(b, &mut at)?;
    let end = at.checked_add(length).filter(|end| *end <= b.len())?;

    let keys = client_keys(version, original_dcid.unwrap_or(dcid))?;
    let mask = mask(&keys.hp, b.get(at + 4..at + 20)?)?;
    let opened_first = first ^ (mask[0] & 0x0f);
    let pn_len = usize::from(opened_first & 0x03) + 1;
    let mut header = b.get(..at + pn_len)?.to_vec();
    header[0] = opened_first;
    let mut packet_number = 0u32;
    for i in 0..pn_len {
        header[at + i] ^= mask[1 + i];
        packet_number = packet_number << 8 | u32::from(header[at + i]);
    }
    let sealed = b.get(at + pn_len..end)?;
    let cipher = Aes128Gcm::new(&keys.key.into());
    let payload = aes_gcm::aead::Payload { msg: sealed, aad: &header };
    let plain = cipher.decrypt(&nonce(&keys.iv, packet_number).into(), payload).ok()?;
    Some((dcid.to_vec(), crypto_chunks(&plain), end))
}

fn crypto_chunks(b: &[u8]) -> Vec<CryptoChunk> {
    let mut chunks = Vec::new();
    let mut at = 0;
    while let Some(kind) = b.get(at) {
        at += 1;
        match kind {
            // PADDING and PING
            0x00 | 0x01 => {}
            0x06 => {
                let Some((offset, len)) = varint_usize(b, &mut at).zip(varint_usize(b, &mut at)) else {
                    break;
                };
                let Some(data) = b.get(at..at + len) else { break };
                chunks.push(CryptoChunk { offset, data: data.to_vec() });
                at += len;
            }
            0x02 | 0x03 => {
                // ACK: largest, delay, range count, first range, then pairs.
                let mut skip = || varint(b, &mut at);
                let (Some(_), Some(_), Some(ranges), Some(_)) = (skip(), skip(), skip(), skip()) else {
                    break;
                };
                if ranges > 64 || (0..ranges * 2).any(|_| skip().is_none()) {
                    break;
                }
            }
            _ => break,
        }
    }
    chunks
}

/// Protects a client Initial packet. Used by the packet crafter so that the twin and the tests
/// exercise the real decryption path.
pub fn seal_initial(version: u32, dcid: &[u8], packet_number: u32, frames: &[u8]) -> Option<Vec<u8>> {
    let keys = client_keys(version, dcid)?;
    let kind: u8 = if version == V2 { 1 } else { 0 };
    let mut header = vec![0xc0 | kind << 4 | 0x03];
    header.extend_from_slice(&version.to_be_bytes());
    header.push(u8::try_from(dcid.len()).ok()?);
    header.extend_from_slice(dcid);
    header.push(0);
    header.push(0);
    let length = u16::try_from(4 + frames.len() + 16).ok().filter(|l| *l < 0x4000)?;
    header.extend_from_slice(&(length | 0x4000).to_be_bytes());
    let pn_at = header.len();
    header.extend_from_slice(&packet_number.to_be_bytes());
    let cipher = Aes128Gcm::new(&keys.key.into());
    let payload = aes_gcm::aead::Payload { msg: frames, aad: &header };
    let sealed = cipher.encrypt(&nonce(&keys.iv, packet_number).into(), payload).ok()?;
    let mask = mask(&keys.hp, sealed.get(..16)?)?;
    header[0] ^= mask[0] & 0x0f;
    for i in 0..4 {
        header[pn_at + i] ^= mask[1 + i];
    }
    header.extend_from_slice(&sealed);
    Some(header)
}
