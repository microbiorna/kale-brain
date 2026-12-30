//! Finds ClientHello messages in passing traffic: reassembles the start of TCP streams and the
//! CRYPTO stream of QUIC Initial packets.

use crate::{
    quic,
    tls::{self, Carrier, ClientHello, Scan},
};
use kale_core::Timestamp;
use std::{collections::HashMap, net::IpAddr, time::Duration};

const MAX_FLOWS: usize = 4096;
const TIMEOUT: Duration = Duration::from_secs(10);

pub type FlowTuple = (IpAddr, u16, IpAddr, u16);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hello {
    pub sni: Option<String>,
    pub ja4: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HelloStatus {
    Found(Hello),
    /// The beginning of a handshake whose server name is not known yet.
    Pending,
    None,
}

struct TcpStart {
    ts: Timestamp,
    first_seq: u32,
    bytes: Vec<u8>,
}

struct QuicStart {
    ts: Timestamp,
    dcid: Vec<u8>,
    stream: Vec<Option<u8>>,
}

#[derive(Default)]
pub struct HelloTracker {
    tcp: HashMap<FlowTuple, TcpStart>,
    quic: HashMap<FlowTuple, QuicStart>,
}

impl HelloTracker {
    pub fn tcp(&mut self, ts: Timestamp, flow: FlowTuple, seq: u32, payload: &[u8]) -> HelloStatus {
        if payload.is_empty() {
            return HelloStatus::None;
        }
        let started = self.tcp.contains_key(&flow);
        if !started && (payload[0] != 0x16 || payload.get(1).is_some_and(|v| *v != 3)) {
            return HelloStatus::None;
        }
        self.make_room(ts);
        let state =
            self.tcp.entry(flow).or_insert_with(|| TcpStart { ts, first_seq: seq, bytes: Vec::new() });
        // Accept in-order data, tolerate retransmissions, wait for anything that leaves a gap.
        let offset = seq.wrapping_sub(state.first_seq) as usize;
        if offset > state.bytes.len() {
            return HelloStatus::Pending;
        }
        if let Some(fresh) = payload.get(state.bytes.len() - offset..) {
            state.bytes.extend_from_slice(fresh);
        }
        match tls::scan_stream(&state.bytes) {
            Scan::Incomplete if state.bytes.len() <= tls::MAX_HELLO => HelloStatus::Pending,
            Scan::Complete(hello) => {
                self.tcp.remove(&flow);
                HelloStatus::Found(summary(&hello, Carrier::Tcp))
            }
            _ => {
                self.tcp.remove(&flow);
                HelloStatus::None
            }
        }
    }

    pub fn quic(&mut self, ts: Timestamp, flow: FlowTuple, payload: &[u8]) -> HelloStatus {
        // Long header, fixed bit, plausible size: cheap rejection before any key derivation.
        if payload.first().is_none_or(|b| b & 0xc0 != 0xc0) || payload.len() < 64 {
            return HelloStatus::None;
        }
        let known = self.quic.get(&flow).map(|s| s.dcid.clone());
        let Some(initial) = quic::open_initials(payload, known.as_deref()) else { return HelloStatus::None };
        self.make_room(ts);
        let state =
            self.quic.entry(flow).or_insert_with(|| QuicStart { ts, dcid: initial.dcid, stream: Vec::new() });
        for chunk in initial.chunks {
            let end = chunk.offset + chunk.data.len();
            if end > tls::MAX_HELLO {
                continue;
            }
            if state.stream.len() < end {
                state.stream.resize(end, None);
            }
            for (slot, byte) in state.stream[chunk.offset..end].iter_mut().zip(chunk.data) {
                *slot = Some(byte);
            }
        }
        let contiguous: Vec<u8> = state.stream.iter().map_while(|b| *b).collect();
        match tls::scan_handshake(&contiguous) {
            Scan::Incomplete => HelloStatus::Pending,
            Scan::Complete(hello) => {
                self.quic.remove(&flow);
                HelloStatus::Found(summary(&hello, Carrier::Quic))
            }
            Scan::NotTls => {
                self.quic.remove(&flow);
                HelloStatus::None
            }
        }
    }

    fn make_room(&mut self, now: Timestamp) {
        if self.tcp.len() + self.quic.len() >= MAX_FLOWS {
            self.tcp.retain(|_, s| now.since(s.ts) < TIMEOUT);
            self.quic.retain(|_, s| now.since(s.ts) < TIMEOUT);
        }
        // Still full: somebody is opening handshakes and abandoning them. Start over.
        if self.tcp.len() + self.quic.len() >= MAX_FLOWS {
            self.tcp.clear();
            self.quic.clear();
        }
    }
}

fn summary(hello: &ClientHello, carrier: Carrier) -> Hello {
    Hello { sni: hello.sni.clone(), ja4: hello.ja4(carrier) }
}
