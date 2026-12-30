use super::{Checkpoint, Hash32, LedgerEntry, LedgerReader, RecordKind, SignedHead, merkle_root};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use std::io;

const CHUNK: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FaultKind {
    /// A line is not a ledger entry any more.
    Malformed,
    Sequence,
    /// An entry was removed, inserted or reordered.
    BrokenLink,
    /// The content no longer matches its hash.
    Content,
    Signature,
    Checkpoint,
    HeadSignature,
    /// The signed head points past the end: the newest entries were deleted.
    Truncated,
    /// The entry at the head position is not the one that was signed.
    HeadMismatch,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fault {
    pub seq: u64,
    pub kind: FaultKind,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyReport {
    pub ok: bool,
    pub entries: u64,
    pub checkpoints: u64,
    pub head: Option<Hash32>,
    pub public_key: String,
    pub fault: Option<Fault>,
}

/// Verifies the full history: links, content, signatures, Merkle roots and the signed head.
/// `live_head` is the writer's current head; the stored head is always checked as well.
pub fn verify_reader(
    reader: &dyn LedgerReader,
    key: &VerifyingKey,
    live_head: Option<SignedHead>,
) -> io::Result<VerifyReport> {
    let mut state =
        Walker { prev: Hash32::ZERO, next: 0, segment: Vec::new(), segment_start: 0, checkpoints: 0 };
    let mut fault = None;
    let heads: Vec<SignedHead> = match reader.load_head() {
        Ok(stored) => stored.into_iter().chain(live_head).collect(),
        Err(e) if e.kind() == io::ErrorKind::InvalidData => {
            fault = Some(Fault { seq: reader.len(), kind: FaultKind::HeadSignature });
            Vec::new()
        }
        Err(e) => return Err(e),
    };
    let mut head_hashes: Vec<Option<Hash32>> = vec![None; heads.len()];

    while fault.is_none() && state.next < reader.len() {
        let chunk = match reader.read(state.next, CHUNK) {
            Ok(chunk) => chunk,
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                fault = Some(locate_malformed(reader, state.next, key, &mut state));
                break;
            }
            Err(e) => return Err(e),
        };
        if chunk.is_empty() {
            break;
        }
        fault = state.walk(&chunk, key);
        for (slot, head) in head_hashes.iter_mut().zip(&heads) {
            if let Some(entry) = chunk.iter().find(|e| e.seq == head.seq) {
                *slot = Some(entry.hash);
            }
        }
    }

    if fault.is_none() {
        fault = heads.iter().zip(&head_hashes).find_map(|(head, seen)| {
            let kind = match seen {
                _ if !head.is_valid(key) => FaultKind::HeadSignature,
                None => FaultKind::Truncated,
                Some(hash) if *hash != head.hash => FaultKind::HeadMismatch,
                Some(_) => return None,
            };
            Some(Fault { seq: head.seq, kind })
        });
    }
    Ok(VerifyReport {
        ok: fault.is_none(),
        entries: state.next,
        checkpoints: state.checkpoints,
        head: (state.next > 0).then_some(state.prev),
        public_key: hex::encode(key.to_bytes()),
        fault,
    })
}

/// Walks up to the first undecodable line so that earlier faults are not masked by it.
fn locate_malformed(reader: &dyn LedgerReader, from: u64, key: &VerifyingKey, state: &mut Walker) -> Fault {
    for seq in from..reader.len() {
        match reader.read(seq, 1) {
            Ok(entries) => {
                if let Some(fault) = state.walk(&entries, key) {
                    return fault;
                }
            }
            Err(_) => return Fault { seq, kind: FaultKind::Malformed },
        }
    }
    Fault { seq: from, kind: FaultKind::Malformed }
}

struct Walker {
    prev: Hash32,
    next: u64,
    segment: Vec<Hash32>,
    segment_start: u64,
    checkpoints: u64,
}

impl Walker {
    fn walk(&mut self, entries: &[LedgerEntry], key: &VerifyingKey) -> Option<Fault> {
        let mut chain_fault = None;
        for entry in entries {
            if let Err(kind) = self.link(entry) {
                chain_fault = Some(Fault { seq: self.next, kind });
                break;
            }
        }
        // Report whichever fault comes first in the ledger.
        let signature_fault =
            first_bad_signature(entries, key).map(|seq| Fault { seq, kind: FaultKind::Signature });
        match (chain_fault, signature_fault) {
            (Some(a), Some(b)) => Some(if b.seq < a.seq { b } else { a }),
            (a, b) => a.or(b),
        }
    }

    fn link(&mut self, entry: &LedgerEntry) -> Result<(), FaultKind> {
        if entry.seq != self.next {
            return Err(FaultKind::Sequence);
        }
        if entry.prev_hash != self.prev {
            return Err(FaultKind::BrokenLink);
        }
        if entry.compute_hash() != entry.hash {
            return Err(FaultKind::Content);
        }
        if entry.kind == RecordKind::Checkpoint {
            let sealed: Checkpoint =
                serde_json::from_str(&entry.payload).map_err(|_| FaultKind::Checkpoint)?;
            let expected = Checkpoint {
                from: self.segment_start,
                to: entry.seq.saturating_sub(1),
                root: merkle_root(&self.segment),
            };
            if sealed != expected {
                return Err(FaultKind::Checkpoint);
            }
            self.checkpoints += 1;
            self.segment.clear();
            self.segment_start = entry.seq;
        }
        self.segment.push(entry.hash);
        self.prev = entry.hash;
        self.next += 1;
        Ok(())
    }
}

fn first_bad_signature(entries: &[LedgerEntry], key: &VerifyingKey) -> Option<u64> {
    let bad_in = |part: &[LedgerEntry]| part.iter().find(|e| !e.signature_is_valid(key)).map(|e| e.seq);
    let workers = std::thread::available_parallelism().map_or(1, usize::from).min(8);
    if entries.len() < 128 || workers == 1 {
        return bad_in(entries);
    }
    std::thread::scope(|scope| {
        let handles: Vec<_> = entries
            .chunks(entries.len().div_ceil(workers))
            .map(|part| scope.spawn(move || bad_in(part)))
            .collect();
        // A worker that died could not vouch for its part, so its first entry counts as bad.
        handles
            .into_iter()
            .enumerate()
            .filter_map(|(i, h)| {
                h.join().unwrap_or_else(|_| entries.get(i * entries.len().div_ceil(workers)).map(|e| e.seq))
            })
            .min()
    })
}
