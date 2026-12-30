//! Tamper-evident ledger.
//!
//! Every event, incident and response decision becomes an entry. Entries are chained with BLAKE3,
//! each entry hash is signed with Ed25519, and every [`CHECKPOINT_EVERY`] entries a Merkle root is
//! sealed so single entries can be proven without handing over the whole history. A separately
//! signed head detects removal of the newest entries, which a hash chain alone cannot see.

mod bundle;
mod merkle;
mod store;
mod verify;

pub use bundle::{BundleError, BundleReport, EvidenceBundle, InclusionProof, verify_bundle};
pub use merkle::{ProofStep, fold_proof, merkle_proof, merkle_root};
pub use store::{FileStore, LedgerReader, LedgerStore, MemoryStore};
pub use verify::{Fault, FaultKind, VerifyReport, verify_reader};

use crate::time::Timestamp;
pub use ed25519_dalek::VerifyingKey;
use ed25519_dalek::{Signature, Signer, SigningKey};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use std::{fmt, io, path::Path};
use zeroize::Zeroizing;

pub const CHECKPOINT_EVERY: usize = 64;
const ENTRY_CONTEXT: &str = "KALE-BRAIN 2026-12-28 ledger entry v1";
const PAYLOAD_CONTEXT: &str = "KALE-BRAIN 2026-12-28 ledger payload v1";
const ENTRY_SIG_PREFIX: &[u8] = b"KALE-LEDGER-ENTRY-V1";
const HEAD_SIG_PREFIX: &[u8] = b"KALE-LEDGER-HEAD-V1";

macro_rules! hex_bytes {
    ($name:ident, $len:literal) => {
        #[derive(Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name(pub [u8; $len]);

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&hex::encode(self.0))
            }
        }
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(self, f)
            }
        }
        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(&hex::encode(self.0))
            }
        }
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let text = String::deserialize(d)?;
                let mut out = [0u8; $len];
                hex::decode_to_slice(&text, &mut out).map_err(de::Error::custom)?;
                Ok(Self(out))
            }
        }
    };
}

hex_bytes!(Hash32, 32);
hex_bytes!(Sig64, 64);

impl Hash32 {
    pub const ZERO: Self = Self([0; 32]);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordKind {
    Event = 1,
    Incident = 2,
    Action = 3,
    Admin = 4,
    System = 5,
    Checkpoint = 6,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub seq: u64,
    /// When it happened, in event time.
    pub ts: Timestamp,
    /// When it was written, in wall-clock time.
    pub sealed_at: Timestamp,
    pub kind: RecordKind,
    /// Canonical JSON exactly as hashed. Kept as text so that any verifier, including the browser,
    /// hashes the same bytes.
    pub payload: String,
    pub prev_hash: Hash32,
    pub hash: Hash32,
    pub sig: Sig64,
}

impl LedgerEntry {
    pub fn compute_hash(&self) -> Hash32 {
        let payload = blake3::derive_key(PAYLOAD_CONTEXT, self.payload.as_bytes());
        let mut hasher = blake3::Hasher::new_derive_key(ENTRY_CONTEXT);
        hasher
            .update(&self.seq.to_le_bytes())
            .update(&self.ts.0.to_le_bytes())
            .update(&self.sealed_at.0.to_le_bytes())
            .update(&[self.kind as u8])
            .update(&self.prev_hash.0)
            .update(&payload);
        Hash32(*hasher.finalize().as_bytes())
    }

    fn signed_bytes(hash: &Hash32) -> Vec<u8> {
        [ENTRY_SIG_PREFIX, &hash.0].concat()
    }

    pub fn signature_is_valid(&self, key: &VerifyingKey) -> bool {
        key.verify_strict(&Self::signed_bytes(&self.hash), &Signature::from_bytes(&self.sig.0)).is_ok()
    }

    pub fn json(&self) -> Option<serde_json::Value> {
        serde_json::from_str(&self.payload).ok()
    }
}

/// Signed statement of how long the ledger is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedHead {
    pub seq: u64,
    pub hash: Hash32,
    pub sig: Sig64,
}

impl SignedHead {
    fn signed_bytes(seq: u64, hash: &Hash32) -> Vec<u8> {
        [HEAD_SIG_PREFIX, &seq.to_le_bytes(), &hash.0].concat()
    }
    pub fn is_valid(&self, key: &VerifyingKey) -> bool {
        let bytes = Self::signed_bytes(self.seq, &self.hash);
        key.verify_strict(&bytes, &Signature::from_bytes(&self.sig.0)).is_ok()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub from: u64,
    pub to: u64,
    pub root: Hash32,
}

#[derive(Debug, thiserror::Error)]
pub enum LedgerError {
    #[error("ledger storage: {0}")]
    Io(#[from] io::Error),
    #[error("ledger payload cannot be serialised: {0}")]
    Payload(#[from] serde_json::Error),
    #[error("ledger key: {0}")]
    Key(String),
}

/// Holds the signing key. The secret never leaves this type.
pub struct LedgerSigner {
    key: SigningKey,
}

impl LedgerSigner {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self { key: SigningKey::from_bytes(&seed) }
    }

    pub fn generate() -> Result<Self, LedgerError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(seed.as_mut()).map_err(|e| LedgerError::Key(e.to_string()))?;
        Ok(Self::from_seed(*seed))
    }

    /// Loads the key from `path`, creating it with owner-only permissions on first use.
    pub fn load_or_create(path: &Path) -> Result<Self, LedgerError> {
        match std::fs::read_to_string(path) {
            Ok(text) => {
                let mut seed = Zeroizing::new([0u8; 32]);
                hex::decode_to_slice(text.trim(), seed.as_mut())
                    .map_err(|_| LedgerError::Key(format!("{} is not a 32-byte hex key", path.display())))?;
                Ok(Self::from_seed(*seed))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let signer = Self::generate()?;
                let text = Zeroizing::new(hex::encode(signer.key.to_bytes()));
                store::write_private(path, text.as_bytes())?;
                Ok(signer)
            }
            Err(e) => Err(e.into()),
        }
    }

    pub fn public_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }
    pub fn public_key_hex(&self) -> String {
        hex::encode(self.key.verifying_key().to_bytes())
    }
    fn sign(&self, bytes: &[u8]) -> Sig64 {
        Sig64(self.key.sign(bytes).to_bytes())
    }
}

pub fn parse_public_key(text: &str) -> Option<VerifyingKey> {
    let mut bytes = [0u8; 32];
    hex::decode_to_slice(text.trim(), &mut bytes).ok()?;
    VerifyingKey::from_bytes(&bytes).ok()
}

pub struct Ledger {
    signer: LedgerSigner,
    store: Box<dyn LedgerStore>,
    prev_hash: Hash32,
    next_seq: u64,
    /// Hashes since (and including) the previous checkpoint.
    open_segment: Vec<Hash32>,
    segment_start: u64,
}

impl Ledger {
    /// Continues an existing ledger or starts a new one. The caller should run [`verify_reader`]
    /// when the history matters; opening only reads the tail.
    pub fn open(store: Box<dyn LedgerStore>, signer: LedgerSigner) -> Result<Self, LedgerError> {
        let len = store.len();
        let mut ledger = Self {
            signer,
            store,
            prev_hash: Hash32::ZERO,
            next_seq: len,
            open_segment: Vec::new(),
            segment_start: 0,
        };
        if len == 0 {
            return Ok(ledger);
        }
        let tail_from = len.saturating_sub(CHECKPOINT_EVERY as u64 + 1);
        let tail = ledger.store.read(tail_from, CHECKPOINT_EVERY + 1)?;
        let start = tail.iter().rposition(|e| e.kind == RecordKind::Checkpoint).unwrap_or(0);
        ledger.segment_start = tail.get(start).map_or(0, |e| e.seq);
        ledger.open_segment = tail[start..].iter().map(|e| e.hash).collect();
        ledger.prev_hash = tail.last().map_or(Hash32::ZERO, |e| e.hash);
        Ok(ledger)
    }

    pub fn in_memory(signer: LedgerSigner) -> Self {
        Self {
            signer,
            store: Box::new(MemoryStore::default()),
            prev_hash: Hash32::ZERO,
            next_seq: 0,
            open_segment: Vec::new(),
            segment_start: 0,
        }
    }

    pub fn append<T: Serialize>(
        &mut self,
        kind: RecordKind,
        ts: Timestamp,
        sealed_at: Timestamp,
        payload: &T,
    ) -> Result<LedgerEntry, LedgerError> {
        // Going through `Value` sorts object keys, which makes the text canonical.
        let payload = serde_json::to_string(&serde_json::to_value(payload)?)?;
        let entry = self.seal(kind, ts, sealed_at, payload)?;
        if kind != RecordKind::Checkpoint && self.open_segment.len() >= CHECKPOINT_EVERY {
            self.checkpoint(ts, sealed_at)?;
        }
        Ok(entry)
    }

    fn seal(
        &mut self,
        kind: RecordKind,
        ts: Timestamp,
        sealed_at: Timestamp,
        payload: String,
    ) -> Result<LedgerEntry, LedgerError> {
        let mut entry = LedgerEntry {
            seq: self.next_seq,
            ts,
            sealed_at,
            kind,
            payload,
            prev_hash: self.prev_hash,
            hash: Hash32::ZERO,
            sig: Sig64([0; 64]),
        };
        entry.hash = entry.compute_hash();
        entry.sig = self.signer.sign(&LedgerEntry::signed_bytes(&entry.hash));
        self.store.append(&entry)?;
        self.prev_hash = entry.hash;
        self.next_seq += 1;
        self.open_segment.push(entry.hash);
        Ok(entry)
    }

    /// Seals a Merkle root over everything since the previous checkpoint, inclusive.
    pub fn checkpoint(&mut self, ts: Timestamp, sealed_at: Timestamp) -> Result<LedgerEntry, LedgerError> {
        let body = Checkpoint {
            from: self.segment_start,
            to: self.next_seq.saturating_sub(1),
            root: merkle_root(&self.open_segment),
        };
        let payload = serde_json::to_string(&serde_json::to_value(&body)?)?;
        let entry = self.seal(RecordKind::Checkpoint, ts, sealed_at, payload)?;
        self.open_segment = vec![entry.hash];
        self.segment_start = entry.seq;
        Ok(entry)
    }

    /// Flushes entries, then the signed head. The order matters: after a crash the head may lag
    /// behind the entries, but it can never be ahead of them, so "head ahead" always means tampering.
    pub fn sync(&mut self) -> Result<(), LedgerError> {
        self.store.sync()?;
        if let Some(head) = self.head() {
            self.store.save_head(&head)?;
        }
        Ok(())
    }

    pub fn head(&self) -> Option<SignedHead> {
        let seq = self.next_seq.checked_sub(1)?;
        let sig = self.signer.sign(&SignedHead::signed_bytes(seq, &self.prev_hash));
        Some(SignedHead { seq, hash: self.prev_hash, sig })
    }

    pub fn len(&self) -> u64 {
        self.next_seq
    }
    pub fn is_empty(&self) -> bool {
        self.next_seq == 0
    }
    pub fn read(&self, from: u64, limit: usize) -> Result<Vec<LedgerEntry>, LedgerError> {
        Ok(self.store.read(from, limit)?)
    }
    pub fn public_key(&self) -> VerifyingKey {
        self.signer.public_key()
    }
    pub fn public_key_hex(&self) -> String {
        self.signer.public_key_hex()
    }

    /// Independent read handle for verification without blocking writers.
    pub fn reader(&self) -> Result<Box<dyn LedgerReader>, LedgerError> {
        Ok(self.store.reader()?)
    }

    pub fn verify(&self) -> Result<VerifyReport, LedgerError> {
        Ok(verify_reader(self.reader()?.as_ref(), &self.public_key(), self.head())?)
    }

    /// Answers a witness that remembers an older head: does today's ledger still contain it?
    pub fn contains(&self, seq: u64, hash: &Hash32) -> Result<bool, LedgerError> {
        Ok(self.store.read(seq, 1)?.first().is_some_and(|e| e.seq == seq && &e.hash == hash))
    }
}
