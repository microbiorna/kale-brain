//! Portable forensic evidence: one incident, its sealed events and Merkle proofs in a single file
//! that can be verified years later without access to KALE.

use super::{
    Checkpoint, Hash32, Ledger, LedgerEntry, LedgerError, ProofStep, RecordKind, SignedHead, fold_proof,
    merkle_proof, merkle_root, parse_public_key,
};
use crate::{incident::Incident, time::Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const FORMAT: &str = "kale-evidence/1";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InclusionProof {
    pub seq: u64,
    pub checkpoint: u64,
    pub path: Vec<ProofStep>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EvidenceBundle {
    pub format: String,
    pub exported_at: Timestamp,
    pub public_key: String,
    /// Sequence number of the entry that holds the incident itself.
    pub incident_seq: u64,
    pub entries: Vec<LedgerEntry>,
    pub proofs: Vec<InclusionProof>,
    pub checkpoints: Vec<LedgerEntry>,
    pub head: SignedHead,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BundleReport {
    pub incident: Incident,
    pub entries: usize,
    pub public_key: String,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum BundleError {
    #[error("unsupported bundle format")]
    Format,
    #[error("the bundle was signed by a different key")]
    UnexpectedKey,
    #[error("entry {0}: content or signature does not match")]
    Entry(u64),
    #[error("entry {0}: not covered by a sealed checkpoint")]
    Proof(u64),
    #[error("the signed ledger head is not valid")]
    Head,
    #[error("the incident record is missing or unreadable")]
    Incident,
    #[error("evidence line for event {0} does not match the sealed event")]
    Evidence(u64),
}

impl Ledger {
    /// Seals the incident as it stands now and exports it with everything it refers to.
    pub fn export_bundle(
        &mut self,
        incident: &Incident,
        now: Timestamp,
    ) -> Result<EvidenceBundle, LedgerError> {
        let sealed = self.append(RecordKind::Incident, incident.updated_at, now, incident)?;
        self.checkpoint(now, now)?;
        self.sync()?;

        let mut wanted: BTreeSet<u64> = incident.evidence.iter().filter_map(|e| e.ledger_seq).collect();
        wanted.insert(sealed.seq);
        let mut bundle = EvidenceBundle {
            format: FORMAT.to_owned(),
            exported_at: now,
            public_key: self.public_key_hex(),
            incident_seq: sealed.seq,
            entries: Vec::new(),
            proofs: Vec::new(),
            checkpoints: Vec::new(),
            head: self.head().ok_or_else(|| LedgerError::Key("empty ledger".into()))?,
        };
        for seq in wanted {
            let Some(checkpoint) = self.checkpoint_covering(seq)? else { continue };
            let Some(body) = checkpoint.json().and_then(|v| serde_json::from_value::<Checkpoint>(v).ok())
            else {
                continue;
            };
            let segment = self.read(body.from, (body.to - body.from + 1) as usize)?;
            let hashes: Vec<Hash32> = segment.iter().map(|e| e.hash).collect();
            debug_assert_eq!(merkle_root(&hashes), body.root);
            let index = (seq - body.from) as usize;
            let (Some(entry), Some(path)) = (segment.get(index), merkle_proof(&hashes, index)) else {
                continue;
            };
            bundle.entries.push(entry.clone());
            bundle.proofs.push(InclusionProof { seq, checkpoint: checkpoint.seq, path });
            if !bundle.checkpoints.iter().any(|c| c.seq == checkpoint.seq) {
                bundle.checkpoints.push(checkpoint);
            }
        }
        Ok(bundle)
    }

    fn checkpoint_covering(&self, seq: u64) -> Result<Option<LedgerEntry>, LedgerError> {
        let mut from = seq + 1;
        while from < self.len() {
            let chunk = self.read(from, super::CHECKPOINT_EVERY + 1)?;
            if chunk.is_empty() {
                break;
            }
            from += chunk.len() as u64;
            if let Some(found) = chunk.into_iter().find(|e| e.kind == RecordKind::Checkpoint) {
                return Ok(Some(found));
            }
        }
        Ok(None)
    }
}

/// Verifies a bundle offline. Pass the expected public key when it is known from another channel;
/// without it the bundle only proves internal consistency.
pub fn verify_bundle(
    bundle: &EvidenceBundle,
    expected_key: Option<&str>,
) -> Result<BundleReport, BundleError> {
    if bundle.format != FORMAT {
        return Err(BundleError::Format);
    }
    let key = parse_public_key(&bundle.public_key).ok_or(BundleError::UnexpectedKey)?;
    if expected_key.is_some_and(|k| !k.trim().eq_ignore_ascii_case(&bundle.public_key)) {
        return Err(BundleError::UnexpectedKey);
    }
    if !bundle.head.is_valid(&key) {
        return Err(BundleError::Head);
    }
    for entry in bundle.entries.iter().chain(&bundle.checkpoints) {
        if entry.compute_hash() != entry.hash
            || !entry.signature_is_valid(&key)
            || entry.seq > bundle.head.seq
        {
            return Err(BundleError::Entry(entry.seq));
        }
    }
    for entry in &bundle.entries {
        let proven = bundle.proofs.iter().filter(|p| p.seq == entry.seq).any(|proof| {
            bundle
                .checkpoints
                .iter()
                .find(|c| c.seq == proof.checkpoint && c.kind == RecordKind::Checkpoint)
                .and_then(|c| serde_json::from_str::<Checkpoint>(&c.payload).ok())
                .is_some_and(|c| fold_proof(&entry.hash, &proof.path) == c.root)
        });
        if !proven {
            return Err(BundleError::Proof(entry.seq));
        }
    }
    let incident: Incident = bundle
        .entries
        .iter()
        .find(|e| e.seq == bundle.incident_seq && e.kind == RecordKind::Incident)
        .and_then(|e| serde_json::from_str(&e.payload).ok())
        .ok_or(BundleError::Incident)?;
    // The human-readable evidence must be exactly what was sealed when it happened.
    for line in &incident.evidence {
        let Some(seq) = line.ledger_seq else { return Err(BundleError::Evidence(line.event_id)) };
        let sealed = bundle
            .entries
            .iter()
            .find(|e| e.seq == seq && e.kind == RecordKind::Event)
            .and_then(LedgerEntry::json);
        let matches = sealed.is_some_and(|v| {
            v["id"] == line.event_id
                && v["ts"] == line.ts.0
                && serde_json::to_value(&line.summary).is_ok_and(|s| v["summary"] == s)
        });
        if !matches {
            return Err(BundleError::Evidence(line.event_id));
        }
    }
    Ok(BundleReport { incident, entries: bundle.entries.len(), public_key: bundle.public_key.clone() })
}
