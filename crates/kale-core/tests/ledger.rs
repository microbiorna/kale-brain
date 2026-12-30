#![allow(clippy::unwrap_used)]

mod common;

use common::*;
use kale_core::{ledger::*, time::Timestamp};
use proptest::prelude::*;
use serde_json::json;
use std::{fs, path::Path};

fn fill(ledger: &mut Ledger, n: u64) {
    for i in 0..n {
        ledger
            .append(
                RecordKind::Event,
                Timestamp(i as i64),
                Timestamp(i as i64),
                &json!({"z": i, "a": "ğüşİöç"}),
            )
            .unwrap();
    }
}

fn file_ledger(path: &Path, seed: u8) -> Ledger {
    Ledger::open(Box::new(FileStore::open(path).unwrap()), LedgerSigner::from_seed([seed; 32])).unwrap()
}

/// Opens and verifies the way the service does at start-up: against the stored head only.
fn verify_file(path: &Path, seed: u8) -> VerifyReport {
    let store = FileStore::open(path).unwrap();
    verify_reader(&store, &LedgerSigner::from_seed([seed; 32]).public_key(), None).unwrap()
}

#[test]
fn chain_verifies_and_continues_after_reopening() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger/ledger.jsonl");
    let mut ledger = file_ledger(&path, 1);
    fill(&mut ledger, 150);
    ledger.sync().unwrap();
    drop(ledger);
    let mut ledger = file_ledger(&path, 1);
    fill(&mut ledger, 150);
    ledger.sync().unwrap();
    let report = ledger.verify().unwrap();
    assert!(report.ok, "{:?}", report.fault);
    assert_eq!(report.entries, ledger.len());
    assert_eq!(
        report.checkpoints,
        300 / (CHECKPOINT_EVERY as u64 - 1),
        "checkpoints continue across restarts"
    );
    assert!(verify_file(&path, 1).ok);
    let mid = ledger.read(42, 1).unwrap().remove(0);
    assert!(ledger.contains(42, &mid.hash).unwrap());
    assert!(!ledger.contains(43, &mid.hash).unwrap());
}

#[test]
fn canonical_payload_sorts_keys() {
    let mut ledger = Ledger::in_memory(LedgerSigner::from_seed([1; 32]));
    let entry = ledger
        .append(RecordKind::Admin, Timestamp(1), Timestamp(2), &json!({"b": 1, "a": {"d": 1.5, "c": null}}))
        .unwrap();
    assert_eq!(entry.payload, r#"{"a":{"c":null,"d":1.5},"b":1}"#);
}

#[test]
fn deleting_the_newest_entries_is_detected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.jsonl");
    let mut ledger = file_ledger(&path, 1);
    fill(&mut ledger, 20);
    ledger.sync().unwrap();
    let text = fs::read_to_string(&path).unwrap();
    let kept: String = text.lines().take(15).map(|l| format!("{l}\n")).collect();
    fs::write(&path, kept).unwrap();
    assert_eq!(verify_file(&path, 1).fault, Some(Fault { seq: 19, kind: FaultKind::Truncated }));
}

#[test]
fn a_torn_last_line_after_a_crash_is_recovered_not_reported_as_tampering() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.jsonl");
    let mut ledger = file_ledger(&path, 1);
    fill(&mut ledger, 10);
    ledger.sync().unwrap();
    drop(ledger);
    let mut bytes = fs::read(&path).unwrap();
    bytes.extend_from_slice(br#"{"seq":10,"ts":10,"sea"#);
    fs::write(&path, bytes).unwrap();
    let store = FileStore::open(&path).unwrap();
    assert!(store.recovered_torn_tail());
    let mut ledger = Ledger::open(Box::new(store), LedgerSigner::from_seed([1; 32])).unwrap();
    fill(&mut ledger, 5);
    assert!(ledger.verify().unwrap().ok);
    assert_eq!(ledger.len(), 15);
}

#[test]
fn cosmetic_edits_that_keep_the_value_are_still_edits() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.jsonl");
    let mut ledger = file_ledger(&path, 1);
    fill(&mut ledger, 6);
    ledger.sync().unwrap();
    let text = fs::read_to_string(&path).unwrap();
    let at = text.find("\"hash\":\"").unwrap() + 8;
    let letter = at + text[at..].find(|c: char| c.is_ascii_lowercase()).unwrap();
    let mut edited = text.clone().into_bytes();
    edited[letter] = edited[letter].to_ascii_uppercase();
    fs::write(&path, &edited).unwrap();
    assert_eq!(verify_file(&path, 1).fault, Some(Fault { seq: 0, kind: FaultKind::Malformed }));
    fs::write(&path, text.replacen("{\"seq\":3,", "{ \"seq\":3,", 1)).unwrap();
    assert_eq!(verify_file(&path, 1).fault, Some(Fault { seq: 3, kind: FaultKind::Malformed }));
}

#[test]
fn rewriting_history_needs_the_signing_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.jsonl");
    let mut forged = file_ledger(&path, 9);
    fill(&mut forged, 30);
    forged.sync().unwrap();
    let report = verify_file(&path, 1);
    assert_eq!(report.fault.unwrap().kind, FaultKind::Signature);
}

#[test]
fn the_key_file_is_private_and_reused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys/ledger.ed25519");
    let first = LedgerSigner::load_or_create(&path).unwrap().public_key_hex();
    assert_eq!(LedgerSigner::load_or_create(&path).unwrap().public_key_hex(), first);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }
    fs::write(&path, "not a key").unwrap();
    assert!(LedgerSigner::load_or_create(&path).is_err());
}

#[test]
fn evidence_bundle_proves_an_incident_offline_and_rejects_edits() {
    let mut house = House::new(&["Deniz"]);
    for (ms, device, kind) in intrusion() {
        house.event(NIGHT.plus_millis(ms), device, kind);
    }
    house.tick(NIGHT.plus_secs(80));
    let incident = house.standing().remove(0);
    let bundle = house.brain.export_bundle(&incident.id).unwrap().unwrap();
    let key = house.brain.ledger().public_key_hex();
    let text = serde_json::to_string(&bundle).unwrap();
    let bundle: EvidenceBundle = serde_json::from_str(&text).unwrap();

    let report = verify_bundle(&bundle, Some(&key)).unwrap();
    assert_eq!(report.incident.id, incident.id);
    assert_eq!(report.entries, incident.evidence.len() + 1);
    assert_eq!(verify_bundle(&bundle, Some(&"00".repeat(32))), Err(BundleError::UnexpectedKey));

    let mut edited = bundle.clone();
    let at = edited.entries[0].seq;
    edited.entries[0].payload = edited.entries[0].payload.replace("32", "99");
    assert_eq!(verify_bundle(&edited, None), Err(BundleError::Entry(at)));

    let mut missing = bundle.clone();
    let gone = missing.entries.remove(0);
    assert!(gone.seq != missing.incident_seq);
    assert!(matches!(verify_bundle(&missing, None), Err(BundleError::Evidence(_))));

    let mut unproven = bundle.clone();
    unproven.proofs[0].path[0].right ^= true;
    assert!(matches!(verify_bundle(&unproven, None), Err(BundleError::Proof(_))));
    assert!(house.brain.ledger().verify().unwrap().ok);
}

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::with_cases(192) })]

    /// Flip any single byte anywhere in the file: verification must notice.
    #[test]
    fn any_single_byte_change_is_detected(entries in 1u64..90, position in any::<prop::sample::Index>(), mask in 1u8..=255) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.jsonl");
        let mut ledger = file_ledger(&path, 1);
        fill(&mut ledger, entries);
        ledger.sync().unwrap();
        drop(ledger);
        let mut bytes = fs::read(&path).unwrap();
        let at = position.index(bytes.len());
        bytes[at] ^= mask;
        fs::write(&path, &bytes).unwrap();
        prop_assert!(!verify_file(&path, 1).ok, "byte {at} xor {mask:#x} went unnoticed");
    }

    /// Remove, duplicate or swap whole entries: verification must notice.
    #[test]
    fn reordering_or_dropping_entries_is_detected(n in 3usize..80, a in any::<prop::sample::Index>(), op in 0u8..3) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.jsonl");
        let mut ledger = file_ledger(&path, 1);
        fill(&mut ledger, n as u64);
        ledger.sync().unwrap();
        let mut lines: Vec<String> = fs::read_to_string(&path).unwrap().lines().map(str::to_owned).collect();
        let i = a.index(lines.len() - 1);
        match op {
            0 => { lines.remove(i); }
            1 => { let copy = lines[i].clone(); lines.insert(i, copy); }
            _ => lines.swap(i, i + 1),
        }
        fs::write(&path, lines.join("\n") + "\n").unwrap();
        prop_assert!(!verify_file(&path, 1).ok);
    }

    #[test]
    fn merkle_proofs_hold_for_every_leaf_and_only_for_it(n in 1usize..70, pick in any::<prop::sample::Index>()) {
        let leaves: Vec<Hash32> = (0..n).map(|i| Hash32(*blake3::hash(&i.to_le_bytes()).as_bytes())).collect();
        let root = merkle_root(&leaves);
        let i = pick.index(n);
        let path = merkle_proof(&leaves, i).unwrap();
        prop_assert_eq!(fold_proof(&leaves[i], &path), root);
        if n > 1 {
            prop_assert_ne!(fold_proof(&leaves[(i + 1) % n], &path), root);
        }
        prop_assert!(merkle_proof(&leaves, n).is_none());
    }
}
