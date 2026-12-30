//! Binary Merkle tree with domain-separated leaves and nodes. An unpaired node is promoted as is,
//! never duplicated, so two different leaf lists cannot share a root.

use super::Hash32;
use serde::{Deserialize, Serialize};

fn leaf(hash: &Hash32) -> [u8; 32] {
    *blake3::Hasher::new().update(&[0]).update(&hash.0).finalize().as_bytes()
}

fn node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    *blake3::Hasher::new().update(&[1]).update(left).update(right).finalize().as_bytes()
}

fn next_level(level: &[[u8; 32]]) -> Vec<[u8; 32]> {
    level
        .chunks(2)
        .map(|pair| match pair {
            [l, r] => node(l, r),
            [single] => *single,
            _ => [0; 32],
        })
        .collect()
}

pub fn merkle_root(leaves: &[Hash32]) -> Hash32 {
    let mut level: Vec<_> = leaves.iter().map(leaf).collect();
    while level.len() > 1 {
        level = next_level(&level);
    }
    level.first().map_or(Hash32::ZERO, |h| Hash32(*h))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofStep {
    /// True when the sibling is on the right-hand side.
    pub right: bool,
    pub hash: Hash32,
}

pub fn merkle_proof(leaves: &[Hash32], index: usize) -> Option<Vec<ProofStep>> {
    if index >= leaves.len() {
        return None;
    }
    let mut level: Vec<_> = leaves.iter().map(leaf).collect();
    let mut at = index;
    let mut path = Vec::new();
    while level.len() > 1 {
        if let Some(sibling) = level.get(at ^ 1) {
            path.push(ProofStep { right: at % 2 == 0, hash: Hash32(*sibling) });
        }
        level = next_level(&level);
        at /= 2;
    }
    Some(path)
}

/// Recomputes the root from an entry hash and its proof.
pub fn fold_proof(entry: &Hash32, path: &[ProofStep]) -> Hash32 {
    let root = path.iter().fold(leaf(entry), |acc, step| {
        if step.right { node(&acc, &step.hash.0) } else { node(&step.hash.0, &acc) }
    });
    Hash32(root)
}
