//! Stateful detectors. Each one watches a single kind of behaviour and keeps bounded state.

pub mod arp;
pub mod dns;
pub mod flow;
pub mod hello;
pub mod scan;

use kale_core::Timestamp;
use std::{collections::HashMap, hash::Hash, time::Duration};

/// Limits how often the same finding is reported.
#[derive(Debug)]
pub struct Cooldown<K> {
    period: Duration,
    last: HashMap<K, Timestamp>,
}

impl<K: Eq + Hash> Cooldown<K> {
    pub fn new(period: Duration) -> Self {
        Self { period, last: HashMap::new() }
    }

    /// True when the key was not reported within the period, and marks it as reported.
    pub fn ready(&mut self, key: K, now: Timestamp) -> bool {
        if self.last.len() > 4096 {
            let period = self.period;
            self.last.retain(|_, t| now.since(*t) < period);
        }
        match self.last.get(&key) {
            Some(t) if now.since(*t) < self.period => false,
            _ => {
                self.last.insert(key, now);
                true
            }
        }
    }
}
