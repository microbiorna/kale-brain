//! Internal port scan detection over a sliding window of connection attempts.

use super::Cooldown;
use kale_core::{DeviceId, EventKind, Timestamp};
use std::{
    collections::{BTreeSet, HashMap, VecDeque},
    net::IpAddr,
    time::Duration,
};

const WINDOW: Duration = Duration::from_secs(60);
/// Distinct ports on one host.
const VERTICAL: usize = 12;
/// Distinct hosts on the same port.
const HORIZONTAL: usize = 8;
const MAX_ATTEMPTS: usize = 4096;

struct Attempt {
    ts: Timestamp,
    dst: IpAddr,
    port: u16,
}

pub struct ScanDetector {
    attempts: HashMap<DeviceId, VecDeque<Attempt>>,
    cooldown: Cooldown<DeviceId>,
}

impl Default for ScanDetector {
    fn default() -> Self {
        Self { attempts: HashMap::new(), cooldown: Cooldown::new(Duration::from_secs(60)) }
    }
}

impl ScanDetector {
    /// Records the opening packet of a connection to an internal address.
    pub fn observe(&mut self, ts: Timestamp, source: &DeviceId, dst: IpAddr, port: u16) -> Option<EventKind> {
        let attempts = self.attempts.entry(source.clone()).or_default();
        // Retries of the same connection say nothing about scanning.
        if !attempts.iter().rev().take(64).any(|a| a.dst == dst && a.port == port) {
            attempts.push_back(Attempt { ts, dst, port });
        }
        while attempts.len() > MAX_ATTEMPTS || attempts.front().is_some_and(|a| ts.since(a.ts) > WINDOW) {
            attempts.pop_front();
        }
        let mut ports_by_host: HashMap<IpAddr, BTreeSet<u16>> = HashMap::new();
        let mut hosts_by_port: HashMap<u16, BTreeSet<IpAddr>> = HashMap::new();
        for a in attempts.iter() {
            ports_by_host.entry(a.dst).or_default().insert(a.port);
            hosts_by_port.entry(a.port).or_default().insert(a.dst);
        }
        let vertical = ports_by_host.values().any(|p| p.len() >= VERTICAL);
        let horizontal = hosts_by_port.values().any(|h| h.len() >= HORIZONTAL);
        if !(vertical || horizontal) || !self.cooldown.ready(source.clone(), ts) {
            return None;
        }
        let first_target = attempts.front()?.dst;
        Some(EventKind::PortScan {
            first_target,
            hosts: ports_by_host.len() as u32,
            ports: hosts_by_port.len() as u32,
            sample_ports: hosts_by_port
                .keys()
                .copied()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .take(12)
                .collect(),
        })
    }
}
