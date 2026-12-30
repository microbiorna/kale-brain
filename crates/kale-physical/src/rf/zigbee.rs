//! Zigbee health. A jammer raises the noise floor for every node at once; a dead battery or a
//! closed metal door affects one. The monitor therefore judges each node against its own history
//! and then asks how many nodes degraded together.

use kale_core::{DeviceId, EventDraft, EventKind, Timestamp};
use serde::Serialize;
use std::{collections::BTreeMap, time::Duration};

const SOURCE: &str = "rf:zigbee";
const MIN_SAMPLES: u32 = 8;
const TOGETHER: Duration = Duration::from_secs(90);
const REPEAT: Duration = Duration::from_secs(120);

#[derive(Clone, Debug)]
struct Node {
    mean: f64,
    var: f64,
    samples: u32,
    last_lqi: u8,
    last_seen: Timestamp,
    /// Typical gap between messages, for noticing silence.
    interval_s: f64,
    dropped_at: Option<Timestamp>,
    drop_depth: f64,
    lost: bool,
    last_report: Option<Timestamp>,
}

/// Radio health of one node, for the dashboard.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct NodeHealth {
    pub device: DeviceId,
    pub lqi: u8,
    pub baseline: f64,
    pub degraded: bool,
    pub lost: bool,
    pub last_seen: Timestamp,
}

#[derive(Default)]
pub struct ZigbeeMonitor {
    nodes: BTreeMap<DeviceId, Node>,
    last_jamming: Option<Timestamp>,
}

impl ZigbeeMonitor {
    pub fn sample(&mut self, ts: Timestamp, device: &DeviceId, lqi: u8) -> Vec<EventDraft> {
        let value = f64::from(lqi);
        let node = self.nodes.entry(device.clone()).or_insert_with(|| Node {
            mean: value,
            var: 64.0,
            samples: 0,
            last_lqi: lqi,
            last_seen: ts,
            interval_s: 0.0,
            dropped_at: None,
            drop_depth: 0.0,
            lost: false,
            last_report: None,
        });
        let gap = ts.secs_since(node.last_seen);
        if node.samples > 0 && gap > 0.0 && !node.lost {
            node.interval_s = if node.interval_s == 0.0 { gap } else { node.interval_s * 0.9 + gap * 0.1 };
        }
        node.last_seen = node.last_seen.max(ts);
        node.last_lqi = lqi;
        node.lost = false;

        let sigma = node.var.sqrt().max(6.0);
        let collapsed = node.samples >= MIN_SAMPLES
            && value < node.mean - (4.0 * sigma).max(45.0)
            && value < node.mean * 0.6;
        if !collapsed {
            // Degraded readings never enter the baseline, or slow jamming would become normal.
            node.samples = node.samples.saturating_add(1);
            let alpha = (1.0 / f64::from(node.samples)).max(0.02);
            let delta = value - node.mean;
            node.mean += alpha * delta;
            node.var = (1.0 - alpha) * (node.var + alpha * delta * delta);
            node.dropped_at = None;
            return Vec::new();
        }
        node.dropped_at = Some(ts);
        node.drop_depth = node.mean - value;
        let mut out = Vec::new();
        if node.last_report.is_none_or(|t| ts.since(t) >= REPEAT) {
            node.last_report = Some(ts);
            let kind = EventKind::ZigbeeLqiDrop { baseline: node.mean, current: value, sigma };
            out.push(EventDraft::new(ts, SOURCE, kind).device(device.clone()));
        }
        out.extend(self.judge_site(ts));
        out
    }

    /// Notices nodes that fell silent. Only nodes with a regular rhythm can be judged this way.
    pub fn tick(&mut self, now: Timestamp) -> Vec<EventDraft> {
        let mut out = Vec::new();
        for (device, node) in &mut self.nodes {
            let regular = node.samples >= MIN_SAMPLES && (1.0..=600.0).contains(&node.interval_s);
            let silent = now.secs_since(node.last_seen);
            if regular && !node.lost && silent > (node.interval_s * 5.0).max(90.0) {
                node.lost = true;
                node.dropped_at = Some(now);
                node.drop_depth = node.mean;
                let kind = EventKind::ZigbeeNodeLost { silent_s: silent as u32 };
                out.push(EventDraft::new(now, SOURCE, kind).device(device.clone()));
            }
        }
        if !out.is_empty() {
            out.extend(self.judge_site(now));
        }
        out
    }

    fn judge_site(&mut self, ts: Timestamp) -> Option<EventDraft> {
        let known: Vec<&Node> = self.nodes.values().filter(|n| n.samples >= MIN_SAMPLES).collect();
        let hit: Vec<&&Node> =
            known.iter().filter(|n| n.dropped_at.is_some_and(|t| ts.since(t) <= TOGETHER)).collect();
        let widespread = hit.len() >= 4 && hit.len() * 2 >= known.len();
        if !widespread || self.last_jamming.is_some_and(|t| ts.since(t) < Duration::from_secs(300)) {
            return None;
        }
        let mean_drop = hit.iter().map(|n| n.drop_depth).sum::<f64>() / hit.len() as f64;
        let kind = EventKind::RfJamming { affected: hit.len() as u32, total: known.len() as u32, mean_drop };
        self.last_jamming = Some(ts);
        Some(EventDraft::new(ts, SOURCE, kind))
    }

    pub fn health(&self) -> Vec<NodeHealth> {
        self.nodes
            .iter()
            .map(|(device, n)| NodeHealth {
                device: device.clone(),
                lqi: n.last_lqi,
                baseline: n.mean,
                degraded: n.dropped_at.is_some(),
                lost: n.lost,
                last_seen: n.last_seen,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kale_core::event::EventTag;

    const T: Timestamp = Timestamp(1_798_416_000_000);

    fn trained(nodes: usize) -> (ZigbeeMonitor, Vec<DeviceId>, Timestamp) {
        let mut m = ZigbeeMonitor::default();
        let ids: Vec<DeviceId> = (0..nodes).map(|i| format!("n{i}").as_str().into()).collect();
        for round in 0..30i64 {
            for (i, id) in ids.iter().enumerate() {
                let wobble = ((round * 37 + i as i64 * 11) % 25) as u8;
                assert!(m.sample(T.plus_secs(round * 60), id, 150 + wobble).is_empty());
            }
            assert!(m.tick(T.plus_secs(round * 60 + 30)).is_empty());
        }
        (m, ids, T.plus_secs(30 * 60))
    }

    #[test]
    fn one_weak_node_is_reported_but_is_not_jamming() {
        let (mut m, ids, now) = trained(8);
        let events = m.sample(now, &ids[0], 30);
        assert_eq!(events.len(), 1);
        assert!(
            matches!(events[0].kind, EventKind::ZigbeeLqiDrop { baseline, current: 30.0, .. } if baseline > 150.0)
        );
        assert!(m.sample(now.plus_secs(10), &ids[0], 28).is_empty(), "reported once");
        assert!(m.health()[0].degraded);
        assert!(m.sample(now.plus_secs(20), &ids[0], 160).is_empty());
        assert!(!m.health()[0].degraded);
    }

    #[test]
    fn many_nodes_together_are_jamming() {
        let (mut m, ids, now) = trained(8);
        let tags: Vec<_> = ids
            .iter()
            .take(5)
            .enumerate()
            .flat_map(|(i, id)| m.sample(now.plus_secs(i as i64), id, 25))
            .map(|e| e.kind.tag())
            .collect();
        assert_eq!(tags.iter().filter(|t| **t == EventTag::ZigbeeLqiDrop).count(), 5);
        assert_eq!(tags.iter().filter(|t| **t == EventTag::RfJamming).count(), 1);
    }

    #[test]
    fn total_silence_is_jamming_too() {
        let (mut m, _, now) = trained(6);
        let events = m.tick(now.plus_secs(400));
        assert_eq!(events.iter().filter(|e| e.kind.tag() == EventTag::ZigbeeNodeLost).count(), 6);
        assert_eq!(events.last().unwrap().kind.tag(), EventTag::RfJamming);
        assert!(m.tick(now.plus_secs(500)).is_empty());
    }

    #[test]
    fn gradual_interference_does_not_poison_the_baseline() {
        let (mut m, ids, now) = trained(4);
        for i in 0..200 {
            m.sample(now.plus_secs(i * 10), &ids[0], 40);
        }
        assert!(m.health()[0].baseline > 150.0);
    }
}
