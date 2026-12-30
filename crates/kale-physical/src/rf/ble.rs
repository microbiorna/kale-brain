//! Hidden tracker detection.
//!
//! Tags that travel with their owner say so in their advertisements. A tag that is separated from
//! its owner and stays near the house for a long time is what a victim of stalking needs to know
//! about. Identification follows the published advertisement layouts of each network.

use kale_core::{EventDraft, EventKind, MacAddr, Timestamp, event::TrackerKind};
use serde::Serialize;
use std::{
    collections::{BTreeSet, HashMap},
    time::Duration,
};

const SOURCE: &str = "rf:ble";
/// Passers-by and visitors leave well before this.
const DWELL: Duration = Duration::from_secs(30 * 60);
const MAX_GAP: Duration = Duration::from_secs(12 * 60);
const REPEAT: Duration = Duration::from_secs(3600);
/// Weaker signals come from next door.
const MIN_RSSI: i16 = -88;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tag {
    pub kind: TrackerKind,
    /// The tag reports that its owner is not nearby.
    pub separated: bool,
}

/// Recognises tracker advertisements in raw AD structures.
pub fn identify(data: &[u8]) -> Option<Tag> {
    let mut rest = data;
    while let [len, tail @ ..] = rest {
        let field = tail.get(..usize::from(*len))?;
        rest = &tail[field.len()..];
        let Some((ad_type, value)) = field.split_first() else { continue };
        let tag = match (ad_type, value) {
            // Apple manufacturer data, type 0x12: a long payload is broadcast only while the tag
            // is separated, the short one while its owner is near.
            (0xff, [0x4c, 0x00, 0x12, size, ..]) => {
                Some(Tag { kind: TrackerKind::FindMy, separated: *size >= 0x19 })
            }
            // 16-bit service data.
            (0x16, [0x5a, 0xfd, state, ..]) => {
                Some(Tag { kind: TrackerKind::SmartTag, separated: matches!((state >> 5) & 0x07, 1..=3) })
            }
            (0x16, [0xed | 0xec, 0xfe, ..]) => Some(Tag { kind: TrackerKind::Tile, separated: true }),
            (0x16, [0xaa, 0xfe, frame @ (0x40 | 0x41), ..]) => {
                Some(Tag { kind: TrackerKind::FindHub, separated: *frame == 0x41 })
            }
            // The cross-vendor standard for detecting unwanted trackers.
            (0x16, [0xb2, 0xfc, _, flags, ..]) => {
                Some(Tag { kind: TrackerKind::Dult, separated: flags & 0x01 == 0 })
            }
            _ => None,
        };
        if tag.is_some() {
            return tag;
        }
    }
    None
}

#[derive(Clone, Debug)]
struct Sighting {
    kind: TrackerKind,
    since: Timestamp,
    last: Timestamp,
    rssi: f64,
    separated: bool,
    reported: Option<Timestamp>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct TrackerView {
    pub address: MacAddr,
    pub kind: TrackerKind,
    pub dwell_s: u32,
    pub rssi: i16,
    pub separated: bool,
}

#[derive(Default)]
pub struct TrackerGuard {
    seen: HashMap<MacAddr, Sighting>,
    /// Tags the household confirmed as its own.
    own: BTreeSet<MacAddr>,
}

impl TrackerGuard {
    pub fn trust(&mut self, address: MacAddr) {
        self.own.insert(address);
        self.seen.remove(&address);
    }

    pub fn observe(&mut self, ts: Timestamp, address: MacAddr, rssi: i16, data: &[u8]) -> Option<EventDraft> {
        if rssi < MIN_RSSI || self.own.contains(&address) {
            return None;
        }
        let tag = identify(data)?;
        if self.seen.len() > 4096 {
            self.seen.retain(|_, s| ts.since(s.last) < MAX_GAP);
        }
        let entry = self.seen.entry(address).or_insert_with(|| Sighting {
            kind: tag.kind,
            since: ts,
            last: ts,
            rssi: f64::from(rssi),
            separated: tag.separated,
            reported: None,
        });
        if ts.since(entry.last) > MAX_GAP || entry.separated != tag.separated {
            // It left and came back, or its owner did: the clock starts again.
            entry.since = ts;
            entry.reported = None;
        }
        entry.last = ts;
        entry.separated = tag.separated;
        entry.rssi = entry.rssi * 0.8 + f64::from(rssi) * 0.2;
        let dwell = ts.since(entry.since);
        if !tag.separated || dwell < DWELL || entry.reported.is_some_and(|t| ts.since(t) < REPEAT) {
            return None;
        }
        entry.reported = Some(ts);
        let kind = EventKind::BleTracker {
            tracker: tag.kind,
            address,
            dwell_s: dwell.as_secs() as u32,
            rssi: entry.rssi.round() as i16,
            separated: true,
        };
        Some(EventDraft::new(ts, SOURCE, kind))
    }

    pub fn nearby(&self, now: Timestamp) -> Vec<TrackerView> {
        let mut out: Vec<_> = self
            .seen
            .iter()
            .filter(|(_, s)| now.since(s.last) <= MAX_GAP)
            .map(|(address, s)| TrackerView {
                address: *address,
                kind: s.kind,
                dwell_s: s.last.since(s.since).as_secs() as u32,
                rssi: s.rssi.round() as i16,
                separated: s.separated,
            })
            .collect();
        out.sort_by(|a, b| b.dwell_s.cmp(&a.dwell_s).then(a.address.cmp(&b.address)));
        out
    }
}

/// Advertisement construction for the twin and for tests.
pub mod craft {
    pub fn find_my(separated: bool) -> Vec<u8> {
        if separated {
            let mut b = vec![0x1e, 0xff, 0x4c, 0x00, 0x12, 0x19, 0x10];
            b.extend_from_slice(&[0x7b; 22]);
            b.extend_from_slice(&[0x01, 0x00]);
            b
        } else {
            vec![0x07, 0xff, 0x4c, 0x00, 0x12, 0x02, 0x24, 0x00]
        }
    }

    /// An ordinary phone: flags plus Apple "nearby" data, which is not a tracker.
    pub fn phone() -> Vec<u8> {
        vec![0x02, 0x01, 0x1a, 0x0a, 0xff, 0x4c, 0x00, 0x10, 0x05, 0x01, 0x18, 0x11, 0x22, 0x33]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: Timestamp = Timestamp(1_798_416_000_000);
    const TAG: MacAddr = MacAddr([0xda, 1, 2, 3, 4, 5]);

    #[test]
    fn advertisements_of_each_network_are_recognised() {
        let kind = |b: &[u8]| identify(b).map(|t| (t.kind, t.separated));
        assert_eq!(kind(&craft::find_my(true)), Some((TrackerKind::FindMy, true)));
        assert_eq!(kind(&craft::find_my(false)), Some((TrackerKind::FindMy, false)));
        assert_eq!(kind(&[0x04, 0x16, 0x5a, 0xfd, 0x40]), Some((TrackerKind::SmartTag, true)));
        assert_eq!(kind(&[0x04, 0x16, 0x5a, 0xfd, 0xa0]), Some((TrackerKind::SmartTag, false)));
        assert_eq!(kind(&[0x04, 0x16, 0xed, 0xfe, 0x02]), Some((TrackerKind::Tile, true)));
        assert_eq!(
            kind(&[0x02, 0x01, 0x06, 0x04, 0x16, 0xaa, 0xfe, 0x41]),
            Some((TrackerKind::FindHub, true))
        );
        assert_eq!(kind(&[0x05, 0x16, 0xb2, 0xfc, 0x01, 0x00]), Some((TrackerKind::Dult, true)));
        // Eddystone beacons share the service identifier but not the frame type.
        assert_eq!(kind(&[0x04, 0x16, 0xaa, 0xfe, 0x10]), None);
        assert_eq!(kind(&craft::phone()), None);
        assert_eq!(kind(&[0xff, 0x16]), None);
        assert_eq!(kind(&[]), None);
    }

    #[test]
    fn only_a_separated_tag_that_stays_is_reported() {
        let mut g = TrackerGuard::default();
        let run = |g: &mut TrackerGuard, from: i64, to: i64, data: &[u8], rssi: i16| -> Vec<EventDraft> {
            (from..to).step_by(60).filter_map(|s| g.observe(T.plus_secs(s), TAG, rssi, data)).collect()
        };
        assert!(run(&mut g, 0, 1500, &craft::find_my(true), -60).is_empty(), "a visitor for 25 minutes");
        assert!(run(&mut g, 4000, 5500, &craft::find_my(true), -60).is_empty(), "came back, clock restarts");
        assert!(run(&mut g, 8000, 16_000, &craft::find_my(false), -60).is_empty(), "the owner is here");
        assert!(run(&mut g, 20_000, 28_000, &craft::find_my(true), -95).is_empty(), "next door");
        let found = run(&mut g, 30_000, 35_000, &craft::find_my(true), -58);
        assert_eq!(found.len(), 1);
        assert!(matches!(found[0].kind, EventKind::BleTracker { dwell_s: 1800..1900, rssi: -60..=-56, .. }));
        g.trust(TAG);
        assert!(run(&mut g, 40_000, 50_000, &craft::find_my(true), -58).is_empty());
    }
}
