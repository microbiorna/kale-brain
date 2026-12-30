//! 802.11 management frame analysis: deauthentication storms and impostor access points.
//!
//! Frames come from any monitor-mode source: a local interface, an OpenWrt access point or an
//! ESP32 sniffer posting to the ingest API.

use kale_core::{EventDraft, EventKind, MacAddr, Timestamp};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    time::Duration,
};

const SOURCE: &str = "rf:wifi";
/// Access points steer and evict clients now and then; attack tools send dozens per second.
const BURST: usize = 24;
const WINDOW: Duration = Duration::from_secs(4);
const LEARNING: Duration = Duration::from_secs(3600);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Management {
    /// Deauthentication or disassociation.
    Evict {
        bssid: MacAddr,
        victim: MacAddr,
        reason: u16,
    },
    Beacon {
        bssid: MacAddr,
        ssid: String,
        open: bool,
    },
}

/// Removes a radiotap header, whose length field sits at offset 2.
pub fn strip_radiotap(frame: &[u8]) -> Option<&[u8]> {
    let version = *frame.first()?;
    let len = usize::from(u16::from_le_bytes([*frame.get(2)?, *frame.get(3)?]));
    if version != 0 || len < 8 { None } else { frame.get(len..) }
}

pub fn parse_management(b: &[u8]) -> Option<Management> {
    let control = *b.first()?;
    // Protocol version 0, type 0 (management).
    if control & 0x0f != 0 {
        return None;
    }
    let mac = |at: usize| b.get(at..at + 6).and_then(MacAddr::from_slice);
    let (victim, bssid) = (mac(4)?, mac(16)?);
    let body = b.get(24..)?;
    match control >> 4 {
        10 | 12 => Some(Management::Evict {
            bssid,
            victim,
            reason: u16::from_le_bytes([*body.first()?, *body.get(1)?]),
        }),
        8 | 5 => {
            let capability = u16::from_le_bytes([*body.get(10)?, *body.get(11)?]);
            let mut ssid = None;
            let mut rest = body.get(12..)?;
            while let [id, len, tail @ ..] = rest {
                let value = tail.get(..usize::from(*len))?;
                if *id == 0 {
                    ssid = Some(String::from_utf8_lossy(value).trim_end_matches('\0').to_owned());
                    break;
                }
                rest = &tail[value.len()..];
            }
            // Hidden networks beacon an empty name.
            let ssid = ssid.filter(|s| !s.is_empty())?;
            Some(Management::Beacon { bssid, ssid, open: capability & 0x0010 == 0 })
        }
        _ => None,
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WifiConfig {
    /// Names of the household's own networks.
    pub ssids: BTreeSet<String>,
    /// Hardware addresses of the household's access points. When empty they are learned during
    /// the first hour.
    pub bssids: BTreeSet<MacAddr>,
}

pub struct WifiGuard {
    cfg: WifiConfig,
    learned: BTreeSet<MacAddr>,
    started: Option<Timestamp>,
    evictions: BTreeMap<MacAddr, VecDeque<(Timestamp, MacAddr)>>,
    reported: HashMap<(MacAddr, &'static str), Timestamp>,
}

impl WifiGuard {
    pub fn new(cfg: WifiConfig) -> Self {
        Self {
            cfg,
            learned: BTreeSet::new(),
            started: None,
            evictions: BTreeMap::new(),
            reported: HashMap::new(),
        }
    }

    fn is_ours(&self, bssid: MacAddr) -> bool {
        self.cfg.bssids.contains(&bssid) || self.learned.contains(&bssid)
    }

    fn ready(&mut self, key: (MacAddr, &'static str), ts: Timestamp, period_s: u64) -> bool {
        let fresh = self.reported.get(&key).is_none_or(|t| ts.since(*t) >= Duration::from_secs(period_s));
        if fresh {
            self.reported.insert(key, ts);
        }
        fresh
    }

    pub fn observe(&mut self, ts: Timestamp, frame: &[u8]) -> Option<EventDraft> {
        let started = *self.started.get_or_insert(ts);
        let kind = match parse_management(frame)? {
            Management::Evict { bssid, victim, .. } => {
                // Storms against the neighbours are their problem, unless we do not know our own yet.
                if !self.is_ours(bssid) && !(self.cfg.bssids.is_empty() && self.learned.is_empty()) {
                    return None;
                }
                let recent = self.evictions.entry(bssid).or_default();
                recent.push_back((ts, victim));
                while recent.len() > 4096 || recent.front().is_some_and(|(t, _)| ts.since(*t) > WINDOW) {
                    recent.pop_front();
                }
                let frames = recent.len();
                if frames < BURST {
                    return None;
                }
                let window_ms = recent.front().map_or(0, |(t, _)| ts.since(*t).as_millis() as u32);
                let single = recent.iter().all(|(_, v)| *v == victim) && victim != MacAddr::BROADCAST;
                if !self.ready((bssid, "deauth"), ts, 30) {
                    return None;
                }
                EventKind::WifiDeauthBurst {
                    bssid,
                    victim: single.then_some(victim),
                    frames: frames as u32,
                    window_ms,
                }
            }
            Management::Beacon { bssid, ssid, open } => {
                if !self.cfg.ssids.contains(&ssid) || self.is_ours(bssid) {
                    return None;
                }
                // An open network is never ours, so it is not learned either.
                if self.cfg.bssids.is_empty() && !open && ts.since(started) < LEARNING {
                    self.learned.insert(bssid);
                    return None;
                }
                if !self.ready((bssid, "twin"), ts, 600) {
                    return None;
                }
                EventKind::EvilTwin { ssid, bssid, open }
            }
        };
        Some(EventDraft::new(ts, SOURCE, kind))
    }
}

/// Frame construction for the twin and for tests.
pub mod craft {
    use super::MacAddr;

    fn header(subtype: u8, to: MacAddr, bssid: MacAddr) -> Vec<u8> {
        let mut b = vec![subtype << 4, 0, 0, 0];
        for mac in [to, bssid, bssid] {
            b.extend_from_slice(&mac.0);
        }
        b.extend_from_slice(&[0, 0]);
        b
    }

    pub fn deauth(victim: MacAddr, bssid: MacAddr, reason: u16) -> Vec<u8> {
        let mut b = header(12, victim, bssid);
        b.extend_from_slice(&reason.to_le_bytes());
        b
    }

    pub fn beacon(bssid: MacAddr, ssid: &str, open: bool) -> Vec<u8> {
        let mut b = header(8, MacAddr::BROADCAST, bssid);
        b.extend_from_slice(&[0; 8]);
        b.extend_from_slice(&100u16.to_le_bytes());
        b.extend_from_slice(&(if open { 0x0001u16 } else { 0x0011 }).to_le_bytes());
        b.extend_from_slice(&[0, ssid.len() as u8]);
        b.extend_from_slice(ssid.as_bytes());
        b.extend_from_slice(&[1, 4, 0x82, 0x84, 0x8b, 0x96]);
        b
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: Timestamp = Timestamp(1_798_416_000_000);
    const AP: MacAddr = MacAddr([0x74, 0x83, 0xc2, 1, 1, 1]);
    const FAKE: MacAddr = MacAddr([0x02, 0, 0, 6, 6, 6]);
    const CAM: MacAddr = MacAddr([0x44, 0x19, 0xb6, 0, 0, 20]);

    fn guard() -> WifiGuard {
        WifiGuard::new(WifiConfig { ssids: ["Ev".to_owned()].into(), bssids: [AP].into() })
    }

    #[test]
    fn storms_are_reported_once_and_roaming_is_not() {
        let mut g = guard();
        for i in 0..10 {
            assert_eq!(g.observe(T.plus_secs(i * 5), &craft::deauth(CAM, AP, 3)), None);
        }
        let later = T.plus_secs(600);
        let hits: Vec<_> = (0..200)
            .filter_map(|i| g.observe(later.plus_millis(i * 10), &craft::deauth(CAM, AP, 7)))
            .collect();
        assert_eq!(hits.len(), 1);
        assert!(matches!(hits[0].kind, EventKind::WifiDeauthBurst { bssid: AP, victim: Some(CAM), .. }));
        let neighbour = MacAddr([1, 1, 1, 1, 1, 1]);
        assert!(
            (0..200)
                .all(|i| g.observe(later.plus_millis(i * 10), &craft::deauth(CAM, neighbour, 7)).is_none())
        );
    }

    #[test]
    fn evil_twins_are_told_apart_from_own_and_foreign_networks() {
        let mut g = guard();
        assert_eq!(g.observe(T, &craft::beacon(AP, "Ev", false)), None);
        assert_eq!(g.observe(T, &craft::beacon(FAKE, "Komsu", true)), None);
        let twin = g.observe(T, &craft::beacon(FAKE, "Ev", true)).unwrap();
        assert!(matches!(&twin.kind, EventKind::EvilTwin { ssid, bssid: FAKE, open: true } if ssid == "Ev"));
        assert_eq!(g.observe(T.plus_secs(1), &craft::beacon(FAKE, "Ev", true)), None);
    }

    #[test]
    fn access_points_are_learned_when_not_configured() {
        let mut g = WifiGuard::new(WifiConfig { ssids: ["Ev".to_owned()].into(), bssids: BTreeSet::new() });
        assert_eq!(g.observe(T, &craft::beacon(AP, "Ev", false)), None);
        assert!(
            g.observe(T.plus_secs(1), &craft::beacon(FAKE, "Ev", true)).is_some(),
            "open twins are never learned"
        );
        assert!(g.observe(T.plus_secs(7200), &craft::beacon(CAM, "Ev", false)).is_some());
        assert_eq!(g.observe(T.plus_secs(7201), &craft::beacon(AP, "Ev", false)), None);
    }

    #[test]
    fn radiotap_is_stripped_and_garbage_is_ignored() {
        let mut frame = vec![0, 0, 12, 0, 0, 0, 0, 0, 1, 2, 3, 4];
        frame.extend(craft::deauth(CAM, AP, 1));
        assert!(matches!(
            parse_management(strip_radiotap(&frame).unwrap()),
            Some(Management::Evict { victim: CAM, bssid: AP, reason: 1 })
        ));
        for len in 0..40 {
            let junk: Vec<u8> = (0..len).map(|i| (i * 73 % 251) as u8).collect();
            let _ = strip_radiotap(&junk).map(parse_management);
            let _ = parse_management(&junk);
        }
    }
}
