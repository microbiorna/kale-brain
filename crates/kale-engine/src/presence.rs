//! Who is home, judged by the phones on the network.
//!
//! A phone that sends anything is here. Phones sleep, so absence is only assumed after a long
//! silence. Where Home Assistant tracks a person, its answer replaces this guess.

use kale_core::{EventKind, Timestamp};
use std::collections::{BTreeMap, BTreeSet};

pub struct PresenceTracker {
    timeout_s: u32,
    people: BTreeMap<String, (Timestamp, bool)>,
    tracked_elsewhere: BTreeSet<String>,
}

impl PresenceTracker {
    pub fn new(timeout_s: u32, home: impl IntoIterator<Item = String>) -> Self {
        let people = home.into_iter().map(|p| (p, (Timestamp::default(), true))).collect();
        Self { timeout_s, people, tracked_elsewhere: BTreeSet::new() }
    }

    fn event(person: &str, home: bool) -> EventKind {
        EventKind::Presence { person: person.to_owned(), home, via: "wifi".into() }
    }

    pub fn activity(&mut self, ts: Timestamp, person: &str) -> Option<EventKind> {
        if self.tracked_elsewhere.contains(person) {
            return None;
        }
        let entry = self.people.entry(person.to_owned()).or_insert((ts, false));
        entry.0 = entry.0.max(ts);
        let arrived = !std::mem::replace(&mut entry.1, true);
        arrived.then(|| Self::event(person, true))
    }

    pub fn tick(&mut self, now: Timestamp) -> Vec<EventKind> {
        let timeout = i64::from(self.timeout_s) * 1000;
        let mut out = Vec::new();
        for (person, (last, home)) in &mut self.people {
            // People known from a restored state get a full period to show up.
            if last.0 == 0 {
                *last = now;
            }
            if *home && !self.tracked_elsewhere.contains(person) && now.0 - last.0 > timeout {
                *home = false;
                out.push(Self::event(person, false));
            }
        }
        out
    }

    /// Somebody better informed keeps track of this person from now on.
    pub fn defer(&mut self, person: &str) {
        self.tracked_elsewhere.insert(person.to_owned());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: Timestamp = Timestamp(1_798_416_000_000);

    #[test]
    fn arrival_is_immediate_and_departure_is_patient() {
        let mut p = PresenceTracker::new(900, ["Ada".to_owned()]);
        assert!(p.tick(T).is_empty());
        assert!(matches!(p.activity(T, "Deniz"), Some(EventKind::Presence { home: true, .. })));
        assert_eq!(p.activity(T.plus_secs(5), "Deniz"), None);
        assert!(p.tick(T.plus_secs(890)).is_empty());
        let gone = p.tick(T.plus_secs(901));
        assert!(matches!(&gone[..], [EventKind::Presence { person, home: false, .. }] if person == "Ada"));
        p.defer("Deniz");
        assert!(p.tick(T.plus_secs(9_000)).is_empty());
        assert_eq!(p.activity(T.plus_secs(9_001), "Deniz"), None);
    }
}
