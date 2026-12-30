//! Who is home, which mode the house is in, and whether cameras must look away.

use crate::{
    event::{Event, EventKind},
    time::{LocalClock, Timestamp},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HomeMode {
    #[default]
    Home,
    Night,
    Away,
}

impl HomeMode {
    pub fn label(self) -> (&'static str, &'static str) {
        match self {
            Self::Home => ("Evde", "Home"),
            Self::Night => ("Gece", "Night"),
            Self::Away => ("Dışarıda", "Away"),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShieldPolicy {
    /// Engaged whenever somebody is home.
    #[default]
    Auto,
    On,
    Off,
}

#[derive(Clone, Debug)]
pub struct ContextState {
    pub mode: HomeMode,
    pub shield: ShieldPolicy,
    pub residents_home: BTreeSet<String>,
    /// Whether anybody has ever been seen coming or going. Without a phone or a `person` entity to
    /// go by, an empty `residents_home` says nothing.
    pub presence_known: bool,
    pub maintenance_until: Option<Timestamp>,
    /// Switch between Home and Away automatically when residents come and go.
    pub auto_mode: bool,
    pub clock: LocalClock,
    pub night_start_hour: u8,
    pub night_end_hour: u8,
}

impl Default for ContextState {
    fn default() -> Self {
        Self {
            mode: HomeMode::Home,
            shield: ShieldPolicy::Auto,
            residents_home: BTreeSet::new(),
            presence_known: false,
            maintenance_until: None,
            auto_mode: true,
            clock: LocalClock::default(),
            night_start_hour: 23,
            night_end_hour: 6,
        }
    }
}

impl ContextState {
    /// Where presence is not tracked, the house counts as occupied unless its mode says otherwise.
    /// The mistake this can make keeps cameras dark; the opposite one would film people at home.
    pub fn occupied(&self) -> bool {
        if self.presence_known { !self.residents_home.is_empty() } else { self.mode != HomeMode::Away }
    }

    pub fn is_night(&self, ts: Timestamp) -> bool {
        let hour = self.clock.hour(ts);
        if self.night_start_hour <= self.night_end_hour {
            (self.night_start_hour..self.night_end_hour).contains(&hour)
        } else {
            hour >= self.night_start_hour || hour < self.night_end_hour
        }
    }

    pub fn shield_active(&self) -> bool {
        match self.shield {
            ShieldPolicy::On => true,
            ShieldPolicy::Off => false,
            ShieldPolicy::Auto => self.occupied() && self.mode != HomeMode::Away,
        }
    }

    pub fn in_maintenance(&self, ts: Timestamp) -> bool {
        self.maintenance_until.is_some_and(|until| ts < until)
    }

    /// Applies an accepted event and returns the mode the house should switch to, if any.
    pub fn observe(&mut self, event: &Event) -> Option<HomeMode> {
        match &event.kind {
            EventKind::Presence { person, home, .. } => {
                self.presence_known = true;
                if *home {
                    self.residents_home.insert(person.clone());
                } else {
                    self.residents_home.remove(person);
                }
                if !self.auto_mode {
                    return None;
                }
                match (self.occupied(), self.mode) {
                    (false, HomeMode::Home | HomeMode::Night) => Some(HomeMode::Away),
                    (true, HomeMode::Away) => Some(HomeMode::Home),
                    _ => None,
                }
            }
            EventKind::ModeChanged { to, .. } => {
                self.mode = *to;
                None
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{event::EventDraft, text::LocalizedText};

    fn presence(person: &str, home: bool) -> Event {
        let draft = EventDraft::new(
            Timestamp(0),
            "test",
            EventKind::Presence { person: person.into(), home, via: "wifi".into() },
        );
        Event {
            id: 1,
            ts: draft.ts,
            source: draft.source,
            domain: draft.kind.domain(),
            severity: draft.kind.severity(),
            device: None,
            zone: None,
            summary: LocalizedText::default(),
            kind: draft.kind,
            ledger_seq: None,
        }
    }

    #[test]
    fn shield_follows_presence_and_mode_suggestions() {
        let mut ctx = ContextState::default();
        assert_eq!(ctx.observe(&presence("Deniz", true)), None);
        assert!(ctx.shield_active());
        assert_eq!(ctx.observe(&presence("Deniz", false)), Some(HomeMode::Away));
        ctx.mode = HomeMode::Away;
        assert!(!ctx.shield_active());
        assert_eq!(ctx.observe(&presence("Ada", true)), Some(HomeMode::Home));
        ctx.shield = ShieldPolicy::On;
        assert!(ctx.shield_active());
    }

    #[test]
    fn without_presence_tracking_the_mode_decides() {
        let mut ctx = ContextState::default();
        assert!(ctx.occupied() && ctx.shield_active(), "cameras look away until KALE knows better");
        ctx.mode = HomeMode::Away;
        assert!(!ctx.occupied() && !ctx.shield_active());
        // The first person seen leaving settles it: from now on presence counts.
        ctx.mode = HomeMode::Home;
        assert_eq!(ctx.observe(&presence("Deniz", false)), Some(HomeMode::Away));
        assert!(!ctx.occupied());
    }

    #[test]
    fn night_wraps_around_midnight() {
        let ctx = ContextState::default();
        // 2026-12-28T00:00:00Z is 03:00 in Istanbul.
        let three_am = Timestamp(1_798_416_000_000);
        assert!(ctx.is_night(three_am));
        assert!(!ctx.is_night(three_am.plus_secs(9 * 3600)));
        assert!(ctx.is_night(three_am.plus_secs(20 * 3600 + 60)));
    }
}
