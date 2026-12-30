//! Behavioural DNA: a per-device statistical profile and a surprise score for every new window.
//!
//! Each feature reports how surprising the observation is in decibans, so DNA evidence adds up on
//! the same scale as every other piece of evidence:
//! * **destination / fingerprint / port** — Good–Turing estimate of the probability of meeting
//!   something new. A thermostat that spoke to two servers for a week is almost certain not to
//!   need a third; a phone meets new servers all day. No per-class tuning is needed.
//! * **volume** — Student-t tail on log-bytes, conditioned on the hour of day, so a nightly backup
//!   is normal at 02:00 and remarkable at 15:00.
//! * **hour** — how rarely the device is active at this time of day.

use crate::{
    event::DeviationReason,
    ids::DeviceId,
    text::LocalizedText,
    time::{LocalClock, Timestamp},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DnaConfig {
    /// Windows needed before a profile starts judging.
    pub min_windows: u64,
    /// Time span the profile must cover before it starts judging.
    pub min_span_s: u64,
    /// Total surprise at which a deviation event is raised.
    pub alert_db: f64,
    /// Windows above this surprise never train the profile, so an attacker cannot teach KALE that
    /// the attack is normal.
    pub learn_limit_db: f64,
    pub max_destinations: usize,
}

impl Default for DnaConfig {
    fn default() -> Self {
        Self {
            min_windows: 240,
            min_span_s: 24 * 3600,
            alert_db: 38.0,
            learn_limit_db: 30.0,
            max_destinations: 512,
        }
    }
}

/// Everything one device did on the network during one aggregation window.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TrafficWindow {
    pub device: DeviceId,
    pub start: Timestamp,
    /// Bytes sent to addresses outside the LAN.
    pub bytes_out: u64,
    pub bytes_in: u64,
    /// External destinations by registrable domain, or by network prefix when no name is known.
    pub destinations: BTreeMap<String, u64>,
    pub ja4: BTreeSet<String>,
    pub ports: BTreeSet<u16>,
}

impl TrafficWindow {
    pub fn new(device: DeviceId, start: Timestamp) -> Self {
        Self {
            device,
            start,
            bytes_out: 0,
            bytes_in: 0,
            destinations: BTreeMap::new(),
            ja4: BTreeSet::new(),
            ports: BTreeSet::new(),
        }
    }
    pub fn is_idle(&self) -> bool {
        self.bytes_out == 0 && self.bytes_in == 0 && self.destinations.is_empty()
    }
}

/// Exponentially weighted mean and variance. Behaves like a plain average until `CAP` samples,
/// then forgets slowly so the profile follows genuine long-term change.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct EwStats {
    pub n: f64,
    pub mean: f64,
    pub var: f64,
}

impl EwStats {
    const CAP: f64 = 2_000.0;

    pub fn push(&mut self, x: f64) {
        self.n = (self.n + 1.0).min(Self::CAP);
        let alpha = 1.0 / self.n;
        let delta = x - self.mean;
        self.mean += alpha * delta;
        self.var = (1.0 - alpha) * (self.var + alpha * delta * delta);
    }

    /// Upper-tail surprise of a Student-t with four degrees of freedom, in decibans.
    fn upper_surprise(&self, x: f64) -> f64 {
        let z = (x - self.mean) / self.var.sqrt().max(0.45);
        if z <= 0.0 { 0.0 } else { 25.0 * (1.0 + z * z / 4.0).log10() }
    }
}

/// Category counts with a Good–Turing estimate of the unseen mass.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Counts {
    seen: BTreeMap<String, Seen>,
    total: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
struct Seen {
    n: u64,
    last: Timestamp,
}

impl Counts {
    fn push(&mut self, key: &str, ts: Timestamp, limit: usize) {
        self.total += 1;
        let slot = self.seen.entry(key.to_owned()).or_insert(Seen { n: 0, last: ts });
        slot.n += 1;
        slot.last = slot.last.max(ts);
        if self.seen.len() > limit {
            let stale = self.seen.iter().min_by_key(|(_, s)| (s.n, s.last)).map(|(k, _)| k.clone());
            if let Some(stale) = stale {
                self.seen.remove(&stale);
            }
        }
    }

    pub fn contains(&self, key: &str) -> bool {
        self.seen.contains_key(key)
    }

    /// Probability that the next observation is something never seen before.
    pub fn novelty(&self) -> f64 {
        let singletons = self.seen.values().filter(|s| s.n == 1).count() as f64;
        ((singletons + 0.5) / (self.total as f64 + 1.0)).min(1.0)
    }

    fn novelty_surprise(&self) -> f64 {
        (-10.0 * self.novelty().log10()).clamp(0.0, 40.0)
    }

    pub fn top(&self, limit: usize) -> Vec<(String, u64)> {
        let mut items: Vec<_> = self.seen.iter().map(|(k, s)| (k.clone(), s.n)).collect();
        items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        items.truncate(limit);
        items
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnaPhase {
    Learning,
    Active,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DnaProfile {
    pub device: DeviceId,
    pub first_seen: Timestamp,
    pub last_seen: Timestamp,
    pub windows: u64,
    /// Active windows per local hour.
    pub hours: [f64; 24],
    pub volume: EwStats,
    pub volume_by_hour: [EwStats; 24],
    pub destinations: Counts,
    pub ja4: Counts,
    pub ports: Counts,
    /// Windows that were withheld from training because they looked hostile.
    #[serde(default)]
    pub withheld: u64,
    /// Destinations an administrator approved by hand.
    #[serde(default)]
    pub approved: BTreeSet<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Surprise {
    pub total_db: f64,
    pub parts: Vec<(DeviationReason, f64)>,
    pub new_destinations: Vec<String>,
    pub new_ja4: Vec<String>,
    pub detail: LocalizedText,
}

/// What the dashboard draws as a device's helix.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DnaView {
    pub device: DeviceId,
    pub phase: DnaPhase,
    pub progress: f64,
    pub windows: u64,
    pub withheld: u64,
    pub fingerprint: String,
    pub hours: Vec<f64>,
    pub destinations: Vec<(String, u64)>,
    pub ja4: Vec<(String, u64)>,
    pub ports: Vec<(String, u64)>,
    pub typical_bytes_out: f64,
    pub novelty: f64,
    pub first_seen: Timestamp,
    pub last_seen: Timestamp,
}

impl DnaProfile {
    fn new(device: DeviceId, ts: Timestamp) -> Self {
        Self {
            device,
            first_seen: ts,
            last_seen: ts,
            windows: 0,
            hours: [0.0; 24],
            volume: EwStats::default(),
            volume_by_hour: [EwStats::default(); 24],
            destinations: Counts::default(),
            ja4: Counts::default(),
            ports: Counts::default(),
            withheld: 0,
            approved: BTreeSet::new(),
        }
    }

    fn readiness(&self, cfg: &DnaConfig) -> f64 {
        let windows = self.windows as f64 / cfg.min_windows.max(1) as f64;
        let span = self.last_seen.secs_since(self.first_seen) / cfg.min_span_s.max(1) as f64;
        windows.min(span).clamp(0.0, 1.0)
    }

    pub fn phase(&self, cfg: &DnaConfig) -> DnaPhase {
        if self.readiness(cfg) >= 1.0 { DnaPhase::Active } else { DnaPhase::Learning }
    }

    pub fn knows_destination(&self, name: &str) -> bool {
        self.destinations.contains(name) || self.approved.contains(name)
    }

    fn learn(&mut self, window: &TrafficWindow, hour: usize, cfg: &DnaConfig) {
        self.windows += 1;
        self.last_seen = self.last_seen.max(window.start);
        self.hours[hour] += 1.0;
        let x = (window.bytes_out as f64).ln_1p();
        self.volume.push(x);
        self.volume_by_hour[hour].push(x);
        for name in window.destinations.keys() {
            self.destinations.push(name, window.start, cfg.max_destinations);
        }
        for ja4 in &window.ja4 {
            self.ja4.push(ja4, window.start, cfg.max_destinations);
        }
        for port in &window.ports {
            self.ports.push(&port.to_string(), window.start, cfg.max_destinations);
        }
    }

    /// Volume surprise against this hour and its neighbours, because schedules drift.
    fn volume_surprise(&self, bytes: u64, hour: usize) -> f64 {
        let x = (bytes as f64).ln_1p();
        let by_hour = [(hour + 23) % 24, hour, (hour + 1) % 24]
            .into_iter()
            .map(|h| &self.volume_by_hour[h])
            .filter(|s| s.n >= 20.0)
            .map(|s| s.upper_surprise(x))
            .fold(f64::INFINITY, f64::min);
        let surprise = if by_hour.is_finite() { by_hour } else { self.volume.upper_surprise(x) };
        surprise.min(45.0)
    }

    fn hour_surprise(&self, hour: usize) -> f64 {
        let total: f64 = self.hours.iter().sum();
        if total < 200.0 {
            return 0.0;
        }
        let around = self.hours[(hour + 23) % 24] + self.hours[hour] + self.hours[(hour + 1) % 24];
        // Relative to a device that is equally active at all hours.
        let relative = (around + 0.5) / (total + 1.0) * 8.0;
        (-10.0 * relative.log10()).clamp(0.0, 15.0)
    }

    pub fn assess(&self, window: &TrafficWindow, clock: &LocalClock) -> Surprise {
        let hour = usize::from(clock.hour(window.start)) % 24;
        let mut out = Surprise {
            new_destinations: window
                .destinations
                .keys()
                .filter(|d| !self.knows_destination(d))
                .cloned()
                .collect(),
            new_ja4: window.ja4.iter().filter(|j| !self.ja4.contains(j)).cloned().collect(),
            ..Surprise::default()
        };
        let new_ports: Vec<_> =
            window.ports.iter().filter(|p| !self.ports.contains(&p.to_string())).collect();

        let mut part = |reason, db: f64| {
            if db >= 3.0 {
                out.parts.push((reason, db));
                out.total_db += db;
            }
        };
        if !out.new_destinations.is_empty() {
            let repeat = 3.0 * (out.new_destinations.len() as f64).log2();
            part(DeviationReason::Destination, (self.destinations.novelty_surprise() + repeat).min(40.0));
        }
        if !out.new_ja4.is_empty() && !self.ja4.is_empty() {
            part(DeviationReason::Fingerprint, self.ja4.novelty_surprise() * 0.6);
        }
        if !new_ports.is_empty() && !self.ports.is_empty() {
            part(DeviationReason::Port, self.ports.novelty_surprise() * 0.6);
        }
        if window.bytes_out > 0 {
            part(DeviationReason::Volume, self.volume_surprise(window.bytes_out, hour));
            part(DeviationReason::Hour, self.hour_surprise(hour));
        }
        // Everything about the device changed at once while the hardware address stayed the same.
        let all_new = |total: usize, new: usize| total > 0 && total == new;
        if all_new(window.destinations.len(), out.new_destinations.len())
            && all_new(window.ja4.len(), out.new_ja4.len())
            && window.destinations.len() >= 3
            && self.destinations.novelty() < 0.02
        {
            part(DeviationReason::Identity, 12.0);
        }
        out.detail = describe(&out);
        out
    }

    /// Stable short hash of the quantised profile.
    pub fn fingerprint(&self) -> String {
        let mut hasher = blake3::Hasher::new_derive_key("KALE-BRAIN 2026-12-28 behavioural dna v1");
        let peak = self.hours.iter().copied().fold(1.0, f64::max);
        for h in self.hours {
            hasher.update(&[(h / peak * 7.0).round() as u8]);
        }
        for counts in [&self.destinations, &self.ja4, &self.ports] {
            for (name, _) in counts.top(8) {
                hasher.update(name.as_bytes()).update(&[0]);
            }
        }
        hasher.update(&[self.volume.mean.round() as u8]);
        hex::encode(&hasher.finalize().as_bytes()[..8])
    }

    pub fn view(&self, cfg: &DnaConfig) -> DnaView {
        let peak = self.hours.iter().copied().fold(1.0, f64::max);
        DnaView {
            device: self.device.clone(),
            phase: self.phase(cfg),
            progress: self.readiness(cfg),
            windows: self.windows,
            withheld: self.withheld,
            fingerprint: self.fingerprint(),
            hours: self.hours.iter().map(|h| h / peak).collect(),
            destinations: self.destinations.top(12),
            ja4: self.ja4.top(6),
            ports: self.ports.top(8),
            typical_bytes_out: self.volume.mean.exp_m1(),
            novelty: self.destinations.novelty(),
            first_seen: self.first_seen,
            last_seen: self.last_seen,
        }
    }
}

fn describe(s: &Surprise) -> LocalizedText {
    let mut tr = Vec::new();
    let mut en = Vec::new();
    for (reason, _) in &s.parts {
        match reason {
            DeviationReason::Destination => {
                let shown = s.new_destinations.first().cloned().unwrap_or_default();
                tr.push(format!("ilk kez görülen hedef {shown}"));
                en.push(format!("first contact with {shown}"));
            }
            DeviationReason::Volume => {
                tr.push("alışılmadık yükleme hacmi".to_owned());
                en.push("unusual upload volume".to_owned());
            }
            DeviationReason::Fingerprint => {
                tr.push("yeni TLS parmak izi".to_owned());
                en.push("new TLS fingerprint".to_owned());
            }
            DeviationReason::Port => {
                tr.push("yeni hedef port".to_owned());
                en.push("new destination port".to_owned());
            }
            DeviationReason::Hour => {
                tr.push("alışılmadık saat".to_owned());
                en.push("unusual hour".to_owned());
            }
            DeviationReason::Identity => {
                tr.push("cihaz kimliği değişmiş olabilir (MAC kopyalama)".to_owned());
                en.push("device identity may have changed (MAC cloning)".to_owned());
            }
        }
    }
    LocalizedText::new(tr.join(", "), en.join(", "))
}

#[derive(Clone, Debug, Default)]
pub struct DnaEngine {
    cfg: DnaConfig,
    clock: LocalClock,
    profiles: BTreeMap<DeviceId, DnaProfile>,
}

/// Result of feeding one window.
#[derive(Clone, Debug, PartialEq)]
pub struct DnaOutcome {
    pub phase: DnaPhase,
    pub surprise: Surprise,
    /// True when the surprise passed the alert threshold on an active profile.
    pub deviates: bool,
}

impl DnaEngine {
    pub fn new(cfg: DnaConfig, clock: LocalClock) -> Self {
        Self { cfg, clock, profiles: BTreeMap::new() }
    }

    pub fn config(&self) -> &DnaConfig {
        &self.cfg
    }
    pub fn clock(&self) -> &LocalClock {
        &self.clock
    }

    pub fn observe(&mut self, window: &TrafficWindow) -> DnaOutcome {
        let hour = usize::from(self.clock.hour(window.start)) % 24;
        let profile = self
            .profiles
            .entry(window.device.clone())
            .or_insert_with(|| DnaProfile::new(window.device.clone(), window.start));
        let phase = profile.phase(&self.cfg);
        let surprise =
            if phase == DnaPhase::Active { profile.assess(window, &self.clock) } else { Surprise::default() };
        if surprise.total_db <= self.cfg.learn_limit_db {
            profile.learn(window, hour, &self.cfg);
        } else {
            profile.withheld += 1;
        }
        DnaOutcome { phase, deviates: surprise.total_db >= self.cfg.alert_db, surprise }
    }

    pub fn profile(&self, device: &DeviceId) -> Option<&DnaProfile> {
        self.profiles.get(device)
    }

    /// True when the profile is mature and has never seen this destination.
    pub fn is_unknown_destination(&self, device: &DeviceId, name: &str) -> bool {
        self.profiles
            .get(device)
            .is_some_and(|p| p.phase(&self.cfg) == DnaPhase::Active && !p.knows_destination(name))
    }

    /// An administrator confirmed that this destination belongs to the device.
    pub fn approve_destination(&mut self, device: &DeviceId, name: &str) -> bool {
        self.profiles.get_mut(device).is_some_and(|p| p.approved.insert(name.to_owned()))
    }

    pub fn forget(&mut self, device: &DeviceId) -> bool {
        self.profiles.remove(device).is_some()
    }

    pub fn view(&self, device: &DeviceId) -> Option<DnaView> {
        self.profiles.get(device).map(|p| p.view(&self.cfg))
    }

    pub fn export(&self) -> Vec<DnaProfile> {
        self.profiles.values().cloned().collect()
    }

    pub fn import(&mut self, profiles: impl IntoIterator<Item = DnaProfile>) {
        self.profiles = profiles.into_iter().map(|p| (p.device.clone(), p)).collect();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const START: Timestamp = Timestamp(1_798_416_000_000); // 03:00 in Istanbul

    fn window(device: &str, minute: i64, bytes: u64, dests: &[&str], ja4: &str) -> TrafficWindow {
        let mut w = TrafficWindow::new(device.into(), START.plus_secs(minute * 60));
        w.bytes_out = bytes;
        w.destinations = dests.iter().map(|d| ((*d).to_owned(), bytes)).collect();
        w.ja4.insert(ja4.to_owned());
        w.ports.insert(443);
        w
    }

    /// Three days of a camera checking in with its vendor every minute.
    fn trained_camera() -> DnaEngine {
        let mut dna = DnaEngine::default();
        for minute in 0..3 * 1440 {
            let jitter = (minute * 7919 % 400) as u64;
            dna.observe(&window("cam", minute, 1_800 + jitter, &["vendor.example"], "t13d1"));
        }
        dna
    }

    #[test]
    fn stays_silent_while_learning_and_on_routine_traffic() {
        let mut dna = DnaEngine::default();
        assert_eq!(dna.observe(&window("cam", 0, 1_000, &["a.example"], "x")).phase, DnaPhase::Learning);
        assert!(!dna.is_unknown_destination(&"cam".into(), "b.example"), "learning profiles do not judge");

        let mut dna = trained_camera();
        for minute in 5000..5200 {
            let outcome = dna.observe(&window("cam", minute, 2_000, &["vendor.example"], "t13d1"));
            assert_eq!(outcome.phase, DnaPhase::Active);
            assert!(outcome.surprise.total_db < 3.0, "{:?}", outcome.surprise);
        }
    }

    #[test]
    fn new_destination_and_volume_are_loud_for_fixed_function_devices() {
        let mut dna = trained_camera();
        let outcome = dna.observe(&window("cam", 5000, 60_000_000, &["203.0.113.0/24"], "t12i9"));
        assert!(outcome.deviates, "{:?}", outcome.surprise);
        assert!(outcome.surprise.total_db > 60.0);
        assert_eq!(outcome.surprise.new_destinations, ["203.0.113.0/24"]);
        assert!(
            dna.is_unknown_destination(&"cam".into(), "203.0.113.0/24"),
            "hostile windows must not train"
        );
        assert_eq!(dna.profile(&"cam".into()).unwrap().withheld, 1);
    }

    #[test]
    fn phones_may_meet_new_servers_all_day() {
        let mut dna = DnaEngine::default();
        for minute in 0..3 * 1440 {
            let site = format!("site{}.example", minute * 31 % 700);
            let bytes = 20_000 + (minute as u64 * 104_729) % 900_000;
            dna.observe(&window("phone", minute, bytes, &["push.example", &site], "t13d1"));
        }
        let outcome = dna.observe(&window("phone", 4400, 400_000, &["brand-new.example"], "t13d1"));
        assert!(!outcome.deviates, "{:?}", outcome.surprise);
    }

    #[test]
    fn nightly_backup_is_normal_at_its_hour_only() {
        let mut dna = DnaEngine::default();
        for minute in 0..7 * 1440 {
            // 03:00–04:00 local: START is 03:00.
            let bytes = if minute % 1440 < 60 { 300_000_000 } else { 4_000 };
            dna.observe(&window("nas", minute, bytes, &["backup.example"], "t13d1"));
        }
        let profile = dna.profile(&"nas".into()).unwrap();
        let clock = LocalClock::default();
        let at_three =
            profile.assess(&window("nas", 7 * 1440 + 10, 320_000_000, &["backup.example"], "t13d1"), &clock);
        let at_noon =
            profile.assess(&window("nas", 7 * 1440 + 540, 320_000_000, &["backup.example"], "t13d1"), &clock);
        assert!(at_three.total_db < 5.0, "{at_three:?}");
        assert!(at_noon.total_db > 25.0, "{at_noon:?}");
    }

    #[test]
    fn approval_silences_a_destination_and_profiles_survive_serialisation() {
        let mut dna = trained_camera();
        assert!(dna.approve_destination(&"cam".into(), "fw.vendor-cdn.example"));
        assert!(!dna.is_unknown_destination(&"cam".into(), "fw.vendor-cdn.example"));
        let before = dna.view(&"cam".into()).unwrap();
        let json = serde_json::to_string(&dna.export()).unwrap();
        let mut restored = DnaEngine::default();
        restored.import(serde_json::from_str::<Vec<DnaProfile>>(&json).unwrap());
        let after = restored.view(&"cam".into()).unwrap();
        assert_eq!(before.fingerprint, after.fingerprint);
        assert_eq!(before.destinations, after.destinations);
    }
}
