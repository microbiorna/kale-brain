//! Event time. Analysers and engines receive timestamps; only the outermost shell reads a clock.

use jiff::{ToSpan, ZonedDateTime, tz::TimeZone};
use serde::{Deserialize, Serialize};
use std::{
    sync::atomic::{AtomicI64, Ordering},
    time::Duration,
};

/// Milliseconds since the Unix epoch, UTC.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Timestamp(pub i64);

impl Timestamp {
    pub const fn from_millis(ms: i64) -> Self {
        Self(ms)
    }
    pub const fn millis(self) -> i64 {
        self.0
    }
    pub fn plus(self, d: Duration) -> Self {
        Self(self.0.saturating_add(i64::try_from(d.as_millis()).unwrap_or(i64::MAX)))
    }
    pub fn minus(self, d: Duration) -> Self {
        Self(self.0.saturating_sub(i64::try_from(d.as_millis()).unwrap_or(i64::MAX)))
    }
    pub fn plus_secs(self, secs: i64) -> Self {
        Self(self.0.saturating_add(secs.saturating_mul(1000)))
    }
    pub fn plus_millis(self, ms: i64) -> Self {
        Self(self.0.saturating_add(ms))
    }
    /// Elapsed time since `earlier`, zero when `earlier` is in the future.
    pub fn since(self, earlier: Self) -> Duration {
        Duration::from_millis(u64::try_from(self.0.saturating_sub(earlier.0)).unwrap_or(0))
    }
    pub fn secs_since(self, earlier: Self) -> f64 {
        self.0.saturating_sub(earlier.0) as f64 / 1000.0
    }
}

fn instant(ts: Timestamp) -> jiff::Timestamp {
    jiff::Timestamp::from_millisecond(ts.0).unwrap_or_default()
}

/// Formats an instant in UTC with a strftime pattern.
pub fn utc_format(ts: Timestamp, pattern: &str) -> String {
    instant(ts).strftime(pattern).to_string()
}

/// Converts event time to the household's wall clock.
#[derive(Clone, Debug)]
pub struct LocalClock {
    tz: TimeZone,
}

impl LocalClock {
    /// Knows the names of the IANA database, such as `Europe/Istanbul`.
    pub fn parse(name: &str) -> Option<Self> {
        TimeZone::get(name).ok().map(|tz| Self { tz })
    }
    pub fn name(&self) -> &str {
        self.tz.iana_name().unwrap_or("UTC")
    }
    fn local(&self, ts: Timestamp) -> ZonedDateTime {
        instant(ts).to_zoned_datetime(self.tz.clone())
    }
    pub fn hour(&self, ts: Timestamp) -> u8 {
        self.local(ts).hour() as u8
    }
    pub fn minute_of_day(&self, ts: Timestamp) -> u32 {
        let t = self.local(ts);
        t.hour() as u32 * 60 + t.minute() as u32
    }
    /// Monday is 0.
    pub fn weekday(&self, ts: Timestamp) -> u8 {
        self.local(ts).weekday().to_monday_zero_offset() as u8
    }
    pub fn hms(&self, ts: Timestamp) -> String {
        self.local(ts).strftime("%H:%M:%S").to_string()
    }
    pub fn iso(&self, ts: Timestamp) -> String {
        self.local(ts).strftime("%Y-%m-%dT%H:%M:%S%.3f%:z").to_string()
    }
    /// The first instant strictly after `after` whose local time is `hour:minute`. Where the clocks
    /// skip that time, it is the moment as far after the jump.
    pub fn next_at(&self, after: Timestamp, hour: u32, minute: u32) -> Timestamp {
        let start = self.local(after).date();
        (0..3)
            .filter_map(|days| start.checked_add(days.days()).ok())
            .map(|date| date.at(hour.min(23) as i8, minute.min(59) as i8, 0, 0))
            .filter_map(|local| self.tz.to_ambiguous_zoned_datetime(local).compatible().ok())
            .map(|t| Timestamp(t.timestamp().as_millisecond()))
            .find(|t| *t > after)
            .unwrap_or_else(|| after.plus_secs(86_400))
    }
}

impl Default for LocalClock {
    fn default() -> Self {
        Self::parse("Europe/Istanbul").unwrap_or(Self { tz: TimeZone::UTC })
    }
}

pub trait Clock: Send + Sync {
    fn now(&self) -> Timestamp;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        Timestamp(jiff::Timestamp::now().as_millisecond())
    }
}

/// A clock that only moves when told to, shared by the twin and by tests.
#[derive(Debug, Default)]
pub struct ManualClock(AtomicI64);

impl ManualClock {
    pub fn new(start: Timestamp) -> Self {
        Self(AtomicI64::new(start.0))
    }
    /// Moves forward; attempts to go back are ignored because event time is monotonic.
    pub fn advance_to(&self, ts: Timestamp) {
        self.0.fetch_max(ts.0, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Timestamp {
        Timestamp(self.0.load(Ordering::SeqCst))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // 2026-12-28T00:00:00Z
    const MIDNIGHT_UTC: Timestamp = Timestamp(1_798_416_000_000);

    #[test]
    fn local_hour_uses_the_household_timezone() {
        let clock = LocalClock::default();
        assert_eq!(clock.hour(MIDNIGHT_UTC), 3);
        assert_eq!(clock.hms(MIDNIGHT_UTC.plus_secs(61)), "03:01:01");
        assert_eq!(clock.weekday(MIDNIGHT_UTC), 0);
    }

    #[test]
    fn next_at_is_strictly_in_the_future() {
        let clock = LocalClock::default();
        let three = clock.next_at(MIDNIGHT_UTC, 3, 0);
        assert_eq!(three.secs_since(MIDNIGHT_UTC), 86_400.0);
        assert_eq!(clock.next_at(MIDNIGHT_UTC, 3, 1).secs_since(MIDNIGHT_UTC), 60.0);
    }

    #[test]
    fn formats_carry_offset_and_milliseconds() {
        let ts = MIDNIGHT_UTC.plus_millis(61_042);
        assert_eq!(LocalClock::default().iso(ts), "2026-12-28T03:01:01.042+03:00");
        assert_eq!(LocalClock::parse("America/St_Johns").unwrap().iso(ts), "2026-12-27T20:31:01.042-03:30");
        assert_eq!(utc_format(ts, "%Y-%m-%dT%H:%M:%S"), "2026-12-28T00:01:01");
        assert_eq!(LocalClock::default().name(), "Europe/Istanbul");
        assert!(LocalClock::parse("Mars/Olympus").is_none());
        // Nonsense from outside must not bring anything down.
        assert!(!LocalClock::default().iso(Timestamp(i64::MAX)).is_empty());
    }

    #[test]
    fn clock_changes_do_not_lose_a_day() {
        let berlin = LocalClock::parse("Europe/Berlin").unwrap();
        // 28 March 2026, 12:00 UTC. The next night, 02:30 does not exist.
        let before = Timestamp(1_774_699_200_000);
        let spring = berlin.next_at(before, 2, 30);
        assert_eq!(berlin.iso(spring), "2026-03-29T03:30:00.000+02:00");
        // 24 October 2026, 12:00 UTC. The next night, 02:30 happens twice; the first one counts.
        let autumn = berlin.next_at(Timestamp(1_792_843_200_000), 2, 30);
        assert_eq!(berlin.iso(autumn), "2026-10-25T02:30:00.000+02:00");
    }

    #[test]
    fn manual_clock_never_goes_back() {
        let clock = ManualClock::new(Timestamp(100));
        clock.advance_to(Timestamp(50));
        assert_eq!(clock.now(), Timestamp(100));
        clock.advance_to(Timestamp(150));
        assert_eq!(clock.now(), Timestamp(150));
    }
}
