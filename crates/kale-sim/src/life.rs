//! An ordinary day, including everything that could fool a security system.

use crate::stage::Act;
use kale_core::{Timestamp, event::AcousticClass, time::LocalClock};
use rand::RngExt;
use rand_chacha::ChaCha8Rng;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Life {
    Motion {
        sensor: &'static str,
        seconds: i64,
    },
    /// Opens and closes a door or window.
    Opening {
        sensor: &'static str,
        seconds: i64,
    },
    /// The front door, opened from inside or with a code.
    FrontDoor {
        from_inside: bool,
        person: &'static str,
    },
    LockUp {
        automatic: bool,
    },
    Leave {
        person: &'static str,
    },
    Arrive {
        person: &'static str,
    },
    Relay {
        device: &'static str,
        on: bool,
    },
    Play {
        camera: &'static str,
        act: Act,
    },
    Doorbell,
    Television {
        minutes: i64,
    },
    KidsVideo {
        minutes: i64,
    },
    VideoCall {
        minutes: i64,
    },
    PhotoSync {
        phone: &'static str,
    },
    Backup {
        minutes: i64,
    },
    /// 2.4 GHz noise from the kitchen.
    Microwave {
        seconds: i64,
    },
    Wind {
        knocks: u8,
    },
    CameraRestart {
        camera: &'static str,
    },
    /// A few legitimate deauthentication frames, as access points send when steering clients.
    Roaming,
    /// A neighbour walks by with a tracking tag.
    PassingTag,
    Guest {
        minutes: i64,
    },
    Sound(AcousticClass),
    /// The TV vendor moved to a new content server.
    NewTvServer,
}

pub struct Planner<'a> {
    pub clock: LocalClock,
    pub rng: &'a mut ChaCha8Rng,
    pub plan: Vec<(Timestamp, Life)>,
    midnight: Timestamp,
}

impl<'a> Planner<'a> {
    /// `midnight` is the start of the local day to plan.
    pub fn new(clock: LocalClock, rng: &'a mut ChaCha8Rng, midnight: Timestamp) -> Self {
        Self { clock, rng, plan: Vec::new(), midnight }
    }

    /// A moment of the day, spread by some minutes in both directions.
    fn at(&mut self, hour: i64, minute: i64, spread_min: i64) -> Timestamp {
        let jitter = self.rng.random_range(-spread_min * 60_000..=spread_min * 60_000);
        self.midnight.plus_secs(hour * 3600 + minute * 60).plus_millis(jitter)
    }

    fn add(&mut self, ts: Timestamp, what: Life) {
        self.plan.push((ts, what));
    }

    fn moving(&mut self, from: Timestamp, minutes: i64, sensors: &[&'static str]) {
        let mut t = from;
        while t < from.plus_secs(minutes * 60) {
            let sensor = sensors[self.rng.random_range(0..sensors.len())];
            let seconds = self.rng.random_range(20..90);
            self.add(t, Life::Motion { sensor, seconds });
            t = t.plus_secs(self.rng.random_range(100..420));
        }
    }

    fn departure(&mut self, ts: Timestamp, person: &'static str) {
        self.add(ts.plus_secs(-25), Life::Motion { sensor: "motion-hall", seconds: 30 });
        self.add(ts, Life::FrontDoor { from_inside: true, person });
        self.add(ts.plus_secs(3), Life::Play { camera: "cam-door", act: Act::Leave });
        self.add(ts.plus_secs(20), Life::LockUp { automatic: true });
        self.add(ts.plus_secs(60), Life::Leave { person });
    }

    fn return_home(&mut self, ts: Timestamp, person: &'static str) {
        // The phone finds the network anywhere between the street and the hall.
        let phone = self.rng.random_range(-60..25);
        self.add(ts.plus_secs(phone), Life::Arrive { person });
        self.add(ts.plus_secs(-7), Life::Play { camera: "cam-door", act: Act::Arrive });
        self.add(ts, Life::FrontDoor { from_inside: false, person });
        self.add(ts.plus_secs(5), Life::Motion { sensor: "motion-hall", seconds: 40 });
        self.add(ts.plus_secs(30), Life::LockUp { automatic: true });
    }

    fn delivery(&mut self, ts: Timestamp, somebody_opens: Option<&'static str>) {
        self.add(ts, Life::Play { camera: "cam-door", act: Act::Courier });
        self.add(ts.plus_secs(6), Life::Doorbell);
        if let Some(person) = somebody_opens {
            self.add(ts.plus_secs(18), Life::FrontDoor { from_inside: true, person });
            self.add(ts.plus_secs(45), Life::LockUp { automatic: true });
        }
    }

    pub fn ordinary_day(mut self) -> Vec<(Timestamp, Life)> {
        let evening = ["motion-living", "motion-kitchen", "motion-hall"];
        // Night: somebody gets a glass of water, a cat crosses the yard, a camera updates itself.
        let t = self.at(3, 10, 50);
        self.moving(t, 6, &["motion-hall", "motion-kitchen"]);
        let t = self.at(1, 30, 60);
        self.add(t, Life::Play { camera: "cam-door", act: Act::Cat });
        let t = self.at(4, 15, 25);
        self.add(t, Life::CameraRestart { camera: "cam-garden" });
        let (t, minutes) = (self.at(2, 0, 4), self.rng.random_range(22..30));
        self.add(t, Life::Backup { minutes });
        let (t, knocks) = (self.at(5, 0, 50), self.rng.random_range(2..6));
        self.add(t, Life::Wind { knocks });

        // Morning.
        let t = self.at(7, 0, 15);
        self.moving(t, 75, &evening);
        self.add(t.plus_secs(240), Life::Relay { device: "plug-coffee", on: true });
        self.add(t.plus_secs(1_500), Life::Relay { device: "plug-coffee", on: false });
        let t = self.at(8, 25, 12);
        self.departure(t, "Deniz");
        let t = self.at(9, 40, 20);
        self.add(t, Life::Opening { sensor: "window-bedroom", seconds: 1_500 });
        let (t, minutes) = (self.at(10, 10, 10), self.rng.random_range(25..45));
        self.add(t, Life::VideoCall { minutes });
        let t = self.at(9, 0, 5);
        self.moving(t, 260, &evening);
        let t = self.at(11, 10, 25);
        self.delivery(t, Some("Ada"));
        let t = self.at(12, 40, 8);
        for i in 0..3 {
            let seconds = self.rng.random_range(60..150);
            self.add(t.plus_secs(i * 260), Life::Microwave { seconds });
        }
        // Lunch: the patio door is opened while the microwave is running.
        self.add(t.plus_secs(40), Life::Opening { sensor: "door-patio", seconds: 420 });
        self.add(t.plus_secs(90), Life::Opening { sensor: "window-kitchen", seconds: 600 });
        let t = self.at(13, 35, 8);
        self.departure(t, "Ada");

        // Nobody home: the vacuum trips motion sensors, a second parcel arrives, traffic passes.
        let t = self.at(14, 40, 10);
        self.moving(t, 32, &["motion-living", "motion-hall"]);
        let t = self.at(15, 30, 20);
        self.delivery(t, None);
        let t = self.at(16, 10, 15);
        self.add(t, Life::Play { camera: "cam-door", act: Act::Car });
        let t = self.at(16, 30, 10);
        self.add(t, Life::Play { camera: "cam-door", act: Act::Stroll });
        let t = self.at(14, 0, 10);
        self.add(t, Life::PassingTag);

        // Evening.
        let t = self.at(17, 20, 12);
        self.return_home(t, "Ada");
        self.moving(t.plus_secs(120), 340, &evening);
        let t = self.at(18, 25, 12);
        self.return_home(t, "Deniz");
        let (t, minutes) = (self.at(18, 45, 10), self.rng.random_range(80..150));
        self.add(t, Life::Guest { minutes });
        let t = self.at(18, 0, 10);
        self.add(t, Life::KidsVideo { minutes: 60 });
        let (t, seconds) = (self.at(19, 15, 10), self.rng.random_range(60..170));
        self.add(t, Life::Microwave { seconds });
        let (t, minutes) = (self.at(20, 5, 10), self.rng.random_range(120..190));
        self.add(t, Life::Television { minutes });
        self.add(t.plus_secs(30), Life::Relay { device: "plug-lamp", on: true });
        self.add(t.plus_secs(600), Life::NewTvServer);
        for phone in ["phone-deniz", "phone-ada"] {
            let t = self.at(21, 30, 40);
            self.add(t, Life::PhotoSync { phone });
        }
        let t = self.at(23, 20, 12);
        self.add(t, Life::Relay { device: "plug-lamp", on: false });
        self.add(t.plus_secs(60), Life::LockUp { automatic: false });

        // Sprinkled over the day.
        for _ in 0..6 {
            let t = self.at(13, 0, 650);
            self.add(t, Life::Roaming);
        }
        use AcousticClass::{DogBark, Impact, Speech};
        for sound in [Speech, Speech, Speech, DogBark, DogBark, Impact] {
            let t = self.at(14, 0, 420);
            self.add(t, Life::Sound(sound));
        }
        self.plan.sort_by_key(|(t, _)| *t);
        self.plan
    }

    /// The same day with its false-alarm traps deliberately stacked on top of each other.
    pub fn unlucky_day(mut self) -> Vec<(Timestamp, Life)> {
        // Kitchen noise and a camera restart while somebody steps out of the front door.
        let t = self.at(12, 20, 5);
        self.add(t, Life::Microwave { seconds: 170 });
        self.add(t.plus_secs(30), Life::CameraRestart { camera: "cam-garden" });
        self.add(t.plus_secs(60), Life::FrontDoor { from_inside: true, person: "Ada" });
        self.add(t.plus_secs(62), Life::Sound(AcousticClass::Impact));
        self.add(t.plus_secs(64), Life::Wind { knocks: 5 });
        // Coming home in the dark during a storm, the phone associates late.
        let t = self.at(21, 40, 10);
        self.add(t.plus_secs(-90), Life::Wind { knocks: 6 });
        self.add(t.plus_secs(-60), Life::Microwave { seconds: 160 });
        self.add(t.plus_secs(-30), Life::Roaming);
        self.return_home(t, "Ada");
        self.add(t.plus_secs(-20), Life::CameraRestart { camera: "cam-garden" });
        let day = Planner::new(self.clock, self.rng, self.midnight).ordinary_day();
        self.plan.extend(day);
        self.plan.sort_by_key(|(t, _)| *t);
        self.plan
    }
}
