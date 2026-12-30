//! Little plays in front of the cameras.

use kale_physical::vision::synth::{Actor, DOOR, Pose};

/// Where somebody stands when using the door.
const AT_DOOR: f32 = DOOR.0 - 16.0;
pub const PARCEL: f32 = DOOR.0 + 18.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    Courier,
    /// Walks up, opens the door and goes in.
    Arrive,
    /// Comes out and walks away.
    Leave,
    /// Walks up, works on the lock, goes in.
    BreakIn,
    Cat,
    Car,
    /// Crosses the picture without stopping.
    Stroll,
}

impl Act {
    pub fn seconds(self) -> f32 {
        match self {
            Self::Courier => 15.0,
            Self::Arrive => 9.0,
            Self::Leave | Self::Stroll => 6.0,
            Self::BreakIn => 38.0,
            Self::Cat => 9.0,
            Self::Car => 4.0,
        }
    }

    /// Everybody in the picture `t` seconds into the act, and whether a parcel lies at the door.
    pub fn at(self, t: f32) -> (Vec<Actor>, bool) {
        let person = |x, pose, phase, package| Actor::Person { x, scale: 1.0, pose, phase, package };
        let approach =
            |t: f32, package| person(20.0 + t / 4.0 * (AT_DOOR - 20.0), Pose::Walking, t * 7.0, package);
        if !(0.0..self.seconds()).contains(&t) {
            return (Vec::new(), self == Self::Courier && t > 0.0);
        }
        match self {
            Self::Courier => match t {
                t if t < 4.0 => (vec![approach(t, true)], false),
                t if t < 9.0 => (vec![person(AT_DOOR, Pose::Standing, t, true)], false),
                t if t < 11.0 => (vec![person(AT_DOOR, Pose::Crouching, t, false)], true),
                t => (vec![person(AT_DOOR - (t - 11.0) / 4.0 * 230.0, Pose::Walking, t * 7.0, false)], true),
            },
            Self::Arrive if t < 4.0 => (vec![approach(t, false)], false),
            Self::Arrive => (vec![person(AT_DOOR, Pose::Standing, t, false)], false),
            Self::Leave if t < 2.0 => (vec![person(AT_DOOR, Pose::Standing, t, false)], false),
            Self::Leave => {
                (vec![person(AT_DOOR - (t - 2.0) / 4.0 * 230.0, Pose::Walking, t * 7.0, false)], false)
            }
            Self::BreakIn if t < 4.0 => (vec![approach(t, false)], false),
            Self::BreakIn => (vec![person(AT_DOOR, Pose::Crouching, t * 6.0, false)], false),
            Self::Cat => (vec![Actor::Animal { x: -20.0 + t * 40.0, scale: 0.9, phase: t * 9.0 }], false),
            Self::Car => (vec![Actor::Vehicle { x: -60.0 + t * 110.0, scale: 1.0 }], false),
            Self::Stroll => (vec![person(-12.0 + t * 60.0, Pose::Walking, t * 7.0, false)], false),
        }
    }
}

/// Brightness outside for a local time in hours.
pub fn daylight(hour: f32) -> f32 {
    let ramp = |from: f32, to: f32| ((hour - from) / (to - from)).clamp(0.0, 1.0);
    0.04 + 0.86 * ramp(7.0, 9.0) * (1.0 - ramp(17.0, 19.0))
}
