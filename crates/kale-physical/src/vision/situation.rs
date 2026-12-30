//! Tells "the courier is here" from "somebody is forcing the door".
//!
//! Works on facts measured over the whole visit and weighs them in decibans, like the correlation
//! engine. The strongest facts become the rationale shown to the user.

use kale_core::{
    LocalizedText,
    event::{ObjectLabel, Situation},
};

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Facts {
    pub label: ObjectLabel,
    pub label_share: f32,
    pub duration_s: f32,
    pub at_door_s: f32,
    /// Share of the time at the door spent bent over.
    pub crouched: f32,
    pub lock_activity: f32,
    pub parcel_left: bool,
    /// Approaches to the door within the last ten minutes, this one included.
    pub visits: u32,
    pub night: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Judgement {
    pub situation: Situation,
    pub confidence: f64,
    pub rationale: LocalizedText,
}

struct Case {
    situation: Situation,
    db: f64,
    reasons: Vec<(f64, String, String)>,
}

impl Case {
    fn new(situation: Situation, prior: f64) -> Self {
        Self { situation, db: prior, reasons: Vec::new() }
    }
    fn add(mut self, holds: bool, db: f64, tr: impl Into<String>, en: impl Into<String>) -> Self {
        if holds {
            self.db += db;
            self.reasons.push((db, tr.into(), en.into()));
        }
        self
    }
}

pub fn judge(f: &Facts) -> Judgement {
    match f.label {
        ObjectLabel::Vehicle => {
            return simple(Situation::Vehicle, f.label_share, "araç silueti", "vehicle silhouette");
        }
        ObjectLabel::Animal => {
            return simple(Situation::Animal, f.label_share, "hayvan silueti", "animal silhouette");
        }
        ObjectLabel::Noise => {
            return simple(
                Situation::Unknown,
                f.label_share,
                "cisim ayırt edilemedi",
                "no recognisable object",
            );
        }
        ObjectLabel::Person | ObjectLabel::PersonWithPackage => {}
    }
    let package = f.label == ObjectLabel::PersonWithPackage;
    let (door, crouched) = (f.at_door_s, f.crouched > 0.35 && f.at_door_s >= 3.0);
    let busy = f.lock_activity > 0.22 && crouched;
    let at_door = (format!("kapı önünde {door:.0} sn"), format!("{door:.0} s at the door"));
    let cases = [
        Case::new(Situation::ForcedEntry, -20.0)
            .add(crouched, 16.0, "kilide eğilmiş duruş", "bent over the lock")
            .add(busy, 10.0, "kilit bölgesinde sürekli el hareketi", "constant hand movement at the lock")
            .add(door > 6.0 && crouched, 6.0, at_door.0.clone(), at_door.1.clone())
            .add(f.night, 5.0, "gece", "at night")
            .add(package || f.parcel_left, -16.0, "paket taşıyor", "carrying a package"),
        Case::new(Situation::Courier, -12.0)
            .add(package, 16.0, "elinde paket var", "carrying a package")
            .add(f.parcel_left, 14.0, "kapıya paket bırakıldı", "parcel left at the door")
            .add(package && (1.0..90.0).contains(&door), 4.0, at_door.0.clone(), at_door.1.clone())
            .add(f.night, -4.0, "gece", "at night")
            .add(crouched && !f.parcel_left && !package, -8.0, "kilide eğilmiş duruş", "bent over the lock"),
        Case::new(Situation::Loitering, -12.0)
            .add(door > 25.0, 14.0, at_door.0.clone(), at_door.1.clone())
            .add(
                f.visits >= 3,
                10.0,
                format!("10 dakikada {}. yaklaşma", f.visits),
                format!("approach number {} in 10 minutes", f.visits),
            )
            .add(f.night, 3.0, "gece", "at night")
            .add(package || f.parcel_left, -10.0, "elinde paket var", "carrying a package"),
        Case::new(Situation::Visitor, -4.0)
            .add((2.0..25.0).contains(&door), 10.0, at_door.0, at_door.1)
            .add(package || f.parcel_left, -8.0, "elinde paket var", "carrying a package")
            .add(crouched, -8.0, "kilide eğilmiş duruş", "bent over the lock"),
        Case::new(Situation::Passerby, -6.0).add(
            door < 2.0,
            14.0,
            "kapıya yönelmedi",
            "did not approach the door",
        ),
    ];
    let total: f64 = cases.iter().map(|c| 10f64.powf(c.db / 10.0)).sum();
    let [first, rest @ ..] = cases;
    let best = rest.into_iter().fold(first, |a, b| if b.db > a.db { b } else { a });
    let confidence = 10f64.powf(best.db / 10.0) / total * f64::from(f.label_share).clamp(0.5, 1.0).sqrt();
    let mut reasons = best.reasons;
    reasons.retain(|(db, ..)| *db > 0.0);
    reasons.sort_by(|a, b| b.0.total_cmp(&a.0));
    let join = |pick: fn(&(f64, String, String)) -> &String| {
        reasons.iter().take(4).map(pick).cloned().collect::<Vec<_>>().join(", ")
    };
    Judgement {
        situation: best.situation,
        confidence,
        rationale: LocalizedText::new(join(|r| &r.1), join(|r| &r.2)),
    }
}

fn simple(situation: Situation, share: f32, tr: &str, en: &str) -> Judgement {
    Judgement {
        situation,
        confidence: f64::from(share).clamp(0.0, 1.0),
        rationale: LocalizedText::new(tr, en),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VISITOR: Facts = Facts {
        label: ObjectLabel::Person,
        label_share: 0.95,
        duration_s: 14.0,
        at_door_s: 9.0,
        crouched: 0.0,
        lock_activity: 0.1,
        parcel_left: false,
        visits: 1,
        night: false,
    };

    #[test]
    fn situations_follow_from_the_facts() {
        let check = |f: Facts, expected| {
            let j = judge(&f);
            assert_eq!(j.situation, expected, "{f:?} -> {j:?}");
            j
        };
        let courier = check(
            Facts { label: ObjectLabel::PersonWithPackage, parcel_left: true, ..VISITOR },
            Situation::Courier,
        );
        assert!(courier.confidence > 0.9 && courier.rationale.tr.contains("paket"));
        let break_in = check(
            Facts { crouched: 0.8, lock_activity: 0.4, at_door_s: 15.0, night: true, ..VISITOR },
            Situation::ForcedEntry,
        );
        assert!(break_in.confidence > 0.9 && break_in.rationale.en.contains("lock"));
        check(VISITOR, Situation::Visitor);
        check(Facts { at_door_s: 0.0, ..VISITOR }, Situation::Passerby);
        check(Facts { at_door_s: 60.0, visits: 3, night: true, ..VISITOR }, Situation::Loitering);
        // Putting a parcel down means bending over too.
        let bending = Facts {
            label: ObjectLabel::PersonWithPackage,
            crouched: 0.5,
            lock_activity: 0.3,
            parcel_left: true,
            ..VISITOR
        };
        check(bending, Situation::Courier);
        check(Facts { label: ObjectLabel::Animal, ..VISITOR }, Situation::Animal);
    }
}
