//! One camera's analysis chain: motion, classification, tracking, judgement.

use super::{
    classify::{Classifier, LABELS, SIDE},
    frame::{Frame, Rect},
    motion::{self, Blob, MotionDetector},
    situation::{Facts, Judgement, judge},
    track::{Observation, Track, Tracker},
};
use kale_core::{
    DeviceId, EventDraft, EventKind, Timestamp,
    event::{ObjectLabel, Situation},
};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

/// Areas are given as fractions of the image, so they fit any resolution.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CameraSetup {
    pub device: DeviceId,
    /// The door this camera watches.
    #[serde(default)]
    pub door: Option<Rect>,
    /// Neighbours' windows, pavement and other areas that must never be recorded.
    #[serde(default)]
    pub private_zones: Vec<Rect>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Finding {
    pub track: u64,
    pub label: ObjectLabel,
    pub judgement: Judgement,
    /// Where the object was last seen, as fractions of the image.
    pub rect: Rect,
}

#[derive(Clone, Debug, Default)]
pub struct Analysis {
    pub findings: Vec<Finding>,
    /// Everything that might be a person right now, as fractions of the image. Used for privacy
    /// masks, so it errs on the side of covering too much.
    pub people: Vec<Rect>,
    /// People tracked long enough to be sure.
    pub confirmed_people: usize,
    pub motion: bool,
}

struct Departed {
    track: Track,
    at: Timestamp,
}

pub struct VisionPipeline {
    setup: CameraSetup,
    door: Option<Rect>,
    classifier: Classifier,
    motion: MotionDetector,
    tracker: Tracker,
    /// Situations already reported per track, and how long a new one has been stable.
    reported: Vec<(u64, Situation)>,
    stable: Vec<(u64, Situation, u32)>,
    /// When animals and vehicles were last mentioned. A cat crossing the yard is one event, even
    /// if it blends into the background on the way.
    mentioned: Vec<(Situation, Timestamp)>,
    visits: VecDeque<Timestamp>,
    counted: u64,
    departed: Vec<Departed>,
    /// Small objects that appeared and stayed put: position and consecutive sightings.
    resting: Option<(f32, f32, u32)>,
    parcel_at: Option<Timestamp>,
}

const PERSON: usize = 0;
const CARRIER: usize = 1;
/// A person close enough to matter fills at least a fifth of the image height. Swaying branches
/// can look like a small figure for a moment.
const MIN_PERSON_HEIGHT: f32 = motion::HEIGHT as f32 * 0.2;
/// Distance a passer-by covers; foliage stays where it is.
const MIN_TRAVEL: f32 = 40.0;

impl VisionPipeline {
    pub fn new(setup: CameraSetup, classifier: Classifier) -> Self {
        let door = setup.door.map(|d| d.scaled(motion::WIDTH as f32, motion::HEIGHT as f32));
        Self {
            setup,
            door,
            classifier,
            motion: MotionDetector::default(),
            tracker: Tracker::default(),
            reported: Vec::new(),
            stable: Vec::new(),
            mentioned: Vec::new(),
            visits: VecDeque::new(),
            counted: 0,
            departed: Vec::new(),
            resting: None,
            parcel_at: None,
        }
    }

    pub fn setup(&self) -> &CameraSetup {
        &self.setup
    }

    pub fn process(&mut self, ts: Timestamp, frame: &Frame, night: bool) -> Analysis {
        let luma = frame.analysis_copy(motion::WIDTH, motion::HEIGHT);
        let moved = self.motion.process(&luma);
        let mut seen = Vec::with_capacity(moved.blobs.len());
        for blob in &moved.blobs {
            let patch = self.motion.silhouette(&blob.rect, SIDE);
            match self.classifier.classify(&patch) {
                Ok(scores) => seen.push(self.observe(blob, scores)),
                Err(e) => tracing::warn!(error = %e, "classification failed"),
            }
        }
        self.watch_for_parcel(ts, &seen);
        // Light patches and foliage never become tracks.
        seen.retain(|o| o.scores[LABELS.len() - 1] < 0.6);

        let ended = self.tracker.update(ts, &seen);
        self.departed
            .extend(ended.into_iter().filter(|t| t.frames >= 3).map(|track| Departed { track, at: ts }));
        let mut out = Analysis { motion: !seen.is_empty(), ..Analysis::default() };
        self.count_visits(ts);

        let live = self.tracker.active.clone();
        for track in &live {
            let label = LABELS[track.best_label()];
            if matches!(label, ObjectLabel::Person | ObjectLabel::PersonWithPackage) {
                out.people.push(self.fraction(&track.rect));
            }
            if track.frames < 4 || !is_plausible(track) {
                continue;
            }
            out.confirmed_people += usize::from(is_human(track) && track.frames >= 5);
            let judgement = self.judge(ts, track, night);
            // Only what cannot wait is reported while the person is still there.
            let urgent = matches!(judgement.situation, Situation::ForcedEntry | Situation::Loitering);
            if urgent && judgement.confidence >= 0.8 && self.is_stable(track.id, judgement.situation) {
                self.report(ts, track, judgement, &mut out);
            }
        }
        self.stable.retain(|(id, ..)| live.iter().any(|t| t.id == *id));
        self.settle_departed(ts, night, &mut out);
        out
    }

    fn observe(&self, blob: &Blob, scores: super::classify::Scores) -> Observation {
        let (at_door, lock_activity) = self.door.map_or((false, 0.0), |door| {
            let (cx, _) = blob.rect.center();
            let reach = door.w * 0.75;
            let near = cx > door.x - reach
                && cx < door.x + door.w + reach
                && blob.rect.y + blob.rect.h > door.y + door.h * 0.6;
            // The lock sits at the side of the door, about half-way up.
            let lock = Rect::new(door.x - door.w * 0.15, door.y + door.h * 0.35, door.w * 0.7, door.h * 0.35);
            (near, if near { self.motion.activity(&lock) } else { 0.0 })
        });
        Observation { rect: blob.rect, scores, at_door, lock_activity }
    }

    fn judge(&self, ts: Timestamp, track: &Track, night: bool) -> Judgement {
        let carrying = track.share(CARRIER) > 0.35;
        let best = track.best_label();
        let human = track.share(PERSON) + track.share(CARRIER);
        let label = if human >= 0.5 && carrying {
            ObjectLabel::PersonWithPackage
        } else if human >= 0.5 {
            ObjectLabel::Person
        } else {
            LABELS[best]
        };
        let parcel_left = self.parcel_at.is_some_and(|at| at >= track.first && ts.since(at).as_secs() < 30);
        judge(&Facts {
            label,
            label_share: if human >= 0.5 { human } else { track.share(best) },
            duration_s: track.duration_s(),
            at_door_s: track.door_ms as f32 / 1000.0,
            crouched: track.crouched_ms as f32 / track.door_ms.max(1) as f32,
            lock_activity: track.mean_lock_activity(),
            parcel_left,
            visits: self.visits.len() as u32,
            night,
        })
    }

    fn is_stable(&mut self, id: u64, situation: Situation) -> bool {
        match self.stable.iter_mut().find(|(t, ..)| *t == id) {
            Some((_, s, n)) if *s == situation => {
                *n += 1;
                *n >= 3
            }
            Some(entry) => {
                *entry = (id, situation, 1);
                false
            }
            None => {
                self.stable.push((id, situation, 1));
                false
            }
        }
    }

    fn report(&mut self, ts: Timestamp, track: &Track, judgement: Judgement, out: &mut Analysis) {
        let key = (track.id, judgement.situation);
        if self.reported.contains(&key) {
            return;
        }
        if matches!(judgement.situation, Situation::Animal | Situation::Vehicle) {
            self.mentioned.retain(|(_, at)| ts.since(*at).as_secs() < 60);
            if self.mentioned.iter().any(|(s, _)| *s == judgement.situation) {
                return;
            }
            self.mentioned.push((judgement.situation, ts));
        }
        self.reported.push(key);
        if self.reported.len() > 128 {
            self.reported.drain(..64);
        }
        out.findings.push(Finding {
            track: track.id,
            label: LABELS[track.best_label()],
            judgement,
            rect: self.fraction(&track.rect),
        });
    }

    /// People who left are judged after a moment, once it is clear whether a parcel stayed behind.
    fn settle_departed(&mut self, ts: Timestamp, night: bool, out: &mut Analysis) {
        while let Some(i) = self.departed.iter().position(|d| ts.since(d.at).as_millis() >= 2_500) {
            let Departed { track, .. } = self.departed.remove(i);
            if track.was_left_behind() && self.hand_over(&track) {
                continue;
            }
            let already = self.reported.iter().any(|(id, s)| *id == track.id && *s == Situation::ForcedEntry);
            let judgement = self.judge(ts, &track, night);
            let went_somewhere = judgement.situation != Situation::Passerby || track.travelled >= MIN_TRAVEL;
            let worth_telling = judgement.situation != Situation::Unknown
                && track.duration_s() >= 1.0
                && went_somewhere
                && is_plausible(&track);
            if !already && worth_telling {
                self.report(ts, &track, judgement, out);
            }
        }
    }

    /// Passes the history of a split track on to the part that moved on. Returns false when there
    /// is no such part.
    fn hand_over(&mut self, parent: &Track) -> bool {
        let departed = self.departed.iter_mut().map(|d| &mut d.track);
        let heir = self
            .tracker
            .active
            .iter_mut()
            .chain(departed)
            .find(|t| t.parent == Some(parent.id) && is_human(t));
        heir.map(|track| track.inherit(parent)).is_some()
    }

    fn count_visits(&mut self, ts: Timestamp) {
        for track in &self.tracker.active {
            if is_human(track) && is_plausible(track) && track.id > self.counted && track.door_ms > 1_500 {
                self.counted = track.id;
                self.visits.push_back(ts);
            }
        }
        while self.visits.front().is_some_and(|t| ts.since(*t).as_secs() > 600) {
            self.visits.pop_front();
        }
    }

    /// A parcel is a small object near the door that was not there before and does not move.
    fn watch_for_parcel(&mut self, ts: Timestamp, seen: &[Observation]) {
        let Some(door) = self.door else { return };
        let candidate = seen.iter().map(|o| o.rect).find(|r| {
            let (cx, _) = r.center();
            let low = r.y + r.h > door.y + door.h * 0.8;
            r.h < door.h * 0.34
                && r.w < door.w * 1.1
                && low
                && (cx - door.x - door.w / 2.0).abs() < door.w * 1.4
        });
        self.resting = candidate.map(|r| {
            let (cx, cy) = r.center();
            match self.resting {
                Some((x, y, n)) if (x - cx).abs() < 2.5 && (y - cy).abs() < 2.5 => (x, y, n + 1),
                _ => (cx, cy, 1),
            }
        });
        if self.resting.is_some_and(|(.., n)| n == 5) {
            self.parcel_at = Some(ts);
        }
    }

    fn fraction(&self, r: &Rect) -> Rect {
        r.scaled(1.0 / motion::WIDTH as f32, 1.0 / motion::HEIGHT as f32)
    }
}

fn is_human(track: &Track) -> bool {
    track.share(PERSON) + track.share(CARRIER) >= 0.5
}

fn is_plausible(track: &Track) -> bool {
    !is_human(track) || track.upright_height >= MIN_PERSON_HEIGHT
}

impl Finding {
    pub fn event(&self, ts: Timestamp, camera: &DeviceId, engine: &str) -> EventDraft {
        let kind = EventKind::CameraDetection {
            label: self.label,
            situation: self.judgement.situation,
            confidence: self.judgement.confidence,
            rationale: self.judgement.rationale.clone(),
            engine: engine.to_owned(),
        };
        EventDraft::new(ts, "vision", kind).device(camera.clone())
    }
}
