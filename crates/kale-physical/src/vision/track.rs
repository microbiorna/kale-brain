//! Follows blobs from frame to frame and accumulates what is needed to understand their behaviour.

use super::{classify::Scores, frame::Rect};
use kale_core::Timestamp;

/// A blob with its class probabilities.
#[derive(Clone, Copy, Debug)]
pub struct Observation {
    pub rect: Rect,
    pub scores: Scores,
    /// Box overlaps the door area.
    pub at_door: bool,
    /// Share of changing pixels around the lock.
    pub lock_activity: f32,
}

#[derive(Clone, Debug)]
pub struct Track {
    pub id: u64,
    pub rect: Rect,
    pub first: Timestamp,
    pub last: Timestamp,
    pub frames: u32,
    /// Summed class probabilities.
    pub votes: Scores,
    pub door_ms: i64,
    /// Time at the door in a bent posture.
    pub crouched_ms: i64,
    pub lock_activity_sum: f32,
    pub door_frames: u32,
    /// Distance covered, in pixels.
    pub travelled: f32,
    pub upright_height: f32,
    /// The track this one split from: a figure that passes behind a shrub reappears as a new blob.
    pub parent: Option<u64>,
    /// Distance covered when another track split off.
    pub travelled_at_split: Option<f32>,
}

impl Track {
    pub fn duration_s(&self) -> f32 {
        self.last.secs_since(self.first) as f32
    }
    pub fn mean_lock_activity(&self) -> f32 {
        self.lock_activity_sum / self.door_frames.max(1) as f32
    }
    pub fn share(&self, index: usize) -> f32 {
        self.votes[index] / self.votes.iter().sum::<f32>().max(1e-6)
    }
    pub fn best_label(&self) -> usize {
        (0..self.votes.len()).max_by(|a, b| self.votes[*a].total_cmp(&self.votes[*b])).unwrap_or(0)
    }
}

#[derive(Default)]
pub struct Tracker {
    pub active: Vec<Track>,
    next_id: u64,
}

/// A figure that disappears for longer than this has left.
const PATIENCE_MS: i64 = 1_600;
/// How far from an existing track a new one may appear and still be a part of it, in pixels.
const SPLIT_REACH: f32 = 60.0;

fn distance(a: &Rect, b: &Rect) -> f32 {
    let ((ax, ay), (bx, by)) = (a.center(), b.center());
    (ax - bx).hypot(ay - by)
}

impl Tracker {
    /// Updates tracks and returns those that ended.
    pub fn update(&mut self, ts: Timestamp, seen: &[Observation]) -> Vec<Track> {
        let mut free: Vec<&Observation> = seen.iter().collect();
        // Strongest overlaps are matched first.
        let mut order: Vec<usize> = (0..self.active.len()).collect();
        order.sort_by(|a, b| {
            let best =
                |t: usize| free.iter().map(|o| affinity(&self.active[t].rect, &o.rect)).fold(0.0, f32::max);
            best(*b).total_cmp(&best(*a))
        });
        for t in order {
            let track = &mut self.active[t];
            let found = free
                .iter()
                .enumerate()
                .map(|(i, o)| (i, affinity(&track.rect, &o.rect)))
                .filter(|(_, a)| *a > 0.0)
                .max_by(|a, b| a.1.total_cmp(&b.1));
            if let Some((i, _)) = found {
                track.absorb(ts, free.swap_remove(i));
            }
        }
        for o in free {
            self.next_id += 1;
            let parent = self
                .active
                .iter_mut()
                .map(|t| (distance(&t.rect, &o.rect), t))
                .filter(|(d, _)| *d < SPLIT_REACH)
                .min_by(|a, b| a.0.total_cmp(&b.0))
                .map(|(_, t)| {
                    t.travelled_at_split = Some(t.travelled);
                    t.id
                });
            let mut track = Track {
                id: self.next_id,
                rect: o.rect,
                first: ts,
                last: ts,
                frames: 0,
                votes: Scores::default(),
                door_ms: 0,
                crouched_ms: 0,
                lock_activity_sum: 0.0,
                door_frames: 0,
                travelled: 0.0,
                upright_height: 0.0,
                parent,
                travelled_at_split: None,
            };
            track.absorb(ts, o);
            self.active.push(track);
        }
        let (ended, active) =
            std::mem::take(&mut self.active).into_iter().partition(|t| ts.0 - t.last.0 > PATIENCE_MS);
        self.active = active;
        ended
    }
}

/// Overlap, or closeness for small fast objects whose boxes do not overlap between frames.
fn affinity(a: &Rect, b: &Rect) -> f32 {
    let iou = a.iou(b);
    if iou > 0.05 {
        return 1.0 + iou;
    }
    let distance = distance(a, b);
    let reach = 0.9 * a.w.max(a.h).max(b.w.max(b.h));
    let similar = a.area().min(b.area()) / a.area().max(b.area()).max(1.0) > 0.25;
    if similar && distance < reach { 1.0 - distance / reach } else { 0.0 }
}

impl Track {
    /// True when nothing but a remnant was left here after another track split off.
    pub fn was_left_behind(&self) -> bool {
        self.travelled_at_split.is_some_and(|mark| self.travelled - mark < SPLIT_REACH / 2.0)
    }

    /// Continues the history of the track this one split from.
    pub fn inherit(&mut self, parent: &Track) {
        self.parent = parent.parent;
        self.first = self.first.min(parent.first);
        self.frames += parent.frames;
        self.door_ms += parent.door_ms;
        self.crouched_ms += parent.crouched_ms;
        self.lock_activity_sum += parent.lock_activity_sum;
        self.door_frames += parent.door_frames;
        self.travelled += parent.travelled_at_split.unwrap_or(parent.travelled);
        self.upright_height = self.upright_height.max(parent.upright_height);
        for (mine, theirs) in self.votes.iter_mut().zip(parent.votes) {
            *mine += theirs;
        }
    }

    fn absorb(&mut self, ts: Timestamp, o: &Observation) {
        let elapsed = (ts.0 - self.last.0).clamp(0, PATIENCE_MS);
        self.travelled += distance(&self.rect, &o.rect);
        self.upright_height = self.upright_height.max(o.rect.h);
        if o.at_door {
            self.door_ms += elapsed;
            self.door_frames += 1;
            self.lock_activity_sum += o.lock_activity;
            // Bent over: clearly shorter than this same figure was, and no longer tall and narrow.
            let bent = o.rect.h < 0.82 * self.upright_height && o.rect.h < 2.1 * o.rect.w;
            if bent {
                self.crouched_ms += elapsed;
            }
        }
        self.rect = o.rect;
        self.last = ts;
        self.frames += 1;
        for (v, s) in self.votes.iter_mut().zip(o.scores) {
            *v += s;
        }
    }
}
