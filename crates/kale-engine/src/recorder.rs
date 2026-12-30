//! Keeps the last seconds of every camera in memory so that evidence starts before the alarm.

use kale_core::{ActionRequest, DeviceId, Timestamp};
use kale_physical::{
    privacy::Disposition,
    vision::{Frame, Rect},
};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::Arc,
};

const PRE_ROLL_S: i64 = 8;
const POST_ROLL_S: i64 = 12;
/// Larger pictures are scaled down before they are kept in memory.
const MAX_WIDTH: usize = 960;

#[derive(Clone, Debug)]
pub struct Shot {
    pub ts: Timestamp,
    pub frame: Arc<Frame>,
    pub people: Vec<Rect>,
}

/// A finished recording, ready to be masked, encoded and encrypted.
#[derive(Clone, Debug)]
pub struct CapturedClip {
    pub request: ActionRequest,
    pub camera: DeviceId,
    pub shots: Vec<Shot>,
    pub disposition: Disposition,
}

struct Capture {
    request: ActionRequest,
    camera: DeviceId,
    until: Timestamp,
    shots: Vec<Shot>,
}

#[derive(Default)]
pub struct Recorder {
    rings: BTreeMap<DeviceId, VecDeque<Shot>>,
    active: Vec<Capture>,
}

impl Recorder {
    pub fn push(&mut self, camera: &DeviceId, ts: Timestamp, frame: &Arc<Frame>, people: Vec<Rect>) {
        let frame = if frame.width() > MAX_WIDTH { Arc::new(frame.fit(MAX_WIDTH)) } else { frame.clone() };
        let shot = Shot { ts, frame, people };
        for capture in self.active.iter_mut().filter(|c| &c.camera == camera && ts <= c.until) {
            capture.shots.push(shot.clone());
        }
        let ring = self.rings.entry(camera.clone()).or_default();
        ring.push_back(shot);
        while ring.front().is_some_and(|s| s.ts < ts.plus_secs(-PRE_ROLL_S)) {
            ring.pop_front();
        }
    }

    /// Forgets what was buffered. Called when a camera must look away.
    pub fn forget(&mut self, camera: &DeviceId) {
        self.rings.remove(camera);
    }

    /// Starts recording. A camera that just went dark still has the seconds before the outage.
    pub fn start(&mut self, request: &ActionRequest, camera: &DeviceId, now: Timestamp) -> bool {
        let shots: Vec<Shot> =
            self.rings.get(camera).map(|r| r.iter().cloned().collect()).unwrap_or_default();
        if shots.is_empty() {
            return false;
        }
        let until = now.plus_secs(POST_ROLL_S);
        self.active.push(Capture { request: request.clone(), camera: camera.clone(), until, shots });
        true
    }

    pub fn finished(&mut self, now: Timestamp) -> Vec<(ActionRequest, DeviceId, Vec<Shot>)> {
        let (done, running) =
            std::mem::take(&mut self.active).into_iter().partition(|c: &Capture| c.until < now);
        self.active = running;
        done.into_iter().map(|c| (c.request, c.camera, c.shots)).collect()
    }

    /// Up to `count` pictures spread over the buffered seconds, oldest first.
    pub fn key_frames(&self, camera: &DeviceId, count: usize) -> Vec<Frame> {
        let Some(ring) = self.rings.get(camera).filter(|r| !r.is_empty()) else { return Vec::new() };
        let count = count.min(ring.len()).max(1);
        (0..count).map(|i| (*ring[(i + 1) * ring.len() / count - 1].frame).clone()).collect()
    }
}
