//! Motion pre-filter: an adaptive background model that decides whether a frame contains anything
//! worth classifying. This is what keeps the CPU idle most of the time.

use super::frame::Rect;

pub const WIDTH: usize = 320;
pub const HEIGHT: usize = 180;
const PIXELS: usize = WIDTH * HEIGHT;
/// Blobs smaller than this are leaves, insects and noise.
const MIN_AREA: usize = 90;
const MAX_BLOBS: usize = 12;

#[derive(Clone, Debug, PartialEq)]
pub struct Blob {
    pub rect: Rect,
    pub area: usize,
}

#[derive(Clone, Debug, Default)]
pub struct MotionResult {
    pub blobs: Vec<Blob>,
    /// Share of the image that changed.
    pub coverage: f32,
    /// The whole picture changed: lights switched, camera moved. Nothing can be said about objects.
    pub scene_change: bool,
}

pub struct MotionDetector {
    mean: Vec<f32>,
    var: Vec<f32>,
    /// Consecutive frames a pixel has been foreground, for absorbing objects that stay.
    stay: Vec<u16>,
    diff: Vec<f32>,
    mask: Vec<bool>,
    frames: u32,
    disturbed: u32,
}

impl Default for MotionDetector {
    fn default() -> Self {
        Self {
            mean: vec![0.0; PIXELS],
            var: vec![36.0; PIXELS],
            stay: vec![0; PIXELS],
            diff: vec![0.0; PIXELS],
            mask: vec![false; PIXELS],
            frames: 0,
            disturbed: 0,
        }
    }
}

impl MotionDetector {
    /// Frames needed before the background is trusted.
    pub const WARM_UP: u32 = 12;

    /// Processes a `WIDTH` x `HEIGHT` grey image.
    pub fn process(&mut self, luma: &[u8]) -> MotionResult {
        if luma.len() != PIXELS {
            return MotionResult::default();
        }
        if self.frames == 0 {
            for (m, v) in self.mean.iter_mut().zip(luma) {
                *m = f32::from(*v);
            }
        }
        self.frames = self.frames.saturating_add(1);
        // Remove global brightness changes (clouds, exposure) before looking for objects.
        let offset = self.global_shift(luma);
        let mut changed = 0;
        for i in 0..PIXELS {
            let d = f32::from(luma[i]) - self.mean[i] - offset;
            self.diff[i] = d;
            let foreground = d * d > (self.var[i] * 14.0).max(210.0);
            self.mask[i] = foreground;
            changed += usize::from(foreground);
        }
        let coverage = changed as f32 / PIXELS as f32;
        let learning = self.frames <= Self::WARM_UP;
        let scene_change = !learning && (coverage > 0.45 || offset.abs() > 70.0);
        self.update_background(luma, offset, learning);
        if scene_change {
            self.disturbed += 1;
            if self.disturbed > 8 {
                // It is not going back: start over with the new view.
                self.frames = 0;
                self.disturbed = 0;
                self.stay.fill(0);
            }
            return MotionResult { blobs: Vec::new(), coverage, scene_change };
        }
        self.disturbed = 0;
        let blobs = if learning { Vec::new() } else { self.blobs() };
        MotionResult { blobs, coverage, scene_change }
    }

    fn global_shift(&self, luma: &[u8]) -> f32 {
        let mut samples: Vec<f32> =
            (0..PIXELS).step_by(37).map(|i| f32::from(luma[i]) - self.mean[i]).collect();
        let middle = samples.len() / 2;
        *samples.select_nth_unstable_by(middle, f32::total_cmp).1
    }

    fn update_background(&mut self, luma: &[u8], offset: f32, learning: bool) {
        for i in 0..PIXELS {
            let value = f32::from(luma[i]);
            if self.mask[i] && !learning {
                self.stay[i] = self.stay[i].saturating_add(1);
                // A parked car or a delivered parcel becomes background after a while.
                if self.stay[i] > 400 {
                    self.mean[i] = value;
                    self.var[i] = 36.0;
                    self.stay[i] = 0;
                }
                continue;
            }
            self.stay[i] = 0;
            let alpha = if learning { 1.0 / self.frames as f32 } else { 0.03 };
            let d = value - self.mean[i];
            self.mean[i] += alpha * d;
            let residual = d - offset;
            self.var[i] = (self.var[i] * (1.0 - alpha) + alpha * residual * residual).clamp(9.0, 900.0);
        }
    }

    fn blobs(&mut self) -> Vec<Blob> {
        // Majority vote in a 3x3 neighbourhood removes speckle and closes pinholes.
        let source = std::mem::take(&mut self.mask);
        let mut clean = vec![false; PIXELS];
        for y in 1..HEIGHT - 1 {
            for x in 1..WIDTH - 1 {
                let i = y * WIDTH + x;
                let votes: usize = [i - WIDTH - 1, i - 1, i + WIDTH - 1]
                    .into_iter()
                    .map(|s| usize::from(source[s]) + usize::from(source[s + 1]) + usize::from(source[s + 2]))
                    .sum();
                clean[i] = votes >= 5;
            }
        }
        self.mask = source;
        let mut visited = vec![false; PIXELS];
        let mut stack = Vec::new();
        let mut found = Vec::new();
        for start in 0..PIXELS {
            if !clean[start] || visited[start] {
                continue;
            }
            visited[start] = true;
            stack.push(start);
            let (mut x0, mut y0, mut x1, mut y1, mut area) = (WIDTH, HEIGHT, 0, 0, 0);
            while let Some(i) = stack.pop() {
                let (x, y) = (i % WIDTH, i / WIDTH);
                (x0, y0, x1, y1) = (x0.min(x), y0.min(y), x1.max(x), y1.max(y));
                area += 1;
                // Bridge gaps of one pixel so limbs stay attached.
                for (dx, dy) in [
                    (-2i32, 0i32),
                    (2, 0),
                    (0, -2),
                    (0, 2),
                    (-1, 0),
                    (1, 0),
                    (0, -1),
                    (0, 1),
                    (-1, -1),
                    (1, 1),
                    (-1, 1),
                    (1, -1),
                ] {
                    let (nx, ny) = (x as i32 + dx, y as i32 + dy);
                    if (0..WIDTH as i32).contains(&nx) && (0..HEIGHT as i32).contains(&ny) {
                        let n = ny as usize * WIDTH + nx as usize;
                        if clean[n] && !visited[n] {
                            visited[n] = true;
                            stack.push(n);
                        }
                    }
                }
            }
            if area >= MIN_AREA {
                let rect = Rect::new(x0 as f32, y0 as f32, (x1 - x0 + 1) as f32, (y1 - y0 + 1) as f32);
                found.push(Blob { rect, area });
            }
        }
        merge_fragments(&mut found);
        found.sort_by_key(|b| std::cmp::Reverse(b.area));
        found.truncate(MAX_BLOBS);
        found
    }

    /// Absolute difference from the background inside a square around `rect`, resampled and
    /// normalised. The classifier sees silhouettes, not the scene, which is what makes a small
    /// network sufficient.
    pub fn silhouette(&self, rect: &Rect, side: usize) -> Vec<f32> {
        let (cx, cy) = rect.center();
        let extent = rect.w.max(rect.h) * 1.12;
        let step = extent / side as f32;
        let sample = |x: f32, y: f32| -> f32 {
            let (xi, yi) = (x.floor() as i64, y.floor() as i64);
            if (0..WIDTH as i64).contains(&xi) && (0..HEIGHT as i64).contains(&yi) {
                self.diff[yi as usize * WIDTH + xi as usize].abs()
            } else {
                0.0
            }
        };
        let mut out = Vec::with_capacity(side * side);
        for row in 0..side {
            for col in 0..side {
                let x = cx - extent / 2.0 + (col as f32 + 0.5) * step;
                let y = cy - extent / 2.0 + (row as f32 + 0.5) * step;
                let q = step / 4.0;
                out.push(
                    (sample(x - q, y - q)
                        + sample(x + q, y - q)
                        + sample(x - q, y + q)
                        + sample(x + q, y + q))
                        / 4.0,
                );
            }
        }
        let peak = out.iter().copied().fold(1.0, f32::max);
        out.iter_mut().for_each(|v| *v = (*v / peak).min(1.0));
        out
    }

    /// Share of strongly changed pixels in an area, a proxy for busy hands at the lock.
    pub fn activity(&self, area: &Rect) -> f32 {
        let (mut hits, mut total) = (0u32, 0u32);
        for y in area.y.max(0.0) as usize..((area.y + area.h).max(0.0) as usize).min(HEIGHT) {
            for x in area.x.max(0.0) as usize..((area.x + area.w).max(0.0) as usize).min(WIDTH) {
                hits += u32::from(self.diff[y * WIDTH + x].abs() > 18.0);
                total += 1;
            }
        }
        hits as f32 / total.max(1) as f32
    }
}

/// Joins pieces of one object. Two cases occur in practice: parts that touch, and a figure whose
/// middle blends into the background, leaving a torso above and legs below.
fn merge_fragments(blobs: &mut Vec<Blob>) {
    let belongs_together = |a: &Rect, b: &Rect| {
        let shared = (a.x + a.w).min(b.x + b.w) - a.x.max(b.x);
        let narrow = a.w.min(b.w);
        if a.grown(3.0).intersection(b) > 0.0 && shared > 0.4 * narrow {
            return true;
        }
        let (upper, lower) = if a.y < b.y { (a, b) } else { (b, a) };
        let gap = lower.y - (upper.y + upper.h);
        let height = lower.y + lower.h - upper.y;
        let width = (a.x + a.w).max(b.x + b.w) - a.x.min(b.x);
        shared > 0.5 * narrow && gap <= 22.0 && gap <= 0.65 * upper.h.min(lower.h) && height >= 1.6 * width
    };
    let mut i = 0;
    while i < blobs.len() {
        let near = (i + 1..blobs.len()).find(|j| belongs_together(&blobs[i].rect, &blobs[*j].rect));
        match near {
            Some(j) => {
                let b = blobs.swap_remove(j);
                let a = &mut blobs[i];
                let (x0, y0) = (a.rect.x.min(b.rect.x), a.rect.y.min(b.rect.y));
                let (x1, y1) = (
                    (a.rect.x + a.rect.w).max(b.rect.x + b.rect.w),
                    (a.rect.y + a.rect.h).max(b.rect.y + b.rect.h),
                );
                a.rect = Rect::new(x0, y0, x1 - x0, y1 - y0);
                a.area += b.area;
                i = 0;
            }
            None => i += 1,
        }
    }
}
