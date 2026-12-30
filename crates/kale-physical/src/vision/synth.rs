//! Synthetic camera scenes.
//!
//! Renders a house front as an infrared or daylight camera would see it: sensor noise, moving
//! foliage, changing light and articulated figures. The twin streams these frames through the real
//! pipeline, and the training program draws its examples from the same renderer.

use super::frame::Frame;
use rand::{Rng, RngExt};

pub const WIDTH: usize = 320;
pub const HEIGHT: usize = 180;
/// Height of the ground line where people stand in front of the door.
pub const GROUND: f32 = 158.0;
/// The front door in image coordinates.
pub const DOOR: (f32, f32, f32, f32) = (206.0, 62.0, 40.0, 94.0);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pose {
    Walking,
    Standing,
    /// Bent over the lock.
    Crouching,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Actor {
    Person { x: f32, scale: f32, pose: Pose, phase: f32, package: bool },
    Vehicle { x: f32, scale: f32 },
    Animal { x: f32, scale: f32, phase: f32 },
}

/// What the camera looks at.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Backdrop {
    /// The front door with a shrub next to it.
    #[default]
    Porch,
    /// Lawn, fence and a tree, with the neighbour's house at the edge.
    Garden,
    Living,
    Nursery,
}

#[derive(Clone, Debug)]
pub struct Scene {
    pub backdrop: Backdrop,
    /// 0 is a moonless night seen in infrared, 1 is noon.
    pub daylight: f32,
    pub actors: Vec<Actor>,
    /// Horizontal position of a parcel left on the ground.
    pub parcel: Option<f32>,
    /// Foliage movement, 0 to 1.
    pub wind: f32,
    /// Position of the foliage cycle.
    pub time: f32,
    /// Sudden light change, for example passing headlights.
    pub flash: f32,
    /// Standard deviation of sensor noise in grey levels.
    pub noise: f32,
}

impl Scene {
    pub fn quiet(daylight: f32) -> Self {
        Self {
            backdrop: Backdrop::Porch,
            daylight,
            actors: Vec::new(),
            parcel: None,
            wind: 0.2,
            time: 0.0,
            flash: 0.0,
            noise: 3.0,
        }
    }

    pub fn render(&self, rng: &mut impl Rng) -> Frame {
        let mut c = Canvas { px: vec![0.0; WIDTH * HEIGHT] };
        let day = self.daylight.clamp(0.0, 1.0);
        let lit = |night: f32, noon: f32| night + (noon - night) * day;
        match self.backdrop {
            Backdrop::Porch => self.porch(&mut c, &lit),
            Backdrop::Garden => self.garden(&mut c, &lit),
            Backdrop::Living => living(&mut c, &lit),
            Backdrop::Nursery => nursery(&mut c, &lit),
        }
        if let Some(x) = self.parcel {
            c.rect(x - 8.0, GROUND - 12.0, 16.0, 12.0, lit(108.0, 176.0));
            c.rect(x - 1.0, GROUND - 12.0, 2.0, 12.0, lit(132.0, 206.0));
        }
        for actor in &self.actors {
            c.actor(actor, day);
        }
        let flash = self.flash * 40.0;
        let data =
            c.px.iter()
                .map(|v| {
                    // Two uniform draws are close enough to Gaussian sensor noise.
                    let noise = (rng.random::<f32>() + rng.random::<f32>() - 1.0) * self.noise * 2.4;
                    (v + flash + noise).clamp(0.0, 255.0) as u8
                })
                .collect();
        Frame::grey(WIDTH, HEIGHT, data).expect("canvas has the declared size")
    }
}

impl Scene {
    fn porch(&self, c: &mut Canvas, lit: &impl Fn(f32, f32) -> f32) {
        // Sky, wall, ground.
        for y in 0..HEIGHT {
            for x in 0..WIDTH {
                let (fx, fy) = (x as f32, y as f32);
                let base = if fy > GROUND - 6.0 {
                    lit(46.0, 128.0) + (fx * 0.35).sin() * 3.0
                } else if fx > 120.0 {
                    let brick = if (y / 6 + x / 14) % 2 == 0 { 3.0 } else { -3.0 };
                    lit(66.0, 158.0) + brick
                } else {
                    lit(20.0, 205.0) - fy * lit(0.02, 0.25)
                };
                c.px[y * WIDTH + x] = base;
            }
        }
        let (dx, dy, dw, dh) = DOOR;
        c.rect(dx - 3.0, dy - 3.0, dw + 6.0, dh + 3.0, lit(92.0, 190.0));
        c.rect(dx, dy, dw, dh, lit(38.0, 84.0));
        c.ellipse(dx + 6.0, dy + 50.0, 1.8, 1.8, lit(120.0, 210.0));
        c.rect(140.0, 74.0, 40.0, 34.0, lit(28.0, 96.0));
        c.rect(159.0, 74.0, 2.0, 34.0, lit(80.0, 176.0));
        // A shrub that never stands still.
        for i in 0..26 {
            let f = i as f32;
            let sway = self.wind * 5.0 * (self.time * 1.7 + f * 0.9).sin();
            let (bx, by) = (70.0 + (f * 47.0) % 44.0 + sway, 112.0 + (f * 31.0) % 42.0);
            c.ellipse(bx, by, 7.0, 5.0, lit(34.0, 70.0) + (f * 13.0) % 14.0);
        }
    }

    fn garden(&self, c: &mut Canvas, lit: &impl Fn(f32, f32) -> f32) {
        for y in 0..HEIGHT {
            for x in 0..WIDTH {
                let (fx, fy) = (x as f32, y as f32);
                c.px[y * WIDTH + x] = if fy > 104.0 {
                    lit(44.0, 118.0) + ((fx * 0.9 + fy * 1.7).sin() * 4.0) + (fy - 104.0) * 0.12
                } else {
                    lit(18.0, 208.0) - fy * lit(0.01, 0.2)
                };
            }
        }
        // Neighbour's house with a window, then the fence.
        c.rect(0.0, 22.0, 62.0, 70.0, lit(58.0, 150.0));
        c.rect(10.0, 36.0, 34.0, 34.0, lit(126.0, 86.0));
        for i in 0..27 {
            c.rect(i as f32 * 12.0, 78.0, 8.0, 30.0, lit(72.0, 164.0));
        }
        c.rect(0.0, 86.0, WIDTH as f32, 3.0, lit(60.0, 146.0));
        c.rect(248.0, 60.0, 10.0, 70.0, lit(30.0, 74.0));
        for i in 0..18 {
            let f = i as f32;
            let sway = self.wind * 4.0 * (self.time * 1.3 + f).sin();
            c.ellipse(
                228.0 + (f * 41.0) % 52.0 + sway,
                22.0 + (f * 29.0) % 42.0,
                12.0,
                9.0,
                lit(28.0, 66.0) + (f * 11.0) % 12.0,
            );
        }
    }
}

fn living(c: &mut Canvas, lit: &impl Fn(f32, f32) -> f32) {
    c.rect(0.0, 0.0, WIDTH as f32, 122.0, lit(62.0, 172.0));
    c.rect(0.0, 122.0, WIDTH as f32, 58.0, lit(42.0, 116.0));
    c.rect(28.0, 24.0, 62.0, 56.0, lit(24.0, 226.0));
    c.rect(57.0, 24.0, 3.0, 56.0, lit(84.0, 188.0));
    c.rect(196.0, 44.0, 84.0, 48.0, lit(16.0, 26.0));
    c.rect(184.0, 100.0, 108.0, 20.0, lit(52.0, 92.0));
    c.rect(26.0, 104.0, 112.0, 28.0, lit(76.0, 96.0));
    c.rect(20.0, 92.0, 124.0, 14.0, lit(86.0, 108.0));
    c.ellipse(158.0, 150.0, 44.0, 12.0, lit(56.0, 140.0));
}

fn nursery(c: &mut Canvas, lit: &impl Fn(f32, f32) -> f32) {
    c.rect(0.0, 0.0, WIDTH as f32, 126.0, lit(70.0, 196.0));
    c.rect(0.0, 126.0, WIDTH as f32, 54.0, lit(48.0, 148.0));
    c.rect(70.0, 84.0, 134.0, 6.0, lit(120.0, 224.0));
    c.rect(70.0, 132.0, 134.0, 6.0, lit(120.0, 224.0));
    for i in 0..12 {
        c.rect(72.0 + i as f32 * 11.6, 84.0, 3.0, 52.0, lit(112.0, 214.0));
    }
    c.rect(78.0, 116.0, 118.0, 14.0, lit(140.0, 236.0));
    for i in 0..4 {
        c.ellipse(108.0 + i as f32 * 20.0, 34.0 + (i % 2) as f32 * 10.0, 6.0, 6.0, lit(96.0, 160.0));
    }
    c.rect(238.0, 70.0, 56.0, 62.0, lit(60.0, 132.0));
}

struct Canvas {
    px: Vec<f32>,
}

impl Canvas {
    fn fill(&mut self, x0: f32, y0: f32, x1: f32, y1: f32, value: f32, inside: impl Fn(f32, f32) -> bool) {
        let clip = |v: f32, max: usize| v.max(0.0).min(max as f32) as usize;
        for y in clip(y0.floor(), HEIGHT)..clip(y1.ceil(), HEIGHT) {
            for x in clip(x0.floor(), WIDTH)..clip(x1.ceil(), WIDTH) {
                if inside(x as f32 + 0.5, y as f32 + 0.5) {
                    self.px[y * WIDTH + x] = value;
                }
            }
        }
    }
    fn rect(&mut self, x: f32, y: f32, w: f32, h: f32, value: f32) {
        self.fill(x, y, x + w, y + h, value, |px, py| px >= x && px < x + w && py >= y && py < y + h);
    }
    fn ellipse(&mut self, cx: f32, cy: f32, rx: f32, ry: f32, value: f32) {
        self.fill(cx - rx, cy - ry, cx + rx, cy + ry, value, |px, py| {
            ((px - cx) / rx).powi(2) + ((py - cy) / ry).powi(2) <= 1.0
        });
    }
    fn limb(&mut self, (ax, ay): (f32, f32), (bx, by): (f32, f32), width: f32, value: f32) {
        let (dx, dy) = (bx - ax, by - ay);
        let len2 = (dx * dx + dy * dy).max(0.01);
        self.fill(
            ax.min(bx) - width,
            ay.min(by) - width,
            ax.max(bx) + width,
            ay.max(by) + width,
            value,
            |px, py| {
                let t = (((px - ax) * dx + (py - ay) * dy) / len2).clamp(0.0, 1.0);
                (px - ax - t * dx).powi(2) + (py - ay - t * dy).powi(2) <= (width / 2.0).powi(2)
            },
        );
    }

    fn actor(&mut self, actor: &Actor, day: f32) {
        // Skin and clothing glow in infrared and are darker than the wall by day.
        let tone = |night: f32, noon: f32| night + (noon - night) * day;
        match *actor {
            Actor::Person { x, scale: s, pose, phase, package } => {
                let (body, skin, legs) = (tone(142.0, 58.0), tone(186.0, 120.0), tone(112.0, 38.0));
                let foot = GROUND;
                let crouch = pose == Pose::Crouching;
                let hip = foot - if crouch { 24.0 } else { 38.0 } * s;
                let lean = if crouch { 15.0 * s } else { 0.0 };
                let shoulder = hip - if crouch { 22.0 } else { 34.0 } * s;
                let stride = if pose == Pose::Walking { 11.0 * s * phase.sin() } else { 4.0 * s };
                for side in [-1.0, 1.0] {
                    let knee =
                        (x + side * stride * 0.5 + if crouch { 8.0 * s } else { 0.0 }, foot - 18.0 * s);
                    self.limb((x, hip), knee, 8.0 * s, legs);
                    self.limb(knee, (x + side * stride, foot - 2.0), 6.5 * s, legs);
                }
                self.limb((x, hip), (x + lean, shoulder), 17.0 * s, body);
                self.ellipse(x + lean * 1.25, shoulder - 12.0 * s, 7.0 * s, 8.5 * s, skin);
                let hand = if crouch {
                    // Working at the lock: short, fast arm movements.
                    (
                        x + lean + 17.0 * s + 3.5 * s * (phase * 3.0).sin(),
                        shoulder + 7.0 * s + 3.0 * s * (phase * 4.1).cos(),
                    )
                } else if package {
                    (x + 13.0 * s, shoulder + 19.0 * s)
                } else {
                    (x + 9.0 * s * (phase + 1.6).sin(), hip - 1.0 * s)
                };
                self.limb((x + lean, shoulder + 5.0 * s), hand, 5.5 * s, body);
                if package {
                    self.rect(x + 4.0 * s, shoulder + 11.0 * s, 21.0 * s, 16.0 * s, tone(110.0, 184.0));
                }
            }
            Actor::Vehicle { x, scale: s } => {
                let (paint, glass, tyre) = (tone(128.0, 78.0), tone(58.0, 34.0), tone(24.0, 22.0));
                let y = GROUND - 10.0 * s;
                self.rect(x - 52.0 * s, y - 26.0 * s, 104.0 * s, 26.0 * s, paint);
                self.rect(x - 30.0 * s, y - 44.0 * s, 58.0 * s, 19.0 * s, paint);
                self.rect(x - 25.0 * s, y - 41.0 * s, 48.0 * s, 13.0 * s, glass);
                for wheel in [-32.0, 32.0] {
                    self.ellipse(x + wheel * s, y, 10.0 * s, 10.0 * s, tyre);
                }
            }
            Actor::Animal { x, scale: s, phase } => {
                let fur = tone(168.0, 52.0);
                let y = GROUND - 14.0 * s;
                self.ellipse(x, y, 15.0 * s, 6.5 * s, fur);
                self.ellipse(x + 17.0 * s, y - 6.0 * s, 5.5 * s, 5.0 * s, fur);
                self.limb((x - 14.0 * s, y - 2.0 * s), (x - 24.0 * s, y - 12.0 * s), 3.0 * s, fur);
                for (i, leg) in [-10.0, -6.0, 7.0, 11.0].into_iter().enumerate() {
                    let step = 3.5 * s * (phase + i as f32 * 1.7).sin();
                    self.limb((x + leg * s, y + 3.0 * s), (x + leg * s + step, GROUND), 3.0 * s, fur);
                }
            }
        }
    }
}
