#![allow(clippy::unwrap_used)]
//! The complete vision chain on moving scenes: render, detect, classify, track, judge.

use kale_core::{Timestamp, event::Situation};
use kale_physical::vision::{
    CameraSetup, Classifier, Finding, Frame, Rect, VisionPipeline,
    synth::{Actor, DOOR, HEIGHT, Pose, Scene, WIDTH},
};
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;

const T: Timestamp = Timestamp(1_798_416_000_000);
const FPS: f32 = 5.0;
const DOOR_X: f32 = DOOR.0 - 16.0;

struct Camera {
    pipeline: VisionPipeline,
    rng: ChaCha8Rng,
    frame: i64,
    night: bool,
    findings: Vec<(f32, Finding)>,
    people_seen: bool,
}

impl Camera {
    fn new(seed: u64, night: bool) -> Self {
        let (x, y, w, h) = DOOR;
        let setup = CameraSetup {
            device: "cam-door".into(),
            door: Some(Rect::new(x / WIDTH as f32, y / HEIGHT as f32, w / WIDTH as f32, h / HEIGHT as f32)),
            private_zones: vec![],
        };
        let pipeline = VisionPipeline::new(setup, Classifier::builtin().unwrap());
        let mut camera = Self {
            pipeline,
            rng: ChaCha8Rng::seed_from_u64(seed),
            frame: 0,
            night,
            findings: vec![],
            people_seen: false,
        };
        camera.play(5.0, |_, _| {});
        camera
    }

    /// Runs a scene for some seconds. `direct` places the actors for each moment.
    fn play(&mut self, seconds: f32, mut direct: impl FnMut(f32, &mut Scene)) {
        for i in 0..(seconds * FPS) as i64 {
            let mut scene = Scene::quiet(if self.night { 0.05 } else { 0.85 });
            scene.time = self.frame as f32 / FPS;
            direct(i as f32 / FPS, &mut scene);
            let ts = T.plus_millis((self.frame as f32 / FPS * 1000.0) as i64);
            let image: Frame = scene.render(&mut self.rng);
            let analysis = self.pipeline.process(ts, &image, self.night);
            self.people_seen |= analysis.confirmed_people > 0;
            self.findings.extend(analysis.findings.into_iter().map(|f| (self.frame as f32 / FPS, f)));
            self.frame += 1;
        }
    }

    fn situations(&self) -> Vec<Situation> {
        self.findings.iter().map(|(_, f)| f.judgement.situation).collect()
    }
}

fn walker(x: f32, t: f32, package: bool) -> Actor {
    Actor::Person { x, scale: 1.0, pose: Pose::Walking, phase: t * 7.0, package }
}

#[test]
fn courier_delivers_a_parcel() {
    for seed in 0..6 {
        let mut cam = Camera::new(seed, false);
        cam.play(4.0, |t, s| s.actors = vec![walker(20.0 + t / 4.0 * (DOOR_X - 20.0), t, true)]);
        cam.play(5.0, |t, s| {
            s.actors =
                vec![Actor::Person { x: DOOR_X, scale: 1.0, pose: Pose::Standing, phase: t, package: true }]
        });
        cam.play(2.0, |t, s| {
            s.parcel = Some(DOOR.0 + 18.0);
            s.actors = vec![Actor::Person {
                x: DOOR_X,
                scale: 1.0,
                pose: Pose::Crouching,
                phase: t,
                package: false,
            }];
        });
        cam.play(4.0, |t, s| {
            s.parcel = Some(DOOR.0 + 18.0);
            s.actors = vec![walker(DOOR_X - t / 4.0 * 230.0, t, false)];
        });
        cam.play(6.0, |_, s| s.parcel = Some(DOOR.0 + 18.0));
        let situations = cam.situations();
        assert!(situations.contains(&Situation::Courier), "seed {seed}: {:?}", cam.findings);
        assert!(!situations.contains(&Situation::ForcedEntry), "seed {seed}: {:?}", cam.findings);
    }
}

#[test]
fn someone_forcing_the_door_is_reported_while_still_there() {
    for seed in 0..6 {
        let mut cam = Camera::new(100 + seed, true);
        cam.play(4.0, |t, s| s.actors = vec![walker(20.0 + t / 4.0 * (DOOR_X - 20.0), t, false)]);
        let arrived = cam.frame as f32 / FPS;
        cam.play(20.0, |t, s| {
            s.actors = vec![Actor::Person {
                x: DOOR_X,
                scale: 1.0,
                pose: Pose::Crouching,
                phase: t * 6.0,
                package: false,
            }]
        });
        let (at, finding) = cam.findings.first().unwrap_or_else(|| panic!("seed {seed}: nothing reported"));
        assert_eq!(finding.judgement.situation, Situation::ForcedEntry, "seed {seed}: {finding:?}");
        assert!(finding.judgement.confidence >= 0.8);
        assert!(at - arrived < 12.0, "seed {seed}: took {} s", at - arrived);
        assert_eq!(cam.findings.len(), 1, "reported once");
        assert!(
            finding.judgement.rationale.tr.contains("kilit")
                || finding.judgement.rationale.tr.contains("kilide")
        );
    }
}

#[test]
fn ordinary_visitors_animals_and_cars_are_not_threats() {
    for seed in 0..6 {
        let night = seed % 2 == 0;
        let mut resident = Camera::new(200 + seed, night);
        resident.play(4.0, |t, s| s.actors = vec![walker(20.0 + t / 4.0 * (DOOR_X - 20.0), t, false)]);
        resident.play(6.0, |t, s| {
            s.actors =
                vec![Actor::Person { x: DOOR_X, scale: 1.0, pose: Pose::Standing, phase: t, package: false }]
        });
        resident.play(6.0, |_, _| {});
        assert_eq!(resident.situations(), [Situation::Visitor], "seed {seed}: {:?}", resident.findings);

        let mut passer = Camera::new(300 + seed, night);
        passer.play(5.0, |t, s| s.actors = vec![walker(-10.0 + t * 30.0, t, false)]);
        passer.play(5.0, |_, _| {});
        assert_eq!(passer.situations(), [Situation::Passerby], "seed {seed}: {:?}", passer.findings);

        let mut cat = Camera::new(400 + seed, night);
        cat.play(9.0, |t, s| {
            s.actors = vec![Actor::Animal { x: -20.0 + t * 40.0, scale: 0.9, phase: t * 9.0 }]
        });
        cat.play(5.0, |_, _| {});
        assert!(!cat.people_seen, "seed {seed}");
        assert_eq!(cat.situations(), [Situation::Animal], "seed {seed}: {:?}", cat.findings);

        let mut car = Camera::new(500 + seed, night);
        car.play(4.0, |t, s| s.actors = vec![Actor::Vehicle { x: -60.0 + t * 110.0, scale: 1.0 }]);
        car.play(5.0, |_, _| {});
        assert!(car.situations().iter().all(|s| *s == Situation::Vehicle), "seed {seed}: {:?}", car.findings);
    }
}

#[test]
fn wind_headlights_and_clouds_are_ignored() {
    for seed in 0..4 {
        let mut cam = Camera::new(600 + seed, seed % 2 == 0);
        cam.play(180.0, |t, s| {
            s.wind = 0.3 + 0.7 * (t * 0.2).sin().abs();
            s.flash = if (t % 40.0) < 1.2 { 0.9 } else { 0.15 * (t * 0.05).sin() };
        });
        assert!(cam.findings.is_empty(), "seed {seed}: {:?}", cam.findings);
        assert!(!cam.people_seen);
    }
}

#[test]
fn analysis_is_fast_enough_for_several_cameras_on_one_core() {
    let mut cam = Camera::new(1, false);
    let mut rng = ChaCha8Rng::seed_from_u64(9);
    let images: Vec<Frame> = (0..50)
        .map(|i| {
            let mut s = Scene::quiet(0.8);
            s.actors = vec![walker(40.0 + i as f32 * 3.0, i as f32 * 0.2, false)];
            s.render(&mut rng)
        })
        .collect();
    let started = std::time::Instant::now();
    for (i, image) in images.iter().enumerate() {
        cam.pipeline.process(T.plus_secs(100).plus_millis(i as i64 * 200), image, false);
    }
    let per_frame = started.elapsed().as_secs_f64() * 1000.0 / images.len() as f64;
    println!("{per_frame:.2} ms per frame");
    assert!(per_frame < 40.0, "{per_frame} ms");
}
