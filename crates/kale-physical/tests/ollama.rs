#![allow(clippy::unwrap_used)]
//! Asks a real vision model on a local Ollama server. Not part of the normal run because it needs
//! a model of several gigabytes:
//!
//!   KALE_TEST_OLLAMA_MODEL=qwen3.8:27b cargo test -p kale-physical --test ollama -- --ignored --nocapture

use kale_core::event::Situation;
use kale_egress::{EgressPolicy, LocalHttp};
use kale_physical::vision::{
    Frame,
    synth::{Actor, DOOR, Pose, Scene},
    vlm::{Vlm, VlmConfig},
};
use rand::SeedableRng;
use std::{sync::Arc, time::Duration};

#[tokio::test]
#[ignore = "needs a local Ollama server with a vision model"]
async fn a_real_model_answers_in_the_expected_form() {
    let model = std::env::var("KALE_TEST_OLLAMA_MODEL").expect("set KALE_TEST_OLLAMA_MODEL");
    let url = std::env::var("KALE_TEST_OLLAMA_URL").unwrap_or_else(|_| "http://127.0.0.1:11434".into());
    let http = LocalHttp::new(Arc::new(EgressPolicy::default()), Duration::from_secs(400), None).unwrap();
    let vlm = Vlm::new(http.clone(), VlmConfig { url: url.clone(), model: model.clone() });
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(3);
    let mut shot = |daylight: f32, actors: Vec<Actor>, parcel: Option<f32>| -> Frame {
        let mut scene = Scene::quiet(daylight);
        scene.actors = actors;
        scene.parcel = parcel;
        scene.render(&mut rng)
    };
    let person = |x: f32, pose, package| Actor::Person { x, scale: 1.0, pose, phase: 1.0, package };
    let scenes = [
        ("empty yard", vec![shot(0.9, vec![], None)]),
        (
            "courier",
            vec![
                shot(0.9, vec![person(120.0, Pose::Walking, true)], None),
                shot(0.9, vec![person(DOOR.0 - 16.0, Pose::Standing, true)], None),
                shot(0.9, vec![person(110.0, Pose::Walking, false)], Some(DOOR.0 + 18.0)),
            ],
        ),
        ("car", vec![shot(0.9, vec![Actor::Vehicle { x: 150.0, scale: 1.1 }], None)]),
    ];
    for (name, frames) in scenes {
        let started = std::time::Instant::now();
        let opinion = vlm.ask(&frames).await.unwrap();
        println!("OPINION {name}: {opinion:?} after {:.1?}", started.elapsed());
        assert!((0.0..=1.0).contains(&opinion.confidence));
        assert_ne!(opinion.situation, Situation::ForcedEntry, "{name} must not look like a break-in");
        assert!(!opinion.reason_tr.is_empty() && !opinion.reason_en.is_empty());
    }
    // Free the memory again.
    let unload = serde_json::json!({ "model": model, "keep_alive": 0 });
    http.request(reqwest::Method::POST, &format!("{url}/api/generate"))
        .unwrap()
        .json(&unload)
        .send()
        .await
        .unwrap();
}
