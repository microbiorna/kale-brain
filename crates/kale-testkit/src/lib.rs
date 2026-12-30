//! Stand-ins for the services KALE-BRAIN talks to: an MQTT broker, a Home Assistant server and an
//! RTSP camera. They speak the real protocols over real sockets, so the adapters under test cannot
//! tell the difference. This crate is a development dependency only.
#![allow(clippy::unwrap_used)]

pub mod broker;
pub mod camera;
pub mod home_assistant;

use std::time::Duration;

/// Polls until `check` returns a value or five seconds have passed.
pub async fn eventually<T>(what: &str, mut check: impl FnMut() -> Option<T>) -> T {
    for _ in 0..500 {
        if let Some(value) = check() {
            return value;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}
