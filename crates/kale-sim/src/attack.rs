//! The four scenarios. Each is a script of raw actions; none of them tells KALE what is going on.

use kale_core::{LocalizedText, Timestamp};
use rand::{RngExt, seq::SliceRandom};
use rand_chacha::ChaCha8Rng;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scenario {
    SilentCameraLeak,
    RfJamBreakIn,
    IotLateral,
    InnocentDay,
}

impl Scenario {
    pub const ALL: [Self; 4] =
        [Self::SilentCameraLeak, Self::RfJamBreakIn, Self::IotLateral, Self::InnocentDay];

    pub fn title(self) -> LocalizedText {
        match self {
            Self::SilentCameraLeak => LocalizedText::new("Sessiz Kamera Sızıntısı", "Silent Camera Leak"),
            Self::RfJamBreakIn => LocalizedText::new("RF Boğma ve Zorla Giriş", "RF Jamming and Break-in"),
            Self::IotLateral => LocalizedText::new("Ele Geçirilmiş Priz", "Hijacked Smart Plug"),
            Self::InnocentDay => LocalizedText::new("Masum Bir Gün", "An Innocent Day"),
        }
    }

    pub fn story(self) -> LocalizedText {
        match self {
            Self::SilentCameraLeak => LocalizedText::new(
                "Gece 23.40, herkes evde. Salon kamerası, daha önce hiç konuşmadığı bir sunucuya gizlice video yüklemeye başlar.",
                "11:40 pm, everybody is home. The living room camera quietly starts uploading video to a server it never talked to.",
            ),
            Self::RfJamBreakIn => LocalizedText::new(
                "Gece 03.00. Zigbee sensörleri boğulur, bahçe kamerası ağdan düşürülür ve biri giriş kapısını zorlar.",
                "3 am. Zigbee sensors are jammed, the garden camera is knocked off the network and somebody forces the front door.",
            ),
            Self::IotLateral => LocalizedText::new(
                "Gündüz 14.20, ev boş. Kahve makinesinin prizi ağ geçidini taklit eder ve NAS'ı taramaya başlar.",
                "2:20 pm, the house is empty. The coffee machine's plug impersonates the gateway and scans the NAS.",
            ),
            Self::InnocentDay => LocalizedText::new(
                "Kargo, eve dönüşler, misafir, mikrodalga paraziti, rüzgâr, kamera güncellemesi ve gece yedeği. Tek bir alarm bile yanlış olur.",
                "Deliveries, homecomings, a guest, microwave noise, wind, a camera update and the nightly backup. A single alarm would be one too many.",
            ),
        }
    }

    /// Local time at which the story begins.
    pub fn begins_at(self) -> (u32, u32) {
        match self {
            Self::SilentCameraLeak => (23, 40),
            Self::RfJamBreakIn => (3, 0),
            Self::IotLateral => (14, 20),
            Self::InnocentDay => (6, 0),
        }
    }

    pub fn seconds(self) -> i64 {
        match self {
            Self::SilentCameraLeak => 180,
            Self::RfJamBreakIn => 170,
            Self::IotLateral => 90,
            Self::InnocentDay => 24 * 3600,
        }
    }

    /// Event time per second of real time in the live demo.
    pub fn playback_speed(self) -> f64 {
        match self {
            Self::SilentCameraLeak => 3.0,
            Self::RfJamBreakIn => 3.0,
            Self::IotLateral => 1.5,
            Self::InnocentDay => 1_800.0,
        }
    }

    pub fn is_attack(self) -> bool {
        self != Self::InnocentDay
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Attack {
    /// Handshake of an implant with its drop zone: no server name, unusual TLS stack.
    Knock,
    Upload,
    /// The attacker's laptop joins the Wi-Fi with a stolen password.
    LaptopJoins,
    /// Radio noise, 0 to 1.
    Jam(f64),
    /// A sensor manages to send through the noise.
    WeakReport(&'static str),
    Deauth {
        frames: u16,
    },
    CameraDown(&'static str),
    BreakIn,
    Shake {
        strength: u8,
    },
    Thud,
    ForceLock,
    DoorFlungOpen,
    MotionInHall,
    Restore,
    /// Searches for a controller under a generated name.
    Lookup,
    LookupController,
    /// Tells the network that the plug is the gateway.
    Poison,
    Probe {
        host: &'static str,
        port: u16,
    },
}

/// Ports a worm tries on a NAS.
const NAS_PORTS: [u16; 18] =
    [22, 445, 139, 5000, 5001, 80, 443, 21, 23, 111, 548, 873, 2049, 3306, 5432, 8080, 8443, 9000];

/// Writes the script. With `improvise` the attacker varies order, timing and tools, and some
/// sensors stay silent, so that detection cannot depend on one exact sequence.
pub fn script(
    scenario: Scenario,
    start: Timestamp,
    rng: &mut ChaCha8Rng,
    improvise: bool,
) -> Vec<(Timestamp, Attack)> {
    let mut plan: Vec<(i64, Attack)> = Vec::new();
    let stretch = if improvise { rng.random_range(0.75..1.35) } else { 1.0 };
    let maybe = |rng: &mut ChaCha8Rng, p: f64| !improvise || rng.random_bool(p);
    match scenario {
        Scenario::SilentCameraLeak => plan.extend([(0, Attack::Knock), (1_500, Attack::Upload)]),
        Scenario::RfJamBreakIn => {
            let mut victims = [
                "door-front",
                "window-living",
                "door-patio",
                "vibration-front",
                "window-kitchen",
                "window-kids",
                "lock-front",
            ];
            if improvise {
                victims.shuffle(rng);
            }
            let count = if improvise { rng.random_range(3..=victims.len()) } else { victims.len() };
            plan.extend([
                (-70_000, Attack::LaptopJoins),
                (0, Attack::Jam(0.72)),
                (12_000, Attack::Jam(0.86)),
            ]);
            for (i, sensor) in victims.into_iter().take(count).enumerate() {
                for round in 0..3 {
                    plan.push((1_800 + i as i64 * 1_700 + round * 14_000, Attack::WeakReport(sensor)));
                }
            }
            plan.push((
                18_000,
                Attack::Deauth { frames: if improvise { rng.random_range(120..700) } else { 450 } },
            ));
            plan.push((19_500, Attack::CameraDown("cam-garden")));
            if improvise && rng.random_bool(0.3) {
                plan.push((21_000, Attack::CameraDown("cam-door")));
            }
            plan.push((32_000, Attack::BreakIn));
            for i in 0..5 {
                if maybe(rng, 0.7) {
                    plan.push((44_000 + i * 4_500, Attack::Shake { strength: rng.random_range(130..=200) }));
                }
            }
            if maybe(rng, 0.7) {
                plan.push((66_000, Attack::Thud));
            }
            if maybe(rng, 0.75) {
                plan.push((67_500, Attack::ForceLock));
            }
            plan.extend([
                (69_000, Attack::DoorFlungOpen),
                (73_000, Attack::MotionInHall),
                (125_000, Attack::Restore),
            ]);
        }
        Scenario::IotLateral => {
            for i in 0..5 {
                plan.push((i * 900, Attack::Lookup));
            }
            plan.push((5_000, Attack::LookupController));
            let (poison, scan) =
                if improvise && rng.random_bool(0.5) { (16_000, 6_000) } else { (6_500, 11_000) };
            for i in 0..35 {
                plan.push((poison + i * 2_000, Attack::Poison));
            }
            let mut ports = NAS_PORTS;
            if improvise {
                ports.shuffle(rng);
            }
            for (i, port) in ports.into_iter().enumerate() {
                plan.push((scan + i as i64 * 220, Attack::Probe { host: "nas", port }));
            }
            for (i, host) in
                ["kale", "laptop", "printer", "tv", "decoy", "hub", "cam-living", "gateway", "speaker"]
                    .into_iter()
                    .enumerate()
            {
                plan.push((scan + 5_000 + i as i64 * 300, Attack::Probe { host, port: 22 }));
                plan.push((scan + 5_150 + i as i64 * 300, Attack::Probe { host, port: 445 }));
            }
            // It keeps trying long after it should have been stopped.
            for i in 0..100 {
                let port = 1_000 + rng.random_range(0..8_000);
                plan.push((scan + 12_000 + i * 600, Attack::Probe { host: "nas", port }));
            }
        }
        Scenario::InnocentDay => {}
    }
    plan.into_iter().map(|(ms, what)| (start.plus_millis((ms as f64 * stretch) as i64), what)).collect()
}
