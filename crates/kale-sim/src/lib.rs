//! Digital twin of a smart home.
//!
//! The twin produces what sensors would deliver: Ethernet frames, Zigbee2MQTT messages, 802.11
//! and BLE bytes, camera pictures and sound. It never produces a conclusion. Whatever KALE finds,
//! it found by analysing these signals with the same code that runs in a real house.

mod attack;
mod harness;
mod house;
mod life;
mod stage;
mod switch;
mod traffic;
mod twin;

pub use attack::Scenario;
pub use harness::{
    Chaos, Check, DEFAULT_START, Harness, HarnessOptions, LEAD_IN_S, STEP_MS, ScenarioReport, ScenarioRun,
    SetupError, run_drill, train,
};
pub use house::{House, PEOPLE};
pub use switch::{Switch, TwinActuator, TwinEnforcer};
pub use twin::{Detail, Twin};
