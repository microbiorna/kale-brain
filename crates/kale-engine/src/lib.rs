//! The pipeline that every way of running KALE shares.
//!
//! Raw signals enter as [`SensorInput`], pass the analysers and the fusion brain inside
//! [`Engine`], and leave as responses carried out by [`Orchestrator`]. The live service, the
//! digital twin and the drill mode only differ in where the signals come from and which drivers
//! are plugged in.

mod command;
mod engine;
mod input;
mod orchestrator;
mod presence;
mod recorder;
mod snapshot;

pub use command::{Command, CommandError, DevicePatch};
pub use engine::{Danger, Engine, EngineConfig, EngineOutput, SecondOpinion};
pub use input::SensorInput;
pub use orchestrator::{Completion, EngineState, Orchestrator, Responders, SharedVault, Update};
pub use recorder::CapturedClip;
pub use snapshot::{
    BlockView, CameraView, DeviceState, DeviceView, Household, LedgerView, Pulse, RuleView, Snapshot,
    StateMap,
};
