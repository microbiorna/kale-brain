//! KALE-BRAIN core: a synchronous, deterministic fusion engine.
//!
//! Every engine in this crate consumes event time ([`time::Timestamp`]) and never reads the
//! wall clock. That is what lets the digital twin replay a full day in milliseconds and lets the
//! drill mode prove the live rule set without touching the live network.

pub mod action;
pub mod brain;
pub mod context;
pub mod device;
pub mod dna;
pub mod event;
pub mod ids;
pub mod incident;
pub mod ledger;
pub mod rules;
pub mod text;
pub mod time;

pub use action::{ActionKind, ActionRecord, ActionRequest, ActionStatus};
pub use brain::{Brain, BrainConfig, BrainOutput};
pub use context::{ContextState, HomeMode, ShieldPolicy};
pub use device::{Device, DeviceClass, DeviceRegistry, TrustLevel, Zone, ZoneKind};
pub use event::{Domain, Event, EventDraft, EventKind, EventTag, Severity};
pub use ids::{DeviceId, IncidentId, MacAddr, ZoneId};
pub use incident::{Incident, IncidentStatus};
pub use text::LocalizedText;
pub use time::Timestamp;
