//! What a client needs to draw the current situation.

use crate::orchestrator::Orchestrator;
use kale_core::{
    ActionKind, Device, DeviceId, Event, HomeMode, Incident, LocalizedText, Severity, ShieldPolicy,
    Timestamp, Zone,
    dna::DnaPhase,
    event::LockState,
    ids::{ActionId, IncidentId},
    rules::ChainProgress,
};
use kale_net::{FlowView, sentinel::NetStats};
use kale_physical::{
    privacy::Disposition,
    rf::{ble::TrackerView, zigbee::NodeHealth},
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, sync::Arc};

/// Last known physical state of a device. Fields that do not apply stay empty.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DeviceState {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub open: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub motion: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lock: Option<LockState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub on: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub online: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_event: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_alert: Option<Timestamp>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct DeviceView {
    #[serde(flatten)]
    pub device: Device,
    pub indoor: bool,
    pub state: DeviceState,
    /// Phase of the behavioural profile, for devices with network traffic.
    pub dna: Option<(DnaPhase, f64)>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct CameraView {
    pub device: DeviceId,
    pub online: bool,
    pub disposition: Disposition,
    pub people: usize,
    pub last_frame: Option<Timestamp>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct BlockView {
    pub id: ActionId,
    pub kind: ActionKind,
    /// Devices affected.
    pub devices: Vec<DeviceId>,
    pub applied_at: Timestamp,
    pub expires_at: Option<Timestamp>,
    pub auto: bool,
    pub by: String,
    pub driver: String,
    pub incident: Option<IncidentId>,
    pub stuck: bool,
    pub reason: LocalizedText,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct LedgerView {
    pub entries: u64,
    pub head: Option<String>,
    pub public_key: String,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct RuleView {
    pub id: String,
    pub title: LocalizedText,
    pub why: LocalizedText,
    pub severity: Severity,
    pub attack: Vec<String>,
}

/// Fast-changing part, sent every second.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Pulse {
    pub now: Timestamp,
    pub night: bool,
    pub threat: Severity,
    /// Doors, motion, locks and so on.
    pub states: StateMap,
    pub flows: Vec<FlowView>,
    pub radio: Vec<NodeHealth>,
    pub chains: Vec<ChainProgress>,
    pub cameras: Vec<CameraView>,
    pub siren_until: Option<Timestamp>,
    pub ledger: LedgerView,
    pub traffic: NetStats,
}

/// People, modes, devices and blocks. Sent whenever one of them changes.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Household {
    pub mode: HomeMode,
    pub shield: ShieldPolicy,
    pub shield_active: bool,
    pub glass_broken: bool,
    pub residents_home: Vec<String>,
    pub maintenance_until: Option<Timestamp>,
    pub devices: Vec<DeviceView>,
    pub blocks: Vec<BlockView>,
    pub trackers: Vec<TrackerView>,
}

/// Everything at once, sent when a client connects.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Snapshot {
    pub timezone: String,
    pub zones: Vec<Zone>,
    pub rules: Vec<RuleView>,
    pub drivers: Vec<String>,
    pub events: Vec<Arc<Event>>,
    pub incidents: Vec<Incident>,
    #[serde(flatten)]
    pub household: Household,
    #[serde(flatten)]
    pub pulse: Pulse,
}

const EVENTS: usize = 250;
const FLOWS: usize = 60;

impl Orchestrator {
    pub fn pulse(&self) -> Pulse {
        let engine = self.engine();
        let (brain, now) = (engine.brain(), engine.now());
        let mut flows = engine.net().flows(now);
        flows.truncate(FLOWS);
        Pulse {
            now,
            night: brain.context().is_night(now),
            threat: brain.threat_level(),
            states: engine.device_states().clone(),
            flows,
            radio: engine.zigbee().health(),
            chains: brain.progress(),
            cameras: engine.camera_views(),
            siren_until: self.siren_until(),
            ledger: self.ledger_view(),
            traffic: engine.net().stats(),
        }
    }

    pub fn ledger_view(&self) -> LedgerView {
        let ledger = self.engine().brain().ledger();
        LedgerView {
            entries: ledger.len(),
            head: ledger.head().map(|h| h.hash.to_string()),
            public_key: ledger.public_key_hex(),
        }
    }

    pub fn devices(&self) -> Vec<DeviceView> {
        let engine = self.engine();
        let dna = engine.net().dna();
        engine
            .registry()
            .iter()
            .map(|device| DeviceView {
                indoor: engine.registry().is_indoor(device),
                state: engine.device_states().get(&device.id).cloned().unwrap_or_default(),
                dna: dna.view(&device.id).map(|v| (v.phase, v.progress)),
                device: device.clone(),
            })
            .collect()
    }

    pub fn blocks(&self) -> Vec<BlockView> {
        self.quarantine()
            .active()
            .into_iter()
            .map(|b| BlockView {
                id: b.request.id,
                kind: b.request.kind,
                devices: b.order.targets.into_iter().filter_map(|t| t.device).collect(),
                applied_at: b.applied_at,
                expires_at: b.order.expires_at,
                auto: b.request.auto,
                by: b.request.by,
                driver: b.driver,
                incident: b.request.incident,
                stuck: b.stuck,
                reason: b.request.reason,
            })
            .collect()
    }

    pub fn household(&self) -> Household {
        let engine = self.engine();
        let ctx = engine.context();
        Household {
            mode: ctx.mode,
            shield: ctx.shield,
            shield_active: ctx.shield_active(),
            glass_broken: engine.glass_is_broken(),
            residents_home: ctx.residents_home.iter().cloned().collect(),
            maintenance_until: ctx.maintenance_until.filter(|t| *t > engine.now()),
            devices: self.devices(),
            blocks: self.blocks(),
            trackers: engine.trackers().nearby(engine.now()),
        }
    }

    pub fn snapshot(&self) -> Snapshot {
        let engine = self.engine();
        let brain = engine.brain();
        let mut events: Vec<_> = brain.events().rev().take(EVENTS).cloned().collect();
        events.reverse();
        let rules = brain.rules().map(|r| RuleView {
            id: r.id.clone(),
            title: r.title.clone(),
            why: r.why.clone(),
            severity: r.severity,
            attack: r.attack.clone(),
        });
        Snapshot {
            timezone: engine.context().clock.name().to_owned(),
            zones: engine.registry().zones().cloned().collect(),
            rules: rules.collect(),
            drivers: self.quarantine().drivers().into_iter().map(str::to_owned).collect(),
            events,
            incidents: brain.incidents().cloned().collect(),
            household: self.household(),
            pulse: self.pulse(),
        }
    }
}

/// Device states keyed by device, as persisted between runs.
pub type StateMap = BTreeMap<DeviceId, DeviceState>;
