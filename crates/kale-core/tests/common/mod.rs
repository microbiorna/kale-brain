//! A small house used by the integration tests.
#![allow(dead_code)]

use kale_core::{
    context::ContextState,
    device::{Device, DeviceClass, DeviceRegistry, TrustLevel, Zone, ZoneKind},
    event::*,
    ids::{DeviceId, MacAddr},
    ledger::{Ledger, LedgerSigner},
    rules::RuleSet,
    text::LocalizedText,
    time::{ManualClock, Timestamp},
    *,
};
use std::{net::IpAddr, sync::Arc};

/// 2026-12-28 03:00:00 in Istanbul.
pub const NIGHT: Timestamp = Timestamp(1_798_416_000_000);
/// 14:00 on the same day.
pub const DAY: Timestamp = Timestamp(1_798_416_000_000 + 11 * 3_600_000);

pub fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn device(id: &str, class: DeviceClass, zone: &str, perimeter: bool, trust: TrustLevel) -> Device {
    let mut d = Device::new(id, LocalizedText::same(id), class);
    d.zone = Some(zone.into());
    d.perimeter = perimeter;
    d.trust = trust;
    d
}

pub fn registry() -> DeviceRegistry {
    use DeviceClass::*;
    use TrustLevel::{Admin, Trusted};
    let zones = [("hall", ZoneKind::Indoor), ("garden", ZoneKind::Outdoor)].map(|(id, kind)| Zone {
        id: id.into(),
        name: LocalizedText::same(id),
        kind,
        polygon: vec![],
        passages: vec![],
    });
    DeviceRegistry::new(
        [
            device("cam-garden", IpCamera, "garden", true, Trusted),
            device("cam-door", IpCamera, "garden", true, Trusted),
            device("cam-living", IpCamera, "hall", false, Trusted),
            device("door-front", ContactSensor, "hall", true, Trusted),
            device("window-living", ContactSensor, "hall", true, Trusted),
            device("window-bed", ContactSensor, "hall", true, Trusted),
            device("motion-hall", MotionSensor, "hall", false, Trusted),
            device("lock-front", SmartLock, "hall", true, Trusted),
            device("vibration-front", VibrationSensor, "hall", true, Trusted),
            device("plug-coffee", SmartPlug, "hall", false, Trusted),
            device("nas", Nas, "hall", false, Trusted),
            device("laptop", Laptop, "hall", false, Admin),
            device("stranger", DeviceClass::Unknown, "hall", false, TrustLevel::Unknown),
        ],
        zones,
    )
}

pub struct House {
    pub brain: Brain,
    pub opened: Vec<Incident>,
    pub actions: Vec<ActionRequest>,
}

impl House {
    pub fn new(residents: &[&str]) -> Self {
        Self::with_rules(residents, RuleSet::builtin().unwrap())
    }

    pub fn with_rules(residents: &[&str], rules: RuleSet) -> Self {
        Self::with_devices(residents, rules, registry())
    }

    pub fn with_devices(residents: &[&str], rules: RuleSet, devices: DeviceRegistry) -> Self {
        let context = ContextState {
            residents_home: residents.iter().map(|r| (*r).to_owned()).collect(),
            presence_known: true,
            ..Default::default()
        };
        let ledger = Ledger::in_memory(LedgerSigner::from_seed([7; 32]));
        let clock = Arc::new(ManualClock::new(NIGHT));
        let cfg = BrainConfig::new(context, rules);
        Self { brain: Brain::new(cfg, devices, ledger, clock), opened: vec![], actions: vec![] }
    }

    fn absorb(&mut self, out: Vec<BrainOutput>) {
        for item in out {
            match item {
                BrainOutput::Incident(i) if !self.opened.iter().any(|o| o.id == i.id) => self.opened.push(*i),
                BrainOutput::Action(a) => self.actions.push(*a),
                BrainOutput::LedgerFault(e) => panic!("ledger fault: {e}"),
                _ => {}
            }
        }
    }

    pub fn event(&mut self, ts: Timestamp, device: Option<&str>, kind: EventKind) -> &mut Self {
        let out = self.brain.ingest(EventDraft::new(ts, "test", kind).device(device.map(DeviceId::from)));
        self.absorb(out);
        self
    }

    pub fn tick(&mut self, ts: Timestamp) -> &mut Self {
        let out = self.brain.tick(ts);
        self.absorb(out);
        self
    }

    pub fn act(&mut self, record: ActionRecord) -> &mut Self {
        let out = self.brain.record_action(record);
        self.absorb(out);
        self
    }

    pub fn rules_opened(&self) -> Vec<&str> {
        self.opened.iter().map(|i| i.rule.as_str()).collect()
    }

    /// Incidents that ended up standing on their own.
    pub fn standing(&self) -> Vec<Incident> {
        self.brain.incidents().filter(|i| i.status != IncidentStatus::Merged).cloned().collect()
    }
}

pub fn lqi_drop() -> EventKind {
    EventKind::ZigbeeLqiDrop { baseline: 178.0, current: 32.0, sigma: 11.0 }
}
pub fn deauth() -> EventKind {
    EventKind::WifiDeauthBurst {
        bssid: MacAddr([2, 0, 0, 0, 0, 1]),
        victim: None,
        frames: 420,
        window_ms: 3000,
    }
}
pub fn camera_lost() -> EventKind {
    EventKind::CameraStream { online: false, reason: StreamReason::WifiLoss }
}
pub fn lock(state: LockState, method: LockMethod) -> EventKind {
    EventKind::Lock { state, method, user: None }
}
pub fn presence(person: &str, home: bool) -> EventKind {
    EventKind::Presence { person: person.into(), home, via: "wifi".into() }
}
pub fn exfiltration(known: bool) -> EventKind {
    EventKind::Exfiltration {
        dst: ip("203.0.113.66"),
        dst_name: None,
        bytes: 62_000_000,
        duration_s: 60,
        rate_bps: 8_200_000,
        encrypted: true,
        known_destination: known,
        surprise_db: 41.0,
    }
}
pub fn deviation() -> EventKind {
    EventKind::BehaviorDeviation {
        surprise_db: 71.0,
        reasons: vec![DeviationReason::Destination, DeviationReason::Volume],
        detail: LocalizedText::same("x"),
    }
}
pub fn arp_spoof() -> EventKind {
    EventKind::ArpSpoof {
        attacker: MacAddr([0, 1, 2, 3, 4, 5]),
        claimed_ip: ip("192.168.1.1"),
        legitimate: Some(MacAddr([0, 1, 2, 3, 4, 1])),
        gateway: true,
    }
}
pub fn port_scan() -> EventKind {
    EventKind::PortScan { first_target: ip("192.168.1.10"), hosts: 3, ports: 48, sample_ports: vec![22, 445] }
}

/// The evidence of the coordinated intrusion scenario, as (offset in ms, device, event).
pub fn intrusion() -> Vec<(i64, Option<&'static str>, EventKind)> {
    vec![
        (0, Some("door-front"), lqi_drop()),
        (1_500, Some("window-living"), lqi_drop()),
        (2_500, Some("window-bed"), lqi_drop()),
        (20_000, None, deauth()),
        (24_000, Some("cam-garden"), camera_lost()),
        (61_000, Some("vibration-front"), EventKind::Tamper { kind: TamperKind::Vibration, intensity: 0.9 }),
        (66_000, Some("lock-front"), lock(LockState::Forced, LockMethod::Unknown)),
        (67_000, Some("door-front"), EventKind::Contact { open: true }),
    ]
}
