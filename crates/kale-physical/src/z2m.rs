//! Zigbee2MQTT payload decoding.
//!
//! Zigbee2MQTT publishes the full state of a device whenever any part of it changes, so a battery
//! report repeats the old contact state. The decoder remembers what it has seen and emits an event
//! only when something actually changed.

use kale_core::{
    Device, DeviceClass, DeviceId, DeviceRegistry, EventDraft, EventKind, LocalizedText, Timestamp,
    event::{HazardKind, LockMethod, LockState, TamperKind},
};
use serde_json::Value;
use std::collections::HashMap;

const SOURCE: &str = "zigbee2mqtt";

#[derive(Clone, Debug, PartialEq)]
pub enum Z2mOutput {
    Event(EventDraft),
    /// Link quality of a message, 0 to 255.
    LinkQuality {
        device: DeviceId,
        lqi: u8,
    },
    /// The device list published by the bridge.
    Inventory(Vec<Device>),
}

pub struct Z2mDecoder {
    base: String,
    last: HashMap<DeviceId, HashMap<&'static str, Value>>,
}

impl Z2mDecoder {
    pub fn new(base_topic: &str) -> Self {
        Self { base: base_topic.trim_end_matches('/').to_owned(), last: HashMap::new() }
    }

    pub fn subscription(&self) -> String {
        format!("{}/#", self.base)
    }

    pub fn decode(
        &mut self,
        ts: Timestamp,
        topic: &str,
        payload: &[u8],
        registry: &DeviceRegistry,
    ) -> Vec<Z2mOutput> {
        let Some(path) = topic.strip_prefix(&self.base).and_then(|p| p.strip_prefix('/')) else {
            return Vec::new();
        };
        match path {
            "bridge/state" => return bridge_state(ts, payload).map(Z2mOutput::Event).into_iter().collect(),
            "bridge/devices" => return inventory(payload).map(Z2mOutput::Inventory).into_iter().collect(),
            _ if path.starts_with("bridge/") => return Vec::new(),
            _ => {}
        }
        // Commands sent by others travel on the same tree.
        if path.ends_with("/set") || path.ends_with("/get") {
            return Vec::new();
        }
        let name = path.strip_suffix("/availability").unwrap_or(path);
        let Some(device) = registry.by_alias(name) else {
            // Danger to life counts even if nobody has listed the detector.
            let state = serde_json::from_slice(payload).unwrap_or_default();
            return self.hazards(ts, &name.into(), &state);
        };
        if name.len() != path.len() {
            let online = is_online(payload);
            return self
                .changed(&device.id, "availability", Value::Bool(online))
                .then(|| {
                    let detail = if online { "online" } else { "offline" };
                    let kind =
                        EventKind::AdapterState { adapter: name.to_owned(), online, detail: detail.into() };
                    Z2mOutput::Event(EventDraft::new(ts, SOURCE, kind).device(device.id.clone()))
                })
                .into_iter()
                .collect();
        }
        let Ok(Value::Object(state)) = serde_json::from_slice(payload) else { return Vec::new() };
        self.decode_state(ts, device, &Value::Object(state))
    }

    fn changed(&mut self, device: &DeviceId, field: &'static str, value: Value) -> bool {
        self.last.entry(device.clone()).or_default().insert(field, value.clone()) != Some(value)
    }

    fn hazards(&mut self, ts: Timestamp, device: &DeviceId, state: &Value) -> Vec<Z2mOutput> {
        let fields = [
            ("smoke", HazardKind::Smoke),
            ("gas", HazardKind::Gas),
            ("carbon_monoxide", HazardKind::CarbonMonoxide),
        ];
        fields
            .into_iter()
            .filter_map(|(field, kind)| {
                let active = state[field].as_bool()?;
                let news = self.changed(device, field, active.into());
                let kind = EventKind::Hazard { kind, active };
                news.then(|| Z2mOutput::Event(EventDraft::new(ts, SOURCE, kind).device(device.clone())))
            })
            .collect()
    }

    fn decode_state(&mut self, ts: Timestamp, device: &Device, state: &Value) -> Vec<Z2mOutput> {
        let mut out = self.hazards(ts, &device.id, state);
        if let Some(lqi) = state["linkquality"].as_u64() {
            out.push(Z2mOutput::LinkQuality {
                device: device.id.clone(),
                lqi: u8::try_from(lqi).unwrap_or(u8::MAX),
            });
        }
        let mut emit =
            |kind| out.push(Z2mOutput::Event(EventDraft::new(ts, SOURCE, kind).device(device.id.clone())));

        // `contact: true` means the magnet is in place, i.e. the door is closed.
        if let Some(contact) = state["contact"].as_bool()
            && self.changed(&device.id, "contact", contact.into())
        {
            emit(EventKind::Contact { open: !contact });
        }
        if let Some(active) = state["occupancy"].as_bool().or_else(|| state["presence"].as_bool())
            && self.changed(&device.id, "occupancy", active.into())
        {
            emit(EventKind::Motion { active });
        }
        if let Some(vibration) = state["vibration"].as_bool()
            && self.changed(&device.id, "vibration", vibration.into())
            && vibration
        {
            // Aqara sensors report strength in arbitrary units where a slammed door is about 200.
            let intensity = state["strength"].as_f64().map_or(0.5, |s| (s / 200.0).clamp(0.05, 1.0));
            emit(EventKind::Tamper { kind: TamperKind::Vibration, intensity });
        }
        if let Some(tamper) = state["tamper"].as_bool()
            && self.changed(&device.id, "tamper", tamper.into())
            && tamper
        {
            emit(EventKind::Tamper { kind: TamperKind::CaseOpen, intensity: 1.0 });
        }
        if device.class == DeviceClass::SmartLock {
            if let Some(kind) = lock_event(state) {
                let fingerprint = serde_json::to_value(&kind).unwrap_or_default();
                if self.changed(&device.id, "lock", fingerprint) {
                    emit(kind);
                }
            }
        } else if let Some(power) = state["state"].as_str()
            && matches!(power, "ON" | "OFF")
            && self.changed(&device.id, "state", power.into())
        {
            emit(EventKind::Relay { on: power == "ON" });
        }
        out
    }
}

fn is_online(payload: &[u8]) -> bool {
    // Current versions publish JSON, older ones the bare word.
    match serde_json::from_slice::<Value>(payload) {
        Ok(v) => v["state"] == "online",
        Err(_) => payload == b"online",
    }
}

fn bridge_state(ts: Timestamp, payload: &[u8]) -> Option<EventDraft> {
    let online = is_online(payload);
    let detail = if online { "online" } else { "offline" };
    let kind = EventKind::AdapterState { adapter: "Zigbee2MQTT".into(), online, detail: detail.into() };
    Some(EventDraft::new(ts, SOURCE, kind))
}

fn lock_event(state: &Value) -> Option<EventKind> {
    let action = state["action"].as_str().unwrap_or_default();
    // ZCL door lock alarm 6: "door forced open under door locked condition".
    let forced = action == "door_forced" || state["alarm_code"] == 6 || state["lock_state"] == "forced";
    let status = if forced {
        LockState::Forced
    } else {
        match (state["lock_state"].as_str(), state["state"].as_str()) {
            (Some("not_fully_locked"), _) => LockState::Jammed,
            (Some("locked"), _) | (None, Some("LOCK")) => LockState::Locked,
            (Some("unlocked"), _) | (None, Some("UNLOCK")) => LockState::Unlocked,
            _ => return None,
        }
    };
    let source = state["action_source_name"]
        .as_str()
        .or_else(|| state["last_unlock_source"].as_str())
        .unwrap_or_default();
    let method = match (action, source) {
        _ if forced => LockMethod::Unknown,
        ("auto_lock" | "schedule_lock" | "schedule_unlock", _) => LockMethod::Auto,
        ("key_lock" | "key_unlock", _) | (_, "key") => LockMethod::Key,
        ("manual_lock" | "manual_unlock" | "one_touch_lock", _) | (_, "manual") => LockMethod::Manual,
        (_, "keypad" | "rfid" | "fingerprint") => LockMethod::Keypad,
        (_, "rf" | "remote") => LockMethod::App,
        _ => LockMethod::Unknown,
    };
    let user = ["action_user", "last_unlock_user"].iter().find_map(|k| match &state[*k] {
        Value::Number(n) => Some(format!("#{n}")),
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        _ => None,
    });
    Some(EventKind::Lock { state: status, method, user })
}

/// Turns the bridge's device list into registry entries, classifying by exposed capabilities.
fn inventory(payload: &[u8]) -> Option<Vec<Device>> {
    let list: Vec<Value> = serde_json::from_slice(payload).ok()?;
    let devices = list
        .iter()
        .filter(|d| d["type"] != "Coordinator" && d["disabled"] != true)
        .filter_map(|d| {
            let name = d["friendly_name"].as_str()?;
            let ieee = d["ieee_address"].as_str()?;
            let exposes = d["definition"]["exposes"].to_string();
            let has = |property: &str| exposes.contains(&format!("\"property\":\"{property}\""));
            let class = if exposes.contains("\"type\":\"lock\"") {
                DeviceClass::SmartLock
            // Many of them have a siren of their own. That does not make them one for burglars.
            } else if has("smoke") || has("gas") || has("carbon_monoxide") {
                DeviceClass::SmokeDetector
            } else if has("contact") {
                DeviceClass::ContactSensor
            } else if has("vibration") {
                DeviceClass::VibrationSensor
            } else if has("occupancy") || has("presence") {
                DeviceClass::MotionSensor
            } else if has("warning") || has("alarm") {
                DeviceClass::Siren
            } else if exposes.contains("\"type\":\"switch\"") {
                DeviceClass::SmartPlug
            } else {
                DeviceClass::Unknown
            };
            let mut device = Device::new(
                format!("zb-{}", ieee.trim_start_matches("0x")),
                LocalizedText::same(name),
                class,
            );
            device.aliases = vec![name.to_owned(), ieee.to_owned()];
            device.vendor = d["definition"]["vendor"].as_str().map(str::to_owned);
            device.perimeter = matches!(class, DeviceClass::ContactSensor | DeviceClass::SmartLock);
            Some(device)
        })
        .collect();
    Some(devices)
}
