//! Home Assistant adapter: a WebSocket subscription for state changes and REST calls for actions.

use futures_util::{SinkExt, StreamExt};
use kale_core::{
    Device, DeviceClass, DeviceId, DeviceRegistry, EventDraft, EventKind, HomeMode, LocalizedText, Timestamp,
    event::{HazardKind, LockMethod, LockState, StreamReason, TamperKind},
};
use kale_egress::{EgressError, EgressPolicy, LocalHttp, tls_config};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::{sync::mpsc, task::JoinHandle, time::timeout};
use tokio_tungstenite::{Connector, client_async_tls_with_config, tungstenite::Message};
use url::Url;

const SOURCE: &str = "home-assistant";
const PING_EVERY: Duration = Duration::from_secs(25);

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct HaConfig {
    /// For example `http://homeassistant.local:8123`.
    pub url: String,
    #[serde(skip_serializing)]
    pub token: String,
    pub ca_file: Option<PathBuf>,
}

#[derive(Debug, thiserror::Error)]
pub enum HaError {
    #[error(transparent)]
    Egress(#[from] EgressError),
    #[error("Home Assistant rejected the access token")]
    Unauthorised,
    #[error("Home Assistant protocol: {0}")]
    Protocol(String),
    #[error("Home Assistant answered {0}")]
    Status(u16),
}

impl HaError {
    fn protocol(e: impl std::fmt::Display) -> Self {
        Self::Protocol(e.to_string())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum HaEvent {
    Connected,
    Disconnected(String),
    /// Full state list, delivered once per connection.
    States(Vec<Value>),
    StateChanged {
        old: Value,
        new: Value,
    },
}

/// A supervised connection. Dropping it closes the socket.
pub struct HaLink(JoinHandle<()>);

impl Drop for HaLink {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub fn connect(cfg: HaConfig, policy: Arc<EgressPolicy>, events: mpsc::Sender<HaEvent>) -> HaLink {
    HaLink(tokio::spawn(async move {
        let mut delay = Duration::from_secs(1);
        loop {
            let started = tokio::time::Instant::now();
            let reason = match session(&cfg, &policy, &events).await {
                Ok(()) => return,
                Err(e) => e,
            };
            if events.send(HaEvent::Disconnected(reason.to_string())).await.is_err() {
                return;
            }
            // Retrying a wrong token quickly would get this address banned by Home Assistant.
            delay = match reason {
                HaError::Unauthorised => Duration::from_secs(300),
                _ if started.elapsed() > Duration::from_secs(60) => Duration::from_secs(1),
                _ => (delay * 2).min(Duration::from_secs(60)),
            };
            tokio::time::sleep(delay).await;
        }
    }))
}

/// Runs one connection. Returns `Ok` only when the receiver is gone.
async fn session(
    cfg: &HaConfig,
    policy: &EgressPolicy,
    events: &mpsc::Sender<HaEvent>,
) -> Result<(), HaError> {
    let base = Url::parse(&cfg.url).map_err(HaError::protocol)?;
    let secure = base.scheme() == "https";
    let host = base.host_str().ok_or_else(|| HaError::Protocol("missing host".into()))?;
    let port = base.port_or_known_default().unwrap_or(8123);
    let stream = policy.connect(host, port, Duration::from_secs(8)).await?;
    let url = format!("{}://{host}:{port}/api/websocket", if secure { "wss" } else { "ws" });
    let connector =
        if secure { Connector::Rustls(tls_config(cfg.ca_file.as_deref())?) } else { Connector::Plain };
    let (mut socket, _) =
        client_async_tls_with_config(url, stream, None, Some(connector)).await.map_err(HaError::protocol)?;

    let mut next_id = 1u64;
    let mut send = async |socket: &mut _, mut body: Value| -> Result<u64, HaError> {
        let id = next_id;
        next_id += 1;
        body["id"] = json!(id);
        SinkExt::send(socket, Message::text(body.to_string())).await.map_err(HaError::protocol)?;
        Ok(id)
    };
    let mut states_request = 0;
    let mut waiting_for_pong = false;
    loop {
        let message = match timeout(PING_EVERY, socket.next()).await {
            Ok(Some(Ok(Message::Text(text)))) => {
                serde_json::from_str::<Value>(&text).map_err(HaError::protocol)?
            }
            Ok(Some(Ok(Message::Close(_))) | None) => {
                return Err(HaError::Protocol("connection closed".into()));
            }
            Ok(Some(Ok(_))) => continue,
            Ok(Some(Err(e))) => return Err(HaError::protocol(e)),
            Err(_) if waiting_for_pong => return Err(HaError::Protocol("no answer to ping".into())),
            Err(_) => {
                send(&mut socket, json!({ "type": "ping" })).await?;
                waiting_for_pong = true;
                continue;
            }
        };
        waiting_for_pong = false;
        let event = match message["type"].as_str().unwrap_or_default() {
            "auth_required" => {
                // The handshake is the only message without an id.
                let auth = json!({ "type": "auth", "access_token": cfg.token }).to_string();
                socket.send(Message::text(auth)).await.map_err(HaError::protocol)?;
                continue;
            }
            "auth_invalid" => return Err(HaError::Unauthorised),
            "auth_ok" => {
                states_request = send(&mut socket, json!({ "type": "get_states" })).await?;
                send(&mut socket, json!({ "type": "subscribe_events", "event_type": "state_changed" }))
                    .await?;
                HaEvent::Connected
            }
            "result" if message["id"] == states_request && message["success"] == true => {
                HaEvent::States(message["result"].as_array().cloned().unwrap_or_default())
            }
            "result" if message["success"] == false => {
                return Err(HaError::Protocol(message["error"]["message"].to_string()));
            }
            "event" => {
                let data = &message["event"]["data"];
                HaEvent::StateChanged { old: data["old_state"].clone(), new: data["new_state"].clone() }
            }
            _ => continue,
        };
        if events.send(event).await.is_err() {
            return Ok(());
        }
    }
}

/// What a state change means to KALE.
#[derive(Clone, Debug, PartialEq)]
pub enum HaReading {
    Event(EventDraft),
    LinkQuality {
        device: DeviceId,
        lqi: u8,
    },
    /// The alarm panel was armed or disarmed.
    Mode(HomeMode),
}

fn text<'a>(state: &'a Value, path: &str) -> &'a str {
    state.pointer(path).and_then(Value::as_str).unwrap_or_default()
}

/// What a detector smells, if the entity is one.
fn hazard(state: &Value) -> Option<HazardKind> {
    if !text(state, "/entity_id").starts_with("binary_sensor.") {
        return None;
    }
    match text(state, "/attributes/device_class") {
        "smoke" => Some(HazardKind::Smoke),
        "gas" => Some(HazardKind::Gas),
        "carbon_monoxide" => Some(HazardKind::CarbonMonoxide),
        _ => None,
    }
}

/// People and detectors matter as soon as KALE connects, even though nothing has changed.
pub fn matters_at_once(state: &Value) -> bool {
    text(state, "/entity_id").starts_with("person.") || hazard(state).is_some()
}

fn discovered_id(entity: &str) -> String {
    format!("ha-{}", entity.replace('.', "-"))
}

/// Maps a Home Assistant state change to an observation. Unknown entities are ignored.
pub fn map_state(ts: Timestamp, old: &Value, new: &Value, registry: &DeviceRegistry) -> Option<HaReading> {
    let entity = text(new, "/entity_id");
    let (domain, object) = entity.split_once('.')?;
    let (state, before) = (text(new, "/state"), text(old, "/state"));
    let class = text(new, "/attributes/device_class");
    let name = text(new, "/attributes/friendly_name");
    if state == before && domain != "event" {
        return None;
    }
    let device = registry.by_alias(entity);
    let event =
        |kind| Some(HaReading::Event(EventDraft::new(ts, SOURCE, kind).device(device.map(|d| d.id.clone()))));
    let gone = matches!(state, "unavailable" | "unknown");

    if matches!(domain, "person" | "device_tracker") {
        let person =
            device.and_then(|d| d.owner.clone()).or_else(|| (domain == "person").then(|| name.to_owned()))?;
        let home = match state {
            "home" => true,
            _ if gone => return None,
            _ => false,
        };
        return event(EventKind::Presence { person, home, via: entity.to_owned() });
    }
    if domain == "alarm_control_panel" {
        return match state {
            "armed_away" | "armed_vacation" => Some(HaReading::Mode(HomeMode::Away)),
            "armed_night" => Some(HaReading::Mode(HomeMode::Night)),
            "disarmed" | "armed_home" => Some(HaReading::Mode(HomeMode::Home)),
            _ => None,
        };
    }
    if let Some(kind) = hazard(new) {
        // Danger to life counts even if nobody has listed the detector.
        let id = device.map_or_else(|| discovered_id(entity).as_str().into(), |d| d.id.clone());
        let active = match state {
            "on" => true,
            "off" => false,
            _ => return None,
        };
        let kind = EventKind::Hazard { kind, active };
        return Some(HaReading::Event(EventDraft::new(ts, SOURCE, kind).device(id)));
    }
    let device = device?;
    if domain == "camera" {
        return match (gone, matches!(before, "unavailable" | "unknown" | "")) {
            (true, false) => event(EventKind::CameraStream { online: false, reason: StreamReason::Timeout }),
            (false, true) if !before.is_empty() => {
                event(EventKind::CameraStream { online: true, reason: StreamReason::Connected })
            }
            _ => None,
        };
    }
    if domain == "sensor" && (object.ends_with("linkquality") || object.ends_with("lqi")) {
        let lqi = state.parse::<f64>().ok()?.clamp(0.0, 255.0) as u8;
        return Some(HaReading::LinkQuality { device: device.id.clone(), lqi });
    }
    // Coming back from "unavailable" is not a door opening.
    if gone || matches!(before, "unavailable" | "unknown") {
        return None;
    }
    let on = state == "on";
    match (domain, class) {
        ("binary_sensor", "door" | "window" | "opening" | "garage_door") => {
            event(EventKind::Contact { open: on })
        }
        ("binary_sensor", "motion" | "occupancy" | "presence" | "moving") => {
            event(EventKind::Motion { active: on })
        }
        ("binary_sensor", "vibration") if on => {
            event(EventKind::Tamper { kind: TamperKind::Vibration, intensity: 0.6 })
        }
        ("binary_sensor", "tamper") if on => {
            event(EventKind::Tamper { kind: TamperKind::CaseOpen, intensity: 1.0 })
        }
        ("lock", _) => {
            let status = match state {
                "locked" => LockState::Locked,
                "unlocked" | "open" => LockState::Unlocked,
                "jammed" => LockState::Jammed,
                _ => return None,
            };
            let method = match text(new, "/attributes/changed_by") {
                "" => LockMethod::Unknown,
                "manual" => LockMethod::Manual,
                "keypad" => LockMethod::Keypad,
                _ => LockMethod::App,
            };
            event(EventKind::Lock { state: status, method, user: None })
        }
        ("switch" | "input_boolean", _) => event(EventKind::Relay { on }),
        ("event", "doorbell") => event(EventKind::Doorbell),
        _ => None,
    }
}

/// Security-relevant entities as registry entries, for homes that have not listed their devices.
pub fn discover(states: &[Value]) -> Vec<Device> {
    states
        .iter()
        .filter_map(|s| {
            let entity = text(s, "/entity_id");
            let class = match (entity.split_once('.')?.0, text(s, "/attributes/device_class")) {
                ("binary_sensor", "door" | "window" | "opening" | "garage_door") => {
                    DeviceClass::ContactSensor
                }
                ("binary_sensor", "motion" | "occupancy" | "presence") => DeviceClass::MotionSensor,
                ("binary_sensor", "vibration" | "tamper") => DeviceClass::VibrationSensor,
                ("binary_sensor", "smoke" | "gas" | "carbon_monoxide") => DeviceClass::SmokeDetector,
                ("lock", _) => DeviceClass::SmartLock,
                ("camera", _) => DeviceClass::IpCamera,
                ("siren", _) => DeviceClass::Siren,
                ("event", "doorbell") => DeviceClass::Doorbell,
                _ => return None,
            };
            let name = Some(text(s, "/attributes/friendly_name")).filter(|n| !n.is_empty()).unwrap_or(entity);
            let mut device = Device::new(discovered_id(entity), LocalizedText::same(name), class);
            device.aliases = vec![entity.to_owned()];
            device.perimeter =
                matches!(class, DeviceClass::ContactSensor | DeviceClass::SmartLock | DeviceClass::Doorbell);
            Some(device)
        })
        .collect()
}

/// REST client for service calls.
#[derive(Clone)]
pub struct HaRest {
    http: LocalHttp,
    base: String,
    token: String,
}

impl HaRest {
    pub fn new(cfg: &HaConfig, policy: Arc<EgressPolicy>) -> Result<Self, HaError> {
        let http = LocalHttp::new(policy, Duration::from_secs(10), cfg.ca_file.as_deref())?;
        Ok(Self { http, base: cfg.url.trim_end_matches('/').to_owned(), token: cfg.token.clone() })
    }

    pub async fn call_service(&self, domain: &str, service: &str, data: &Value) -> Result<(), HaError> {
        let url = format!("{}/api/services/{domain}/{service}", self.base);
        let response = self
            .http
            .request(Method::POST, &url)?
            .bearer_auth(&self.token)
            .json(data)
            .send()
            .await
            .map_err(|e| HaError::Egress(e.into()))?;
        match response.status().as_u16() {
            200..=299 => Ok(()),
            401 | 403 => Err(HaError::Unauthorised),
            status => Err(HaError::Status(status)),
        }
    }
}
