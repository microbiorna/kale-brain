//! Synchronous half of the pipeline: signals in, events, incidents and action requests out.

use crate::{
    input::SensorInput,
    presence::PresenceTracker,
    recorder::{CapturedClip, Recorder},
    snapshot::{CameraView, DeviceState},
};
use kale_core::{
    ActionRequest, Brain, BrainOutput, ContextState, Device, DeviceClass, DeviceId, DeviceRegistry, Event,
    EventDraft, EventKind, Incident, MacAddr, Severity, Timestamp,
    event::{AcousticClass, HazardKind, Situation, StreamReason},
};
use kale_net::{LinkType, NetConfig, NetSentinel, RawFrame, detect::Cooldown};
use kale_physical::{
    acoustic::AcousticClassifier,
    ha::{self, HaReading},
    privacy::{self, Disposition},
    rf::{
        ble::TrackerGuard,
        wifi::{WifiConfig, WifiGuard, strip_radiotap},
        zigbee::ZigbeeMonitor,
    },
    vision::{CameraSetup, Classifier, Finding, Frame, Rect, VisionPipeline, situation::Judgement},
    z2m::{Z2mDecoder, Z2mOutput},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

/// A camera that was streaming and sent nothing for this long is offline.
const CAMERA_SILENCE_S: f64 = 6.0;
/// An outage this soon after a deauthentication storm was caused by it.
const DEAUTH_MEMORY_S: i64 = 60;
/// Doors stay unlocked for this long after the last sign of smoke or gas.
const DANGER_MEMORY_S: i64 = 15 * 60;

pub struct EngineConfig {
    pub net: NetConfig,
    pub wifi: WifiConfig,
    pub zigbee_topic: String,
    pub cameras: Vec<CameraSetup>,
    /// Silence after which a phone, and with it its owner, is considered gone.
    pub presence_timeout_s: u32,
    /// Add devices announced by Zigbee2MQTT and Home Assistant.
    pub auto_register: bool,
    pub classifier: Classifier,
}

/// A scene that deserves a look by the vision-language model.
#[derive(Clone, Debug)]
pub struct SecondOpinion {
    pub ts: Timestamp,
    pub camera: DeviceId,
    pub finding: Finding,
    pub frames: Vec<Frame>,
}

#[derive(Clone, Debug)]
pub enum EngineOutput {
    Event(Arc<Event>),
    Incident(Box<Incident>),
    Action(Box<ActionRequest>),
    ContextChanged,
    LedgerFault(String),
    SecondOpinion(Box<SecondOpinion>),
    Clip(Box<CapturedClip>),
}

struct Camera {
    pipeline: VisionPipeline,
    online: Option<bool>,
    last_seen: Timestamp,
    /// Signs of life received in a row. A camera that reports regularly can be missed when it
    /// stops; one that only announces changes cannot.
    beats: u32,
    last: Option<(Timestamp, Arc<Frame>)>,
    people: Vec<Rect>,
    confirmed_people: usize,
}

/// What speaks against locking a door. A detector reports smoke once, at the beginning, and the
/// fire may last much longer, so it counts until the detector itself gives the all-clear.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Danger {
    sounding: BTreeSet<(DeviceId, HazardKind)>,
    last: Option<Timestamp>,
}

impl Danger {
    fn is_sounding(&self, device: Option<&DeviceId>, kind: HazardKind) -> bool {
        device.is_some_and(|d| self.sounding.contains(&(d.clone(), kind)))
    }

    fn note(&mut self, ts: Timestamp, device: Option<&DeviceId>, kind: HazardKind, active: bool) {
        self.last = Some(ts);
        let Some(device) = device else { return };
        if active {
            self.sounding.insert((device.clone(), kind));
        } else {
            self.sounding.remove(&(device.clone(), kind));
        }
    }

    fn persists(&self, now: Timestamp) -> bool {
        !self.sounding.is_empty() || self.last.is_some_and(|at| now.0 - at.0 < DANGER_MEMORY_S * 1000)
    }
}

pub struct Engine {
    brain: Brain,
    net: NetSentinel,
    wifi: WifiGuard,
    ble: TrackerGuard,
    zigbee: ZigbeeMonitor,
    z2m: Z2mDecoder,
    cameras: BTreeMap<DeviceId, Camera>,
    acoustic: AcousticClassifier,
    sounds: Cooldown<(DeviceId, AcousticClass)>,
    presence: PresenceTracker,
    recorder: Recorder,
    states: BTreeMap<DeviceId, DeviceState>,
    auto_register: bool,
    last_deauth: Option<(Timestamp, Option<MacAddr>)>,
    danger: Danger,
}

impl Engine {
    pub fn new(cfg: EngineConfig, brain: Brain) -> Self {
        let clock = brain.context().clock.clone();
        let home = brain.context().residents_home.iter().cloned();
        let presence = PresenceTracker::new(cfg.presence_timeout_s, home);
        let cameras = cfg
            .cameras
            .into_iter()
            .map(|setup| {
                let id = setup.device.clone();
                let pipeline = VisionPipeline::new(setup, cfg.classifier.clone());
                let camera = Camera {
                    pipeline,
                    online: None,
                    last_seen: Timestamp::default(),
                    beats: 0,
                    last: None,
                    people: Vec::new(),
                    confirmed_people: 0,
                };
                (id, camera)
            })
            .collect();
        Self {
            brain,
            net: NetSentinel::new(cfg.net, clock),
            wifi: WifiGuard::new(cfg.wifi),
            ble: TrackerGuard::default(),
            zigbee: ZigbeeMonitor::default(),
            z2m: Z2mDecoder::new(&cfg.zigbee_topic),
            cameras,
            acoustic: AcousticClassifier::default(),
            sounds: Cooldown::new(Duration::from_secs(10)),
            presence,
            recorder: Recorder::default(),
            states: BTreeMap::new(),
            auto_register: cfg.auto_register,
            last_deauth: None,
            danger: Danger::default(),
        }
    }

    pub fn feed(&mut self, input: SensorInput) -> Vec<EngineOutput> {
        let mut out = Vec::new();
        match input {
            SensorInput::Packet(frame) => self.on_packet(&frame, &mut out),
            SensorInput::Wifi { ts, frame } => self.on_wifi(ts, &frame, &mut out),
            SensorInput::Ble { ts, address, rssi, data } => {
                if let Some(draft) = self.ble.observe(ts, address, rssi, &data) {
                    self.accept(draft, &mut out);
                }
            }
            SensorInput::Mqtt { ts, topic, payload } => self.on_mqtt(ts, &topic, &payload, &mut out),
            SensorInput::HaStates { ts, states } => self.on_ha_states(ts, &states, &mut out),
            SensorInput::HaState { ts, old, new } => {
                let reading = ha::map_state(ts, &old, &new, self.brain.registry());
                self.on_ha_reading(ts, reading, &mut out);
            }
            SensorInput::Image { ts, camera, frame } => self.on_image(ts, &camera, frame, &mut out),
            SensorInput::CameraHealth { ts, camera, online, reason } => {
                self.set_camera(ts, &camera, online, reason, &mut out);
            }
            SensorInput::Audio { ts, microphone, pcm } => self.on_audio(ts, microphone, &pcm, &mut out),
            SensorInput::Decoy { ts, touch } => {
                let device = self.brain.registry().by_ip(touch.source).map(|d| d.id.clone());
                let kind = EventKind::HoneypotTouch {
                    service: touch.service,
                    port: touch.port,
                    src: touch.source,
                    preview: touch.preview,
                };
                self.accept(EventDraft::new(ts, "honeypot", kind).device(device), &mut out);
            }
            SensorInput::Adapter { ts, name, online, detail } => {
                self.accept(
                    EventDraft::new(ts, "kale", EventKind::AdapterState { adapter: name, online, detail }),
                    &mut out,
                );
            }
        }
        out
    }

    /// Advances time. Call at least once per second of event time.
    pub fn tick(&mut self, now: Timestamp) -> Vec<EngineOutput> {
        let mut out = Vec::new();
        for draft in self.net.tick(now, self.brain.registry()) {
            self.accept(draft, &mut out);
        }
        for draft in self.zigbee.tick(now) {
            self.accept(draft, &mut out);
        }
        for kind in self.presence.tick(now) {
            self.accept(EventDraft::new(now, "presence", kind), &mut out);
        }
        let silent: Vec<DeviceId> = self
            .cameras
            .iter()
            .filter(|(_, c)| {
                c.online == Some(true) && c.beats >= 3 && now.secs_since(c.last_seen) > CAMERA_SILENCE_S
            })
            .map(|(id, _)| id.clone())
            .collect();
        for camera in silent {
            self.set_camera(now, &camera, false, StreamReason::Timeout, &mut out);
        }
        for (request, camera, shots) in self.recorder.finished(now) {
            let disposition = self.disposition(&camera);
            out.push(EngineOutput::Clip(Box::new(CapturedClip { request, camera, shots, disposition })));
        }
        let brain = self.brain.tick(now);
        self.forward(brain, &mut out);
        out
    }

    fn accept(&mut self, draft: EventDraft, out: &mut Vec<EngineOutput>) {
        // Detectors repeat themselves, and after a start all of them report that nothing is wrong.
        if let EventKind::Hazard { kind, active } = &draft.kind
            && self.danger.is_sounding(draft.device.as_ref(), *kind) == *active
        {
            return;
        }
        let produced = self.brain.ingest(draft);
        self.forward(produced, out);
    }

    fn forward(&mut self, produced: Vec<BrainOutput>, out: &mut Vec<EngineOutput>) {
        for item in produced {
            out.push(match item {
                BrainOutput::Event(event) => {
                    self.note(&event);
                    EngineOutput::Event(event)
                }
                BrainOutput::Incident(incident) => EngineOutput::Incident(incident),
                BrainOutput::Action(request) => EngineOutput::Action(request),
                BrainOutput::ContextChanged => {
                    self.apply_shield();
                    EngineOutput::ContextChanged
                }
                BrainOutput::LedgerFault(error) => EngineOutput::LedgerFault(error),
            });
        }
    }

    /// Lets callers act on the brain directly and still get their results tracked.
    pub fn with_brain(&mut self, act: impl FnOnce(&mut Brain) -> Vec<BrainOutput>) -> Vec<EngineOutput> {
        let produced = act(&mut self.brain);
        let mut out = Vec::new();
        self.forward(produced, &mut out);
        out
    }

    /// Remembers the latest state of the device behind an event.
    fn note(&mut self, event: &Event) {
        match &event.kind {
            EventKind::WifiDeauthBurst { victim, .. } => self.last_deauth = Some((event.ts, *victim)),
            EventKind::Acoustic { class: AcousticClass::SmokeAlarm, .. } => self.danger.last = Some(event.ts),
            EventKind::Hazard { kind, active } => {
                self.danger.note(event.ts, event.device.as_ref(), *kind, *active);
            }
            _ => {}
        }
        let Some(device) = &event.device else { return };
        let state = self.states.entry(device.clone()).or_default();
        state.last_event = Some(event.ts);
        if event.severity >= Severity::Medium {
            state.last_alert = Some(event.ts);
        }
        match &event.kind {
            EventKind::Contact { open } => state.open = Some(*open),
            EventKind::Motion { active } => state.motion = Some(*active),
            EventKind::Lock { state: lock, .. } => state.lock = Some(*lock),
            EventKind::Relay { on } => state.on = Some(*on),
            EventKind::CameraStream { online, .. } | EventKind::AdapterState { online, .. } => {
                state.online = Some(*online)
            }
            _ => {}
        }
    }

    fn on_packet(&mut self, frame: &RawFrame, out: &mut Vec<EngineOutput>) {
        if frame.link == LinkType::Radiotap {
            if let Some(inner) = strip_radiotap(&frame.data) {
                self.on_wifi(frame.ts, inner, out);
            }
            return;
        }
        let sender =
            frame.data.get(6..12).filter(|_| frame.link == LinkType::Ethernet).and_then(MacAddr::from_slice);
        let owner = sender
            .and_then(|mac| self.brain.registry().by_mac(mac))
            .filter(|d| d.class == DeviceClass::Phone)
            .and_then(|d| Some((d.id.clone(), d.owner.clone()?)));
        if let Some((phone, person)) = owner
            && let Some(kind) = self.presence.activity(frame.ts, &person)
        {
            self.accept(EventDraft::new(frame.ts, "presence", kind).device(phone), out);
        }
        let night = self.brain.context().is_night(frame.ts);
        self.net.set_night(night);
        for draft in self.net.ingest(frame, self.brain.registry_mut()) {
            self.accept(draft, out);
        }
    }

    fn on_wifi(&mut self, ts: Timestamp, frame: &[u8], out: &mut Vec<EngineOutput>) {
        if let Some(draft) = self.wifi.observe(ts, frame) {
            self.accept(draft, out);
        }
    }

    fn on_mqtt(&mut self, ts: Timestamp, topic: &str, payload: &[u8], out: &mut Vec<EngineOutput>) {
        match topic {
            // Radio sniffers without a monitor interface of their own publish here.
            "kale/rf/wifi" => return self.on_wifi(ts, strip_radiotap(payload).unwrap_or(payload), out),
            "kale/rf/ble" => {
                if let Some((address, rssi, data)) = parse_advert(payload)
                    && let Some(draft) = self.ble.observe(ts, address, rssi, &data)
                {
                    self.accept(draft, out);
                }
                return;
            }
            _ => {}
        }
        for item in self.z2m.decode(ts, topic, payload, self.brain.registry()) {
            match item {
                Z2mOutput::Event(draft) => self.accept(draft, out),
                Z2mOutput::LinkQuality { device, lqi } => self.on_link_quality(ts, &device, lqi, out),
                Z2mOutput::Inventory(devices) => self.register(devices),
            }
        }
    }

    fn on_link_quality(&mut self, ts: Timestamp, device: &DeviceId, lqi: u8, out: &mut Vec<EngineOutput>) {
        for draft in self.zigbee.sample(ts, device, lqi) {
            self.accept(draft, out);
        }
    }

    fn register(&mut self, devices: Vec<Device>) {
        if !self.auto_register {
            return;
        }
        for device in devices {
            let known = device.aliases.iter().any(|a| self.brain.registry().by_alias(a).is_some());
            if !known && self.brain.registry().get(&device.id).is_none() {
                self.brain.registry_mut().upsert(device);
            }
        }
    }

    fn on_ha_states(&mut self, ts: Timestamp, states: &[serde_json::Value], out: &mut Vec<EngineOutput>) {
        self.register(ha::discover(states));
        for state in states.iter().filter(|s| ha::matters_at_once(s)) {
            let reading = ha::map_state(ts, &serde_json::Value::Null, state, self.brain.registry());
            self.on_ha_reading(ts, reading, out);
        }
    }

    fn on_ha_reading(&mut self, ts: Timestamp, reading: Option<HaReading>, out: &mut Vec<EngineOutput>) {
        match reading {
            Some(HaReading::Event(draft)) => {
                if let EventKind::Presence { person, home, .. } = &draft.kind {
                    self.presence.defer(person);
                    if self.brain.context().residents_home.contains(person) == *home {
                        return;
                    }
                }
                self.accept(draft, out);
            }
            Some(HaReading::LinkQuality { device, lqi }) => self.on_link_quality(ts, &device, lqi, out),
            Some(HaReading::Mode(mode)) => {
                let produced = self.brain.set_mode(mode, "home-assistant", ts);
                self.forward(produced, out);
            }
            None => {}
        }
    }

    fn on_image(&mut self, ts: Timestamp, id: &DeviceId, frame: Arc<Frame>, out: &mut Vec<EngineOutput>) {
        if !self.cameras.contains_key(id) {
            return;
        }
        self.set_camera(ts, id, true, StreamReason::Connected, out);
        let night = self.brain.context().is_night(ts);
        let disposition = self.disposition(id);
        let Some(camera) = self.cameras.get_mut(id) else { return };
        let analysis = camera.pipeline.process(ts, &frame, night);
        camera.last_seen = ts;
        camera.people = analysis.people;
        camera.confirmed_people = analysis.confirmed_people;
        if disposition == Disposition::Blackout {
            camera.last = Some((ts, frame));
            self.recorder.forget(id);
        } else {
            self.recorder.push(id, ts, &frame, camera.people.clone());
            camera.last = Some((ts, frame));
        }
        for finding in analysis.findings {
            self.accept(finding.event(ts, id, "kale-vision"), out);
            let ambiguous = !matches!(
                finding.judgement.situation,
                Situation::Animal | Situation::Vehicle | Situation::Passerby
            );
            if ambiguous && disposition != Disposition::Blackout {
                let frames = self.recorder.key_frames(id, 3);
                out.push(EngineOutput::SecondOpinion(Box::new(SecondOpinion {
                    ts,
                    camera: id.clone(),
                    finding,
                    frames,
                })));
            }
        }
    }

    fn set_camera(
        &mut self,
        ts: Timestamp,
        id: &DeviceId,
        online: bool,
        reason: StreamReason,
        out: &mut Vec<EngineOutput>,
    ) {
        let Some(camera) = self.cameras.get_mut(id) else { return };
        let before = camera.online.replace(online);
        camera.last_seen = camera.last_seen.max(ts);
        camera.beats = if online { camera.beats.saturating_add(1) } else { 0 };
        // Coming up for the first time is not news.
        if before == Some(online) || (before.is_none() && online) {
            return;
        }
        let mac = self.brain.registry().get(id).and_then(|d| d.mac);
        let stormed = self.last_deauth.is_some_and(|(at, victim)| {
            ts.0 - at.0 <= DEAUTH_MEMORY_S * 1000 && (victim.is_none() || victim == mac)
        });
        let reason = if !online && stormed && reason != StreamReason::Restart {
            StreamReason::WifiLoss
        } else {
            reason
        };
        self.accept(
            EventDraft::new(ts, "camera", EventKind::CameraStream { online, reason }).device(id.clone()),
            out,
        );
    }

    fn on_audio(&mut self, ts: Timestamp, microphone: DeviceId, pcm: &[i16], out: &mut Vec<EngineOutput>) {
        let Some(verdict) = self.acoustic.classify(pcm) else { return };
        // Speech is nobody's business: it is recognised only so that it can be ignored.
        let relevant = !matches!(verdict.class, AcousticClass::Speech | AcousticClass::Ambient);
        if relevant && verdict.confidence >= 0.7 && self.sounds.ready((microphone.clone(), verdict.class), ts)
        {
            let kind = EventKind::Acoustic {
                class: verdict.class,
                confidence: verdict.confidence,
                level_db: verdict.features.level_db,
            };
            self.accept(EventDraft::new(ts, "acoustic", kind).device(microphone), out);
        }
    }

    /// Adds the model's view as a second, separately attributed detection.
    pub fn apply_opinion(
        &mut self,
        ts: Timestamp,
        camera: &DeviceId,
        finding: &Finding,
        judgement: Judgement,
        model: &str,
    ) -> Vec<EngineOutput> {
        let revised = Finding { judgement, ..finding.clone() };
        let mut out = Vec::new();
        self.accept(revised.event(ts, camera, &format!("vlm:{model}")), &mut out);
        out
    }

    /// Whether an active incident suspends the Privacy Shield.
    pub fn glass_is_broken(&self) -> bool {
        self.brain.incidents().any(|i| i.break_glass && i.status.is_active())
    }

    pub fn disposition(&self, camera: &DeviceId) -> Disposition {
        let shield = self.brain.context().shield_active();
        self.brain.registry().get(camera).map_or(Disposition::Blackout, |d| {
            privacy::disposition(d, self.brain.registry(), shield, self.glass_is_broken())
        })
    }

    /// Drops buffered pictures of cameras that must look away from now on.
    fn apply_shield(&mut self) {
        let dark: Vec<DeviceId> =
            self.cameras.keys().filter(|id| self.disposition(id) == Disposition::Blackout).cloned().collect();
        for id in dark {
            self.recorder.forget(&id);
        }
    }

    /// Starts recording on every camera that is allowed to. Returns the cameras involved.
    pub fn start_capture(&mut self, request: &ActionRequest) -> Vec<DeviceId> {
        let now = self.brain.now();
        let ids: Vec<DeviceId> =
            self.cameras.keys().filter(|id| self.disposition(id) != Disposition::Blackout).cloned().collect();
        ids.into_iter().filter(|id| self.recorder.start(request, id, now)).collect()
    }

    /// The current picture of a camera as the policy allows it to be seen.
    pub fn camera_image(&self, id: &DeviceId) -> Option<(Timestamp, Frame)> {
        let camera = self.cameras.get(id)?;
        let (ts, frame) = camera.last.as_ref()?;
        let zones = &camera.pipeline.setup().private_zones;
        Some((*ts, privacy::apply(frame, self.disposition(id), &camera.people, zones)?))
    }

    pub fn private_zones(&self, id: &DeviceId) -> Vec<Rect> {
        self.cameras.get(id).map(|c| c.pipeline.setup().private_zones.clone()).unwrap_or_default()
    }

    pub fn camera_views(&self) -> Vec<CameraView> {
        self.cameras
            .iter()
            .map(|(id, c)| CameraView {
                device: id.clone(),
                online: c.online.unwrap_or(false),
                disposition: self.disposition(id),
                people: if self.disposition(id) == Disposition::Blackout { 0 } else { c.confirmed_people },
                last_frame: c.last.as_ref().map(|(ts, _)| *ts),
            })
            .collect()
    }

    /// A door that locks during a fire can kill, so smoke and gas override intrusion.
    pub fn exits_must_stay_open(&self) -> bool {
        self.danger.persists(self.brain.now())
    }
    pub fn danger(&self) -> &Danger {
        &self.danger
    }
    pub fn restore_danger(&mut self, danger: Danger) {
        self.danger = danger;
    }

    pub fn now(&self) -> Timestamp {
        self.brain.now()
    }
    pub fn brain(&self) -> &Brain {
        &self.brain
    }
    pub fn brain_mut(&mut self) -> &mut Brain {
        &mut self.brain
    }
    pub fn registry(&self) -> &DeviceRegistry {
        self.brain.registry()
    }
    pub fn context(&self) -> &ContextState {
        self.brain.context()
    }
    pub fn net(&self) -> &NetSentinel {
        &self.net
    }
    pub fn net_mut(&mut self) -> &mut NetSentinel {
        &mut self.net
    }
    pub fn zigbee(&self) -> &ZigbeeMonitor {
        &self.zigbee
    }
    pub fn trackers(&self) -> &TrackerGuard {
        &self.ble
    }
    pub fn trackers_mut(&mut self) -> &mut TrackerGuard {
        &mut self.ble
    }
    pub fn device_states(&self) -> &BTreeMap<DeviceId, DeviceState> {
        &self.states
    }
    pub fn restore_device_states(&mut self, states: BTreeMap<DeviceId, DeviceState>) {
        self.states = states;
    }
}

/// `{"address":"da:01:..","rssi":-61,"data":"1eff4c00.."}`
fn parse_advert(payload: &[u8]) -> Option<(MacAddr, i16, Vec<u8>)> {
    let v: serde_json::Value = serde_json::from_slice(payload).ok()?;
    let rssi = i16::try_from(v["rssi"].as_i64()?).ok()?;
    Some((v["address"].as_str()?.parse().ok()?, rssi, hex::decode(v["data"].as_str()?).ok()?))
}
