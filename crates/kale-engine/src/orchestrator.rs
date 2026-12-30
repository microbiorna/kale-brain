//! Asynchronous half of the pipeline: carries out what the engine decided and reports back what
//! really happened.

use crate::{
    command::{Command, CommandError, DevicePatch},
    engine::{Danger, Engine, EngineOutput, SecondOpinion},
    input::SensorInput,
    recorder::CapturedClip,
    snapshot::StateMap,
};
use kale_core::{
    ActionKind, ActionRecord, ActionRequest, ActionStatus, Device, DeviceClass, DeviceId, Event, Incident,
    LocalizedText, MacAddr, Timestamp,
    action::DRY_RUN,
    brain::BrainState,
    dna::DnaProfile,
    ids::{ActionId, IncidentId},
};
use kale_net::quarantine::{ActiveBlock, DeadManSwitch, QuarantineManager};
use kale_physical::{
    actuate::{Actuator, SIREN_SECONDS},
    notify::{Notification, NotificationHub},
    privacy,
    vault::{ClipInfo, Vault},
    vision::{
        situation::Judgement,
        vlm::{self, Vlm},
    },
};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{collections::BTreeMap, ops::RangeInclusive, sync::Arc};
use tokio::sync::mpsc;

pub type SharedVault = Arc<Mutex<Vault>>;

/// The outside world as far as KALE may change it.
pub struct Responders {
    pub quarantine: QuarantineManager,
    pub actuator: Arc<dyn Actuator>,
    pub notifications: NotificationHub,
    pub vault: Option<SharedVault>,
    pub vlm: Option<Vlm>,
}

/// Something clients should know about.
#[derive(Clone, Debug)]
pub enum Update {
    Event(Arc<Event>),
    Incident(Box<Incident>),
    Action(Box<ActionRecord>),
    /// Mode, shield, presence or device entries changed.
    ContextChanged,
    BlocksChanged,
    Clip(Box<ClipInfo>),
    LedgerFault(String),
}

/// A finished background action. Hand it to [`Orchestrator::finish`].
pub struct Completion(Done);

enum Done {
    Action(Box<ActionRecord>),
    Clip { request: Box<ActionRequest>, result: Result<ClipInfo, String> },
    Opinion { asked: Box<SecondOpinion>, answer: Option<Judgement>, model: String },
}

/// Everything that must survive a restart besides ledger, keys and clips.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct EngineState {
    pub brain: BrainState,
    pub dna: Vec<DnaProfile>,
    pub blocks: Vec<ActiveBlock>,
    pub devices: StateMap,
    pub own_trackers: Vec<MacAddr>,
    /// What the operator changed about devices. Wins over the configuration file.
    pub edits: BTreeMap<DeviceId, DevicePatch>,
    /// A restart must not make KALE forget a fire.
    pub danger: Danger,
    pub inventory_until: Option<Timestamp>,
}

pub struct Orchestrator {
    engine: Engine,
    responders: Responders,
    done_tx: mpsc::UnboundedSender<Done>,
    done_rx: mpsc::UnboundedReceiver<Done>,
    outstanding: usize,
    asking: bool,
    /// Records of captures that are still producing clips.
    captures: BTreeMap<ActionId, ActionRecord>,
    own_trackers: Vec<MacAddr>,
    edits: BTreeMap<DeviceId, DevicePatch>,
    siren_until: Option<Timestamp>,
}

const OPERATOR: &str = "operator";
/// The plan is 1200 by 760 units, whatever the size of the house.
const PLAN: (RangeInclusive<f64>, RangeInclusive<f64>) = (0.0..=1200.0, 0.0..=760.0);

impl Orchestrator {
    pub fn new(engine: Engine, responders: Responders) -> Self {
        let (done_tx, done_rx) = mpsc::unbounded_channel();
        Self {
            engine,
            responders,
            done_tx,
            done_rx,
            outstanding: 0,
            asking: false,
            captures: BTreeMap::new(),
            own_trackers: Vec::new(),
            edits: BTreeMap::new(),
            siren_until: None,
        }
    }

    /// When the siren will stop, while it is sounding.
    pub fn siren_until(&self) -> Option<Timestamp> {
        self.siren_until.filter(|end| *end > self.engine.now())
    }

    pub fn engine(&self) -> &Engine {
        &self.engine
    }
    pub fn engine_mut(&mut self) -> &mut Engine {
        &mut self.engine
    }
    pub fn quarantine(&self) -> &QuarantineManager {
        &self.responders.quarantine
    }
    pub fn vault(&self) -> Option<&SharedVault> {
        self.responders.vault.as_ref()
    }
    pub fn dead_man_switch(&self) -> DeadManSwitch {
        self.responders.quarantine.dead_man_switch()
    }

    /// Prepares the enforcement drivers. Returns a line per driver for the log.
    pub async fn prepare(&self) -> Vec<(&'static str, Result<(), String>)> {
        let results = self.responders.quarantine.prepare(self.engine.registry()).await;
        results.into_iter().map(|(name, r)| (name, r.map(|_| ()).map_err(|e| e.to_string()))).collect()
    }

    pub async fn feed(&mut self, input: SensorInput) -> Vec<Update> {
        let outputs = self.engine.feed(input);
        self.process(outputs).await
    }

    pub async fn tick(&mut self, now: Timestamp) -> Vec<Update> {
        let outputs = self.engine.tick(now);
        let mut updates = self.process(outputs).await;
        for record in self.responders.quarantine.tick(now).await {
            self.record(record, &mut updates).await;
        }
        updates
    }

    /// Waits for a background action. Pending forever while there is none, and safe to cancel, so
    /// it can sit in a `select!`. The result takes effect only through [`Self::finish`].
    pub async fn next_completion(&mut self) -> Completion {
        match self.done_rx.recv().await {
            Some(done) => Completion(done),
            None => std::future::pending().await,
        }
    }

    /// Waits until nothing is running in the background.
    pub async fn settle(&mut self) -> Vec<Update> {
        let mut updates = Vec::new();
        while self.outstanding > 0 {
            let completion = self.next_completion().await;
            updates.extend(self.finish(completion).await);
        }
        updates
    }

    async fn process(&mut self, outputs: Vec<EngineOutput>) -> Vec<Update> {
        let mut updates = Vec::new();
        for output in outputs {
            self.handle(output, &mut updates).await;
        }
        updates
    }

    async fn handle(&mut self, output: EngineOutput, updates: &mut Vec<Update>) {
        match output {
            EngineOutput::Event(event) => updates.push(Update::Event(event)),
            EngineOutput::Incident(incident) => updates.push(Update::Incident(incident)),
            EngineOutput::ContextChanged => updates.push(Update::ContextChanged),
            EngineOutput::LedgerFault(error) => updates.push(Update::LedgerFault(error)),
            EngineOutput::Action(request) => self.carry_out(*request, updates).await,
            EngineOutput::SecondOpinion(question) => self.ask(question),
            EngineOutput::Clip(clip) => self.store(*clip),
        }
    }

    async fn carry_out(&mut self, request: ActionRequest, updates: &mut Vec<Update>) {
        let now = self.engine.now();
        let record = match &request.kind {
            ActionKind::IsolateUnknown
                if self.responders.quarantine.unknown_targets(self.engine.registry()).is_empty() =>
            {
                let reason = LocalizedText::new(
                    "Ağda tanınmayan cihaz yok",
                    "There is no unknown device on the network",
                );
                ActionRecord::new(request, ActionStatus::Skipped { reason }, now)
            }
            ActionKind::Lockdown => {
                // The kill switch covers the doors as well, whatever becomes of the network: a router
                // that cannot be reached must not leave them open.
                let (reason, by) = (request.reason.clone(), request.by.clone());
                let registry = self.engine.registry();
                let record = if self.responders.quarantine.lockdown_targets(registry).is_empty() {
                    let reason = LocalizedText::new(
                        "İnterneti kesilecek cihaz yok",
                        "There is no device to cut off from the internet",
                    );
                    ActionRecord::new(request, ActionStatus::Skipped { reason }, now)
                } else {
                    self.responders.quarantine.execute(request, registry, now).await
                };
                let doors = self.engine.brain_mut().request(
                    ActionKind::LockDoors,
                    None,
                    None,
                    false,
                    &by,
                    reason,
                    None,
                );
                self.operate_house(doors, now, updates).await;
                record
            }
            kind if kind.is_enforcement() => {
                self.responders.quarantine.execute(request, self.engine.registry(), now).await
            }
            ActionKind::LockDoors | ActionKind::SoundSiren => {
                return self.operate_house(request, now, updates).await;
            }
            ActionKind::CaptureClip => {
                let cameras = self.engine.start_capture(&request);
                if cameras.is_empty() {
                    let reason = LocalizedText::new(
                        "Kayıt yapabilecek kamera yok",
                        "No camera is able or allowed to record",
                    );
                    ActionRecord::new(request, ActionStatus::Skipped { reason }, now)
                } else {
                    let status = ActionStatus::Applied { driver: "recorder".into(), expires_at: None };
                    let mut record = ActionRecord::new(request, status, now);
                    record.detail = cameras.iter().map(|c| format!("recording {c}")).collect();
                    self.captures.insert(record.request.id.clone(), record.clone());
                    record
                }
            }
            _ => return self.notify(request, now),
        };
        self.record(record, updates).await;
    }

    /// Seals what happened and attaches it to the incident.
    async fn record(&mut self, record: ActionRecord, updates: &mut Vec<Update>) {
        updates.push(Update::Action(Box::new(record.clone())));
        if record.request.kind.is_enforcement() {
            updates.push(Update::BlocksChanged);
        }
        if record.request.kind == ActionKind::SoundSiren
            && matches!(record.status, ActionStatus::Applied { .. })
        {
            self.siren_until = Some(record.at.plus_secs(SIREN_SECONDS));
        }
        for output in self.engine.with_brain(|b| b.record_action(record)) {
            // Recording never requests further actions, so this cannot recurse.
            match output {
                EngineOutput::Incident(i) => updates.push(Update::Incident(i)),
                EngineOutput::LedgerFault(e) => updates.push(Update::LedgerFault(e)),
                _ => {}
            }
        }
    }

    fn devices_of(&self, class: DeviceClass) -> Vec<Device> {
        self.engine.registry().iter().filter(|d| d.class == class).cloned().collect()
    }

    async fn operate_house(&mut self, request: ActionRequest, now: Timestamp, updates: &mut Vec<Update>) {
        let locking = request.kind == ActionKind::LockDoors;
        if locking && self.engine.exits_must_stay_open() {
            let reason = LocalizedText::new(
                "Can güvenliği: duman veya gaz alarmı varken kapılar kilitlenmez",
                "Life safety: doors are not locked during a smoke or gas alarm",
            );
            return self
                .record(ActionRecord::new(request, ActionStatus::Denied { reason }, now), updates)
                .await;
        }
        let devices = self.devices_of(if locking { DeviceClass::SmartLock } else { DeviceClass::Siren });
        if devices.is_empty() {
            let reason = LocalizedText::new("Uygun cihaz yok", "No suitable device");
            return self
                .record(ActionRecord::new(request, ActionStatus::Skipped { reason }, now), updates)
                .await;
        }
        if self.responders.quarantine.is_dry_run() {
            let what = if locking { "lock" } else { "sound" };
            let mut record = ActionRecord::new(request, ActionStatus::Rehearsed { expires_at: None }, now);
            record.detail = devices.iter().map(|d| format!("[{DRY_RUN}] {what} {}", d.id)).collect();
            return self.record(record, updates).await;
        }
        let actuator = self.responders.actuator.clone();
        self.spawn(async move {
            let (mut detail, mut failed) = (Vec::new(), None);
            for device in &devices {
                let result =
                    if locking { actuator.lock(device).await } else { actuator.siren(device, true).await };
                match result {
                    Ok(line) => detail.push(line),
                    Err(e) => failed = Some(e.to_string()),
                }
            }
            let status = match failed {
                Some(error) => ActionStatus::Failed { error },
                None => ActionStatus::Applied { driver: "actuator".into(), expires_at: None },
            };
            let mut record = ActionRecord::new(request, status, now);
            record.detail = detail;
            Done::Action(Box::new(record))
        });
    }

    fn notify(&mut self, request: ActionRequest, now: Timestamp) {
        let brain = self.engine.brain();
        let incident = request.incident.as_ref().and_then(|id| brain.incident(id));
        let names = |id: &DeviceId| brain.registry().get(id).map(|d| d.name.clone());
        let body = incident.map(|i| i.narrative(&brain.context().clock, names)).unwrap_or_default();
        let first_line = |text: &str| text.split_once('\n').map_or("", |(_, rest)| rest).to_owned();
        let notification = Notification {
            id: format!("{}-{}", request.incident.as_ref().map_or("kale", IncidentId::as_str), request.id),
            at: now,
            severity: incident.map(|i| i.severity).unwrap_or_default(),
            title: request.reason.clone(),
            body: LocalizedText::new(first_line(&body.tr), first_line(&body.en)),
            incident: request.incident.clone(),
        };
        let hub = self.responders.notifications.clone();
        self.spawn(async move {
            // Connected dashboards receive the incident through their live feed.
            let mut channels = vec!["dashboard".to_owned()];
            let mut detail = Vec::new();
            for delivery in hub.deliver(&notification).await {
                match delivery.error {
                    None => channels.push(delivery.channel),
                    Some(e) => detail.push(format!("{}: {e}", delivery.channel)),
                }
            }
            let status = ActionStatus::Applied { driver: channels.join("+"), expires_at: None };
            let mut record = ActionRecord::new(request, status, now);
            record.detail = detail;
            Done::Action(Box::new(record))
        });
    }

    fn store(&mut self, clip: CapturedClip) {
        let Some(vault) = self.responders.vault.clone() else { return };
        let zones = self.engine.private_zones(&clip.camera);
        let tx = self.done_tx.clone();
        self.outstanding += 1;
        tokio::task::spawn_blocking(move || {
            let CapturedClip { request, camera, shots, disposition } = clip;
            let masked = disposition != privacy::Disposition::Clear;
            let frames: Vec<(Timestamp, Vec<u8>)> = shots
                .iter()
                .filter_map(|s| {
                    Some((s.ts, privacy::apply(&s.frame, disposition, &s.people, &zones)?.to_jpeg(82).ok()?))
                })
                .collect();
            let created = frames.first().map_or(request.at, |(ts, _)| *ts);
            let result = if frames.is_empty() {
                Err("nothing may be stored under the current privacy policy".to_owned())
            } else {
                vault
                    .lock()
                    .store(camera, created, request.incident.clone(), masked, &frames)
                    .map_err(|e| e.to_string())
            };
            let _ = tx.send(Done::Clip { request: Box::new(request), result });
        });
    }

    fn ask(&mut self, question: Box<SecondOpinion>) {
        // One question at a time: a slow model must not pile up work.
        let Some(vlm) = self.responders.vlm.clone().filter(|_| !self.asking && !question.frames.is_empty())
        else {
            return;
        };
        self.asking = true;
        self.spawn(async move {
            let answer = match vlm.ask(&question.frames).await {
                Ok(opinion) => Some(vlm::merge(&question.finding.judgement, &opinion)),
                Err(e) => {
                    tracing::warn!(error = %e, "vision model gave no usable answer, keeping the local judgement");
                    None
                }
            };
            Done::Opinion { asked: question, answer, model: vlm.model().to_owned() }
        });
    }

    fn spawn(&mut self, work: impl Future<Output = Done> + Send + 'static) {
        self.outstanding += 1;
        let tx = self.done_tx.clone();
        tokio::spawn(async move {
            let _ = tx.send(work.await);
        });
    }

    /// Seals the result of a background action. Must run to completion.
    pub async fn finish(&mut self, Completion(done): Completion) -> Vec<Update> {
        self.outstanding = self.outstanding.saturating_sub(1);
        let mut updates = Vec::new();
        match done {
            Done::Action(record) => self.record(*record, &mut updates).await,
            Done::Clip { request, result } => {
                let line = match &result {
                    Ok(info) => format!("clip {} ({}, {} frames)", info.id, info.camera, info.frames.len()),
                    Err(e) => format!("clip not stored: {e}"),
                };
                if let Some(mut record) = self.captures.get(&request.id).cloned() {
                    record.detail.push(line);
                    record.at = self.engine.now();
                    self.captures.insert(request.id.clone(), record.clone());
                    self.record(record, &mut updates).await;
                }
                if let Ok(info) = result {
                    updates.push(Update::Clip(Box::new(info)));
                }
            }
            Done::Opinion { asked, answer, model } => {
                self.asking = false;
                if let Some(judgement) = answer {
                    let ts = self.engine.now().max(asked.ts);
                    let outputs =
                        self.engine.apply_opinion(ts, &asked.camera, &asked.finding, judgement, &model);
                    updates.extend(Box::pin(self.process(outputs)).await);
                }
            }
        }
        updates
    }

    /// Carries out an operator command. Everything an operator does is sealed as well.
    pub async fn command(&mut self, command: Command) -> Result<Vec<Update>, CommandError> {
        let now = self.engine.now();
        let missing = |what: &dyn std::fmt::Display| CommandError::NotFound(what.to_string());
        let mut updates = Vec::new();
        let outputs = match command {
            Command::SetMode { mode } => self.engine.with_brain(|b| b.set_mode(mode, OPERATOR, now)),
            Command::SetShield { policy } => self.engine.with_brain(|b| b.set_shield(policy, OPERATOR, now)),
            Command::SetMaintenance { minutes } => {
                let until = (minutes > 0).then(|| now.plus_secs(i64::from(minutes.min(24 * 60)) * 60));
                self.engine.with_brain(|b| b.set_maintenance(until, OPERATOR, now))
            }
            Command::Enforce { action, device, ttl_s } => {
                if action.needs_target()
                    && device.as_ref().is_none_or(|d| self.engine.registry().get(d).is_none())
                {
                    return Err(missing(&"device"));
                }
                // Containing a device by hand also contains the incident about it.
                let incident = self
                    .engine
                    .brain()
                    .incidents()
                    .find(|i| i.status.is_active() && device.is_some() && i.subject() == device.as_ref())
                    .map(|i| i.id.clone());
                let reason = LocalizedText::new("Yönetici kararı", "Operator decision");
                let request =
                    self.engine.brain_mut().request(action, device, ttl_s, false, OPERATOR, reason, incident);
                self.carry_out(request, &mut updates).await;
                Vec::new()
            }
            Command::Release { action } => {
                let record =
                    self.responders.quarantine.release(&action, now).await.ok_or_else(|| missing(&action))?;
                self.record(record, &mut updates).await;
                Vec::new()
            }
            Command::MakePermanent { action } => {
                let result = self
                    .responders
                    .quarantine
                    .make_permanent(&action, now)
                    .await
                    .ok_or_else(|| missing(&action))?;
                self.record(result.map_err(|e| CommandError::Invalid(e.to_string()))?, &mut updates).await;
                Vec::new()
            }
            Command::Approve { action } => {
                let proposed = self
                    .engine
                    .brain()
                    .incidents()
                    .filter(|i| i.status.is_active())
                    .flat_map(|i| &i.actions)
                    .find(|a| a.request.id == action && a.status == ActionStatus::Proposed)
                    .map(|a| ActionRequest { by: OPERATOR.into(), ..a.request.clone() })
                    .ok_or_else(|| missing(&action))?;
                self.carry_out(proposed, &mut updates).await;
                Vec::new()
            }
            Command::SetTrust { device, trust } => {
                let mut found = None;
                let outputs = self.engine.with_brain(|b| {
                    found = b.set_trust(&device, trust, OPERATOR, now);
                    found.take().unwrap_or_default()
                });
                if outputs.is_empty() {
                    return Err(missing(&device));
                }
                self.spare(now, &mut updates).await;
                outputs
            }
            Command::UpdateDevice { device, patch } => {
                let mut entry =
                    self.engine.registry().get(&device).cloned().ok_or_else(|| missing(&device))?;
                if let Some(zone) = &patch.zone
                    && self.engine.registry().zone(zone).is_none()
                {
                    return Err(missing(zone));
                }
                if patch.position.is_some_and(|p| !PLAN.0.contains(&p.x) || !PLAN.1.contains(&p.y)) {
                    return Err(CommandError::Invalid("the position is outside of the plan".into()));
                }
                let logged = json!(patch);
                patch.apply(&mut entry);
                self.engine.brain_mut().registry_mut().upsert(entry);
                self.edits.entry(device.clone()).or_default().merge(patch);
                updates.push(Update::ContextChanged);
                self.log(now, "update_device", device.as_str(), logged)
            }
            Command::ApproveDestination { device, destination } => {
                if !self.engine.net_mut().dna_mut().approve_destination(&device, &destination) {
                    return Err(missing(&device));
                }
                self.log(now, "approve_destination", device.as_str(), json!(destination))
            }
            Command::ForgetDna { device } => {
                if !self.engine.net_mut().dna_mut().forget(&device) {
                    return Err(missing(&device));
                }
                self.log(now, "forget_dna", device.as_str(), json!(null))
            }
            Command::TrustTracker { address } => {
                self.engine.trackers_mut().trust(address);
                self.own_trackers.push(address);
                updates.push(Update::ContextChanged);
                self.log(now, "trust_tracker", &address.to_string(), json!(null))
            }
            Command::CloseIncident { incident, false_alarm } => {
                let mut closed = false;
                let outputs = self.engine.with_brain(|b| {
                    let result = b.close(&incident, false_alarm, OPERATOR, now);
                    closed = result.is_some();
                    result.unwrap_or_default()
                });
                if !closed {
                    return Err(missing(&incident));
                }
                updates.push(Update::ContextChanged);
                outputs
            }
            Command::SilenceSiren => {
                let sirens = if self.responders.quarantine.is_dry_run() {
                    Vec::new()
                } else {
                    self.devices_of(DeviceClass::Siren)
                };
                for siren in sirens {
                    self.responders
                        .actuator
                        .siren(&siren, false)
                        .await
                        .map_err(|e| CommandError::Invalid(e.to_string()))?;
                }
                self.siren_until = None;
                self.log(now, "silence_siren", "site", json!(null))
            }
        };
        updates.extend(self.process(outputs).await);
        Ok(updates)
    }

    /// Protection takes effect at once, also against a block that is already running.
    async fn spare(&mut self, now: Timestamp, updates: &mut Vec<Update>) {
        for record in self.responders.quarantine.spare(self.engine.registry(), now).await {
            self.record(record, updates).await;
        }
    }

    fn log(
        &mut self,
        now: Timestamp,
        action: &str,
        subject: &str,
        detail: serde_json::Value,
    ) -> Vec<EngineOutput> {
        self.engine.with_brain(|b| b.log_admin(now, OPERATOR, action, subject, detail))
    }

    pub fn export_state(&self) -> EngineState {
        EngineState {
            brain: self.engine.brain().export_state(),
            dna: self.engine.net().dna().export(),
            blocks: self.responders.quarantine.active(),
            devices: self.engine.device_states().clone(),
            own_trackers: self.own_trackers.clone(),
            edits: self.edits.clone(),
            danger: self.engine.danger().clone(),
            inventory_until: self.engine.net().inventory_until(),
        }
    }

    /// Restores a previous run. Blocks whose time ran out while KALE was down are lifted now.
    pub async fn restore_state(&mut self, state: EngineState, now: Timestamp) -> Vec<Update> {
        self.engine.brain_mut().restore_state(state.brain);
        // What KALE has learned about a stranger still counts once the stranger has a name.
        let mut profiles: BTreeMap<DeviceId, DnaProfile> = BTreeMap::new();
        for mut profile in state.dna {
            if let Some(device) = self.engine.registry().get(&profile.device) {
                profile.device.clone_from(&device.id);
            }
            let longest = profiles.get(&profile.device).map_or(0, |p| p.windows);
            if profile.windows >= longest {
                profiles.insert(profile.device.clone(), profile);
            }
        }
        self.engine.net_mut().dna_mut().import(profiles.into_values());
        self.engine.restore_device_states(state.devices);
        self.engine.restore_danger(state.danger);
        if let Some(until) = state.inventory_until {
            self.engine.net_mut().take_inventory(until);
        }
        for (id, patch) in &state.edits {
            if let Some(mut device) = self.engine.registry().get(id).cloned() {
                patch.apply(&mut device);
                self.engine.brain_mut().registry_mut().upsert(device);
            }
        }
        self.edits = state.edits;
        for tracker in state.own_trackers {
            self.engine.trackers_mut().trust(tracker);
            self.own_trackers.push(tracker);
        }
        let mut updates = Vec::new();
        for record in self.responders.quarantine.restore(state.blocks, self.engine.registry(), now).await {
            self.record(record, &mut updates).await;
        }
        updates
    }
}
