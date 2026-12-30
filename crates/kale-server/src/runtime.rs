//! The main loop. One task owns the whole pipeline; everything else talks to it through messages.

use crate::storage::DataDir;
use bytes::Bytes;
use kale_core::{
    DeviceId, IncidentId, MacAddr, Timestamp,
    dna::DnaView,
    ledger::{EvidenceBundle, Hash32, LedgerEntry, LedgerReader, SignedHead, VerifyingKey},
    rules::RuleSet,
    time::{Clock, SystemClock},
};
use kale_engine::{Command, CommandError, Orchestrator, SensorInput, SharedVault, Update};
use kale_sim::{Detail, Harness, LEAD_IN_S, STEP_MS, Scenario, ScenarioReport, ScenarioRun};
use serde::Serialize;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{broadcast, mpsc, oneshot, watch};

const BEAT: Duration = Duration::from_millis(100);
const SAVE_EVERY: Duration = Duration::from_secs(30);
/// Work per beat while the twin catches up with a scenario's hour.
const CATCH_UP: Duration = Duration::from_millis(70);
const DEAD_MAN_PATIENCE: Duration = Duration::from_secs(30);

/// What an independent verification needs.
pub struct LedgerAccess {
    pub reader: Box<dyn LedgerReader>,
    pub key: VerifyingKey,
    pub head: Option<SignedHead>,
}

/// Sensor data posted to the API. The loop stamps it with its own time.
pub enum Delivery {
    Wifi(Bytes),
    Ble { address: MacAddr, rssi: i16, data: Bytes },
    Audio { microphone: DeviceId, pcm: Vec<i16> },
}

type Reply<T> = oneshot::Sender<T>;

pub enum Request {
    /// Answered as soon as the loop gets to it, which shows that it is alive.
    Ping(Reply<()>),
    Command {
        command: Command,
        reply: Reply<Result<(), CommandError>>,
    },
    Snapshot(Reply<Arc<str>>),
    Image {
        camera: DeviceId,
        reply: Reply<Option<Vec<u8>>>,
    },
    Dna {
        device: DeviceId,
        reply: Reply<Option<DnaView>>,
    },
    Bundle {
        incident: IncidentId,
        reply: Reply<Option<Result<EvidenceBundle, String>>>,
    },
    Ledger {
        from: u64,
        limit: usize,
        reply: Reply<Result<Vec<LedgerEntry>, String>>,
    },
    LedgerAccess(Reply<Result<LedgerAccess, String>>),
    Witness {
        seq: u64,
        hash: Hash32,
        reply: Reply<bool>,
    },
    StartScenario {
        scenario: Scenario,
        speed: f64,
        reply: Reply<Result<(), &'static str>>,
    },
    Deliver(Delivery),
}

/// Cheap to clone; how the API reaches the loop.
#[derive(Clone)]
pub struct Handle {
    requests: mpsc::Sender<Request>,
    live: broadcast::Sender<Arc<str>>,
    pub vault: Option<SharedVault>,
    pub rules: RuleSet,
    pub demo: bool,
}

impl Handle {
    /// Sends a request and waits for the answer. `None` means the service is shutting down.
    pub async fn ask<T>(&self, build: impl FnOnce(Reply<T>) -> Request) -> Option<T> {
        let (tx, rx) = oneshot::channel();
        self.requests.send(build(tx)).await.ok()?;
        rx.await.ok()
    }
    pub async fn deliver(&self, delivery: Delivery) -> bool {
        self.requests.send(Request::Deliver(delivery)).await.is_ok()
    }
    pub fn subscribe(&self) -> broadcast::Receiver<Arc<str>> {
        self.live.subscribe()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// The twin lives on quickly until the scenario's hour.
    Approaching,
    Running,
    Finished,
}

#[derive(Clone, Debug, Serialize)]
pub struct ScenarioStatus {
    pub scenario: Scenario,
    pub phase: Phase,
    pub starts_at: Timestamp,
    pub ends_at: Timestamp,
    pub progress: f64,
    pub report: Option<ScenarioReport>,
}

/// The digital twin with its clock.
pub struct Demo {
    harness: Harness,
    plan: Option<Plan>,
    status: Option<ScenarioStatus>,
    /// Remainder of event time that did not fill a whole step.
    owed_ms: f64,
}

struct Plan {
    scenario: Scenario,
    start: Timestamp,
    set_out: Timestamp,
    speed: f64,
    run: Option<ScenarioRun>,
}

pub enum World {
    Live { orchestrator: Box<Orchestrator>, data: DataDir },
    Demo(Box<Demo>),
}

impl Demo {
    pub fn new(harness: Harness) -> Self {
        Self { harness, plan: None, status: None, owed_ms: 0.0 }
    }

    /// Lets the twin live through one beat of real time.
    async fn beat(&mut self) -> (Vec<Update>, bool) {
        let Some(plan) = &mut self.plan else { return (self.live(BEAT.as_secs_f64()).await, false) };
        if plan.run.is_none() {
            let arrival = plan.start.plus_secs(-LEAD_IN_S);
            let clock = Instant::now();
            while self.harness.now() < arrival && clock.elapsed() < CATCH_UP {
                let next = self.harness.now().plus_millis(STEP_MS).min(arrival);
                self.harness.step(next).await;
            }
            if self.harness.now() < arrival {
                let (from, at) = (plan.set_out.0, self.harness.now().0);
                let progress = (at - from) as f64 / (arrival.0 - from).max(1) as f64;
                self.set_status(Phase::Approaching, progress);
                return (Vec::new(), false);
            }
            let (scenario, start) = (plan.scenario, plan.start);
            plan.run = Some(self.harness.begin(scenario, start));
            self.harness.set_detail(if scenario.is_attack() { Detail::Live } else { Detail::Fast });
            self.set_status(Phase::Running, 0.0);
            // Hours have passed in a moment: clients need a fresh picture, not a flood of events.
            return (Vec::new(), true);
        }
        let speed = plan.speed;
        let updates = self.live(BEAT.as_secs_f64() * speed).await;
        let Some(run) = self.plan.as_ref().and_then(|p| p.run.as_ref()) else { return (updates, false) };
        let (now, first) = (self.harness.now(), run.start.plus_secs(-LEAD_IN_S));
        if now >= run.end {
            let report = self.harness.conclude(run);
            self.set_status(Phase::Finished, 1.0);
            if let Some(status) = &mut self.status {
                status.report = Some(report);
            }
            self.plan = None;
            self.harness.set_detail(Detail::Live);
            return (updates, false);
        }
        let progress = (now.0 - first.0) as f64 / (run.end.0 - first.0).max(1) as f64;
        self.set_status(Phase::Running, progress);
        (updates, false)
    }

    async fn live(&mut self, seconds: f64) -> Vec<Update> {
        self.owed_ms += seconds * 1000.0;
        let mut updates = Vec::new();
        while self.owed_ms >= 1.0 {
            let step = self.owed_ms.min(STEP_MS as f64).floor();
            self.owed_ms -= step;
            updates.extend(self.harness.step(self.harness.now().plus_millis(step as i64)).await);
            if let Some(run) = self.plan.as_mut().and_then(|p| p.run.as_mut()) {
                self.harness.watch(run);
            }
        }
        updates
    }

    fn set_status(&mut self, phase: Phase, progress: f64) {
        if let Some(plan) = &self.plan {
            self.status = Some(ScenarioStatus {
                scenario: plan.scenario,
                phase,
                starts_at: plan.start,
                ends_at: plan.start.plus_secs(plan.scenario.seconds()),
                progress: progress.clamp(0.0, 1.0),
                report: None,
            });
        }
    }

    fn start(&mut self, scenario: Scenario, speed: f64) -> Result<(), &'static str> {
        if self.plan.is_some() {
            return Err("another scenario is still running");
        }
        let start = self.harness.next_start(scenario);
        let speed = (scenario.playback_speed() * speed).clamp(0.1, 20_000.0);
        self.plan = Some(Plan { scenario, start, set_out: self.harness.now(), speed, run: None });
        self.harness.set_detail(Detail::Fast);
        self.set_status(Phase::Approaching, 0.0);
        Ok(())
    }
}

impl World {
    fn orchestrator(&self) -> &Orchestrator {
        match self {
            Self::Live { orchestrator, .. } => orchestrator,
            Self::Demo(demo) => &demo.harness.orchestrator,
        }
    }
    fn orchestrator_mut(&mut self) -> &mut Orchestrator {
        match self {
            Self::Live { orchestrator, .. } => orchestrator,
            Self::Demo(demo) => &mut demo.harness.orchestrator,
        }
    }
}

pub struct Runtime {
    world: World,
    /// Signals from live sources. The twin brings its own.
    inputs: Option<mpsc::Receiver<SensorInput>>,
    requests: mpsc::Receiver<Request>,
    live: broadcast::Sender<Arc<str>>,
}

fn message(kind: &str, data: &impl Serialize) -> Arc<str> {
    #[derive(Serialize)]
    struct Envelope<'a, T> {
        r#type: &'a str,
        data: &'a T,
    }
    serde_json::to_string(&Envelope { r#type: kind, data }).unwrap_or_default().into()
}

impl Runtime {
    pub fn new(world: World, inputs: Option<mpsc::Receiver<SensorInput>>, rules: RuleSet) -> (Self, Handle) {
        let (tx, requests) = mpsc::channel(256);
        let (live, _) = broadcast::channel(1024);
        let handle = Handle {
            requests: tx,
            live: live.clone(),
            vault: world.orchestrator().vault().cloned(),
            rules,
            demo: matches!(world, World::Demo(_)),
        };
        (Self { world, inputs, requests, live }, handle)
    }

    pub async fn run(mut self, mut shutdown: watch::Receiver<bool>) {
        let switch = self.world.orchestrator().dead_man_switch();
        let guard = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(5)).await;
                for action in switch.check(SystemClock.now(), DEAD_MAN_PATIENCE).await {
                    tracing::error!(%action, "main loop is not responding, block lifted by the dead-man switch");
                }
            }
        });
        let mut beat = tokio::time::interval(BEAT);
        beat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let (mut last_pulse, mut last_save) = (Instant::now(), Instant::now());
        loop {
            tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                Some(request) = self.requests.recv() => self.answer(request).await,
                completion = self.world.orchestrator_mut().next_completion() => {
                    let updates = match &mut self.world {
                        World::Live { orchestrator, .. } => orchestrator.finish(completion).await,
                        World::Demo(demo) => demo.harness.finish(completion).await,
                    };
                    self.publish(updates);
                }
                _ = beat.tick() => {
                    self.world.orchestrator().quarantine().beat(SystemClock.now());
                    self.advance().await;
                    if last_pulse.elapsed() >= Duration::from_secs(1) {
                        last_pulse = Instant::now();
                        self.send("pulse", &self.world.orchestrator().pulse());
                    }
                    if last_save.elapsed() >= SAVE_EVERY {
                        last_save = Instant::now();
                        self.save();
                    }
                }
                input = next_input(&mut self.inputs) => self.take(input).await,
            }
        }
        guard.abort();
        self.save();
        if let Err(error) = self.world.orchestrator_mut().engine_mut().brain_mut().ledger_mut().sync() {
            tracing::error!(%error, "ledger could not be flushed");
        }
    }

    /// Feeds an input and whatever else is already waiting, so bursts are handled in one go.
    async fn take(&mut self, first: SensorInput) {
        let mut updates = Vec::new();
        let orchestrator = self.world.orchestrator_mut();
        updates.extend(orchestrator.feed(first).await);
        for _ in 0..512 {
            let Some(input) = self.inputs.as_mut().and_then(|i| i.try_recv().ok()) else { break };
            updates.extend(orchestrator.feed(input).await);
        }
        self.publish(updates);
    }

    async fn advance(&mut self) {
        match &mut self.world {
            World::Live { orchestrator, .. } => {
                let updates = orchestrator.tick(SystemClock.now()).await;
                self.publish(updates);
            }
            World::Demo(demo) => {
                let before = demo.status.as_ref().map(|s| (s.phase, (s.progress * 200.0) as u32));
                let (updates, refresh) = demo.beat().await;
                let status = demo.status.clone();
                let changed = status.as_ref().map(|s| (s.phase, (s.progress * 200.0) as u32)) != before;
                self.publish(updates);
                if refresh {
                    let snapshot = self.snapshot();
                    let _ = self.live.send(snapshot);
                }
                if changed && let Some(status) = status {
                    self.send("scenario", &status);
                }
            }
        }
    }

    fn send(&self, kind: &str, data: &impl Serialize) {
        // Nobody listening is fine.
        if self.live.receiver_count() > 0 {
            let _ = self.live.send(message(kind, data));
        }
    }

    fn publish(&self, updates: Vec<Update>) {
        let mut household = false;
        for update in updates {
            match update {
                Update::Event(event) => self.send("event", &*event),
                Update::Incident(incident) => {
                    // A critical incident may lift the Privacy Shield.
                    household = true;
                    self.send("incident", &incident);
                }
                Update::Action(record) => self.send("action", &record),
                Update::Clip(info) => self.send("clip", &info),
                Update::ContextChanged | Update::BlocksChanged => household = true,
                Update::LedgerFault(error) => {
                    tracing::error!(%error, "ledger fault");
                    self.send("fault", &error);
                }
            }
        }
        if household {
            self.send("household", &self.world.orchestrator().household());
        }
    }

    fn snapshot(&self) -> Arc<str> {
        #[derive(Serialize)]
        struct Full<'a> {
            demo: bool,
            scenario: Option<&'a ScenarioStatus>,
            #[serde(flatten)]
            snapshot: kale_engine::Snapshot,
        }
        let scenario = if let World::Demo(demo) = &self.world { demo.status.as_ref() } else { None };
        let demo = matches!(self.world, World::Demo(_));
        message("snapshot", &Full { demo, scenario, snapshot: self.world.orchestrator().snapshot() })
    }

    fn save(&self) {
        let World::Live { orchestrator, data, .. } = &self.world else { return };
        if let Err(error) = data.save_state(&orchestrator.export_state()) {
            tracing::error!(error = %format!("{error:#}"), "state could not be saved");
        }
    }

    async fn answer(&mut self, request: Request) {
        match request {
            Request::Ping(reply) => {
                let _ = reply.send(());
            }
            Request::Command { command, reply } => {
                let result = self.world.orchestrator_mut().command(command).await;
                let _ = reply.send(result.as_ref().map(|_| ()).map_err(Clone::clone));
                if let Ok(updates) = result {
                    self.publish(updates);
                }
            }
            Request::Snapshot(reply) => {
                let _ = reply.send(self.snapshot());
            }
            Request::Image { camera, reply } => {
                let image = self.world.orchestrator().engine().camera_image(&camera);
                let _ = reply.send(image.and_then(|(_, frame)| frame.to_jpeg(78).ok()));
            }
            Request::Dna { device, reply } => {
                let _ = reply.send(self.world.orchestrator().engine().net().dna().view(&device));
            }
            Request::Bundle { incident, reply } => {
                let bundle = self.world.orchestrator_mut().engine_mut().brain_mut().export_bundle(&incident);
                let _ = reply.send(bundle.map(|r| r.map_err(|e| e.to_string())));
            }
            Request::Ledger { from, limit, reply } => {
                let entries = self.world.orchestrator().engine().brain().ledger().read(from, limit);
                let _ = reply.send(entries.map_err(|e| e.to_string()));
            }
            Request::LedgerAccess(reply) => {
                let ledger = self.world.orchestrator().engine().brain().ledger();
                let access = ledger.reader().map(|reader| LedgerAccess {
                    reader,
                    key: ledger.public_key(),
                    head: ledger.head(),
                });
                let _ = reply.send(access.map_err(|e| e.to_string()));
            }
            Request::Witness { seq, hash, reply } => {
                let known = self.world.orchestrator().engine().brain().ledger().contains(seq, &hash);
                let _ = reply.send(known.unwrap_or(false));
            }
            Request::StartScenario { scenario, speed, reply } => {
                let result = match &mut self.world {
                    World::Demo(demo) => demo.start(scenario, speed),
                    World::Live { .. } => {
                        Err("scenarios run on the digital twin only; use the drill in live mode")
                    }
                };
                let _ = reply.send(result);
                if let World::Demo(demo) = &self.world
                    && let Some(status) = &demo.status
                {
                    self.send("scenario", status);
                }
            }
            Request::Deliver(delivery) => {
                let ts = match &self.world {
                    World::Live { .. } => SystemClock.now(),
                    World::Demo(demo) => demo.harness.now(),
                };
                let input = match delivery {
                    Delivery::Wifi(frame) => SensorInput::Wifi { ts, frame },
                    Delivery::Ble { address, rssi, data } => SensorInput::Ble { ts, address, rssi, data },
                    Delivery::Audio { microphone, pcm } => {
                        SensorInput::Audio { ts, microphone, pcm: Arc::new(pcm) }
                    }
                };
                let updates = self.world.orchestrator_mut().feed(input).await;
                self.publish(updates);
            }
        }
    }
}

async fn next_input(inputs: &mut Option<mpsc::Receiver<SensorInput>>) -> SensorInput {
    if let Some(receiver) = inputs
        && let Some(input) = receiver.recv().await
    {
        return input;
    }
    std::future::pending().await
}
