//! Runs the twin against the real pipeline and measures the outcome.

use crate::{
    attack::Scenario,
    house::{House, PEOPLE},
    switch::{Switch, TwinActuator, TwinEnforcer},
    twin::{Detail, INTRUDER, Twin},
};
use kale_core::{
    ActionKind, ActionRecord, ActionStatus, Brain, BrainConfig, ContextState, DeviceId, Incident, IncidentId,
    IncidentStatus, LocalizedText, MacAddr, Severity, Timestamp,
    dna::DnaProfile,
    ledger::{Ledger, LedgerSigner},
    rules::RuleSet,
    time::{LocalClock, SystemClock},
};
use kale_engine::{Completion, Engine, Orchestrator, Responders, SensorInput, SharedVault, Update};
use kale_net::{
    enforce::{DryRun, Enforcer},
    quarantine::{QuarantineManager, QuarantinePolicy},
};
use kale_physical::{
    notify::NotificationHub,
    vision::{Classifier, vlm::Vlm},
};
use parking_lot::Mutex;
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha8Rng;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

/// Monday 28 December 2026, 06:00 in Istanbul.
pub const DEFAULT_START: Timestamp = Timestamp(1_798_426_800_000);

/// Transmission faults added between the house and KALE.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Chaos {
    pub seed: u64,
    /// Share of signals lost.
    pub loss: f64,
    pub duplicates: f64,
    /// Each signal's timestamp is off by up to this much.
    pub skew_ms: i64,
}

pub struct HarnessOptions {
    pub seed: u64,
    pub start: Timestamp,
    pub rules: RuleSet,
    /// Behavioural profiles from [`train`].
    pub dna: Vec<DnaProfile>,
    pub chaos: Option<Chaos>,
    pub vault: Option<SharedVault>,
    pub vlm: Option<Vlm>,
    /// The attacker varies the script.
    pub improvise: bool,
    pub unlucky: bool,
    /// Decide everything, carry out nothing.
    pub dry_run: bool,
}

impl HarnessOptions {
    pub fn new(seed: u64, rules: RuleSet, dna: Vec<DnaProfile>) -> Self {
        Self {
            seed,
            start: DEFAULT_START,
            rules,
            dna,
            chaos: None,
            vault: None,
            vlm: None,
            improvise: false,
            unlucky: false,
            dry_run: false,
        }
    }
}

/// One expectation of a scenario and whether it was met.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Check {
    pub name: LocalizedText,
    pub passed: bool,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ScenarioReport {
    pub scenario: Scenario,
    pub title: LocalizedText,
    pub passed: bool,
    pub signals: u64,
    pub events: u64,
    /// Seconds from the first hostile act to the decisive incident.
    pub detected_after_s: Option<f64>,
    /// Seconds from the first hostile act to the effective countermeasure.
    pub contained_after_s: Option<f64>,
    pub incidents: Vec<(IncidentId, String, Severity)>,
    pub checks: Vec<Check>,
}

pub struct Harness {
    pub twin: Twin,
    pub orchestrator: Orchestrator,
    pub incidents: BTreeMap<IncidentId, Incident>,
    pub actions: Vec<ActionRecord>,
    pub clips: usize,
    pub signals: u64,
    pub events: u64,
    chaos: Option<(Chaos, ChaCha8Rng)>,
    improvise: bool,
}

pub const STEP_MS: i64 = 500;
/// The first traces of an attack appear a little before its official start.
pub const LEAD_IN_S: i64 = 90;

#[derive(Debug, thiserror::Error)]
#[error("simulation setup: {0}")]
pub struct SetupError(String);

/// Builds the pipeline around a twin. The caller supplies the ledger so that the live demo can
/// persist it.
pub(crate) fn build(
    options: &HarnessOptions,
    twin: &Twin,
    ledger: Ledger,
) -> Result<Orchestrator, SetupError> {
    let classifier = Classifier::builtin().map_err(|e| SetupError(e.to_string()))?;
    let context = ContextState {
        residents_home: twin.residents_home().map(str::to_owned).collect(),
        presence_known: true,
        clock: twin.clock(),
        ..ContextState::default()
    };
    let brain = Brain::new(
        BrainConfig::new(context, options.rules.clone()),
        House::registry(),
        ledger,
        Arc::new(SystemClock),
    );
    let mut engine = Engine::new(House::engine_config(classifier), brain);
    engine.net_mut().dna_mut().import(options.dna.clone());
    let policy = QuarantinePolicy {
        protected_ips: vec![House::host("kale").ip.into()],
        ..QuarantinePolicy::default()
    };
    let enforcer: Arc<dyn Enforcer> =
        if options.dry_run { Arc::new(DryRun) } else { Arc::new(TwinEnforcer(twin.switch())) };
    let responders = Responders {
        quarantine: QuarantineManager::new(vec![enforcer], policy),
        actuator: Arc::new(TwinActuator(twin.switch())),
        notifications: NotificationHub::default(),
        vault: options.vault.clone(),
        vlm: options.vlm.clone(),
    };
    Ok(Orchestrator::new(engine, responders))
}

/// A scenario in progress.
pub struct ScenarioRun {
    pub scenario: Scenario,
    /// First hostile act, or the start of the innocent day.
    pub start: Timestamp,
    pub end: Timestamp,
    before: Baseline,
    culprit: Option<MacAddr>,
    /// When the countermeasure took hold and how much had passed by then.
    contained: Option<(Timestamp, u64)>,
}

impl Harness {
    pub fn new(options: HarnessOptions) -> Result<Self, SetupError> {
        let signer = LedgerSigner::generate().map_err(|e| SetupError(e.to_string()))?;
        Self::with_ledger(options, Ledger::in_memory(signer))
    }

    pub fn with_ledger(options: HarnessOptions, ledger: Ledger) -> Result<Self, SetupError> {
        let mut twin = Twin::new(options.seed, options.start, LocalClock::default());
        if options.unlucky {
            twin.make_days_unlucky();
        }
        let orchestrator = build(&options, &twin, ledger)?;
        Ok(Self {
            twin,
            orchestrator,
            incidents: BTreeMap::new(),
            actions: Vec::new(),
            clips: 0,
            signals: 0,
            events: 0,
            chaos: options.chaos.map(|c| (c, ChaCha8Rng::seed_from_u64(c.seed))),
            improvise: options.improvise,
        })
    }

    pub fn now(&self) -> Timestamp {
        self.twin.now()
    }

    pub fn switch(&self) -> Arc<Mutex<Switch>> {
        self.twin.switch()
    }

    fn disturb(&mut self, signals: Vec<SensorInput>) -> Vec<SensorInput> {
        let Some((chaos, rng)) = &mut self.chaos else { return signals };
        let mut out = Vec::with_capacity(signals.len());
        for mut signal in signals {
            // Losing the picture of a camera or a bulk packet is routine, so everything is fair game.
            if rng.random_bool(chaos.loss) {
                continue;
            }
            let skew = rng.random_range(-chaos.skew_ms..=chaos.skew_ms);
            signal.set_ts(signal.ts().plus_millis(skew));
            if rng.random_bool(chaos.duplicates) {
                out.push(signal.clone());
            }
            out.push(signal);
        }
        // Neighbours swap places on the way.
        for i in 1..out.len() {
            if rng.random_bool(0.2) {
                out.swap(i - 1, i);
            }
        }
        out
    }

    fn absorb(&mut self, updates: &[Update]) {
        for update in updates {
            match update {
                Update::Event(_) => self.events += 1,
                Update::Incident(incident) => {
                    self.incidents.insert(incident.id.clone(), (**incident).clone());
                }
                Update::Action(record) => self.actions.push((**record).clone()),
                Update::Clip(_) => self.clips += 1,
                Update::ContextChanged | Update::BlocksChanged | Update::LedgerFault(_) => {}
            }
        }
    }

    /// Lets the world move on to `to` in one step and returns what became of it.
    pub async fn step(&mut self, to: Timestamp) -> Vec<Update> {
        let signals = self.twin.advance(to);
        self.signals += signals.len() as u64;
        let mut updates = Vec::new();
        for signal in self.disturb(signals) {
            updates.extend(self.orchestrator.feed(signal).await);
        }
        updates.extend(self.orchestrator.tick(to).await);
        self.absorb(&updates);
        updates
    }

    /// Seals a finished background action.
    pub async fn finish(&mut self, completion: Completion) -> Vec<Update> {
        let updates = self.orchestrator.finish(completion).await;
        self.absorb(&updates);
        updates
    }

    /// Runs the world until `to`. Background actions finish within the step that started them.
    pub async fn run_until(&mut self, to: Timestamp) {
        while self.now() < to {
            self.step(self.now().plus_millis(STEP_MS).min(to)).await;
            let updates = self.orchestrator.settle().await;
            self.absorb(&updates);
        }
    }

    /// When the scenario would start if it were requested now. Leaves some quiet time in which
    /// radio and camera baselines settle.
    pub fn next_start(&self, scenario: Scenario) -> Timestamp {
        let (hour, minute) = scenario.begins_at();
        self.twin.clock().next_at(self.now().plus_secs(1_500), hour, minute)
    }

    /// Plants a scenario that begins at `start`, at least [`LEAD_IN_S`] seconds from now.
    pub fn begin(&mut self, scenario: Scenario, start: Timestamp) -> ScenarioRun {
        self.twin.stage(scenario, start, self.improvise);
        ScenarioRun {
            scenario,
            start,
            end: start.plus_secs(scenario.seconds()),
            before: Baseline {
                incidents: self.incidents.keys().cloned().collect(),
                actions: self.actions.len(),
                signals: self.signals,
                events: self.events,
                clips: self.clips,
            },
            culprit: match scenario {
                Scenario::SilentCameraLeak => Some(House::host("cam-living").mac),
                Scenario::IotLateral => Some(House::host("plug-coffee").mac),
                _ => None,
            },
            contained: None,
        }
    }

    /// Call after every step so that the moment of containment is not missed.
    pub fn watch(&self, run: &mut ScenarioRun) {
        if run.contained.is_none()
            && let Some(mac) = run.culprit
            && self.switch().lock().is_offline(mac)
        {
            run.contained = Some((self.now(), self.passed(run.scenario, mac)));
        }
    }

    /// Grades a finished scenario.
    pub fn conclude(&self, run: &ScenarioRun) -> ScenarioReport {
        let leaked =
            run.culprit.and_then(|mac| run.contained.map(|(_, then)| self.passed(run.scenario, mac) - then));
        self.grade(run.scenario, run.start, &run.before, run.contained.map(|(t, _)| t), leaked)
    }

    /// Lives normally until the scenario's hour, plays it and grades the result.
    pub async fn run_scenario(&mut self, scenario: Scenario) -> ScenarioReport {
        let start = self.next_start(scenario);
        self.run_until(start.plus_secs(-LEAD_IN_S)).await;
        let mut run = self.begin(scenario, start);
        while self.now() < run.end {
            self.run_until(self.now().plus_millis(STEP_MS).min(run.end)).await;
            self.watch(&mut run);
        }
        self.conclude(&run)
    }

    /// What the countermeasure is supposed to stop: bytes to the internet, and for a quarantine
    /// also packets to neighbours. A camera without internet may still ask the house for names.
    fn passed(&self, scenario: Scenario, mac: MacAddr) -> u64 {
        let switch = self.twin.switch();
        let switch = switch.lock();
        let neighbours = if scenario == Scenario::IotLateral { switch.lan_packets(mac) } else { 0 };
        switch.delivered(mac) + neighbours
    }

    fn grade(
        &self,
        scenario: Scenario,
        start: Timestamp,
        before: &Baseline,
        contained: Option<Timestamp>,
        leaked: Option<u64>,
    ) -> ScenarioReport {
        let fresh: Vec<&Incident> =
            self.incidents.values().filter(|i| !before.incidents.contains(&i.id)).collect();
        let actions = &self.actions[before.actions..];
        let applied = |kind: &ActionKind| {
            actions
                .iter()
                .any(|a| &a.request.kind == kind && matches!(a.status, ActionStatus::Applied { .. }))
        };
        let blocked: BTreeSet<DeviceId> = actions
            .iter()
            .filter(|a| a.request.kind.is_enforcement() && matches!(a.status, ActionStatus::Applied { .. }))
            .filter_map(|a| a.request.target.clone())
            .collect();
        let mut checks = Vec::new();
        let mut check = |tr: &str, en: &str, passed: bool, detail: String| {
            checks.push(Check { name: LocalizedText::new(tr, en), passed, detail });
        };
        let rule = match scenario {
            Scenario::SilentCameraLeak => "KC-002",
            Scenario::RfJamBreakIn => "KC-001",
            Scenario::IotLateral => "KC-003",
            Scenario::InnocentDay => "",
        };
        let decisive = fresh.iter().find(|i| i.rule == rule && i.status != IncidentStatus::Merged);
        let detected_after_s = decisive.map(|i| i.opened_at.secs_since(start));
        let mut contained_after_s = contained.map(|t| t.secs_since(start));
        if scenario.is_attack() {
            let limit = match scenario {
                Scenario::SilentCameraLeak => 75.0,
                Scenario::RfJamBreakIn => 110.0,
                _ => 45.0,
            };
            let shown = detected_after_s.map_or("-".into(), |s| format!("{s:.0} s"));
            check(
                "Saldırı zinciri tanındı",
                "Attack chain recognised",
                detected_after_s.is_some_and(|s| s <= limit),
                format!("{rule}, {shown}"),
            );
            let critical = decisive.is_some_and(|i| i.severity == Severity::Critical && i.confidence > 0.9);
            let confidence = decisive.map_or(0.0, |i| i.confidence);
            check(
                "Kritik ve yüksek güvenli",
                "Critical with high confidence",
                critical,
                format!("{:.3} %", confidence * 100.0),
            );
            let strays: Vec<&str> = fresh
                .iter()
                .filter(|i| i.rule != rule && i.status != IncidentStatus::Merged)
                .filter(|i| decisive.is_none_or(|d| i.subject() != d.subject()))
                .map(|i| i.rule.as_str())
                .collect();
            check("İlgisiz alarm yok", "No unrelated alarm", strays.is_empty(), strays.join(", "));
        }
        match scenario {
            Scenario::SilentCameraLeak | Scenario::IotLateral => {
                let (device, kind) = if scenario == Scenario::IotLateral {
                    ("plug-coffee", ActionKind::Quarantine)
                } else {
                    ("cam-living", ActionKind::BlockInternet)
                };
                let only = blocked.iter().all(|d| d.as_str() == device);
                check(
                    "Otomatik izolasyon uygulandı",
                    "Automatic isolation applied",
                    applied(&kind) && contained.is_some(),
                    device.into(),
                );
                check(
                    "Yalnızca suçlu cihaz engellendi",
                    "Only the culprit was blocked",
                    only,
                    format!("{blocked:?}"),
                );
                let leaked = leaked.unwrap_or(u64::MAX);
                check(
                    "İzolasyondan sonra hiçbir şey geçmedi",
                    "Nothing got through after isolation",
                    leaked == 0,
                    format!("{leaked}"),
                );
            }
            Scenario::RfJamBreakIn => {
                let isolated = self.twin.switch().lock().is_quarantined(INTRUDER.mac)
                    && applied(&ActionKind::IsolateUnknown);
                if isolated {
                    contained_after_s = detected_after_s;
                }
                check(
                    "Saldırganın dizüstü bilgisayarı ağdan ayrıldı",
                    "The attacker's laptop was isolated",
                    isolated,
                    INTRUDER.mac.to_string(),
                );
                check(
                    "Kapılara kilit komutu gitti",
                    "Doors were told to lock",
                    applied(&ActionKind::LockDoors),
                    String::new(),
                );
                check("Siren çalıştı", "Siren sounded", applied(&ActionKind::SoundSiren), String::new());
                if self.orchestrator.vault().is_some() {
                    let clips = self.clips - before.clips;
                    check("Şifreli klip kaydedildi", "Encrypted clip stored", clips > 0, format!("{clips}"));
                }
                check(
                    "Ev cihazları etkilenmedi",
                    "Household devices unaffected",
                    blocked.is_empty(),
                    format!("{blocked:?}"),
                );
            }
            Scenario::InnocentDay => {
                let alarms: Vec<String> = fresh
                    .iter()
                    .map(|i| format!("{} @ {}", i.rule, self.twin.clock().hms(i.opened_at)))
                    .collect();
                check("Sıfır yanlış alarm", "Zero false alarms", fresh.is_empty(), alarms.join(", "));
                let enforced = actions.iter().filter(|a| a.request.kind.is_enforcement()).count();
                check(
                    "Sıfır hatalı karantina",
                    "Zero mistaken quarantines",
                    enforced == 0,
                    format!("{enforced}"),
                );
                let busy = self.events - before.events;
                check(
                    "Gün gerçekten hareketliydi",
                    "The day really was eventful",
                    busy > 150,
                    format!("{busy}"),
                );
            }
        }
        let healthy = self.orchestrator.engine().brain().ledger().verify().is_ok_and(|r| r.ok);
        checks.push(Check {
            name: LocalizedText::new("Olay defteri sağlam", "Ledger intact"),
            passed: healthy,
            detail: String::new(),
        });
        ScenarioReport {
            scenario,
            title: scenario.title(),
            passed: checks.iter().all(|c| c.passed),
            signals: self.signals - before.signals,
            events: self.events - before.events,
            detected_after_s,
            contained_after_s,
            incidents: fresh.iter().map(|i| (i.id.clone(), i.rule.clone(), i.severity)).collect(),
            checks,
        }
    }
}

struct Baseline {
    incidents: BTreeSet<IncidentId>,
    actions: usize,
    signals: u64,
    events: u64,
    clips: usize,
}

/// Lives through a few ordinary days and returns what KALE learned about every device.
pub async fn train(days: i64, seed: u64, end: Timestamp) -> Result<Vec<DnaProfile>, SetupError> {
    let rules = RuleSet::builtin().map_err(|e| SetupError(e.to_string()))?;
    let options = HarnessOptions {
        start: end.plus_secs(-days * 86_400),
        ..HarnessOptions::new(seed, rules, Vec::new())
    };
    let mut harness = Harness::new(options)?;
    harness.run_until(end).await;
    Ok(harness.orchestrator.engine().net().dna().export())
}

/// Plays all scenarios against the given rules in a sandbox. The live system is not involved, so
/// this answers "would KALE still catch it?" after every change of the configuration.
pub async fn run_drill(rules: &RuleSet, seed: u64) -> Result<Vec<ScenarioReport>, SetupError> {
    let dna = train(3, seed, DEFAULT_START).await?;
    let mut reports = Vec::new();
    for (i, scenario) in Scenario::ALL.into_iter().enumerate() {
        let options = HarnessOptions::new(seed.wrapping_add(i as u64 + 1), rules.clone(), dna.clone());
        reports.push(Harness::new(options)?.run_scenario(scenario).await);
    }
    Ok(reports)
}

impl Harness {
    /// Switches to a full simulation, as the live demo does.
    pub fn set_detail(&mut self, detail: Detail) {
        self.twin.set_detail(detail);
    }
    pub fn people() -> [&'static str; 2] {
        PEOPLE
    }
}
