//! The fusion brain: accepts events, keeps context, correlates, opens incidents, requests
//! responses and seals every step in the ledger. Fully synchronous and deterministic.

use crate::{
    action::{ActionKind, ActionRecord, ActionRequest, ActionStatus},
    context::{ContextState, HomeMode, ShieldPolicy},
    device::{Device, DeviceRegistry, TrustLevel},
    event::{Event, EventDraft, EventKind, Severity},
    ids::{ActionId, DeviceId, IncidentId},
    incident::{Incident, IncidentStatus},
    ledger::{EvidenceBundle, Ledger, LedgerError, RecordKind},
    rules::{
        ChainEngine, ChainProgress, ChainRule, Detection, Env, ResponseAction, RuleSet, ScopeKey, Verdict,
    },
    text::LocalizedText,
    time::{Clock, Timestamp},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    sync::Arc,
};

const SYNC_INTERVAL_MS: i64 = 1_000;

pub struct BrainConfig {
    pub context: ContextState,
    pub rules: RuleSet,
    /// Events kept in memory for the timeline. The ledger keeps all of them.
    pub event_log: usize,
    pub incident_log: usize,
}

impl BrainConfig {
    pub fn new(context: ContextState, rules: RuleSet) -> Self {
        Self { context, rules, event_log: 2_000, incident_log: 300 }
    }
}

#[derive(Clone, Debug)]
pub enum BrainOutput {
    Event(Arc<Event>),
    /// Opened or changed. Consumers replace their copy by id.
    Incident(Box<Incident>),
    /// An automatic action to carry out now.
    Action(Box<ActionRequest>),
    ContextChanged,
    /// The ledger could not be written. Detection continues, the gap is visible to the operator.
    LedgerFault(String),
}

/// Everything that must survive a restart besides the ledger.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct BrainState {
    pub next_event: u64,
    pub next_incident: u64,
    pub next_action: u64,
    pub mode: HomeMode,
    pub shield: ShieldPolicy,
    pub auto_mode: bool,
    pub residents_home: Vec<String>,
    pub presence_known: bool,
    pub maintenance_until: Option<Timestamp>,
    pub feedback: Vec<(String, ScopeKey, f64)>,
    pub devices: Vec<Device>,
    /// What the configuration said about trust when this was saved.
    pub configured_trust: BTreeMap<DeviceId, TrustLevel>,
    pub incidents: Vec<Incident>,
}

pub struct Brain {
    ctx: ContextState,
    registry: DeviceRegistry,
    configured_trust: BTreeMap<DeviceId, TrustLevel>,
    chains: ChainEngine,
    ledger: Ledger,
    clock: Arc<dyn Clock>,
    events: VecDeque<Arc<Event>>,
    event_log: usize,
    incidents: BTreeMap<IncidentId, Incident>,
    incident_log: usize,
    active: HashMap<(String, ScopeKey), IncidentId>,
    next_event: u64,
    next_incident: u64,
    next_action: u64,
    shield_was_active: bool,
    last_sync: Timestamp,
    now: Timestamp,
}

impl Brain {
    /// `clock` is only used to stamp when an entry was physically written.
    pub fn new(cfg: BrainConfig, registry: DeviceRegistry, ledger: Ledger, clock: Arc<dyn Clock>) -> Self {
        let shield_was_active = cfg.context.shield_active();
        Self {
            ctx: cfg.context,
            configured_trust: registry.iter().map(|d| (d.id.clone(), d.trust)).collect(),
            registry,
            chains: ChainEngine::new(cfg.rules),
            ledger,
            clock,
            events: VecDeque::new(),
            event_log: cfg.event_log,
            incidents: BTreeMap::new(),
            incident_log: cfg.incident_log,
            active: HashMap::new(),
            next_event: 1,
            next_incident: 1,
            next_action: 1,
            shield_was_active,
            last_sync: Timestamp::default(),
            now: Timestamp::default(),
        }
    }

    pub fn ingest(&mut self, draft: EventDraft) -> Vec<BrainOutput> {
        let mut out = Vec::new();
        self.accept(draft, &mut out);
        out
    }

    fn accept(&mut self, draft: EventDraft, out: &mut Vec<BrainOutput>) {
        self.now = self.now.max(draft.ts);
        let zone = draft.zone.or_else(|| {
            draft.device.as_ref().and_then(|id| self.registry.get(id)).and_then(|d| d.zone.clone())
        });
        let mut event = Event {
            id: self.next_event,
            ts: draft.ts,
            source: draft.source,
            domain: draft.kind.domain(),
            severity: draft.kind.severity(),
            device: draft.device,
            zone,
            summary: draft.kind.describe(),
            kind: draft.kind,
            ledger_seq: None,
        };
        self.next_event += 1;
        event.ledger_seq = self.seal(RecordKind::Event, event.ts, &event, out);
        let event = Arc::new(event);

        let suggested_mode = self.ctx.observe(&event);
        self.events.push_back(event.clone());
        while self.events.len() > self.event_log {
            self.events.pop_front();
        }
        out.push(BrainOutput::Event(event.clone()));

        let verdicts = self.chains.observe(&event, Env { ctx: &self.ctx, registry: &self.registry });
        self.apply(verdicts, out);

        if let Some(to) = suggested_mode {
            let kind = EventKind::ModeChanged { from: self.ctx.mode, to, by: "presence".into() };
            self.accept(EventDraft::new(event.ts, "kale:context", kind), out);
        }
        if matches!(event.kind, EventKind::Presence { .. } | EventKind::ModeChanged { .. }) {
            out.push(BrainOutput::ContextChanged);
        }
        self.track_shield(event.ts, out);
    }

    fn track_shield(&mut self, ts: Timestamp, out: &mut Vec<BrainOutput>) {
        let active = self.ctx.shield_active();
        if active != self.shield_was_active {
            self.shield_was_active = active;
            self.accept(EventDraft::new(ts, "kale:context", EventKind::PrivacyShield { active }), out);
            out.push(BrainOutput::ContextChanged);
        }
    }

    /// Advances event time: settles armed chains, expires evidence, flushes the ledger.
    pub fn tick(&mut self, now: Timestamp) -> Vec<BrainOutput> {
        self.now = self.now.max(now);
        let mut out = Vec::new();
        let verdicts = self.chains.tick(self.now, Env { ctx: &self.ctx, registry: &self.registry });
        self.apply(verdicts, &mut out);
        let wall = self.clock.now();
        if (wall.0 - self.last_sync.0).abs() >= SYNC_INTERVAL_MS {
            self.last_sync = wall;
            if let Err(e) = self.ledger.sync() {
                out.push(BrainOutput::LedgerFault(e.to_string()));
            }
        }
        out
    }

    fn seal<T: Serialize>(
        &mut self,
        kind: RecordKind,
        ts: Timestamp,
        payload: &T,
        out: &mut Vec<BrainOutput>,
    ) -> Option<u64> {
        match self.ledger.append(kind, ts, self.clock.now(), payload) {
            Ok(entry) => Some(entry.seq),
            Err(e) => {
                tracing::error!(error = %e, "ledger append failed");
                out.push(BrainOutput::LedgerFault(e.to_string()));
                None
            }
        }
    }

    fn apply(&mut self, verdicts: Vec<Verdict>, out: &mut Vec<BrainOutput>) {
        for verdict in verdicts {
            match verdict {
                Verdict::Opened(detection) => self.open(detection, out),
                Verdict::Updated(detection) => self.update(detection, out),
                Verdict::Quiet { rule, scope } => self.quiet(&rule, scope, out),
            }
        }
    }

    fn open(&mut self, detection: Detection, out: &mut Vec<BrainOutput>) {
        let rule = detection.rule.clone();
        if self.is_covered(&rule.id, &detection.scope) {
            return;
        }
        let id = IncidentId::new(format!("KB-{:06}", self.next_incident));
        self.next_incident += 1;
        let absorbed = self.absorb(&rule, &detection.scope, &id, detection.at, out);
        let mut incident = Incident {
            id: id.clone(),
            rule: rule.id.clone(),
            title: rule.title.clone(),
            why: rule.why.clone(),
            severity: rule.severity,
            status: IncidentStatus::Open,
            scope: detection.scope.clone(),
            opened_at: detection.at,
            updated_at: detection.at,
            closed_at: None,
            prior_db: detection.prior_db,
            score_db: detection.score_db,
            confidence: detection.confidence,
            stages: detection.stages,
            evidence: detection.evidence,
            context: detection.context,
            attack: rule.attack.clone(),
            actions: Vec::new(),
            break_glass: rule.break_glass,
            merged_into: None,
            absorbed,
        };
        let requests = self.plan(&incident, &rule);
        for request in requests.iter().filter(|r| !r.auto) {
            incident.record_action(ActionRecord::new(request.clone(), ActionStatus::Proposed, detection.at));
        }
        self.active.insert((rule.id.clone(), detection.scope), id);
        self.store(incident, out);
        out.extend(requests.into_iter().filter(|r| r.auto).map(|r| BrainOutput::Action(Box::new(r))));
    }

    /// A more complete chain that is already open explains this one as well.
    fn is_covered(&self, rule: &str, scope: &ScopeKey) -> bool {
        self.active.iter().any(|((open_rule, open_scope), id)| {
            covers(open_scope, scope)
                && self.incidents.get(id).is_some_and(|i| i.status.is_active())
                && self.chains.rules().any(|r| &r.id == open_rule && r.supersedes.iter().any(|s| s == rule))
        })
    }

    fn absorb(
        &mut self,
        rule: &ChainRule,
        scope: &ScopeKey,
        into: &IncidentId,
        at: Timestamp,
        out: &mut Vec<BrainOutput>,
    ) -> Vec<IncidentId> {
        let ids: Vec<_> = self
            .active
            .iter()
            .filter(|((r, s), _)| rule.supersedes.contains(r) && covers(scope, s))
            .map(|(_, id)| id.clone())
            .collect();
        let mut absorbed = Vec::new();
        for id in ids {
            let Some(mut incident) = self.incidents.get(&id).filter(|i| i.status.is_active()).cloned() else {
                continue;
            };
            incident.status = IncidentStatus::Merged;
            incident.merged_into = Some(into.clone());
            incident.updated_at = at;
            incident.closed_at = Some(at);
            self.store(incident, out);
            absorbed.push(id);
        }
        absorbed.sort();
        absorbed
    }

    fn update(&mut self, detection: Detection, out: &mut Vec<BrainOutput>) {
        let key = (detection.rule.id.clone(), detection.scope.clone());
        let Some(mut incident) = self
            .active
            .get(&key)
            .and_then(|id| self.incidents.get(id))
            .filter(|i| i.status.is_active())
            .cloned()
        else {
            return;
        };
        incident.updated_at = detection.at;
        // Evidence that has left the window still belongs to the story of this incident.
        for line in detection.evidence {
            match incident.evidence.iter_mut().find(|e| e.event_id == line.event_id && e.stage == line.stage)
            {
                Some(existing) => *existing = line,
                None => incident.evidence.push(line),
            }
        }
        incident.evidence.sort_by_key(|e| (e.ts, e.event_id));
        if detection.score_db >= incident.score_db {
            incident.score_db = detection.score_db;
            incident.confidence = detection.confidence;
            incident.stages = detection.stages;
            incident.context = detection.context;
        }
        self.store(incident, out);
    }

    fn quiet(&mut self, rule: &str, scope: ScopeKey, out: &mut Vec<BrainOutput>) {
        let Some(id) = self.active.remove(&(rule.to_owned(), scope)) else { return };
        let Some(mut incident) = self.incidents.get(&id).cloned() else { return };
        if incident.status == IncidentStatus::Contained {
            incident.status = IncidentStatus::Resolved;
            incident.updated_at = self.now;
            incident.closed_at = Some(self.now);
            self.store(incident, out);
        }
    }

    fn store(&mut self, incident: Incident, out: &mut Vec<BrainOutput>) {
        self.seal(RecordKind::Incident, incident.updated_at, &incident, out);
        out.push(BrainOutput::Incident(Box::new(incident.clone())));
        self.incidents.insert(incident.id.clone(), incident);
        while self.incidents.len() > self.incident_log {
            let Some(oldest) =
                self.incidents.iter().find(|(_, i)| !i.status.is_active()).map(|(id, _)| id.clone())
            else {
                break;
            };
            self.incidents.remove(&oldest);
        }
    }

    fn plan(&mut self, incident: &Incident, rule: &ChainRule) -> Vec<ActionRequest> {
        let mut out = Vec::new();
        for step in &rule.response {
            let kinds = match step.action {
                ResponseAction::BlockInternet => vec![ActionKind::BlockInternet],
                ResponseAction::Quarantine => vec![ActionKind::Quarantine],
                ResponseAction::LockDoors => vec![ActionKind::LockDoors],
                ResponseAction::SoundSiren => vec![ActionKind::SoundSiren],
                ResponseAction::CaptureClip => vec![ActionKind::CaptureClip],
                ResponseAction::Notify => vec![ActionKind::Notify],
                ResponseAction::IsolateUnknown => vec![ActionKind::IsolateUnknown],
                ResponseAction::DnsSinkhole => {
                    let domains: BTreeSet<&String> =
                        incident.evidence.iter().filter_map(|e| e.indicator.as_ref()).collect();
                    domains
                        .into_iter()
                        .take(5)
                        .map(|d| ActionKind::DnsSinkhole { domain: d.clone() })
                        .collect()
                }
            };
            for kind in kinds {
                let target = incident.subject().filter(|_| kind.needs_target()).cloned();
                if kind.needs_target() && target.is_none() {
                    continue;
                }
                let (reason, id) = (incident.title.clone(), Some(incident.id.clone()));
                out.push(self.request(kind, target, step.ttl_s, step.auto, "kale", reason, id));
            }
        }
        out
    }

    /// Builds a uniquely numbered request. Used for rule responses and for operator commands.
    #[allow(clippy::too_many_arguments)]
    pub fn request(
        &mut self,
        kind: ActionKind,
        target: Option<DeviceId>,
        ttl_s: Option<u32>,
        auto: bool,
        by: &str,
        reason: LocalizedText,
        incident: Option<IncidentId>,
    ) -> ActionRequest {
        let id = ActionId::new(format!("act-{:06}", self.next_action));
        self.next_action += 1;
        ActionRequest { id, at: self.now, kind, target, incident, ttl_s, auto, by: by.to_owned(), reason }
    }

    /// Seals what the enforcement layer actually did and attaches it to the incident.
    pub fn record_action(&mut self, record: ActionRecord) -> Vec<BrainOutput> {
        self.now = self.now.max(record.at);
        let mut out = Vec::new();
        self.seal(RecordKind::Action, record.at, &record, &mut out);
        let Some(mut incident) =
            record.request.incident.as_ref().and_then(|id| self.incidents.get(id)).cloned()
        else {
            return out;
        };
        incident.updated_at = incident.updated_at.max(record.at);
        incident.record_action(record);
        incident.status = match (incident.status, incident.is_contained_by_action()) {
            (IncidentStatus::Open, true) => IncidentStatus::Contained,
            // The block was lifted while the chain is still live.
            (IncidentStatus::Contained, false) => IncidentStatus::Open,
            (status, _) => status,
        };
        self.store(incident, &mut out);
        out
    }

    fn admin(
        &mut self,
        at: Timestamp,
        by: &str,
        action: &str,
        subject: &str,
        detail: serde_json::Value,
        out: &mut Vec<BrainOutput>,
    ) {
        self.now = self.now.max(at);
        let payload = json!({ "action": action, "by": by, "subject": subject, "detail": detail });
        self.seal(RecordKind::Admin, at, &payload, out);
    }

    /// Seals an operator action that does not change brain state by itself.
    pub fn log_admin(
        &mut self,
        at: Timestamp,
        by: &str,
        action: &str,
        subject: &str,
        detail: serde_json::Value,
    ) -> Vec<BrainOutput> {
        let mut out = Vec::new();
        self.admin(at, by, action, subject, detail, &mut out);
        out
    }

    pub fn set_mode(&mut self, to: HomeMode, by: &str, at: Timestamp) -> Vec<BrainOutput> {
        if to == self.ctx.mode {
            return Vec::new();
        }
        self.ingest(EventDraft::new(
            at,
            "kale:admin",
            EventKind::ModeChanged { from: self.ctx.mode, to, by: by.into() },
        ))
    }

    pub fn set_shield(&mut self, policy: ShieldPolicy, by: &str, at: Timestamp) -> Vec<BrainOutput> {
        let mut out = Vec::new();
        self.ctx.shield = policy;
        self.admin(at, by, "set_shield", "privacy_shield", json!(policy), &mut out);
        self.track_shield(at, &mut out);
        out.push(BrainOutput::ContextChanged);
        out
    }

    pub fn set_maintenance(&mut self, until: Option<Timestamp>, by: &str, at: Timestamp) -> Vec<BrainOutput> {
        let mut out = Vec::new();
        self.ctx.maintenance_until = until;
        self.admin(at, by, "set_maintenance", "site", json!(until), &mut out);
        out.push(BrainOutput::ContextChanged);
        out
    }

    pub fn set_trust(
        &mut self,
        device: &DeviceId,
        trust: TrustLevel,
        by: &str,
        at: Timestamp,
    ) -> Option<Vec<BrainOutput>> {
        let mut out = Vec::new();
        self.registry.set_trust(device, trust).then_some(())?;
        self.admin(at, by, "set_trust", device.as_str(), json!(trust), &mut out);
        out.push(BrainOutput::ContextChanged);
        Some(out)
    }

    /// Closes an incident. `false_alarm` also teaches the chain to demand stronger proof here.
    pub fn close(
        &mut self,
        id: &IncidentId,
        false_alarm: bool,
        by: &str,
        at: Timestamp,
    ) -> Option<Vec<BrainOutput>> {
        let mut incident = self.incidents.get(id).filter(|i| i.status.is_active()).cloned()?;
        let mut out = Vec::new();
        self.admin(
            at,
            by,
            if false_alarm { "dismiss_incident" } else { "resolve_incident" },
            id.as_str(),
            json!(null),
            &mut out,
        );
        if false_alarm {
            self.chains.dismiss(&incident.rule, &incident.scope, at);
        } else {
            self.chains.reset(&incident.rule, &incident.scope);
        }
        self.active.remove(&(incident.rule.clone(), incident.scope.clone()));
        incident.status = if false_alarm { IncidentStatus::Dismissed } else { IncidentStatus::Resolved };
        incident.updated_at = at;
        incident.closed_at = Some(at);
        self.store(incident, &mut out);
        Some(out)
    }

    pub fn export_bundle(&mut self, id: &IncidentId) -> Option<Result<EvidenceBundle, LedgerError>> {
        let incident = self.incidents.get(id)?.clone();
        let now = self.clock.now();
        Some(self.ledger.export_bundle(&incident, now))
    }

    pub fn export_state(&self) -> BrainState {
        BrainState {
            next_event: self.next_event,
            next_incident: self.next_incident,
            next_action: self.next_action,
            mode: self.ctx.mode,
            shield: self.ctx.shield,
            auto_mode: self.ctx.auto_mode,
            residents_home: self.ctx.residents_home.iter().cloned().collect(),
            presence_known: self.ctx.presence_known,
            maintenance_until: self.ctx.maintenance_until,
            feedback: self.chains.feedback(),
            devices: self.registry.iter().cloned().collect(),
            configured_trust: self.configured_trust.clone(),
            incidents: self.incidents.values().cloned().collect(),
        }
    }

    /// Restores state after a restart. Configured devices keep their configuration; devices
    /// discovered on the network come back from the snapshot. On trust, whoever decided last wins:
    /// the operator in the panel, unless the file has changed since.
    pub fn restore_state(&mut self, state: BrainState) {
        self.next_event = state.next_event.max(self.next_event);
        self.next_incident = state.next_incident.max(self.next_incident);
        self.next_action = state.next_action.max(self.next_action);
        self.ctx.mode = state.mode;
        self.ctx.shield = state.shield;
        self.ctx.auto_mode = state.auto_mode;
        self.ctx.presence_known = state.presence_known || !state.residents_home.is_empty();
        self.ctx.residents_home = state.residents_home.into_iter().collect();
        self.ctx.maintenance_until = state.maintenance_until;
        for mut device in state.devices {
            match self.registry.get(&device.id) {
                Some(known) if known.id == device.id => {
                    if state.configured_trust.get(&device.id) == Some(&known.trust) {
                        self.registry.set_trust(&device.id, device.trust);
                    }
                }
                // A stranger that has a name in the configuration now. One device, not two.
                Some(_) => {}
                None => {
                    device.ip = device.ip.filter(|ip| self.registry.by_ip(*ip).is_none());
                    self.registry.upsert(device);
                }
            }
        }
        let feedback = state.feedback.into_iter().map(|(rule, scope, db)| {
            let scope = match scope {
                ScopeKey::Device(id) => ScopeKey::Device(self.registry.get(&id).map_or(id, |d| d.id.clone())),
                ScopeKey::Site => ScopeKey::Site,
            };
            (rule, scope, db)
        });
        self.chains.restore_feedback(feedback);
        for incident in state.incidents {
            self.incidents.insert(incident.id.clone(), incident);
        }
        self.shield_was_active = self.ctx.shield_active();
    }

    /// Loads recent events from the ledger so the timeline is not empty after a restart.
    pub fn replay_recent_events(&mut self, limit: usize) -> Result<usize, LedgerError> {
        let from = self.ledger.len().saturating_sub(limit as u64);
        for entry in self.ledger.read(from, limit)? {
            if entry.kind != RecordKind::Event {
                continue;
            }
            if let Ok(mut event) = serde_json::from_str::<Event>(&entry.payload) {
                event.ledger_seq = Some(entry.seq);
                self.next_event = self.next_event.max(event.id + 1);
                self.now = self.now.max(event.ts);
                self.events.push_back(Arc::new(event));
            }
        }
        Ok(self.events.len())
    }

    pub fn now(&self) -> Timestamp {
        self.now
    }
    pub fn context(&self) -> &ContextState {
        &self.ctx
    }
    pub fn registry(&self) -> &DeviceRegistry {
        &self.registry
    }
    pub fn registry_mut(&mut self) -> &mut DeviceRegistry {
        &mut self.registry
    }
    pub fn ledger(&self) -> &Ledger {
        &self.ledger
    }
    pub fn ledger_mut(&mut self) -> &mut Ledger {
        &mut self.ledger
    }
    pub fn events(&self) -> impl DoubleEndedIterator<Item = &Arc<Event>> {
        self.events.iter()
    }
    pub fn incidents(&self) -> impl DoubleEndedIterator<Item = &Incident> {
        self.incidents.values()
    }
    pub fn incident(&self, id: &IncidentId) -> Option<&Incident> {
        self.incidents.get(id)
    }
    pub fn rules(&self) -> impl Iterator<Item = &Arc<ChainRule>> {
        self.chains.rules()
    }
    pub fn progress(&self) -> Vec<ChainProgress> {
        self.chains.progress(Env { ctx: &self.ctx, registry: &self.registry })
    }
    /// Highest severity among incidents that still need attention.
    pub fn threat_level(&self) -> Severity {
        self.incidents
            .values()
            .filter(|i| i.status == IncidentStatus::Open)
            .map(|i| i.severity)
            .max()
            .unwrap_or_default()
    }
}

fn covers(outer: &ScopeKey, inner: &ScopeKey) -> bool {
    matches!(outer, ScopeKey::Site) || outer == inner
}
