use super::{ChainRule, Clause, Condition, RuleSet, Scope, ScopeKey, Stage};
use crate::{
    context::ContextState,
    device::DeviceRegistry,
    event::{Event, EventTag},
    ids::DeviceId,
    incident::{ContextNote, Evidence, StageStatus, probability},
    text::LocalizedText,
    time::Timestamp,
};
use serde::Serialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, VecDeque, btree_map::Entry},
    sync::Arc,
    time::Duration,
};

/// Events kept for "did X happen recently" questions.
const HISTORY_LIMIT: usize = 20_000;
/// Repeated false alarms on the same scope lower that chain's prior, but never by more than this.
const MAX_FEEDBACK_DB: f64 = 18.0;
const FEEDBACK_STEP_DB: f64 = 6.0;

/// Read-only view of the household used while evaluating rules.
#[derive(Clone, Copy)]
pub struct Env<'a> {
    pub ctx: &'a ContextState,
    pub registry: &'a DeviceRegistry,
}

struct Observed {
    event: Arc<Event>,
    fields: Value,
}

type CellKey = (usize, usize, Option<DeviceId>);

/// One line of evidence: all matching events of one clause from one device.
struct Cell {
    event: Arc<Event>,
    db: f64,
    count: u32,
    last_ts: Timestamp,
}

#[derive(Default)]
struct ChainState {
    cells: BTreeMap<CellKey, Cell>,
    /// Set while the score is above threshold but the settle time has not elapsed.
    armed_at: Option<Timestamp>,
    fired: bool,
    muted_until: Option<Timestamp>,
}

/// A chain whose required stages are complete and whose posterior passed the threshold.
#[derive(Clone, Debug)]
pub struct Detection {
    pub rule: Arc<ChainRule>,
    pub scope: ScopeKey,
    pub at: Timestamp,
    pub prior_db: f64,
    pub score_db: f64,
    pub confidence: f64,
    pub stages: Vec<StageStatus>,
    pub evidence: Vec<Evidence>,
    pub context: Vec<ContextNote>,
}

#[derive(Clone, Debug)]
pub enum Verdict {
    Opened(Detection),
    Updated(Detection),
    /// No supporting evidence remains inside the window of a chain that had fired.
    Quiet {
        rule: String,
        scope: ScopeKey,
    },
}

/// How far an unfinished chain has come. Shown as "watching", never as an alarm.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ChainProgress {
    pub rule: String,
    pub title: LocalizedText,
    pub scope: ScopeKey,
    pub score_db: f64,
    pub fire_db: f64,
    pub fired: bool,
    pub stages: Vec<StageStatus>,
}

pub struct ChainEngine {
    rules: Vec<Arc<ChainRule>>,
    states: BTreeMap<(usize, ScopeKey), ChainState>,
    history: VecDeque<Observed>,
    watermark: Timestamp,
    history_span: Duration,
    feedback: BTreeMap<(String, ScopeKey), f64>,
}

impl ChainEngine {
    pub fn new(rules: RuleSet) -> Self {
        let longest = rules.rules.iter().map(|r| r.window_s).max().unwrap_or(900).max(3600);
        Self {
            rules: rules.rules.into_iter().map(Arc::new).collect(),
            states: BTreeMap::new(),
            history: VecDeque::new(),
            watermark: Timestamp::default(),
            history_span: Duration::from_secs(u64::from(longest)),
            feedback: BTreeMap::new(),
        }
    }

    pub fn rules(&self) -> impl Iterator<Item = &Arc<ChainRule>> {
        self.rules.iter()
    }

    /// Feeds one accepted event. Events may arrive out of order: windows are measured in event
    /// time against the newest timestamp seen.
    pub fn observe(&mut self, event: &Arc<Event>, env: Env<'_>) -> Vec<Verdict> {
        self.watermark = self.watermark.max(event.ts);
        let fields = serde_json::to_value(&event.kind).unwrap_or(Value::Null);
        // Chains that received evidence, and whether that evidence was of a kind not seen before.
        let mut touched: BTreeMap<(usize, ScopeKey), bool> = BTreeMap::new();

        for (rule_idx, rule) in self.rules.iter().enumerate() {
            let scope = match (rule.scope, &event.device) {
                (Scope::Site, _) => ScopeKey::Site,
                (Scope::Device, Some(device)) => ScopeKey::Device(device.clone()),
                (Scope::Device, None) => continue,
            };
            for (stage_idx, stage) in rule.stage.iter().enumerate() {
                for (clause_idx, clause) in stage.clause.iter().enumerate() {
                    if !clause_matches(clause, event, &fields, env.registry) {
                        continue;
                    }
                    let db = scaled_db(clause, &fields);
                    let key = (rule_idx, scope.clone());
                    let state = self.states.entry(key.clone()).or_default();
                    let novel = state.add((stage_idx, clause_idx, event.device.clone()), event, db);
                    *touched.entry(key).or_default() |= novel;
                }
            }
        }

        self.history.push_back(Observed { event: event.clone(), fields });
        self.trim_history();

        // Presence, locks and mode changes can complete or defuse chains they are not part of.
        let context_event = matches!(
            event.kind.tag(),
            EventTag::Presence | EventTag::Lock | EventTag::ModeChanged | EventTag::PrivacyShield
        );
        let keys: Vec<_> = if context_event {
            self.states.keys().cloned().collect()
        } else {
            touched.keys().cloned().collect()
        };
        keys.into_iter()
            .filter_map(|key| {
                let novel = touched.get(&key).copied().unwrap_or(false);
                self.evaluate(&key, env, novel)
            })
            .collect()
    }

    /// Advances time: settles armed chains and expires evidence.
    pub fn tick(&mut self, now: Timestamp, env: Env<'_>) -> Vec<Verdict> {
        self.watermark = self.watermark.max(now);
        self.trim_history();
        let keys: Vec<_> = self.states.keys().cloned().collect();
        keys.into_iter().filter_map(|key| self.evaluate(&key, env, false)).collect()
    }

    fn evaluate(&mut self, key: &(usize, ScopeKey), env: Env<'_>, novel: bool) -> Option<Verdict> {
        let rule = self.rules.get(key.0)?.clone();
        let now = self.watermark;
        let horizon = now.minus(Duration::from_secs(u64::from(rule.window_s)));
        let state = self.states.get_mut(key)?;
        state.cells.retain(|_, cell| cell.last_ts >= horizon);
        let muted = state.muted_until.is_some_and(|until| until > now);
        if state.cells.is_empty() {
            let was_fired = state.fired;
            if !muted {
                self.states.remove(key);
            }
            return was_fired.then(|| Verdict::Quiet { rule: rule.id.clone(), scope: key.1.clone() });
        }
        if muted {
            return None;
        }
        if state.fired {
            // Already an incident: only new kinds of evidence are worth an update.
            return novel.then(|| self.score(&rule, &key.1, env)).flatten().map(|(d, _)| Verdict::Updated(d));
        }
        let (detection, complete) = self.score(&rule, &key.1, env)?;
        let state = self.states.get_mut(key)?;
        if !complete || detection.score_db < rule.fire_db {
            state.armed_at = None;
            return None;
        }
        let armed_at = *state.armed_at.get_or_insert(now);
        if now.since(armed_at) < Duration::from_millis(u64::from(rule.settle_ms)) {
            return None;
        }
        state.fired = true;
        Some(Verdict::Opened(detection))
    }

    /// Computes the posterior of a chain. The boolean says whether gates hold and every required
    /// stage is satisfied.
    fn score(&self, rule: &Arc<ChainRule>, scope: &ScopeKey, env: Env<'_>) -> Option<(Detection, bool)> {
        let rule_idx = self.rules.iter().position(|r| r.id == rule.id)?;
        let state = self.states.get(&(rule_idx, scope.clone()))?;
        let mut stages = Vec::with_capacity(rule.stage.len());
        let mut evidence = Vec::new();
        let mut total = rule.prior_db - self.feedback.get(&(rule.id.clone(), scope.clone())).unwrap_or(&0.0);
        let prior = total;
        let mut complete = true;

        for (stage_idx, stage) in rule.stage.iter().enumerate() {
            let (raw_db, mut lines) = stage_evidence(stage_idx, stage, state);
            let db = raw_db.min(stage.cap_db);
            let shrink = if raw_db > stage.cap_db { stage.cap_db / raw_db } else { 1.0 };
            lines.iter_mut().for_each(|line| line.db *= shrink);
            let satisfied = !lines.is_empty();
            complete &= satisfied || !stage.required;
            total += db;
            evidence.append(&mut lines);
            stages.push(StageStatus {
                id: stage.id.clone(),
                label: stage.label.clone(),
                required: stage.required,
                satisfied,
                db,
            });
        }
        evidence.sort_by_key(|e| (e.ts, e.event_id));

        let context: Vec<ContextNote> = rule
            .context
            .iter()
            .filter(|factor| self.holds(&factor.when, scope, env))
            .map(|factor| ContextNote { label: factor.label.clone(), db: factor.db })
            .collect();
        total += context.iter().map(|c| c.db).sum::<f64>();
        complete &= rule.gate.iter().all(|gate| self.holds(gate, scope, env));

        let detection = Detection {
            rule: rule.clone(),
            scope: scope.clone(),
            at: self.watermark,
            prior_db: prior,
            score_db: total,
            confidence: probability(total),
            stages,
            evidence,
            context,
        };
        Some((detection, complete))
    }

    fn holds(&self, condition: &Condition, scope: &ScopeKey, env: Env<'_>) -> bool {
        let subject = match scope {
            ScopeKey::Device(id) => env.registry.get(id),
            ScopeKey::Site => None,
        };
        let now = self.watermark;
        match condition {
            Condition::Mode { any } => any.contains(&env.ctx.mode),
            Condition::Night => env.ctx.is_night(now),
            Condition::Occupied => env.ctx.occupied(),
            Condition::ShieldActive => env.ctx.shield_active(),
            Condition::Maintenance => env.ctx.in_maintenance(now),
            Condition::Iot => subject.is_some_and(|d| d.class.is_iot()),
            Condition::Sensing => subject.is_some_and(|d| d.class.is_sensing()),
            Condition::Class { any } => subject.is_some_and(|d| any.contains(&d.class)),
            Condition::Trust { any } => subject.is_some_and(|d| any.contains(&d.trust)),
            Condition::Recent { event, within_s, same_device, filter } => {
                let horizon = now.plus_secs(-i64::from(*within_s));
                self.history.iter().rev().any(|seen| {
                    seen.event.ts >= horizon
                        && seen.event.kind.tag() == *event
                        && (!same_device || seen.event.device.as_ref() == subject.map(|d| &d.id))
                        && filter.accepts(&seen.fields)
                })
            }
            Condition::Not { of } => !self.holds(of, scope, env),
            Condition::All { of } => of.iter().all(|c| self.holds(c, scope, env)),
            Condition::Any { of } => of.iter().any(|c| self.holds(c, scope, env)),
        }
    }

    /// Chains that have some evidence, strongest first.
    pub fn progress(&self, env: Env<'_>) -> Vec<ChainProgress> {
        let mut out: Vec<_> = self
            .states
            .iter()
            .filter(|(_, state)| !state.cells.is_empty())
            .filter_map(|((rule_idx, scope), state)| {
                let rule = self.rules.get(*rule_idx)?;
                let (detection, _) = self.score(rule, scope, env)?;
                Some(ChainProgress {
                    rule: rule.id.clone(),
                    title: rule.title.clone(),
                    scope: scope.clone(),
                    score_db: detection.score_db,
                    fire_db: rule.fire_db,
                    fired: state.fired,
                    stages: detection.stages,
                })
            })
            .collect();
        out.sort_by(|a, b| b.score_db.total_cmp(&a.score_db));
        out
    }

    /// An administrator said this chain was a false alarm: forget its evidence, stay silent for a
    /// while and demand stronger proof next time.
    pub fn dismiss(&mut self, rule: &str, scope: &ScopeKey, now: Timestamp) {
        let Some(idx) = self.rules.iter().position(|r| r.id == rule) else { return };
        let state = self.states.entry((idx, scope.clone())).or_default();
        *state = ChainState { muted_until: Some(now.plus_secs(600)), ..ChainState::default() };
        let penalty = self.feedback.entry((rule.to_owned(), scope.clone())).or_default();
        *penalty = (*penalty + FEEDBACK_STEP_DB).min(MAX_FEEDBACK_DB);
    }

    /// Clears evidence after an incident was resolved so that only new activity can reopen it.
    pub fn reset(&mut self, rule: &str, scope: &ScopeKey) {
        if let Some(idx) = self.rules.iter().position(|r| r.id == rule) {
            self.states.remove(&(idx, scope.clone()));
        }
    }

    pub fn feedback(&self) -> Vec<(String, ScopeKey, f64)> {
        self.feedback.iter().map(|((rule, scope), db)| (rule.clone(), scope.clone(), *db)).collect()
    }

    pub fn restore_feedback(&mut self, items: impl IntoIterator<Item = (String, ScopeKey, f64)>) {
        self.feedback = items
            .into_iter()
            .map(|(rule, scope, db)| ((rule, scope), db.clamp(0.0, MAX_FEEDBACK_DB)))
            .collect();
    }

    fn trim_history(&mut self) {
        let horizon = self.watermark.minus(self.history_span);
        while self.history.len() > HISTORY_LIMIT || self.history.front().is_some_and(|o| o.event.ts < horizon)
        {
            self.history.pop_front();
        }
    }
}

impl ChainState {
    /// Returns true when this is the first evidence of its kind from this device.
    fn add(&mut self, key: CellKey, event: &Arc<Event>, db: f64) -> bool {
        match self.cells.entry(key) {
            Entry::Vacant(slot) => {
                slot.insert(Cell { event: event.clone(), db, count: 1, last_ts: event.ts });
                true
            }
            Entry::Occupied(mut slot) => {
                let cell = slot.get_mut();
                cell.count += 1;
                cell.last_ts = cell.last_ts.max(event.ts);
                if db > cell.db || (db == cell.db && event.ts < cell.event.ts) {
                    cell.db = db;
                    cell.event = event.clone();
                }
                false
            }
        }
    }
}

fn clause_matches(clause: &Clause, event: &Event, fields: &Value, registry: &DeviceRegistry) -> bool {
    if event.kind.tag() != clause.event || !clause.filter.accepts(fields) {
        return false;
    }
    if clause.perimeter.is_none() && clause.indoor.is_none() && clause.class.is_empty() {
        return true;
    }
    let Some(device) = event.device.as_ref().and_then(|id| registry.get(id)) else { return false };
    clause.perimeter.is_none_or(|p| device.perimeter == p)
        && clause.indoor.is_none_or(|i| registry.is_indoor(device) == i)
        && (clause.class.is_empty() || clause.class.contains(&device.class))
}

fn scaled_db(clause: &Clause, fields: &Value) -> f64 {
    let factor = clause
        .scale_by
        .as_ref()
        .and_then(|field| fields.get(field))
        .and_then(Value::as_f64)
        .map_or(1.0, |v| v.clamp(0.0, 1.0));
    clause.db * factor
}

/// Evidence lines of one stage. A clause contributes only once enough distinct devices agree; the
/// base weight is split across the devices that were needed, extra devices add `extra_db` each.
fn stage_evidence(stage_idx: usize, stage: &Stage, state: &ChainState) -> (f64, Vec<Evidence>) {
    let mut total = 0.0;
    let mut lines = Vec::new();
    for (clause_idx, clause) in stage.clause.iter().enumerate() {
        let mut cells: Vec<&Cell> = state
            .cells
            .iter()
            .filter(|((s, c, _), _)| *s == stage_idx && *c == clause_idx)
            .map(|(_, cell)| cell)
            .collect();
        let needed = clause.min_distinct as usize;
        if cells.len() < needed {
            continue;
        }
        cells.sort_by_key(|cell| (cell.event.ts, cell.event.id));
        for (i, cell) in cells.into_iter().enumerate() {
            let db = if i < needed { cell.db / needed as f64 } else { clause.extra_db };
            total += db;
            lines.push(Evidence {
                event_id: cell.event.id,
                ledger_seq: cell.event.ledger_seq,
                ts: cell.event.ts,
                domain: cell.event.domain,
                stage: stage.id.clone(),
                device: cell.event.device.clone(),
                zone: cell.event.zone.clone(),
                db,
                count: cell.count,
                summary: cell.event.summary.clone(),
                indicator: cell.event.kind.indicator(),
                counterpart: cell.event.kind.counterpart(),
            });
        }
    }
    (total, lines)
}
