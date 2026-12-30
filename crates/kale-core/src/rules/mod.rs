//! Declarative kill-chain rules.
//!
//! A rule is a hypothesis with a prior. Evidence and circumstances add or subtract log-odds in
//! decibans (10·log10 of the odds ratio), so the explanation shown to the user is the arithmetic
//! itself. Rules are data: the built-in set is TOML, and operators can add their own files.

mod engine;

pub use engine::{ChainEngine, ChainProgress, Detection, Env, Verdict};

use crate::{
    context::HomeMode,
    device::{DeviceClass, TrustLevel},
    event::{EventTag, Severity},
    ids::DeviceId,
    text::LocalizedText,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const BUILTIN: &str = include_str!("../../rules/builtin.toml");

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    /// Evidence from the whole property feeds one chain.
    Site,
    /// Each device has its own chain.
    Device,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "type", content = "id", rename_all = "snake_case")]
pub enum ScopeKey {
    Site,
    Device(DeviceId),
}

/// Constraints on the JSON fields of an event.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct FieldFilter {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub eq: BTreeMap<String, Value>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub any: BTreeMap<String, Vec<Value>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub min: BTreeMap<String, f64>,
}

impl FieldFilter {
    pub fn accepts(&self, fields: &Value) -> bool {
        self.eq.iter().all(|(k, v)| fields.get(k) == Some(v))
            && self.any.iter().all(|(k, options)| fields.get(k).is_some_and(|v| options.contains(v)))
            && self
                .min
                .iter()
                .all(|(k, min)| fields.get(k).and_then(Value::as_f64).is_some_and(|v| v >= *min))
    }

    fn fields(&self) -> impl Iterator<Item = &String> {
        self.eq.keys().chain(self.any.keys()).chain(self.min.keys())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Clause {
    pub event: EventTag,
    pub db: f64,
    /// How many different devices must report this before the clause counts.
    #[serde(default = "one")]
    pub min_distinct: u32,
    /// Added for every further device beyond `min_distinct`.
    #[serde(default)]
    pub extra_db: f64,
    /// Multiply `db` by this event field (0..=1), for example a classifier confidence.
    #[serde(default)]
    pub scale_by: Option<String>,
    #[serde(default)]
    pub perimeter: Option<bool>,
    #[serde(default)]
    pub indoor: Option<bool>,
    #[serde(default)]
    pub class: Vec<DeviceClass>,
    #[serde(flatten)]
    pub filter: FieldFilter,
}

fn one() -> u32 {
    1
}
fn yes() -> bool {
    true
}
fn default_cap() -> f64 {
    40.0
}
fn default_fire() -> f64 {
    10.0
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stage {
    pub id: String,
    pub label: LocalizedText,
    #[serde(default = "yes")]
    pub required: bool,
    /// Correlated evidence of one kind must not be counted without limit.
    #[serde(default = "default_cap")]
    pub cap_db: f64,
    pub clause: Vec<Clause>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Condition {
    Mode {
        any: Vec<HomeMode>,
    },
    Night,
    Occupied,
    ShieldActive,
    Maintenance,
    /// The subject is a fixed-function device.
    Iot,
    /// The subject can see or hear people.
    Sensing,
    Class {
        any: Vec<DeviceClass>,
    },
    Trust {
        any: Vec<TrustLevel>,
    },
    Recent {
        event: EventTag,
        within_s: u32,
        #[serde(default)]
        same_device: bool,
        #[serde(flatten)]
        filter: FieldFilter,
    },
    Not {
        of: Box<Condition>,
    },
    All {
        of: Vec<Condition>,
    },
    Any {
        of: Vec<Condition>,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextFactor {
    pub label: LocalizedText,
    pub db: f64,
    pub when: Condition,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseAction {
    BlockInternet,
    Quarantine,
    LockDoors,
    SoundSiren,
    CaptureClip,
    Notify,
    /// Sinkhole the domains named by the evidence.
    DnsSinkhole,
    IsolateUnknown,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseStep {
    pub action: ResponseAction,
    #[serde(default)]
    pub auto: bool,
    #[serde(default)]
    pub ttl_s: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainRule {
    pub id: String,
    pub title: LocalizedText,
    pub why: LocalizedText,
    pub severity: Severity,
    pub scope: Scope,
    pub window_s: u32,
    pub prior_db: f64,
    #[serde(default = "default_fire")]
    pub fire_db: f64,
    /// Wait this long for exculpatory evidence before raising the incident.
    #[serde(default)]
    pub settle_ms: u32,
    /// MITRE ATT&CK technique identifiers.
    #[serde(default)]
    pub attack: Vec<String>,
    /// Lifts the Privacy Shield while an incident of this kind is active. Meant for people breaking
    /// in, not for network incidents.
    #[serde(default)]
    pub break_glass: bool,
    #[serde(default)]
    pub supersedes: Vec<String>,
    #[serde(default)]
    pub gate: Vec<Condition>,
    pub stage: Vec<Stage>,
    #[serde(default)]
    pub context: Vec<ContextFactor>,
    #[serde(default)]
    pub response: Vec<ResponseStep>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleFile {
    #[serde(default)]
    rule: Vec<ChainRule>,
}

#[derive(Debug, thiserror::Error)]
pub enum RuleError {
    #[error("rule file is not valid TOML: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("rule {rule}: {problem}")]
    Invalid { rule: String, problem: String },
}

#[derive(Clone, Debug, Default)]
pub struct RuleSet {
    rules: Vec<ChainRule>,
}

impl RuleSet {
    /// The rules shipped with KALE.
    pub fn builtin() -> Result<Self, RuleError> {
        Self::parse(BUILTIN)
    }

    pub fn parse(text: &str) -> Result<Self, RuleError> {
        let file: RuleFile = toml::from_str(text)?;
        let set = Self { rules: file.rule };
        set.validate()?;
        Ok(set)
    }

    /// Adds operator rules. A rule with an existing id replaces the shipped one.
    pub fn extend(&mut self, other: RuleSet) -> Result<(), RuleError> {
        for rule in other.rules {
            match self.rules.iter_mut().find(|r| r.id == rule.id) {
                Some(slot) => *slot = rule,
                None => self.rules.push(rule),
            }
        }
        self.validate()
    }

    pub fn iter(&self) -> impl Iterator<Item = &ChainRule> {
        self.rules.iter()
    }

    fn validate(&self) -> Result<(), RuleError> {
        let mut ids = BTreeSet::new();
        for rule in &self.rules {
            let fail = |problem: &str| {
                Err(RuleError::Invalid { rule: rule.id.clone(), problem: problem.to_owned() })
            };
            if !ids.insert(rule.id.as_str()) {
                return fail("duplicate id");
            }
            if !rule.stage.iter().any(|s| s.required) {
                return fail("at least one stage must be required");
            }
            if rule.window_s == 0 {
                return fail("window_s must be positive");
            }
            if ![rule.prior_db, rule.fire_db].iter().all(|v| v.is_finite()) {
                return fail("prior_db and fire_db must be finite");
            }
            for stage in &rule.stage {
                if stage.clause.is_empty() {
                    return fail("a stage needs at least one clause");
                }
                if stage.clause.iter().any(|c| c.min_distinct == 0 || !c.db.is_finite()) {
                    return fail("clauses need min_distinct >= 1 and a finite db");
                }
                if stage.clause.iter().flat_map(|c| c.filter.fields()).any(String::is_empty) {
                    return fail("filter field names must not be empty");
                }
            }
            if let Some(missing) = rule.supersedes.iter().find(|id| !self.rules.iter().any(|r| &r.id == *id))
            {
                return fail(&format!("supersedes unknown rule {missing}"));
            }
        }
        Ok(())
    }
}
