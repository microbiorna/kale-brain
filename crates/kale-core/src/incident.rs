//! An incident is a completed chain: the evidence, the arithmetic and everything done about it.

use crate::{
    action::{ActionRecord, ActionStatus},
    event::{Domain, Severity},
    ids::{DeviceId, IncidentId, ZoneId},
    rules::ScopeKey,
    text::LocalizedText,
    time::{LocalClock, Timestamp},
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentStatus {
    Open,
    Contained,
    Resolved,
    /// Marked as a false alarm by an administrator.
    Dismissed,
    /// Absorbed by a more complete chain.
    Merged,
}

impl IncidentStatus {
    pub fn is_active(self) -> bool {
        matches!(self, Self::Open | Self::Contained)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Evidence {
    pub event_id: u64,
    #[serde(default)]
    pub ledger_seq: Option<u64>,
    pub ts: Timestamp,
    pub domain: Domain,
    pub stage: String,
    #[serde(default)]
    pub device: Option<DeviceId>,
    #[serde(default)]
    pub zone: Option<ZoneId>,
    /// Contribution to the posterior, in decibans.
    pub db: f64,
    /// How many matching events this line stands for.
    pub count: u32,
    pub summary: LocalizedText,
    /// A domain that can be sinkholed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub indicator: Option<String>,
    /// Who was on the other end: a server's name or address, or a neighbour's address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counterpart: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StageStatus {
    pub id: String,
    pub label: LocalizedText,
    pub required: bool,
    pub satisfied: bool,
    pub db: f64,
}

/// Circumstances that made the chain more or less likely.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ContextNote {
    pub label: LocalizedText,
    pub db: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Incident {
    pub id: IncidentId,
    pub rule: String,
    pub title: LocalizedText,
    pub why: LocalizedText,
    pub severity: Severity,
    pub status: IncidentStatus,
    pub scope: ScopeKey,
    pub opened_at: Timestamp,
    pub updated_at: Timestamp,
    #[serde(default)]
    pub closed_at: Option<Timestamp>,
    pub prior_db: f64,
    pub score_db: f64,
    pub confidence: f64,
    pub stages: Vec<StageStatus>,
    pub evidence: Vec<Evidence>,
    pub context: Vec<ContextNote>,
    pub attack: Vec<String>,
    #[serde(default)]
    pub actions: Vec<ActionRecord>,
    /// While this incident is active, cameras may show and record people.
    #[serde(default)]
    pub break_glass: bool,
    #[serde(default)]
    pub merged_into: Option<IncidentId>,
    #[serde(default)]
    pub absorbed: Vec<IncidentId>,
}

impl Incident {
    pub fn subject(&self) -> Option<&DeviceId> {
        match &self.scope {
            ScopeKey::Device(id) => Some(id),
            ScopeKey::Site => None,
        }
    }

    /// Replaces the record of the same action or appends it.
    pub fn record_action(&mut self, record: ActionRecord) {
        match self.actions.iter_mut().find(|a| a.request.id == record.request.id) {
            Some(existing) => *existing = record,
            None => self.actions.push(record),
        }
    }

    pub fn is_contained_by_action(&self) -> bool {
        self.actions
            .iter()
            .any(|a| a.request.kind.contains_threat() && matches!(a.status, ActionStatus::Applied { .. }))
    }

    /// Short plain-text account used by local notifications.
    pub fn narrative(
        &self,
        clock: &LocalClock,
        name_of: impl Fn(&DeviceId) -> Option<LocalizedText>,
    ) -> LocalizedText {
        let mut out = self.title.clone();
        for item in self.evidence.iter().take(6) {
            let name = item.device.as_ref().and_then(&name_of).unwrap_or_default();
            let time = clock.hms(item.ts);
            let sep = if name.tr.is_empty() { "" } else { ": " };
            out.tr.push_str(&format!("\n{time} · {}{sep}{}", name.tr, item.summary.tr));
            out.en.push_str(&format!("\n{time} · {}{sep}{}", name.en, item.summary.en));
        }
        for action in &self.actions {
            // Whoever reads this at night must not believe that something was done.
            let (tr, en) = match action.status {
                ActionStatus::Applied { .. } => ("", ""),
                ActionStatus::Rehearsed { .. } => ("Deneme, uygulanmadı: ", "Rehearsal, not carried out: "),
                _ => continue,
            };
            let label = action.request.kind.label();
            out.tr.push_str(&format!("\n→ {tr}{}", label.tr));
            out.en.push_str(&format!("\n→ {en}{}", label.en));
        }
        out
    }
}

/// Converts decibans (10·log10 odds) to a probability.
pub fn probability(db: f64) -> f64 {
    1.0 / (1.0 + 10f64.powf(-db / 10.0))
}

#[cfg(test)]
mod tests {
    use super::probability;

    #[test]
    fn decibans_are_ten_log_odds() {
        assert!((probability(0.0) - 0.5).abs() < 1e-12);
        assert!((probability(10.0) - 10.0 / 11.0).abs() < 1e-12);
        assert!((probability(-20.0) - 1.0 / 101.0).abs() < 1e-12);
        assert!(probability(400.0) <= 1.0 && probability(-400.0) >= 0.0);
    }
}
