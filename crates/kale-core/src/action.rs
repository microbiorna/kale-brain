//! Requests to act on the world and the auditable record of what actually happened.

use crate::{
    ids::{ActionId, DeviceId, IncidentId},
    text::LocalizedText,
    time::Timestamp,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ActionKind {
    /// Cut internet access, keep the device reachable on the LAN.
    BlockInternet,
    /// Cut everything.
    Quarantine,
    DnsSinkhole {
        domain: String,
    },
    LockDoors,
    SoundSiren,
    CaptureClip,
    Notify,
    /// Emergency kill switch: every IoT device loses its uplink and doors lock.
    Lockdown,
    /// Cut off every device nobody has vouched for.
    IsolateUnknown,
}

impl ActionKind {
    pub fn label(&self) -> LocalizedText {
        match self {
            Self::BlockInternet => LocalizedText::new("İnternet erişimi kesildi", "Internet access cut"),
            Self::Quarantine => LocalizedText::new("Cihaz karantinaya alındı", "Device quarantined"),
            Self::DnsSinkhole { domain } => LocalizedText::new(
                format!("Alan adı kör kuyuya alındı: {domain}"),
                format!("Domain sinkholed: {domain}"),
            ),
            Self::LockDoors => LocalizedText::new("Kapılar kilitlendi", "Doors locked"),
            Self::SoundSiren => LocalizedText::new("Siren çalıştırıldı", "Siren activated"),
            Self::CaptureClip => LocalizedText::new("Şifreli klip kaydedildi", "Encrypted clip stored"),
            Self::Notify => LocalizedText::new("Yerel bildirim gönderildi", "Local notification sent"),
            Self::Lockdown => LocalizedText::new("Acil kilit devrede", "Emergency lockdown engaged"),
            Self::IsolateUnknown => {
                LocalizedText::new("Tanınmayan cihazlar ağdan ayrıldı", "Unknown devices isolated")
            }
        }
    }

    /// Actions that change what the network allows and therefore must expire on their own.
    pub fn is_enforcement(&self) -> bool {
        matches!(
            self,
            Self::BlockInternet
                | Self::Quarantine
                | Self::DnsSinkhole { .. }
                | Self::Lockdown
                | Self::IsolateUnknown
        )
    }

    /// Actions aimed at one device.
    pub fn needs_target(&self) -> bool {
        matches!(self, Self::BlockInternet | Self::Quarantine)
    }

    /// Actions that stop an ongoing attack rather than report it.
    pub fn contains_threat(&self) -> bool {
        matches!(self, Self::BlockInternet | Self::Quarantine | Self::Lockdown)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ActionRequest {
    pub id: ActionId,
    pub at: Timestamp,
    pub kind: ActionKind,
    #[serde(default)]
    pub target: Option<DeviceId>,
    #[serde(default)]
    pub incident: Option<IncidentId>,
    #[serde(default)]
    pub ttl_s: Option<u32>,
    /// False means the action is only proposed and waits for an administrator.
    pub auto: bool,
    pub by: String,
    pub reason: LocalizedText,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RollbackCause {
    TtlExpired,
    Operator,
    HealthCheck,
    DeadMan,
    /// The device has been declared untouchable since.
    Protected,
}

/// Name of the driver that changes nothing.
pub const DRY_RUN: &str = "dry-run";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ActionStatus {
    Proposed,
    Applied {
        driver: String,
        expires_at: Option<Timestamp>,
    },
    /// Would have been carried out. In a dry-run nothing outside KALE changes.
    Rehearsed {
        expires_at: Option<Timestamp>,
    },
    Denied {
        reason: LocalizedText,
    },
    Failed {
        error: String,
    },
    RolledBack {
        cause: RollbackCause,
    },
    /// Nothing to do, for example no unknown device to isolate.
    Skipped {
        reason: LocalizedText,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ActionRecord {
    pub request: ActionRequest,
    pub status: ActionStatus,
    pub at: Timestamp,
    /// Exact commands or API calls issued, or that would be issued by the dry-run driver.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub detail: Vec<String>,
}

impl ActionRecord {
    pub fn new(request: ActionRequest, status: ActionStatus, at: Timestamp) -> Self {
        Self { request, status, at, detail: Vec::new() }
    }
}
