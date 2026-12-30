//! What an operator can ask for.

use kale_core::{
    ActionKind, Device, DeviceClass, DeviceId, HomeMode, IncidentId, LocalizedText, MacAddr, ShieldPolicy,
    TrustLevel, ZoneId, device::Point, ids::ActionId,
};
use serde::{Deserialize, Serialize};

/// Changes to a device entry. Fields that are absent stay as they are.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DevicePatch {
    pub name: Option<LocalizedText>,
    pub class: Option<DeviceClass>,
    pub zone: Option<ZoneId>,
    pub perimeter: Option<bool>,
    pub owner: Option<String>,
    /// Where the device is on the plan.
    pub position: Option<Point>,
}

impl DevicePatch {
    /// Blank names are ignored: a device always has a name in both languages.
    pub fn apply(&self, device: &mut Device) {
        if let Some(name) = self.name.as_ref().filter(|n| !n.tr.trim().is_empty() && !n.en.trim().is_empty())
        {
            device.name = name.clone();
        }
        device.class = self.class.unwrap_or(device.class);
        device.zone = self.zone.clone().or(device.zone.take());
        device.perimeter = self.perimeter.unwrap_or(device.perimeter);
        device.owner = self.owner.clone().or(device.owner.take());
        device.position = self.position.or(device.position);
    }

    /// Adds a later change to an earlier one.
    pub fn merge(&mut self, later: DevicePatch) {
        self.name = later.name.or(self.name.take());
        self.class = later.class.or(self.class);
        self.zone = later.zone.or(self.zone.take());
        self.perimeter = later.perimeter.or(self.perimeter);
        self.owner = later.owner.or(self.owner.take());
        self.position = later.position.or(self.position);
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    SetMode {
        mode: HomeMode,
    },
    SetShield {
        policy: ShieldPolicy,
    },
    /// Zero ends the maintenance window.
    SetMaintenance {
        minutes: u32,
    },
    Enforce {
        action: ActionKind,
        #[serde(default)]
        device: Option<DeviceId>,
        #[serde(default)]
        ttl_s: Option<u32>,
    },
    Release {
        action: ActionId,
    },
    MakePermanent {
        action: ActionId,
    },
    /// Carry out an action that KALE proposed.
    Approve {
        action: ActionId,
    },
    SetTrust {
        device: DeviceId,
        trust: TrustLevel,
    },
    UpdateDevice {
        device: DeviceId,
        patch: DevicePatch,
    },
    /// Confirm that a new destination belongs to a device.
    ApproveDestination {
        device: DeviceId,
        destination: String,
    },
    /// Start learning the device's behaviour from scratch.
    ForgetDna {
        device: DeviceId,
    },
    TrustTracker {
        address: MacAddr,
    },
    CloseIncident {
        incident: IncidentId,
        false_alarm: bool,
    },
    SilenceSiren,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CommandError {
    #[error("{0} not found")]
    NotFound(String),
    #[error("{0}")]
    Invalid(String),
}
