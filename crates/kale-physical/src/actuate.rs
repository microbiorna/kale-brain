//! Physical responses: locking doors and sounding the siren.

use crate::{ha::HaRest, mqtt::MqttPublisher};
use async_trait::async_trait;
use kale_core::{Device, DeviceClass};
use serde_json::json;

#[derive(Debug, thiserror::Error)]
pub enum ActuateError {
    #[error("no connection can control {0}")]
    NoRoute(String),
    #[error("{0}")]
    Failed(String),
}

/// How long a siren sounds unless somebody silences it. The siren itself keeps the time, so it stops
/// even if KALE cannot reach it any more.
pub const SIREN_SECONDS: i64 = 180;

#[async_trait]
pub trait Actuator: Send + Sync {
    /// Returns a description of the command for the ledger.
    async fn lock(&self, device: &Device) -> Result<String, ActuateError>;
    async fn siren(&self, device: &Device, on: bool) -> Result<String, ActuateError>;
}

/// Routes commands by the way a device is addressed: `lock.front` belongs to Home Assistant,
/// anything else is a Zigbee2MQTT friendly name.
#[derive(Clone, Default)]
pub struct HomeActuator {
    pub ha: Option<HaRest>,
    pub mqtt: Option<(MqttPublisher, String)>,
}

impl HomeActuator {
    async fn send(
        &self,
        device: &Device,
        domain: &str,
        service: &str,
        zigbee: serde_json::Value,
    ) -> Result<String, ActuateError> {
        let no_route = || ActuateError::NoRoute(device.id.to_string());
        for alias in &device.aliases {
            let entity = alias.starts_with(&format!("{domain}."));
            if let (true, Some(ha)) = (entity, &self.ha) {
                let body = json!({ "entity_id": alias });
                ha.call_service(domain, service, &body)
                    .await
                    .map_err(|e| ActuateError::Failed(e.to_string()))?;
                return Ok(format!("POST /api/services/{domain}/{service} {alias}"));
            }
            if let (false, Some((mqtt, base))) = (entity || alias.starts_with("0x"), &self.mqtt) {
                let topic = format!("{base}/{alias}/set");
                mqtt.publish(&topic, zigbee.to_string(), false).await.map_err(ActuateError::Failed)?;
                return Ok(format!("PUBLISH {topic} {zigbee}"));
            }
        }
        Err(no_route())
    }
}

#[async_trait]
impl Actuator for HomeActuator {
    async fn lock(&self, device: &Device) -> Result<String, ActuateError> {
        if device.class != DeviceClass::SmartLock {
            return Err(ActuateError::NoRoute(device.id.to_string()));
        }
        self.send(device, "lock", "lock", json!({ "state": "LOCK" })).await
    }

    async fn siren(&self, device: &Device, on: bool) -> Result<String, ActuateError> {
        let warning = if on {
            json!({ "warning": { "mode": "burglar", "level": "high", "strobe": true, "duration": SIREN_SECONDS } })
        } else {
            json!({ "warning": { "mode": "stop", "level": "low", "strobe": false, "duration": 1 } })
        };
        self.send(device, "siren", if on { "turn_on" } else { "turn_off" }, warning).await
    }
}
