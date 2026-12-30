//! The twin's network switch, door and siren. Enforcement acts on these, so a block really stops
//! the simulated attack and the proof is a byte counter, not a log line.

use async_trait::async_trait;
use kale_core::{Device, MacAddr};
use kale_net::enforce::{BlockKind, BlockOrder, BlockTarget, DryRun, EnforceError, Enforcer};
use kale_physical::actuate::{ActuateError, Actuator};
use parking_lot::Mutex;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HouseCommand {
    Lock,
    Siren(bool),
}

#[derive(Debug, Default)]
pub struct Switch {
    quarantined: BTreeSet<MacAddr>,
    no_internet: BTreeSet<MacAddr>,
    sinkholed: BTreeSet<String>,
    /// Bytes that made it to the internet, per device.
    delivered: BTreeMap<MacAddr, u64>,
    /// Packets that reached another host on the local network, per device.
    lan_packets: BTreeMap<MacAddr, u64>,
    dropped: BTreeMap<MacAddr, u64>,
    pub(crate) commands: Vec<HouseCommand>,
    siren: bool,
}

impl Switch {
    pub fn is_quarantined(&self, mac: MacAddr) -> bool {
        self.quarantined.contains(&mac)
    }
    pub fn is_offline(&self, mac: MacAddr) -> bool {
        self.quarantined.contains(&mac) || self.no_internet.contains(&mac)
    }
    pub fn is_sinkholed(&self, name: &str) -> bool {
        self.sinkholed.iter().any(|d| name == d || name.ends_with(&format!(".{d}")))
    }
    pub fn delivered(&self, mac: MacAddr) -> u64 {
        self.delivered.get(&mac).copied().unwrap_or(0)
    }
    pub fn lan_packets(&self, mac: MacAddr) -> u64 {
        self.lan_packets.get(&mac).copied().unwrap_or(0)
    }
    pub fn dropped(&self, mac: MacAddr) -> u64 {
        self.dropped.get(&mac).copied().unwrap_or(0)
    }
    /// Commands to locks and sirens that the house has not carried out yet.
    pub fn commands(&self) -> &[HouseCommand] {
        &self.commands
    }
    pub fn siren_is_on(&self) -> bool {
        self.siren
    }
    pub(crate) fn set_siren(&mut self, on: bool) {
        self.siren = on;
    }

    /// Forwards or drops a packet and keeps count.
    pub(crate) fn forward(&mut self, from: MacAddr, to_internet: bool, bytes: u64) -> bool {
        let blocked = if to_internet { self.is_offline(from) } else { self.is_quarantined(from) };
        if blocked {
            *self.dropped.entry(from).or_default() += 1;
        } else if to_internet {
            *self.delivered.entry(from).or_default() += bytes;
        } else {
            *self.lan_packets.entry(from).or_default() += 1;
        }
        !blocked
    }
}

/// Applies orders to the virtual switch and reports the firewall commands a real one would get.
#[derive(Clone)]
pub struct TwinEnforcer(pub Arc<Mutex<Switch>>);

#[async_trait]
impl Enforcer for TwinEnforcer {
    fn name(&self) -> &'static str {
        "digital-twin"
    }
    fn supports(&self, _: &BlockKind) -> bool {
        true
    }
    async fn prepare(&self, _: &[BlockTarget]) -> Result<Vec<String>, EnforceError> {
        Ok(Vec::new())
    }
    async fn apply(&self, order: &BlockOrder) -> Result<Vec<String>, EnforceError> {
        let commands = DryRun.apply(order).await?;
        let mut switch = self.0.lock();
        let macs = order.targets.iter().filter_map(|t| t.mac);
        match &order.kind {
            BlockKind::Quarantine => switch.quarantined.extend(macs),
            BlockKind::Internet => switch.no_internet.extend(macs),
            BlockKind::Sinkhole { domain } => {
                switch.sinkholed.insert(domain.clone());
            }
        }
        Ok(commands.into_iter().map(|c| c.replacen("[dry-run]", "[twin]", 1)).collect())
    }
    async fn revert(&self, order: &BlockOrder) -> Result<Vec<String>, EnforceError> {
        let commands = DryRun.revert(order).await?;
        let mut switch = self.0.lock();
        for mac in order.targets.iter().filter_map(|t| t.mac) {
            match &order.kind {
                BlockKind::Quarantine => switch.quarantined.remove(&mac),
                BlockKind::Internet => switch.no_internet.remove(&mac),
                BlockKind::Sinkhole { .. } => false,
            };
        }
        if let BlockKind::Sinkhole { domain } = &order.kind {
            switch.sinkholed.remove(domain);
        }
        Ok(commands.into_iter().map(|c| c.replacen("[dry-run]", "[twin]", 1)).collect())
    }
}

/// Passes commands to the twin, which reacts the way the real lock and siren would.
#[derive(Clone)]
pub struct TwinActuator(pub Arc<Mutex<Switch>>);

#[async_trait]
impl Actuator for TwinActuator {
    async fn lock(&self, device: &Device) -> Result<String, ActuateError> {
        self.0.lock().commands.push(HouseCommand::Lock);
        Ok(format!("PUBLISH zigbee2mqtt/{}/set {{\"state\":\"LOCK\"}}", device.name.tr))
    }
    async fn siren(&self, device: &Device, on: bool) -> Result<String, ActuateError> {
        self.0.lock().commands.push(HouseCommand::Siren(on));
        let mode = if on { "burglar" } else { "stop" };
        Ok(format!("PUBLISH zigbee2mqtt/{}/set {{\"warning\":{{\"mode\":\"{mode}\"}}}}", device.name.tr))
    }
}
