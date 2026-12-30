//! Quarantine manager: decides whether a block may happen, and guarantees that it ends.
//!
//! Safety rules, in the order they are checked:
//! 1. protected hosts (administrators, gateway, KALE itself, DNS) can never be blocked;
//! 2. automatic blocks always expire, and there is a ceiling on how many may be active, so a
//!    misfiring rule cannot take the whole network down;
//! 3. after a block, configured health targets must still answer, otherwise it is undone at once;
//! 4. every block has a deadline that this manager, the kernel and a dead-man switch enforce
//!    independently of each other.

use crate::enforce::{BlockKind, BlockOrder, BlockTarget, EnforceError, Enforcer};
use kale_core::{
    ActionKind, ActionRecord, ActionRequest, ActionStatus, Device, DeviceRegistry, LocalizedText, Timestamp,
    TrustLevel,
    action::{DRY_RUN, RollbackCause},
    ids::ActionId,
};
use kale_egress::EgressPolicy;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, VecDeque},
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicI64, Ordering},
    },
    time::Duration,
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct QuarantinePolicy {
    pub default_ttl_s: u32,
    pub max_auto_ttl_s: u32,
    pub max_manual_ttl_s: u32,
    /// Automatic blocks that may be active at the same time.
    pub max_auto_active: usize,
    /// Automatic blocks allowed per hour.
    pub max_auto_per_hour: usize,
    /// Additional addresses that must never be blocked.
    pub protected_ips: Vec<IpAddr>,
    /// Must stay reachable after a block, for example the gateway's DNS port.
    pub health_targets: Vec<SocketAddr>,
}

impl Default for QuarantinePolicy {
    fn default() -> Self {
        Self {
            default_ttl_s: 1_800,
            max_auto_ttl_s: 3_600,
            max_manual_ttl_s: 7 * 86_400,
            max_auto_active: 5,
            max_auto_per_hour: 12,
            protected_ips: Vec::new(),
            health_targets: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ActiveBlock {
    pub request: ActionRequest,
    pub order: BlockOrder,
    pub applied_at: Timestamp,
    pub driver: String,
    /// Reverting failed and is being retried.
    #[serde(default)]
    pub stuck: bool,
}

impl ActiveBlock {
    fn expired(&self, now: Timestamp) -> bool {
        self.order.expires_at.is_some_and(|t| t <= now)
    }
}

type Shared = Arc<Mutex<BTreeMap<ActionId, ActiveBlock>>>;

pub struct QuarantineManager {
    enforcers: Vec<Arc<dyn Enforcer>>,
    policy: QuarantinePolicy,
    active: Shared,
    recent_auto: VecDeque<Timestamp>,
    heartbeat: Arc<AtomicI64>,
}

impl QuarantineManager {
    /// `enforcers` are tried in order; every driver that supports an order takes part in it.
    pub fn new(enforcers: Vec<Arc<dyn Enforcer>>, policy: QuarantinePolicy) -> Self {
        Self {
            enforcers,
            policy,
            active: Shared::default(),
            recent_auto: VecDeque::new(),
            heartbeat: Arc::new(AtomicI64::new(0)),
        }
    }

    pub fn drivers(&self) -> Vec<&'static str> {
        self.enforcers.iter().map(|e| e.name()).collect()
    }

    /// Nothing outside KALE may change. This holds for the whole house, not only for the network.
    pub fn is_dry_run(&self) -> bool {
        !self.enforcers.is_empty() && self.enforcers.iter().all(|e| e.name() == DRY_RUN)
    }

    fn done(&self, driver: String, expires_at: Option<Timestamp>) -> ActionStatus {
        if self.is_dry_run() {
            ActionStatus::Rehearsed { expires_at }
        } else {
            ActionStatus::Applied { driver, expires_at }
        }
    }

    fn is_protected(&self, device: &Device, registry: &DeviceRegistry) -> bool {
        device.trust == TrustLevel::Admin
            || self.policy.protected_ips.iter().any(|ip| answers_for(device, *ip, registry))
    }

    /// Where to aim to hit this device and nobody who is protected. Addresses can be shared: an
    /// intruder borrows the one of the administrator's computer, a container uses the network card
    /// of its host. What a protected device uses as well is left out; `None` if nothing remains.
    fn aim(&self, mut target: BlockTarget, registry: &DeviceRegistry) -> Option<BlockTarget> {
        for device in registry.iter().filter(|d| self.is_protected(d, registry)) {
            target.mac = target.mac.filter(|mac| !registry.uses_mac(&device.id, *mac));
            target.ip = target.ip.filter(|ip| !answers_for(device, *ip, registry));
        }
        (target.mac.is_some() || target.ip.is_some()).then_some(target)
    }

    /// Devices with a network address that nobody has vouched for.
    pub fn unknown_targets(&self, registry: &DeviceRegistry) -> Vec<BlockTarget> {
        self.targets(registry, |d| d.trust == TrustLevel::Unknown)
    }

    /// What the emergency lock cuts off from the internet: smart devices and everything that nobody
    /// has vouched for.
    pub fn lockdown_targets(&self, registry: &DeviceRegistry) -> Vec<BlockTarget> {
        self.targets(registry, |d| d.class.is_iot() || d.trust == TrustLevel::Unknown)
    }

    fn targets(&self, registry: &DeviceRegistry, wanted: impl Fn(&Device) -> bool) -> Vec<BlockTarget> {
        registry
            .iter()
            .filter(|d| wanted(d) && !self.is_protected(d, registry))
            .filter_map(|d| self.aim(target_of(d), registry))
            .collect()
    }

    fn protected_targets(&self, registry: &DeviceRegistry) -> Vec<BlockTarget> {
        registry.iter().filter(|d| self.is_protected(d, registry)).map(target_of).collect()
    }

    pub async fn prepare(
        &self,
        registry: &DeviceRegistry,
    ) -> Vec<(&'static str, Result<Vec<String>, EnforceError>)> {
        let protected = self.protected_targets(registry);
        let mut out = Vec::new();
        for enforcer in &self.enforcers {
            out.push((enforcer.name(), enforcer.prepare(&protected).await));
        }
        out
    }

    /// Checks a request against the policy and carries it out. Always returns a record, because a
    /// refusal is as interesting to an auditor as a block.
    pub async fn execute(
        &mut self,
        request: ActionRequest,
        registry: &DeviceRegistry,
        now: Timestamp,
    ) -> ActionRecord {
        let order = match self.authorise(&request, registry, now) {
            Ok(order) => order,
            Err(reason) => return ActionRecord::new(request, ActionStatus::Denied { reason }, now),
        };
        // The same device under the same kind of block: renew instead of stacking.
        let previous = self
            .active
            .lock()
            .values()
            .find(|b| b.order.kind == order.kind && b.order.targets == order.targets)
            .map(|b| b.request.id.clone());

        let reachable = self.probe().await;
        match self.apply_everywhere(&order).await {
            Err(error) => ActionRecord::new(request, ActionStatus::Failed { error: error.to_string() }, now),
            Ok((driver, detail)) => {
                if self.lost_contact(&reachable).await {
                    self.revert_everywhere(&order).await.ok();
                    let mut record = ActionRecord::new(
                        request,
                        ActionStatus::RolledBack { cause: RollbackCause::HealthCheck },
                        now,
                    );
                    record.detail = detail;
                    return record;
                }
                if request.auto {
                    self.recent_auto.push_back(now);
                }
                let mut active = self.active.lock();
                if let Some(previous) = previous {
                    active.remove(&previous);
                }
                let status = self.done(driver.clone(), order.expires_at);
                let block =
                    ActiveBlock { request: request.clone(), order, applied_at: now, driver, stuck: false };
                active.insert(request.id.clone(), block);
                let mut record = ActionRecord::new(request, status, now);
                record.detail = detail;
                record
            }
        }
    }

    fn authorise(
        &mut self,
        request: &ActionRequest,
        registry: &DeviceRegistry,
        now: Timestamp,
    ) -> Result<BlockOrder, LocalizedText> {
        let deny = |tr: &str, en: &str| Err(LocalizedText::new(tr, en));
        let kind = match &request.kind {
            ActionKind::BlockInternet | ActionKind::Lockdown => BlockKind::Internet,
            ActionKind::Quarantine | ActionKind::IsolateUnknown => BlockKind::Quarantine,
            ActionKind::DnsSinkhole { domain } => BlockKind::Sinkhole { domain: domain.clone() },
            _ => return deny("Bu eylem ağ katmanına ait değil", "Not a network action"),
        };
        let targets = match (&request.kind, &request.target) {
            (ActionKind::DnsSinkhole { .. }, _) => Vec::new(),
            (ActionKind::Lockdown, _) => self.lockdown_targets(registry),
            (ActionKind::IsolateUnknown, _) => self.unknown_targets(registry),
            (_, Some(id)) => {
                let Some(device) = registry.get(id) else {
                    return deny("Cihaz bulunamadı", "Unknown device");
                };
                if device.mac.is_none() && device.ip.is_none() {
                    return deny("Cihazın ağ adresi bilinmiyor", "The device has no known network address");
                }
                let target = (!self.is_protected(device, registry))
                    .then(|| self.aim(target_of(device), registry))
                    .flatten();
                let Some(target) = target else {
                    return deny(
                        "Korunan cihaz: yönetici, ağ geçidi ve KALE sunucusu karantinaya alınamaz",
                        "Protected device: administrators, the gateway and KALE itself cannot be isolated",
                    );
                };
                vec![target]
            }
            _ => return deny("Hedef cihaz belirtilmedi", "No target device"),
        };
        if request.auto {
            while self.recent_auto.front().is_some_and(|t| now.since(*t) > Duration::from_secs(3600)) {
                self.recent_auto.pop_front();
            }
            let running = self.active.lock().values().filter(|b| b.request.auto && !b.expired(now)).count();
            if running >= self.policy.max_auto_active
                || self.recent_auto.len() >= self.policy.max_auto_per_hour
            {
                return deny(
                    "Toplu izolasyon sınırı: çok sayıda otomatik karantina, yönetici onayı gerekiyor",
                    "Mass isolation limit: too many automatic blocks, administrator approval required",
                );
            }
        }
        let ceiling = if request.auto { self.policy.max_auto_ttl_s } else { self.policy.max_manual_ttl_s };
        let ttl_s = request.ttl_s.unwrap_or(self.policy.default_ttl_s).clamp(10, ceiling.max(10));
        Ok(BlockOrder {
            id: request.id.clone(),
            kind,
            targets,
            ttl_s: Some(ttl_s),
            expires_at: Some(now.plus_secs(i64::from(ttl_s))),
        })
    }

    /// All supporting drivers or none: a partial block is rolled back.
    async fn apply_everywhere(&self, order: &BlockOrder) -> Result<(String, Vec<String>), EnforceError> {
        let mut done: Vec<&Arc<dyn Enforcer>> = Vec::new();
        let mut detail = Vec::new();
        for enforcer in self.enforcers.iter().filter(|e| e.supports(&order.kind)) {
            match enforcer.apply(order).await {
                Ok(log) => {
                    detail.extend(log);
                    done.push(enforcer);
                }
                Err(error) => {
                    for applied in done {
                        if let Err(e) = applied.revert(order).await {
                            tracing::error!(driver = applied.name(), error = %e, "could not undo a partial block");
                        }
                    }
                    return Err(error);
                }
            }
        }
        if done.is_empty() {
            return Err(EnforceError::Unsupported("no driver supports this action".into()));
        }
        Ok((done.iter().map(|e| e.name()).collect::<Vec<_>>().join("+"), detail))
    }

    async fn revert_everywhere(&self, order: &BlockOrder) -> Result<Vec<String>, EnforceError> {
        revert_with(&self.enforcers, order).await
    }

    async fn probe(&self) -> Vec<SocketAddr> {
        let mut up = Vec::new();
        for target in &self.policy.health_targets {
            if answers(*target).await {
                up.push(*target);
            }
        }
        up
    }

    async fn lost_contact(&self, reachable_before: &[SocketAddr]) -> bool {
        for target in reachable_before {
            // One retry, so a single lost packet does not undo a justified block.
            if !answers(*target).await && !answers(*target).await {
                return true;
            }
        }
        false
    }

    /// Lifts expired blocks. A failed attempt is retried on the next tick.
    pub async fn tick(&mut self, now: Timestamp) -> Vec<ActionRecord> {
        let due: Vec<ActionId> =
            self.active.lock().iter().filter(|(_, b)| b.expired(now)).map(|(id, _)| id.clone()).collect();
        let mut out = Vec::new();
        for id in due {
            out.extend(self.lift(&id, RollbackCause::TtlExpired, now).await);
        }
        out
    }

    /// Undoes a block now.
    pub async fn release(&mut self, id: &ActionId, now: Timestamp) -> Option<ActionRecord> {
        self.lift(id, RollbackCause::Operator, now).await
    }

    async fn lift(&mut self, id: &ActionId, cause: RollbackCause, now: Timestamp) -> Option<ActionRecord> {
        let block = self.active.lock().get(id).cloned()?;
        match self.revert_everywhere(&block.order).await {
            Ok(detail) => {
                self.active.lock().remove(id);
                let mut record = ActionRecord::new(block.request, ActionStatus::RolledBack { cause }, now);
                record.detail = detail;
                Some(record)
            }
            Err(error) => {
                tracing::error!(action = %id, %error, "could not lift a block, will retry");
                let already = self.active.lock().get_mut(id).map(|b| std::mem::replace(&mut b.stuck, true));
                (already == Some(false)).then(|| {
                    ActionRecord::new(block.request, ActionStatus::Failed { error: error.to_string() }, now)
                })
            }
        }
    }

    /// An administrator decided to keep the block until further notice.
    pub async fn make_permanent(
        &mut self,
        id: &ActionId,
        now: Timestamp,
    ) -> Option<Result<ActionRecord, EnforceError>> {
        let mut block = self.active.lock().get(id).cloned()?;
        block.order.ttl_s = None;
        block.order.expires_at = None;
        Some(self.apply_everywhere(&block.order).await.map(|(driver, detail)| {
            let mut record = ActionRecord::new(block.request.clone(), self.done(driver, None), now);
            record.detail = detail;
            self.active.lock().insert(id.clone(), block);
            record
        }))
    }

    pub fn active(&self) -> Vec<ActiveBlock> {
        self.active.lock().values().cloned().collect()
    }

    /// Lifts blocks from devices that have become protected since, by a click in the panel or a line
    /// in the configuration.
    pub async fn spare(&mut self, registry: &DeviceRegistry, now: Timestamp) -> Vec<ActionRecord> {
        let mut out = Vec::new();
        for block in self.active() {
            let id = block.request.id.clone();
            let (spared, kept): (Vec<_>, Vec<_>) = block
                .order
                .targets
                .iter()
                .cloned()
                .partition(|target| self.is_out_of_bounds(target, registry));
            if spared.is_empty() {
                continue;
            }
            if kept.is_empty() {
                // Due from now on, so that a failed attempt is repeated.
                if let Some(block) = self.active.lock().get_mut(&id) {
                    block.order.expires_at = Some(now);
                }
                out.extend(self.lift(&id, RollbackCause::Protected, now).await);
                continue;
            }
            let freed = BlockOrder { targets: spared, ..block.order };
            match self.revert_everywhere(&freed).await {
                Ok(_) => {
                    if let Some(block) = self.active.lock().get_mut(&id) {
                        block.order.targets = kept;
                    }
                }
                Err(error) => tracing::error!(action = %id, %error, "could not spare a protected device"),
            }
        }
        out
    }

    fn is_out_of_bounds(&self, target: &BlockTarget, registry: &DeviceRegistry) -> bool {
        let device = target.device.as_ref().and_then(|id| registry.get(id));
        device.is_some_and(|d| self.is_protected(d, registry))
            || self.aim(target.clone(), registry).as_ref() != Some(target)
    }

    /// Re-establishes blocks after a restart and lifts those whose time ran out meanwhile or whose
    /// device is protected now.
    pub async fn restore(
        &mut self,
        blocks: Vec<ActiveBlock>,
        registry: &DeviceRegistry,
        now: Timestamp,
    ) -> Vec<ActionRecord> {
        // A rehearsed block must not become a real one because the driver has changed.
        let real = |b: &ActiveBlock| b.driver != DRY_RUN || self.is_dry_run();
        let (over, running): (Vec<_>, Vec<_>) = blocks.into_iter().filter(real).partition(|b| b.expired(now));
        let mut out = Vec::new();
        for block in over {
            let id = block.request.id.clone();
            self.active.lock().insert(id.clone(), block);
            out.extend(self.lift(&id, RollbackCause::TtlExpired, now).await);
        }
        // The kernel still has them. Protected devices must not wait for the others.
        self.active.lock().extend(running.iter().map(|b| (b.request.id.clone(), b.clone())));
        out.extend(self.spare(registry, now).await);
        for mut block in self.active().into_iter().filter(|b| !b.expired(now)) {
            let id = block.request.id.clone();
            block.order.ttl_s = block.order.expires_at.map(|t| (t.secs_since(now).ceil() as u32).max(1));
            match self.apply_everywhere(&block.order).await {
                Ok(_) => {
                    self.active.lock().insert(id, block);
                }
                Err(e) => {
                    self.active.lock().remove(&id);
                    let status = ActionStatus::Failed { error: e.to_string() };
                    out.push(ActionRecord::new(block.request, status, now));
                }
            }
        }
        out
    }

    /// Signals that the main loop is alive.
    pub fn beat(&self, wall: Timestamp) {
        self.heartbeat.store(wall.0, Ordering::Relaxed);
    }

    pub fn dead_man_switch(&self) -> DeadManSwitch {
        DeadManSwitch {
            enforcers: self.enforcers.clone(),
            active: self.active.clone(),
            heartbeat: self.heartbeat.clone(),
        }
    }
}

/// Watches the main loop from outside. If it stops beating, every block is lifted: a hung security
/// system must not hold the network hostage.
pub struct DeadManSwitch {
    enforcers: Vec<Arc<dyn Enforcer>>,
    active: Shared,
    heartbeat: Arc<AtomicI64>,
}

impl DeadManSwitch {
    pub async fn check(&self, wall: Timestamp, patience: Duration) -> Vec<ActionId> {
        let last = Timestamp(self.heartbeat.load(Ordering::Relaxed));
        if last.0 == 0 || wall.since(last) < patience {
            return Vec::new();
        }
        let blocks: Vec<ActiveBlock> = self.active.lock().values().cloned().collect();
        let mut lifted = Vec::new();
        for block in blocks {
            match revert_with(&self.enforcers, &block.order).await {
                Ok(_) => {
                    self.active.lock().remove(&block.request.id);
                    lifted.push(block.request.id);
                }
                Err(e) => {
                    tracing::error!(action = %block.request.id, error = %e, "dead-man switch could not lift a block")
                }
            }
        }
        lifted
    }
}

async fn revert_with(
    enforcers: &[Arc<dyn Enforcer>],
    order: &BlockOrder,
) -> Result<Vec<String>, EnforceError> {
    let mut detail = Vec::new();
    let mut failure = None;
    // Try every driver even if one fails, so as much as possible is undone.
    for enforcer in enforcers.iter().filter(|e| e.supports(&order.kind)) {
        match enforcer.revert(order).await {
            Ok(log) => detail.extend(log),
            Err(e) => failure = Some(e),
        }
    }
    failure.map_or(Ok(detail), Err)
}

async fn answers(target: SocketAddr) -> bool {
    EgressPolicy::default()
        .connect(&target.ip().to_string(), target.port(), Duration::from_millis(800))
        .await
        .is_ok()
}

fn answers_for(device: &Device, ip: IpAddr, registry: &DeviceRegistry) -> bool {
    device.ip == Some(ip) || registry.by_ip(ip).is_some_and(|owner| owner.id == device.id)
}

/// A hardware address alone is enough for the firewall. A newcomer's IP address may still be
/// unknown at the moment it matters.
fn target_of(device: &Device) -> BlockTarget {
    BlockTarget { device: Some(device.id.clone()), mac: device.mac, ip: device.ip }
}
