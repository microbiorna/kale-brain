#![allow(clippy::unwrap_used)]
//! Safety guarantees of active response. Drivers are replaced by a recording double here; the same
//! manager runs against a real kernel in `linux_kernel.rs`.

use async_trait::async_trait;
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use kale_core::{
    ActionKind, ActionRecord, ActionRequest, ActionStatus, Device, DeviceClass, DeviceId, DeviceRegistry,
    LocalizedText, MacAddr, Timestamp, TrustLevel, action::RollbackCause, ids::ActionId,
};
use kale_egress::{EgressPolicy, LocalHttp};
use kale_net::{
    enforce::{
        AdGuardHome, BlockKind, BlockOrder, BlockTarget, DryRun, EnforceError, Enforcer, Iptables, Nftables,
    },
    honeypot::Honeypot,
    quarantine::{QuarantineManager, QuarantinePolicy},
};
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
};

const T: Timestamp = Timestamp(1_798_416_000_000);

/// Behaves like a firewall: remembers who is blocked and can be told to fail.
#[derive(Default)]
struct FakeFirewall {
    blocked: Mutex<BTreeSet<String>>,
    fail_apply: AtomicBool,
    fail_revert: AtomicBool,
}

fn keys(order: &BlockOrder) -> Vec<String> {
    order.targets.iter().map(|t| format!("{:?}:{}", order.kind, t.mac.unwrap())).collect()
}

#[async_trait]
impl Enforcer for FakeFirewall {
    fn name(&self) -> &'static str {
        "fake"
    }
    fn supports(&self, kind: &BlockKind) -> bool {
        !matches!(kind, BlockKind::Sinkhole { .. })
    }
    async fn prepare(&self, _: &[BlockTarget]) -> Result<Vec<String>, EnforceError> {
        Ok(vec![])
    }
    async fn apply(&self, order: &BlockOrder) -> Result<Vec<String>, EnforceError> {
        if self.fail_apply.load(Ordering::SeqCst) {
            return Err(EnforceError::Unsupported("broken".into()));
        }
        self.blocked.lock().extend(keys(order));
        Ok(keys(order))
    }
    async fn revert(&self, order: &BlockOrder) -> Result<Vec<String>, EnforceError> {
        if self.fail_revert.load(Ordering::SeqCst) {
            return Err(EnforceError::Unsupported("stuck".into()));
        }
        let mut blocked = self.blocked.lock();
        for key in keys(order) {
            blocked.remove(&key);
        }
        Ok(vec![])
    }
}

fn registry() -> DeviceRegistry {
    let device = |i: u8, id: &str, class, trust| {
        let mut d = Device::new(id, LocalizedText::same(id), class);
        d.mac = Some(MacAddr([0, 1, 2, 3, 4, i]));
        d.ip = Some(format!("192.168.1.{i}").parse().unwrap());
        d.trust = trust;
        d
    };
    let mut devices = vec![
        device(1, "router", DeviceClass::Router, TrustLevel::Admin),
        device(2, "laptop", DeviceClass::Laptop, TrustLevel::Admin),
        device(3, "dns", DeviceClass::Server, TrustLevel::Trusted),
        device(4, "phone", DeviceClass::Phone, TrustLevel::Trusted),
    ];
    devices.extend(
        (10..20).map(|i| device(i, &format!("iot-{i}"), DeviceClass::SmartPlug, TrustLevel::Trusted)),
    );
    let mut admin_plug = device(30, "admin-plug", DeviceClass::SmartPlug, TrustLevel::Admin);
    admin_plug.name = LocalizedText::same("Modem prizi");
    devices.push(admin_plug);
    DeviceRegistry::new(devices, [])
}

fn request(n: u32, kind: ActionKind, target: Option<&str>, auto: bool, ttl: Option<u32>) -> ActionRequest {
    ActionRequest {
        id: ActionId::new(format!("act-{n}")),
        at: T,
        kind,
        target: target.map(Into::into),
        incident: None,
        ttl_s: ttl,
        auto,
        by: "test".into(),
        reason: LocalizedText::default(),
    }
}

fn setup(policy: QuarantinePolicy) -> (Arc<FakeFirewall>, QuarantineManager, DeviceRegistry) {
    let firewall = Arc::new(FakeFirewall::default());
    (firewall.clone(), QuarantineManager::new(vec![firewall], policy), registry())
}

fn expiry(record: &ActionRecord) -> Timestamp {
    match &record.status {
        ActionStatus::Applied { expires_at: Some(t), .. } => *t,
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn blocks_expire_on_their_own() {
    let (firewall, mut manager, registry) = setup(QuarantinePolicy::default());
    let record = manager
        .execute(request(1, ActionKind::Quarantine, Some("iot-10"), true, Some(600)), &registry, T)
        .await;
    assert_eq!(expiry(&record), T.plus_secs(600));
    assert_eq!(firewall.blocked.lock().len(), 1);
    assert!(manager.tick(T.plus_secs(599)).await.is_empty());
    let lifted = manager.tick(T.plus_secs(600)).await;
    assert_eq!(lifted[0].status, ActionStatus::RolledBack { cause: RollbackCause::TtlExpired });
    assert!(firewall.blocked.lock().is_empty() && manager.active().is_empty());
}

#[tokio::test]
async fn administrators_gateway_and_pinned_hosts_cannot_be_blocked() {
    let policy =
        QuarantinePolicy { protected_ips: vec!["192.168.1.3".parse().unwrap()], ..Default::default() };
    let (firewall, mut manager, registry) = setup(policy);
    for (n, target) in ["router", "laptop", "dns", "admin-plug"].into_iter().enumerate() {
        for auto in [true, false] {
            let record = manager
                .execute(request(n as u32, ActionKind::Quarantine, Some(target), auto, None), &registry, T)
                .await;
            assert!(matches!(record.status, ActionStatus::Denied { .. }), "{target}");
        }
    }
    assert!(firewall.blocked.lock().is_empty());

    // The kill switch skips them as well.
    let record =
        manager.execute(request(9, ActionKind::Lockdown, None, false, Some(300)), &registry, T).await;
    assert!(matches!(record.status, ActionStatus::Applied { .. }));
    let blocked = firewall.blocked.lock().clone();
    assert_eq!(blocked.len(), 10, "{blocked:?}");
    assert!(blocked.iter().all(|k| k.starts_with("Internet:00:01:02:03:04:") && !k.ends_with(":1e")));
}

fn stranger(mac: u8, ip: Option<u8>) -> Device {
    let mac = MacAddr([2, 0, 0, 0, 0, mac]);
    let mut d = Device::new(DeviceId::from_mac(mac).as_str(), LocalizedText::same("?"), DeviceClass::Unknown);
    (d.mac, d.ip) = (Some(mac), ip.map(|i| format!("192.168.1.{i}").parse().unwrap()));
    d
}

/// Addresses can be borrowed or shared. A block hits the device it is meant for and nobody else.
#[tokio::test]
async fn a_block_never_reaches_a_protected_device_through_a_shared_address() {
    let (_, mut manager, mut registry) = setup(QuarantinePolicy::default());
    // An intruder uses the address of the administrator's laptop.
    let intruder = stranger(66, Some(2));
    let id = intruder.id.clone();
    registry.upsert(intruder);
    let block = request(1, ActionKind::Quarantine, Some(id.as_str()), true, None);
    manager.execute(block, &registry, T).await;
    let target = manager.active()[0].order.targets[0].clone();
    assert_eq!((target.mac, target.ip), (Some(MacAddr([2, 0, 0, 0, 0, 66])), None));

    // A laptop that the file knows by its address alone. The frames without one come from a stranger.
    let mut by_address = Device::new("tablet", LocalizedText::same("Tablet"), DeviceClass::Tablet);
    (by_address.ip, by_address.trust) = (Some("192.168.1.70".parse().unwrap()), TrustLevel::Admin);
    registry.upsert(by_address);
    let twin = stranger(70, None);
    let (id, mac) = (twin.id.clone(), twin.mac.unwrap());
    registry.upsert(twin);
    registry.hear(T, mac, "192.168.1.70".parse().unwrap());
    let block = request(2, ActionKind::Quarantine, Some(id.as_str()), false, None);
    assert!(matches!(manager.execute(block, &registry, T).await.status, ActionStatus::Denied { .. }));
    assert!(manager.unknown_targets(&registry).iter().all(|t| t.mac != Some(mac)));

    // A container with an address of its own behind the network card of a protected server.
    let mut container = Device::new("container", LocalizedText::same("Container"), DeviceClass::Server);
    (container.ip, container.trust) = (Some("192.168.1.71".parse().unwrap()), TrustLevel::Trusted);
    registry.upsert(container);
    registry.hear(T, MacAddr([0, 1, 2, 3, 4, 1]), "192.168.1.71".parse().unwrap());
    let mut dry = QuarantineManager::new(vec![Arc::new(DryRun)], QuarantinePolicy::default());
    dry.execute(request(3, ActionKind::Quarantine, Some("container"), false, None), &registry, T).await;
    assert_eq!(dry.active()[0].order.targets[0].mac, None, "the server stays reachable");
}

/// In a new house nothing has a type yet. The emergency lock has to work all the same.
#[tokio::test]
async fn the_emergency_lock_also_cuts_off_what_nobody_knows() {
    let (_, manager, _) = setup(QuarantinePolicy::default());
    let mut admin = stranger(1, Some(1));
    admin.trust = TrustLevel::Admin;
    let mut phone = stranger(2, Some(2));
    (phone.trust, phone.class) = (TrustLevel::Trusted, DeviceClass::Phone);
    let unknown = stranger(3, Some(3));
    let registry = DeviceRegistry::new([admin, phone, unknown.clone()], []);
    let targets = manager.lockdown_targets(&registry);
    assert_eq!(targets.iter().map(|t| t.mac).collect::<Vec<_>>(), [unknown.mac]);
}

#[tokio::test]
async fn protection_that_comes_later_ends_a_running_block() {
    let (firewall, mut manager, mut registry) = setup(QuarantinePolicy::default());
    let unknown = stranger(50, Some(50));
    let (id, mac) = (unknown.id.clone(), unknown.mac);
    registry.upsert(unknown);
    for (n, target) in [id.as_str(), "iot-10"].into_iter().enumerate() {
        let block = request(n as u32, ActionKind::Quarantine, Some(target), true, None);
        manager.execute(block, &registry, T).await;
    }
    manager.execute(request(9, ActionKind::Lockdown, None, false, None), &registry, T).await;
    let saved = serde_json::to_string(&manager.active()).unwrap();
    assert!(manager.spare(&registry, T).await.is_empty(), "nothing to do yet");

    // A click in the panel. The lockdown goes on for everybody else.
    registry.set_trust(&"iot-10".into(), TrustLevel::Admin);
    let records = manager.spare(&registry, T.plus_secs(5)).await;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].status, ActionStatus::RolledBack { cause: RollbackCause::Protected });
    assert!(!firewall.blocked.lock().iter().any(|key| key.ends_with("04:0a")), "{:?}", firewall.blocked);
    // Nine plugs and the stranger.
    assert_eq!(firewall.blocked.lock().iter().filter(|key| key.starts_with("Internet")).count(), 10);

    // A line in the configuration: after the restart the stranger is the owner's phone.
    let mut phone = Device::new("my-phone", LocalizedText::same("My phone"), DeviceClass::Phone);
    (phone.mac, phone.trust) = (mac, TrustLevel::Admin);
    let (firewall, mut fresh, mut registry) = setup(QuarantinePolicy::default());
    registry.upsert(phone);
    let records = fresh.restore(serde_json::from_str(&saved).unwrap(), &registry, T.plus_secs(60)).await;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].status, ActionStatus::RolledBack { cause: RollbackCause::Protected });
    let blocked = firewall.blocked.lock().clone();
    assert!(!blocked.is_empty() && !blocked.iter().any(|key| key.ends_with(&mac.unwrap().to_string())));
}

#[tokio::test]
async fn only_devices_nobody_vouched_for_are_isolated_as_strangers() {
    let (firewall, mut manager, mut registry) = setup(QuarantinePolicy::default());
    let mut guest = Device::new("guest", LocalizedText::same("guest"), DeviceClass::Unknown);
    guest.mac = Some(MacAddr([2, 9, 9, 9, 9, 9]));
    // No IP address: the packet that would have revealed it was lost.
    registry.upsert(guest);
    let record =
        manager.execute(request(1, ActionKind::IsolateUnknown, None, true, Some(600)), &registry, T).await;
    assert!(matches!(record.status, ActionStatus::Applied { .. }));
    assert_eq!(firewall.blocked.lock().iter().collect::<Vec<_>>(), ["Quarantine:02:09:09:09:09:09"]);
}

#[tokio::test]
async fn a_misfiring_rule_cannot_isolate_the_whole_network() {
    let policy = QuarantinePolicy { max_auto_active: 3, max_auto_per_hour: 5, ..Default::default() };
    let (firewall, mut manager, registry) = setup(policy);
    let mut denied = 0;
    for i in 0..10 {
        let record = manager
            .execute(
                request(i, ActionKind::Quarantine, Some(&format!("iot-{}", 10 + i)), true, None),
                &registry,
                T,
            )
            .await;
        denied += u32::from(matches!(record.status, ActionStatus::Denied { .. }));
    }
    assert_eq!((firewall.blocked.lock().len(), denied), (3, 7));
    // A person may still go further.
    let record =
        manager.execute(request(50, ActionKind::Quarantine, Some("iot-19"), false, None), &registry, T).await;
    assert!(matches!(record.status, ActionStatus::Applied { .. }));
    // The hourly budget holds even when blocks are released in between.
    let mut applied = 3;
    for i in 0..10u32 {
        for block in manager.active().iter().filter(|b| b.request.auto) {
            manager.release(&block.request.id, T.plus_secs(60)).await.unwrap();
        }
        let record = manager
            .execute(
                request(100 + i, ActionKind::Quarantine, Some("iot-10"), true, None),
                &registry,
                T.plus_secs(60),
            )
            .await;
        applied += u32::from(matches!(record.status, ActionStatus::Applied { .. }));
    }
    assert_eq!(applied, 5);
}

#[tokio::test]
async fn ttl_is_clamped_and_renewal_does_not_stack() {
    let (firewall, mut manager, registry) = setup(QuarantinePolicy::default());
    let auto = manager
        .execute(request(1, ActionKind::BlockInternet, Some("iot-10"), true, Some(999_999)), &registry, T)
        .await;
    assert_eq!(expiry(&auto), T.plus_secs(3600));
    let renewed = manager
        .execute(request(2, ActionKind::BlockInternet, Some("iot-10"), false, Some(86_400)), &registry, T)
        .await;
    assert_eq!(expiry(&renewed), T.plus_secs(86_400));
    assert_eq!(manager.active().len(), 1);
    assert_eq!(manager.active()[0].request.id.as_str(), "act-2");
    assert!(manager.release(&ActionId::new("act-1"), T).await.is_none());
    let record = manager.release(&ActionId::new("act-2"), T).await.unwrap();
    assert_eq!(record.status, ActionStatus::RolledBack { cause: RollbackCause::Operator });
    assert!(firewall.blocked.lock().is_empty());
}

#[tokio::test]
async fn partial_failure_leaves_nothing_behind() {
    let good = Arc::new(FakeFirewall::default());
    let bad = Arc::new(FakeFirewall::default());
    bad.fail_apply.store(true, Ordering::SeqCst);
    let mut manager = QuarantineManager::new(vec![good.clone(), bad], QuarantinePolicy::default());
    let record =
        manager.execute(request(1, ActionKind::Quarantine, Some("iot-10"), true, None), &registry(), T).await;
    assert!(matches!(record.status, ActionStatus::Failed { .. }));
    assert!(good.blocked.lock().is_empty() && manager.active().is_empty());
}

#[tokio::test]
async fn a_failed_release_is_retried_until_it_works() {
    let (firewall, mut manager, registry) = setup(QuarantinePolicy::default());
    manager.execute(request(1, ActionKind::Quarantine, Some("iot-10"), true, Some(60)), &registry, T).await;
    firewall.fail_revert.store(true, Ordering::SeqCst);
    assert!(matches!(manager.tick(T.plus_secs(61)).await[0].status, ActionStatus::Failed { .. }));
    assert!(manager.tick(T.plus_secs(62)).await.is_empty(), "reported once");
    assert!(manager.active()[0].stuck);
    firewall.fail_revert.store(false, Ordering::SeqCst);
    assert!(matches!(manager.tick(T.plus_secs(63)).await[0].status, ActionStatus::RolledBack { .. }));
}

#[tokio::test]
async fn losing_a_health_target_undoes_the_block_immediately() {
    /// Cuts the health target off when a block is applied, like a badly written firewall rule.
    struct Harmful(Mutex<Option<tokio::task::JoinHandle<()>>>);
    #[async_trait]
    impl Enforcer for Harmful {
        fn name(&self) -> &'static str {
            "harmful"
        }
        fn supports(&self, _: &BlockKind) -> bool {
            true
        }
        async fn prepare(&self, _: &[BlockTarget]) -> Result<Vec<String>, EnforceError> {
            Ok(vec![])
        }
        async fn apply(&self, _: &BlockOrder) -> Result<Vec<String>, EnforceError> {
            let server = self.0.lock().take();
            if let Some(server) = server {
                server.abort();
                let _ = server.await;
            }
            Ok(vec![])
        }
        async fn revert(&self, _: &BlockOrder) -> Result<Vec<String>, EnforceError> {
            Ok(vec![])
        }
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { while listener.accept().await.is_ok() {} });
    let policy = QuarantinePolicy { health_targets: vec![target], ..Default::default() };
    let mut manager = QuarantineManager::new(vec![Arc::new(Harmful(Mutex::new(Some(server))))], policy);
    let record =
        manager.execute(request(1, ActionKind::Quarantine, Some("iot-10"), true, None), &registry(), T).await;
    assert_eq!(record.status, ActionStatus::RolledBack { cause: RollbackCause::HealthCheck });
    assert!(manager.active().is_empty());
}

#[tokio::test]
async fn dead_man_switch_frees_the_network_when_the_main_loop_hangs() {
    let (firewall, mut manager, registry) = setup(QuarantinePolicy::default());
    manager.execute(request(1, ActionKind::Quarantine, Some("iot-10"), true, None), &registry, T).await;
    let switch = manager.dead_man_switch();
    let patience = Duration::from_secs(30);
    assert!(switch.check(T, patience).await.is_empty(), "not armed before the first heartbeat");
    manager.beat(T);
    assert!(switch.check(T.plus_secs(29), patience).await.is_empty());
    assert_eq!(switch.check(T.plus_secs(31), patience).await.len(), 1);
    assert!(firewall.blocked.lock().is_empty() && manager.active().is_empty());
}

#[tokio::test]
async fn blocks_survive_a_restart_with_the_remaining_time() {
    let (_, mut manager, registry) = setup(QuarantinePolicy::default());
    manager.execute(request(1, ActionKind::Quarantine, Some("iot-10"), true, Some(600)), &registry, T).await;
    manager.execute(request(2, ActionKind::Quarantine, Some("iot-11"), true, Some(60)), &registry, T).await;
    let saved = serde_json::to_string(&manager.active()).unwrap();

    let (firewall, mut fresh, registry) = setup(QuarantinePolicy::default());
    let records = fresh.restore(serde_json::from_str(&saved).unwrap(), &registry, T.plus_secs(100)).await;
    assert_eq!(records.len(), 1, "the short one ended while we were away");
    assert_eq!(firewall.blocked.lock().len(), 1);
    assert_eq!(fresh.active()[0].order.ttl_s, Some(500));
    let permanent = fresh.make_permanent(&ActionId::new("act-1"), T.plus_secs(100)).await.unwrap().unwrap();
    assert!(matches!(permanent.status, ActionStatus::Applied { expires_at: None, .. }));
    assert!(fresh.tick(T.plus_secs(1_000_000)).await.is_empty());
}

/// After a week of watching, somebody gives KALE the firewall. What was rehearsed stays a rehearsal.
#[tokio::test]
async fn a_rehearsed_block_does_not_become_real_when_the_driver_changes() {
    let mut trial = QuarantineManager::new(vec![Arc::new(DryRun)], QuarantinePolicy::default());
    trial.execute(request(1, ActionKind::Quarantine, Some("iot-10"), true, None), &registry(), T).await;
    let saved = serde_json::to_string(&trial.active()).unwrap();
    assert!(trial.is_dry_run());

    let (firewall, mut real, registry) = setup(QuarantinePolicy::default());
    assert!(!real.is_dry_run());
    let records = real.restore(serde_json::from_str(&saved).unwrap(), &registry, T.plus_secs(60)).await;
    assert!(records.is_empty() && real.active().is_empty() && firewall.blocked.lock().is_empty());
    // While the trial goes on, a restart changes nothing about it.
    let mut again = QuarantineManager::new(vec![Arc::new(DryRun)], QuarantinePolicy::default());
    again.restore(serde_json::from_str(&saved).unwrap(), &registry, T.plus_secs(60)).await;
    assert_eq!(again.active().len(), 1);
}

#[tokio::test]
async fn dry_run_shows_exactly_what_the_firewall_would_do() {
    let mut manager = QuarantineManager::new(vec![Arc::new(DryRun)], QuarantinePolicy::default());
    let record = manager
        .execute(request(1, ActionKind::Quarantine, Some("iot-10"), true, Some(600)), &registry(), T)
        .await;
    assert!(
        record.detail.contains(
            &"[dry-run] nft add element inet kale quarantine_mac { 00:01:02:03:04:0a timeout 600s }"
                .to_owned()
        ),
        "{:#?}",
        record.detail
    );
    assert_eq!(record.status, ActionStatus::Rehearsed { expires_at: Some(T.plus_secs(600)) });
    let sink = ActionKind::DnsSinkhole { domain: "c2.evil.example".into() };
    assert!(matches!(
        manager.execute(request(2, sink, None, false, None), &registry(), T).await.status,
        ActionStatus::Rehearsed { .. }
    ));
    // Values from the network must not be able to smuggle configuration into the resolver.
    for bad in ["evil.example always_transparent", "a\nlocal-data: x", "||x^", "nodots", ""] {
        let sink = ActionKind::DnsSinkhole { domain: bad.into() };
        assert!(
            matches!(
                manager.execute(request(3, sink, None, false, None), &registry(), T).await.status,
                ActionStatus::Failed { .. }
            ),
            "{bad:?}"
        );
    }
}

#[test]
fn generated_rules_are_what_the_tools_expect() {
    let order = BlockOrder {
        id: ActionId::new("act-7"),
        kind: BlockKind::Internet,
        targets: vec![BlockTarget {
            device: None,
            mac: Some(MacAddr([0, 1, 2, 3, 4, 5])),
            ip: Some("192.168.1.5".parse().unwrap()),
        }],
        ttl_s: Some(90),
        expires_at: Some(T.plus_secs(90)),
    };
    let script = Nftables::apply_script(&order, true).unwrap();
    assert!(script.contains("add element inet kale nowan_mac { 00:01:02:03:04:05 timeout 90s }"));
    assert!(script.contains("add element inet kale nowan_ip4 { 192.168.1.5 timeout 90s }"));
    assert!(script.contains("add element bridge kale nowan_mac { 00:01:02:03:04:05 timeout 90s }"));
    assert!(
        !Nftables::apply_script(&order, false).unwrap().contains("bridge"),
        "kernels without that family"
    );
    assert!(Nftables::revert_script(&order, true).unwrap().contains("delete element bridge kale nowan_mac"));
    let rules = Iptables::rules(&order).unwrap();
    let first = rules[0].1.join(" ");
    assert_eq!(
        first,
        "-m mac --mac-source 00:01:02:03:04:05 -m time --datestop 2026-12-28T00:01:30 -m comment --comment act-7 -j KALE-NOWAN"
    );
}

type Lists = Arc<Mutex<(Value, Vec<String>, u32)>>;

/// Implements the parts of the AdGuard Home API that the driver uses, including basic auth.
async fn fake_adguard() -> (String, Lists) {
    let state: Lists = Arc::new(Mutex::new((
        json!({ "allowed_clients": null, "disallowed_clients": ["10.9.9.9"], "blocked_hosts": ["version.bind"] }),
        vec!["||keep.example^".into()],
        0,
    )));
    fn authorised(headers: &HeaderMap) -> bool {
        // admin:secret
        headers.get("authorization").is_some_and(|v| v == "Basic YWRtaW46c2VjcmV0")
    }
    let app = Router::new()
        .route(
            "/control/status",
            get(|h: HeaderMap| async move {
                if authorised(&h) { StatusCode::OK } else { StatusCode::UNAUTHORIZED }
            }),
        )
        .route("/control/access/list", get(|State(s): State<Lists>| async move { Json(s.lock().0.clone()) }))
        .route(
            "/control/access/set",
            post(|State(s): State<Lists>, h: HeaderMap, Json(v): Json<Value>| async move {
                if !authorised(&h) {
                    return StatusCode::FORBIDDEN;
                }
                s.lock().0 = v;
                StatusCode::OK
            }),
        )
        .route(
            "/control/filtering/status",
            get(|State(s): State<Lists>| async move {
                Json(json!({ "enabled": true, "user_rules": s.lock().1 }))
            }),
        )
        .route(
            "/control/filtering/set_rules",
            post(|State(s): State<Lists>, Json(v): Json<Value>| async move {
                s.lock().1 = serde_json::from_value(v["rules"].clone()).unwrap();
                StatusCode::OK
            }),
        )
        .with_state(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    (base, state)
}

#[tokio::test]
async fn adguard_driver_edits_lists_without_losing_other_entries() {
    let (base, state) = fake_adguard().await;
    let http = LocalHttp::new(Arc::new(EgressPolicy::default()), Duration::from_secs(5), None).unwrap();
    let driver = Arc::new(AdGuardHome::new(http.clone(), &base, "admin", "secret"));
    let mut manager = QuarantineManager::new(vec![driver], QuarantinePolicy::default());
    assert!(manager.prepare(&registry()).await[0].1.is_ok());
    let wrong = AdGuardHome::new(http, &base, "admin", "wrong");
    assert!(matches!(wrong.prepare(&[]).await, Err(EnforceError::Status { status: 401, .. })));

    manager
        .execute(request(1, ActionKind::BlockInternet, Some("iot-10"), true, Some(60)), &registry(), T)
        .await;
    let sink = ActionKind::DnsSinkhole { domain: "c2.evil.example".into() };
    manager.execute(request(2, sink, None, false, Some(60)), &registry(), T).await;
    assert_eq!(state.lock().0["disallowed_clients"], json!(["10.9.9.9", "192.168.1.10"]));
    assert_eq!(state.lock().0["blocked_hosts"], json!(["version.bind"]));
    assert_eq!(state.lock().1, ["||keep.example^", "||c2.evil.example^$important"]);
    assert_eq!(manager.tick(T.plus_secs(61)).await.len(), 2);
    assert_eq!(state.lock().0["disallowed_clients"], json!(["10.9.9.9"]));
    assert_eq!(state.lock().1, ["||keep.example^"]);
}

#[tokio::test]
async fn decoys_answer_like_the_real_service_and_report_the_visitor() {
    let (tx, mut rx) = mpsc::channel(8);
    let pot = Honeypot::start(&["127.0.0.1:0".parse().unwrap()], tx).await.unwrap();
    let mut visitor = TcpStream::connect(pot.addresses()[0]).await.unwrap();
    visitor.write_all(b"GET /cgi-bin/;wget HTTP/1.0\r\n\x00\x01").await.unwrap();
    let mut answer = Vec::new();
    visitor.read_to_end(&mut answer).await.unwrap();
    let touch = rx.recv().await.unwrap();
    assert_eq!(touch.source.to_string(), "127.0.0.1");
    assert_eq!(touch.port, pot.addresses()[0].port());
    assert_eq!(
        touch.preview.as_deref(),
        Some("GET /cgi-bin/;wget HTTP/1.0"),
        "control characters are dropped"
    );
    // A silent visitor is reported too.
    drop(TcpStream::connect(pot.addresses()[0]).await.unwrap());
    assert_eq!(rx.recv().await.unwrap().preview, None);
}
