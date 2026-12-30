#![allow(clippy::unwrap_used)]
//! Adapters talk to protocol-faithful servers over real sockets.

use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    routing::{post, put},
};
use base64::{Engine as _, prelude::BASE64_STANDARD};
use kale_core::{
    Device, DeviceClass, DeviceId, DeviceRegistry, EventKind, HomeMode, IncidentId, LocalizedText, Severity,
    Timestamp,
    event::{HazardKind, LockMethod, LockState, Situation, StreamReason, TamperKind},
    text::Lang,
    time::{ManualClock, SystemClock},
};
use kale_egress::{EgressPolicy, LocalHttp};
use kale_physical::{
    actuate::{ActuateError, Actuator, HomeActuator},
    ha::{self, HaConfig, HaEvent, HaReading, HaRest},
    mqtt::{self, MqttConfig, MqttEvent},
    notify::*,
    onvif::{self, OnvifClient, OnvifError},
    rtsp::{self, CameraMessage, RtspCamera},
    vision::{Frame, synth::Scene, vlm::*},
    z2m::{Z2mDecoder, Z2mOutput},
};
use kale_testkit::{broker::Broker, camera, eventually, home_assistant::HomeAssistant};
use parking_lot::Mutex;
use rand::SeedableRng;
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::mpsc, time::timeout};

const T: Timestamp = Timestamp(1_798_416_000_000);

fn policy() -> Arc<EgressPolicy> {
    Arc::new(EgressPolicy::default())
}
fn http() -> LocalHttp {
    LocalHttp::new(policy(), Duration::from_secs(5), None).unwrap()
}

fn registry() -> DeviceRegistry {
    let device = |id: &str, class, aliases: &[&str]| {
        let mut d = Device::new(id, LocalizedText::same(id), class);
        d.aliases = aliases.iter().map(|a| (*a).to_owned()).collect();
        d
    };
    let mut phone = device("phone", DeviceClass::Phone, &["device_tracker.pixel"]);
    phone.owner = Some("Deniz".into());
    DeviceRegistry::new(
        [
            device("door", DeviceClass::ContactSensor, &["Giriş Kapısı", "binary_sensor.front_door"]),
            device("motion", DeviceClass::MotionSensor, &["hol/hareket", "binary_sensor.hall_motion"]),
            device("vibration", DeviceClass::VibrationSensor, &["titresim"]),
            device("lock", DeviceClass::SmartLock, &["kilit", "lock.front"]),
            device("plug", DeviceClass::SmartPlug, &["priz", "switch.coffee"]),
            device("siren", DeviceClass::Siren, &["siren"]),
            device("cam", DeviceClass::IpCamera, &["camera.garden"]),
            phone,
        ],
        [],
    )
}

fn events(out: Vec<Z2mOutput>) -> Vec<EventKind> {
    out.into_iter().filter_map(|o| if let Z2mOutput::Event(e) = o { Some(e.kind) } else { None }).collect()
}

#[test]
fn zigbee2mqtt_payloads_become_events_once_per_change() {
    let registry = registry();
    let mut z2m = Z2mDecoder::new("zigbee2mqtt/");
    assert_eq!(z2m.subscription(), "zigbee2mqtt/#");
    let mut feed = |topic: &str, body: Value| z2m.decode(T, topic, body.to_string().as_bytes(), &registry);

    // Payloads as published by Aqara, Yale and Tuya devices.
    let open = json!({"battery":100,"contact":false,"device_temperature":24,"linkquality":156,"power_outage_count":12,"voltage":3055});
    let out = feed("zigbee2mqtt/Giriş Kapısı", open.clone());
    assert!(out.contains(&Z2mOutput::LinkQuality { device: "door".into(), lqi: 156 }));
    assert_eq!(events(out), [EventKind::Contact { open: true }]);
    let repeat = feed("zigbee2mqtt/Giriş Kapısı", open);
    assert_eq!(repeat.len(), 1, "a battery report must not reopen the door: {repeat:?}");
    assert_eq!(
        events(feed("zigbee2mqtt/hol/hareket", json!({"occupancy":true,"illuminance":12,"linkquality":120}))),
        [EventKind::Motion { active: true }]
    );
    let shaken = json!({"action":"vibration","angle":12,"strength":186,"vibration":true,"linkquality":102});
    assert_eq!(
        events(feed("zigbee2mqtt/titresim", shaken)),
        [EventKind::Tamper { kind: TamperKind::Vibration, intensity: 0.93 }]
    );
    let keypad = json!({"action":"unlock","action_source_name":"keypad","action_user":3,"battery":88,"lock_state":"unlocked","state":"UNLOCK"});
    assert_eq!(
        events(feed("zigbee2mqtt/kilit", keypad)),
        [EventKind::Lock { state: LockState::Unlocked, method: LockMethod::Keypad, user: Some("#3".into()) }]
    );
    let alarm = json!({"alarm_code":6,"lock_state":"locked","state":"LOCK"});
    assert!(matches!(
        events(feed("zigbee2mqtt/kilit", alarm))[..],
        [EventKind::Lock { state: LockState::Forced, .. }]
    ));
    assert_eq!(
        events(feed("zigbee2mqtt/priz", json!({"state":"ON","power":1200,"linkquality":88}))),
        [EventKind::Relay { on: true }]
    );

    // Things that must be ignored.
    assert!(feed("zigbee2mqtt/priz/set", json!({"state":"OFF"})).is_empty());
    assert!(feed("zigbee2mqtt/bridge/logging", json!({"level":"info"})).is_empty());
    assert!(feed("zigbee2mqtt/unknown", json!({"contact":false})).is_empty());
    assert!(feed("other/priz", json!({"state":"OFF"})).is_empty());
    assert!(z2m.decode(T, "zigbee2mqtt/priz", b"\xff not json", &registry).is_empty());

    // Availability in both notations.
    assert!(matches!(
        &events(z2m.decode(T, "zigbee2mqtt/priz/availability", b"{\"state\":\"offline\"}", &registry))[..],
        [EventKind::AdapterState { online: false, .. }]
    ));
    assert!(matches!(
        &events(z2m.decode(T, "zigbee2mqtt/priz/availability", b"online", &registry))[..],
        [EventKind::AdapterState { online: true, .. }]
    ));
    assert!(
        matches!(&events(z2m.decode(T, "zigbee2mqtt/bridge/state", b"{\"state\":\"offline\"}", &registry))[..], [EventKind::AdapterState { adapter, online: false, .. }] if adapter == "Zigbee2MQTT")
    );
}

/// Whether a door may be locked depends on these, so they count for detectors nobody has listed too.
#[test]
fn smoke_and_gas_are_noticed_through_either_route() {
    let registry = registry();
    let mut z2m = Z2mDecoder::new("zigbee2mqtt");
    let mut feed = |topic: &str, body: Value| z2m.decode(T, topic, body.to_string().as_bytes(), &registry);
    let hazard = |kind, active| EventKind::Hazard { kind, active };

    // A combined detector as published by Zigbee2MQTT, first on duty and then in a kitchen fire.
    let heard = |smoke, co| json!({"smoke":smoke,"carbon_monoxide":co,"battery":93,"battery_low":false,"linkquality":84,"test":false});
    let topic = "zigbee2mqtt/mutfak duman";
    assert_eq!(
        events(feed(topic, heard(false, false))),
        [hazard(HazardKind::Smoke, false), hazard(HazardKind::CarbonMonoxide, false)]
    );
    assert_eq!(events(feed(topic, heard(true, false))), [hazard(HazardKind::Smoke, true)]);
    assert_eq!(events(feed(topic, heard(true, false))), []);
    assert_eq!(events(feed(topic, heard(true, true))), [hazard(HazardKind::CarbonMonoxide, true)]);
    assert_eq!(events(feed(topic, heard(false, true))), [hazard(HazardKind::Smoke, false)]);
    assert_eq!(events(feed("zigbee2mqtt/kazan", json!({"gas":true}))), [hazard(HazardKind::Gas, true)]);
    // Air quality sensors report the same names as numbers.
    assert_eq!(events(feed("zigbee2mqtt/hava", json!({"gas":412,"smoke":0}))), []);

    let entity = "binary_sensor.kitchen_smoke";
    let map = |old: &str, new: &str| {
        let attributes = json!({"device_class":"smoke"});
        match ha::map_state(
            T,
            &state(entity, old, attributes.clone()),
            &state(entity, new, attributes),
            &registry,
        ) {
            Some(HaReading::Event(e)) => Some((e.device.unwrap(), e.kind)),
            other => panic!("{other:?}"),
        }
    };
    let id: DeviceId = "ha-binary_sensor-kitchen_smoke".into();
    assert_eq!(map("off", "on"), Some((id.clone(), hazard(HazardKind::Smoke, true))));
    assert_eq!(map("unavailable", "on"), Some((id.clone(), hazard(HazardKind::Smoke, true))));
    assert_eq!(map("unavailable", "off"), Some((id.clone(), hazard(HazardKind::Smoke, false))));
    let burnt = state(entity, "unavailable", json!({"device_class":"smoke"}));
    let smoking = state(entity, "on", json!({"device_class":"smoke"}));
    assert_eq!(ha::map_state(T, &smoking, &burnt, &registry), None, "silence is not an all-clear");
    assert!(ha::matters_at_once(&smoking) && !ha::matters_at_once(&state("light.hall", "on", json!({}))));
    let found = ha::discover(&[smoking]);
    assert_eq!((&found[0].id, found[0].class), (&id, DeviceClass::SmokeDetector));
}

#[test]
fn the_bridge_inventory_is_classified_by_capability() {
    let expose = |property: &str| json!({"type":"binary","name":property,"property":property,"access":1});
    let list = json!([
        {"ieee_address":"0x00124b0024c1","type":"Coordinator","friendly_name":"Coordinator"},
        {"ieee_address":"0x00158d0001","type":"EndDevice","friendly_name":"Balkon","definition":{"vendor":"Aqara","exposes":[expose("battery"), expose("contact")]}},
        {"ieee_address":"0x00158d0002","type":"EndDevice","friendly_name":"Kilit","definition":{"vendor":"Yale","exposes":[{"type":"lock","features":[expose("state")]}]}},
        {"ieee_address":"0x00158d0003","type":"Router","friendly_name":"Priz","definition":{"vendor":"Tuya","exposes":[{"type":"switch","features":[expose("state")]}]}},
        {"ieee_address":"0x00158d0004","type":"EndDevice","friendly_name":"Eski","disabled":true},
        {"ieee_address":"0x00158d0005","type":"EndDevice","friendly_name":"Mutfak","definition":{"vendor":"frient","exposes":[expose("smoke"), expose("warning")]}},
    ]);
    let out = Z2mDecoder::new("z").decode(T, "z/bridge/devices", list.to_string().as_bytes(), &registry());
    let [Z2mOutput::Inventory(devices)] = &out[..] else { panic!("{out:?}") };
    let found: Vec<_> =
        devices.iter().map(|d| (d.id.as_str(), d.class, d.perimeter, d.vendor.as_deref())).collect();
    assert_eq!(
        found,
        [
            ("zb-00158d0001", DeviceClass::ContactSensor, true, Some("Aqara")),
            ("zb-00158d0002", DeviceClass::SmartLock, true, Some("Yale")),
            ("zb-00158d0003", DeviceClass::SmartPlug, false, Some("Tuya")),
            ("zb-00158d0005", DeviceClass::SmokeDetector, false, Some("frient")),
        ]
    );
}

async fn next<T>(rx: &mut mpsc::Receiver<T>) -> T {
    timeout(Duration::from_secs(8), rx.recv()).await.expect("no message in time").expect("channel closed")
}

#[tokio::test]
async fn mqtt_authenticates_subscribes_publishes_and_reconnects() {
    let broker = Broker::start(Some(("kale", "gizli"))).await;
    let cfg = MqttConfig {
        port: broker.address.port(),
        username: Some("kale".into()),
        password: Some("gizli".into()),
        ..MqttConfig::default()
    };
    let (tx, mut rx) = mpsc::channel(32);
    let link =
        mqtt::connect(&cfg, &policy(), vec!["zigbee2mqtt/#".into(), "kale/#".into()], tx).await.unwrap();
    assert_eq!(next(&mut rx).await, MqttEvent::Connected);
    eventually("subscriptions", || (broker.subscriptions().len() == 2).then_some(())).await;
    broker.publish("zigbee2mqtt/door", "{\"contact\":false}");
    broker.publish("elsewhere/door", "x");
    assert_eq!(
        next(&mut rx).await,
        MqttEvent::Message { topic: "zigbee2mqtt/door".into(), payload: b"{\"contact\":false}".to_vec() }
    );
    link.publisher().publish("zigbee2mqtt/kilit/set", "{\"state\":\"LOCK\"}", false).await.unwrap();
    eventually("published command", || {
        broker.received().iter().any(|(t, _)| t == "zigbee2mqtt/kilit/set").then_some(())
    })
    .await;
    assert!(
        matches!(next(&mut rx).await, MqttEvent::Message { topic, .. } if topic == "zigbee2mqtt/kilit/set")
    );

    broker.kick_all();
    assert!(matches!(next(&mut rx).await, MqttEvent::Disconnected(_)));
    assert_eq!(next(&mut rx).await, MqttEvent::Connected);
    eventually("subscriptions restored", || (broker.subscriptions().len() == 2).then_some(())).await;
    broker.publish("kale/rf/ble", "again");
    assert!(matches!(next(&mut rx).await, MqttEvent::Message { topic, .. } if topic == "kale/rf/ble"));

    let public = MqttConfig { host: "203.0.113.5".into(), ..cfg };
    let (tx, _rx) = mpsc::channel(1);
    assert!(mqtt::connect(&public, &policy(), vec![], tx).await.is_err(), "public brokers are refused");
}

/// A broker behind TLS with a certificate from the household's own authority.
#[tokio::test]
async fn mqtt_over_tls_verifies_the_broker() {
    use tokio_rustls::rustls::{
        ServerConfig,
        crypto::aws_lc_rs,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    };
    let made = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let ca_file = dir.path().join("ca.pem");
    std::fs::write(&ca_file, made.cert.pem()).unwrap();
    let config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from_pem_slice(made.cert.pem().as_bytes()).unwrap()],
            PrivateKeyDer::from_pem_slice(made.signing_key.serialize_pem().as_bytes()).unwrap(),
        )
        .unwrap();
    let broker = Broker::start(None).await;
    let (inner, listener) = (broker.address, TcpListener::bind("127.0.0.1:0").await.unwrap());
    let port = listener.local_addr().unwrap().port();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else { return };
                let mut plain = tokio::net::TcpStream::connect(inner).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut tls, &mut plain).await;
            });
        }
    });

    let cfg = MqttConfig {
        host: "localhost".into(),
        port,
        tls: true,
        ca_file: Some(ca_file),
        ..MqttConfig::default()
    };
    let (tx, mut rx) = mpsc::channel(8);
    let link = mqtt::connect(&cfg, &policy(), vec!["#".into()], tx).await.unwrap();
    assert_eq!(next(&mut rx).await, MqttEvent::Connected);
    link.publisher().publish("kale/status", "awake", true).await.unwrap();
    assert_eq!(broker.received(), [("kale/status".to_owned(), b"awake".to_vec())], "confirmed means arrived");

    // Without the household's certificate the broker could be anybody.
    let (tx, mut rx) = mpsc::channel(8);
    let _stranger = mqtt::connect(&MqttConfig { ca_file: None, ..cfg }, &policy(), vec![], tx).await.unwrap();
    assert!(tokio::time::timeout(Duration::from_secs(2), rx.recv()).await.is_err());
}

#[tokio::test]
async fn a_command_that_never_reached_the_broker_is_a_failure() {
    let broker = Broker::start(None).await;
    let cfg = MqttConfig { port: broker.address.port(), ..MqttConfig::default() };
    let (tx, mut rx) = mpsc::channel(8);
    let link = mqtt::connect(&cfg, &policy(), vec![], tx).await.unwrap();
    assert_eq!(next(&mut rx).await, MqttEvent::Connected);
    let publisher = link.publisher();
    for bad in ["", "zigbee2mqtt/+/set", "a/#"] {
        assert!(publisher.publish(bad, "x", false).await.is_err(), "{bad:?}");
    }
    let address = broker.address;
    drop(broker);
    assert!(matches!(next(&mut rx).await, MqttEvent::Disconnected(_)));
    // Sent into the void, and delivered after all because the broker comes back in time.
    let late = tokio::spawn({
        let publisher = publisher.clone();
        async move { publisher.publish("zigbee2mqtt/kilit/set", "LOCK", false).await }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let broker = Broker::start_at(address, None).await;
    late.await.unwrap().unwrap();
    assert_eq!(broker.received().len(), 1);
    // Once the link is gone there is nobody to deliver it.
    drop(link);
    assert!(publisher.publish("zigbee2mqtt/kilit/set", "LOCK", false).await.is_err());
}

fn state(entity: &str, state: &str, attributes: Value) -> Value {
    json!({"entity_id": entity, "state": state, "attributes": attributes, "last_changed": "2026-12-28T00:00:00+00:00"})
}

#[tokio::test]
async fn home_assistant_session_survives_a_restart() {
    let door = json!({"device_class":"door","friendly_name":"Giriş"});
    let server =
        HomeAssistant::start("token-1", json!([state("binary_sensor.front_door", "off", door.clone())]))
            .await;
    let (tx, mut rx) = mpsc::channel(32);
    let cfg = HaConfig { url: server.url.clone(), token: "token-1".into(), ca_file: None };
    let _link = ha::connect(cfg, policy(), tx);
    assert_eq!(next(&mut rx).await, HaEvent::Connected);
    assert!(matches!(next(&mut rx).await, HaEvent::States(s) if s.len() == 1));
    eventually("subscription", || (server.subscribers() == 1).then_some(())).await;

    server.push_state(
        state("binary_sensor.front_door", "off", door.clone()),
        state("binary_sensor.front_door", "on", door.clone()),
    );
    let HaEvent::StateChanged { old, new } = next(&mut rx).await else { panic!() };
    let reading = ha::map_state(T, &old, &new, &registry()).unwrap();
    assert!(
        matches!(reading, HaReading::Event(e) if e.kind == EventKind::Contact { open: true } && e.device == Some("door".into()))
    );

    server.drop_connections();
    assert!(matches!(next(&mut rx).await, HaEvent::Disconnected(_)));
    assert_eq!(next(&mut rx).await, HaEvent::Connected);
}

#[tokio::test]
async fn a_wrong_home_assistant_token_is_reported_as_such() {
    let server = HomeAssistant::start("right", json!([])).await;
    let (tx, mut rx) = mpsc::channel(8);
    let _link =
        ha::connect(HaConfig { url: server.url.clone(), token: "wrong".into(), ca_file: None }, policy(), tx);
    assert!(matches!(next(&mut rx).await, HaEvent::Disconnected(reason) if reason.contains("token")));
}

#[test]
fn home_assistant_states_are_mapped_carefully() {
    let registry = registry();
    let map = |entity: &str, old: &str, new: &str, attributes: Value| {
        ha::map_state(T, &state(entity, old, attributes.clone()), &state(entity, new, attributes), &registry)
    };
    let kind = |r: Option<HaReading>| match r {
        Some(HaReading::Event(e)) => Some(e.kind),
        _ => None,
    };
    let motion = json!({"device_class":"motion"});
    assert_eq!(
        kind(map("binary_sensor.hall_motion", "off", "on", motion.clone())),
        Some(EventKind::Motion { active: true })
    );
    assert_eq!(map("binary_sensor.hall_motion", "on", "on", motion.clone()), None);
    assert_eq!(
        map("binary_sensor.hall_motion", "unavailable", "on", motion.clone()),
        None,
        "coming back is not motion"
    );
    assert_eq!(map("binary_sensor.not_ours", "off", "on", motion), None);
    assert_eq!(
        kind(map("lock.front", "locked", "unlocked", json!({"changed_by":"keypad"}))),
        Some(EventKind::Lock { state: LockState::Unlocked, method: LockMethod::Keypad, user: None })
    );
    assert_eq!(
        kind(map("camera.garden", "idle", "unavailable", json!({}))),
        Some(EventKind::CameraStream { online: false, reason: StreamReason::Timeout })
    );
    assert_eq!(
        kind(map("camera.garden", "unavailable", "idle", json!({}))),
        Some(EventKind::CameraStream { online: true, reason: StreamReason::Connected })
    );
    assert!(
        matches!(kind(map("person.ada", "not_home", "home", json!({"friendly_name":"Ada"}))), Some(EventKind::Presence { person, home: true, .. }) if person == "Ada")
    );
    assert!(
        matches!(kind(map("device_tracker.pixel", "home", "not_home", json!({}))), Some(EventKind::Presence { person, home: false, .. }) if person == "Deniz")
    );
    assert_eq!(
        map("alarm_control_panel.home", "disarmed", "armed_away", json!({})),
        Some(HaReading::Mode(HomeMode::Away))
    );
    assert_eq!(kind(map("switch.coffee", "off", "on", json!({}))), Some(EventKind::Relay { on: true }));

    let found = ha::discover(&[
        state("binary_sensor.balcony", "off", json!({"device_class":"door","friendly_name":"Balkon"})),
        state("lock.front", "locked", json!({})),
        state("light.hall", "on", json!({})),
    ]);
    assert_eq!(
        found.iter().map(|d| (d.id.as_str(), d.name.tr.as_str(), d.class)).collect::<Vec<_>>(),
        [
            ("ha-binary_sensor-balcony", "Balkon", DeviceClass::ContactSensor),
            ("ha-lock-front", "lock.front", DeviceClass::SmartLock),
        ]
    );
}

#[tokio::test]
async fn doors_and_sirens_are_reached_through_either_route() {
    let server = HomeAssistant::start("t", json!([])).await;
    let broker = Broker::start(None).await;
    let (tx, mut rx) = mpsc::channel(8);
    let cfg = MqttConfig { port: broker.address.port(), ..MqttConfig::default() };
    let link = mqtt::connect(&cfg, &policy(), vec![], tx).await.unwrap();
    assert_eq!(next(&mut rx).await, MqttEvent::Connected);
    let rest = HaRest::new(&HaConfig { url: server.url.clone(), token: "t".into(), ca_file: None }, policy())
        .unwrap();
    let registry = registry();
    let device = |id: &str| registry.get(&id.into()).unwrap().clone();

    let via_mqtt = HomeActuator { ha: None, mqtt: Some((link.publisher(), "zigbee2mqtt".into())) };
    assert_eq!(
        via_mqtt.lock(&device("lock")).await.unwrap(),
        "PUBLISH zigbee2mqtt/kilit/set {\"state\":\"LOCK\"}"
    );
    via_mqtt.siren(&device("siren"), true).await.unwrap();
    let sent = eventually("commands", || (broker.received().len() == 2).then(|| broker.received())).await;
    assert_eq!(sent[1].0, "zigbee2mqtt/siren/set");
    assert_eq!(serde_json::from_slice::<Value>(&sent[1].1).unwrap()["warning"]["mode"], "burglar");

    let via_ha = HomeActuator { ha: Some(rest), mqtt: None };
    via_ha.lock(&device("lock")).await.unwrap();
    assert_eq!(server.calls(), [("lock".into(), "lock".into(), json!({"entity_id":"lock.front"}))]);
    assert!(matches!(via_ha.siren(&device("siren"), true).await, Err(ActuateError::NoRoute(_))));
    assert!(matches!(via_ha.lock(&device("plug")).await, Err(ActuateError::NoRoute(_))));
}

type Log = Arc<Mutex<Vec<(String, HeaderMap, Bytes)>>>;

async fn serve(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    url
}

fn notification() -> Notification {
    Notification {
        id: "KB-000007/1".into(),
        at: T,
        severity: Severity::Critical,
        title: LocalizedText::new("Zorla giriş", "Forced entry"),
        body: LocalizedText::new("03:01 · Kapı <zorlandı>\n→ Kilitlendi", "03:01 · Door <forced>\n→ Locked"),
        incident: Some(IncidentId::new("KB-000007")),
    }
}

#[tokio::test]
async fn notifications_reach_home_assistant_matrix_and_webhooks() {
    let log: Log = Log::default();
    let app =
        Router::new()
            .route(
                "/_matrix/client/v3/rooms/{room}/send/m.room.message/{txn}",
                put(
                    |State(l): State<Log>,
                     Path((room, txn)): Path<(String, String)>,
                     h: HeaderMap,
                     b: Bytes| async move {
                        l.lock().push((format!("{room}|{txn}"), h, b));
                        Json(json!({"event_id":"$1"}))
                    },
                ),
            )
            .route(
                "/hook",
                post(|State(l): State<Log>, h: HeaderMap, b: Bytes| async move {
                    let mut log = l.lock();
                    log.push(("hook".into(), h, b));
                    // The first two attempts fail the way an overloaded server does.
                    if log.iter().filter(|(k, ..)| k == "hook").count() < 3 {
                        StatusCode::SERVICE_UNAVAILABLE
                    } else {
                        StatusCode::NO_CONTENT
                    }
                }),
            )
            .route(
                "/refuse",
                post(|State(l): State<Log>, h: HeaderMap, b: Bytes| async move {
                    l.lock().push(("refuse".into(), h, b));
                    StatusCode::FORBIDDEN
                }),
            )
            .with_state(log.clone());
    let base = serve(app).await;
    let server = HomeAssistant::start("t", json!([])).await;
    let rest = HaRest::new(&HaConfig { url: server.url.clone(), token: "t".into(), ca_file: None }, policy())
        .unwrap();
    let hub = NotificationHub::new(vec![
        Arc::new(HomeAssistantChannel { rest, service: "mobile_app_phone".into(), lang: Lang::Tr }),
        Arc::new(MatrixChannel {
            http: http(),
            homeserver: base.clone(),
            room: "!ev:kale.local".into(),
            token: "m".into(),
            lang: Lang::En,
        }),
        Arc::new(WebhookChannel {
            http: http(),
            url: format!("{base}/hook"),
            secret: Some("anahtar".into()),
        }),
        Arc::new(WebhookChannel { http: http(), url: format!("{base}/refuse"), secret: None }),
        Arc::new(WebhookChannel { http: http(), url: "https://203.0.113.9/collect".into(), secret: None }),
    ]);
    let n = notification();
    let results = hub.deliver(&n).await;
    let summary: Vec<_> =
        results.iter().map(|d| (d.channel.as_str(), d.attempts, d.error.is_none())).collect();
    assert_eq!(
        summary,
        [
            ("home-assistant", 1, true),
            ("matrix", 1, true),
            ("webhook", 3, true),
            ("webhook", 1, false),
            ("webhook", 1, false)
        ]
    );
    assert!(results[4].error.as_ref().unwrap().contains("outside the local network"));

    let (domain, service, body) = server.calls().remove(0);
    assert_eq!(
        (domain.as_str(), service.as_str(), &body["title"]),
        ("notify", "mobile_app_phone", &json!("Zorla giriş"))
    );
    assert_eq!(body["data"]["tag"], "KB-000007");
    assert_eq!(body["data"]["push"]["sound"]["critical"], 1);

    let log = log.lock();
    let (key, headers, body) = log.iter().find(|(k, ..)| k.starts_with('!')).unwrap();
    assert_eq!(key, "!ev:kale.local|KB-000007/1", "identifiers survive URL encoding");
    assert_eq!(headers["authorization"], "Bearer m");
    let message: Value = serde_json::from_slice(body).unwrap();
    assert_eq!(message["body"], "Forced entry\n03:01 · Door <forced>\n→ Locked");
    assert!(message["formatted_body"].as_str().unwrap().contains("Door &lt;forced&gt;<br>"));

    let hooks: Vec<_> = log.iter().filter(|(k, ..)| k == "hook").collect();
    assert!(hooks.iter().all(|(_, h, _)| h["idempotency-key"] == "KB-000007/1"));
    let (_, headers, body) = hooks[2];
    assert_eq!(headers["x-kale-signature"], webhook_signature("anahtar", T.0, body).as_str());
    assert_ne!(headers["x-kale-signature"], webhook_signature("başka", T.0, body).as_str());
    assert_eq!(serde_json::from_slice::<Notification>(body).unwrap(), n);
}

#[test]
fn webhook_signature_matches_an_independent_implementation() {
    // printf '1700000000.{"a":1}' | openssl dgst -sha256 -hmac secret
    assert_eq!(
        webhook_signature("secret", 1_700_000_000, b"{\"a\":1}"),
        include_str!("data/webhook_signature.txt").trim()
    );
}

/// ONVIF camera whose clock is one hour slow and which insists on a valid password digest.
async fn fake_onvif() -> String {
    #[derive(Clone)]
    struct Cam(Arc<Mutex<String>>);
    async fn answer(State(cam): State<Cam>, body: String) -> (StatusCode, String) {
        let doc = roxmltree::Document::parse(&body).unwrap();
        let text = |name: &str| {
            doc.descendants()
                .find(|n| n.tag_name().name() == name)
                .and_then(|n| n.text())
                .unwrap_or_default()
                .to_owned()
        };
        let envelope = |inner: &str| {
            format!(
                r#"<?xml version="1.0"?><SOAP-ENV:Envelope xmlns:SOAP-ENV="http://www.w3.org/2003/05/soap-envelope" xmlns:tt="http://www.onvif.org/ver10/schema" xmlns:trt="http://www.onvif.org/ver10/media/wsdl"><SOAP-ENV:Body>{inner}</SOAP-ENV:Body></SOAP-ENV:Envelope>"#
            )
        };
        if body.contains("GetSystemDateAndTime") {
            return (
                StatusCode::OK,
                envelope(
                    "<R><tt:UTCDateTime><tt:Time><tt:Hour>23</tt:Hour><tt:Minute>0</tt:Minute><tt:Second>0</tt:Second></tt:Time><tt:Date><tt:Year>2026</tt:Year><tt:Month>12</tt:Month><tt:Day>27</tt:Day></tt:Date></tt:UTCDateTime></R>",
                ),
            );
        }
        let nonce = BASE64_STANDARD.decode(text("Nonce")).unwrap();
        let valid = text("Username") == "admin"
            && text("Created").starts_with("2026-12-27T23:00:00")
            && text("Password") == onvif::password_digest(&nonce, &text("Created"), "şifre&1");
        if !valid {
            return (
                StatusCode::BAD_REQUEST,
                envelope(
                    "<SOAP-ENV:Fault><SOAP-ENV:Reason><SOAP-ENV:Text>Sender not authorized</SOAP-ENV:Text></SOAP-ENV:Reason></SOAP-ENV:Fault>",
                ),
            );
        }
        let base = cam.0.lock().clone();
        let profile = |token: &str, w: u32, h: u32, enc: &str| {
            format!(
                r#"<trt:Profiles token="{token}" fixed="true"><tt:Name>{token}</tt:Name><tt:VideoEncoderConfiguration token="v"><tt:Encoding>{enc}</tt:Encoding><tt:Resolution><tt:Width>{w}</tt:Width><tt:Height>{h}</tt:Height></tt:Resolution></tt:VideoEncoderConfiguration></trt:Profiles>"#
            )
        };
        let inner = if body.contains("GetCapabilities") {
            format!("<R><tt:Media><tt:XAddr>{base}/onvif/media</tt:XAddr></tt:Media></R>")
        } else if body.contains("GetProfiles") {
            [
                profile("main", 2560, 1440, "H265"),
                profile("sub&amp;1", 640, 360, "H264"),
                profile("thumb", 160, 90, "JPEG"),
                profile("mid", 1280, 720, "H264"),
            ]
            .concat()
        } else {
            format!(
                "<R><trt:MediaUri><tt:Uri>rtsp://192.168.1.20/{}</tt:Uri></trt:MediaUri></R>",
                text("ProfileToken").replace('&', "_")
            )
        };
        (StatusCode::OK, envelope(&inner))
    }
    let cam = Cam(Arc::default());
    let app = Router::new()
        .route("/onvif/device_service", post(answer))
        .route("/onvif/media", post(answer))
        .with_state(cam.clone());
    let base = serve(app).await;
    cam.0.lock().clone_from(&base);
    base
}

#[tokio::test]
async fn onvif_cameras_reveal_their_best_stream() {
    let base = fake_onvif().await;
    // Real time is 2026-12-28T00:00:00Z; the camera thinks it is an hour earlier.
    let clock = Arc::new(ManualClock::new(T));
    let client =
        OnvifClient::new(http(), &format!("{base}/onvif/device_service"), "admin", "şifre&1", clock.clone());
    assert_eq!(client.profiles().await.unwrap().len(), 4);
    assert_eq!(client.best_stream().await.unwrap(), "rtsp://192.168.1.20/sub_1");
    let wrong = OnvifClient::new(http(), &format!("{base}/onvif/device_service"), "admin", "yanlış", clock);
    assert!(
        matches!(wrong.profiles().await, Err(OnvifError::Fault { status: 400, reason }) if reason == "Sender not authorized")
    );
}

#[tokio::test]
async fn onvif_discovery_collects_answers() {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = [0u8; 4096];
        let (len, from) = socket.recv_from(&mut buffer).await.unwrap();
        assert!(String::from_utf8_lossy(&buffer[..len]).contains("NetworkVideoTransmitter"));
        socket.send_to(b"garbage", from).await.unwrap();
        let xml = r#"<?xml version="1.0"?><e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"><e:Body><d:ProbeMatches><d:ProbeMatch><d:Scopes>onvif://www.onvif.org/type/video_encoder onvif://www.onvif.org/name/Bah%20Kamera onvif://www.onvif.org/hardware/DS-2CD</d:Scopes><d:XAddrs>http://127.0.0.1/onvif/device_service http://[::1]/onvif/device_service</d:XAddrs></d:ProbeMatch></d:ProbeMatches></e:Body></e:Envelope>"#;
        socket.send_to(xml.as_bytes(), from).await.unwrap();
    });
    let found = onvif::discover_at(address, Duration::from_millis(400)).await.unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(
        (found[0].name.as_deref(), found[0].hardware.as_deref(), found[0].services.len()),
        (Some("Bah Kamera"), Some("DS-2CD"), 2)
    );
}

#[tokio::test]
async fn rtsp_video_is_decoded_and_outages_are_noticed() {
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(1);
    let images: Vec<Vec<u8>> = (0..8)
        .map(|i| {
            let mut scene = Scene::quiet(0.8);
            scene.noise = 1.0;
            scene.time = i as f32;
            scene.render(&mut rng).data().to_vec()
        })
        .collect();
    let camera =
        camera::Camera::start(camera::encode_h264(320, 180, &images), 20, Some(("admin", "p@ss"))).await;
    let setup = RtspCamera {
        device: "cam".into(),
        url: camera.url(),
        username: Some("admin".into()),
        password: Some("p@ss".into()),
        fps: 10.0,
    };
    let (tx, mut rx) = mpsc::channel(64);
    let link = rtsp::watch(setup.clone(), policy(), Arc::new(SystemClock), tx);
    assert!(matches!(
        next(&mut rx).await,
        CameraMessage::Health { online: true, reason: StreamReason::Connected, .. }
    ));
    let mut frames = 0;
    while frames < 4 {
        let CameraMessage::Frame { frame, .. } = next(&mut rx).await else { panic!() };
        assert_eq!((frame.width(), frame.height()), (320, 180));
        let luma = frame.analysis_copy(320, 180);
        let error = images
            .iter()
            .map(|i| {
                i.iter().zip(&luma).map(|(a, b)| f64::from(a.abs_diff(*b))).sum::<f64>() / luma.len() as f64
            })
            .fold(f64::MAX, f64::min);
        assert!(error < 12.0, "decoded picture differs by {error} grey levels");
        frames += 1;
    }

    camera.set_power(false);
    loop {
        if let CameraMessage::Health { online, .. } = next(&mut rx).await {
            assert!(!online);
            break;
        }
    }
    camera.set_power(true);
    loop {
        if let CameraMessage::Health { online, .. } = next(&mut rx).await {
            assert!(online);
            break;
        }
    }
    assert_eq!(camera.sessions(), 2);
    drop(link);

    // Wrong credentials never come online.
    let (tx, mut rx) = mpsc::channel(8);
    let _link = rtsp::watch(
        RtspCamera { password: Some("nope".into()), ..setup },
        policy(),
        Arc::new(SystemClock),
        tx,
    );
    assert!(timeout(Duration::from_millis(700), rx.recv()).await.is_err());
}

#[tokio::test]
async fn the_vision_language_model_is_asked_properly_and_failures_are_contained() {
    let seen: Arc<Mutex<Option<Value>>> = Arc::default();
    let app = Router::new()
        .route("/api/chat", post(|State(s): State<Arc<Mutex<Option<Value>>>>, Json(body): Json<Value>| async move {
            let broken = body["model"] == "broken";
            *s.lock() = Some(body);
            if broken { return (StatusCode::OK, Json(json!({"message":{"content":"I am a teapot"}}))) }
            let content = json!({"situation":"courier","confidence":0.93,"reason_tr":"Elinde kutu var","reason_en":"Holding a box"}).to_string();
            (StatusCode::OK, Json(json!({"model":"m","message":{"role":"assistant","content":content},"done":true})))
        }))
        .with_state(seen.clone());
    let url = serve(app).await;
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(1);
    let frames = [Scene::quiet(0.9).render(&mut rng), Scene::quiet(0.9).render(&mut rng)];
    let ask = |model: &str, url: &str| Vlm::new(http(), VlmConfig { url: url.into(), model: model.into() });
    let opinion = ask("m", &url).ask(&frames).await.unwrap();
    assert_eq!((opinion.situation, opinion.confidence), (Situation::Courier, 0.93));
    let request = seen.lock().take().unwrap();
    let images = request["messages"][0]["images"].as_array().unwrap();
    assert_eq!(images.len(), 2);
    let jpeg = BASE64_STANDARD.decode(images[0].as_str().unwrap()).unwrap();
    assert_eq!(Frame::from_jpeg(&jpeg).unwrap().width(), 320);
    assert_eq!((&request["stream"], &request["format"]["type"]), (&json!(false), &json!("object")));

    assert!(matches!(ask("broken", &url).ask(&frames).await, Err(VlmError::Answer(_))));
    assert!(matches!(ask("m", "http://127.0.0.1:1").ask(&frames).await, Err(VlmError::Egress(_))));
    assert!(
        matches!(ask("m", "https://198.51.100.1").ask(&frames).await, Err(VlmError::Egress(_))),
        "cloud models are out of reach"
    );
}
