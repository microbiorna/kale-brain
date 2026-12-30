#![allow(clippy::unwrap_used)]
//! The running service, seen from the outside: HTTP, WebSocket, adapters, restarts, command line.

use futures_util::StreamExt;
use kale_core::ledger::{EvidenceBundle, verify_bundle};
use kale_physical::vision::synth::Scene;
use kale_server::{
    config::Config,
    service::{Options, Service},
};
use kale_testkit::{broker::Broker, camera, eventually, home_assistant::HomeAssistant};
use reqwest::{Client, StatusCode, header};
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader},
    path::Path,
    process::{Command, Stdio},
    time::Duration,
};
use tokio::{net::TcpStream, time::timeout};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async, tungstenite::client::IntoClientRequest,
};

struct Kale {
    service: Service,
    base: String,
    http: Client,
}

const DEMO: Options = Options { demo: true, require_auth: false, seed: 1, hour: None };
const LIVE: Options = Options { demo: false, ..DEMO };

async fn start(dir: &Path, extra: &str, options: Options) -> Kale {
    let text = format!(
        "[server]\nlisten = \"127.0.0.1:0\"\ndata_dir = {:?}\ndashboard_dir = {:?}\n{extra}",
        dir.join("data"),
        dir.join("dist")
    );
    let service = Service::start(&Config::parse(&text).unwrap(), options).await.unwrap();
    let base = format!("{}://{}", if service.secure { "https" } else { "http" }, service.address);
    let http = Client::builder()
        .cookie_provider(std::sync::Arc::new(Jar::default()))
        .tls_danger_accept_invalid_certs(true)
        .build()
        .unwrap();
    Kale { service, base, http }
}

/// The one cookie we need, without pulling in a cookie library.
#[derive(Default)]
struct Jar(parking_lot::Mutex<Option<header::HeaderValue>>);

impl reqwest::cookie::CookieStore for Jar {
    fn set_cookies(&self, headers: &mut dyn Iterator<Item = &header::HeaderValue>, _: &reqwest::Url) {
        for value in headers {
            let pair = value.to_str().unwrap().split(';').next().unwrap().to_owned();
            *self.0.lock() = Some(pair.parse().unwrap());
        }
    }
    fn cookies(&self, _: &reqwest::Url) -> Option<header::HeaderValue> {
        self.0.lock().clone()
    }
}

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

impl Kale {
    async fn get(&self, path: &str) -> reqwest::Response {
        self.http.get(format!("{}{path}", self.base)).send().await.unwrap()
    }
    async fn json(&self, path: &str) -> Value {
        let response = self.get(path).await;
        assert_eq!(response.status(), 200, "{path}");
        response.json().await.unwrap()
    }
    async fn post(&self, path: &str, body: Value) -> reqwest::Response {
        self.http
            .post(format!("{}{path}", self.base))
            .header("origin", &self.base)
            .json(&body)
            .send()
            .await
            .unwrap()
    }
    async fn command(&self, body: Value) -> StatusCode {
        self.post("/api/command", body).await.status()
    }
    async fn snapshot(&self) -> Value {
        self.json("/api/snapshot").await["data"].take()
    }
    async fn live(&self) -> Socket {
        let mut request =
            format!("{}/api/live", self.base.replacen("http", "ws", 1)).into_client_request().unwrap();
        request.headers_mut().insert("origin", self.base.parse().unwrap());
        connect_async(request).await.unwrap().0
    }
    /// Polls the snapshot until something is true.
    async fn until(&self, what: &str, check: impl Fn(&Value) -> bool) -> Value {
        for _ in 0..200 {
            let s = self.snapshot().await;
            if check(&s) {
                return s;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("timed out waiting for {what}");
    }
}

/// Reads live messages until one of the given kind satisfies the check.
async fn wait_for(socket: &mut Socket, kind: &str, check: impl Fn(&Value) -> bool) -> Value {
    timeout(Duration::from_secs(60), async {
        loop {
            let message = socket.next().await.unwrap().unwrap();
            let Ok(text) = message.to_text() else { continue };
            let Ok(mut value) = serde_json::from_str::<Value>(text) else { continue };
            if value["type"] == kind && check(&value["data"]) {
                return value["data"].take();
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no {kind} message in time"))
}

#[tokio::test(flavor = "multi_thread")]
async fn the_demo_plays_an_attack_live_and_everything_is_reversible() {
    let dir = tempfile::tempdir().unwrap();
    let kale = start(dir.path(), "", DEMO).await;
    let health = kale.json("/api/health").await;
    assert_eq!(
        (&health["demo"], &health["auth_required"], &health["signed_in"]),
        (&json!(true), &json!(false), &json!(true))
    );
    let mut live = kale.live().await;
    let first = wait_for(&mut live, "snapshot", |_| true).await;
    // The twin starts at the present hour, and in the evening a visitor's phone is on the Wi-Fi too.
    let known = first["devices"].as_array().unwrap().iter().filter(|d| d["trust"] != "unknown").count();
    assert_eq!(known, 34);
    assert!(first["events"].as_array().unwrap().iter().all(|e| e["summary"]["tr"].is_string()));
    assert_eq!(kale.json("/api/scenarios").await.as_array().unwrap().len(), 4);
    wait_for(&mut live, "pulse", |p| p["flows"].as_array().is_some_and(|f| !f.is_empty())).await;

    assert_eq!(
        kale.post("/api/scenarios/iot_lateral?speed=8", json!({})).await.status(),
        StatusCode::ACCEPTED
    );
    assert_eq!(kale.post("/api/scenarios/iot_lateral", json!({})).await.status(), StatusCode::CONFLICT);
    assert_eq!(kale.post("/api/scenarios/world_war", json!({})).await.status(), StatusCode::BAD_REQUEST);
    let incident =
        wait_for(&mut live, "incident", |i| i["rule"] == "KC-003" && i["status"] == "contained").await;
    assert_eq!(incident["severity"], "critical");
    let report = wait_for(&mut live, "scenario", |s| s["phase"] == "finished").await;
    assert_eq!(report["report"]["passed"], true, "{report:#}");

    // One click frees the plug again.
    let state = kale.snapshot().await;
    let block = state["blocks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["devices"][0] == "plug-coffee")
        .expect("quarantined")
        .clone();
    assert_eq!(block["auto"], true);
    assert_eq!(
        kale.command(json!({ "type": "release", "action": block["id"] })).await,
        StatusCode::NO_CONTENT
    );
    let after = wait_for(&mut live, "household", |h| h["blocks"].as_array().unwrap().is_empty()).await;
    assert!(after["devices"].is_array());
    assert_eq!(
        kale.command(json!({ "type": "release", "action": block["id"] })).await,
        StatusCode::NOT_FOUND
    );
    let refused = kale.post("/api/command", json!({ "type": "release", "acton": "typo" })).await.status();
    assert_eq!(refused, StatusCode::UNPROCESSABLE_ENTITY);

    // Evidence leaves the building in a form that proves itself.
    let id = incident["id"].as_str().unwrap();
    let response = kale.get(&format!("/api/incidents/{id}/bundle")).await;
    assert!(response.headers()["content-disposition"].to_str().unwrap().contains("KB-"));
    let bundle: EvidenceBundle = response.json().await.unwrap();
    let key = state["ledger"]["public_key"].as_str().unwrap();
    assert_eq!(verify_bundle(&bundle, Some(key)).unwrap().incident.rule, "KC-003");
    assert_eq!(kale.get("/api/incidents/KB-999999/bundle").await.status(), StatusCode::NOT_FOUND);
    let file = dir.path().join("bundle.json");
    std::fs::write(&file, serde_json::to_vec(&bundle).unwrap()).unwrap();
    let kaled = |args: &[&str]| Command::new(env!("CARGO_BIN_EXE_kaled")).args(args).output().unwrap();
    let good = kaled(&["verify-bundle", file.to_str().unwrap(), "--key", key]);
    assert!(good.status.success() && String::from_utf8_lossy(&good.stdout).starts_with("VALID"));
    std::fs::write(&file, serde_json::to_string(&bundle).unwrap().replacen("plug-coffee", "plug-teapot", 1))
        .unwrap();
    assert!(!kaled(&["verify-bundle", file.to_str().unwrap()]).status.success());

    // Ledger: full verification, raw entries for the browser, witness.
    let verdict: Value = kale.post("/api/ledger/verify", json!({})).await.json().await.unwrap();
    assert_eq!((&verdict["ok"], &verdict["fault"]), (&json!(true), &Value::Null));
    let entries = kale.json("/api/ledger?from=3&limit=2").await;
    assert_eq!(entries.as_array().unwrap().len(), 2);
    let (seq, hash) = (&entries[0]["seq"], entries[0]["hash"].as_str().unwrap());
    assert_eq!(kale.json(&format!("/api/ledger/witness?seq={seq}&hash={hash}")).await["contained"], true);
    assert_eq!(kale.json(&format!("/api/ledger/witness?seq=4&hash={hash}")).await["contained"], false);

    // Cameras, profile, unknown things.
    let dna = kale.json("/api/devices/cam-door/dna").await;
    assert_eq!((&dna["phase"], dna["hours"].as_array().unwrap().len()), (&json!("active"), 24));
    assert_eq!(kale.get("/api/devices/ghost/dna").await.status(), StatusCode::NOT_FOUND);
    let picture = kale.get("/api/cameras/cam-garden/image").await;
    assert_eq!(
        (picture.status(), picture.headers()["content-type"].to_str().unwrap()),
        (StatusCode::OK, "image/jpeg")
    );
    assert_eq!(kale.get("/api/nothing").await.status(), StatusCode::NOT_FOUND);
    kale.service.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn clips_are_listed_played_and_deleted_and_indoor_cameras_stay_dark() {
    let dir = tempfile::tempdir().unwrap();
    let kale = start(dir.path(), "", DEMO).await;
    let mut live = kale.live().await;
    assert_eq!(kale.command(json!({ "type": "set_shield", "policy": "on" })).await, StatusCode::NO_CONTENT);
    assert_eq!(kale.get("/api/cameras/cam-living/image").await.status(), StatusCode::NO_CONTENT);
    kale.post("/api/scenarios/rf_jam_break_in?speed=6", json!({})).await;
    wait_for(&mut live, "clip", |c| c["masked"] == false && c["camera"] == "cam-door").await;
    // An active intrusion lifts the shield.
    assert_eq!(kale.get("/api/cameras/cam-living/image").await.status(), StatusCode::OK);
    let clips = kale.json("/api/clips").await;
    let clip = &clips["clips"][0];
    let id = clip["id"].as_str().unwrap();
    let frame = kale.get(&format!("/api/clips/{id}/frames/0")).await.bytes().await.unwrap();
    assert_eq!(&frame[..3], [0xff, 0xd8, 0xff]);
    assert_eq!(kale.get(&format!("/api/clips/{id}/frames/99999")).await.status(), StatusCode::NOT_FOUND);
    assert_eq!(kale.get("/api/clips/..%2f..%2fkeys/frames/0").await.status(), StatusCode::NOT_FOUND);
    // On disk there is no picture.
    let vault = dir.path().join("data/demo/clips");
    for file in std::fs::read_dir(vault).unwrap() {
        let raw = std::fs::read(file.unwrap().path()).unwrap();
        assert!(!raw.windows(4).any(|w| w == b"JFIF"));
    }
    let delete = kale
        .http
        .delete(format!("{}/api/clips/{id}", kale.base))
        .header("origin", &kale.base)
        .send()
        .await
        .unwrap();
    assert_eq!(delete.status(), StatusCode::NO_CONTENT);
    assert_eq!(kale.get(&format!("/api/clips/{id}")).await.status(), StatusCode::NOT_FOUND);
    kale.service.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn nobody_gets_in_without_the_token() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("dist")).unwrap();
    std::fs::write(dir.path().join("dist/index.html"), "<!doctype html>panel").unwrap();
    let kale = start(dir.path(), "", LIVE).await;
    let token = kale.service.first_token.clone().expect("a new token");
    for path in ["/api/snapshot", "/api/clips", "/api/ledger", "/api/scenarios", "/api/cameras/x/image"] {
        assert_eq!(kale.get(path).await.status(), StatusCode::UNAUTHORIZED, "{path}");
    }
    let socket = format!("{}/api/live", kale.base.replacen("http", "ws", 1));
    assert!(connect_async(&socket).await.is_err(), "live data needs a session");
    assert_eq!(kale.json("/api/health").await["signed_in"], false);

    // The page itself is public and hardened.
    let page = kale.get("/any/route").await;
    assert_eq!(page.status(), StatusCode::OK);
    let policy = page.headers()["content-security-policy"].to_str().unwrap();
    assert!(policy.contains("default-src 'none'") && !policy.contains("unsafe") && !policy.contains("data:"));
    assert_eq!(page.headers()["x-frame-options"], "DENY");
    assert_eq!(page.text().await.unwrap(), "<!doctype html>panel");

    assert_eq!(
        kale.post("/api/session", json!({ "token": "guess" })).await.status(),
        StatusCode::UNAUTHORIZED
    );
    let login = kale.post("/api/session", json!({ "token": token })).await;
    assert_eq!(login.status(), StatusCode::NO_CONTENT);
    let cookie = login.headers()["set-cookie"].to_str().unwrap().to_owned();
    assert!(cookie.contains("HttpOnly") && cookie.contains("SameSite=Strict"));
    assert_eq!(kale.get("/api/snapshot").await.status(), StatusCode::OK);

    // Signing out closes what the session had opened, not only what it opens later.
    let mut request = socket.as_str().into_client_request().unwrap();
    request.headers_mut().insert("origin", kale.base.parse().unwrap());
    request.headers_mut().insert("cookie", cookie.split(';').next().unwrap().parse().unwrap());
    let mut stream = connect_async(request).await.unwrap().0;
    let first = stream.next().await.unwrap().unwrap().into_text().unwrap();
    assert!(first.starts_with(r#"{"type":"snapshot""#));
    let leave = kale
        .http
        .delete(format!("{}/api/session", kale.base))
        .header("origin", &kale.base)
        .send()
        .await
        .unwrap();
    assert_eq!(leave.status(), StatusCode::NO_CONTENT);
    let ended = async { while let Some(Ok(_)) = stream.next().await {} };
    timeout(Duration::from_secs(5), ended).await.expect("the stream ends with the session");
    assert_eq!(kale.get("/api/snapshot").await.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(kale.post("/api/session", json!({ "token": token })).await.status(), StatusCode::NO_CONTENT);

    // A page on another site cannot use that session.
    let forged = kale
        .http
        .post(format!("{}/api/command", kale.base))
        .header("origin", "http://evil.example")
        .json(&json!({ "type": "silence_siren" }))
        .send()
        .await
        .unwrap();
    assert_eq!(forged.status(), StatusCode::FORBIDDEN);
    let rebound = kale
        .http
        .get(format!("{}/api/snapshot", kale.base))
        .header("host", "evil.example")
        .send()
        .await
        .unwrap();
    assert_eq!(rebound.status(), StatusCode::MISDIRECTED_REQUEST);
    assert_eq!(
        kale.post("/api/scenarios/iot_lateral", json!({})).await.status(),
        StatusCode::CONFLICT,
        "no attacks on a real house"
    );

    // Sensors deliver, and nothing else.
    let sensor = std::fs::read_to_string(dir.path().join("data/keys/sensor.token")).unwrap();
    let plain = Client::new();
    let call = |path: &str| plain.post(format!("{}{path}", kale.base)).bearer_auth(&sensor);
    let advert = json!({ "address": "da:01:02:03:04:05", "rssi": -60, "data": "1eff4c001219" });
    assert_eq!(call("/api/ingest/ble").json(&advert).send().await.unwrap().status(), StatusCode::ACCEPTED);
    assert_eq!(
        call("/api/ingest/ble")
            .json(&json!({ "address": "x", "rssi": 1, "data": "" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        call("/api/ingest/audio/mic").body(vec![0u8; 32_000]).send().await.unwrap().status(),
        StatusCode::ACCEPTED
    );
    assert_eq!(
        call("/api/ingest/audio/mic").body(vec![0u8; 3]).send().await.unwrap().status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    // The refusal may reach a client that is still sending as a closed connection. So this one gets
    // a connection of its own, or the next request would run into its end.
    let alone = Client::new().post(format!("{}/api/ingest/wifi", kale.base)).bearer_auth(sensor.trim());
    match alone.body(vec![0u8; 3 << 20]).send().await {
        Ok(answer) => assert_eq!(answer.status(), StatusCode::PAYLOAD_TOO_LARGE),
        Err(error) => assert!(error.is_request(), "{error}"),
    }
    assert_eq!(
        call("/api/command").json(&json!({ "type": "silence_siren" })).send().await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    let logout = kale
        .http
        .delete(format!("{}/api/session", kale.base))
        .header("origin", &kale.base)
        .send()
        .await
        .unwrap();
    assert_eq!(logout.status(), StatusCode::NO_CONTENT);
    for _ in 0..8 {
        kale.post("/api/session", json!({ "token": "guess" })).await;
    }
    assert_eq!(
        kale.post("/api/session", json!({ "token": token })).await.status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    kale.service.stop().await.unwrap();
}

fn house(broker: &Broker, ha: &HomeAssistant, camera: &camera::Camera, webhook: &str) -> String {
    format!(
        r#"
        [house]
        auto_mode = false
        [[zones]]
        id = "hall"
        name = "Hol"
        kind = "indoor"
        rect = [0, 0, 10, 10]
        [[devices]]
        id = "me"
        name = "Laptop"
        class = "laptop"
        mac = "00:01:02:03:04:05"
        trust = "admin"
        [[devices]]
        id = "door"
        name = {{ tr = "Kapı", en = "Door" }}
        class = "contact_sensor"
        zone = "hall"
        aliases = ["Kapı"]
        perimeter = true
        [[devices]]
        id = "lock"
        name = "Kilit"
        class = "smart_lock"
        aliases = ["Kilit"]
        [[devices]]
        id = "motion"
        name = "Hareket"
        class = "motion_sensor"
        aliases = ["binary_sensor.hall_motion"]
        [[devices]]
        id = "tv"
        name = "TV"
        class = "smart_tv"
        mac = "02:00:00:00:00:09"
        ip = "192.168.1.9"
        [[devices]]
        id = "cam"
        name = "Kamera"
        class = "ip_camera"
        zone = "hall"
        [[cameras]]
        device = "cam"
        rtsp = "{camera}"
        username = "u"
        password = "p"
        fps = 8
        [network]
        honeypot = ["127.0.0.1:0"]
        [mqtt]
        port = {mqtt}
        zigbee_topic = "zigbee2mqtt"
        [home_assistant]
        url = "{ha}"
        token = "t"
        [notify]
        lang = "en"
        [[notify.webhooks]]
        url = "{webhook}"
        secret = "s"
        "#,
        camera = camera.url(),
        mqtt = broker.address.port(),
        ha = ha.url,
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn a_real_house_is_connected_and_remembered_across_a_restart() {
    let broker = Broker::start(None).await;
    let person =
        json!({ "entity_id": "person.ada", "state": "home", "attributes": { "friendly_name": "Ada" } });
    let ha = HomeAssistant::start("t", json!([person])).await;
    let mut rng = <rand_chacha::ChaCha8Rng as rand::SeedableRng>::seed_from_u64(1);
    let images: Vec<_> = (0..6).map(|_| Scene::quiet(0.8).render(&mut rng).data().to_vec()).collect();
    let cam = camera::Camera::start(camera::encode_h264(320, 180, &images), 12, Some(("u", "p"))).await;
    let dir = tempfile::tempdir().unwrap();
    let text = house(&broker, &ha, &cam, "http://127.0.0.1:9/hook");
    let kale = start(dir.path(), &text, LIVE).await;
    let token = kale.service.first_token.clone().unwrap();
    kale.post("/api/session", json!({ "token": token })).await;

    // Home Assistant said that Ada is home, so the indoor camera goes dark.
    let s = kale.until("presence", |s| s["residents_home"] == json!(["Ada"])).await;
    assert_eq!(s["shield_active"], true);
    kale.until("camera", |s| s["cameras"][0]["online"] == true && s["cameras"][0]["last_frame"].is_number())
        .await;
    assert_eq!(kale.get("/api/cameras/cam/image").await.status(), StatusCode::NO_CONTENT);
    kale.command(json!({ "type": "set_shield", "policy": "off" })).await;
    assert_eq!(kale.get("/api/cameras/cam/image").await.status(), StatusCode::OK);

    let has = |s: &Value, kind: &str, device: &str| {
        s["events"].as_array().unwrap().iter().any(|e| e["kind"]["type"] == kind && e["device"] == device)
    };
    eventually("mqtt subscription", || (broker.subscriptions().len() == 2).then_some(())).await;
    broker.publish("zigbee2mqtt/Kapı", r#"{"contact":false,"linkquality":140}"#);
    kale.until("door event", |s| has(s, "contact", "door") && s["states"]["door"]["open"] == true).await;
    let motion = |state: &str| json!({ "entity_id": "binary_sensor.hall_motion", "state": state, "attributes": { "device_class": "motion" } });
    eventually("ha subscription", || (ha.subscribers() == 1).then_some(())).await;
    ha.push_state(motion("off"), motion("on"));
    kale.until("motion event", |s| has(s, "motion", "motion")).await;
    // A sniffer without a monitor interface publishes over MQTT.
    broker.publish("kale/rf/ble", r#"{"address":"da:01:02:03:04:05","rssi":-55,"data":"1eff4c0012191000000000000000000000000000000000000000000000000000"}"#);
    kale.until("tracker", |s| s["trackers"][0]["kind"] == "find_my").await;

    // Without a driver this is a trial: whatever is decided, no command reaches the house.
    let lock_doors = json!({ "type": "enforce", "action": { "type": "lock_doors" } });
    let locked = |broker: &Broker| {
        let command =
            |(t, p): &(String, Vec<u8>)| t == "zigbee2mqtt/Kilit/set" && p == b"{\"state\":\"LOCK\"}";
        broker.received().iter().any(command)
    };
    assert_eq!(kale.command(lock_doors.clone()).await, StatusCode::NO_CONTENT);
    let cut =
        json!({ "type": "enforce", "action": { "type": "block_internet" }, "device": "tv", "ttl_s": 3600 });
    kale.command(cut).await;
    let s = kale.snapshot().await;
    assert_eq!((&s["drivers"], &s["blocks"][0]["driver"]), (&json!(["dry-run"]), &json!("dry-run")));
    kale.command(json!({ "type": "set_trust", "device": "tv", "trust": "unknown" })).await;
    let before = s["ledger"]["entries"].as_u64().unwrap();
    kale.service.stop().await.unwrap();
    assert!(!locked(&broker), "a trial locks no door");

    let ledger = Command::new(env!("CARGO_BIN_EXE_kaled"))
        .args(["verify", "--data"])
        .arg(dir.path().join("data"))
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&ledger.stdout).starts_with("INTACT"), "{ledger:?}");

    let kale = start(dir.path(), &text, LIVE).await;
    assert!(kale.service.first_token.is_none(), "the token stays the same");
    kale.post("/api/session", json!({ "token": token })).await;
    let s = kale.snapshot().await;
    assert_eq!(s["blocks"][0]["devices"], json!(["tv"]), "the rehearsal goes on");
    assert_eq!(s["shield"], "off");
    assert_eq!(
        s["devices"].as_array().unwrap().iter().find(|d| d["id"] == "tv").unwrap()["trust"],
        "unknown"
    );
    assert!(has(&s, "contact", "door"), "the timeline is not empty");
    assert!(s["ledger"]["entries"].as_u64().unwrap() >= before);
    kale.service.stop().await.unwrap();

    // The trial is over. What was rehearsed is forgotten, and from now on commands do arrive.
    let kale = start(dir.path(), &format!("{text}\n[enforcement]\ndriver = \"none\"\n"), LIVE).await;
    kale.post("/api/session", json!({ "token": token })).await;
    assert_eq!(kale.snapshot().await["blocks"], json!([]));
    eventually("mqtt connection", || (broker.subscriptions().len() >= 6).then_some(())).await;
    kale.command(lock_doors).await;
    eventually("lock command", || locked(&broker).then_some(())).await;
    kale.service.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn tls_with_a_generated_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let kale = start(dir.path(), "tls = \"self-signed\"\n", LIVE).await;
    assert!(kale.base.starts_with("https://"));
    let token = kale.service.first_token.clone().unwrap();
    let login = kale.post("/api/session", json!({ "token": token })).await;
    assert!(login.headers()["set-cookie"].to_str().unwrap().ends_with("Secure"));
    assert_eq!(kale.get("/api/snapshot").await.status(), StatusCode::OK);
    let picky = Client::new().get(format!("{}/api/health", kale.base)).send().await;
    assert!(picky.is_err(), "the certificate is not from a known authority");

    // The health check of the container trusts exactly this certificate.
    let config = dir.path().join("health.toml");
    std::fs::write(&config, "[server]\ntls = \"self-signed\"\n").unwrap();
    let address = kale.service.address.to_string();
    let data = dir.path().join("data");
    let ask = || {
        Command::new(env!("CARGO_BIN_EXE_kaled"))
            .args(["--config", config.to_str().unwrap(), "health", "--listen", &address, "--data"])
            .arg(&data)
            .output()
            .unwrap()
    };
    let well = ask();
    assert!(well.status.success(), "{}", String::from_utf8_lossy(&well.stderr));
    assert!(String::from_utf8_lossy(&well.stdout).contains(r#""status":"ok""#));
    kale.service.stop().await.unwrap();
    assert!(!ask().status.success(), "nobody answers any more");
}

#[test]
fn the_command_line_tells_good_from_bad() {
    let dir = tempfile::tempdir().unwrap();
    let kaled = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_kaled")).args(args).env_remove("KALE_CONFIG").output().unwrap()
    };
    let drill = kaled(&["drill"]);
    let text = String::from_utf8_lossy(&drill.stdout);
    assert!(drill.status.success(), "{text}");
    assert_eq!(text.matches("PASS").count(), 4);

    let config = dir.path().join("kale.toml");
    std::fs::write(&config, "[house]\ntimezone = \"Europe/Istanbul\"\n").unwrap();
    let ok = kaled(&["--config", config.to_str().unwrap(), "check-config"]);
    assert!(ok.status.success());
    std::fs::write(&config, "[hause]\n").unwrap();
    let bad = kaled(&["--config", config.to_str().unwrap(), "check-config"]);
    assert!(!bad.status.success() && String::from_utf8_lossy(&bad.stderr).contains("hause"));

    let data = dir.path().join("data");
    let token = |extra: &[&str]| {
        let args = [&["token", "--data", data.to_str().unwrap()], extra].concat();
        String::from_utf8(kaled(&args).stdout).unwrap()
    };
    assert_eq!(token(&[]), token(&[]));
    assert_ne!(token(&["--sensor"]), token(&[]));
    let old = token(&[]);
    assert_ne!(token(&["--rotate"]), old);
}

/// A container template names a configuration file that may not be there yet. That is fine for the
/// digital twin, but a real house must never be guarded by defaults without anybody noticing.
#[test]
fn only_the_demo_runs_without_its_configuration_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("none.toml");
    let start = |demo: &str, init: &str| {
        Command::new(env!("CARGO_BIN_EXE_kaled"))
            .args(["run", "--listen", "127.0.0.1:0", "--data", dir.path().to_str().unwrap()])
            .env("KALE_CONFIG", &file)
            .envs([("KALE_DEMO", demo), ("KALE_INIT", init), ("NO_COLOR", "1")])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    };
    let house = start("false", "false").wait_with_output().unwrap();
    assert!(!house.status.success());
    assert!(String::from_utf8_lossy(&house.stderr).contains("none.toml"));

    let wakes = |mut kaled: std::process::Child| {
        let mut lines = BufReader::new(kaled.stdout.take().unwrap()).lines().map_while(Result::ok);
        let awake = lines.any(|line| line.contains("is awake"));
        kaled.kill().unwrap();
        kaled.wait().unwrap();
        awake
    };
    assert!(wakes(start("true", "true")));
    assert!(!file.exists(), "the digital twin needs no file and writes none");

    // Unless asked to write one. That one only watches. Listening on a network takes permissions that
    // the machine running the tests may not give, so the next start leaves the network out.
    wakes(start("false", "true"));
    let first = std::fs::read_to_string(&file).unwrap();
    assert!(first.contains("driver = \"dry-run\""));
    let deaf = first.lines().filter(|line| !line.starts_with("interface = ")).collect::<Vec<_>>().join("\n");
    std::fs::write(&file, deaf).unwrap();
    assert!(wakes(start("false", "false")), "from now on there is one");
}

/// A port scan recorded to a file is found by the offline analyser.
#[test]
fn capture_files_can_be_analysed_offline() {
    use kale_net::craft::{Host, Tcp, tcp};
    use pcap_file::pcap::{PcapPacket, PcapWriter};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("scan.pcap");
    let mut writer = PcapWriter::new(std::fs::File::create(&path).unwrap()).unwrap();
    let host = |n: u8| Host {
        mac: kale_core::MacAddr([0, 1, 2, 3, 4, n]),
        ip: std::net::Ipv4Addr::new(192, 168, 1, n),
    };
    for port in 1..40u16 {
        let frame = tcp(
            kale_core::Timestamp(1_798_416_000_000 + i64::from(port) * 40),
            host(30),
            host(10),
            Tcp::syn((40_000, port)),
        );
        let packet =
            PcapPacket::new(Duration::from_millis(frame.ts.0 as u64), frame.wire_len, &frame.data[..])
                .unwrap();
        writer.write_packet(&packet).unwrap();
    }
    drop(writer);
    let out =
        Command::new(env!("CARGO_BIN_EXE_kaled")).args(["replay", path.to_str().unwrap()]).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("Local network scan") && text.contains("39 frames, 2 findings"), "{text}");
}
