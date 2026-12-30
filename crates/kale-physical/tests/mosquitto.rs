#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used)]
//! The MQTT client against a real Mosquitto broker. Run through `scripts/linux-integration.sh`.

use kale_egress::EgressPolicy;
use kale_physical::mqtt::{self, MqttConfig, MqttEvent};
use std::{
    process::{Child, Command},
    time::Duration,
};
use tokio::{sync::mpsc, time::timeout};

const DIR: &str = "/tmp/kale-mosquitto";

fn start() -> Child {
    Command::new("mosquitto").args(["-c", &format!("{DIR}/mosquitto.conf")]).spawn().unwrap()
}

async fn next(rx: &mut mpsc::Receiver<MqttEvent>) -> MqttEvent {
    timeout(Duration::from_secs(20), rx.recv()).await.expect("in time").expect("open")
}

#[tokio::test]
#[ignore = "needs mosquitto"]
async fn survives_a_broker_restart_with_credentials() {
    std::fs::create_dir_all(DIR).unwrap();
    std::fs::write(
        format!("{DIR}/mosquitto.conf"),
        format!("listener 18831 127.0.0.1\nallow_anonymous false\npassword_file {DIR}/passwd\nuser root\n"),
    )
    .unwrap();
    assert!(
        Command::new("mosquitto_passwd")
            .args(["-b", "-c", &format!("{DIR}/passwd"), "kale", "gizli"])
            .status()
            .unwrap()
            .success()
    );
    let mut broker = start();
    tokio::time::sleep(Duration::from_millis(500)).await;

    let cfg = MqttConfig {
        port: 18831,
        username: Some("kale".into()),
        password: Some("gizli".into()),
        ..MqttConfig::default()
    };
    let (tx, mut rx) = mpsc::channel(32);
    let link = mqtt::connect(&cfg, &EgressPolicy::default(), vec!["zigbee2mqtt/#".into()], tx).await.unwrap();
    assert_eq!(next(&mut rx).await, MqttEvent::Connected);
    let publish = |text: &str| {
        let args = ["-p", "18831", "-u", "kale", "-P", "gizli", "-t", "zigbee2mqtt/Giriş Kapısı", "-m", text];
        assert!(Command::new("mosquitto_pub").args(args).status().unwrap().success());
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    publish("{\"contact\":false}");
    let expected =
        |text: &str| MqttEvent::Message { topic: "zigbee2mqtt/Giriş Kapısı".into(), payload: text.into() };
    assert_eq!(next(&mut rx).await, expected("{\"contact\":false}"));
    link.publisher().publish("zigbee2mqtt/Kilit/set", "{\"state\":\"LOCK\"}", false).await.unwrap();
    assert!(
        matches!(next(&mut rx).await, MqttEvent::Message { topic, .. } if topic == "zigbee2mqtt/Kilit/set")
    );

    broker.kill().unwrap();
    broker.wait().unwrap();
    assert!(matches!(next(&mut rx).await, MqttEvent::Disconnected(_)));
    let mut broker = start();
    assert_eq!(next(&mut rx).await, MqttEvent::Connected);
    tokio::time::sleep(Duration::from_millis(300)).await;
    publish("{\"contact\":true}");
    assert_eq!(next(&mut rx).await, expected("{\"contact\":true}"));

    // A wrong password must not look like a connection.
    let (tx, mut rx) = mpsc::channel(8);
    let _refused = mqtt::connect(
        &MqttConfig { password: Some("yanlış".into()), client_id: "other".into(), ..cfg },
        &EgressPolicy::default(),
        vec![],
        tx,
    )
    .await
    .unwrap();
    assert!(timeout(Duration::from_secs(2), rx.recv()).await.is_err());
    broker.kill().unwrap();
    broker.wait().unwrap();
}
