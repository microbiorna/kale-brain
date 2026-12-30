//! Builds the pipeline from the configuration and connects the real world to it.

use crate::{
    config::{Config, Driver, zigbee_topic},
    storage::DataDir,
};
use anyhow::Context;
use kale_core::{
    Brain, BrainConfig, ContextState, DeviceRegistry, EventDraft, EventKind, Timestamp,
    rules::RuleSet,
    time::{Clock, SystemClock},
};
use kale_egress::{EgressPolicy, LocalHttp};
use kale_engine::{Engine, EngineConfig, Orchestrator, Responders, SensorInput};
use kale_net::{
    LinkType,
    capture::{LiveCapture, open_live},
    enforce::{AdGuardHome, CommandRunner, DryRun, Enforcer, Iptables, Nftables, Unbound},
    honeypot::Honeypot,
    quarantine::QuarantineManager,
};
use kale_physical::{
    actuate::HomeActuator,
    ha::{self, HaEvent, HaLink, HaRest},
    mqtt::{self, MqttEvent, MqttLink},
    notify::{Channel, HomeAssistantChannel, MatrixChannel, NotificationHub, WebhookChannel},
    onvif::OnvifClient,
    rtsp::{self, CameraLink, CameraMessage, RtspCamera},
    vision::{Classifier, vlm::Vlm},
};
use std::{path::Path, sync::Arc, time::Duration};
use tokio::{sync::mpsc, task::JoinHandle};

/// Room for bursts. Beyond that packets are dropped rather than delaying everything else.
const QUEUE: usize = 16_384;
/// The time in which KALE gets to know the devices of a house.
const FIRST_DAY: Duration = Duration::from_secs(86_400);

/// Everything that must stay alive while the service runs.
#[derive(Default)]
pub struct Links {
    mqtt: Option<MqttLink>,
    ha: Option<HaLink>,
    cameras: Vec<CameraLink>,
    captures: Vec<LiveCapture>,
    honeypot: Option<Honeypot>,
    forwarders: Vec<JoinHandle<()>>,
}

impl Drop for Links {
    fn drop(&mut self) {
        self.forwarders.iter().for_each(JoinHandle::abort);
    }
}

pub fn load_rules(dir: Option<&Path>) -> anyhow::Result<RuleSet> {
    let mut rules = RuleSet::builtin()?;
    let Some(dir) = dir else { return Ok(rules) };
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .with_context(|| format!("house.rules_dir {}", dir.display()))?
        .filter_map(|e| Some(e.ok()?.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "toml"))
        .collect();
    files.sort();
    for file in files {
        let show = || format!("rule file {}", file.display());
        let text = std::fs::read_to_string(&file).with_context(show)?;
        rules.extend(RuleSet::parse(&text).with_context(show)?).with_context(show)?;
    }
    Ok(rules)
}

pub fn vlm(cfg: &Config, policy: &Arc<EgressPolicy>) -> anyhow::Result<Option<Vlm>> {
    let Some(ollama) = &cfg.vision.ollama else { return Ok(None) };
    let http = LocalHttp::new(policy.clone(), Duration::from_secs(ollama.timeout_s.max(5)), None)?;
    Ok(Some(Vlm::new(http, ollama.server.clone())))
}

pub struct Live {
    pub orchestrator: Orchestrator,
    pub inputs: mpsc::Receiver<SensorInput>,
    pub links: Links,
}

/// Opens the ledger, restores the last state and connects every configured source.
pub async fn live(cfg: &Config, rules: &RuleSet, data: &DataDir) -> anyhow::Result<Live> {
    let policy = Arc::new(EgressPolicy::new(cfg.egress.allow.iter().cloned()));
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let (tx, inputs) = mpsc::channel(QUEUE);
    let mut links = Links::default();

    // Home Assistant and MQTT first, because doors and notifications may use them.
    let rest = cfg.home_assistant.as_ref().map(|c| HaRest::new(c, policy.clone())).transpose()?;
    let mut publisher = None;
    let topic = cfg.mqtt.as_ref().map_or_else(zigbee_topic, |m| m.zigbee_topic.clone());
    if let Some(section) = &cfg.mqtt {
        let (mqtt_tx, mqtt_rx) = mpsc::channel(1024);
        let topics = vec![format!("{topic}/#"), "kale/rf/#".to_owned()];
        let link = mqtt::connect(&section.connection, &policy, topics, mqtt_tx).await.context("mqtt")?;
        publisher = Some((link.publisher(), topic.clone()));
        links.mqtt = Some(link);
        links.forwarders.push(tokio::spawn(forward_mqtt(mqtt_rx, tx.clone())));
    }
    if let Some(ha_cfg) = &cfg.home_assistant {
        let (ha_tx, ha_rx) = mpsc::channel(1024);
        links.ha = Some(ha::connect(ha_cfg.clone(), policy.clone(), ha_tx));
        links.forwarders.push(tokio::spawn(forward_ha(ha_rx, tx.clone())));
    }

    let (ledger, alert) = data.ledger()?;
    let context = ContextState {
        clock: cfg.clock(),
        night_start_hour: cfg.house.night_start_hour,
        night_end_hour: cfg.house.night_end_hour,
        auto_mode: cfg.house.auto_mode,
        ..ContextState::default()
    };
    let registry = DeviceRegistry::new(cfg.devices(), cfg.zones());
    let brain = Brain::new(BrainConfig::new(context, rules.clone()), registry, ledger, clock.clone());
    let classifier = match &cfg.vision.model {
        Some(path) => Classifier::from_file(path)?,
        None => Classifier::builtin()?,
    };
    let engine = Engine::new(
        EngineConfig {
            net: cfg.net()?,
            wifi: cfg.wifi.clone(),
            zigbee_topic: topic,
            cameras: cfg.camera_setups(),
            presence_timeout_s: cfg.house.presence_timeout_s,
            auto_register: true,
            classifier,
        },
        brain,
    );
    let responders = Responders {
        quarantine: QuarantineManager::new(enforcers(cfg, &policy)?, cfg.enforcement.policy.clone()),
        actuator: Arc::new(HomeActuator { ha: rest.clone(), mqtt: publisher }),
        notifications: notifications(cfg, &policy, rest)?,
        vault: Some(data.vault(&cfg.vault)?),
        vlm: vlm(cfg, &policy)?,
    };
    let mut orchestrator = Orchestrator::new(engine, responders);
    for (driver, result) in orchestrator.prepare().await {
        match result {
            Ok(()) => tracing::info!(driver, "enforcement driver ready"),
            Err(error) => {
                tracing::error!(driver, %error, "enforcement driver is not usable, blocks will fail")
            }
        }
    }
    match data.load_state()? {
        Some(state) => {
            orchestrator.restore_state(state, clock.now()).await;
        }
        None => orchestrator.engine_mut().net_mut().take_inventory(clock.now().plus(FIRST_DAY)),
    }
    orchestrator.engine_mut().brain_mut().replay_recent_events(500)?;
    if let Some(detail) = alert {
        tracing::warn!(%detail, "ledger");
        let draft = EventDraft::new(clock.now(), "kale:ledger", EventKind::LedgerAlert { detail });
        orchestrator.engine_mut().with_brain(|b| b.ingest(draft));
    }

    connect_cameras(cfg, &policy, &clock, &tx, &mut links);
    connect_network(cfg, &clock, &tx, &mut links).await?;
    Ok(Live { orchestrator, inputs, links })
}

fn enforcers(cfg: &Config, policy: &Arc<EgressPolicy>) -> anyhow::Result<Vec<Arc<dyn Enforcer>>> {
    let e = &cfg.enforcement;
    let runner = CommandRunner::new(e.command_prefix.clone());
    let mut out: Vec<Arc<dyn Enforcer>> = match e.driver {
        // On its own, whatever else is filled in: a dry-run changes nothing at all.
        Driver::DryRun => {
            if e.adguard.is_some() || e.unbound.is_some() {
                tracing::info!("dry-run: AdGuard Home and Unbound stay as they are");
            }
            return Ok(vec![Arc::new(DryRun)]);
        }
        Driver::Nftables => vec![Arc::new(Nftables::new(runner))],
        Driver::Iptables => vec![Arc::new(Iptables::new(runner))],
        Driver::None => Vec::new(),
    };
    if let Some(a) = &e.adguard {
        let http = LocalHttp::new(policy.clone(), Duration::from_secs(8), None)?;
        out.push(Arc::new(AdGuardHome::new(http, &a.url, &a.user, &a.password)));
    }
    if let Some(u) = &e.unbound {
        out.push(Arc::new(Unbound::new(CommandRunner::new(u.command_prefix.clone()), u.server.clone())));
    }
    Ok(out)
}

fn notifications(
    cfg: &Config,
    policy: &Arc<EgressPolicy>,
    rest: Option<HaRest>,
) -> anyhow::Result<NotificationHub> {
    let n = &cfg.notify;
    let http = LocalHttp::new(policy.clone(), Duration::from_secs(10), None)?;
    let mut channels: Vec<Arc<dyn Channel>> = Vec::new();
    if let Some(service) = &n.home_assistant_service {
        let rest = rest.context("notify.home_assistant_service needs a [home_assistant] section")?;
        channels.push(Arc::new(HomeAssistantChannel { rest, service: service.clone(), lang: n.lang }));
    }
    if let Some(m) = &n.matrix {
        channels.push(Arc::new(MatrixChannel {
            http: http.clone(),
            homeserver: m.homeserver.clone(),
            room: m.room.clone(),
            token: m.token.clone(),
            lang: n.lang,
        }));
    }
    for hook in &n.webhooks {
        channels.push(Arc::new(WebhookChannel {
            http: http.clone(),
            url: hook.url.clone(),
            secret: hook.secret.clone(),
        }));
    }
    Ok(NotificationHub::new(channels))
}

/// Tells the pipeline and whoever reads the log whether a connection stands.
fn adapter(name: &str, online: bool, detail: impl Into<String>) -> SensorInput {
    let detail = detail.into();
    if online {
        tracing::info!("{name} connected");
    } else {
        tracing::warn!("{name} disconnected: {detail}");
    }
    SensorInput::Adapter { ts: SystemClock.now(), name: name.into(), online, detail }
}

async fn forward_mqtt(mut events: mpsc::Receiver<MqttEvent>, tx: mpsc::Sender<SensorInput>) {
    while let Some(event) = events.recv().await {
        let input = match event {
            MqttEvent::Connected => adapter("MQTT", true, "connected"),
            MqttEvent::Disconnected(reason) => adapter("MQTT", false, reason),
            MqttEvent::Message { topic, payload } => {
                SensorInput::Mqtt { ts: SystemClock.now(), topic, payload: payload.into() }
            }
        };
        if tx.send(input).await.is_err() {
            return;
        }
    }
}

async fn forward_ha(mut events: mpsc::Receiver<HaEvent>, tx: mpsc::Sender<SensorInput>) {
    while let Some(event) = events.recv().await {
        let ts = SystemClock.now();
        let input = match event {
            HaEvent::Connected => adapter("Home Assistant", true, "connected"),
            HaEvent::Disconnected(reason) => adapter("Home Assistant", false, reason),
            HaEvent::States(states) => SensorInput::HaStates { ts, states },
            HaEvent::StateChanged { old, new } => SensorInput::HaState { ts, old, new },
        };
        if tx.send(input).await.is_err() {
            return;
        }
    }
}

fn connect_cameras(
    cfg: &Config,
    policy: &Arc<EgressPolicy>,
    clock: &Arc<dyn Clock>,
    tx: &mpsc::Sender<SensorInput>,
    links: &mut Links,
) {
    let (frames_tx, mut frames) = mpsc::channel(64);
    for camera in cfg.cameras.iter().cloned() {
        let (policy, clock, frames_tx) = (policy.clone(), clock.clone(), frames_tx.clone());
        let mut target = RtspCamera {
            device: camera.device.as_str().into(),
            url: String::new(),
            username: camera.username.clone(),
            password: camera.password.clone(),
            fps: camera.fps,
        };
        match (camera.rtsp, camera.onvif) {
            (Some(url), _) => {
                target.url = url;
                links.cameras.push(rtsp::watch(target, policy, clock, frames_tx));
            }
            (None, Some(service)) => {
                // Ask the camera for its stream address until it answers, then watch it.
                links.forwarders.push(tokio::spawn(async move {
                    target.url = loop {
                        match ask_onvif(&service, &target, &policy, &clock).await {
                            Ok(url) => break url,
                            Err(error) => {
                                tracing::warn!(camera = %target.device, error = %format!("{error:#}"), "ONVIF");
                                tokio::time::sleep(Duration::from_secs(60)).await;
                            }
                        }
                    };
                    let _link = rtsp::watch(target, policy, clock, frames_tx);
                    std::future::pending::<()>().await;
                }));
            }
            // Only known to Home Assistant: health arrives from there.
            (None, None) => {}
        }
    }
    let tx = tx.clone();
    links.forwarders.push(tokio::spawn(async move {
        while let Some(message) = frames.recv().await {
            let input = match message {
                CameraMessage::Frame { device, ts, frame } => {
                    SensorInput::Image { ts, camera: device, frame }
                }
                CameraMessage::Health { device, ts, online, reason } => {
                    SensorInput::CameraHealth { ts, camera: device, online, reason }
                }
            };
            if tx.send(input).await.is_err() {
                return;
            }
        }
    }));
}

async fn ask_onvif(
    service: &str,
    camera: &RtspCamera,
    policy: &Arc<EgressPolicy>,
    clock: &Arc<dyn Clock>,
) -> anyhow::Result<String> {
    let http = LocalHttp::new(policy.clone(), Duration::from_secs(8), None)?;
    let text = |v: &Option<String>| v.clone().unwrap_or_default();
    let client =
        OnvifClient::new(http, service, &text(&camera.username), &text(&camera.password), clock.clone());
    Ok(client.best_stream().await?)
}

async fn connect_network(
    cfg: &Config,
    clock: &Arc<dyn Clock>,
    tx: &mpsc::Sender<SensorInput>,
    links: &mut Links,
) -> anyhow::Result<()> {
    for interface in cfg.network.interface.iter().chain(&cfg.network.monitor_interface) {
        let tx = tx.clone();
        let mut dropped = 0u64;
        let capture =
            open_live(interface, clock.clone(), move |frame| match tx.try_send(SensorInput::Packet(frame)) {
                Ok(()) => true,
                Err(mpsc::error::TrySendError::Full(_)) => {
                    dropped += 1;
                    if dropped.is_power_of_two() {
                        tracing::warn!(dropped, "analysis cannot keep up with the traffic, packets skipped");
                    }
                    true
                }
                Err(mpsc::error::TrySendError::Closed(_)) => false,
            })
            .with_context(|| format!("cannot capture on {interface} (CAP_NET_RAW is required)"))?;
        tracing::info!(%interface, "capturing");
        links.captures.push(capture);
    }
    if cfg.network.monitor_interface.is_some() && cfg.wifi.ssids.is_empty() {
        tracing::warn!("wifi.ssids is empty, impostor access points cannot be recognised");
    }
    if !cfg.network.honeypot.is_empty() {
        let (touch_tx, mut touches) = mpsc::channel(64);
        let pot = Honeypot::start(&cfg.network.honeypot, touch_tx).await.context("network.honeypot")?;
        tracing::info!(addresses = ?pot.addresses(), "decoy services listening");
        links.honeypot = Some(pot);
        let tx = tx.clone();
        links.forwarders.push(tokio::spawn(async move {
            while let Some(touch) = touches.recv().await {
                if tx.send(SensorInput::Decoy { ts: SystemClock.now(), touch }).await.is_err() {
                    return;
                }
            }
        }));
    }
    Ok(())
}

/// Findings in a capture file, for the `replay` command.
pub struct Replay {
    pub frames: u64,
    pub events: Vec<(Timestamp, String, EventKind)>,
}

pub fn replay(cfg: &Config, path: &Path) -> anyhow::Result<Replay> {
    let mut registry = DeviceRegistry::new(cfg.devices(), cfg.zones());
    let mut sentinel = kale_net::NetSentinel::new(cfg.net()?, cfg.clock());
    let mut wifi = kale_physical::rf::wifi::WifiGuard::new(cfg.wifi.clone());
    let mut events = Vec::new();
    let mut last = Timestamp::default();
    let frames = kale_net::capture::read_file(path, |frame| {
        last = frame.ts;
        let found = if frame.link == LinkType::Radiotap {
            let inner = kale_physical::rf::wifi::strip_radiotap(&frame.data);
            inner.and_then(|f| wifi.observe(frame.ts, f)).into_iter().collect()
        } else {
            sentinel.ingest(&frame, &mut registry)
        };
        events.extend(found);
    })?;
    events.extend(sentinel.tick(last.plus_secs(120), &registry));
    let name = |e: &EventDraft| {
        e.device.as_ref().and_then(|d| registry.get(d)).map_or_else(|| "-".to_owned(), |d| d.name.en.clone())
    };
    let events = events.iter().map(|e| (e.ts, name(e), e.kind.clone())).collect();
    Ok(Replay { frames, events })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Somebody prepares AdGuard Home while KALE is still on trial.
    #[test]
    fn a_dry_run_leaves_every_other_driver_out() {
        let filled = |driver: &str| {
            format!(
                "[enforcement]\ndriver = \"{driver}\"\n[enforcement.adguard]\nurl = \"http://192.168.1.5\"\n\
                 user = \"kale\"\npassword = \"x\"\n[[devices]]\nid = \"laptop\"\n\
                 name = {{ tr = \"x\", en = \"x\" }}\nclass = \"laptop\"\ntrust = \"admin\"\n"
            )
        };
        let policy = Arc::new(EgressPolicy::default());
        let names = |driver: &str| {
            let config = Config::parse(&filled(driver)).unwrap();
            enforcers(&config, &policy).unwrap().iter().map(|e| e.name()).collect::<Vec<_>>()
        };
        assert_eq!(names("dry-run"), ["dry-run"]);
        assert_eq!(names("none"), ["adguard-home"]);
    }
}
