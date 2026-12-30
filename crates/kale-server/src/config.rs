//! Configuration file. Unknown keys are errors, so a typo never disables a protection silently.
//!
//! Any string may refer to a secret kept elsewhere: `env:NAME` reads an environment variable,
//! `file:/run/secrets/name` the first line of a file.

use anyhow::{Context, bail};
use kale_core::{
    Device, DeviceClass, LocalizedText, MacAddr, TrustLevel, Zone, ZoneKind, device::Point, dna::DnaConfig,
    text::Lang, time::LocalClock,
};
use kale_net::{IpNet, NetConfig, quarantine::QuarantinePolicy, sentinel::FlowConfig};
use kale_physical::{
    ha::HaConfig,
    mqtt::MqttConfig,
    rf::wifi::WifiConfig,
    vision::{CameraSetup, Rect, vlm::VlmConfig},
};
use serde::Deserialize;
use std::{
    collections::{BTreeSet, HashMap},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub server: ServerConfig,
    pub house: HouseConfig,
    pub zones: Vec<ZoneConfig>,
    pub devices: Vec<DeviceConfig>,
    pub cameras: Vec<CameraConfig>,
    pub network: NetworkConfig,
    pub wifi: WifiConfig,
    pub mqtt: Option<MqttSection>,
    pub home_assistant: Option<HaConfig>,
    pub enforcement: EnforcementConfig,
    pub notify: NotifyConfig,
    pub vault: VaultConfig,
    pub vision: VisionConfig,
    pub egress: EgressConfig,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerConfig {
    pub listen: SocketAddr,
    pub data_dir: PathBuf,
    /// Built dashboard files.
    pub dashboard_dir: PathBuf,
    /// Extra host names under which the dashboard is opened.
    pub allowed_hosts: Vec<String>,
    pub tls: TlsConfig,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            // K-A-L-E on a phone keypad.
            listen: SocketAddr::from((Ipv4Addr::LOCALHOST, 5253)),
            data_dir: "data".into(),
            dashboard_dir: "apps/dashboard/dist".into(),
            allowed_hosts: Vec::new(),
            tls: TlsConfig::Off,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TlsConfig {
    #[default]
    Off,
    /// Generates a certificate on first start and keeps it.
    SelfSigned,
    Files {
        cert: PathBuf,
        key: PathBuf,
    },
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HouseConfig {
    pub timezone: String,
    pub night_start_hour: u8,
    pub night_end_hour: u8,
    pub presence_timeout_s: u32,
    /// Switch between Home and Away when residents come and go.
    pub auto_mode: bool,
    /// Folder with additional rule files.
    pub rules_dir: Option<PathBuf>,
}

impl Default for HouseConfig {
    fn default() -> Self {
        Self {
            timezone: "Europe/Istanbul".into(),
            night_start_hour: 23,
            night_end_hour: 6,
            presence_timeout_s: 900,
            auto_mode: true,
            rules_dir: None,
        }
    }
}

/// `"Salon"` or `{ tr = "Salon", en = "Living Room" }`.
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum Name {
    Same(String),
    Both(LocalizedText),
}

impl From<Name> for LocalizedText {
    fn from(name: Name) -> Self {
        match name {
            Name::Same(text) => Self::same(text),
            Name::Both(text) => text,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZoneConfig {
    pub id: String,
    pub name: Name,
    pub kind: ZoneKind,
    /// `[left, top, right, bottom]` on a plan of 1200 by 760 units.
    pub rect: [f64; 4],
    /// Doorways to neighbouring rooms: `[[x, y], ...]` on the outline.
    #[serde(default)]
    pub passages: Vec<[f64; 2]>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceConfig {
    pub id: String,
    pub name: Name,
    pub class: DeviceClass,
    #[serde(default)]
    pub zone: Option<String>,
    #[serde(default)]
    pub mac: Option<MacAddr>,
    #[serde(default)]
    pub ip: Option<IpAddr>,
    /// Zigbee friendly name, Home Assistant entity id and similar.
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub vendor: Option<String>,
    #[serde(default)]
    pub perimeter: bool,
    /// Listing a device vouches for it.
    #[serde(default = "trusted")]
    pub trust: TrustLevel,
    #[serde(default)]
    pub owner: Option<String>,
    /// `[x, y]` on the floor plan.
    #[serde(default)]
    pub position: Option<[f64; 2]>,
}

fn trusted() -> TrustLevel {
    TrustLevel::Trusted
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CameraConfig {
    pub device: String,
    /// RTSP address of the sub-stream.
    #[serde(default)]
    pub rtsp: Option<String>,
    /// ONVIF device service. KALE asks it for the best stream when `rtsp` is not given.
    #[serde(default)]
    pub onvif: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default = "default_fps")]
    pub fps: f32,
    /// Door area as fractions of the picture: `[x, y, width, height]`.
    #[serde(default)]
    pub door: Option<[f32; 4]>,
    /// Areas that are always black.
    #[serde(default)]
    pub private_zones: Vec<[f32; 4]>,
}

fn default_fps() -> f32 {
    4.0
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkConfig {
    /// Interface that sees the household's traffic: the router itself, a bridge or a mirror port.
    pub interface: Option<String>,
    /// Interface in monitor mode for 802.11 management frames.
    pub monitor_interface: Option<String>,
    pub lan: Vec<IpNet>,
    pub gateway: Option<Ipv4Addr>,
    pub pinned: HashMap<Ipv4Addr, MacAddr>,
    pub dhcp_servers: Vec<MacAddr>,
    pub decoys: Vec<IpAddr>,
    pub blocklist: Vec<String>,
    /// One domain per line, `#` starts a comment. Hosts-file format is accepted as well.
    pub blocklist_file: Option<PathBuf>,
    pub ja4_blocklist: Vec<String>,
    /// Addresses on which decoy services listen.
    pub honeypot: Vec<SocketAddr>,
    pub flow: FlowConfig,
    pub dna: DnaConfig,
}

#[derive(Clone, Debug, Deserialize)]
pub struct MqttSection {
    #[serde(flatten)]
    pub connection: MqttConfig,
    #[serde(default = "zigbee_topic")]
    pub zigbee_topic: String,
}

pub fn zigbee_topic() -> String {
    "zigbee2mqtt".into()
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Driver {
    /// Shows what would be done and changes nothing.
    #[default]
    DryRun,
    Nftables,
    Iptables,
    /// No firewall driver; only DNS drivers, if configured.
    None,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EnforcementConfig {
    pub driver: Driver,
    /// Put in front of every firewall command, for example `["ssh", "root@192.168.1.1"]`.
    pub command_prefix: Vec<String>,
    pub policy: QuarantinePolicy,
    pub adguard: Option<AdGuardConfig>,
    pub unbound: Option<UnboundConfig>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdGuardConfig {
    pub url: String,
    pub user: String,
    pub password: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UnboundConfig {
    /// `address@port` of the control interface.
    pub server: Option<String>,
    pub command_prefix: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NotifyConfig {
    pub lang: Lang,
    /// Service below `notify.` in Home Assistant, for example `mobile_app_pixel`.
    pub home_assistant_service: Option<String>,
    pub matrix: Option<MatrixConfig>,
    pub webhooks: Vec<WebhookConfig>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatrixConfig {
    pub homeserver: String,
    pub room: String,
    pub token: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookConfig {
    pub url: String,
    #[serde(default)]
    pub secret: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct VaultConfig {
    pub max_gb: f64,
    /// Without a passphrase a random key file in the data directory is used.
    pub passphrase: Option<String>,
}

impl Default for VaultConfig {
    fn default() -> Self {
        Self { max_gb: 20.0, passphrase: None }
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct VisionConfig {
    /// Replacement for the built-in silhouette classifier.
    pub model: Option<PathBuf>,
    pub ollama: Option<OllamaConfig>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct OllamaConfig {
    #[serde(flatten)]
    pub server: VlmConfig,
    /// The first question also loads the model, which can take minutes.
    #[serde(default = "ollama_timeout")]
    pub timeout_s: u64,
}

fn ollama_timeout() -> u64 {
    300
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EgressConfig {
    /// Public hosts KALE may contact in spite of the sovereignty guard. Empty by default.
    pub allow: Vec<String>,
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("in {}", path.display()))
    }

    pub fn parse(text: &str) -> anyhow::Result<Self> {
        let mut value: toml::Value = toml::from_str(text)?;
        resolve_secrets(&mut value)?;
        let config: Self = value.try_into()?;
        config.check()?;
        Ok(config)
    }

    fn check(&self) -> anyhow::Result<()> {
        if LocalClock::parse(&self.house.timezone).is_none() {
            bail!("house.timezone: unknown time zone {:?}", self.house.timezone);
        }
        if self.house.night_start_hour > 23 || self.house.night_end_hour > 23 {
            bail!("house: night hours must be between 0 and 23");
        }
        let zones: BTreeSet<&str> = self.zones.iter().map(|z| z.id.as_str()).collect();
        let mut ids = BTreeSet::new();
        for device in &self.devices {
            if !ids.insert(device.id.as_str()) {
                bail!("devices: {:?} is listed twice", device.id);
            }
            if let Some(zone) = &device.zone
                && !zones.contains(zone.as_str())
            {
                bail!("devices: {:?} is in the unknown zone {zone:?}", device.id);
            }
        }
        for camera in &self.cameras {
            if !ids.contains(camera.device.as_str()) {
                bail!("cameras: {:?} is not in the device list", camera.device);
            }
            let fractions = camera.door.iter().chain(&camera.private_zones).flatten();
            if fractions.into_iter().any(|v| !(0.0..=1.0).contains(v)) {
                bail!("cameras: areas of {:?} must be fractions between 0 and 1", camera.device);
            }
        }
        if self.enforcement.driver != Driver::DryRun
            && !self.devices.iter().any(|d| d.trust == TrustLevel::Admin)
        {
            bail!(
                "enforcement: list at least one device with trust = \"admin\" before giving KALE control of the firewall"
            );
        }
        Ok(())
    }

    pub fn clock(&self) -> LocalClock {
        LocalClock::parse(&self.house.timezone).unwrap_or_default()
    }

    pub fn zones(&self) -> Vec<Zone> {
        self.zones
            .iter()
            .map(|z| {
                let [x0, y0, x1, y1] = z.rect;
                Zone {
                    id: z.id.as_str().into(),
                    name: z.name.clone().into(),
                    kind: z.kind,
                    polygon: [(x0, y0), (x1, y0), (x1, y1), (x0, y1)].map(|(x, y)| Point { x, y }).to_vec(),
                    passages: z.passages.iter().map(|[x, y]| Point { x: *x, y: *y }).collect(),
                }
            })
            .collect()
    }

    pub fn devices(&self) -> Vec<Device> {
        self.devices
            .iter()
            .map(|c| {
                let mut d = Device::new(&c.id, c.name.clone().into(), c.class);
                d.zone = c.zone.as_deref().map(Into::into);
                d.mac = c.mac;
                d.ip = c.ip;
                d.aliases.clone_from(&c.aliases);
                d.vendor =
                    c.vendor.clone().or_else(|| c.mac.and_then(kale_net::oui::vendor).map(str::to_owned));
                d.perimeter = c.perimeter;
                d.trust = c.trust;
                d.owner.clone_from(&c.owner);
                d.position = c.position.map(|[x, y]| Point { x, y });
                d
            })
            .collect()
    }

    pub fn camera_setups(&self) -> Vec<CameraSetup> {
        let rect = |[x, y, w, h]: [f32; 4]| Rect::new(x, y, w, h);
        self.cameras
            .iter()
            .map(|c| CameraSetup {
                device: c.device.as_str().into(),
                door: c.door.map(rect),
                private_zones: c.private_zones.iter().copied().map(rect).collect(),
            })
            .collect()
    }

    pub fn net(&self) -> anyhow::Result<NetConfig> {
        let n = &self.network;
        let mut blocklist = n.blocklist.clone();
        if let Some(path) = &n.blocklist_file {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("network.blocklist_file {}", path.display()))?;
            blocklist.extend(parse_blocklist(&text));
        }
        Ok(NetConfig {
            lan: n.lan.clone(),
            gateway: n.gateway,
            pinned: n.pinned.clone(),
            dhcp_servers: n.dhcp_servers.clone(),
            decoys: n.decoys.clone(),
            blocklist,
            ja4_blocklist: n.ja4_blocklist.clone(),
            flow: n.flow,
            dna: n.dna,
        })
    }
}

/// Accepts plain domain lists and hosts files.
fn parse_blocklist(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| line.split('#').next())
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let first = words.next()?;
            let name = if first.parse::<IpAddr>().is_ok() { words.next()? } else { first };
            (name.contains('.') && name != "0.0.0.0").then(|| name.to_owned())
        })
        .collect()
}

fn resolve_secrets(value: &mut toml::Value) -> anyhow::Result<()> {
    match value {
        toml::Value::String(text) => {
            if let Some(name) = text.strip_prefix("env:") {
                *text =
                    std::env::var(name).with_context(|| format!("environment variable {name} is not set"))?;
            } else if let Some(path) = text.strip_prefix("file:") {
                let content =
                    std::fs::read_to_string(path).with_context(|| format!("cannot read secret {path}"))?;
                *text = content.lines().next().unwrap_or_default().to_owned();
            }
        }
        toml::Value::Array(items) => items.iter_mut().try_for_each(resolve_secrets)?,
        toml::Value::Table(table) => table.iter_mut().try_for_each(|(_, v)| resolve_secrets(v))?,
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_example_configuration_is_valid() {
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("secret");
        std::fs::write(&secret, "gizli\nrest").unwrap();
        // The example reads its secrets from files; point them all at one that exists here.
        let example = include_str!("../../../config/kale.example.toml");
        let text = regex_free_replace(example, "file:/run/secrets/", &format!("file:{}", secret.display()));
        let config = Config::parse(&text).unwrap();
        assert!(config.devices.len() >= 10 && config.zones.len() >= 5);
        assert_eq!(config.mqtt.as_ref().unwrap().connection.password.as_deref(), Some("gizli"));
        assert_eq!(config.enforcement.driver, Driver::DryRun, "the example must not touch a firewall");
        assert!(config.egress.allow.is_empty());
        assert!(!config.net().unwrap().lan.is_empty());
    }

    /// Replaces `prefix<name>` up to the closing quote.
    fn regex_free_replace(text: &str, prefix: &str, with: &str) -> String {
        let mut out = String::new();
        let mut rest = text;
        while let Some(at) = rest.find(prefix) {
            out.push_str(&rest[..at]);
            out.push_str(with);
            let tail = &rest[at..];
            rest = &tail[tail.find('"').unwrap()..];
        }
        out + rest
    }

    #[test]
    fn mistakes_are_reported_instead_of_ignored() {
        let wrong = |text: &str| format!("{:#}", Config::parse(text).unwrap_err());
        assert!(wrong("[server]\nlissten = \"127.0.0.1:1\"").contains("lissten"));
        assert!(wrong("[house]\ntimezone = \"Mars/Olympus\"").contains("Mars/Olympus"));
        assert!(wrong("[[cameras]]\ndevice = \"cam\"").contains("not in the device list"));
        assert!(
            wrong("[vault]\npassphrase = \"env:KALE_TEST_UNSET_VARIABLE\"")
                .contains("KALE_TEST_UNSET_VARIABLE")
        );
        assert!(wrong("[enforcement]\ndriver = \"nftables\"").contains("admin"));
        assert!(Config::parse("").is_ok(), "everything has a default");
    }

    #[test]
    fn blocklists_in_both_formats() {
        let text = "# comment\nads.example\n0.0.0.0 tracker.example # why\n127.0.0.1 localhost\n\n::1 ip6-localhost\n";
        assert_eq!(parse_blocklist(text), ["ads.example", "tracker.example"]);
    }
}
