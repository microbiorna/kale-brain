//! The first configuration file. A house that has none yet gets one that watches and changes
//! nothing, with the gateway and this machine already protected.

use crate::config::Config;
use anyhow::Context;
use kale_core::time::LocalClock;
use kale_net::surroundings::{Surroundings, look_around};
use std::{fmt::Write as _, fs::OpenOptions, io::Write as _, path::Path};

const TEMPLATE: &str = include_str!("starter.toml");

/// Writes the file. An existing one is never touched.
pub fn write(path: &Path) -> anyhow::Result<()> {
    let around = look_around();
    match &around {
        Some(a) => tracing::info!(interface = %a.interface, gateway = %a.gateway, "found the network"),
        None => tracing::warn!("no network with a gateway was found, fill in [network] by hand"),
    }
    let text = render(around.as_ref(), std::env::var("TZ").ok().as_deref());
    // Whatever was found on this machine must not lead to a file that KALE rejects.
    Config::parse(&text).context("the first configuration is not valid")?;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .and_then(|mut file| file.write_all(text.as_bytes()))
        .with_context(|| format!("cannot write {}", path.display()))
}

fn render(around: Option<&Surroundings>, timezone: Option<&str>) -> String {
    let known = |tz: &&str| LocalClock::parse(tz).is_some();
    let timezone = timezone.filter(known).unwrap_or("Europe/Istanbul");
    let (mut admins, mut network) = (String::new(), String::new());
    if let Some(a) = around {
        let mac = a.gateway_mac.map(|mac| format!("mac = \"{mac}\"\n")).unwrap_or_default();
        let _ = write!(
            admins,
            "[[devices]]\nid = \"gateway\"\nname = {{ tr = \"Ağ Geçidi\", en = \"Gateway\" }}\nclass = \"router\"\n\
             ip = \"{}\"\n{mac}trust = \"admin\"\n\
             [[devices]]\nid = \"kale\"\nname = {{ tr = \"KALE Sunucusu\", en = \"KALE Server\" }}\nclass = \"server\"\n\
             ip = \"{}\"\nmac = \"{}\"\ntrust = \"admin\"",
            a.gateway, a.address, a.mac
        );
        let _ = write!(
            network,
            "[network]\ninterface = \"{}\"\nlan = [\"{}\"]\ngateway = \"{}\"",
            a.interface, a.lan, a.gateway
        );
        if let Some(mac) = a.gateway_mac {
            let _ = write!(network, "\n[network.pinned]\n\"{}\" = \"{mac}\"", a.gateway);
        }
    } else {
        network.push_str(
            "#[network]\n#interface = \"br0\"\n#lan = [\"192.168.1.0/24\"]\n#gateway = \"192.168.1.1\"",
        );
    }
    TEMPLATE.replace("@timezone@", timezone).replace("@admins@", &admins).replace("@network@", &network)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Driver, TlsConfig};
    use kale_core::TrustLevel;

    fn house() -> Surroundings {
        Surroundings {
            interface: "br0".into(),
            address: "192.168.7.14".parse().unwrap(),
            mac: "02:00:00:00:00:14".parse().unwrap(),
            lan: "192.168.7.0/24".parse().unwrap(),
            gateway: "192.168.7.1".parse().unwrap(),
            gateway_mac: Some("02:00:00:00:00:01".parse().unwrap()),
        }
    }

    #[test]
    fn it_watches_and_protects_the_essentials() {
        let config = Config::parse(&render(Some(&house()), Some("America/New_York"))).unwrap();
        assert_eq!(config.enforcement.driver, Driver::DryRun);
        assert_eq!(config.server.tls, TlsConfig::Off);
        assert_eq!(config.house.timezone, "America/New_York");
        assert_eq!(config.network.interface.as_deref(), Some("br0"));
        assert_eq!(config.network.pinned.len(), 1);
        let admins: Vec<_> = config.devices.iter().map(|d| (d.id.as_str(), d.trust)).collect();
        assert_eq!(admins, [("gateway", TrustLevel::Admin), ("kale", TrustLevel::Admin)]);
        assert!(config.mqtt.is_none() && config.home_assistant.is_none() && config.cameras.is_empty());
    }

    #[test]
    fn it_is_valid_without_a_network_or_a_known_time_zone() {
        let config = Config::parse(&render(None, Some("Mars/Olympus"))).unwrap();
        assert_eq!((config.house.timezone.as_str(), config.devices.len()), ("Europe/Istanbul", 0));
        let quiet = Surroundings { gateway_mac: None, ..house() };
        assert!(Config::parse(&render(Some(&quiet), None)).unwrap().network.pinned.is_empty());
    }

    /// Explanations have a space after the #, settings have none. Removing every such # has to
    /// give a configuration that works, or people would copy mistakes.
    #[test]
    fn every_line_that_is_switched_off_can_be_switched_on() {
        for around in [Some(house()), None] {
            let text: String = render(around.as_ref(), None)
                .lines()
                .map(|line| match line.strip_prefix('#') {
                    Some(setting) if !setting.starts_with(' ') => format!("{setting}\n"),
                    _ => format!("{line}\n"),
                })
                .collect();
            // There are no secrets on the machine that runs the tests.
            let config = Config::parse(&text.replace("file:/run/secrets/", "")).unwrap();
            assert!(config.mqtt.is_some() && config.home_assistant.is_some());
            assert_eq!((config.cameras.len(), config.zones.len()), (1, 3));
            assert_eq!(config.vision.ollama.unwrap().server.model, "qwen2.5vl:7b");
            assert_eq!(config.enforcement.driver, Driver::DryRun);
        }
    }

    #[test]
    fn an_existing_file_is_never_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kale.toml");
        write(&path).unwrap();
        assert!(Config::load(&path).is_ok());
        std::fs::write(&path, "mine").unwrap();
        assert!(write(&path).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "mine");
        assert!(write(&dir.path().join("missing/kale.toml")).is_err());
    }
}
