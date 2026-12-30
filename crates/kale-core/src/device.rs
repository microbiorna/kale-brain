use crate::{
    ids::{DeviceId, MacAddr, ZoneId},
    text::LocalizedText,
    time::Timestamp,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    net::IpAddr,
    time::Duration,
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceClass {
    IpCamera,
    Doorbell,
    SmartPlug,
    SmartTv,
    SmartSpeaker,
    Thermostat,
    Vacuum,
    Printer,
    Hub,
    Nas,
    Server,
    Router,
    AccessPoint,
    Phone,
    Tablet,
    Laptop,
    ContactSensor,
    MotionSensor,
    VibrationSensor,
    /// Smoke, gas or carbon monoxide.
    SmokeDetector,
    SmartLock,
    Siren,
    Microphone,
    RfScanner,
    #[default]
    Unknown,
}

impl DeviceClass {
    /// Fixed-function devices: a small, stable set of destinations is expected from them.
    pub fn is_iot(self) -> bool {
        !matches!(
            self,
            Self::Nas
                | Self::Server
                | Self::Router
                | Self::AccessPoint
                | Self::Phone
                | Self::Tablet
                | Self::Laptop
                | Self::Unknown
        )
    }

    /// Devices that can see or hear people. Silent uploads from these are a privacy breach.
    pub fn is_sensing(self) -> bool {
        matches!(
            self,
            Self::IpCamera | Self::Doorbell | Self::SmartSpeaker | Self::Microphone | Self::SmartTv
        )
    }

    pub fn is_camera(self) -> bool {
        matches!(self, Self::IpCamera | Self::Doorbell)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustLevel {
    #[default]
    Unknown,
    Trusted,
    /// Never isolated by any automatic or manual quarantine.
    Admin,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct Point {
    pub x: f64,
    pub y: f64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ZoneKind {
    Indoor,
    Outdoor,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Zone {
    pub id: ZoneId,
    pub name: LocalizedText,
    pub kind: ZoneKind,
    /// Outline on the floor plan, in plan units.
    #[serde(default)]
    pub polygon: Vec<Point>,
    /// Openings to neighbouring rooms, as points on the outline.
    #[serde(default)]
    pub passages: Vec<Point>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Device {
    pub id: DeviceId,
    pub name: LocalizedText,
    pub class: DeviceClass,
    #[serde(default)]
    pub trust: TrustLevel,
    #[serde(default)]
    pub zone: Option<ZoneId>,
    #[serde(default)]
    pub mac: Option<MacAddr>,
    #[serde(default)]
    pub ip: Option<IpAddr>,
    /// Names used by adapters: Zigbee friendly name, Home Assistant entity id, BLE address.
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub vendor: Option<String>,
    /// True for sensors and cameras that guard an entry point or the outside of the building.
    #[serde(default)]
    pub perimeter: bool,
    #[serde(default)]
    pub position: Option<Point>,
    /// Person whose arrival this device proves, for phones.
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub first_seen: Option<Timestamp>,
}

impl Device {
    pub fn new(id: impl Into<String>, name: LocalizedText, class: DeviceClass) -> Self {
        Self {
            id: DeviceId::new(id),
            name,
            class,
            trust: TrustLevel::Unknown,
            zone: None,
            mac: None,
            ip: None,
            aliases: Vec::new(),
            vendor: None,
            perimeter: false,
            position: None,
            owner: None,
            first_seen: None,
        }
    }
}

/// An address still belongs to its owner for this long after the last sign of life. Leases move to
/// other devices, but not while the old owner is around.
const SILENCE: Duration = Duration::from_secs(600);

/// Who an IP address belongs to.
#[derive(Clone, Debug)]
struct Claim {
    owner: DeviceId,
    /// Hardware address behind it. Missing for devices known by their IP address alone, until they
    /// speak.
    mac: Option<MacAddr>,
    /// Last sign of life. Starts with the first dispute if the owner has not spoken yet.
    heard: Option<Timestamp>,
}

/// Devices indexed by every name the outside world uses for them.
#[derive(Clone, Debug, Default)]
pub struct DeviceRegistry {
    devices: BTreeMap<DeviceId, Device>,
    zones: BTreeMap<ZoneId, Zone>,
    by_mac: HashMap<MacAddr, DeviceId>,
    /// One device can have several addresses: a server answers for its containers.
    by_ip: HashMap<IpAddr, Claim>,
    by_alias: HashMap<String, DeviceId>,
}

impl DeviceRegistry {
    pub fn new(devices: impl IntoIterator<Item = Device>, zones: impl IntoIterator<Item = Zone>) -> Self {
        let mut registry =
            Self { zones: zones.into_iter().map(|z| (z.id.clone(), z)).collect(), ..Self::default() };
        for device in devices {
            registry.upsert(device);
        }
        registry
    }

    pub fn upsert(&mut self, device: Device) {
        let id = &device.id;
        let moved = self.devices.get(id).and_then(|d| d.ip).filter(|old| device.ip != Some(*old));
        self.by_ip.retain(|ip, claim| claim.owner != *id || moved != Some(*ip));
        self.unindex_names(id);
        if let Some(mac) = device.mac {
            self.by_mac.insert(mac, id.clone());
        }
        if let Some(ip) = device.ip
            && self.by_ip.get(&ip).is_none_or(|claim| claim.owner != *id)
        {
            self.by_ip.insert(ip, Claim { owner: id.clone(), mac: device.mac, heard: None });
        }
        for alias in &device.aliases {
            self.by_alias.insert(alias.clone(), id.clone());
        }
        self.devices.insert(id.clone(), device);
    }

    fn unindex_names(&mut self, id: &DeviceId) {
        self.by_mac.retain(|_, v| v != id);
        self.by_alias.retain(|_, v| v != id);
    }

    pub fn remove(&mut self, id: &DeviceId) -> Option<Device> {
        self.unindex_names(id);
        self.by_ip.retain(|_, claim| claim.owner != *id);
        self.devices.remove(id)
    }

    /// Also finds a device by the identifier it had as a stranger, before somebody gave it a name.
    pub fn get(&self, id: &DeviceId) -> Option<&Device> {
        self.devices.get(id).or_else(|| id.as_mac().and_then(|mac| self.by_mac(mac)))
    }
    pub fn by_mac(&self, mac: MacAddr) -> Option<&Device> {
        self.by_mac.get(&mac).and_then(|id| self.devices.get(id))
    }
    pub fn by_ip(&self, ip: IpAddr) -> Option<&Device> {
        self.by_ip.get(&ip).and_then(|claim| self.devices.get(&claim.owner))
    }
    pub fn by_alias(&self, alias: &str) -> Option<&Device> {
        self.by_alias.get(alias).and_then(|id| self.devices.get(id))
    }
    pub fn iter(&self) -> impl Iterator<Item = &Device> {
        self.devices.values()
    }
    pub fn zones(&self) -> impl Iterator<Item = &Zone> {
        self.zones.values()
    }
    pub fn zone(&self, id: &ZoneId) -> Option<&Zone> {
        self.zones.get(id)
    }
    pub fn len(&self) -> usize {
        self.devices.len()
    }
    pub fn is_empty(&self) -> bool {
        self.devices.is_empty()
    }

    pub fn set_trust(&mut self, id: &DeviceId, trust: TrustLevel) -> bool {
        self.devices.get_mut(id).map(|d| d.trust = trust).is_some()
    }

    /// The device behind the addresses of a frame. The hardware address decides, except for devices
    /// that are known by their IP address alone: containers often share the card of their host.
    pub fn behind(&self, mac: MacAddr, ip: Option<IpAddr>) -> Option<&Device> {
        ip.and_then(|ip| self.by_ip.get(&ip))
            .filter(|claim| self.is_address_only(&claim.owner) && claim.mac.is_none_or(|m| m == mac))
            .and_then(|claim| self.devices.get(&claim.owner))
            .or_else(|| self.by_mac(mac))
    }

    fn is_address_only(&self, id: &DeviceId) -> bool {
        self.devices.get(id).is_some_and(|d| d.mac.is_none())
    }

    /// Whether `mac` may call `ip` its own. Not while another device still uses it: a borrowed
    /// address must not turn a stranger into somebody else.
    pub fn may_use(&mut self, at: Timestamp, mac: MacAddr, ip: IpAddr) -> bool {
        self.by_ip.get_mut(&ip).is_none_or(|claim| {
            claim.mac.is_none_or(|owner| owner == mac) || at.since(*claim.heard.get_or_insert(at)) >= SILENCE
        })
    }

    /// A packet came from this address. Keeps the claim of its owner alive.
    pub fn hear(&mut self, at: Timestamp, mac: MacAddr, ip: IpAddr) {
        let Some(owner) = self.by_ip.get(&ip).map(|claim| claim.owner.clone()) else { return };
        let known = self.by_mac.get(&mac) == Some(&owner) || self.is_address_only(&owner);
        if known && self.may_use(at, mac, ip) {
            self.by_ip.insert(ip, Claim { owner, mac: Some(mac), heard: Some(at) });
        }
    }

    /// `mac` announced that it answers for `ip`. A device keeps its main address for as long as it
    /// uses it and may answer for others besides.
    pub fn observe_ip(&mut self, at: Timestamp, mac: MacAddr, ip: IpAddr) {
        if !self.may_use(at, mac, ip) {
            return;
        }
        let Some(id) = self.claim(at, mac, ip) else { return };
        let main = self.devices.get(&id).and_then(|d| d.ip);
        let in_use = main
            .and_then(|main| self.by_ip.get_mut(&main))
            .is_some_and(|claim| claim.owner == id && at.since(*claim.heard.get_or_insert(at)) < SILENCE);
        if !in_use && let Some(device) = self.devices.get_mut(&id) {
            device.ip = Some(ip);
        }
    }

    /// The DHCP server gave `ip` to `mac`. The hardware address stays, the IP address moves.
    pub fn assign_ip(&mut self, at: Timestamp, mac: MacAddr, ip: IpAddr) {
        let Some(id) = self.claim(at, mac, ip) else { return };
        let Some(device) = self.devices.get_mut(&id) else { return };
        if let Some(old) = device.ip.replace(ip).filter(|old| *old != ip) {
            self.by_ip.remove(&old);
        }
    }

    /// Writes down the new user of an address and takes it from the old one.
    fn claim(&mut self, at: Timestamp, mac: MacAddr, ip: IpAddr) -> Option<DeviceId> {
        let current = self.by_ip.get(&ip).map(|claim| claim.owner.clone());
        let id = match &current {
            Some(owner) if self.is_address_only(owner) => owner.clone(),
            _ => self.by_mac.get(&mac)?.clone(),
        };
        if let Some(device) = current.filter(|old| *old != id).and_then(|old| self.devices.get_mut(&old)) {
            device.ip = device.ip.filter(|old| *old != ip);
        }
        self.by_ip.insert(ip, Claim { owner: id.clone(), mac: Some(mac), heard: Some(at) });
        Some(id)
    }

    /// Whether frames of this device carry the hardware address `mac`.
    pub fn uses_mac(&self, id: &DeviceId, mac: MacAddr) -> bool {
        self.by_mac.get(&mac) == Some(id)
            || self.by_ip.values().any(|claim| claim.owner == *id && claim.mac == Some(mac))
    }

    pub fn is_indoor(&self, device: &Device) -> bool {
        device.zone.as_ref().and_then(|z| self.zones.get(z)).is_some_and(|z| z.kind == ZoneKind::Indoor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_follows_address_changes_and_reindexes() {
        let mac: MacAddr = "00:11:22:33:44:55".parse().unwrap();
        let mut plug = Device::new("plug", LocalizedText::same("Plug"), DeviceClass::SmartPlug);
        plug.mac = Some(mac);
        plug.ip = Some("192.168.1.10".parse().unwrap());
        plug.aliases = vec!["zb-plug".into()];
        let mut registry = DeviceRegistry::new([plug.clone()], []);

        registry.assign_ip(AT, mac, "192.168.1.77".parse().unwrap());
        assert!(registry.by_ip("192.168.1.10".parse().unwrap()).is_none());
        assert_eq!(registry.by_ip("192.168.1.77".parse().unwrap()).unwrap().id, plug.id);

        plug.aliases = vec!["renamed".into()];
        registry.upsert(plug.clone());
        assert!(registry.by_alias("zb-plug").is_none());
        assert!(registry.by_alias("renamed").is_some());
        assert!(registry.remove(&plug.id).is_some());
        assert!(registry.by_mac(mac).is_none() && registry.is_empty());
    }

    const AT: Timestamp = Timestamp(1_798_416_000_000);
    const SERVER: MacAddr = MacAddr([0, 1, 2, 3, 4, 14]);
    const PHONE: MacAddr = MacAddr([0, 1, 2, 3, 4, 50]);

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([192, 168, 1, last])
    }

    fn device(id: &str, mac: Option<MacAddr>, last: u8) -> Device {
        let mut d = Device::new(id, LocalizedText::same(id), DeviceClass::Server);
        (d.mac, d.ip) = (mac, Some(ip(last)));
        d
    }

    fn id_of(device: Option<&Device>) -> Option<&str> {
        device.map(|d| d.id.as_str())
    }

    /// Unraid gives containers addresses of their own behind the hardware address of the server.
    #[test]
    fn a_server_keeps_its_address_while_it_answers_for_its_containers() {
        let mut registry = DeviceRegistry::new([device("server", Some(SERVER), 14)], []);
        for s in 0..40 {
            registry.observe_ip(AT.plus_secs(s * 60), SERVER, ip(15));
            registry.observe_ip(AT.plus_secs(s * 60 + 1), SERVER, ip(14));
        }
        assert_eq!(registry.get(&"server".into()).unwrap().ip, Some(ip(14)));
        assert_eq!(id_of(registry.by_ip(ip(15))), Some("server"));
        assert_eq!(id_of(registry.by_ip(ip(14))), Some("server"));
        // Once the old address is silent for good, the device has moved.
        for s in 0..=10 {
            registry.observe_ip(AT.plus_secs(3_000 + s * 60), SERVER, ip(15));
        }
        assert_eq!(registry.get(&"server".into()).unwrap().ip, Some(ip(15)));
    }

    /// A container can be told apart from its host by listing it with nothing but its address.
    #[test]
    fn a_device_without_hardware_address_is_known_by_its_ip() {
        let devices = [device("server", Some(SERVER), 14), device("dns", None, 15)];
        let mut registry = DeviceRegistry::new(devices, []);
        registry.observe_ip(AT, SERVER, ip(15));
        assert_eq!(id_of(registry.behind(SERVER, Some(ip(15)))), Some("dns"));
        assert_eq!(id_of(registry.behind(SERVER, Some(ip(14)))), Some("server"));
        assert_eq!(id_of(registry.behind(SERVER, None)), Some("server"));
        assert!(registry.uses_mac(&"dns".into(), SERVER) && registry.uses_mac(&"server".into(), SERVER));

        // Somebody else with the address of the container is not the container.
        assert_eq!(id_of(registry.behind(PHONE, Some(ip(15)))), None);
        registry.observe_ip(AT.plus_secs(60), PHONE, ip(15));
        assert_eq!(id_of(registry.behind(SERVER, Some(ip(15)))), Some("dns"));
        // The container has moved to another machine. It is still the container.
        registry.hear(AT.plus_secs(700), PHONE, ip(15));
        assert_eq!(id_of(registry.behind(PHONE, Some(ip(15)))), Some("dns"));
    }

    #[test]
    fn an_address_moves_only_after_its_owner_has_gone_silent() {
        let devices = [device("server", Some(SERVER), 14), device("phone", Some(PHONE), 50)];
        let mut registry = DeviceRegistry::new(devices, []);
        assert!(!registry.may_use(AT, PHONE, ip(14)), "configured, although it has not spoken yet");
        registry.hear(AT.plus_secs(500), SERVER, ip(14));
        registry.observe_ip(AT.plus_secs(1_000), PHONE, ip(14));
        assert_eq!(id_of(registry.by_ip(ip(14))), Some("server"));

        registry.observe_ip(AT.plus_secs(1_100), PHONE, ip(14));
        assert_eq!(id_of(registry.by_ip(ip(14))), Some("phone"));
        assert_eq!(registry.get(&"server".into()).unwrap().ip, None, "a block must not hit the new owner");
        registry.observe_ip(AT.plus_secs(1_200), SERVER, ip(77));
        assert_eq!(registry.get(&"server".into()).unwrap().ip, Some(ip(77)));
    }

    #[test]
    fn a_named_device_answers_to_the_identifier_it_had_as_a_stranger() {
        let registry = DeviceRegistry::new([device("phone", Some(PHONE), 50)], []);
        assert_eq!(id_of(registry.get(&DeviceId::from_mac(PHONE))), Some("phone"));
        assert!(registry.get(&DeviceId::from_mac(SERVER)).is_none());
    }
}
