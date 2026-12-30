//! The simulated home: floor plan, devices and their addresses.

use kale_core::{
    Device, DeviceClass, DeviceId, DeviceRegistry, LocalizedText, MacAddr, TrustLevel, Zone, ZoneKind,
    device::Point,
};
use kale_engine::EngineConfig;
use kale_net::{NetConfig, craft::Host};
use kale_physical::{
    rf::wifi::WifiConfig,
    vision::{
        CameraSetup, Classifier, Rect,
        synth::{Backdrop, DOOR, HEIGHT, WIDTH},
    },
};
use std::net::Ipv4Addr;

pub const PEOPLE: [&str; 2] = ["Deniz", "Ada"];
pub const SSID: &str = "KALE-Ev";
pub const ZIGBEE_TOPIC: &str = "zigbee2mqtt";
/// The doorbell is part of the door camera and known to Home Assistant under this name.
pub const DOORBELL: &str = "event.kapi_zili";
/// An address nobody owns.
pub const DECOY: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 250);

/// id, Turkish name, English name, class, zone, x, y, last octet of the address (0 for Zigbee)
type Row = (&'static str, &'static str, &'static str, DeviceClass, &'static str, f64, f64, u8);

const DEVICES: [Row; 34] = {
    use DeviceClass::*;
    [
        ("gateway", "Ağ Geçidi", "Gateway", Router, "office", 790.0, 112.0, 1),
        ("ap", "Erişim Noktası", "Access Point", AccessPoint, "hall", 752.0, 368.0, 2),
        ("kale", "KALE Sunucusu", "KALE Server", Server, "office", 700.0, 112.0, 5),
        ("nas", "NAS", "NAS", Nas, "office", 606.0, 112.0, 10),
        ("hub", "Zigbee Koordinatörü", "Zigbee Coordinator", Hub, "office", 790.0, 214.0, 11),
        ("laptop", "Çalışma Bilgisayarı", "Work Laptop", Laptop, "office", 690.0, 262.0, 21),
        ("phone-deniz", "Deniz'in Telefonu", "Deniz's Phone", Phone, "living", 520.0, 470.0, 31),
        ("phone-ada", "Ada'nın Telefonu", "Ada's Phone", Phone, "bedroom", 960.0, 210.0, 32),
        ("tablet", "Çocuk Tableti", "Kids' Tablet", Tablet, "kids", 960.0, 530.0, 33),
        ("cam-door", "Kapı Kamerası", "Door Camera", IpCamera, "porch", 838.0, 628.0, 41),
        ("cam-garden", "Bahçe Kamerası", "Garden Camera", IpCamera, "garden", 274.0, 120.0, 42),
        ("cam-living", "Salon Kamerası", "Living Room Camera", IpCamera, "living", 330.0, 362.0, 43),
        ("cam-nursery", "Bebek Monitörü", "Baby Monitor", IpCamera, "kids", 1088.0, 362.0, 44),
        ("tv", "Akıllı TV", "Smart TV", SmartTv, "living", 520.0, 570.0, 51),
        ("speaker", "Akıllı Hoparlör", "Smart Speaker", SmartSpeaker, "kitchen", 338.0, 104.0, 52),
        ("thermostat", "Termostat", "Thermostat", Thermostat, "hall", 668.0, 462.0, 53),
        ("vacuum", "Robot Süpürge", "Robot Vacuum", Vacuum, "living", 606.0, 420.0, 54),
        ("printer", "Yazıcı", "Printer", Printer, "office", 592.0, 298.0, 55),
        (
            "plug-coffee",
            "Kahve Makinesi Prizi",
            "Coffee Machine Plug",
            SmartPlug,
            "kitchen",
            512.0,
            104.0,
            61,
        ),
        ("plug-lamp", "Salon Lambası Prizi", "Living Room Lamp Plug", SmartPlug, "living", 334.0, 566.0, 62),
        ("rf-scout", "RF Gözcüsü", "RF Scout", RfScanner, "hall", 830.0, 470.0, 63),
        ("mic-hall", "Akustik Sensör", "Acoustic Sensor", Microphone, "hall", 690.0, 540.0, 64),
        ("door-front", "Giriş Kapısı", "Front Door", ContactSensor, "hall", 750.0, 600.0, 0),
        ("lock-front", "Kapı Kilidi", "Door Lock", SmartLock, "hall", 792.0, 578.0, 0),
        (
            "vibration-front",
            "Kapı Titreşim Sensörü",
            "Door Vibration Sensor",
            VibrationSensor,
            "hall",
            716.0,
            578.0,
            0,
        ),
        ("window-living", "Salon Penceresi", "Living Room Window", ContactSensor, "living", 420.0, 600.0, 0),
        ("door-patio", "Bahçe Kapısı", "Patio Door", ContactSensor, "living", 300.0, 470.0, 0),
        ("window-kitchen", "Mutfak Penceresi", "Kitchen Window", ContactSensor, "kitchen", 300.0, 214.0, 0),
        (
            "window-bedroom",
            "Yatak Odası Penceresi",
            "Bedroom Window",
            ContactSensor,
            "bedroom",
            970.0,
            70.0,
            0,
        ),
        (
            "window-kids",
            "Çocuk Odası Penceresi",
            "Kids' Room Window",
            ContactSensor,
            "kids",
            1120.0,
            470.0,
            0,
        ),
        ("motion-hall", "Hol Hareket Sensörü", "Hall Motion Sensor", MotionSensor, "hall", 838.0, 350.0, 0),
        (
            "motion-living",
            "Salon Hareket Sensörü",
            "Living Room Motion Sensor",
            MotionSensor,
            "living",
            620.0,
            350.0,
            0,
        ),
        (
            "motion-kitchen",
            "Mutfak Hareket Sensörü",
            "Kitchen Motion Sensor",
            MotionSensor,
            "kitchen",
            540.0,
            310.0,
            0,
        ),
        ("siren", "Siren", "Siren", Siren, "hall", 662.0, 350.0, 0),
    ]
};

const ZONES: [(&str, &str, &str, ZoneKind, [f64; 4]); 8] = [
    ("garden", "Bahçe", "Garden", ZoneKind::Outdoor, [20.0, 20.0, 300.0, 740.0]),
    ("porch", "Ön Giriş", "Porch", ZoneKind::Outdoor, [300.0, 600.0, 1180.0, 740.0]),
    ("kitchen", "Mutfak", "Kitchen", ZoneKind::Indoor, [300.0, 70.0, 560.0, 330.0]),
    ("office", "Çalışma Odası", "Office", ZoneKind::Indoor, [560.0, 70.0, 820.0, 330.0]),
    ("bedroom", "Yatak Odası", "Bedroom", ZoneKind::Indoor, [820.0, 70.0, 1120.0, 330.0]),
    ("living", "Salon", "Living Room", ZoneKind::Indoor, [300.0, 330.0, 640.0, 600.0]),
    ("hall", "Hol", "Hall", ZoneKind::Indoor, [640.0, 330.0, 860.0, 600.0]),
    ("kids", "Çocuk Odası", "Kids' Room", ZoneKind::Indoor, [860.0, 330.0, 1120.0, 600.0]),
];

/// Doorways without a sensor.
const PASSAGES: [(&str, f64, f64); 5] = [
    ("hall", 640.0, 480.0),
    ("hall", 720.0, 330.0),
    ("hall", 860.0, 540.0),
    ("hall", 840.0, 330.0),
    ("kitchen", 440.0, 330.0),
];

pub struct House;

impl House {
    pub fn host(id: &str) -> Host {
        let index = DEVICES.iter().position(|d| d.0 == id).unwrap_or(0);
        Host { mac: Self::mac(index), ip: Ipv4Addr::new(192, 168, 1, DEVICES[index].7) }
    }

    fn mac(index: usize) -> MacAddr {
        // A prefix without an owner in the IEEE registry: the twin accuses no real vendor.
        MacAddr([0xa0, 0xb1, 0xc2, 0x4b, 0x41, index as u8])
    }

    /// Something on the internet, as seen behind the gateway.
    pub fn wan(ip: Ipv4Addr) -> Host {
        Host { mac: Self::host("gateway").mac, ip }
    }

    pub fn network_ids() -> impl Iterator<Item = &'static str> {
        DEVICES.iter().filter(|d| d.7 != 0).map(|d| d.0)
    }

    /// Zigbee devices as (id, friendly name, position).
    pub fn zigbee() -> impl Iterator<Item = (&'static str, &'static str, Point)> {
        DEVICES.iter().filter(|d| d.7 == 0).map(|d| (d.0, d.1, Point { x: d.5, y: d.6 }))
    }

    pub fn is_perimeter(id: &str) -> bool {
        matches!(
            id,
            "cam-door" | "cam-garden" | "door-front" | "lock-front" | "vibration-front" | "door-patio"
        ) || id.starts_with("window-")
    }

    pub fn registry() -> DeviceRegistry {
        let devices = DEVICES.iter().enumerate().map(|(i, (id, tr, en, class, zone, x, y, octet))| {
            let mut d = Device::new(*id, LocalizedText::new(*tr, *en), *class);
            d.zone = Some((*zone).into());
            d.position = Some(Point { x: *x, y: *y });
            d.perimeter = Self::is_perimeter(id);
            d.trust = if matches!(*id, "gateway" | "ap" | "kale" | "laptop" | "phone-deniz") {
                TrustLevel::Admin
            } else {
                TrustLevel::Trusted
            };
            if *octet == 0 {
                d.aliases = vec![(*tr).to_owned()];
            } else {
                d.mac = Some(Self::mac(i));
                if *class == DeviceClass::SmartPlug {
                    // Wi-Fi plugs that report their relay over MQTT.
                    d.aliases = vec![(*id).to_owned()];
                }
                if *id == "cam-door" {
                    d.aliases = vec![DOORBELL.to_owned()];
                }
                d.ip = Some(Ipv4Addr::new(192, 168, 1, *octet).into());
            }
            d.owner = match *id {
                "phone-deniz" => Some("Deniz".into()),
                "phone-ada" => Some("Ada".into()),
                _ => None,
            };
            d
        });
        let zones = ZONES.iter().map(|(id, tr, en, kind, [x0, y0, x1, y1])| Zone {
            id: (*id).into(),
            name: LocalizedText::new(*tr, *en),
            kind: *kind,
            polygon: [(x0, y0), (x1, y0), (x1, y1), (x0, y1)].map(|(x, y)| Point { x: *x, y: *y }).to_vec(),
            passages: PASSAGES
                .iter()
                .filter(|(zone, ..)| zone == id)
                .map(|(_, x, y)| Point { x: *x, y: *y })
                .collect(),
        });
        DeviceRegistry::new(devices, zones)
    }

    pub fn cameras() -> [(DeviceId, Backdrop); 4] {
        [
            ("cam-door".into(), Backdrop::Porch),
            ("cam-garden".into(), Backdrop::Garden),
            ("cam-living".into(), Backdrop::Living),
            ("cam-nursery".into(), Backdrop::Nursery),
        ]
    }

    /// Engine settings an installer would write for this house.
    pub fn engine_config(classifier: Classifier) -> EngineConfig {
        let (x, y, w, h) = DOOR;
        let door = Rect::new(x / WIDTH as f32, y / HEIGHT as f32, w / WIDTH as f32, h / HEIGHT as f32);
        let cameras = Self::cameras()
            .into_iter()
            .map(|(device, backdrop)| CameraSetup {
                door: (backdrop == Backdrop::Porch).then_some(door),
                // The neighbour's window at the edge of the garden picture.
                private_zones: if backdrop == Backdrop::Garden {
                    vec![Rect::new(0.02, 0.18, 0.13, 0.24)]
                } else {
                    Vec::new()
                },
                device,
            })
            .collect();
        let gateway = Self::host("gateway");
        EngineConfig {
            net: NetConfig {
                lan: "192.168.1.0/24".parse().ok().into_iter().collect(),
                gateway: Some(gateway.ip),
                pinned: [(gateway.ip, gateway.mac)].into(),
                dhcp_servers: vec![gateway.mac],
                decoys: vec![DECOY.into()],
                blocklist: vec!["c2-panel.example".into()],
                ..NetConfig::default()
            },
            wifi: WifiConfig { ssids: [SSID.to_owned()].into(), bssids: [Self::host("ap").mac].into() },
            zigbee_topic: ZIGBEE_TOPIC.into(),
            cameras,
            presence_timeout_s: 900,
            auto_register: false,
            classifier,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_house_is_consistent() {
        let registry = House::registry();
        assert_eq!(registry.len(), DEVICES.len());
        for device in registry.iter() {
            let zone = registry.zone(device.zone.as_ref().unwrap()).unwrap();
            let p = device.position.unwrap();
            let (a, c) = (zone.polygon[0], zone.polygon[2]);
            assert!(
                p.x >= a.x && p.x <= c.x && p.y >= a.y && p.y <= c.y,
                "{} is outside {}",
                device.id,
                zone.id
            );
        }
        assert_eq!(House::network_ids().count(), 22);
        assert_eq!(House::host("nas").ip, Ipv4Addr::new(192, 168, 1, 10));
        assert!(kale_net::oui::vendor(House::host("cam-living").mac).is_none());
        let mut addresses: Vec<_> = registry.iter().filter_map(|d| d.ip).collect();
        addresses.sort();
        addresses.dedup();
        assert_eq!(addresses.len(), 22);
    }
}
