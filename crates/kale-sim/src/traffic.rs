//! What each device does on the network on an ordinary day.

use kale_net::craft::TlsStack;
use std::net::Ipv4Addr;

#[derive(Clone, Copy, Debug)]
pub enum When {
    Always,
    /// Local hours, end exclusive.
    Hours(u8, u8),
    /// While this person is home, within local hours.
    Home(&'static str, u8, u8),
}

#[derive(Clone, Copy, Debug)]
pub struct Service {
    pub host: &'static str,
    pub ip: Ipv4Addr,
    pub port: u16,
}

const fn cloud(host: &'static str, octet: u8, port: u16) -> Service {
    Service { host, ip: Ipv4Addr::new(198, 51, 100, octet), port }
}

pub const TV_STREAM: Service = cloud("cdn.dizi.example", 40, 443);
pub const KIDS_VIDEO: Service = cloud("video.cocukkanali.example", 41, 443);
pub const PHOTOS: Service = cloud("yukle.fotobulut.example", 42, 443);
pub const BACKUP: Service = cloud("kasa.yedekleme.example", 43, 443);
/// The attacker's drop zone. Known only by its address.
pub const DROP_ZONE: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 66);

#[derive(Clone, Copy, Debug)]
pub struct Habit {
    pub device: &'static str,
    /// `None` visits a random web site.
    pub service: Option<Service>,
    pub stack: TlsStack,
    pub every_s: f64,
    pub up: u32,
    pub down: u32,
    pub when: When,
}

const fn habit(
    device: &'static str,
    service: Service,
    stack: TlsStack,
    every_s: f64,
    up: u32,
    down: u32,
) -> Habit {
    Habit { device, service: Some(service), stack, every_s, up, down, when: When::Always }
}

pub const HABITS: [Habit; 22] = {
    use TlsStack::{Browser, Embedded, Legacy};
    let camera = cloud("cloud.lumacam.example", 11, 443);
    let plug = cloud("mqtt.voltbag.example", 25, 8883);
    let push = cloud("push.mobilservis.example", 30, 443);
    [
        habit("cam-door", camera, Embedded, 60.0, 1_100, 600),
        habit("cam-garden", camera, Embedded, 60.0, 1_100, 600),
        habit("cam-living", camera, Embedded, 60.0, 1_100, 600),
        habit("cam-nursery", camera, Embedded, 60.0, 1_100, 600),
        habit("tv", cloud("api.ekrantv.example", 20, 443), Embedded, 300.0, 1_800, 4_000),
        habit("speaker", cloud("assistant.sesli.example", 21, 443), Embedded, 120.0, 1_400, 1_500),
        habit("thermostat", cloud("iot.termoev.example", 22, 443), Legacy, 300.0, 500, 400),
        habit("vacuum", cloud("fleet.supurge.example", 23, 443), Legacy, 180.0, 700, 500),
        habit("printer", cloud("ink.yaziciservis.example", 24, 443), Legacy, 1_800.0, 900, 700),
        habit("plug-coffee", plug, Legacy, 60.0, 260, 200),
        habit("plug-lamp", plug, Legacy, 60.0, 260, 200),
        habit("nas", cloud("update.nasos.example", 26, 443), Embedded, 3_600.0, 1_200, 9_000),
        Habit {
            when: When::Home("Deniz", 0, 24),
            ..habit("phone-deniz", push, Browser, 240.0, 2_000, 3_000)
        },
        Habit { when: When::Home("Ada", 0, 24), ..habit("phone-ada", push, Browser, 240.0, 2_000, 3_000) },
        Habit {
            device: "phone-deniz",
            service: None,
            stack: Browser,
            every_s: 100.0,
            up: 6_000,
            down: 240_000,
            when: When::Home("Deniz", 7, 24),
        },
        Habit {
            device: "phone-ada",
            service: None,
            stack: Browser,
            every_s: 90.0,
            up: 6_000,
            down: 240_000,
            when: When::Home("Ada", 7, 24),
        },
        Habit {
            device: "laptop",
            service: None,
            stack: Browser,
            every_s: 45.0,
            up: 12_000,
            down: 400_000,
            when: When::Home("Ada", 9, 13),
        },
        Habit {
            when: When::Hours(8, 22),
            ..habit("tablet", cloud("oyun.cocukkanali.example", 44, 443), Browser, 200.0, 3_000, 60_000)
        },
        Habit {
            when: When::Hours(7, 23),
            ..habit("tv", cloud("reklam.ekrantv.example", 27, 443), Embedded, 900.0, 2_500, 30_000)
        },
        Habit {
            when: When::Hours(8, 22),
            ..habit("laptop", cloud("update.masaustu.example", 28, 443), Browser, 2_400.0, 1_500, 20_000)
        },
        Habit {
            when: When::Home("Deniz", 20, 23),
            ..habit("phone-deniz", PHOTOS, Browser, 1_500.0, 90_000, 2_000)
        },
        Habit {
            when: When::Home("Ada", 20, 23),
            ..habit("phone-ada", PHOTOS, Browser, 1_500.0, 90_000, 2_000)
        },
    ]
};

const FIRST: [&str; 20] = [
    "haber", "spor", "hava", "tarif", "kitap", "film", "muzik", "oyun", "harita", "market", "moda", "sanat",
    "bilim", "teknik", "gezi", "saglik", "finans", "forum", "video", "sozluk",
];
const SECOND: [&str; 12] = [
    "merkezi", "dunyasi", "rehberi", "gunlugu", "plus", "online", "portal", "kutusu", "evi", "atlasi",
    "postasi", "bahcesi",
];
pub const SITES: usize = FIRST.len() * SECOND.len();

/// One of a few hundred ordinary web sites.
pub fn site(index: usize) -> (String, Ipv4Addr) {
    let i = index % SITES;
    let host = format!("www.{}{}.example", FIRST[i / SECOND.len()], SECOND[i % SECOND.len()]);
    (host, Ipv4Addr::new(192, 0, 2, 1 + (i % 250) as u8))
}

/// A running bulk transfer.
#[derive(Clone, Debug)]
pub struct Transfer {
    pub device: &'static str,
    pub ip: Ipv4Addr,
    pub ports: (u16, u16),
    pub up_bps: u64,
    pub down_bps: u64,
    pub until: kale_core::Timestamp,
    /// Part of an attack. Continues to knock when it is blocked.
    pub hostile: bool,
}
