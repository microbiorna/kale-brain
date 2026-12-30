#![allow(clippy::unwrap_used)]
//! Detectors run on crafted frames through the complete sentinel.

use kale_core::{
    Device, DeviceClass, DeviceRegistry, EventDraft, EventKind, LocalizedText, MacAddr, Severity, Timestamp,
    TrustLevel,
    event::{DnsThreat, EventTag, TlsReason},
    time::LocalClock,
};
use kale_net::{
    NetConfig, NetSentinel, RawFrame,
    craft::{self, Host, Tcp, TlsStack},
};
use std::net::Ipv4Addr;

/// 03:00 in Istanbul.
const START: Timestamp = Timestamp(1_798_416_000_000);
const DAY_S: i64 = 86_400;

const ROUTER: Host = Host { mac: MacAddr([0x74, 0x83, 0xc2, 0, 0, 1]), ip: Ipv4Addr::new(192, 168, 1, 1) };
const CAMERA: Host = Host { mac: MacAddr([0x44, 0x19, 0xb6, 0, 0, 20]), ip: Ipv4Addr::new(192, 168, 1, 20) };
const PLUG: Host = Host { mac: MacAddr([0x24, 0x0a, 0xc4, 0, 0, 30]), ip: Ipv4Addr::new(192, 168, 1, 30) };
const NAS: Host = Host { mac: MacAddr([0x00, 0x11, 0x32, 0, 0, 10]), ip: Ipv4Addr::new(192, 168, 1, 10) };
const LAPTOP: Host = Host { mac: MacAddr([0x3c, 0x22, 0xfb, 0, 0, 40]), ip: Ipv4Addr::new(192, 168, 1, 40) };

const VENDOR: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 10);
const BACKUP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 99);
const DROPZONE: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 66);

struct Net {
    sentinel: NetSentinel,
    registry: DeviceRegistry,
    events: Vec<EventDraft>,
    seq: u32,
}

fn wan(ip: Ipv4Addr) -> Host {
    Host { mac: ROUTER.mac, ip }
}

impl Net {
    fn new() -> Self {
        let device = |id: &str, class, host: Host, trust| {
            let mut d = Device::new(id, LocalizedText::same(id), class);
            d.mac = Some(host.mac);
            d.ip = Some(host.ip.into());
            d.trust = trust;
            d
        };
        let registry = DeviceRegistry::new(
            [
                device("router", DeviceClass::Router, ROUTER, TrustLevel::Admin),
                device("camera", DeviceClass::IpCamera, CAMERA, TrustLevel::Trusted),
                device("plug", DeviceClass::SmartPlug, PLUG, TrustLevel::Trusted),
                device("nas", DeviceClass::Nas, NAS, TrustLevel::Trusted),
                device("laptop", DeviceClass::Laptop, LAPTOP, TrustLevel::Admin),
            ],
            [],
        );
        let cfg = NetConfig {
            lan: vec!["192.168.1.0/24".parse().unwrap()],
            gateway: Some(ROUTER.ip),
            decoys: vec!["192.168.1.250".parse().unwrap()],
            blocklist: vec!["evil.example".into()],
            ..NetConfig::default()
        };
        Self { sentinel: NetSentinel::new(cfg, LocalClock::default()), registry, events: vec![], seq: 0 }
    }

    fn feed(&mut self, frame: RawFrame) {
        self.events.extend(self.sentinel.ingest(&frame, &mut self.registry));
    }

    fn resolve(&mut self, ts: Timestamp, who: Host, name: &str, ip: Ipv4Addr) {
        self.feed(craft::udp(ts, who, ROUTER, (40_000, 53), &craft::dns_query(1, name, 1)));
        self.feed(craft::udp(ts, ROUTER, who, (53, 40_000), &craft::dns_answer(1, name, Some(ip))));
    }

    fn session(&mut self, ts: Timestamp, who: Host, ip: Ipv4Addr, stack: TlsStack, sni: Option<&str>) {
        let port = 20_000 + (self.seq % 40_000) as u16;
        self.seq += 1;
        self.feed(craft::tcp(ts, who, wan(ip), Tcp::syn((port, 443))));
        for (i, part) in craft::tls_record(&craft::client_hello(stack, sni)).chunks(1400).enumerate() {
            self.feed(craft::tcp(ts, who, wan(ip), Tcp::data((port, 443), 2 + i as u32 * 1400, part)));
        }
    }

    fn upload(&mut self, from: Timestamp, seconds: i64, who: Host, ip: Ipv4Addr, bytes_per_s: usize) {
        for s in 0..seconds {
            for part in 0..(bytes_per_s / 50_000).max(1) {
                let ts = from.plus_millis(s * 1000 + part as i64 * 20);
                self.feed(craft::tcp(
                    ts,
                    who,
                    wan(ip),
                    Tcp::bulk((50_000, 443), 1, &[0x17; 32], bytes_per_s.min(50_000)),
                ));
            }
        }
    }

    /// Two days of ordinary life. The camera checks in every five minutes, the NAS backs up at 02:00.
    fn learn(&mut self) -> Timestamp {
        for minute in (0..2 * 1440).step_by(5) {
            let ts = START.plus_secs(minute * 60);
            self.resolve(ts, CAMERA, "api.vendor.example", VENDOR);
            self.session(ts, CAMERA, VENDOR, TlsStack::Embedded, Some("api.vendor.example"));
            self.session(ts, PLUG, VENDOR, TlsStack::Legacy, Some("plug.vendor.example"));
            self.session(ts, NAS, VENDOR, TlsStack::Embedded, Some("update.vendor.example"));
            if (1380..1440).contains(&(minute % 1440)) {
                self.resolve(ts, NAS, "vault.backup.example", BACKUP);
                self.upload(ts, 200, NAS, BACKUP, 3_000_000);
            }
        }
        for id in ["camera", "plug", "nas"] {
            let view = self.sentinel.dna().view(&id.into()).unwrap();
            assert_eq!(view.progress, 1.0, "{id} should have finished learning: {view:?}");
        }
        assert!(self.events.is_empty(), "ordinary life must be silent: {:?}", self.events);
        START.plus_secs(2 * DAY_S)
    }

    fn tags(&self) -> Vec<EventTag> {
        self.events.iter().map(|e| e.kind.tag()).collect()
    }
}

fn learning_config() -> kale_core::dna::DnaConfig {
    kale_core::dna::DnaConfig { min_windows: 200, ..Default::default() }
}

fn trained() -> (Net, Timestamp) {
    let mut net = Net::new();
    let cfg = NetConfig {
        lan: vec!["192.168.1.0/24".parse().unwrap()],
        gateway: Some(ROUTER.ip),
        decoys: vec!["192.168.1.250".parse().unwrap()],
        blocklist: vec!["evil.example".into()],
        dna: learning_config(),
        ..NetConfig::default()
    };
    net.sentinel = NetSentinel::new(cfg, LocalClock::default());
    let now = net.learn();
    (net, now)
}

#[test]
fn camera_upload_to_a_stranger_is_exfiltration_and_a_dna_deviation() {
    let (mut net, now) = trained();
    net.session(now, CAMERA, DROPZONE, TlsStack::Implant, None);
    net.upload(now.plus_secs(1), 90, CAMERA, DROPZONE, 1_000_000);
    let first = net.events.iter().find(|e| e.kind.tag() == EventTag::Exfiltration).expect("exfiltration");
    let EventKind::Exfiltration { dst, known_destination, surprise_db, rate_bps, encrypted, .. } =
        &first.kind
    else {
        panic!()
    };
    assert_eq!(*dst, DROPZONE);
    assert!(!known_destination && *surprise_db > 40.0 && *encrypted, "{first:?}");
    assert!((7_000_000..9_000_000).contains(rate_bps), "{rate_bps}");
    assert!(first.ts.secs_since(now) < 30.0, "found after {} s", first.ts.secs_since(now));
    assert!(net.tags().contains(&EventTag::BehaviorDeviation));
    assert!(
        net.events
            .iter()
            .any(|e| matches!(e.kind, EventKind::TlsAnomaly { reason: TlsReason::NovelFingerprint, .. }))
    );
    let flows = net.sentinel.flows(now.plus_secs(90));
    assert!(flows[0].flagged && flows[0].device.as_str() == "camera", "{:?}", flows[0]);
}

#[test]
fn nightly_backup_and_ordinary_uploads_stay_silent() {
    let (mut net, now) = trained();
    // Third night, same time, same place, a little more data.
    let backup = now.plus_secs(23 * 3600 + 600);
    net.resolve(backup, NAS, "vault.backup.example", BACKUP);
    net.upload(backup, 240, NAS, BACKUP, 3_600_000);
    // A video call from the laptop: a lot of upload, but as much download.
    for s in 0..120 {
        let ts = backup.plus_secs(300 + s);
        net.feed(craft::tcp(ts, LAPTOP, wan(DROPZONE), Tcp::bulk((50_001, 443), 1, &[0x17; 32], 60_000)));
        net.feed(craft::tcp(ts, wan(DROPZONE), LAPTOP, Tcp::bulk((443, 50_001), 1, &[0x17; 32], 60_000)));
    }
    assert!(net.events.is_empty(), "{:?}", net.events);
}

#[test]
fn gateway_impersonation_is_reported_lease_changes_are_not() {
    let mut net = Net::new();
    net.feed(craft::arp(START, ROUTER, CAMERA, true));
    // The router hands the camera's old address to the laptop: a single takeover.
    net.feed(craft::arp(START.plus_secs(1), CAMERA, ROUTER, false));
    net.feed(craft::arp(START.plus_secs(30), Host { mac: LAPTOP.mac, ip: CAMERA.ip }, ROUTER, false));
    assert!(net.events.is_empty(), "{:?}", net.events);

    let forged = Host { mac: PLUG.mac, ip: ROUTER.ip };
    for s in 0..10 {
        net.feed(craft::arp(START.plus_secs(40 + s), forged, CAMERA, true));
    }
    assert_eq!(net.tags(), [EventTag::ArpSpoof], "one report, not ten");
    let EventKind::ArpSpoof { attacker, legitimate, gateway, .. } = &net.events[0].kind else { panic!() };
    assert_eq!((*attacker, *legitimate, *gateway), (PLUG.mac, Some(ROUTER.mac), true));
    assert_eq!(net.events[0].device.as_ref().unwrap().as_str(), "plug");
    assert_eq!(
        net.registry.by_ip(ROUTER.ip.into()).unwrap().id.as_str(),
        "router",
        "inventory keeps the truth"
    );
}

/// The very first frame of an attacker can be the forged one. It must not become the gateway, which
/// nobody may block.
#[test]
fn a_stranger_does_not_become_the_device_whose_address_it_borrows() {
    let mut net = Net::new();
    net.feed(craft::arp(START, ROUTER, CAMERA, true));
    let attacker = MacAddr([0x02, 0xbb, 0, 0, 0, 66]);
    for s in 0..30 {
        net.feed(craft::arp(START.plus_secs(5 + s), Host { mac: attacker, ip: ROUTER.ip }, CAMERA, true));
    }
    assert_eq!(net.tags(), [EventTag::RogueDevice, EventTag::ArpSpoof]);
    let stranger = net.registry.by_mac(attacker).unwrap();
    assert_eq!((stranger.ip, stranger.trust), (None, TrustLevel::Unknown));
    assert_eq!(net.registry.by_ip(ROUTER.ip.into()).unwrap().id.as_str(), "router");

    // The same with an ordinary packet that carries the address of the laptop.
    let thief = MacAddr([0x02, 0xbb, 0, 0, 0, 67]);
    let borrowed = Host { mac: thief, ip: LAPTOP.ip };
    net.feed(craft::tcp(START.plus_secs(50), borrowed, NAS, Tcp::syn((50_000, 445))));
    assert_eq!(net.registry.by_mac(thief).unwrap().ip, None);
    assert_eq!(net.registry.by_ip(LAPTOP.ip.into()).unwrap().id.as_str(), "laptop");
}

#[test]
fn what_shows_up_on_the_first_day_is_an_inventory() {
    let mut net = Net::new();
    net.sentinel.take_inventory(START.plus_secs(DAY_S));
    for (n, at) in [(1, 60), (2, DAY_S - 1), (3, DAY_S)] {
        let guest = Host { mac: MacAddr([2, 0xaa, 0, 0, 0, n]), ip: Ipv4Addr::new(192, 168, 1, 100 + n) };
        net.feed(craft::arp(START.plus_secs(at), guest, ROUTER, false));
    }
    let severity: Vec<_> = net.events.iter().map(|e| e.kind.severity()).collect();
    assert_eq!(severity, [Severity::Info, Severity::Info, Severity::Low]);
    assert_eq!(net.tags(), [EventTag::RogueDevice; 3], "all of them are in the log");
}

/// Unraid gives containers addresses of their own behind the network card of the server.
#[test]
fn a_server_with_containers_stays_one_device_with_one_main_address() {
    let mut net = Net::new();
    let container = Host { mac: NAS.mac, ip: Ipv4Addr::new(192, 168, 1, 15) };
    for minute in 0..60 {
        let at = START.plus_secs(minute * 60);
        net.feed(craft::arp(at, container, ROUTER, false));
        net.feed(craft::tcp(at.plus_secs(1), LAPTOP, container, Tcp::syn((50_000, 443))));
        net.feed(craft::tcp(at.plus_secs(2), NAS, LAPTOP, Tcp::syn((50_001, 443))));
        assert_eq!(net.registry.get(&"nas".into()).unwrap().ip, Some(NAS.ip.into()), "minute {minute}");
        assert_eq!(net.registry.by_ip(container.ip.into()).unwrap().id.as_str(), "nas");
    }
    assert!(net.events.is_empty(), "{:?}", net.events);
}

/// A resolver repeats every question outside. Whoever asked first is the one to look at.
#[test]
fn a_generated_name_is_blamed_on_the_device_that_asked_for_it() {
    let mut net = Net::new();
    let names = ["qzxkvjwpmrtb.com", "wvqkzjxhfgpd.net", "xjqwzkvbnmlp.org", "pqzvxwkjhgfd.info"];
    let root = Ipv4Addr::new(198, 41, 0, 4);
    for (i, name) in names.iter().enumerate() {
        let at = START.plus_secs(i as i64 * 10);
        net.feed(craft::udp(at, PLUG, NAS, (40_000, 53), &craft::dns_query(1, name, 1)));
        net.feed(craft::udp(at.plus_millis(5), NAS, wan(root), (41_000, 53), &craft::dns_query(2, name, 1)));
        net.feed(craft::udp(
            at.plus_millis(30),
            wan(root),
            NAS,
            (53, 41_000),
            &craft::dns_answer(2, name, None),
        ));
        net.feed(craft::udp(at.plus_millis(35), NAS, PLUG, (53, 40_000), &craft::dns_answer(1, name, None)));
    }
    let blamed: Vec<_> =
        net.events.iter().map(|e| (e.device.as_ref().unwrap().as_str(), e.kind.tag())).collect();
    assert_eq!(blamed, [("plug", EventTag::DnsAnomaly)]);
}

#[test]
fn port_scans_are_found_and_normal_use_is_not() {
    let mut net = Net::new();
    for (i, port) in [445u16, 5000, 5001, 80, 443, 22].iter().cycle().take(60).enumerate() {
        net.feed(craft::tcp(START.plus_secs(i as i64), LAPTOP, NAS, Tcp::syn((41_000 + i as u16, *port))));
    }
    assert!(net.events.is_empty(), "{:?}", net.events);

    for port in 1..=40u16 {
        net.feed(craft::tcp(
            START.plus_millis(100_000 + i64::from(port) * 50),
            PLUG,
            NAS,
            Tcp::syn((42_000, port)),
        ));
    }
    assert_eq!(net.tags(), [EventTag::PortScan]);
    for n in 2..=30u8 {
        let target = Host { mac: MacAddr([0, 0, 0, 0, 1, n]), ip: Ipv4Addr::new(192, 168, 1, n) };
        net.feed(craft::tcp(
            START.plus_millis(300_000 + i64::from(n) * 50),
            PLUG,
            target,
            Tcp::syn((42_000, 22)),
        ));
    }
    assert_eq!(net.tags(), [EventTag::PortScan, EventTag::PortScan]);
    assert!(matches!(&net.events[1].kind, EventKind::PortScan { hosts, .. } if *hosts >= 8));
}

#[test]
fn decoy_contact_strangers_and_rogue_dhcp() {
    let mut net = Net::new();
    net.feed(craft::arp(START, ROUTER, CAMERA, true));
    let stranger = Host { mac: "b8:27:eb:11:22:33".parse().unwrap(), ip: Ipv4Addr::new(192, 168, 1, 77) };
    let offer = craft::dhcp(1, stranger.mac, Ipv4Addr::UNSPECIFIED, None, Some("kali"));
    net.feed(craft::udp(
        START,
        Host { ip: Ipv4Addr::UNSPECIFIED, ..stranger },
        Host { mac: MacAddr::BROADCAST, ip: Ipv4Addr::BROADCAST },
        (68, 67),
        &offer,
    ));
    assert_eq!(net.tags(), [EventTag::RogueDevice]);
    let device = net.registry.by_mac(stranger.mac).unwrap();
    assert_eq!(
        (device.name.tr.as_str(), device.vendor.as_deref(), device.trust),
        ("kali", Some("Raspberry Pi"), TrustLevel::Unknown)
    );

    let decoy = Host { mac: MacAddr([2, 0, 0, 0, 0, 250]), ip: Ipv4Addr::new(192, 168, 1, 250) };
    net.feed(craft::tcp(START.plus_secs(5), stranger, decoy, Tcp::syn((50_000, 23))));
    net.feed(craft::tcp(START.plus_secs(6), stranger, decoy, Tcp::syn((50_000, 23))));
    assert!(
        matches!(&net.events[1].kind, EventKind::HoneypotTouch { service, port: 23, .. } if service == "telnet")
    );
    assert_eq!(net.events.len(), 2);

    let evil_offer = craft::dhcp(2, CAMERA.mac, CAMERA.ip, Some(stranger.ip), None);
    net.feed(craft::udp(START.plus_secs(9), stranger, CAMERA, (67, 68), &evil_offer));
    assert!(matches!(&net.events[2].kind, EventKind::RogueDhcp { server, .. } if *server == stranger.mac));
    // The real router answering is fine.
    net.feed(craft::udp(
        START.plus_secs(10),
        ROUTER,
        CAMERA,
        (67, 68),
        &craft::dhcp(5, CAMERA.mac, CAMERA.ip, Some(ROUTER.ip), None),
    ));
    assert_eq!(net.events.len(), 3);
}

#[test]
fn regular_beacons_to_unknown_servers_are_noticed() {
    let (mut net, now) = trained();
    for i in 0..14 {
        net.session(now.plus_secs(i * 45), PLUG, DROPZONE, TlsStack::Legacy, None);
        // The vendor heartbeat is just as regular, but it belongs to the profile.
        net.session(now.plus_secs(i * 45 + 3), PLUG, VENDOR, TlsStack::Legacy, Some("plug.vendor.example"));
    }
    let beacons: Vec<_> = net.events.iter().filter(|e| e.kind.tag() == EventTag::Beaconing).collect();
    assert_eq!(beacons.len(), 1, "{:?}", net.tags());
    assert!(
        matches!(&beacons[0].kind, EventKind::Beaconing { period_s, .. } if (44.0..46.0).contains(period_s))
    );
}

#[test]
fn blocklisted_and_night_time_lookups() {
    let (mut net, now) = trained();
    net.resolve(now, PLUG, "c2.evil.example", DROPZONE);
    assert!(matches!(&net.events[0].kind, EventKind::DnsAnomaly { threat: DnsThreat::Blocklisted, .. }));
    net.sentinel.set_night(true);
    net.resolve(now.plus_secs(5), PLUG, "never-seen.example", DROPZONE);
    net.resolve(now.plus_secs(6), PLUG, "plug.vendor.example", VENDOR);
    net.resolve(now.plus_secs(7), LAPTOP, "news.example", DROPZONE);
    assert_eq!(net.events.len(), 2, "{:?}", net.events);
    assert!(
        matches!(&net.events[1].kind, EventKind::DnsAnomaly { threat: DnsThreat::OddHour, qname, .. } if qname == "never-seen.example")
    );
}
