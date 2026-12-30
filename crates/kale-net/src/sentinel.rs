//! The passive network sentinel: turns captured frames into accepted-or-ignored observations.

pub use crate::detect::flow::{FlowConfig, FlowPeer, FlowView};
use crate::{
    detect::{
        Cooldown,
        arp::ArpGuard,
        dns::DnsGuard,
        flow::{Finding, FlowMeter, Sample},
        hello::{HelloStatus, HelloTracker},
        scan::ScanDetector,
    },
    dhcp,
    dns::{self, RecordData},
    net::{IpNet, is_private_ip, neighbourhood, registrable_domain},
    oui,
    packet::{self, ArpPacket, Body, IpPacket, RawFrame, Transport, entropy},
};
use kale_core::{
    Device, DeviceClass, DeviceId, DeviceRegistry, EventDraft, EventKind, LocalizedText, MacAddr, Timestamp,
    dna::{DnaConfig, DnaEngine, DnaPhase, TrafficWindow},
    event::{DnsThreat, TlsReason},
    time::LocalClock,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeSet, HashMap},
    net::{IpAddr, Ipv4Addr},
    time::Duration,
};

const SOURCE: &str = "net";
const MAX_NAMES: usize = 20_000;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NetConfig {
    /// Local subnets. Empty means every private address counts as local.
    pub lan: Vec<IpNet>,
    pub gateway: Option<Ipv4Addr>,
    /// Addresses whose owner must never change, as `ip = mac`.
    pub pinned: HashMap<Ipv4Addr, MacAddr>,
    pub dhcp_servers: Vec<MacAddr>,
    /// Addresses that belong to nobody. Any connection to them is a decoy touch.
    pub decoys: Vec<IpAddr>,
    pub blocklist: Vec<String>,
    pub ja4_blocklist: Vec<String>,
    pub flow: FlowConfig,
    pub dna: DnaConfig,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetStats {
    pub frames: u64,
    pub bytes: u64,
    pub malformed: u64,
}

pub struct NetSentinel {
    lan: Vec<IpNet>,
    decoys: BTreeSet<IpAddr>,
    dhcp_servers: BTreeSet<MacAddr>,
    ja4_blocklist: BTreeSet<String>,
    arp: ArpGuard,
    dns: DnsGuard,
    scan: ScanDetector,
    hello: HelloTracker,
    flows: FlowMeter,
    dna: DnaEngine,
    /// Names learned from DNS answers and TLS handshakes.
    names: HashMap<IpAddr, String>,
    tls_reports: Cooldown<(DeviceId, String)>,
    decoy_reports: Cooldown<(DeviceId, u16)>,
    deviation_reports: HashMap<DeviceId, (Timestamp, f64)>,
    night: bool,
    inventory_until: Option<Timestamp>,
    stats: NetStats,
}

impl NetSentinel {
    pub fn new(cfg: NetConfig, clock: LocalClock) -> Self {
        Self {
            lan: cfg.lan,
            decoys: cfg.decoys.into_iter().collect(),
            dhcp_servers: cfg.dhcp_servers.into_iter().collect(),
            ja4_blocklist: cfg.ja4_blocklist.into_iter().collect(),
            arp: ArpGuard::new(cfg.gateway, cfg.pinned),
            dns: DnsGuard::new(cfg.blocklist),
            scan: ScanDetector::default(),
            hello: HelloTracker::default(),
            flows: FlowMeter::new(cfg.flow),
            dna: DnaEngine::new(cfg.dna, clock),
            names: HashMap::new(),
            tls_reports: Cooldown::new(Duration::from_secs(1800)),
            decoy_reports: Cooldown::new(Duration::from_secs(60)),
            deviation_reports: HashMap::new(),
            night: false,
            inventory_until: None,
            stats: NetStats::default(),
        }
    }

    pub fn set_night(&mut self, night: bool) {
        self.night = night;
    }

    /// Devices that show up until then belong to the first inventory.
    pub fn take_inventory(&mut self, until: Timestamp) {
        self.inventory_until = Some(until);
    }
    pub fn inventory_until(&self) -> Option<Timestamp> {
        self.inventory_until
    }

    pub fn stats(&self) -> NetStats {
        self.stats
    }
    pub fn dna(&self) -> &DnaEngine {
        &self.dna
    }
    pub fn dna_mut(&mut self) -> &mut DnaEngine {
        &mut self.dna
    }
    pub fn flows(&self, now: Timestamp) -> Vec<FlowView> {
        self.flows.view(now)
    }

    fn is_local(&self, ip: IpAddr) -> bool {
        self.lan.iter().any(|net| net.contains(ip)) || is_private_ip(ip)
    }

    /// Analyses one captured frame. New devices are added to the registry as unknown.
    pub fn ingest(&mut self, frame: &RawFrame, registry: &mut DeviceRegistry) -> Vec<EventDraft> {
        self.stats.frames += 1;
        self.stats.bytes += u64::from(frame.wire_len);
        let mut out = Vec::new();
        self.close_windows(frame.ts, registry, &mut out);
        let Some(packet) = packet::parse(frame) else {
            self.stats.malformed += 1;
            return out;
        };
        match packet.body {
            Body::Arp(arp) => self.on_arp(frame.ts, &arp, registry, &mut out),
            Body::Ip(ip) => self.on_ip(frame.ts, packet.src_mac, packet.dst_mac, &ip, registry, &mut out),
            Body::Other => {}
        }
        out
    }

    /// Closes aggregation windows when no traffic does it.
    pub fn tick(&mut self, now: Timestamp, registry: &DeviceRegistry) -> Vec<EventDraft> {
        let mut out = Vec::new();
        self.close_windows(now, registry, &mut out);
        out
    }

    /// Finds the device behind a hardware address, registering strangers.
    fn resolve(
        &mut self,
        ts: Timestamp,
        mac: MacAddr,
        ip: Option<IpAddr>,
        registry: &mut DeviceRegistry,
        out: &mut Vec<EventDraft>,
    ) -> Option<DeviceId> {
        // Tunnels have no hardware addresses; the IP address has to do.
        if mac == MacAddr::ZERO {
            return ip.and_then(|ip| registry.by_ip(ip)).map(|d| d.id.clone());
        }
        if let Some(device) = registry.behind(mac, ip) {
            return Some(device.id.clone());
        }
        if mac.is_multicast() {
            return None;
        }
        let vendor = oui::vendor(mac);
        let suffix = vendor.map_or_else(|| mac.to_string(), str::to_owned);
        let name =
            LocalizedText::new(format!("Tanınmayan cihaz ({suffix})"), format!("Unknown device ({suffix})"));
        let mut device = Device::new(DeviceId::from_mac(mac).as_str(), name, DeviceClass::Unknown);
        device.mac = Some(mac);
        // A stranger that borrows an address does not become its owner.
        device.ip =
            ip.filter(|ip| self.is_local(*ip) && self.arp.allows(mac, *ip) && registry.may_use(ts, mac, *ip));
        device.vendor = vendor.map(str::to_owned);
        device.first_seen = Some(ts);
        let id = device.id.clone();
        let kind = EventKind::RogueDevice {
            mac,
            ip: device.ip,
            vendor: device.vendor.clone(),
            randomized: mac.is_randomized(),
            inventory: self.inventory_until.is_some_and(|until| ts < until),
        };
        registry.upsert(device);
        out.push(EventDraft::new(ts, SOURCE, kind).device(id.clone()));
        Some(id)
    }

    fn on_arp(
        &mut self,
        ts: Timestamp,
        arp: &ArpPacket,
        registry: &mut DeviceRegistry,
        out: &mut Vec<EventDraft>,
    ) {
        let verdict = self.arp.observe(ts, arp);
        let ip = IpAddr::V4(arp.sender_ip);
        let device = self.resolve(ts, arp.sender_mac, verdict.credible.then_some(ip), registry, out);
        if let Some(kind) = verdict.report {
            out.push(EventDraft::new(ts, SOURCE, kind).device(device));
        }
        if !verdict.credible {
            return;
        }
        // The gateway may answer for hosts behind it. They are not its own addresses.
        if self.arp.gateway_mac() == Some(arp.sender_mac) {
            registry.hear(ts, arp.sender_mac, ip);
        } else {
            registry.observe_ip(ts, arp.sender_mac, ip);
        }
    }

    fn on_ip(
        &mut self,
        ts: Timestamp,
        src_mac: MacAddr,
        dst_mac: MacAddr,
        ip: &IpPacket<'_>,
        registry: &mut DeviceRegistry,
        out: &mut Vec<EventDraft>,
    ) {
        let (src_local, dst_local) = (self.is_local(ip.src), self.is_local(ip.dst));
        if let Transport::Udp(udp) = ip.transport
            && matches!((udp.src_port, udp.dst_port), (67 | 68, 67 | 68))
        {
            self.on_dhcp(ts, src_mac, ip.src, udp.payload, registry, out);
            return;
        }
        if src_local {
            let Some(device) = self.resolve(ts, src_mac, Some(ip.src), registry, out) else { return };
            if src_mac != MacAddr::ZERO {
                registry.hear(ts, src_mac, ip.src);
            }
            if dst_local {
                self.on_internal(ts, &device, ip, registry, out);
            } else {
                self.on_outbound(ts, device, ip, registry, out);
            }
        } else if dst_local {
            let device = registry
                .behind(dst_mac, Some(ip.dst))
                .or_else(|| registry.by_ip(ip.dst))
                .map(|d| d.id.clone());
            if let Some(device) = device {
                let (port, _) = ports(&ip.transport);
                let peer = FlowPeer::External { name: self.name_of(ip.src) };
                self.count(ts, device, peer, ip.src, port, ip, false, false, true, registry, out);
            }
        }
        if let Transport::Udp(udp) = ip.transport
            && udp.src_port == 53
        {
            self.on_dns_answer(udp.payload);
        }
    }

    fn on_dhcp(
        &mut self,
        ts: Timestamp,
        src_mac: MacAddr,
        src_ip: IpAddr,
        payload: &[u8],
        registry: &mut DeviceRegistry,
        out: &mut Vec<EventDraft>,
    ) {
        let Some(msg) = dhcp::parse(payload) else { return };
        if msg.is_from_server() {
            let trusted = self.dhcp_servers.contains(&src_mac) || self.arp.gateway_mac() == Some(src_mac);
            if self.dhcp_servers.is_empty() && self.arp.gateway_mac().is_none() {
                self.dhcp_servers.insert(src_mac);
            } else if !trusted {
                let device = self.resolve(ts, src_mac, Some(src_ip), registry, out);
                let kind = EventKind::RogueDhcp {
                    server: src_mac,
                    server_ip: msg.server.map_or(src_ip, IpAddr::V4),
                };
                if self.decoy_reports.ready((DeviceId::from_mac(src_mac), 67), ts) {
                    out.push(EventDraft::new(ts, SOURCE, kind).device(device));
                }
            } else if msg.message == dhcp::MessageType::Ack
                && let Some(ip) = msg.assigned
            {
                registry.assign_ip(ts, msg.client, ip.into());
            }
            return;
        }
        let known = registry.by_mac(msg.client).is_some();
        let device = self.resolve(ts, msg.client, None, registry, out);
        // A stranger's own host name is the best label we have for it.
        if !known
            && let (Some(id), Some(host)) = (device, msg.hostname)
            && let Some(mut entry) = registry.get(&id).cloned()
        {
            entry.name = LocalizedText::same(host);
            registry.upsert(entry);
        }
    }

    fn on_internal(
        &mut self,
        ts: Timestamp,
        device: &DeviceId,
        ip: &IpPacket<'_>,
        registry: &DeviceRegistry,
        out: &mut Vec<EventDraft>,
    ) {
        let (_, port) = ports(&ip.transport);
        let opening = matches!(ip.transport, Transport::Tcp(t) if t.is_opening());
        if let Transport::Udp(udp) = ip.transport
            && udp.dst_port == 53
        {
            self.on_dns_query(ts, device, udp.payload, true, registry, out);
        }
        if self.decoys.contains(&ip.dst) && self.decoy_reports.ready((device.clone(), port), ts) {
            let kind = EventKind::HoneypotTouch {
                service: service_name(port).to_owned(),
                port,
                src: ip.src,
                preview: None,
            };
            out.push(EventDraft::new(ts, SOURCE, kind).device(device.clone()));
        }
        if opening && let Some(kind) = self.scan.observe(ts, device, ip.dst, port) {
            out.push(EventDraft::new(ts, SOURCE, kind).device(device.clone()));
        }
        let multicast = match ip.dst {
            IpAddr::V4(v4) => v4.is_multicast() || v4.is_broadcast() || v4.octets()[3] == 255,
            IpAddr::V6(v6) => v6.is_multicast(),
        };
        if !multicast {
            let peer = registry
                .by_ip(ip.dst)
                .map_or(FlowPeer::Local { ip: ip.dst }, |d| FlowPeer::Device { id: d.id.clone() });
            self.count(ts, device.clone(), peer, ip.dst, port, ip, true, opening, true, registry, out);
        }
    }

    fn on_outbound(
        &mut self,
        ts: Timestamp,
        device: DeviceId,
        ip: &IpPacket<'_>,
        registry: &DeviceRegistry,
        out: &mut Vec<EventDraft>,
    ) {
        let (src_port, port) = ports(&ip.transport);
        let flow = (ip.src, src_port, ip.dst, port);
        let (status, opening, payload_len) = match ip.transport {
            Transport::Tcp(t) => {
                (self.hello.tcp(ts, flow, t.seq, t.payload), t.is_opening(), t.payload.len())
            }
            Transport::Udp(u) if port == 53 => {
                self.on_dns_query(ts, &device, u.payload, false, registry, out);
                (HelloStatus::None, false, u.payload.len())
            }
            Transport::Udp(u) => {
                let status = self.hello.quic(ts, flow, u.payload);
                let opening = matches!(status, HelloStatus::Found(_));
                (status, opening, u.payload.len())
            }
            Transport::Other(_) => (HelloStatus::None, false, 1),
        };
        if let HelloStatus::Found(hello) = &status {
            if let Some(sni) = &hello.sni {
                self.learn_name(ip.dst, sni);
            }
            self.flows.note_fingerprint(ts, &device, &hello.ja4);
            self.judge_handshake(ts, &device, ip.dst, hello.sni.as_deref(), &hello.ja4, registry, out);
        }
        // Until the first data arrives, an unnamed address may still turn out to have a name.
        let settled = self.names.contains_key(&ip.dst) || (payload_len > 0 && status != HelloStatus::Pending);
        let peer = FlowPeer::External { name: self.name_of(ip.dst) };
        self.count(ts, device, peer, ip.dst, port, ip, true, opening, settled, registry, out);
    }

    #[allow(clippy::too_many_arguments)]
    fn count(
        &mut self,
        ts: Timestamp,
        device: DeviceId,
        peer: FlowPeer,
        peer_ip: IpAddr,
        port: u16,
        ip: &IpPacket<'_>,
        outbound: bool,
        opening: bool,
        settled: bool,
        registry: &DeviceRegistry,
        out: &mut Vec<EventDraft>,
    ) {
        let encrypted = matches!(port, 443 | 853 | 8443 | 8883 | 22)
            || match ip.transport {
                Transport::Tcp(t) => t.payload.len() >= 256 && entropy(t.payload) > 7.2,
                Transport::Udp(u) => u.payload.len() >= 256 && entropy(u.payload) > 7.2,
                Transport::Other(_) => false,
            };
        let sample = Sample {
            ts,
            device,
            peer,
            ip: peer_ip,
            port,
            bytes: u64::from(ip.length),
            outbound,
            opening,
            settled,
            encrypted,
        };
        if let Some(finding) = self.flows.record(sample) {
            self.on_finding(ts, finding, registry, out);
        }
    }

    fn on_finding(
        &mut self,
        ts: Timestamp,
        finding: Finding,
        registry: &DeviceRegistry,
        out: &mut Vec<EventDraft>,
    ) {
        match finding {
            Finding::Upload { device, name, ip, bytes, duration_s, rate_bps, encrypted } => {
                let mut probe = TrafficWindow::new(device.clone(), ts);
                probe.bytes_out = rate_bps / 8 * 60;
                probe.destinations.insert(name.clone(), probe.bytes_out);
                // A profile that is still learning cannot call a destination unknown.
                let Some(profile) =
                    self.dna.profile(&device).filter(|p| p.phase(self.dna.config()) == DnaPhase::Active)
                else {
                    return;
                };
                let known = profile.knows_destination(&name);
                let surprise_db = profile.assess(&probe, self.dna.clock()).total_db;
                // A nightly backup to the usual place is not worth a line in the log.
                if known && surprise_db < 12.0 {
                    return;
                }
                if !known {
                    self.flows.flag(&device, &name, ts.plus_secs(120));
                }
                let dst_name = (!name.contains('/')).then_some(name);
                let kind = EventKind::Exfiltration {
                    dst: ip,
                    dst_name,
                    bytes,
                    duration_s,
                    rate_bps,
                    encrypted,
                    known_destination: known,
                    surprise_db,
                };
                out.push(EventDraft::new(ts, SOURCE, kind).device(device));
            }
            Finding::Beacon { device, name, ip, period_s, jitter, count } => {
                let iot = registry.get(&device).is_some_and(|d| d.class.is_iot());
                if iot && self.dna.is_unknown_destination(&device, &name) {
                    let dst_name = (!name.contains('/')).then_some(name);
                    let kind = EventKind::Beaconing { dst: ip, dst_name, period_s, jitter, count };
                    out.push(EventDraft::new(ts, SOURCE, kind).device(device));
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn judge_handshake(
        &mut self,
        ts: Timestamp,
        device: &DeviceId,
        dst: IpAddr,
        sni: Option<&str>,
        ja4: &str,
        registry: &DeviceRegistry,
        out: &mut Vec<EventDraft>,
    ) {
        let iot = registry.get(device).is_some_and(|d| d.class.is_iot());
        let judged = self.dna.profile(device).filter(|p| p.phase(self.dna.config()) == DnaPhase::Active);
        let reason = if self.ja4_blocklist.contains(ja4) {
            TlsReason::BlocklistedFingerprint
        } else if iot && judged.is_some_and(|p| !p.ja4.is_empty() && !p.ja4.contains(ja4)) {
            TlsReason::NovelFingerprint
        } else if iot && sni.is_none() && judged.is_some_and(|p| !p.knows_destination(&self.name_of(dst))) {
            TlsReason::MissingSni
        } else {
            return;
        };
        if self.tls_reports.ready((device.clone(), ja4.to_owned()), ts) {
            let kind =
                EventKind::TlsAnomaly { sni: sni.map(str::to_owned), ja4: ja4.to_owned(), dst, reason };
            out.push(EventDraft::new(ts, SOURCE, kind).device(device.clone()));
        }
    }

    fn on_dns_query(
        &mut self,
        ts: Timestamp,
        device: &DeviceId,
        payload: &[u8],
        inside: bool,
        registry: &DeviceRegistry,
        out: &mut Vec<EventDraft>,
    ) {
        let Some(msg) = dns::parse(payload).filter(|m| !m.is_response) else { return };
        for q in &msg.questions {
            if inside {
                self.dns.asked_inside(ts, device, &q.name);
            } else if self.dns.is_relayed(ts, device, &q.name) {
                continue;
            }
            let mut finding = self.dns.query(ts, device, &q.name, q.qtype);
            if finding.is_none() && self.night && registry.get(device).is_some_and(|d| d.class.is_iot()) {
                let domain = registrable_domain(&q.name);
                let judged =
                    self.dna.profile(device).is_some_and(|p| p.phase(self.dna.config()) == DnaPhase::Active);
                if judged
                    && self.dna.is_unknown_destination(device, &domain)
                    && self.tls_reports.ready((device.clone(), domain.clone()), ts)
                {
                    finding = Some(EventKind::DnsAnomaly {
                        qname: q.name.clone(),
                        domain,
                        threat: DnsThreat::OddHour,
                        score: 0.5,
                    });
                }
            }
            if let Some(kind) = finding {
                out.push(EventDraft::new(ts, SOURCE, kind).device(device.clone()));
            }
        }
    }

    fn on_dns_answer(&mut self, payload: &[u8]) {
        let Some(msg) = dns::parse(payload).filter(|m| m.is_response) else { return };
        let Some(question) = msg.questions.first() else { return };
        if let Some(exists) = msg.exists() {
            self.dns.answered(&question.name, exists);
        }
        for answer in &msg.answers {
            // Follow aliases back to the name the device asked for.
            if let RecordData::Address(ip) = answer.data {
                self.learn_name(ip, &question.name);
            }
        }
    }

    fn learn_name(&mut self, ip: IpAddr, host: &str) {
        if self.names.len() >= MAX_NAMES {
            self.names.clear();
        }
        self.names.insert(ip, registrable_domain(host));
    }

    fn name_of(&self, ip: IpAddr) -> String {
        self.names.get(&ip).cloned().unwrap_or_else(|| neighbourhood(ip))
    }

    fn close_windows(&mut self, now: Timestamp, registry: &DeviceRegistry, out: &mut Vec<EventDraft>) {
        for window in self.flows.roll(now) {
            if registry.get(&window.device).is_none() {
                continue;
            }
            let outcome = self.dna.observe(&window);
            if !outcome.deviates {
                continue;
            }
            // Repeat within ten minutes only if things got clearly worse.
            let db = outcome.surprise.total_db;
            let repeat = self
                .deviation_reports
                .get(&window.device)
                .is_some_and(|(at, last)| now.since(*at) < Duration::from_secs(600) && db < last + 10.0);
            if repeat {
                continue;
            }
            self.deviation_reports.insert(window.device.clone(), (now, db));
            let kind = EventKind::BehaviorDeviation {
                surprise_db: db,
                reasons: outcome.surprise.parts.iter().map(|(r, _)| *r).collect(),
                detail: outcome.surprise.detail,
            };
            out.push(EventDraft::new(now, SOURCE, kind).device(window.device));
        }
    }
}

fn ports(t: &Transport<'_>) -> (u16, u16) {
    match t {
        Transport::Tcp(t) => (t.src_port, t.dst_port),
        Transport::Udp(u) => (u.src_port, u.dst_port),
        Transport::Other(_) => (0, 0),
    }
}

pub fn service_name(port: u16) -> &'static str {
    match port {
        21 => "ftp",
        22 | 2222 => "ssh",
        23 | 2323 => "telnet",
        80 | 8080 | 8081 => "http",
        443 | 8443 => "https",
        139 | 445 => "smb",
        554 | 8554 => "rtsp",
        1883 | 8883 => "mqtt",
        3306 => "mysql",
        3389 => "rdp",
        5432 => "postgres",
        6379 => "redis",
        _ => "tcp",
    }
}
