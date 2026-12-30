//! The unified event stream: cyber, physical and RF observations share one envelope and one clock.

use crate::{
    context::HomeMode,
    ids::{DeviceId, MacAddr, ZoneId},
    text::LocalizedText,
    time::Timestamp,
};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Domain {
    Cyber,
    Physical,
    Rf,
    System,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    #[default]
    Info,
    Low,
    Medium,
    High,
    Critical,
}

macro_rules! snake_enum {
    ($name:ident { $($variant:ident),+ $(,)? }) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum $name { $($variant),+ }
    };
}

snake_enum!(DnsThreat { Dga, Tunneling, Blocklisted, OddHour });
snake_enum!(TlsReason { BlocklistedFingerprint, NovelFingerprint, MissingSni });
snake_enum!(LockState { Locked, Unlocked, Jammed, Forced });
snake_enum!(LockMethod { Keypad, App, Key, Auto, Manual, Unknown });
snake_enum!(TamperKind { Vibration, CaseOpen, Impact });
snake_enum!(ObjectLabel { Person, PersonWithPackage, Vehicle, Animal, Noise });
snake_enum!(Situation { Courier, Visitor, Passerby, Loitering, ForcedEntry, Vehicle, Animal, Unknown });
snake_enum!(StreamReason { Connected, Timeout, Refused, WifiLoss, Restart });
snake_enum!(AcousticClass { GlassBreak, Impact, SmokeAlarm, DogBark, Speech, Ambient });
snake_enum!(HazardKind { Smoke, Gas, CarbonMonoxide });
snake_enum!(TrackerKind { FindMy, SmartTag, Tile, FindHub, Dult });
snake_enum!(DeviationReason { Volume, Destination, Fingerprint, Port, Hour, Identity });

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EventKind {
    // Cyber
    DnsAnomaly {
        qname: String,
        /// The registered domain behind the queried name.
        #[serde(default)]
        domain: String,
        threat: DnsThreat,
        score: f64,
    },
    TlsAnomaly {
        sni: Option<String>,
        ja4: String,
        dst: IpAddr,
        reason: TlsReason,
    },
    ArpSpoof {
        attacker: MacAddr,
        claimed_ip: IpAddr,
        legitimate: Option<MacAddr>,
        gateway: bool,
    },
    PortScan {
        first_target: IpAddr,
        hosts: u32,
        ports: u32,
        sample_ports: Vec<u16>,
    },
    RogueDevice {
        mac: MacAddr,
        ip: Option<IpAddr>,
        vendor: Option<String>,
        randomized: bool,
        /// Found while KALE got to know the network. On the first day everything is new, which is
        /// no sign of anything.
        #[serde(default)]
        inventory: bool,
    },
    RogueDhcp {
        server: MacAddr,
        server_ip: IpAddr,
    },
    Exfiltration {
        dst: IpAddr,
        dst_name: Option<String>,
        bytes: u64,
        duration_s: u32,
        rate_bps: u64,
        encrypted: bool,
        known_destination: bool,
        surprise_db: f64,
    },
    Beaconing {
        dst: IpAddr,
        dst_name: Option<String>,
        period_s: f64,
        jitter: f64,
        count: u32,
    },
    BehaviorDeviation {
        surprise_db: f64,
        reasons: Vec<DeviationReason>,
        detail: LocalizedText,
    },
    HoneypotTouch {
        service: String,
        port: u16,
        src: IpAddr,
        preview: Option<String>,
    },
    // Physical
    Contact {
        open: bool,
    },
    Motion {
        active: bool,
    },
    Lock {
        state: LockState,
        method: LockMethod,
        user: Option<String>,
    },
    Tamper {
        kind: TamperKind,
        intensity: f64,
    },
    CameraDetection {
        label: ObjectLabel,
        situation: Situation,
        confidence: f64,
        rationale: LocalizedText,
        engine: String,
    },
    CameraStream {
        online: bool,
        reason: StreamReason,
    },
    Acoustic {
        class: AcousticClass,
        confidence: f64,
        level_db: f64,
    },
    /// A detector smells danger to life, or no longer does.
    Hazard {
        kind: HazardKind,
        active: bool,
    },
    Presence {
        person: String,
        home: bool,
        via: String,
    },
    Doorbell,
    Relay {
        on: bool,
    },
    // RF
    WifiDeauthBurst {
        bssid: MacAddr,
        victim: Option<MacAddr>,
        frames: u32,
        window_ms: u32,
    },
    EvilTwin {
        ssid: String,
        bssid: MacAddr,
        open: bool,
    },
    ZigbeeLqiDrop {
        baseline: f64,
        current: f64,
        sigma: f64,
    },
    ZigbeeNodeLost {
        silent_s: u32,
    },
    RfJamming {
        affected: u32,
        total: u32,
        mean_drop: f64,
    },
    BleTracker {
        tracker: TrackerKind,
        address: MacAddr,
        dwell_s: u32,
        rssi: i16,
        separated: bool,
    },
    // System
    ModeChanged {
        from: HomeMode,
        to: HomeMode,
        by: String,
    },
    PrivacyShield {
        active: bool,
    },
    AdapterState {
        adapter: String,
        online: bool,
        detail: String,
    },
    LedgerAlert {
        detail: String,
    },
}

snake_enum!(EventTag {
    DnsAnomaly,
    TlsAnomaly,
    ArpSpoof,
    PortScan,
    RogueDevice,
    RogueDhcp,
    Exfiltration,
    Beaconing,
    BehaviorDeviation,
    HoneypotTouch,
    Contact,
    Motion,
    Lock,
    Tamper,
    CameraDetection,
    CameraStream,
    Acoustic,
    Hazard,
    Presence,
    Doorbell,
    Relay,
    WifiDeauthBurst,
    EvilTwin,
    ZigbeeLqiDrop,
    ZigbeeNodeLost,
    RfJamming,
    BleTracker,
    ModeChanged,
    PrivacyShield,
    AdapterState,
    LedgerAlert,
});

/// One decimal the way Turkish writes it.
fn with_comma(value: f64) -> String {
    format!("{value:.1}").replace('.', ",")
}

impl EventKind {
    pub fn tag(&self) -> EventTag {
        match self {
            Self::DnsAnomaly { .. } => EventTag::DnsAnomaly,
            Self::TlsAnomaly { .. } => EventTag::TlsAnomaly,
            Self::ArpSpoof { .. } => EventTag::ArpSpoof,
            Self::PortScan { .. } => EventTag::PortScan,
            Self::RogueDevice { .. } => EventTag::RogueDevice,
            Self::RogueDhcp { .. } => EventTag::RogueDhcp,
            Self::Exfiltration { .. } => EventTag::Exfiltration,
            Self::Beaconing { .. } => EventTag::Beaconing,
            Self::BehaviorDeviation { .. } => EventTag::BehaviorDeviation,
            Self::HoneypotTouch { .. } => EventTag::HoneypotTouch,
            Self::Contact { .. } => EventTag::Contact,
            Self::Motion { .. } => EventTag::Motion,
            Self::Lock { .. } => EventTag::Lock,
            Self::Tamper { .. } => EventTag::Tamper,
            Self::CameraDetection { .. } => EventTag::CameraDetection,
            Self::CameraStream { .. } => EventTag::CameraStream,
            Self::Acoustic { .. } => EventTag::Acoustic,
            Self::Hazard { .. } => EventTag::Hazard,
            Self::Presence { .. } => EventTag::Presence,
            Self::Doorbell => EventTag::Doorbell,
            Self::Relay { .. } => EventTag::Relay,
            Self::WifiDeauthBurst { .. } => EventTag::WifiDeauthBurst,
            Self::EvilTwin { .. } => EventTag::EvilTwin,
            Self::ZigbeeLqiDrop { .. } => EventTag::ZigbeeLqiDrop,
            Self::ZigbeeNodeLost { .. } => EventTag::ZigbeeNodeLost,
            Self::RfJamming { .. } => EventTag::RfJamming,
            Self::BleTracker { .. } => EventTag::BleTracker,
            Self::ModeChanged { .. } => EventTag::ModeChanged,
            Self::PrivacyShield { .. } => EventTag::PrivacyShield,
            Self::AdapterState { .. } => EventTag::AdapterState,
            Self::LedgerAlert { .. } => EventTag::LedgerAlert,
        }
    }

    pub fn domain(&self) -> Domain {
        use EventTag as T;
        match self.tag() {
            T::DnsAnomaly
            | T::TlsAnomaly
            | T::ArpSpoof
            | T::PortScan
            | T::RogueDevice
            | T::RogueDhcp
            | T::Exfiltration
            | T::Beaconing
            | T::BehaviorDeviation
            | T::HoneypotTouch => Domain::Cyber,
            T::Contact
            | T::Motion
            | T::Lock
            | T::Tamper
            | T::CameraDetection
            | T::CameraStream
            | T::Acoustic
            | T::Hazard
            | T::Presence
            | T::Doorbell
            | T::Relay => Domain::Physical,
            T::WifiDeauthBurst
            | T::EvilTwin
            | T::ZigbeeLqiDrop
            | T::ZigbeeNodeLost
            | T::RfJamming
            | T::BleTracker => Domain::Rf,
            T::ModeChanged | T::PrivacyShield | T::AdapterState | T::LedgerAlert => Domain::System,
        }
    }

    /// A name that can be sinkholed to break the attack. Generated domains are not listed: the
    /// next one is already waiting.
    pub fn indicator(&self) -> Option<String> {
        match self {
            Self::DnsAnomaly { domain, threat: DnsThreat::Tunneling | DnsThreat::Blocklisted, .. }
                if !domain.is_empty() =>
            {
                Some(domain.clone())
            }
            _ => None,
        }
    }

    /// The other end of a suspicious conversation: a server's name or address, or the address of
    /// the attacked neighbour.
    pub fn counterpart(&self) -> Option<String> {
        let named = |name: &Option<String>, ip: &IpAddr| name.clone().unwrap_or_else(|| ip.to_string());
        match self {
            Self::Exfiltration { dst, dst_name, .. } | Self::Beaconing { dst, dst_name, .. } => {
                Some(named(dst_name, dst))
            }
            Self::TlsAnomaly { dst, sni, .. } => Some(named(sni, dst)),
            Self::ArpSpoof { claimed_ip, .. } => Some(claimed_ip.to_string()),
            Self::PortScan { first_target, .. } => Some(first_target.to_string()),
            Self::DnsAnomaly { domain, .. } if !domain.is_empty() => Some(domain.clone()),
            _ => None,
        }
    }

    /// How noteworthy the observation is on its own. A raw event is never an alarm: only a
    /// completed chain becomes an incident.
    pub fn severity(&self) -> Severity {
        match self {
            Self::ArpSpoof { .. }
            | Self::RogueDhcp { .. }
            | Self::HoneypotTouch { .. }
            | Self::EvilTwin { .. }
            | Self::RfJamming { .. }
            | Self::LedgerAlert { .. }
            | Self::Lock { state: LockState::Forced, .. }
            | Self::Acoustic { class: AcousticClass::GlassBreak | AcousticClass::SmokeAlarm, .. }
            | Self::Hazard { active: true, .. }
            | Self::CameraDetection { situation: Situation::ForcedEntry, .. } => Severity::High,
            Self::Exfiltration { known_destination: false, .. } => Severity::High,
            Self::PortScan { .. }
            | Self::WifiDeauthBurst { .. }
            | Self::Beaconing { .. }
            | Self::BehaviorDeviation { .. }
            | Self::ZigbeeNodeLost { .. }
            | Self::BleTracker { .. }
            | Self::DnsAnomaly { .. }
            | Self::Tamper { .. }
            | Self::Lock { state: LockState::Jammed, .. }
            | Self::CameraDetection { situation: Situation::Loitering, .. }
            | Self::Acoustic { class: AcousticClass::Impact, .. } => Severity::Medium,
            Self::TlsAnomaly { .. }
            | Self::RogueDevice { inventory: false, .. }
            | Self::ZigbeeLqiDrop { .. }
            | Self::CameraStream { online: false, .. }
            | Self::AdapterState { online: false, .. }
            | Self::Exfiltration { .. } => Severity::Low,
            _ => Severity::Info,
        }
    }

    /// One line of evidence, without the device name (the UI shows that separately).
    pub fn describe(&self) -> LocalizedText {
        let t = |tr: String, en: String| LocalizedText { tr, en };
        match self {
            Self::DnsAnomaly { qname, threat, .. } => {
                let (tr, en) = match threat {
                    DnsThreat::Dga => {
                        ("Algoritmik üretilmiş alan adı sorgusu", "Algorithmically generated domain query")
                    }
                    DnsThreat::Tunneling => ("DNS tünelleme örüntüsü", "DNS tunnelling pattern"),
                    DnsThreat::Blocklisted => ("Kara listedeki alan adı sorgusu", "Blocklisted domain query"),
                    DnsThreat::OddHour => {
                        ("Olağan dışı saatte yeni alan adı sorgusu", "New domain queried at an unusual hour")
                    }
                };
                t(format!("{tr}: {qname}"), format!("{en}: {qname}"))
            }
            Self::TlsAnomaly { sni, ja4, dst, reason } => {
                let host = sni.clone().unwrap_or_else(|| dst.to_string());
                let (tr, en) = match reason {
                    TlsReason::BlocklistedFingerprint => {
                        ("Kara listedeki TLS parmak izi", "Blocklisted TLS fingerprint")
                    }
                    TlsReason::NovelFingerprint => (
                        "Bu cihazda ilk kez görülen TLS parmak izi",
                        "TLS fingerprint never seen on this device",
                    ),
                    TlsReason::MissingSni => {
                        ("Sunucu adı gizlenmiş TLS oturumu", "TLS session without a server name")
                    }
                };
                t(format!("{tr} ({ja4}) → {host}"), format!("{en} ({ja4}) → {host}"))
            }
            Self::ArpSpoof { claimed_ip, gateway, .. } => {
                if *gateway {
                    t(
                        format!("ARP zehirlemesi: ağ geçidi {claimed_ip} taklit ediliyor"),
                        format!("ARP poisoning: impersonating the gateway {claimed_ip}"),
                    )
                } else {
                    t(
                        format!("ARP zehirlemesi: {claimed_ip} adresi taklit ediliyor"),
                        format!("ARP poisoning: impersonating {claimed_ip}"),
                    )
                }
            }
            Self::PortScan { hosts, ports, first_target, .. } => t(
                format!("Yerel ağ taraması: {hosts} cihazda {ports} port ({first_target} ile başladı)"),
                format!("Local network scan: {ports} ports on {hosts} hosts (starting at {first_target})"),
            ),
            Self::RogueDevice { mac, vendor, randomized, inventory, .. } => {
                let vendor =
                    vendor.clone().unwrap_or_else(|| if *randomized { "MAC*".into() } else { "?".into() });
                if *inventory {
                    t(
                        format!("İlk gün sayımında bulundu: {mac} ({vendor})"),
                        format!("Found while taking stock on the first day: {mac} ({vendor})"),
                    )
                } else {
                    t(
                        format!("Ağda tanınmayan yeni cihaz: {mac} ({vendor})"),
                        format!("Unknown new device on the network: {mac} ({vendor})"),
                    )
                }
            }
            Self::RogueDhcp { server_ip, .. } => t(
                format!("Yetkisiz DHCP sunucusu: {server_ip}"),
                format!("Unauthorised DHCP server: {server_ip}"),
            ),
            Self::Exfiltration { dst, dst_name, bytes, rate_bps, known_destination, .. } => {
                let host = dst_name.clone().unwrap_or_else(|| dst.to_string());
                let mb = *bytes as f64 / 1e6;
                let mbps = *rate_bps as f64 / 1e6;
                if *known_destination {
                    t(
                        format!("Yüksek hacimli yükleme: {mb:.0} MB, {} Mbps → {host}", with_comma(mbps)),
                        format!("High-volume upload: {mb:.0} MB at {mbps:.1} Mbps → {host}"),
                    )
                } else {
                    t(
                        format!(
                            "Bilinmeyen dış sunucuya yükleme: {mb:.0} MB, {} Mbps → {host}",
                            with_comma(mbps)
                        ),
                        format!(
                            "Upload to an unknown external server: {mb:.0} MB at {mbps:.1} Mbps → {host}"
                        ),
                    )
                }
            }
            Self::Beaconing { dst, dst_name, period_s, count, .. } => {
                let host = dst_name.clone().unwrap_or_else(|| dst.to_string());
                t(
                    format!("Düzenli sinyal: {period_s:.0} sn aralıkla {count} bağlantı → {host}"),
                    format!("Regular beacon: {count} connections every {period_s:.0} s → {host}"),
                )
            }
            Self::BehaviorDeviation { surprise_db, detail, .. } => t(
                format!("Davranış DNA'sından sapma ({surprise_db:.0} dB): {}", detail.tr),
                format!("Deviation from behavioural DNA ({surprise_db:.0} dB): {}", detail.en),
            ),
            Self::HoneypotTouch { service, port, src, .. } => t(
                format!("Tuzak servise dokunuldu: {service}:{port} ← {src}"),
                format!("Decoy service touched: {service}:{port} ← {src}"),
            ),
            Self::Contact { open: true } => t("Açıldı".into(), "Opened".into()),
            Self::Contact { open: false } => t("Kapandı".into(), "Closed".into()),
            Self::Motion { active: true } => t("Hareket algılandı".into(), "Motion detected".into()),
            Self::Motion { active: false } => t("Hareket sona erdi".into(), "Motion cleared".into()),
            Self::Lock { state, method, user } => {
                let (tr, en) = match state {
                    LockState::Locked => ("Kilitlendi", "Locked"),
                    LockState::Unlocked => ("Kilit açıldı", "Unlocked"),
                    LockState::Jammed => ("Kilit sıkıştı", "Lock jammed"),
                    LockState::Forced => ("Kilit zorlandı", "Lock forced"),
                };
                let (via_tr, via_en) = match method {
                    LockMethod::Keypad => (" (tuş takımı)", " (keypad)"),
                    LockMethod::App => (" (uygulama)", " (app)"),
                    LockMethod::Key => (" (anahtar)", " (key)"),
                    LockMethod::Auto => (" (otomatik)", " (automatic)"),
                    LockMethod::Manual => (" (içeriden)", " (from inside)"),
                    LockMethod::Unknown => ("", ""),
                };
                let who = user.as_ref().map(|u| format!(": {u}")).unwrap_or_default();
                t(format!("{tr}{via_tr}{who}"), format!("{en}{via_en}{who}"))
            }
            Self::Tamper { kind, intensity } => {
                let (tr, en) = match kind {
                    TamperKind::Vibration => ("Titreşim", "Vibration"),
                    TamperKind::CaseOpen => ("Sensör kapağı açıldı", "Sensor case opened"),
                    TamperKind::Impact => ("Darbe", "Impact"),
                };
                let pct = intensity * 100.0;
                t(format!("{tr} (şiddet %{pct:.0})"), format!("{en} (intensity {pct:.0}%)"))
            }
            Self::CameraDetection { situation, confidence, .. } => {
                let (tr, en) = situation.label();
                let pct = confidence * 100.0;
                t(format!("Kamera: {tr} (%{pct:.0})"), format!("Camera: {en} ({pct:.0}%)"))
            }
            Self::CameraStream { online: true, .. } => {
                t("Kamera akışı çevrimiçi".into(), "Camera stream online".into())
            }
            Self::CameraStream { online: false, reason } => {
                let (tr, en) = match reason {
                    StreamReason::WifiLoss => ("Wi-Fi bağlantısı düştü", "Wi-Fi link lost"),
                    StreamReason::Refused => ("bağlantı reddedildi", "connection refused"),
                    StreamReason::Restart => ("yeniden başlatma", "restart"),
                    _ => ("zaman aşımı", "timeout"),
                };
                t(format!("Kamera akışı koptu: {tr}"), format!("Camera stream lost: {en}"))
            }
            Self::Acoustic { class, confidence, .. } => {
                let (tr, en) = match class {
                    AcousticClass::GlassBreak => ("Cam kırılma sesi", "Breaking glass"),
                    AcousticClass::Impact => ("Sert darbe sesi", "Heavy impact sound"),
                    AcousticClass::SmokeAlarm => ("Duman alarmı sesi", "Smoke alarm sound"),
                    AcousticClass::DogBark => ("Köpek havlaması", "Dog barking"),
                    AcousticClass::Speech => ("Konuşma", "Speech"),
                    AcousticClass::Ambient => ("Ortam sesi", "Ambient sound"),
                };
                let pct = confidence * 100.0;
                t(format!("{tr} (%{pct:.0})"), format!("{en} ({pct:.0}%)"))
            }
            Self::Hazard { kind, active } => {
                let (tr, en) = match (kind, active) {
                    (HazardKind::Smoke, true) => ("Duman algılandı", "Smoke detected"),
                    (HazardKind::Smoke, false) => ("Duman alarmı sona erdi", "Smoke alarm over"),
                    (HazardKind::Gas, true) => ("Gaz kaçağı algılandı", "Gas leak detected"),
                    (HazardKind::Gas, false) => ("Gaz alarmı sona erdi", "Gas alarm over"),
                    (HazardKind::CarbonMonoxide, true) => {
                        ("Karbonmonoksit algılandı", "Carbon monoxide detected")
                    }
                    (HazardKind::CarbonMonoxide, false) => {
                        ("Karbonmonoksit alarmı sona erdi", "Carbon monoxide alarm over")
                    }
                };
                t(tr.into(), en.into())
            }
            Self::Presence { person, home: true, .. } => {
                t(format!("{person} eve geldi"), format!("{person} arrived home"))
            }
            Self::Presence { person, home: false, .. } => {
                t(format!("{person} evden çıktı"), format!("{person} left home"))
            }
            Self::Doorbell => t("Kapı zili çaldı".into(), "Doorbell rang".into()),
            Self::Relay { on: true } => t("Röle açıldı".into(), "Relay on".into()),
            Self::Relay { on: false } => t("Röle kapandı".into(), "Relay off".into()),
            Self::WifiDeauthBurst { frames, window_ms, .. } => {
                let secs = f64::from(*window_ms) / 1000.0;
                t(
                    format!("Wi-Fi deauth fırtınası: {} sn içinde {frames} çerçeve", with_comma(secs)),
                    format!("Wi-Fi deauth storm: {frames} frames in {secs:.1} s"),
                )
            }
            Self::EvilTwin { ssid, bssid, .. } => t(
                format!("Sahte erişim noktası: \"{ssid}\" adını {bssid} yayınlıyor"),
                format!("Evil twin access point: {bssid} is broadcasting \"{ssid}\""),
            ),
            Self::ZigbeeLqiDrop { baseline, current, .. } => t(
                format!("Zigbee sinyal kalitesi çöktü: {baseline:.0} → {current:.0}"),
                format!("Zigbee link quality collapsed: {baseline:.0} → {current:.0}"),
            ),
            Self::ZigbeeNodeLost { silent_s } => t(
                format!("Zigbee düğümü kayıp: {silent_s} sn sessiz"),
                format!("Zigbee node lost: silent for {silent_s} s"),
            ),
            Self::RfJamming { affected, total, mean_drop } => t(
                format!(
                    "2,4 GHz sinyal boğma belirtisi: {affected}/{total} düğüm, ortalama {mean_drop:.0} LQI kayıp"
                ),
                format!("2.4 GHz jamming pattern: {affected}/{total} nodes, mean loss {mean_drop:.0} LQI"),
            ),
            Self::BleTracker { tracker, dwell_s, .. } => {
                let name = match tracker {
                    TrackerKind::FindMy => "AirTag / Find My",
                    TrackerKind::SmartTag => "Galaxy SmartTag",
                    TrackerKind::Tile => "Tile",
                    TrackerKind::FindHub => "Google Find Hub",
                    TrackerKind::Dult => "DULT",
                };
                let minutes = dwell_s / 60;
                t(
                    format!("Yabancı BLE takip cihazı ({name}): {minutes} dakikadır yakında"),
                    format!("Foreign BLE tracker ({name}): nearby for {minutes} minutes"),
                )
            }
            Self::ModeChanged { to, .. } => {
                let (tr, en) = to.label();
                t(format!("Ev modu: {tr}"), format!("Home mode: {en}"))
            }
            Self::PrivacyShield { active: true } => {
                t("Mahremiyet kalkanı devrede".into(), "Privacy Shield engaged".into())
            }
            Self::PrivacyShield { active: false } => {
                t("Mahremiyet kalkanı kapalı".into(), "Privacy Shield off".into())
            }
            Self::AdapterState { adapter, online: true, .. } => {
                t(format!("{adapter} bağlandı"), format!("{adapter} connected"))
            }
            Self::AdapterState { adapter, detail, .. } => t(
                format!("{adapter} bağlantısı koptu: {detail}"),
                format!("{adapter} disconnected: {detail}"),
            ),
            Self::LedgerAlert { detail } => {
                t(format!("Olay defteri uyarısı: {detail}"), format!("Ledger warning: {detail}"))
            }
        }
    }
}

impl Situation {
    pub fn label(self) -> (&'static str, &'static str) {
        match self {
            Self::Courier => ("kargo teslimatı", "courier delivery"),
            Self::Visitor => ("kapıya gelen kişi", "person at the door"),
            Self::Passerby => ("yoldan geçen", "passer-by"),
            Self::Loitering => ("kapı önünde oyalanma", "loitering at the door"),
            Self::ForcedEntry => ("kapı zorlanıyor", "door being forced"),
            Self::Vehicle => ("araç", "vehicle"),
            Self::Animal => ("hayvan", "animal"),
            Self::Unknown => ("belirsiz hareket", "unclassified movement"),
        }
    }
}

/// What adapters and detectors emit. The brain assigns identity and text on acceptance.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EventDraft {
    pub ts: Timestamp,
    pub source: String,
    #[serde(default)]
    pub device: Option<DeviceId>,
    #[serde(default)]
    pub zone: Option<ZoneId>,
    pub kind: EventKind,
}

impl EventDraft {
    pub fn new(ts: Timestamp, source: impl Into<String>, kind: EventKind) -> Self {
        Self { ts, source: source.into(), device: None, zone: None, kind }
    }
    pub fn device(mut self, device: impl Into<Option<DeviceId>>) -> Self {
        self.device = device.into();
        self
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Event {
    pub id: u64,
    pub ts: Timestamp,
    pub source: String,
    pub domain: Domain,
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<DeviceId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<ZoneId>,
    pub kind: EventKind,
    pub summary: LocalizedText,
    /// Sequence number of the ledger entry that seals this event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ledger_seq: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimals_follow_the_language() {
        let text =
            EventKind::WifiDeauthBurst { bssid: MacAddr([0; 6]), victim: None, frames: 24, window_ms: 600 }
                .describe();
        assert_eq!(text.tr, "Wi-Fi deauth fırtınası: 0,6 sn içinde 24 çerçeve");
        assert_eq!(text.en, "Wi-Fi deauth storm: 24 frames in 0.6 s");
    }

    #[test]
    fn json_type_field_matches_the_tag_used_by_rules() {
        let samples = [
            EventKind::Contact { open: true },
            EventKind::Doorbell,
            EventKind::Hazard { kind: HazardKind::CarbonMonoxide, active: true },
            EventKind::ZigbeeLqiDrop { baseline: 180.0, current: 40.0, sigma: 9.0 },
            EventKind::Lock { state: LockState::Forced, method: LockMethod::Unknown, user: None },
            EventKind::PortScan {
                first_target: "10.0.0.1".parse().unwrap(),
                hosts: 1,
                ports: 20,
                sample_ports: vec![22],
            },
        ];
        for kind in samples {
            let json = serde_json::to_value(&kind).unwrap();
            assert_eq!(json["type"], serde_json::to_value(kind.tag()).unwrap());
            assert_eq!(serde_json::from_value::<EventKind>(json).unwrap(), kind);
            let text = kind.describe();
            assert!(!text.tr.is_empty() && !text.en.is_empty());
        }
    }
}
