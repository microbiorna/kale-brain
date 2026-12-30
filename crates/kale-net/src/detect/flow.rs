//! Traffic accounting per device and destination, with upload and beacon detection on top.

use super::Cooldown;
use kale_core::{DeviceId, Timestamp, dna::TrafficWindow};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    net::IpAddr,
    time::Duration,
};

const BUCKET_MS: i64 = 5_000;
const MAX_FLOWS: usize = 8_192;
const IDLE: Duration = Duration::from_secs(900);

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FlowConfig {
    /// Aggregation window for behavioural DNA.
    pub window_s: u32,
    pub exfil_window_s: u32,
    pub exfil_min_bytes: u64,
    pub exfil_min_duration_s: u32,
    pub exfil_min_bps: u64,
    /// Upload to download ratio that separates sending from ordinary use.
    pub exfil_min_ratio: f64,
}

impl Default for FlowConfig {
    fn default() -> Self {
        Self {
            window_s: 60,
            exfil_window_s: 180,
            exfil_min_bytes: 12_000_000,
            exfil_min_duration_s: 20,
            exfil_min_bps: 1_000_000,
            exfil_min_ratio: 4.0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FlowPeer {
    External { name: String },
    Device { id: DeviceId },
    Local { ip: IpAddr },
}

#[derive(Clone, Debug)]
pub struct Sample {
    pub ts: Timestamp,
    pub device: DeviceId,
    pub peer: FlowPeer,
    pub ip: IpAddr,
    pub port: u16,
    pub bytes: u64,
    pub outbound: bool,
    /// Starts a new connection.
    pub opening: bool,
    /// False while the server name is still being worked out; such bytes are counted but the
    /// destination is not yet written into the behavioural profile.
    pub settled: bool,
    pub encrypted: bool,
}

#[derive(Clone, Copy, Debug, Default)]
struct Bucket {
    index: i64,
    out: u64,
    inbound: u64,
}

struct Flow {
    ip: IpAddr,
    port: u16,
    buckets: VecDeque<Bucket>,
    total_out: u64,
    total_in: u64,
    encrypted: bool,
    last: Timestamp,
    opens: VecDeque<Timestamp>,
    flagged_until: Timestamp,
}

/// Live flow as shown on the topology view.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FlowView {
    pub device: DeviceId,
    pub peer: FlowPeer,
    pub ip: IpAddr,
    pub port: u16,
    pub bps_out: u64,
    pub bps_in: u64,
    pub total_out: u64,
    pub total_in: u64,
    pub encrypted: bool,
    pub flagged: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Finding {
    Upload {
        device: DeviceId,
        name: String,
        ip: IpAddr,
        bytes: u64,
        duration_s: u32,
        rate_bps: u64,
        encrypted: bool,
    },
    Beacon {
        device: DeviceId,
        name: String,
        ip: IpAddr,
        period_s: f64,
        jitter: f64,
        count: u32,
    },
}

type Key = (DeviceId, FlowPeer);

pub struct FlowMeter {
    cfg: FlowConfig,
    flows: HashMap<Key, Flow>,
    windows: BTreeMap<DeviceId, TrafficWindow>,
    window_end: Option<Timestamp>,
    uploads: Cooldown<Key>,
    beacons: Cooldown<Key>,
}

impl FlowMeter {
    pub fn new(cfg: FlowConfig) -> Self {
        Self {
            cfg,
            flows: HashMap::new(),
            windows: BTreeMap::new(),
            window_end: None,
            uploads: Cooldown::new(Duration::from_secs(60)),
            beacons: Cooldown::new(Duration::from_secs(1800)),
        }
    }

    pub fn record(&mut self, s: Sample) -> Option<Finding> {
        if let FlowPeer::External { name } = &s.peer {
            let window = self
                .windows
                .entry(s.device.clone())
                .or_insert_with(|| TrafficWindow::new(s.device.clone(), s.ts));
            if s.outbound {
                window.bytes_out += s.bytes;
                if s.settled {
                    *window.destinations.entry(name.clone()).or_default() += s.bytes;
                    window.ports.insert(s.port);
                }
            } else {
                window.bytes_in += s.bytes;
            }
        }
        if self.flows.len() >= MAX_FLOWS {
            self.flows.retain(|_, f| s.ts.since(f.last) < IDLE);
        }
        let key = (s.device.clone(), s.peer.clone());
        let flow = self.flows.entry(key.clone()).or_insert_with(|| Flow {
            ip: s.ip,
            port: s.port,
            buckets: VecDeque::new(),
            total_out: 0,
            total_in: 0,
            encrypted: false,
            last: s.ts,
            opens: VecDeque::new(),
            flagged_until: Timestamp::default(),
        });
        flow.add(&s, self.cfg.exfil_window_s);
        let FlowPeer::External { name } = &s.peer else { return None };

        if s.opening
            && let Some((period_s, jitter, count)) = flow.beacon(s.ts)
            && self.beacons.ready(key.clone(), s.ts)
        {
            return Some(Finding::Beacon {
                device: s.device,
                name: name.clone(),
                ip: s.ip,
                period_s,
                jitter,
                count,
            });
        }
        if s.outbound
            && let Some((bytes, duration_s, rate_bps)) = flow.upload(&self.cfg)
            && self.uploads.ready(key, s.ts)
        {
            let encrypted = flow.encrypted;
            return Some(Finding::Upload {
                device: s.device,
                name: name.clone(),
                ip: s.ip,
                bytes,
                duration_s,
                rate_bps,
                encrypted,
            });
        }
        None
    }

    pub fn note_fingerprint(&mut self, ts: Timestamp, device: &DeviceId, ja4: &str) {
        self.windows
            .entry(device.clone())
            .or_insert_with(|| TrafficWindow::new(device.clone(), ts))
            .ja4
            .insert(ja4.to_owned());
    }

    pub fn flag(&mut self, device: &DeviceId, name: &str, until: Timestamp) {
        let key = (device.clone(), FlowPeer::External { name: name.to_owned() });
        if let Some(flow) = self.flows.get_mut(&key) {
            flow.flagged_until = until;
        }
    }

    /// Returns the traffic windows completed by `now`.
    pub fn roll(&mut self, now: Timestamp) -> Vec<TrafficWindow> {
        let step = Duration::from_secs(u64::from(self.cfg.window_s.max(1)));
        let end = *self.window_end.get_or_insert_with(|| now.plus(step));
        if now < end {
            return Vec::new();
        }
        self.window_end = Some(now.plus(step));
        std::mem::take(&mut self.windows).into_values().filter(|w| !w.is_idle()).collect()
    }

    /// Flows with traffic in the last few seconds, busiest first.
    pub fn view(&self, now: Timestamp) -> Vec<FlowView> {
        let mut out: Vec<_> = self
            .flows
            .iter()
            .filter_map(|((device, peer), flow)| {
                let (bps_out, bps_in) = flow.rate(now);
                (bps_out + bps_in > 0).then(|| FlowView {
                    device: device.clone(),
                    peer: peer.clone(),
                    ip: flow.ip,
                    port: flow.port,
                    bps_out,
                    bps_in,
                    total_out: flow.total_out,
                    total_in: flow.total_in,
                    encrypted: flow.encrypted,
                    flagged: flow.flagged_until > now,
                })
            })
            .collect();
        out.sort_by(|a, b| {
            (b.bps_out + b.bps_in).cmp(&(a.bps_out + a.bps_in)).then_with(|| a.device.cmp(&b.device))
        });
        out
    }
}

impl Flow {
    fn add(&mut self, s: &Sample, keep_s: u32) {
        let index = s.ts.0.div_euclid(BUCKET_MS);
        if self.buckets.back().is_none_or(|b| b.index < index) {
            self.buckets.push_back(Bucket { index, ..Bucket::default() });
        }
        if let Some(bucket) = self.buckets.back_mut() {
            if s.outbound {
                bucket.out += s.bytes;
            } else {
                bucket.inbound += s.bytes;
            }
        }
        let oldest = index - i64::from(keep_s) * 1000 / BUCKET_MS;
        while self.buckets.front().is_some_and(|b| b.index < oldest) {
            self.buckets.pop_front();
        }
        if s.outbound {
            self.total_out += s.bytes;
        } else {
            self.total_in += s.bytes;
        }
        self.encrypted |= s.encrypted;
        self.last = self.last.max(s.ts);
        if s.opening {
            self.opens.push_back(s.ts);
            if self.opens.len() > 16 {
                self.opens.pop_front();
            }
        }
    }

    fn rate(&self, now: Timestamp) -> (u64, u64) {
        // The current bucket is still filling, so average it with the two before it.
        let index = now.0.div_euclid(BUCKET_MS);
        let recent = self.buckets.iter().filter(|b| b.index > index - 3 && b.index <= index);
        let (out, inbound) = recent.fold((0, 0), |(o, i), b| (o + b.out, i + b.inbound));
        let elapsed_ms = (2 * BUCKET_MS + now.0.rem_euclid(BUCKET_MS)).max(1) as u64;
        (out * 8_000 / elapsed_ms, inbound * 8_000 / elapsed_ms)
    }

    fn upload(&self, cfg: &FlowConfig) -> Option<(u64, u32, u64)> {
        // Only the current burst counts: walk back until traffic pauses.
        let mut next = self.buckets.back()?.index;
        let (mut out, mut inbound, mut first) = (0u64, 0u64, next);
        for b in self.buckets.iter().rev() {
            if next - b.index > 2 {
                break;
            }
            next = b.index;
            first = b.index;
            out += b.out;
            inbound += b.inbound;
        }
        let duration_ms = (self.last.0 - first * BUCKET_MS).max(1) as u64;
        let rate = out * 8_000 / duration_ms;
        let hit = out >= cfg.exfil_min_bytes
            && duration_ms >= u64::from(cfg.exfil_min_duration_s) * 1000
            && rate >= cfg.exfil_min_bps
            && out as f64 >= inbound as f64 * cfg.exfil_min_ratio;
        hit.then_some((out, (duration_ms / 1000) as u32, rate))
    }

    /// Machine-like regularity: at least eight connections with nearly constant spacing.
    fn beacon(&self, now: Timestamp) -> Option<(f64, f64, u32)> {
        if self.opens.len() < 8 || self.opens.back() != Some(&now) {
            return None;
        }
        let mut gaps: Vec<f64> =
            self.opens.iter().zip(self.opens.iter().skip(1)).map(|(a, b)| b.secs_since(*a)).collect();
        gaps.sort_by(f64::total_cmp);
        let median = gaps[gaps.len() / 2];
        if !(5.0..=3600.0).contains(&median) {
            return None;
        }
        let mut deviations: Vec<f64> = gaps.iter().map(|g| (g - median).abs()).collect();
        deviations.sort_by(f64::total_cmp);
        let jitter = deviations[deviations.len() * 3 / 4] / median;
        (jitter <= 0.1).then_some((median, jitter, self.opens.len() as u32))
    }
}
