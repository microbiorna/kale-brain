//! ARP poisoning detection.
//!
//! Address changes are normal on home networks: leases move and phones randomise their hardware
//! address. An alarm is raised only for patterns that ordinary churn does not produce: somebody
//! else answering for a protected address, or one host claiming addresses that live hosts still use.

use super::Cooldown;
use crate::packet::ArpPacket;
use kale_core::{EventKind, MacAddr, Timestamp};
use std::{
    collections::{BTreeSet, HashMap},
    net::{IpAddr, Ipv4Addr},
    time::Duration,
};

const ACTIVE: Duration = Duration::from_secs(600);

struct Binding {
    mac: MacAddr,
    last_seen: Timestamp,
}

/// What an announcement is worth.
#[derive(Debug, Default, PartialEq)]
pub struct Verdict {
    /// The sender may be written into the inventory with this address.
    pub credible: bool,
    pub report: Option<EventKind>,
}

pub struct ArpGuard {
    gateway_ip: Option<Ipv4Addr>,
    /// Addresses that must never move: the gateway plus anything the operator pinned.
    pinned: HashMap<Ipv4Addr, MacAddr>,
    bindings: HashMap<Ipv4Addr, Binding>,
    /// Live addresses taken over by each sender.
    stolen: HashMap<MacAddr, BTreeSet<Ipv4Addr>>,
    cooldown: Cooldown<(MacAddr, Ipv4Addr)>,
}

impl ArpGuard {
    pub fn new(gateway_ip: Option<Ipv4Addr>, pinned: impl IntoIterator<Item = (Ipv4Addr, MacAddr)>) -> Self {
        Self {
            gateway_ip,
            pinned: pinned.into_iter().collect(),
            bindings: HashMap::new(),
            stolen: HashMap::new(),
            cooldown: Cooldown::new(Duration::from_secs(60)),
        }
    }

    pub fn gateway_mac(&self) -> Option<MacAddr> {
        let ip = self.gateway_ip?;
        self.pinned.get(&ip).copied().or_else(|| self.bindings.get(&ip).map(|b| b.mac))
    }

    /// Whether `mac` may appear in the inventory with this address. Nobody else gets a pinned one,
    /// or an attacker would become the gateway that must never be blocked.
    pub fn allows(&self, mac: MacAddr, ip: IpAddr) -> bool {
        let IpAddr::V4(ip) = ip else { return true };
        self.pinned.get(&ip).is_none_or(|owner| *owner == mac)
    }

    pub fn observe(&mut self, ts: Timestamp, arp: &ArpPacket) -> Verdict {
        let (mac, ip) = (arp.sender_mac, arp.sender_ip);
        // Address probes carry 0.0.0.0 and claim nothing.
        if ip.is_unspecified() || mac.is_multicast() || mac == MacAddr::ZERO {
            return Verdict::default();
        }
        let accepted = Verdict { credible: true, report: None };
        let gateway = self.gateway_ip == Some(ip);
        let conflict = match (self.pinned.get(&ip), self.bindings.get(&ip)) {
            (Some(owner), _) => (*owner != mac).then_some(*owner),
            (None, Some(b)) if b.mac != mac && ts.since(b.last_seen) < ACTIVE => Some(b.mac),
            _ => None,
        };
        let Some(owner) = conflict else {
            // First speaker for the gateway address is pinned for the lifetime of the process.
            if gateway {
                self.pinned.insert(ip, mac);
            }
            self.bindings.insert(ip, Binding { mac, last_seen: ts });
            return accepted;
        };
        let stolen = self.stolen.entry(mac).or_default();
        stolen.insert(ip);
        let hostile = self.pinned.contains_key(&ip) || stolen.len() >= 2;
        if !hostile {
            // A single takeover is how a DHCP lease moves to another device. Accept it.
            self.bindings.insert(ip, Binding { mac, last_seen: ts });
            return accepted;
        }
        let report = self.cooldown.ready((mac, ip), ts).then_some(EventKind::ArpSpoof {
            attacker: mac,
            claimed_ip: IpAddr::V4(ip),
            legitimate: Some(owner),
            gateway,
        });
        Verdict { credible: false, report }
    }
}
