//! nftables driver.
//!
//! KALE owns one table per family and never touches other rules. Blocked devices are elements of
//! named sets with a kernel-side timeout: when the timer runs out the kernel removes the block by
//! itself, whether or not KALE is still running.
//!
//! The `inet` table filters what is routed. Neighbours in one subnet are not routed but bridged,
//! so a second table in the `bridge` family keeps them apart.

use super::{BlockKind, BlockOrder, BlockTarget, CommandRunner, EnforceError, Enforcer, LAN4, LAN6};
use async_trait::async_trait;
use std::{
    fmt::Write as _,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

#[derive(Clone, Debug)]
pub struct Nftables {
    runner: CommandRunner,
    /// Whether the kernel accepted the bridge table.
    bridged: Arc<AtomicBool>,
}

impl Nftables {
    pub fn new(runner: CommandRunner) -> Self {
        Self { runner, bridged: Arc::default() }
    }

    fn protected_macs(protected: &[BlockTarget]) -> String {
        let macs: Vec<_> = protected.iter().filter_map(|t| t.mac).map(|m| m.to_string()).collect();
        macs.join(", ")
    }

    /// Rules for frames that pass a software bridge: Wi-Fi and cable of a typical router, or a
    /// bridge in front of one.
    pub fn bridge_script(protected: &[BlockTarget]) -> String {
        let mut s = String::from("add table bridge kale\n");
        for set in ["quarantine_mac", "nowan_mac"] {
            let _ = writeln!(s, "add set bridge kale {set} {{ type ether_addr; flags timeout; }}");
        }
        s.push_str("add set bridge kale protected_mac { type ether_addr; }\n");
        for hook in ["forward", "input"] {
            let _ = writeln!(
                s,
                "add chain bridge kale {hook} {{ type filter hook {hook} priority filter - 5; policy accept; }}"
            );
            let _ = writeln!(s, "flush chain bridge kale {hook}");
        }
        s.push_str("flush set bridge kale protected_mac\n");
        let macs = Self::protected_macs(protected);
        if !macs.is_empty() {
            let _ = writeln!(s, "add element bridge kale protected_mac {{ {macs} }}");
        }
        for rule in [
            "forward ether saddr @protected_mac accept".to_owned(),
            "forward ether saddr @quarantine_mac counter drop".to_owned(),
            "forward ether daddr @quarantine_mac counter drop".to_owned(),
            format!("forward ether saddr @nowan_mac ip daddr != {{ {} }} counter drop", LAN4.join(", ")),
            format!("forward ether saddr @nowan_mac ip6 daddr != {{ {} }} counter drop", LAN6.join(", ")),
            // The inet table never sees ARP, so forged answers to the router itself end here.
            "input ether saddr @protected_mac accept".to_owned(),
            "input ether saddr @quarantine_mac ether type arp counter drop".to_owned(),
        ] {
            let _ = writeln!(s, "add rule bridge kale {rule}");
        }
        s
    }

    /// Creates table, sets and chains if they are missing and rewrites the rules atomically.
    /// Set contents are kept, so blocks survive a restart of KALE.
    pub fn setup_script(protected: &[BlockTarget]) -> String {
        let mut s = String::from("add table inet kale\n");
        for (name, ty) in [
            ("quarantine_mac", "ether_addr"),
            ("quarantine_ip4", "ipv4_addr"),
            ("quarantine_ip6", "ipv6_addr"),
            ("nowan_mac", "ether_addr"),
            ("nowan_ip4", "ipv4_addr"),
            ("nowan_ip6", "ipv6_addr"),
        ] {
            let _ = writeln!(s, "add set inet kale {name} {{ type {ty}; flags timeout; }}");
        }
        s.push_str("add set inet kale protected_mac { type ether_addr; }\n");
        s.push_str(
            "add chain inet kale forward { type filter hook forward priority filter - 5; policy accept; }\n",
        );
        s.push_str(
            "add chain inet kale input { type filter hook input priority filter - 5; policy accept; }\n",
        );
        s.push_str(
            "flush chain inet kale forward\nflush chain inet kale input\nflush set inet kale protected_mac\n",
        );
        let macs = Self::protected_macs(protected);
        if !macs.is_empty() {
            let _ = writeln!(s, "add element inet kale protected_mac {{ {macs} }}");
        }
        let (lan4, lan6) = (LAN4.join(", "), LAN6.join(", "));
        for rule in [
            // Second line of defence: administrator hardware is never dropped by this table.
            "forward ether saddr @protected_mac accept".to_owned(),
            "forward ether saddr @quarantine_mac counter drop".to_owned(),
            "forward ip saddr @quarantine_ip4 counter drop".to_owned(),
            "forward ip daddr @quarantine_ip4 counter drop".to_owned(),
            "forward ip6 saddr @quarantine_ip6 counter drop".to_owned(),
            "forward ip6 daddr @quarantine_ip6 counter drop".to_owned(),
            format!("forward ether saddr @nowan_mac ip daddr != {{ {lan4} }} counter drop"),
            format!("forward ether saddr @nowan_mac ip6 daddr != {{ {lan6} }} counter drop"),
            format!("forward ip saddr @nowan_ip4 ip daddr != {{ {lan4} }} counter drop"),
            format!("forward ip daddr @nowan_ip4 ip saddr != {{ {lan4} }} counter drop"),
            format!("forward ip6 saddr @nowan_ip6 ip6 daddr != {{ {lan6} }} counter drop"),
            format!("forward ip6 daddr @nowan_ip6 ip6 saddr != {{ {lan6} }} counter drop"),
            "input ether saddr @protected_mac accept".to_owned(),
            // Keep DHCP working so the device still has an address when the block ends.
            "input ether saddr @quarantine_mac udp dport 67 accept".to_owned(),
            "input ether saddr @quarantine_mac counter drop".to_owned(),
            "input ip saddr @quarantine_ip4 counter drop".to_owned(),
        ] {
            let _ = writeln!(s, "add rule inet kale {rule}");
        }
        s
    }

    /// Everywhere the order has to appear: family, set and value.
    fn elements(order: &BlockOrder, bridged: bool) -> Result<Vec<(&str, String, String)>, EnforceError> {
        let prefix = match order.kind {
            BlockKind::Quarantine => "quarantine",
            BlockKind::Internet => "nowan",
            BlockKind::Sinkhole { .. } => {
                return Err(EnforceError::Unsupported("nftables cannot sinkhole names".into()));
            }
        };
        let families: &[_] = if bridged { &["inet", "bridge"] } else { &["inet"] };
        let macs = families
            .iter()
            .flat_map(|family| order.macs().map(|m| (*family, format!("{prefix}_mac"), m.to_string())));
        let ip4 = order.ips(true).map(|ip| ("inet", format!("{prefix}_ip4"), ip.to_string()));
        let ip6 = order.ips(false).map(|ip| ("inet", format!("{prefix}_ip6"), ip.to_string()));
        let all: Vec<_> = macs.chain(ip4).chain(ip6).collect();
        if all.is_empty() {
            Err(EnforceError::Unsupported("the device has no known address".into()))
        } else {
            Ok(all)
        }
    }

    /// Adding an existing element does not refresh its timer, so it is removed first. The leading
    /// add guarantees that the removal cannot fail; the whole script is one transaction.
    pub fn apply_script(order: &BlockOrder, bridged: bool) -> Result<String, EnforceError> {
        let timeout = order.ttl_s.map(|t| format!(" timeout {t}s")).unwrap_or_default();
        Ok(Self::elements(order, bridged)?.iter().fold(String::new(), |mut s, (family, set, value)| {
            let _ = writeln!(s, "add element {family} kale {set} {{ {value} }}");
            let _ = writeln!(s, "delete element {family} kale {set} {{ {value} }}");
            let _ = writeln!(s, "add element {family} kale {set} {{ {value}{timeout} }}");
            s
        }))
    }

    pub fn revert_script(order: &BlockOrder, bridged: bool) -> Result<String, EnforceError> {
        Ok(Self::elements(order, bridged)?.iter().fold(String::new(), |mut s, (family, set, value)| {
            let _ = writeln!(s, "add element {family} kale {set} {{ {value} }}");
            let _ = writeln!(s, "delete element {family} kale {set} {{ {value} }}");
            s
        }))
    }

    async fn load(&self, script: &str) -> Result<Vec<String>, EnforceError> {
        self.runner.run(&["nft", "-f", "-"], Some(script)).await?;
        Ok(script.lines().map(|l| format!("nft {l}")).collect())
    }
}

#[async_trait]
impl Enforcer for Nftables {
    fn name(&self) -> &'static str {
        "nftables"
    }
    fn supports(&self, kind: &BlockKind) -> bool {
        !matches!(kind, BlockKind::Sinkhole { .. })
    }
    async fn prepare(&self, protected: &[BlockTarget]) -> Result<Vec<String>, EnforceError> {
        let mut done = self.load(&Self::setup_script(protected)).await?;
        // Small router kernels may lack this family. Routed traffic is still covered then.
        match self.load(&Self::bridge_script(protected)).await {
            Ok(lines) => {
                self.bridged.store(true, Ordering::Relaxed);
                done.extend(lines);
            }
            Err(error) => {
                self.bridged.store(false, Ordering::Relaxed);
                tracing::warn!(%error, "no bridge filtering: a quarantined device can still reach neighbours on the same switch");
            }
        }
        Ok(done)
    }
    async fn apply(&self, order: &BlockOrder) -> Result<Vec<String>, EnforceError> {
        self.load(&Self::apply_script(order, self.bridged.load(Ordering::Relaxed))?).await
    }
    async fn revert(&self, order: &BlockOrder) -> Result<Vec<String>, EnforceError> {
        self.load(&Self::revert_script(order, self.bridged.load(Ordering::Relaxed))?).await
    }
}
