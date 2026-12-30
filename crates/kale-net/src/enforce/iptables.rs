//! iptables driver for systems without nftables.
//!
//! iptables has no expiring sets, but the `time` match has an end date that the kernel evaluates.
//! Every rule carries it, so an orphaned rule stops matching at the deadline.

use super::{BlockKind, BlockOrder, BlockTarget, CommandRunner, EnforceError, Enforcer, LAN4, LAN6};
use async_trait::async_trait;
use kale_core::Timestamp;

const CHAIN: &str = "KALE";
const NOWAN: &str = "KALE-NOWAN";

#[derive(Clone, Debug)]
pub struct Iptables {
    runner: CommandRunner,
}

impl Iptables {
    pub fn new(runner: CommandRunner) -> Self {
        Self { runner }
    }

    fn deadline(ts: Timestamp) -> String {
        // UTC, the default time base of the match.
        kale_core::time::utc_format(ts, "%Y-%m-%dT%H:%M:%S")
    }

    /// Rule specifications as (tool, arguments after the chain name).
    pub fn rules(order: &BlockOrder) -> Result<Vec<(&'static str, Vec<String>)>, EnforceError> {
        let verdict = match order.kind {
            BlockKind::Quarantine => "DROP",
            BlockKind::Internet => NOWAN,
            BlockKind::Sinkhole { .. } => {
                return Err(EnforceError::Unsupported("iptables cannot sinkhole names".into()));
            }
        };
        let mut tail: Vec<String> = Vec::new();
        if let Some(at) = order.expires_at {
            tail.extend(["-m", "time", "--datestop"].map(str::to_owned));
            tail.push(Self::deadline(at));
        }
        tail.extend(["-m", "comment", "--comment"].map(str::to_owned));
        tail.push(order.id.to_string());
        tail.extend(["-j".to_owned(), verdict.to_owned()]);
        let spec = |parts: &[&str]| {
            parts.iter().map(|p| (*p).to_owned()).chain(tail.iter().cloned()).collect::<Vec<_>>()
        };

        let mut out = Vec::new();
        for mac in order.macs() {
            let mac = mac.to_string();
            out.push(("iptables", spec(&["-m", "mac", "--mac-source", &mac])));
            out.push(("ip6tables", spec(&["-m", "mac", "--mac-source", &mac])));
        }
        for (tool, v4) in [("iptables", true), ("ip6tables", false)] {
            for ip in order.ips(v4) {
                out.push((tool, spec(&["-s", &ip.to_string()])));
                if order.kind == BlockKind::Quarantine {
                    out.push((tool, spec(&["-d", &ip.to_string()])));
                }
            }
        }
        if out.is_empty() {
            Err(EnforceError::Unsupported("the device has no known address".into()))
        } else {
            Ok(out)
        }
    }

    async fn call(&self, tool: &str, args: &[&str], log: &mut Vec<String>) -> Result<(), EnforceError> {
        let argv: Vec<&str> = [tool, "-w", "5"].into_iter().chain(args.iter().copied()).collect();
        self.runner.run(&argv, None).await?;
        log.push(argv.join(" "));
        Ok(())
    }

    async fn ensure(
        &self,
        tool: &str,
        check: &[&str],
        create: &[&str],
        log: &mut Vec<String>,
    ) -> Result<(), EnforceError> {
        if self.call(tool, check, &mut Vec::new()).await.is_err() {
            self.call(tool, create, log).await?;
        }
        Ok(())
    }
}

#[async_trait]
impl Enforcer for Iptables {
    fn name(&self) -> &'static str {
        "iptables"
    }
    fn supports(&self, kind: &BlockKind) -> bool {
        !matches!(kind, BlockKind::Sinkhole { .. })
    }

    async fn prepare(&self, protected: &[BlockTarget]) -> Result<Vec<String>, EnforceError> {
        let mut log = Vec::new();
        for (tool, lan) in [("iptables", LAN4.as_slice()), ("ip6tables", LAN6.as_slice())] {
            for chain in [CHAIN, NOWAN] {
                self.ensure(tool, &["-n", "-L", chain], &["-N", chain], &mut log).await?;
            }
            for net in lan {
                self.ensure(
                    tool,
                    &["-C", NOWAN, "-d", net, "-j", "RETURN"],
                    &["-I", NOWAN, "1", "-d", net, "-j", "RETURN"],
                    &mut log,
                )
                .await?;
            }
            self.ensure(tool, &["-C", NOWAN, "-j", "DROP"], &["-A", NOWAN, "-j", "DROP"], &mut log).await?;
            for mac in protected.iter().filter_map(|t| t.mac).map(|m| m.to_string()) {
                let rule = ["-m", "mac", "--mac-source", &mac, "-j", "RETURN"];
                let check: Vec<&str> = ["-C", CHAIN].into_iter().chain(rule).collect();
                let create: Vec<&str> = ["-I", CHAIN, "1"].into_iter().chain(rule).collect();
                self.ensure(tool, &check, &create, &mut log).await?;
            }
            for hook in ["FORWARD", "INPUT"] {
                self.ensure(tool, &["-C", hook, "-j", CHAIN], &["-I", hook, "1", "-j", CHAIN], &mut log)
                    .await?;
            }
        }
        // iptables sees neighbours on one bridge only if the kernel passes their frames on.
        let passed_on = self.runner.run(&["cat", "/proc/sys/net/bridge/bridge-nf-call-iptables"], None).await;
        if !passed_on.is_ok_and(|v| v.trim() == "1") {
            tracing::warn!(
                "net.bridge.bridge-nf-call-iptables is not 1: a quarantined device can still reach neighbours on the same switch, prefer the nftables driver"
            );
        }
        Ok(log)
    }

    async fn apply(&self, order: &BlockOrder) -> Result<Vec<String>, EnforceError> {
        // A renewed order has a different deadline, so the old rules must go first.
        self.revert(order).await?;
        let mut log = Vec::new();
        for (tool, spec) in Self::rules(order)? {
            let args: Vec<&str> = ["-A", CHAIN].into_iter().chain(spec.iter().map(String::as_str)).collect();
            if let Err(e) = self.call(tool, &args, &mut log).await {
                self.revert(order).await?;
                return Err(e);
            }
        }
        Ok(log)
    }

    async fn revert(&self, order: &BlockOrder) -> Result<Vec<String>, EnforceError> {
        // Rules are found by their comment, so this works whatever deadline they carry.
        let mut log = Vec::new();
        for tool in ["iptables", "ip6tables"] {
            let listing = self.runner.run(&[tool, "-w", "5", "-S", CHAIN], None).await?;
            for line in listing.lines() {
                let words: Vec<&str> = line.split_whitespace().collect();
                let ours = words
                    .windows(2)
                    .any(|w| w[0] == "--comment" && w[1].trim_matches('"') == order.id.as_str());
                if ours && words.first() == Some(&"-A") {
                    let mut args = vec!["-D"];
                    args.extend(words[1..].iter().map(|w| w.trim_matches('"')));
                    self.call(tool, &args, &mut log).await?;
                }
            }
        }
        Ok(log)
    }
}
