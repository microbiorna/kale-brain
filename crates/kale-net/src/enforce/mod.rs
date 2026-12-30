//! Enforcement drivers. A driver only knows how to apply and revert an order; every safety
//! decision (who may be blocked, for how long, how many at once) belongs to the quarantine manager.

mod adguard;
mod dry_run;
mod iptables;
mod nftables;
mod unbound;

pub use adguard::AdGuardHome;
pub use dry_run::DryRun;
pub use iptables::Iptables;
pub use nftables::Nftables;
pub use unbound::Unbound;

use async_trait::async_trait;
use kale_core::{DeviceId, MacAddr, Timestamp, ids::ActionId};
use serde::{Deserialize, Serialize};
use std::{net::IpAddr, process::Stdio, time::Duration};
use tokio::{io::AsyncWriteExt, process::Command};

/// Address blocks that stay reachable when only internet access is cut.
pub(crate) const LAN4: [&str; 5] =
    ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4"];
pub(crate) const LAN6: [&str; 3] = ["fe80::/10", "fc00::/7", "ff00::/8"];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum BlockKind {
    Quarantine,
    Internet,
    Sinkhole { domain: String },
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockTarget {
    pub device: Option<DeviceId>,
    pub mac: Option<MacAddr>,
    pub ip: Option<IpAddr>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockOrder {
    pub id: ActionId,
    pub kind: BlockKind,
    pub targets: Vec<BlockTarget>,
    /// Remaining lifetime. Drivers that can must hand this to the kernel, so that the block dies
    /// on its own even if KALE does. `None` means until released.
    pub ttl_s: Option<u32>,
    pub expires_at: Option<Timestamp>,
}

impl BlockOrder {
    pub(crate) fn macs(&self) -> impl Iterator<Item = MacAddr> {
        self.targets.iter().filter_map(|t| t.mac)
    }
    pub(crate) fn ips(&self, v4: bool) -> impl Iterator<Item = IpAddr> {
        self.targets.iter().filter_map(|t| t.ip).filter(move |ip| ip.is_ipv4() == v4)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum EnforceError {
    #[error("{command} failed: {detail}")]
    Command { command: String, detail: String },
    #[error("{0} did not answer in time")]
    Timeout(String),
    #[error("unsafe value rejected: {0}")]
    Unsafe(String),
    #[error("{0}")]
    Unsupported(String),
    #[error(transparent)]
    Egress(#[from] kale_egress::EgressError),
    #[error("{service} answered {status}")]
    Status { service: &'static str, status: u16 },
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

impl From<reqwest::Error> for EnforceError {
    fn from(e: reqwest::Error) -> Self {
        Self::Egress(e.into())
    }
}

/// Applies and reverts orders. Every method returns the exact commands or calls it issued, which
/// end up in the ledger.
#[async_trait]
pub trait Enforcer: Send + Sync {
    fn name(&self) -> &'static str;
    fn supports(&self, kind: &BlockKind) -> bool;
    /// Creates whatever structure the driver needs. Must be safe to call repeatedly and must keep
    /// blocks that are already in place.
    async fn prepare(&self, protected: &[BlockTarget]) -> Result<Vec<String>, EnforceError>;
    async fn apply(&self, order: &BlockOrder) -> Result<Vec<String>, EnforceError>;
    /// Must succeed when the block is already gone.
    async fn revert(&self, order: &BlockOrder) -> Result<Vec<String>, EnforceError>;
}

/// Runs external tools. A prefix turns local commands into remote ones, for example
/// `ssh -o BatchMode=yes root@192.168.1.1` when the firewall lives on the router.
#[derive(Clone, Debug)]
pub struct CommandRunner {
    prefix: Vec<String>,
    timeout: Duration,
}

impl CommandRunner {
    pub fn new(prefix: Vec<String>) -> Self {
        Self { prefix, timeout: Duration::from_secs(8) }
    }

    pub async fn run(&self, argv: &[&str], stdin: Option<&str>) -> Result<String, EnforceError> {
        let mut words = self.prefix.iter().map(String::as_str).chain(argv.iter().copied());
        let program = words.next().ok_or_else(|| EnforceError::Unsupported("empty command".into()))?;
        let label = argv.join(" ");
        let mut child = Command::new(program)
            .args(words)
            .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| EnforceError::Command { command: program.to_owned(), detail: e.to_string() })?;
        let work = async {
            if let (Some(text), Some(mut pipe)) = (stdin, child.stdin.take()) {
                pipe.write_all(text.as_bytes()).await?;
                pipe.shutdown().await?;
            }
            child.wait_with_output().await
        };
        let output = tokio::time::timeout(self.timeout, work)
            .await
            .map_err(|_| EnforceError::Timeout(label.clone()))??;
        if output.status.success() {
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        } else {
            let detail = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            Err(EnforceError::Command { command: label, detail })
        }
    }
}

/// Domains end up in resolver configuration, so only plain host names are accepted.
pub(crate) fn checked_domain(domain: &str) -> Result<&str, EnforceError> {
    let labels_ok = domain.split('.').all(|l| {
        !l.is_empty()
            && l.len() <= 63
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    });
    if labels_ok && domain.len() <= 253 && domain.contains('.') {
        Ok(domain)
    } else {
        Err(EnforceError::Unsafe(domain.to_owned()))
    }
}
