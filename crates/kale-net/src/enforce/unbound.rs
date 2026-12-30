//! Unbound driver: answers NXDOMAIN for a domain through the resolver's control channel.

use super::{BlockKind, BlockOrder, BlockTarget, CommandRunner, EnforceError, Enforcer, checked_domain};
use async_trait::async_trait;

#[derive(Clone, Debug)]
pub struct Unbound {
    runner: CommandRunner,
    /// `address@port` of the control interface, when it is not the default.
    server: Option<String>,
}

impl Unbound {
    pub fn new(runner: CommandRunner, server: Option<String>) -> Self {
        Self { runner, server }
    }

    async fn control(&self, words: &[&str]) -> Result<Vec<String>, EnforceError> {
        let mut argv = vec!["unbound-control"];
        if let Some(server) = &self.server {
            argv.extend(["-s", server]);
        }
        argv.extend(words);
        let answer = self.runner.run(&argv, None).await?;
        let failed = answer.trim_start().starts_with("error");
        if failed {
            return Err(EnforceError::Command { command: argv.join(" "), detail: answer.trim().to_owned() });
        }
        Ok(vec![argv.join(" ")])
    }

    fn domain(order: &BlockOrder) -> Result<&str, EnforceError> {
        match &order.kind {
            BlockKind::Sinkhole { domain } => checked_domain(domain),
            _ => Err(EnforceError::Unsupported("unbound only sinkholes names".into())),
        }
    }
}

#[async_trait]
impl Enforcer for Unbound {
    fn name(&self) -> &'static str {
        "unbound"
    }
    fn supports(&self, kind: &BlockKind) -> bool {
        matches!(kind, BlockKind::Sinkhole { .. })
    }
    async fn prepare(&self, _: &[BlockTarget]) -> Result<Vec<String>, EnforceError> {
        self.control(&["status"]).await
    }
    async fn apply(&self, order: &BlockOrder) -> Result<Vec<String>, EnforceError> {
        let domain = Self::domain(order)?;
        let mut log = self.control(&["local_zone", domain, "always_nxdomain"]).await?;
        // Answers cached before the block would keep working until they expire.
        log.extend(self.control(&["flush_zone", domain]).await?);
        Ok(log)
    }
    async fn revert(&self, order: &BlockOrder) -> Result<Vec<String>, EnforceError> {
        let domain = Self::domain(order)?;
        let mut log = self.control(&["local_zone_remove", domain]).await?;
        log.extend(self.control(&["flush_zone", domain]).await?);
        Ok(log)
    }
}
