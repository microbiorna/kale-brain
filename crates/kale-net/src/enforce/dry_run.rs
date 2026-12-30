//! Changes nothing. Records exactly what the nftables driver would do, so an operator can review
//! KALE's decisions before giving it control of the firewall.

use super::{BlockKind, BlockOrder, BlockTarget, EnforceError, Enforcer, Nftables};
use async_trait::async_trait;
use kale_core::action::DRY_RUN;

#[derive(Clone, Copy, Debug, Default)]
pub struct DryRun;

impl DryRun {
    fn preview(order: &BlockOrder, applying: bool) -> Result<Vec<String>, EnforceError> {
        if let BlockKind::Sinkhole { domain } = &order.kind {
            let verb = if applying { "local_zone" } else { "local_zone_remove" };
            return Ok(vec![format!("[dry-run] unbound-control {verb} {}", super::checked_domain(domain)?)]);
        }
        let script = if applying {
            Nftables::apply_script(order, true)?
        } else {
            Nftables::revert_script(order, true)?
        };
        Ok(script.lines().map(|l| format!("[dry-run] nft {l}")).collect())
    }
}

#[async_trait]
impl Enforcer for DryRun {
    fn name(&self) -> &'static str {
        DRY_RUN
    }
    fn supports(&self, _: &BlockKind) -> bool {
        true
    }
    async fn prepare(&self, protected: &[BlockTarget]) -> Result<Vec<String>, EnforceError> {
        let script = Nftables::setup_script(protected) + &Nftables::bridge_script(protected);
        Ok(script.lines().map(|l| format!("[dry-run] nft {l}")).collect())
    }
    async fn apply(&self, order: &BlockOrder) -> Result<Vec<String>, EnforceError> {
        Self::preview(order, true)
    }
    async fn revert(&self, order: &BlockOrder) -> Result<Vec<String>, EnforceError> {
        Self::preview(order, false)
    }
}
