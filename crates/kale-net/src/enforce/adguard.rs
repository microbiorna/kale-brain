//! AdGuard Home driver: denies DNS to a client, or sinkholes a domain with a filter rule.
//!
//! Cutting DNS is weaker than a firewall block because a device may use hard-coded addresses, so
//! this driver complements a firewall driver and stands alone only where none is available.

use super::{BlockKind, BlockOrder, BlockTarget, EnforceError, Enforcer, checked_domain};
use async_trait::async_trait;
use kale_egress::LocalHttp;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Mutex;

pub struct AdGuardHome {
    http: LocalHttp,
    base: String,
    user: String,
    password: String,
    /// The API replaces whole lists, so read-modify-write cycles must not interleave.
    edit: Mutex<()>,
}

#[derive(Default, Serialize, Deserialize)]
struct AccessList {
    #[serde(default)]
    allowed_clients: Option<Vec<String>>,
    #[serde(default)]
    disallowed_clients: Option<Vec<String>>,
    #[serde(default)]
    blocked_hosts: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct FilteringStatus {
    #[serde(default)]
    user_rules: Option<Vec<String>>,
}

impl AdGuardHome {
    pub fn new(http: LocalHttp, base: &str, user: &str, password: &str) -> Self {
        Self {
            http,
            base: base.trim_end_matches('/').to_owned(),
            user: user.to_owned(),
            password: password.to_owned(),
            edit: Mutex::new(()),
        }
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<reqwest::Response, EnforceError> {
        let mut request = self
            .http
            .request(method, &format!("{}/control/{path}", self.base))?
            .basic_auth(&self.user, Some(&self.password));
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await?;
        if response.status().is_success() {
            Ok(response)
        } else {
            Err(EnforceError::Status { service: "AdGuard Home", status: response.status().as_u16() })
        }
    }

    async fn edit_clients(&self, order: &BlockOrder, block: bool) -> Result<Vec<String>, EnforceError> {
        let clients: Vec<String> =
            order.targets.iter().filter_map(|t| t.ip).map(|ip| ip.to_string()).collect();
        if clients.is_empty() {
            return Err(EnforceError::Unsupported("the device has no known IP address".into()));
        }
        let _guard = self.edit.lock().await;
        let mut list: AccessList = self.call(Method::GET, "access/list", None).await?.json().await?;
        let denied = list.disallowed_clients.get_or_insert_default();
        denied.retain(|c| !clients.contains(c));
        if block {
            denied.extend(clients.iter().cloned());
        }
        list.allowed_clients.get_or_insert_default();
        list.blocked_hosts.get_or_insert_default();
        self.call(Method::POST, "access/set", Some(json!(list))).await?;
        let verb = if block { "+" } else { "-" };
        Ok(clients.iter().map(|c| format!("POST /control/access/set disallowed_clients {verb}{c}")).collect())
    }

    async fn edit_rule(&self, domain: &str, block: bool) -> Result<Vec<String>, EnforceError> {
        let rule = format!("||{}^$important", checked_domain(domain)?);
        let _guard = self.edit.lock().await;
        let status: FilteringStatus = self.call(Method::GET, "filtering/status", None).await?.json().await?;
        let mut rules = status.user_rules.unwrap_or_default();
        rules.retain(|r| *r != rule);
        if block {
            rules.push(rule.clone());
        }
        self.call(Method::POST, "filtering/set_rules", Some(json!({ "rules": rules }))).await?;
        Ok(vec![format!("POST /control/filtering/set_rules {}{rule}", if block { "+" } else { "-" })])
    }

    async fn edit(&self, order: &BlockOrder, block: bool) -> Result<Vec<String>, EnforceError> {
        match &order.kind {
            BlockKind::Sinkhole { domain } => self.edit_rule(domain, block).await,
            BlockKind::Quarantine | BlockKind::Internet => self.edit_clients(order, block).await,
        }
    }
}

#[async_trait]
impl Enforcer for AdGuardHome {
    fn name(&self) -> &'static str {
        "adguard-home"
    }
    fn supports(&self, _: &BlockKind) -> bool {
        true
    }
    async fn prepare(&self, _: &[BlockTarget]) -> Result<Vec<String>, EnforceError> {
        self.call(Method::GET, "status", None).await?;
        Ok(vec!["GET /control/status".to_owned()])
    }
    async fn apply(&self, order: &BlockOrder) -> Result<Vec<String>, EnforceError> {
        self.edit(order, true).await
    }
    async fn revert(&self, order: &BlockOrder) -> Result<Vec<String>, EnforceError> {
        self.edit(order, false).await
    }
}
