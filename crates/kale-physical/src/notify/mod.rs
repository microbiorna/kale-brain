//! Local notification bridges. Every channel lives on the household's own network.

use crate::ha::{HaError, HaRest};
use async_trait::async_trait;
use hmac::{Hmac, KeyInit, Mac};
use kale_core::{IncidentId, LocalizedText, Severity, Timestamp, text::Lang};
use kale_egress::{EgressError, LocalHttp};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::Sha256;
use std::{sync::Arc, time::Duration};
use url::form_urlencoded::byte_serialize;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Notification {
    /// Makes delivery idempotent: resending the same id must not produce a second message.
    pub id: String,
    pub at: Timestamp,
    pub severity: Severity,
    pub title: LocalizedText,
    pub body: LocalizedText,
    pub incident: Option<IncidentId>,
}

#[derive(Debug, thiserror::Error)]
pub enum NotifyError {
    #[error(transparent)]
    Egress(#[from] EgressError),
    #[error(transparent)]
    HomeAssistant(#[from] HaError),
    #[error("answered {0}")]
    Status(u16),
}

impl From<reqwest::Error> for NotifyError {
    fn from(e: reqwest::Error) -> Self {
        Self::Egress(e.into())
    }
}

impl NotifyError {
    /// Refused addresses and wrong credentials do not get better by trying again.
    fn is_permanent(&self) -> bool {
        match self {
            Self::Egress(e) => matches!(e, EgressError::Denied(_) | EgressError::Invalid(_)),
            Self::HomeAssistant(e) => matches!(e, HaError::Unauthorised | HaError::Status(400..=499)),
            Self::Status(status) => (400..500).contains(status) && *status != 429,
        }
    }
}

#[async_trait]
pub trait Channel: Send + Sync {
    fn name(&self) -> &str;
    async fn send(&self, n: &Notification) -> Result<(), NotifyError>;
}

/// `notify.<service>` in Home Assistant, for example `mobile_app_phone`.
pub struct HomeAssistantChannel {
    pub rest: HaRest,
    pub service: String,
    pub lang: Lang,
}

#[async_trait]
impl Channel for HomeAssistantChannel {
    fn name(&self) -> &str {
        "home-assistant"
    }
    async fn send(&self, n: &Notification) -> Result<(), NotifyError> {
        let critical = n.severity == Severity::Critical;
        // The tag replaces an earlier notification for the same incident instead of stacking.
        let mut data = json!({ "tag": n.incident.as_ref().map_or(n.id.as_str(), |i| i.as_str()) });
        if critical {
            data["push"] = json!({ "sound": { "name": "default", "critical": 1, "volume": 1.0 } });
            data["priority"] = json!("high");
            data["ttl"] = json!(0);
        }
        let body = json!({ "title": n.title.get(self.lang), "message": n.body.get(self.lang), "data": data });
        Ok(self.rest.call_service("notify", &self.service, &body).await?)
    }
}

/// Posts into a room on a self-hosted Matrix homeserver.
pub struct MatrixChannel {
    pub http: LocalHttp,
    pub homeserver: String,
    pub room: String,
    pub token: String,
    pub lang: Lang,
}

#[async_trait]
impl Channel for MatrixChannel {
    fn name(&self) -> &str {
        "matrix"
    }
    async fn send(&self, n: &Notification) -> Result<(), NotifyError> {
        let encode = |s: &str| byte_serialize(s.as_bytes()).collect::<String>().replace('+', "%20");
        let url = format!(
            "{}/_matrix/client/v3/rooms/{}/send/m.room.message/{}",
            self.homeserver.trim_end_matches('/'),
            encode(&self.room),
            encode(&n.id)
        );
        let (title, body) = (n.title.get(self.lang), n.body.get(self.lang));
        let html = format!("<strong>{}</strong><br>{}", escape(title), escape(body).replace('\n', "<br>"));
        let content = json!({
            "msgtype": if n.severity >= Severity::High { "m.text" } else { "m.notice" },
            "body": format!("{title}\n{body}"),
            "format": "org.matrix.custom.html",
            "formatted_body": html,
        });
        let response =
            self.http.request(Method::PUT, &url)?.bearer_auth(&self.token).json(&content).send().await?;
        check(response.status().as_u16())
    }
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// Generic webhook. The body is signed so the receiver can reject forgeries and replays.
pub struct WebhookChannel {
    pub http: LocalHttp,
    pub url: String,
    pub secret: Option<String>,
}

/// `sha256=<hex>` over `<timestamp>.<body>`.
pub fn webhook_signature(secret: &str, timestamp: i64, body: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC accepts keys of any length");
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

#[async_trait]
impl Channel for WebhookChannel {
    fn name(&self) -> &str {
        "webhook"
    }
    async fn send(&self, n: &Notification) -> Result<(), NotifyError> {
        let body = serde_json::to_vec(n).unwrap_or_default();
        let mut request = self
            .http
            .request(Method::POST, &self.url)?
            .header("content-type", "application/json")
            .header("x-kale-timestamp", n.at.0.to_string())
            .header("idempotency-key", &n.id);
        if let Some(secret) = &self.secret {
            request = request.header("x-kale-signature", webhook_signature(secret, n.at.0, &body));
        }
        check(request.body(body).send().await?.status().as_u16())
    }
}

fn check(status: u16) -> Result<(), NotifyError> {
    if (200..300).contains(&status) { Ok(()) } else { Err(NotifyError::Status(status)) }
}

/// Delivers to every channel, retrying each one independently.
#[derive(Clone, Default)]
pub struct NotificationHub {
    channels: Vec<Arc<dyn Channel>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Delivery {
    pub channel: String,
    pub attempts: u32,
    pub error: Option<String>,
}

impl NotificationHub {
    pub fn new(channels: Vec<Arc<dyn Channel>>) -> Self {
        Self { channels }
    }

    pub fn is_empty(&self) -> bool {
        self.channels.is_empty()
    }

    pub async fn deliver(&self, n: &Notification) -> Vec<Delivery> {
        let sends = self.channels.iter().map(|channel| async move {
            let mut delay = Duration::from_millis(400);
            let mut attempts = 0;
            loop {
                attempts += 1;
                match channel.send(n).await {
                    Ok(()) => return Delivery { channel: channel.name().into(), attempts, error: None },
                    Err(e) if attempts >= 4 || e.is_permanent() => {
                        tracing::warn!(channel = channel.name(), error = %e, "notification not delivered");
                        return Delivery {
                            channel: channel.name().into(),
                            attempts,
                            error: Some(e.to_string()),
                        };
                    }
                    Err(_) => {
                        tokio::time::sleep(delay).await;
                        delay *= 3;
                    }
                }
            }
        });
        futures_util::future::join_all(sends).await
    }
}
