//! ONVIF: finds cameras on the local network and asks them for their stream address.

use base64::{Engine as _, prelude::BASE64_STANDARD};
use kale_core::{
    Timestamp,
    time::{Clock, utc_format},
};
use kale_egress::{EgressError, LocalHttp};
use reqwest::Method;
use roxmltree::{Document, Node};
use serde::Serialize;
use sha1::{Digest, Sha1};
use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    time::{Instant, timeout_at},
};

const DISCOVERY: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(239, 255, 255, 250)), 3702);

#[derive(Debug, thiserror::Error)]
pub enum OnvifError {
    #[error(transparent)]
    Egress(#[from] EgressError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("camera answered {status}: {reason}")]
    Fault { status: u16, reason: String },
    #[error("camera answer lacks {0}")]
    Missing(&'static str),
    #[error("camera answer is not XML: {0}")]
    Xml(#[from] roxmltree::Error),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DiscoveredCamera {
    pub address: String,
    /// Service addresses advertised by the camera.
    pub services: Vec<String>,
    pub name: Option<String>,
    pub hardware: Option<String>,
}

/// Sends a WS-Discovery probe and collects answers until the time is up.
pub async fn discover(wait: Duration) -> Result<Vec<DiscoveredCamera>, OnvifError> {
    discover_at(DISCOVERY, wait).await
}

/// Same as [`discover`] against a specific address.
pub async fn discover_at(target: SocketAddr, wait: Duration) -> Result<Vec<DiscoveredCamera>, OnvifError> {
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).map_err(|e| std::io::Error::other(e.to_string()))?;
    let h = hex::encode(id);
    let uuid = format!("{}-{}-4{}-8{}-{}", &h[..8], &h[8..12], &h[13..16], &h[17..20], &h[20..]);
    let probe = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:dn="http://www.onvif.org/ver10/network/wsdl"><e:Header><w:MessageID>uuid:{uuid}</w:MessageID><w:To e:mustUnderstand="true">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To><w:Action e:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action></e:Header><e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></e:Body></e:Envelope>"#
    );
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
    socket.send_to(probe.as_bytes(), target).await?;
    let deadline = Instant::now() + wait;
    let mut found = BTreeMap::new();
    let mut buffer = vec![0u8; 16_384];
    while let Ok(received) = timeout_at(deadline, socket.recv_from(&mut buffer)).await {
        let (len, from) = received?;
        let text = String::from_utf8_lossy(&buffer[..len]);
        if let Ok(doc) = Document::parse(&text)
            && let Some(camera) = read_match(&doc, from)
        {
            found.insert(camera.address.clone(), camera);
        }
    }
    Ok(found.into_values().collect())
}

fn read_match(doc: &Document<'_>, from: SocketAddr) -> Option<DiscoveredCamera> {
    let services: Vec<String> =
        text_of(doc.root(), "XAddrs")?.split_whitespace().map(str::to_owned).collect();
    let scopes = text_of(doc.root(), "Scopes").unwrap_or_default();
    let scope = |kind: &str| {
        let prefix = format!("onvif://www.onvif.org/{kind}/");
        scopes.split_whitespace().find_map(|s| s.strip_prefix(&prefix)).map(|v| v.replace("%20", " "))
    };
    Some(DiscoveredCamera {
        address: from.ip().to_string(),
        services,
        name: scope("name"),
        hardware: scope("hardware"),
    })
}

fn text_of(node: Node<'_, '_>, name: &str) -> Option<String> {
    node.descendants()
        .find(|n| n.is_element() && n.tag_name().name() == name)
        .and_then(|n| n.text())
        .map(|t| t.trim().to_owned())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Profile {
    pub token: String,
    pub name: String,
    pub width: u32,
    pub height: u32,
    pub encoding: String,
}

pub struct OnvifClient {
    http: LocalHttp,
    device_url: String,
    username: String,
    password: String,
    clock: Arc<dyn Clock>,
}

impl OnvifClient {
    /// `device_url` is usually `http://<camera>/onvif/device_service`.
    pub fn new(
        http: LocalHttp,
        device_url: &str,
        username: &str,
        password: &str,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            http,
            device_url: device_url.into(),
            username: username.into(),
            password: password.into(),
            clock,
        }
    }

    async fn call(&self, url: &str, body: &str, offset_ms: Option<i64>) -> Result<String, OnvifError> {
        let security = match offset_ms {
            Some(offset) => self.security(self.clock.now().plus_millis(offset))?,
            None => String::new(),
        };
        let envelope = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:tds="http://www.onvif.org/ver10/device/wsdl" xmlns:trt="http://www.onvif.org/ver10/media/wsdl" xmlns:tt="http://www.onvif.org/ver10/schema"><s:Header>{security}</s:Header><s:Body>{body}</s:Body></s:Envelope>"#
        );
        let response = self
            .http
            .request(Method::POST, url)?
            .header("content-type", "application/soap+xml; charset=utf-8")
            .body(envelope)
            .send()
            .await
            .map_err(EgressError::from)?;
        let status = response.status().as_u16();
        let text = response.text().await.map_err(EgressError::from)?;
        if (200..300).contains(&status) {
            return Ok(text);
        }
        let reason = Document::parse(&text).ok().and_then(|d| text_of(d.root(), "Text")).unwrap_or_default();
        Err(OnvifError::Fault { status, reason })
    }

    /// WS-Security username token: the password itself never travels.
    fn security(&self, now: Timestamp) -> Result<String, OnvifError> {
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(|e| std::io::Error::other(e.to_string()))?;
        let created = utc_format(now, "%Y-%m-%dT%H:%M:%S.%3fZ");
        let digest = password_digest(&nonce, &created, &self.password);
        Ok(format!(
            r#"<Security s:mustUnderstand="1" xmlns="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"><UsernameToken><Username>{}</Username><Password Type="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest">{digest}</Password><Nonce EncodingType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary">{}</Nonce><Created xmlns="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">{created}</Created></UsernameToken></Security>"#,
            escape(&self.username),
            BASE64_STANDARD.encode(nonce)
        ))
    }

    /// Cameras reject tokens from the future, and their clocks are often wrong. Ask first.
    async fn clock_offset(&self) -> Result<i64, OnvifError> {
        let answer = self.call(&self.device_url, "<tds:GetSystemDateAndTime/>", None).await?;
        let doc = Document::parse(&answer)?;
        let Some(utc) = doc.descendants().find(|n| n.tag_name().name() == "UTCDateTime") else {
            return Ok(0);
        };
        let field = |name: &'static str| {
            text_of(utc, name).and_then(|t| t.parse::<i64>().ok()).ok_or(OnvifError::Missing(name))
        };
        let (y, m, d) = (field("Year")?, field("Month")?, field("Day")?);
        // Days since the epoch, proleptic Gregorian calendar.
        let (yy, mm) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
        let days =
            365 * yy + yy.div_euclid(4) - yy.div_euclid(100) + yy.div_euclid(400) + (mm * 306 + 5) / 10 + d
                - 1
                - 719_468;
        let camera = ((days * 24 + field("Hour")?) * 60 + field("Minute")?) * 60 + field("Second")?;
        Ok(camera * 1000 - self.clock.now().0)
    }

    pub async fn profiles(&self) -> Result<Vec<Profile>, OnvifError> {
        let offset = self.clock_offset().await?;
        let media = self.media_url(offset).await?;
        let answer = self.call(&media, "<trt:GetProfiles/>", Some(offset)).await?;
        let doc = Document::parse(&answer)?;
        Ok(doc
            .descendants()
            .filter(|n| n.tag_name().name() == "Profiles")
            .filter_map(|p| {
                let encoder = p.descendants().find(|n| n.tag_name().name() == "VideoEncoderConfiguration")?;
                let number = |name| text_of(encoder, name).and_then(|t| t.parse().ok()).unwrap_or(0);
                Some(Profile {
                    token: p.attribute("token")?.to_owned(),
                    name: text_of(p, "Name").unwrap_or_default(),
                    width: number("Width"),
                    height: number("Height"),
                    encoding: text_of(encoder, "Encoding").unwrap_or_default(),
                })
            })
            .collect())
    }

    async fn media_url(&self, offset: i64) -> Result<String, OnvifError> {
        let body = "<tds:GetCapabilities><tds:Category>Media</tds:Category></tds:GetCapabilities>";
        let answer = self.call(&self.device_url, body, Some(offset)).await?;
        let doc = Document::parse(&answer)?;
        let media =
            doc.descendants().find(|n| n.tag_name().name() == "Media").ok_or(OnvifError::Missing("Media"))?;
        text_of(media, "XAddr").ok_or(OnvifError::Missing("XAddr"))
    }

    pub async fn stream_uri(&self, profile: &str) -> Result<String, OnvifError> {
        let offset = self.clock_offset().await?;
        let media = self.media_url(offset).await?;
        let body = format!(
            "<trt:GetStreamUri><trt:StreamSetup><tt:Stream>RTP-Unicast</tt:Stream><tt:Transport><tt:Protocol>RTSP</tt:Protocol></tt:Transport></trt:StreamSetup><trt:ProfileToken>{}</trt:ProfileToken></trt:GetStreamUri>",
            escape(profile)
        );
        let answer = self.call(&media, &body, Some(offset)).await?;
        text_of(Document::parse(&answer)?.root(), "Uri").ok_or(OnvifError::Missing("Uri"))
    }

    /// The smallest H.264 profile that is still wide enough for analysis.
    pub async fn best_stream(&self) -> Result<String, OnvifError> {
        let mut profiles = self.profiles().await?;
        profiles
            .retain(|p| p.encoding.eq_ignore_ascii_case("h264") || p.encoding.eq_ignore_ascii_case("jpeg"));
        profiles.sort_by_key(|p| (p.width < 320, p.width * p.height));
        let best = profiles.first().ok_or(OnvifError::Missing("H.264 profile"))?;
        self.stream_uri(&best.token).await
    }
}

pub fn password_digest(nonce: &[u8], created: &str, password: &str) -> String {
    let mut sha = Sha1::new();
    sha.update(nonce);
    sha.update(created.as_bytes());
    sha.update(password.as_bytes());
    BASE64_STANDARD.encode(sha.finalize())
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_matches_the_onvif_programmers_guide() {
        // Example values from the ONVIF Application Programmer's Guide, section 6.1.1.3.
        let nonce = BASE64_STANDARD.decode("LKqI6G/AikKCQrN0zqZFlg==").unwrap();
        assert_eq!(
            password_digest(&nonce, "2010-09-16T07:50:45Z", "userpassword"),
            "tuOSpGlFlIXsozq4HFNeeGeFLEI="
        );
    }
}
