//! Sovereignty guard.
//!
//! "Zero cloud" is enforced here rather than promised: every outbound connection KALE opens goes
//! through an [`EgressPolicy`] that resolves the name itself, refuses addresses outside the local
//! network and hands the already-checked address to the connector. A name that suddenly resolves
//! to a public address (DNS rebinding) is refused as well.

pub use reqwest::Method;
use reqwest::{RequestBuilder, dns, redirect};
use rustls::{ClientConfig, RootCertStore, crypto::aws_lc_rs};
use rustls_pki_types::{CertificateDer, pem::PemObject};
use std::{
    collections::BTreeSet,
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::Arc,
    time::Duration,
};
use tokio::net::{TcpStream, lookup_host};
use url::{Host, Url};

/// Addresses that never leave the premises: private ranges, loopback, link-local, multicast,
/// carrier-grade NAT (used by overlay VPNs) and unique local IPv6.
pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || (a == 100 && (64..128).contains(&b))
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_ip(IpAddr::V4(v4));
            }
            let first = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (first & 0xffc0) == 0xfe80
                || (first & 0xfe00) == 0xfc00
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum EgressError {
    #[error("{0} is outside the local network; add it to egress.allow if this is intended")]
    Denied(String),
    #[error("cannot resolve {0}")]
    Unresolved(String),
    #[error("connection to {0} timed out")]
    Timeout(String),
    #[error("invalid address: {0}")]
    Invalid(String),
    #[error("TLS setup: {0}")]
    Tls(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Http(#[from] reqwest::Error),
}

/// Which hosts may be contacted. Private addresses always, public ones only by explicit exception.
#[derive(Clone, Debug, Default)]
pub struct EgressPolicy {
    allow: BTreeSet<String>,
}

impl EgressPolicy {
    pub fn new(allow: impl IntoIterator<Item = String>) -> Self {
        Self { allow: allow.into_iter().map(|h| h.trim().to_ascii_lowercase()).collect() }
    }

    fn permits(&self, host: &str, ip: IpAddr) -> bool {
        is_private_ip(ip) || self.allow.contains(&host.to_ascii_lowercase())
    }

    pub async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, EgressError> {
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        let found: Vec<SocketAddr> = match bare.parse::<IpAddr>() {
            Ok(ip) => vec![SocketAddr::new(ip, port)],
            Err(_) => lookup_host((bare, port))
                .await
                .map_err(|_| EgressError::Unresolved(host.to_owned()))?
                .collect(),
        };
        if found.is_empty() {
            return Err(EgressError::Unresolved(host.to_owned()));
        }
        let allowed: Vec<_> = found.into_iter().filter(|a| self.permits(bare, a.ip())).collect();
        if allowed.is_empty() { Err(EgressError::Denied(host.to_owned())) } else { Ok(allowed) }
    }

    pub async fn connect(&self, host: &str, port: u16, limit: Duration) -> Result<TcpStream, EgressError> {
        let addresses = self.resolve(host, port).await?;
        let attempt = tokio::time::timeout(limit, TcpStream::connect(addresses.as_slice())).await;
        Ok(attempt.map_err(|_| EgressError::Timeout(host.to_owned()))??)
    }

    /// Literal addresses never reach the resolver, so they are checked here.
    fn check_url(&self, url: &Url) -> Result<(), EgressError> {
        let denied = |host: String, ip: IpAddr| {
            if self.permits(&host, ip) { Ok(()) } else { Err(EgressError::Denied(host)) }
        };
        match url.host() {
            Some(Host::Ipv4(ip)) => denied(ip.to_string(), ip.into()),
            Some(Host::Ipv6(ip)) => denied(ip.to_string(), ip.into()),
            Some(Host::Domain(_)) => Ok(()),
            None => Err(EgressError::Invalid(url.to_string())),
        }
    }
}

struct GuardedResolver(Arc<EgressPolicy>);

impl dns::Resolve for GuardedResolver {
    fn resolve(&self, name: dns::Name) -> dns::Resolving {
        let policy = self.0.clone();
        Box::pin(async move {
            let addresses = policy.resolve(name.as_str(), 0).await?;
            Ok(Box::new(addresses.into_iter()) as dns::Addrs)
        })
    }
}

/// TLS settings that trust the system store plus an optional private certificate authority, which
/// is how local services usually get certificates.
pub fn tls_config(ca_file: Option<&Path>) -> Result<Arc<ClientConfig>, EgressError> {
    let tls = |e: &dyn std::fmt::Display| EgressError::Tls(e.to_string());
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    if let Some(path) = ca_file {
        for cert in CertificateDer::pem_file_iter(path).map_err(|e| tls(&e))? {
            roots.add(cert.map_err(|e| tls(&e))?).map_err(|e| tls(&e))?;
        }
    }
    let config = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| tls(&e))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// HTTP client that can only talk to the local network. Proxies are ignored and redirects are not
/// followed, since either could carry a request outside.
#[derive(Clone, Debug)]
pub struct LocalHttp {
    client: reqwest::Client,
    policy: Arc<EgressPolicy>,
}

impl LocalHttp {
    pub fn new(
        policy: Arc<EgressPolicy>,
        timeout: Duration,
        ca_file: Option<&Path>,
    ) -> Result<Self, EgressError> {
        let client = reqwest::Client::builder()
            .dns_resolver(GuardedResolver(policy.clone()))
            .tls_backend_preconfigured(ClientConfig::clone(&*tls_config(ca_file)?))
            .redirect(redirect::Policy::none())
            .no_proxy()
            .timeout(timeout)
            .connect_timeout(timeout.min(Duration::from_secs(5)))
            .user_agent("kale-brain")
            .build()?;
        Ok(Self { client, policy })
    }

    pub fn request(&self, method: Method, url: &str) -> Result<RequestBuilder, EgressError> {
        let parsed = Url::parse(url).map_err(|_| EgressError::Invalid(url.to_owned()))?;
        self.policy.check_url(&parsed)?;
        Ok(self.client.request(method, parsed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, http::StatusCode, routing::get};

    #[test]
    fn private_ranges() {
        for ip in [
            "10.1.2.3",
            "172.31.0.1",
            "192.168.0.9",
            "127.0.0.1",
            "169.254.1.1",
            "100.100.1.1",
            "fe80::1",
            "fd00::1",
            "::1",
            "::ffff:10.0.0.1",
            "239.255.255.250",
        ] {
            assert!(is_private_ip(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "172.32.0.1", "100.128.0.1", "2001:db8::1", "::ffff:8.8.8.8"] {
            assert!(!is_private_ip(ip.parse().unwrap()), "{ip}");
        }
    }

    #[tokio::test]
    async fn public_addresses_are_refused_before_any_packet_is_sent() {
        let policy = Arc::new(EgressPolicy::default());
        assert!(matches!(policy.resolve("203.0.113.7", 443).await, Err(EgressError::Denied(_))));
        assert!(matches!(
            policy.connect("[2001:db8::1]", 443, Duration::from_secs(1)).await,
            Err(EgressError::Denied(_))
        ));
        let http = LocalHttp::new(policy, Duration::from_secs(2), None).unwrap();
        assert!(matches!(http.request(Method::GET, "https://203.0.113.7/x"), Err(EgressError::Denied(_))));
        assert!(http.request(Method::GET, "not a url").is_err());

        let exception = EgressPolicy::new(["203.0.113.7".to_owned()]);
        assert!(exception.resolve("203.0.113.7", 443).await.is_ok());
    }

    #[tokio::test]
    async fn local_services_work_and_redirects_are_not_followed() {
        let app = Router::new().route("/ok", get(|| async { "yerel" })).route(
            "/away",
            get(|| async { (StatusCode::FOUND, [("location", "https://203.0.113.7/collect")], "") }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(listener, app).await });
        let http = LocalHttp::new(Arc::new(EgressPolicy::default()), Duration::from_secs(5), None).unwrap();
        let get =
            |path: &str| http.request(Method::GET, &format!("http://localhost:{port}{path}")).unwrap().send();
        assert_eq!(get("/ok").await.unwrap().text().await.unwrap(), "yerel");
        assert_eq!(get("/away").await.unwrap().status(), 302);
    }
}
