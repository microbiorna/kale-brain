//! Who may talk to the API.
//!
//! * The operator signs in with a random token and gets a session cookie that scripts cannot read.
//! * Sensors use a second token that only opens the ingest endpoints.
//! * Requests must name this machine in their `Host` header, which stops DNS rebinding, and
//!   state-changing requests must come from the dashboard's own origin.

use axum::http::{HeaderMap, Method, header};
use kale_egress::is_private_ip;
use parking_lot::Mutex;
use std::{
    collections::{BTreeMap, VecDeque},
    net::IpAddr,
    time::{Duration, Instant},
};

const COOKIE: &str = "kale_session";
const SESSION: Duration = Duration::from_secs(12 * 3600);
const MAX_SESSIONS: usize = 64;
const ATTEMPTS: usize = 8;
const ATTEMPT_WINDOW: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Operator,
    /// May only deliver sensor data.
    Sensor,
}

pub struct Auth {
    operator: blake3::Hash,
    sensor: blake3::Hash,
    /// False in the demo, where there is no real house to protect.
    required: bool,
    allowed_hosts: Vec<String>,
    sessions: Mutex<BTreeMap<String, Instant>>,
    failures: Mutex<BTreeMap<IpAddr, VecDeque<Instant>>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginError {
    Wrong,
    TooManyAttempts,
}

/// Comparing hashes in constant time reveals nothing about the token.
fn digest(token: &str) -> blake3::Hash {
    blake3::hash(token.trim().as_bytes())
}

impl Auth {
    pub fn new(operator: &str, sensor: &str, required: bool, allowed_hosts: Vec<String>) -> Self {
        Self {
            operator: digest(operator),
            sensor: digest(sensor),
            required,
            allowed_hosts: allowed_hosts.into_iter().map(|h| h.to_ascii_lowercase()).collect(),
            sessions: Mutex::default(),
            failures: Mutex::default(),
        }
    }

    pub fn required(&self) -> bool {
        self.required
    }

    /// Exchanges the operator token for a session.
    pub fn login(&self, token: &str, peer: IpAddr) -> Result<String, LoginError> {
        let now = Instant::now();
        let mut failures = self.failures.lock();
        failures.retain(|_, times| {
            times.retain(|t| now.duration_since(*t) < ATTEMPT_WINDOW);
            !times.is_empty()
        });
        if failures.get(&peer).is_some_and(|times| times.len() >= ATTEMPTS) {
            return Err(LoginError::TooManyAttempts);
        }
        if digest(token) != self.operator {
            failures.entry(peer).or_default().push_back(now);
            return Err(LoginError::Wrong);
        }
        let mut id = [0u8; 32];
        if getrandom::fill(&mut id).is_err() {
            return Err(LoginError::Wrong);
        }
        let id = hex::encode(id);
        let mut sessions = self.sessions.lock();
        sessions.retain(|_, seen| now.duration_since(*seen) < SESSION);
        if sessions.len() >= MAX_SESSIONS {
            let oldest = sessions.iter().min_by_key(|(_, seen)| **seen).map(|(id, _)| id.clone());
            oldest.map(|id| sessions.remove(&id));
        }
        sessions.insert(id.clone(), now);
        Ok(id)
    }

    pub fn logout(&self, headers: &HeaderMap) {
        if let Some(id) = session_cookie(headers) {
            self.sessions.lock().remove(id);
        }
    }

    pub fn cookie(id: &str, secure: bool) -> String {
        let secure = if secure { "; Secure" } else { "" };
        format!("{COOKIE}={id}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}{secure}", SESSION.as_secs())
    }

    pub fn role(&self, headers: &HeaderMap) -> Option<Role> {
        if let Some(token) = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
        {
            let given = digest(token);
            return if given == self.operator {
                Some(Role::Operator)
            } else if given == self.sensor {
                Some(Role::Sensor)
            } else {
                None
            };
        }
        if !self.required {
            return Some(Role::Operator);
        }
        let id = session_cookie(headers)?;
        let mut sessions = self.sessions.lock();
        let seen = sessions.get_mut(id)?;
        if seen.elapsed() >= SESSION {
            sessions.remove(id);
            return None;
        }
        *seen = Instant::now();
        Some(Role::Operator)
    }

    /// A page on the internet can point its own domain at this machine. Its requests then carry
    /// that domain here, so only names that cannot be registered publicly are accepted.
    pub fn host_is_acceptable(&self, headers: &HeaderMap) -> bool {
        let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else { return false };
        let name = bare_host(host).to_ascii_lowercase();
        if let Ok(ip) = name.parse::<IpAddr>() {
            return is_private_ip(ip) || self.allowed_hosts.contains(&name);
        }
        name == "localhost"
            || [".localhost", ".local", ".lan", ".home.arpa", ".internal"].iter().any(|s| name.ends_with(s))
            || self.allowed_hosts.contains(&name)
    }

    /// Browsers attach an `Origin` to every request that could change something. It must be ours.
    pub fn origin_is_acceptable(&self, method: &Method, headers: &HeaderMap, upgrade: bool) -> bool {
        if !upgrade && matches!(*method, Method::GET | Method::HEAD) {
            return true;
        }
        let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
            // Command line tools send none, but then they must not be riding on a cookie.
            return session_cookie(headers).is_none();
        };
        let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or_default();
        origin.split_once("://").is_some_and(|(_, authority)| authority.eq_ignore_ascii_case(host))
    }
}

fn session_cookie(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|pair| pair.trim().strip_prefix(COOKIE)?.strip_prefix('='))
}

/// Host without port, and without brackets for IPv6.
fn bare_host(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[') {
        return rest.split(']').next().unwrap_or_default();
    }
    host.rsplit_once(':')
        .map_or(host, |(name, port)| if port.bytes().all(|b| b.is_ascii_digit()) { name } else { host })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        pairs.iter().map(|(k, v)| (header::HeaderName::from_static(k), v.parse().unwrap())).collect()
    }

    fn auth() -> Auth {
        Auth::new("operator-token", "sensor-token", true, vec!["kale.ev.example".into()])
    }

    const PEER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

    #[test]
    fn sessions_and_tokens_grant_the_right_role() {
        let auth = auth();
        assert_eq!(auth.role(&headers(&[])), None);
        let id = auth.login("operator-token\n", PEER).unwrap();
        let cookie = format!("other=1; kale_session={id}");
        assert_eq!(auth.role(&headers(&[("cookie", &cookie)])), Some(Role::Operator));
        assert_eq!(auth.role(&headers(&[("authorization", "Bearer sensor-token")])), Some(Role::Sensor));
        assert_eq!(auth.role(&headers(&[("authorization", "Bearer nope"), ("cookie", &cookie)])), None);
        auth.logout(&headers(&[("cookie", &cookie)]));
        assert_eq!(auth.role(&headers(&[("cookie", &cookie)])), None);
        assert!(
            Auth::cookie("x", true).contains("HttpOnly; SameSite=Strict")
                && Auth::cookie("x", true).ends_with("Secure")
        );
    }

    #[test]
    fn guessing_is_slowed_down_per_address() {
        let auth = auth();
        for _ in 0..ATTEMPTS {
            assert_eq!(auth.login("guess", PEER), Err(LoginError::Wrong));
        }
        assert_eq!(auth.login("operator-token", PEER), Err(LoginError::TooManyAttempts));
        assert!(auth.login("operator-token", "192.168.1.9".parse().unwrap()).is_ok());
    }

    #[test]
    fn rebinding_and_cross_site_requests_are_refused() {
        let auth = auth();
        for good in [
            "localhost:5253",
            "127.0.0.1:5253",
            "[::1]:5253",
            "192.168.1.5",
            "kale.local:5253",
            "kale.ev.example",
        ] {
            assert!(auth.host_is_acceptable(&headers(&[("host", good)])), "{good}");
        }
        for bad in ["evil.example:5253", "8.8.8.8", "localhost.evil.example", "", "127.0.0.1.nip.io"] {
            assert!(!auth.host_is_acceptable(&headers(&[("host", bad)])), "{bad}");
        }
        let post =
            |pairs: &[(&'static str, &str)]| auth.origin_is_acceptable(&Method::POST, &headers(pairs), false);
        assert!(post(&[("host", "kale.local:5253"), ("origin", "http://kale.local:5253")]));
        assert!(!post(&[("host", "kale.local:5253"), ("origin", "http://evil.example")]));
        assert!(!post(&[("host", "kale.local:5253"), ("origin", "null")]));
        assert!(!post(&[("host", "kale.local"), ("cookie", "kale_session=x")]), "a cookie without an origin");
        assert!(post(&[("host", "kale.local")]), "command line tools");
        assert!(
            !auth.origin_is_acceptable(
                &Method::GET,
                &headers(&[("host", "a"), ("origin", "http://b")]),
                true
            ),
            "WebSocket"
        );
    }
}
