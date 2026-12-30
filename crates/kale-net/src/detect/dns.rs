//! DNS anomaly detection: generated domains, tunnelling and blocklists.

use super::Cooldown;
use crate::{
    dns::{TYPE_NULL, TYPE_TXT},
    net::registrable_domain,
    packet::entropy,
};
use kale_core::{DeviceId, EventKind, Timestamp, event::DnsThreat, incident::probability};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    sync::LazyLock,
    time::Duration,
};

const RANDOM_WINDOW: Duration = Duration::from_secs(600);
/// Malware that generates domains tries many of them; one odd name proves nothing.
const RANDOM_DOMAINS: usize = 3;
/// After this time a question counts as unanswered.
const ANSWER_TIME: Duration = Duration::from_secs(2);
/// A resolver in the house repeats a question outside within this time.
const RELAY_TIME: Duration = Duration::from_secs(60);
/// Names that never leave the house. Nobody can register a controller there.
const PRIVATE_ZONES: [&str; 8] =
    ["arpa", "local", "localhost", "localdomain", "lan", "home", "internal", "intranet"];
const TUNNEL_WINDOW: Duration = Duration::from_secs(120);
const TUNNEL_UNIQUE: usize = 20;

/// A name that looks generated.
struct Odd {
    at: Timestamp,
    domain: String,
    score: f64,
    /// A server said that there is no such name.
    missing: bool,
}

#[derive(Default)]
struct ClientState {
    random: VecDeque<Odd>,
    tunnels: BTreeMap<String, Tunnel>,
}

struct Tunnel {
    since: Timestamp,
    unique: BTreeSet<String>,
    unusual_types: usize,
}

pub struct DnsGuard {
    blocklist: HashSet<String>,
    clients: HashMap<DeviceId, ClientState>,
    /// Who last asked a resolver in the house for a domain.
    asked: HashMap<String, (Timestamp, DeviceId)>,
    /// Domains that look generated and turned out to exist.
    real: HashSet<String>,
    cooldown: Cooldown<(DeviceId, DnsThreat, String)>,
}

impl DnsGuard {
    pub fn new(blocklist: impl IntoIterator<Item = String>) -> Self {
        Self {
            blocklist: blocklist
                .into_iter()
                .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
                .filter(|d| !d.is_empty())
                .collect(),
            clients: HashMap::new(),
            asked: HashMap::new(),
            real: HashSet::new(),
            cooldown: Cooldown::new(Duration::from_secs(300)),
        }
    }

    pub fn is_blocklisted(&self, name: &str) -> bool {
        let mut rest = name;
        loop {
            if self.blocklist.contains(rest) {
                return true;
            }
            match rest.split_once('.') {
                Some((_, parent)) => rest = parent,
                None => return false,
            }
        }
    }

    /// A device asked a resolver in the house, for example AdGuard Home or Unbound.
    pub fn asked_inside(&mut self, ts: Timestamp, device: &DeviceId, name: &str) {
        if self.asked.len() >= 4096 {
            self.asked.retain(|_, (at, _)| ts.since(*at) <= RELAY_TIME);
        }
        self.asked.insert(registrable_domain(name), (ts, device.clone()));
    }

    /// Whether `device` only passes on what another one asked. The blame is with the one who asked.
    pub fn is_relayed(&self, ts: Timestamp, device: &DeviceId, name: &str) -> bool {
        self.asked
            .get(&registrable_domain(name))
            .is_some_and(|(at, client)| client != device && ts.since(*at) <= RELAY_TIME)
    }

    /// An answer arrived. A name that exists was not generated, however odd it looks: load
    /// balancers and storage buckets are named by machines too.
    pub fn answered(&mut self, name: &str, exists: bool) {
        if self.clients.values().all(|c| c.random.is_empty()) {
            return;
        }
        let domain = registrable_domain(name);
        let mut odd =
            self.clients.values_mut().flat_map(|c| &mut c.random).filter(|odd| odd.domain == domain);
        if !exists {
            odd.for_each(|odd| odd.missing = true);
        } else if odd.next().is_some() {
            for client in self.clients.values_mut() {
                client.random.retain(|odd| odd.domain != domain);
            }
            if self.real.len() >= 4096 {
                self.real.clear();
            }
            self.real.insert(domain);
        }
    }

    pub fn query(&mut self, ts: Timestamp, device: &DeviceId, name: &str, qtype: u16) -> Option<EventKind> {
        // A name without a dot is a machine on this network, or a browser testing its resolver.
        let (_, zone) = name.rsplit_once('.')?;
        if PRIVATE_ZONES.contains(&zone) {
            return None;
        }
        let domain = registrable_domain(name);
        if self.is_blocklisted(name) {
            return self.report(ts, device, DnsThreat::Blocklisted, &domain, name, 1.0);
        }
        let state = self.clients.entry(device.clone()).or_default();
        if let Some(score) = state.tunnel(ts, &domain, name, qtype) {
            return self.report(ts, device, DnsThreat::Tunneling, &domain, name, score);
        }
        let score = dga_score(&domain);
        if score < 0.95 || self.real.contains(&domain) {
            return None;
        }
        while state.random.front().is_some_and(|odd| ts.since(odd.at) > RANDOM_WINDOW)
            || state.random.len() > 64
        {
            state.random.pop_front();
        }
        // The earlier ones had their chance to turn out to be real.
        let nowhere = |odd: &&Odd| odd.domain != domain && (odd.missing || ts.since(odd.at) >= ANSWER_TIME);
        let earlier: Vec<f64> = state.random.iter().filter(nowhere).map(|odd| odd.score).collect();
        if !state.random.iter().any(|odd| odd.domain == domain) {
            state.random.push_back(Odd { at: ts, domain: domain.clone(), score, missing: false });
        }
        if earlier.len() + 1 < RANDOM_DOMAINS {
            return None;
        }
        let mean = (earlier.iter().sum::<f64>() + score) / (earlier.len() + 1) as f64;
        self.report(ts, device, DnsThreat::Dga, &domain, name, mean)
    }

    fn report(
        &mut self,
        ts: Timestamp,
        device: &DeviceId,
        threat: DnsThreat,
        domain: &str,
        name: &str,
        score: f64,
    ) -> Option<EventKind> {
        // A generator uses a new domain every time; that is still one finding.
        let key = if threat == DnsThreat::Dga { String::new() } else { domain.to_owned() };
        self.cooldown.ready((device.clone(), threat, key), ts).then(|| EventKind::DnsAnomaly {
            qname: name.to_owned(),
            domain: domain.to_owned(),
            threat,
            score,
        })
    }
}

impl ClientState {
    /// Tunnels move data in the host name itself: many unique, long, dense labels under one domain.
    fn tunnel(&mut self, ts: Timestamp, domain: &str, name: &str, qtype: u16) -> Option<f64> {
        let sub = name.strip_suffix(domain)?.trim_end_matches('.');
        if sub.len() < 16 {
            return None;
        }
        if self.tunnels.len() > 256 {
            self.tunnels.retain(|_, t| ts.since(t.since) <= TUNNEL_WINDOW);
        }
        let fresh = || Tunnel { since: ts, unique: BTreeSet::new(), unusual_types: 0 };
        let tunnel = self.tunnels.entry(domain.to_owned()).or_insert_with(fresh);
        if ts.since(tunnel.since) > TUNNEL_WINDOW {
            *tunnel = fresh();
        }
        if tunnel.unique.len() < 512 {
            tunnel.unique.insert(sub.to_owned());
        }
        tunnel.unusual_types += usize::from(matches!(qtype, TYPE_TXT | TYPE_NULL));
        let n = tunnel.unique.len();
        if n < TUNNEL_UNIQUE {
            return None;
        }
        let mean_len = tunnel.unique.iter().map(String::len).sum::<usize>() as f64 / n as f64;
        let density = tunnel.unique.iter().map(|s| entropy(s.as_bytes())).sum::<f64>() / n as f64;
        let unusual = tunnel.unusual_types * 2 >= n;
        (mean_len >= 28.0 && density >= 3.4).then(|| {
            (0.6 + (mean_len - 28.0) / 100.0 + (density - 3.4) * 0.2 + if unusual { 0.2 } else { 0.0 })
                .min(1.0)
        })
    }
}

const ALPHABET: usize = 37;

/// log2 transition probabilities of names people choose, times 100.
static BIGRAMS: LazyLock<Vec<Vec<f64>>> = LazyLock::new(|| {
    include_str!("../../data/bigrams.txt")
        .lines()
        .map(|line| line.split(' ').filter_map(|v| v.parse::<f64>().ok()).map(|v| v / 100.0).collect())
        .collect()
});

fn symbol(c: u8) -> usize {
    match c {
        b'a'..=b'z' => usize::from(c - b'a'),
        b'0'..=b'9' => usize::from(c - b'0') + 26,
        _ => 36,
    }
}

/// Probability that the registered part of a domain was drawn at random rather than chosen by a
/// person. Compares a bigram model of real names with a uniform generator over the same symbols.
pub fn dga_score(domain: &str) -> f64 {
    let label = domain.split('.').next().unwrap_or_default().as_bytes();
    // Short names carry too little information; punycode is an encoding, not a choice of letters.
    if label.len() < 8 || label.starts_with(b"xn--") {
        return 0.0;
    }
    let lookup = |a: usize, b: usize| BIGRAMS.get(a).and_then(|row| row.get(b)).copied().unwrap_or(-10.0);
    let mut human = 0.0;
    let mut previous = ALPHABET;
    for c in label {
        let current = symbol(*c);
        human += lookup(previous, current);
        previous = current;
    }
    human += lookup(previous, ALPHABET);
    let letters_only = label.iter().all(u8::is_ascii_lowercase);
    let symbols: f64 = if letters_only { 26.0 } else { 36.0 };
    let random = -(label.len() as f64) * symbols.log2() - 12f64.log2();
    let evidence_db = (random - human) * 10.0 * std::f64::consts::LOG10_2;
    // One registered domain in roughly 300 looks generated on a home network.
    probability(evidence_db - 25.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{RngExt, SeedableRng};
    use rand_chacha::ChaCha8Rng;

    const T: Timestamp = Timestamp(1_798_416_000_000);

    /// Real registered names, chosen for being awkward: abbreviations, digits, foreign words.
    const REAL: &str = "nvidia.com xfinity.com gstatic.com ytimg.com fbcdn.net mzstatic.com akamaiedge.net \
        tplinkcloud.com hikvision.com ezvizlife.com tuyaeu.com nflxvideo.net aaplimg.com msftconnecttest.com \
        cdninstagram.com cloudfront.net amazonaws.com windowsupdate.com scorecardresearch.com quantserve.com \
        doubleclick.net googlesyndication.com homeconnect.com myqnapcloud.com quickconnect.to zigbee2mqtt.io \
        home-assistant.io raspberrypi.com letsencrypt.org digicert.com stackoverflow.com wikipedia.org \
        hepsiburada.com sahibinden.com yemeksepeti.com turktelekom.com.tr donanimhaber.com eksisozluk.com \
        trendyol.com garantibbva.com.tr yapikredi.com.tr meteoroloji.gov.tr samsungcloudsolution.com \
        lgtvsdp.com sonyentertainmentnetwork.com playstation.net steamcontent.com epicgames.com \
        roborock.com ecovacs.com irobotapi.com shellycloud.com espressif.com synology.com backblazeb2.com \
        wasabisys.com dropboxusercontent.com githubusercontent.com jsdelivr.net unpkg.com kaspersky.com \
        bitdefender.net malwarebytes.com virustotal.com volkswagen.de lufthansa.com deutschebahn.com \
        allegro.pl rzeczpospolita.pl vkontakte.ru sberbank.ru odnoklassniki.ru rakuten.co.jp";

    /// Harder still: ad networks, CDNs and abbreviations that look like line noise.
    const AWKWARD: &str = "xhamster.com zhihu.com bilibili.com hdslb.com bdstatic.com sogoucdn.com ykimg.com \
        xiaohongshu.com kwaicdn.com qiniucdn.com hwcdn.net stackpathdns.com llnwd.net footprintdns.com \
        trafficmanager.net 1drv.ms sfx.ms wns.windows.com nccgroup.trust hz-inova.com ksyuncdn.com \
        wshifen.com jomodns.com dnsv1.com qpic.cn gvt1.com gvt2.com ggpht.com 1e100.net 2mdn.net \
        tkqlhce.com dpbolvw.net kqzyfj.com jdoqocy.com anrdoezrs.net bkrtx.com krxd.net rlcdn.com \
        mxpnl.com vungle.com w55c.net adsymptotic.com bttrack.com zqtk.net crwdcntrl.net fwmrm.net \
        tvpixel.com lgsmartad.com smartclip.net hbbtv.zdf.de bbci.co.uk nvidiagrid.net pstmn.io \
        zdassets.com mktoresp.com hscollectedforms.net pusherapp.com";

    #[test]
    fn real_names_are_not_mistaken_for_generated_ones() {
        let worst: Vec<_> =
            REAL.split_whitespace().map(|d| (dga_score(d), d)).filter(|(s, _)| *s >= 0.5).collect();
        assert!(worst.is_empty(), "{worst:?}");
        // One affiliate network really does use a random string as its name. Reporting needs three
        // such names within ten minutes, so that alone stays silent.
        let flagged: Vec<_> = AWKWARD.split_whitespace().filter(|d| dga_score(d) >= 0.95).collect();
        assert_eq!(flagged, ["anrdoezrs.net"]);
    }

    /// What matters is whether an infected host is caught while it searches for its controller,
    /// not whether each single name is. Generators try dozens of names; twelve must be enough.
    #[test]
    fn hosts_running_a_domain_generator_are_caught() {
        let mut rng = ChaCha8Rng::seed_from_u64(1);
        for len in [9usize, 10, 12, 16, 24] {
            let caught = (0..400)
                .filter(|_| {
                    let mut guard = DnsGuard::new([]);
                    (0..12).any(|i| {
                        let label: String =
                            (0..len).map(|_| char::from(rng.random_range(b'a'..=b'z'))).collect();
                        guard.query(T.plus_secs(i * 5), &"plug".into(), &format!("{label}.com"), 1).is_some()
                    })
                })
                .count();
            assert!(caught >= 396, "length {len}: caught {caught} of 400");
        }
    }

    #[test]
    fn one_odd_domain_is_ignored_a_series_is_reported_once() {
        let mut guard = DnsGuard::new([]);
        let device: DeviceId = "plug".into();
        let names = ["qzxkvjwpmrtb.com", "wvqkzjxhfgpd.net", "xjqwzkvbnmlp.org", "pqzvxwkjhgfd.info"];
        let hits: Vec<_> = names
            .iter()
            .enumerate()
            .map(|(i, n)| guard.query(T.plus_secs(i as i64 * 2), &device, n, 1))
            .collect();
        assert!(hits[0].is_none() && hits[1].is_none() && hits[3].is_none());
        assert!(
            matches!(&hits[2], Some(EventKind::DnsAnomaly { threat: DnsThreat::Dga, score, .. }) if *score > 0.95)
        );
    }

    /// Seen in a real house: the names of cloud load balancers look like line noise, but they exist.
    #[test]
    fn odd_names_that_exist_are_not_generated() {
        let cloud = |i: i64| format!("api-slb-2190{i}8777.eu-central-1.elb.amazonaws.com");
        assert!((0..8).all(|i| dga_score(&registrable_domain(&cloud(i))) > 0.95), "they do look like it");
        let device: DeviceId = "server".into();
        let ask = |answer: Option<bool>| {
            let mut guard = DnsGuard::new([]);
            (0..8).any(|i| {
                let hit = guard.query(T.plus_secs(i * 5), &device, &cloud(i), 1).is_some();
                if let Some(exists) = answer {
                    guard.answered(&cloud(i), exists);
                }
                hit
            })
        };
        assert!(!ask(Some(true)));
        assert!(ask(Some(false)) && ask(None), "nobody knows these names");

        // Later questions about a name that exists may stay unanswered.
        let mut guard = DnsGuard::new([]);
        for i in 0..4 {
            assert!(guard.query(T.plus_secs(i * 5), &device, &cloud(i), 1).is_none());
            guard.answered(&cloud(i), true);
            assert!(guard.query(T.plus_secs(i * 5 + 1), &device, &cloud(i), 28).is_none());
        }

        // Three at once: a page that loads from three clouds. The answers are still on their way.
        let mut guard = DnsGuard::new([]);
        assert!((0..8).all(|i| guard.query(T.plus_millis(i * 30), &device, &cloud(i), 1).is_none()));
    }

    #[test]
    fn names_that_stay_in_the_house_are_left_alone() {
        let mut guard = DnsGuard::new([]);
        let device: DeviceId = "laptop".into();
        for (i, name) in ["qzxkvjwpmrtb", "wvqkzjxhfgpd", "xjqwzkvbnmlp", "pqzvxwkjhgfd"].iter().enumerate() {
            let at = T.plus_secs(i as i64 * 5);
            assert_eq!(guard.query(at, &device, name, 1), None, "browsers test their resolver like this");
            assert_eq!(guard.query(at, &device, &format!("{name}.lan"), 1), None);
        }
    }

    #[test]
    fn a_resolver_is_not_blamed_for_the_questions_of_others() {
        let mut guard = DnsGuard::new([]);
        let (plug, resolver): (DeviceId, DeviceId) = ("plug".into(), "resolver".into());
        guard.asked_inside(T, &plug, "qzxkvjwpmrtb.com");
        assert!(guard.is_relayed(T.plus_secs(1), &resolver, "qzxkvjwpmrtb.com"));
        assert!(!guard.is_relayed(T.plus_secs(1), &plug, "qzxkvjwpmrtb.com"), "it asks for itself");
        assert!(!guard.is_relayed(T.plus_secs(90), &resolver, "qzxkvjwpmrtb.com"), "nobody asked lately");
        assert!(!guard.is_relayed(T.plus_secs(1), &resolver, "wvqkzjxhfgpd.net"));
    }

    #[test]
    fn tunnelling_is_told_apart_from_busy_cdns() {
        let mut rng = ChaCha8Rng::seed_from_u64(2);
        let mut random = |len: usize| -> String {
            (0..len)
                .map(|_| char::from(b"abcdefghijklmnopqrstuvwxyz234567"[rng.random_range(0..32)]))
                .collect()
        };
        let device: DeviceId = "tv".into();
        let mut guard = DnsGuard::new([]);
        let found = (0..60).find_map(|i| {
            guard.query(
                T.plus_secs(i),
                &device,
                &format!("{}.{}.t.example.com", random(50), random(20)),
                TYPE_TXT,
            )
        });
        assert!(matches!(found, Some(EventKind::DnsAnomaly { threat: DnsThreat::Tunneling, .. })));
        // CDN shards: many unique names, but short.
        let cdn = (0..200).find_map(|i| {
            guard.query(T.plus_secs(i), &device, &format!("r{i}---sn-{}.googlevideo.com", random(8)), 1)
        });
        assert_eq!(cdn, None);
    }

    #[test]
    fn blocklist_matches_parents_only_on_label_boundaries() {
        let mut guard = DnsGuard::new(["Bad.Example.".to_owned()]);
        let device: DeviceId = "tv".into();
        assert!(guard.query(T, &device, "a.b.bad.example", 1).is_some());
        assert!(!guard.is_blocklisted("notbad.example"));
    }
}
