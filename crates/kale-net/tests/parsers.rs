#![allow(clippy::unwrap_used)]
//! Reference vectors, round trips and fuzzing of everything that touches attacker-controlled bytes.

use bytes::Bytes;
use kale_core::{MacAddr, Timestamp, time::LocalClock};
use kale_net::{
    LinkType, NetConfig, NetSentinel, RawFrame,
    craft::{self, Host, Tcp, TlsStack},
    detect::hello::{HelloStatus, HelloTracker},
    dhcp, dns, packet, quic,
    tls::{self, Carrier, Scan},
};
use proptest::prelude::*;
use rand::{Rng, RngExt, SeedableRng};
use rand_chacha::ChaCha8Rng;
use std::net::Ipv4Addr;

const T: Timestamp = Timestamp(1_798_416_000_000);

fn host(n: u8) -> Host {
    Host { mac: MacAddr([0, 0x11, 0x32, 0, 0, n]), ip: Ipv4Addr::new(192, 168, 1, n) }
}
fn wan() -> Host {
    Host { mac: host(1).mac, ip: Ipv4Addr::new(203, 0, 113, 66) }
}

fn hello_of(bytes: &[u8]) -> tls::ClientHello {
    match tls::scan_handshake(bytes) {
        Scan::Complete(h) => h,
        other => panic!("{other:?}"),
    }
}

#[test]
fn ja4_matches_the_published_reference() {
    // Cipher, extension and signature lists from the JA4 technical specification, with GREASE
    // added and the order shuffled. Neither may change the result.
    let ciphers = [
        0x9a9a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
        0x009c, 0x009d, 0x002f, 0x0035,
    ];
    let extensions = [
        0x3a3a, 0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d, 0x0005, 0x0023, 0x0012,
        0x002b, 0xff01, 0x000b, 0x000a, 0x0015,
    ];
    let hello = hello_of(&craft::hello(&ciphers, &extensions, Some("example.com"), &["h2", "http/1.1"], 32));
    assert_eq!(hello.ja4(Carrier::Tcp), "t13d1516h2_8daaf6152771_e5627efa2ab1");
    assert_eq!(hello.ja4(Carrier::Quic), "q13d1516h2_8daaf6152771_e5627efa2ab1");
    assert_eq!(hello.sni.as_deref(), Some("example.com"));
}

#[test]
fn quic_initial_matches_rfc_9001_appendix_a() {
    let dcid = hex::decode("8394c8f03e515708").unwrap();
    let keys = quic::client_keys(1, &dcid).unwrap();
    assert_eq!(hex::encode(keys.key), "1f369613dd76d5467730efcbe3b1a22d");
    assert_eq!(hex::encode(keys.iv), "fa044b2f42a3fd3b46fb255c");
    assert_eq!(hex::encode(keys.hp), "9f50449e04a0e810283a1e9933adedd2");

    let packet = hex::decode(include_str!("data/rfc9001_client_initial.hex").trim()).unwrap();
    assert_eq!(packet.len(), 1200);
    let initial = quic::open_initials(&packet, None).expect("decrypts");
    assert_eq!(initial.dcid, dcid);
    let hello = hello_of(&initial.chunks[0].data);
    assert_eq!(hello.sni.as_deref(), Some("example.com"));

    let mut damaged = packet;
    damaged[600] ^= 1;
    assert!(quic::open_initials(&damaged, None).is_none(), "authentication must fail");
}

#[test]
fn client_hello_is_found_across_segments_records_and_retransmissions() {
    let hello = craft::client_hello(TlsStack::Browser, Some("cam.vendor.example"));
    let stream = craft::tls_record(&hello);
    assert!(stream.len() > 1460, "post-quantum hello must not fit into one segment");
    let flow = (host(20).ip.into(), 40_000, wan().ip.into(), 443);
    let mut tracker = HelloTracker::default();
    assert_eq!(tracker.tcp(T, flow, 100, &stream[..700]), HelloStatus::Pending);
    assert_eq!(tracker.tcp(T, flow, 100, &stream[..700]), HelloStatus::Pending, "retransmission");
    assert_eq!(tracker.tcp(T, flow, 100 + 1400, &stream[1400..]), HelloStatus::Pending, "gap");
    assert_eq!(tracker.tcp(T, flow, 100 + 600, &stream[600..1400]), HelloStatus::Pending, "overlap");
    let HelloStatus::Found(found) = tracker.tcp(T, flow, 100 + 1400, &stream[1400..]) else { panic!() };
    assert_eq!(found.sni.as_deref(), Some("cam.vendor.example"));

    // The same hello split over many small TLS records.
    let records: Vec<u8> = hello.chunks(200).flat_map(craft::tls_record).collect();
    assert!(
        matches!(tls::scan_stream(&records), Scan::Complete(h) if h.sni.as_deref() == Some("cam.vendor.example"))
    );
    assert_eq!(tls::scan_stream(b"GET / HTTP/1.1\r\n"), Scan::NotTls);
}

#[test]
fn quic_hello_split_over_two_datagrams_is_reassembled() {
    let hello = craft::client_hello(TlsStack::Browser, Some("video.example"));
    let dcid = [7u8; 8];
    let crypto = |offset: usize, data: &[u8]| {
        let mut f = vec![0x06];
        f.extend_from_slice(&((offset as u16) | 0x4000).to_be_bytes());
        f.extend_from_slice(&((data.len() as u16) | 0x4000).to_be_bytes());
        f.extend_from_slice(data);
        f.resize(1160, 0);
        f
    };
    let (a, b) = hello.split_at(900);
    let flow = (host(20).ip.into(), 50_000, wan().ip.into(), 443);
    let mut tracker = HelloTracker::default();
    // The second half arrives first.
    let second = quic::seal_initial(1, &dcid, 1, &crypto(900, b)).unwrap();
    let first = quic::seal_initial(1, &dcid, 0, &crypto(0, a)).unwrap();
    assert_eq!(tracker.quic(T, flow, &second), HelloStatus::Pending);
    let HelloStatus::Found(found) = tracker.quic(T, flow, &first) else { panic!() };
    assert_eq!(found.sni.as_deref(), Some("video.example"));
    assert!(found.ja4.starts_with("q13d"), "{}", found.ja4);

    let v2 = quic::seal_initial(
        0x6b33_43cf,
        &dcid,
        0,
        &crypto(0, &craft::client_hello(TlsStack::Embedded, Some("v2.example"))),
    )
    .unwrap();
    assert!(
        matches!(tracker.quic(T, flow, &v2), HelloStatus::Found(h) if h.sni.as_deref() == Some("v2.example"))
    );
}

#[test]
fn crafted_frames_parse_back() {
    let arp = craft::arp(T, host(20), host(1), true);
    let packet::Body::Arp(a) = packet::parse(&arp).unwrap().body else { panic!() };
    assert!(
        a.is_reply && a.sender_mac == host(20).mac && a.sender_ip == host(20).ip && a.target_ip == host(1).ip
    );

    let bulk = craft::tcp(T, host(20), wan(), Tcp::bulk((40_000, 443), 9, &[0x17; 64], 60_000));
    let packet::Body::Ip(ip) = packet::parse(&bulk).unwrap().body else { panic!() };
    assert_eq!(ip.length, 60_040);
    assert_eq!(bulk.wire_len, 60_054);
    assert!(matches!(ip.transport, packet::Transport::Tcp(t) if t.dst_port == 443 && t.payload.len() == 64));

    let query = craft::udp(T, host(20), host(1), (5353, 53), &craft::dns_query(7, "api.vendor.example", 1));
    let packet::Body::Ip(ip) = packet::parse(&query).unwrap().body else { panic!() };
    let packet::Transport::Udp(udp) = ip.transport else { panic!() };
    let msg = dns::parse(udp.payload).unwrap();
    assert_eq!((msg.id, msg.is_response, msg.questions[0].name.as_str()), (7, false, "api.vendor.example"));

    let answer = dns::parse(&craft::dns_answer(7, "api.vendor.example", Some(wan().ip))).unwrap();
    assert_eq!(answer.answers[0].name, "api.vendor.example", "compressed owner name");
    assert_eq!(answer.answers[0].data, dns::RecordData::Address(wan().ip.into()));
    assert_eq!(
        dns::parse(&craft::dns_answer(7, "nope.example", None)).unwrap().rcode,
        dns::Message::NXDOMAIN
    );

    let ack =
        dhcp::parse(&craft::dhcp(5, host(20).mac, host(20).ip, Some(host(1).ip), Some("plug-01"))).unwrap();
    assert!(ack.is_from_server() && ack.assigned == Some(host(20).ip) && ack.server == Some(host(1).ip));
    assert_eq!(ack.hostname.as_deref(), Some("plug-01"));
}

#[test]
fn vlan_ipv6_and_fragments() {
    let plain = craft::udp(T, host(20), host(1), (1000, 53), b"x");
    let mut tagged = plain.data[..12].to_vec();
    tagged.extend_from_slice(&[0x81, 0x00, 0x20, 0x2a]);
    tagged.extend_from_slice(&plain.data[12..]);
    let frame = RawFrame::ethernet(T, tagged);
    assert_eq!(packet::parse(&frame).unwrap().vlan, Some(42));

    // IPv6 with a hop-by-hop header in front of UDP.
    let mut v6 = vec![0x60, 0, 0, 0, 0, 17, 0, 64];
    v6.extend_from_slice(&"fd00::5".parse::<std::net::Ipv6Addr>().unwrap().octets());
    v6.extend_from_slice(&"2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap().octets());
    v6.extend_from_slice(&[17, 0, 0, 0, 0, 0, 0, 0]);
    v6.extend_from_slice(&[0x13, 0x88, 0x01, 0xbb, 0, 9, 0, 0, 0x55]);
    let raw = RawFrame { ts: T, link: LinkType::RawIp, data: v6.into(), wire_len: 57 };
    let packet::Body::Ip(ip) = packet::parse(&raw).unwrap().body else { panic!() };
    assert!(matches!(ip.transport, packet::Transport::Udp(u) if u.dst_port == 443 && u.payload == [0x55]));

    // A later fragment has no ports to read.
    let mut fragment = plain.data.to_vec();
    fragment[21] = 0x10;
    let fragment = RawFrame::ethernet(T, fragment);
    let packet::Body::Ip(ip) = packet::parse(&fragment).unwrap().body else { panic!() };
    assert_eq!(ip.transport, packet::Transport::Other(17));
}

/// Name servers have several ways to give no address. Only some of them mean that there is no such
/// name.
#[test]
fn an_answer_without_records_still_tells_whether_the_name_exists() {
    const NS: u16 = 2;
    const SOA: u16 = 6;
    let name = "a1.qzxkvjwpmrtb.co.uk";
    let exists = |flags: u16, authority: Option<(&str, u16)>| {
        let mut reply = craft::dns_query(1, name, 28);
        reply[2..4].copy_from_slice(&flags.to_be_bytes());
        if let Some((owner, rtype)) = authority {
            reply[9] = 1;
            for label in owner.split('.').filter(|label| !label.is_empty()) {
                reply.push(label.len() as u8);
                reply.extend_from_slice(label.as_bytes());
            }
            reply.push(0);
            reply.extend_from_slice(&rtype.to_be_bytes());
            reply.extend_from_slice(&[0, 1, 0, 0, 0, 60, 0, 0]);
        }
        dns::parse(&reply).unwrap().exists()
    };
    assert_eq!(exists(0x8403, Some(("co.uk", SOA))), Some(false), "no such name");
    assert_eq!(exists(0x8400, Some(("qzxkvjwpmrtb.co.uk", SOA))), Some(true), "no record of this type");
    assert_eq!(exists(0x8000, Some(("qzxkvjwpmrtb.co.uk", NS))), Some(true), "the domain has servers");
    assert_eq!(exists(0x8000, Some(("co.uk", NS))), None, "somebody further down knows");
    assert_eq!(exists(0x8080, Some(("", NS))), None, "the root names everybody's servers");
    assert_eq!(exists(0x8180, None), Some(true), "a forwarder that says no more");
    assert_eq!(exists(0x8200, None), Some(true), "too long for one packet");
    assert_eq!(exists(0x8002, None), None, "the server has trouble of its own");
}

#[test]
fn dns_compression_loops_are_rejected() {
    let mut msg = craft::dns_query(1, "a.example", 1);
    msg[12] = 0xc0;
    msg[13] = 0x0c;
    assert_eq!(dns::parse(&msg), None);
}

#[test]
fn capture_files_are_replayed_in_both_formats() {
    use pcap_file::{
        DataLink,
        pcap::*,
        pcapng::{
            PcapNgWriter,
            blocks::{
                enhanced_packet::EnhancedPacketBlock, interface_description::InterfaceDescriptionBlock,
            },
        },
    };
    use std::{fs::File, time::Duration};
    let dir = tempfile::tempdir().unwrap();
    let frames =
        [craft::arp(T, host(20), host(1), true), craft::tcp(T, host(20), wan(), Tcp::syn((4000, 443)))];
    let at = Duration::from_millis(T.0 as u64);

    let classic = dir.path().join("a.pcap");
    let mut writer = PcapWriter::new(File::create(&classic).unwrap()).unwrap();
    for f in &frames {
        writer.write_packet(&PcapPacket::new(at, f.wire_len, &f.data[..]).unwrap()).unwrap();
    }
    writer.flush().unwrap();
    drop(writer);
    let modern = dir.path().join("a.pcapng");
    let mut writer = PcapNgWriter::new(File::create(&modern).unwrap()).unwrap();
    writer.write_pcapng_block(InterfaceDescriptionBlock::new(DataLink::ETHERNET, 0xffff)).unwrap();
    for f in &frames {
        let block = EnhancedPacketBlock {
            interface_id: 0,
            timestamp: at,
            original_len: f.wire_len,
            data: f.data.to_vec().into(),
            options: vec![],
        };
        writer.write_pcapng_block(block).unwrap();
    }
    drop(writer);

    for path in [classic, modern] {
        let mut seen = Vec::new();
        let count = kale_net::capture::read_file(&path, |f| seen.push(f)).unwrap();
        assert_eq!(count, 2);
        assert_eq!(seen[0].data, frames[0].data);
        assert_eq!((seen[1].ts, seen[1].link), (T, LinkType::Ethernet));
    }
    let junk = dir.path().join("junk");
    std::fs::write(&junk, [0u8; 64]).unwrap();
    assert!(kale_net::capture::read_file(&junk, |_| {}).is_err());
}

fn samples() -> Vec<RawFrame> {
    let browser = craft::client_hello(TlsStack::Browser, Some("a.example"));
    vec![
        craft::arp(T, host(20), host(1), true),
        craft::udp(T, host(20), host(1), (4000, 53), &craft::dns_query(1, "a.b.c.example", 16)),
        craft::udp(T, host(1), host(20), (53, 4000), &craft::dns_answer(1, "a.b.c.example", Some(wan().ip))),
        craft::udp(
            T,
            host(1),
            host(20),
            (67, 68),
            &craft::dhcp(5, host(20).mac, host(20).ip, Some(host(1).ip), Some("x")),
        ),
        craft::tcp(T, host(20), wan(), Tcp::syn((4000, 443))),
        craft::tcp(T, host(20), wan(), Tcp::data((4000, 443), 2, &craft::tls_record(&browser))),
        craft::udp(T, host(20), wan(), (5000, 443), &craft::quic_initial(&[1; 8], &browser).unwrap()),
        craft::tcp(T, host(20), host(30), Tcp::bulk((4000, 445), 2, &[9; 200], 30_000)),
    ]
}

/// Mutation fuzzing: valid frames with flipped, cut, duplicated and spliced bytes go through the
/// complete sentinel. Nothing may panic and memory must stay bounded.
#[test]
fn mutated_traffic_never_panics() {
    let mut rng = ChaCha8Rng::seed_from_u64(0xCA1E);
    let samples = samples();
    let mut sentinel = NetSentinel::new(
        NetConfig { gateway: Some(host(1).ip), ..NetConfig::default() },
        LocalClock::default(),
    );
    let mut registry = kale_core::DeviceRegistry::default();
    let rounds = 120_000;
    for i in 0..rounds {
        let base = &samples[rng.random_range(0..samples.len())];
        let mut data = base.data.to_vec();
        for _ in 0..rng.random_range(1..8) {
            let at = rng.random_range(0..data.len());
            match rng.random_range(0..5) {
                0 => data[at] ^= 1 << rng.random_range(0..8),
                1 => data[at] = [0, 0xff, 0x7f, 0x80, 0xc0][rng.random_range(0..5)],
                2 => data.truncate(at.max(1)),
                3 => {
                    let chunk = data[at..(at + 16).min(data.len())].to_vec();
                    data.splice(at..at, chunk);
                }
                _ => {
                    let other = &samples[rng.random_range(0..samples.len())].data;
                    let cut = at.min(other.len());
                    data.truncate(at.max(1));
                    data.extend_from_slice(&other[cut..]);
                }
            }
        }
        let frame = RawFrame {
            ts: T.plus_millis(i),
            link: LinkType::Ethernet,
            wire_len: rng.next_u32(),
            data: Bytes::from(data),
        };
        sentinel.ingest(&frame, &mut registry);
    }
    assert_eq!(sentinel.stats().frames, rounds as u64);
}

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::with_cases(4_000) })]

    #[test]
    fn arbitrary_bytes_never_panic(data in prop::collection::vec(any::<u8>(), 0..600)) {
        let _ = dns::parse(&data);
        let _ = dhcp::parse(&data);
        let _ = tls::scan_stream(&data);
        let _ = tls::scan_handshake(&data);
        let _ = quic::open_initials(&data, None);
        for link in [LinkType::Ethernet, LinkType::RawIp, LinkType::Radiotap] {
            let _ = packet::parse(&RawFrame { ts: T, link, wire_len: 0, data: Bytes::copy_from_slice(&data) });
        }
    }

    #[test]
    fn dns_names_survive_a_round_trip(labels in prop::collection::vec("[a-z0-9-]{1,20}", 1..6)) {
        let name = labels.join(".");
        let msg = dns::parse(&craft::dns_query(9, &name, 28)).unwrap();
        prop_assert_eq!(&msg.questions[0].name, &name);
        prop_assert_eq!(msg.questions[0].qtype, 28);
    }
}
