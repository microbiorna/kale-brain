#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used)]
//! Runs the drivers against a real kernel and resolver. Three network namespaces play an IoT
//! device, a LAN server and the internet; the test process is the router between them.
//! Start with `scripts/linux-integration.sh`.

use kale_core::{
    ActionKind, ActionRequest, ActionStatus, Device, DeviceClass, DeviceRegistry, LocalizedText, MacAddr,
    Timestamp, TrustLevel,
    ids::ActionId,
    time::{Clock, SystemClock},
};
use kale_net::{
    LinkType,
    capture::open_live,
    enforce::{CommandRunner, Enforcer, Iptables, Nftables, Unbound},
    packet::{Body, parse},
    quarantine::{QuarantineManager, QuarantinePolicy},
};
use std::{
    process::Command,
    sync::{Arc, mpsc},
    time::Duration,
};

const IOT_MAC: MacAddr = MacAddr([0x24, 0x0a, 0xc4, 0, 0, 0x30]);
const WAN: &str = "203.0.113.10";
const LAN: &str = "192.168.60.10";
const ROUTER: &str = "192.168.50.1";

fn sh(script: &str) -> String {
    let out = Command::new("sh").args(["-ec", script]).output().unwrap();
    assert!(out.status.success(), "{script}\n{}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn reaches(target: &str) -> bool {
    pings("iot", target)
}

fn pings(from: &str, target: &str) -> bool {
    Command::new("ip")
        .args(["netns", "exec", from, "ping", "-n", "-c", "1", "-W", "1", target])
        .output()
        .unwrap()
        .status
        .success()
}

fn build_house() {
    sh("for n in iot lan wan; do ip netns del $n 2>/dev/null || true; ip link del r-$n 2>/dev/null || true; done
        nft delete table inet kale 2>/dev/null || true; nft delete table bridge kale 2>/dev/null || true
        for t in iptables ip6tables; do $t -D FORWARD -j KALE 2>/dev/null || true; $t -D INPUT -j KALE 2>/dev/null || true
          $t -F KALE 2>/dev/null || true; $t -X KALE 2>/dev/null || true; $t -F KALE-NOWAN 2>/dev/null || true; $t -X KALE-NOWAN 2>/dev/null || true; done
        for spec in iot:192.168.50 lan:192.168.60 wan:203.0.113; do
          n=${spec%%:*}; net=${spec#*:}
          ip netns add $n
          ip link add r-$n type veth peer name eth0 netns $n
          ip addr add $net.1/24 dev r-$n; ip link set r-$n up
          ip -n $n addr add $net.10/24 dev eth0
        done
        ip -n iot link set eth0 address 24:0a:c4:00:00:30
        for spec in iot:192.168.50 lan:192.168.60 wan:203.0.113; do
          n=${spec%%:*}; net=${spec#*:}
          ip -n $n link set lo up; ip -n $n link set eth0 up; ip -n $n route add default via $net.1
        done
        echo 1 > /proc/sys/net/ipv4/ip_forward");
    for target in [WAN, LAN, ROUTER] {
        assert!(reaches(target), "test network is broken: {target}");
    }
}

fn registry() -> DeviceRegistry {
    let mut plug = Device::new("plug", LocalizedText::same("plug"), DeviceClass::SmartPlug);
    plug.mac = Some(IOT_MAC);
    plug.ip = Some("192.168.50.10".parse().unwrap());
    let mut laptop = Device::new("laptop", LocalizedText::same("laptop"), DeviceClass::Laptop);
    laptop.mac = Some(MacAddr([0, 1, 2, 3, 4, 5]));
    laptop.trust = TrustLevel::Admin;
    DeviceRegistry::new([plug, laptop], [])
}

fn request(id: &str, kind: ActionKind, ttl_s: u32) -> ActionRequest {
    ActionRequest {
        id: ActionId::new(id),
        at: SystemClock.now(),
        kind,
        target: Some("plug".into()),
        incident: None,
        ttl_s: Some(ttl_s),
        auto: true,
        by: "test".into(),
        reason: LocalizedText::default(),
    }
}

async fn exercise(driver: Arc<dyn Enforcer>) {
    build_house();
    let registry = registry();
    let now = || SystemClock.now();
    let mut manager = QuarantineManager::new(vec![driver.clone()], QuarantinePolicy::default());
    let setup = manager.prepare(&registry).await;
    assert!(setup[0].1.is_ok(), "{:?}", setup[0].1);
    for target in [WAN, LAN, ROUTER] {
        assert!(reaches(target), "preparing must not change anything: {target}");
    }

    // Internet block: the outside is gone, the house still works.
    let record = manager.execute(request("act-1", ActionKind::BlockInternet, 600), &registry, now()).await;
    assert!(matches!(record.status, ActionStatus::Applied { .. }), "{record:?}");
    assert!(!reaches(WAN));
    assert!(reaches(LAN) && reaches(ROUTER));

    // Full quarantine on top of it: nothing works any more.
    manager.execute(request("act-2", ActionKind::Quarantine, 600), &registry, now()).await;
    assert!(!reaches(WAN) && !reaches(LAN) && !reaches(ROUTER));

    // A restart of KALE sets up its rules again without freeing the attacker.
    manager.prepare(&registry).await[0].1.as_ref().unwrap();
    assert!(!reaches(LAN), "blocks must survive a restart");

    assert!(manager.release(&ActionId::new("act-2"), now()).await.is_some());
    assert!(reaches(LAN) && !reaches(WAN), "the internet block is independent");
    assert!(manager.release(&ActionId::new("act-1"), now()).await.is_some());
    assert!(reaches(WAN) && reaches(LAN));

    // Dead-man guarantee: nobody lifts this block, the kernel has to.
    manager.execute(request("act-3", ActionKind::Quarantine, 10), &registry, now()).await;
    assert!(!reaches(LAN));
    drop(manager);
    tokio::time::sleep(Duration::from_secs(12)).await;
    assert!(reaches(LAN) && reaches(WAN), "the kernel must drop an expired block by itself");

    // Reverting something that is already gone is not an error.
    let mut again = QuarantineManager::new(vec![driver], QuarantinePolicy::default());
    again.execute(request("act-4", ActionKind::Quarantine, 10), &registry, now()).await;
    tokio::time::sleep(Duration::from_secs(11)).await;
    assert!(matches!(again.tick(now()).await[0].status, ActionStatus::RolledBack { .. }));
}

#[tokio::test]
#[ignore = "needs a privileged Linux container"]
async fn nftables_blocks_and_releases_real_traffic() {
    exercise(Arc::new(Nftables::new(CommandRunner::new(vec![])))).await;
}

/// The usual home: Wi-Fi and cable are one bridge and everybody shares one subnet, so neighbours
/// talk to each other without being routed. `outside` hangs on the same bridge, which is what KALE
/// sees when it runs on a bridge in front of the router.
#[tokio::test]
#[ignore = "needs a privileged Linux container"]
async fn nftables_separates_neighbours_on_the_same_switch() {
    const NAS: &str = "192.168.70.20";
    const HOME: &str = "192.168.70.1";
    const OUTSIDE: &str = "198.51.100.7";
    sh("for n in iot nas out; do ip netns del $n 2>/dev/null || true; ip link del b-$n 2>/dev/null || true; done
        ip link del br-lan 2>/dev/null || true
        nft delete table inet kale 2>/dev/null || true; nft delete table bridge kale 2>/dev/null || true
        ip link add br-lan type bridge; ip addr add 192.168.70.1/24 dev br-lan; ip link set br-lan up
        # Without this, bridged frames would pass the IP firewall as well and hide what is tested here.
        echo 0 > /proc/sys/net/bridge/bridge-nf-call-iptables 2>/dev/null || true
        for spec in iot:192.168.70.10 nas:192.168.70.20 out:192.168.70.30; do
          n=${spec%%:*}
          ip netns add $n
          ip link add b-$n type veth peer name eth0 netns $n
          ip link set b-$n master br-lan up
          ip -n $n addr add ${spec#*:}/24 dev eth0
        done
        ip -n iot link set eth0 address 24:0a:c4:00:00:30
        for n in iot nas out; do ip -n $n link set lo up; ip -n $n link set eth0 up; done
        ip -n out addr add 198.51.100.7/32 dev lo
        ip -n iot route add 198.51.100.7 via 192.168.70.30; ip -n nas route add 198.51.100.7 via 192.168.70.30");
    let registry = registry();
    let now = || SystemClock.now();
    let driver = Arc::new(Nftables::new(CommandRunner::new(vec![])));
    let mut manager = QuarantineManager::new(vec![driver], QuarantinePolicy::default());
    manager.prepare(&registry).await[0].1.as_ref().unwrap();
    for target in [NAS, HOME, OUTSIDE] {
        assert!(reaches(target), "preparing must not change anything: {target}");
    }

    manager.execute(request("act-1", ActionKind::BlockInternet, 600), &registry, now()).await;
    assert!(reaches(NAS) && reaches(HOME), "the house still works");
    assert!(!reaches(OUTSIDE), "bridged traffic to the internet is cut");
    assert!(manager.release(&ActionId::new("act-1"), now()).await.is_some());
    assert!(reaches(OUTSIDE));

    manager.execute(request("act-2", ActionKind::Quarantine, 600), &registry, now()).await;
    assert!(!reaches(NAS), "a neighbour on the same switch is out of reach");
    assert!(!reaches(HOME) && !reaches(OUTSIDE));
    assert!(!pings("nas", "192.168.70.10"), "and cannot be lured into answering");
    assert!(pings("nas", HOME) && pings("nas", OUTSIDE), "everybody else is unaffected");
    assert!(manager.release(&ActionId::new("act-2"), now()).await.is_some());
    assert!(reaches(NAS) && reaches(HOME) && reaches(OUTSIDE));

    manager.execute(request("act-3", ActionKind::Quarantine, 10), &registry, now()).await;
    assert!(!reaches(NAS));
    drop(manager);
    tokio::time::sleep(Duration::from_secs(12)).await;
    assert!(reaches(NAS), "the kernel lifts this block by itself, too");
}

#[tokio::test]
#[ignore = "needs a privileged Linux container"]
async fn iptables_blocks_and_releases_real_traffic() {
    exercise(Arc::new(Iptables::new(CommandRunner::new(vec![])))).await;
}

#[test]
#[ignore = "needs a privileged Linux container"]
fn live_capture_sees_frames_on_the_wire() {
    build_house();
    let (tx, rx) = mpsc::channel();
    let capture = open_live("r-iot", Arc::new(SystemClock), move |frame| tx.send(frame).is_ok()).unwrap();
    assert!(reaches(WAN));
    let mut from_plug = 0;
    while let Ok(frame) = rx.recv_timeout(Duration::from_millis(800)) {
        assert_eq!(frame.link, LinkType::Ethernet);
        if parse(&frame).is_some_and(|p| {
            p.src_mac == IOT_MAC && matches!(p.body, Body::Ip(ip) if ip.dst.to_string() == WAN)
        }) {
            from_plug += 1;
        }
    }
    assert!(from_plug >= 1);
    assert!(capture.is_running());
    drop(capture);
    assert!(open_live("does-not-exist", Arc::new(SystemClock), |_| true).is_err());
}

#[tokio::test]
#[ignore = "needs a privileged Linux container"]
async fn unbound_answers_nxdomain_while_a_domain_is_sinkholed() {
    std::fs::write(
        "/tmp/unbound.conf",
        "server:\n interface: 127.0.0.1@5399\n do-daemonize: no\n username: \"\"\n chroot: \"\"\n pidfile: \"\"\n directory: \"/tmp\"\n \
         module-config: \"iterator\"\n local-zone: \"example.\" static\n local-data: \"c2.evil.example. IN A 203.0.113.66\"\n\
         remote-control:\n control-enable: yes\n control-use-cert: no\n control-interface: 127.0.0.1\n control-port: 8953\n",
    )
    .unwrap();
    let mut daemon = Command::new("unbound").args(["-c", "/tmp/unbound.conf"]).spawn().unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let lookup = || sh("dig +short +time=1 +tries=1 @127.0.0.1 -p 5399 c2.evil.example A || true");
    assert_eq!(lookup().trim(), WAN.replace(".10", ".66"));

    let runner = CommandRunner::new(vec![]);
    let driver = Arc::new(Unbound::new(runner, Some("127.0.0.1@8953".into())));
    let mut manager = QuarantineManager::new(vec![driver], QuarantinePolicy::default());
    assert!(manager.prepare(&registry()).await[0].1.is_ok());
    let kind = ActionKind::DnsSinkhole { domain: "c2.evil.example".into() };
    let record = manager.execute(request("act-9", kind, 60), &registry(), Timestamp(0)).await;
    assert!(matches!(record.status, ActionStatus::Applied { .. }), "{record:?}");
    assert_eq!(lookup().trim(), "");
    assert!(sh("dig +time=1 +tries=1 @127.0.0.1 -p 5399 c2.evil.example A").contains("NXDOMAIN"));
    daemon.kill().unwrap();
    daemon.wait().unwrap();
}
