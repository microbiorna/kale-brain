#![allow(clippy::unwrap_used)]

mod common;

use common::*;
use kale_core::{brain::BrainState, event::*, rules::RuleSet, *};
use proptest::prelude::*;

#[test]
fn coordinated_intrusion_is_one_critical_incident_with_an_explanation() {
    let mut house = House::new(&["Deniz"]);
    for (ms, device, kind) in intrusion() {
        house.event(NIGHT.plus_millis(ms), device, kind);
    }
    house.tick(NIGHT.plus_secs(80));

    let standing = house.standing();
    assert_eq!(standing.len(), 1, "{:?}", house.rules_opened());
    let incident = &standing[0];
    assert_eq!((incident.rule.as_str(), incident.severity), ("KC-001", Severity::Critical));
    assert!(incident.confidence > 0.999, "{}", incident.confidence);

    // All three domains are represented and the arithmetic shown to the user adds up.
    for domain in [Domain::Rf, Domain::Physical] {
        assert!(incident.evidence.iter().any(|e| e.domain == domain), "{domain:?}");
    }
    let sum = incident.prior_db
        + incident.evidence.iter().map(|e| e.db).sum::<f64>()
        + incident.context.iter().map(|c| c.db).sum::<f64>();
    assert!((sum - incident.score_db).abs() < 1e-6, "{sum} != {}", incident.score_db);
    assert!(incident.evidence.iter().all(|e| e.ledger_seq.is_some()));
    assert!(incident.evidence.is_sorted_by_key(|e| e.ts));

    // The earlier RF warning was folded into the full chain.
    assert_eq!(house.rules_opened()[0], "KC-004");
    assert_eq!(incident.absorbed.len(), 1);
    assert!(house.actions.iter().any(|a| a.kind == ActionKind::LockDoors && a.auto));
}

#[test]
fn single_signals_never_become_incidents() {
    let singles: Vec<(Option<&str>, EventKind)> = vec![
        (Some("door-front"), lqi_drop()),
        (None, deauth()),
        (Some("cam-garden"), camera_lost()),
        (Some("door-front"), EventKind::Contact { open: true }),
        (Some("lock-front"), lock(LockState::Forced, LockMethod::Unknown)),
        (Some("cam-living"), exfiltration(false)),
        (Some("cam-living"), deviation()),
        (Some("plug-coffee"), arp_spoof()),
        (Some("plug-coffee"), port_scan()),
        (
            Some("plug-coffee"),
            EventKind::HoneypotTouch {
                service: "ssh".into(),
                port: 22,
                src: ip("192.168.1.40"),
                preview: None,
            },
        ),
        (
            Some("stranger"),
            EventKind::RogueDevice {
                mac: ids::MacAddr([2, 1, 1, 1, 1, 1]),
                ip: None,
                vendor: None,
                randomized: true,
                inventory: false,
            },
        ),
        (
            Some("cam-garden"),
            EventKind::DnsAnomaly {
                qname: "xkqzjv.example".into(),
                domain: "xkqzjv.example".into(),
                threat: DnsThreat::Dga,
                score: 0.97,
            },
        ),
    ];
    for (device, kind) in singles {
        let mut house = House::new(&["Deniz"]);
        house.event(NIGHT, device, kind.clone()).tick(NIGHT.plus_secs(30));
        assert!(house.opened.is_empty(), "{kind:?} alone raised {:?}", house.rules_opened());
    }
}

#[test]
fn silent_exfiltration_depends_on_people_being_home() {
    let mut home = House::new(&["Deniz"]);
    home.event(NIGHT, Some("cam-living"), exfiltration(false)).event(
        NIGHT.plus_secs(1),
        Some("cam-living"),
        deviation(),
    );
    assert_eq!(home.rules_opened(), ["KC-002"]);
    let block = home.actions.iter().find(|a| a.kind == ActionKind::BlockInternet).expect("auto block");
    assert!(
        block.auto && block.target.as_ref().unwrap().as_str() == "cam-living" && block.ttl_s == Some(1800)
    );

    // Same traffic in an empty house is still suspicious, but not a privacy breach.
    let mut away = House::new(&[]);
    away.event(NIGHT, Some("cam-living"), exfiltration(false)).event(
        NIGHT.plus_secs(1),
        Some("cam-living"),
        deviation(),
    );
    assert_eq!(away.rules_opened(), ["KC-012"]);
    assert!(away.actions.iter().all(|a| a.kind == ActionKind::Notify), "blocking is only proposed");
    assert!(away.opened[0].actions.iter().any(|a| a.status == ActionStatus::Proposed));

    // A known destination is never exfiltration.
    let mut known = House::new(&["Deniz"]);
    known.event(NIGHT, Some("cam-living"), exfiltration(true)).event(
        NIGHT.plus_secs(1),
        Some("cam-living"),
        deviation(),
    );
    assert!(known.opened.is_empty());
}

#[test]
fn lateral_movement_is_quarantined_but_not_for_administrators() {
    let mut house = House::new(&["Deniz"]);
    house.event(DAY, Some("plug-coffee"), arp_spoof()).event(
        DAY.plus_secs(8),
        Some("plug-coffee"),
        port_scan(),
    );
    assert_eq!(house.rules_opened(), ["KC-003"]);
    let action = house.actions.iter().find(|a| a.kind == ActionKind::Quarantine).unwrap();
    assert_eq!(action.target.as_ref().unwrap().as_str(), "plug-coffee");

    let mut admin = House::new(&["Deniz"]);
    admin.event(DAY, Some("laptop"), arp_spoof()).event(DAY.plus_secs(8), Some("laptop"), port_scan());
    assert!(admin.opened.is_empty(), "{:?}", admin.rules_opened());
}

#[test]
fn intrusions_isolate_strangers_and_command_domains_are_sinkholed() {
    let mut house = House::new(&["Deniz"]);
    for (ms, device, kind) in intrusion() {
        house.event(NIGHT.plus_millis(ms), device, kind);
    }
    house.tick(NIGHT.plus_secs(80));
    assert!(house.standing()[0].break_glass);
    let isolate = house.actions.iter().find(|a| a.kind == ActionKind::IsolateUnknown).unwrap();
    assert!(isolate.auto && isolate.target.is_none());

    let mut bot = House::new(&["Deniz"]);
    let lookup = EventKind::DnsAnomaly {
        qname: "a.c2.example".into(),
        domain: "c2.example".into(),
        threat: DnsThreat::Blocklisted,
        score: 1.0,
    };
    bot.event(DAY, Some("plug-coffee"), lookup).event(DAY.plus_secs(5), Some("plug-coffee"), deviation());
    assert_eq!(bot.rules_opened(), ["KC-005"]);
    assert!(!bot.opened[0].break_glass, "a botnet is no reason to film people");
    assert!(bot.actions.iter().any(|a| a.kind == ActionKind::DnsSinkhole { domain: "c2.example".into() }));
}

#[test]
fn evidence_from_different_devices_is_not_mixed_up() {
    let mut house = House::new(&["Deniz"]);
    house.event(DAY, Some("plug-coffee"), arp_spoof()).event(
        DAY.plus_secs(5),
        Some("cam-living"),
        port_scan(),
    );
    assert!(house.opened.is_empty());
}

#[test]
fn exculpatory_evidence_may_arrive_just_after_the_door_opens() {
    let mut house = House::new(&[]);
    let interference = [("door-front", 0), ("window-living", 400)];
    for (device, ms) in interference {
        house.event(DAY.plus_millis(ms), Some(device), lqi_drop());
    }
    house.event(DAY.plus_secs(30), Some("cam-garden"), camera_lost());
    // Zigbee delivers the contact before the lock report. The settle time covers the race.
    house.event(DAY.plus_secs(60), Some("door-front"), EventKind::Contact { open: true });
    house.event(DAY.plus_millis(60_700), Some("lock-front"), lock(LockState::Unlocked, LockMethod::Keypad));
    house.event(DAY.plus_millis(61_200), None, presence("Deniz", true));
    house.tick(DAY.plus_secs(70));
    assert!(house.opened.is_empty(), "{:?}", house.rules_opened());

    // Without the resident the same signals are an intrusion.
    let mut empty = House::new(&[]);
    for (device, ms) in interference {
        empty.event(DAY.plus_millis(ms), Some(device), lqi_drop());
    }
    empty.event(DAY.plus_secs(30), Some("cam-garden"), camera_lost());
    empty.event(DAY.plus_secs(60), Some("door-front"), EventKind::Contact { open: true });
    empty.tick(DAY.plus_secs(63));
    assert_eq!(empty.rules_opened(), ["KC-001"]);
}

#[test]
fn a_spoofed_arrival_does_not_excuse_a_forced_lock() {
    let mut house = House::new(&[]);
    house.event(NIGHT.minus(std::time::Duration::from_secs(30)), None, presence("Deniz", true));
    for (ms, device, kind) in intrusion() {
        house.event(NIGHT.plus_millis(ms), device, kind);
    }
    house.tick(NIGHT.plus_secs(80));
    assert!(house.standing().iter().any(|i| i.rule == "KC-001"));
}

#[test]
fn evidence_outside_the_window_does_not_count() {
    let mut house = House::new(&["Deniz"]);
    house.event(DAY, Some("plug-coffee"), arp_spoof());
    house.tick(DAY.plus_secs(601));
    house.event(DAY.plus_secs(602), Some("plug-coffee"), port_scan());
    assert!(house.opened.is_empty());
}

#[test]
fn containment_rollback_and_quiet_drive_the_incident_status() {
    let mut house = House::new(&["Deniz"]);
    house.event(DAY, Some("plug-coffee"), arp_spoof()).event(
        DAY.plus_secs(8),
        Some("plug-coffee"),
        port_scan(),
    );
    let id = house.opened[0].id.clone();
    let request = house.actions.iter().find(|a| a.kind == ActionKind::Quarantine).unwrap().clone();
    let status = |h: &House| h.brain.incident(&id).unwrap().status;

    let applied = ActionStatus::Applied { driver: "test".into(), expires_at: Some(DAY.plus_secs(3600)) };
    house.act(ActionRecord::new(request.clone(), applied.clone(), DAY.plus_secs(9)));
    assert_eq!(status(&house), IncidentStatus::Contained);
    let rolled = ActionStatus::RolledBack { cause: action::RollbackCause::Operator };
    house.act(ActionRecord::new(request.clone(), rolled, DAY.plus_secs(20)));
    assert_eq!(status(&house), IncidentStatus::Open);
    assert_eq!(house.brain.threat_level(), Severity::Critical);
    house.act(ActionRecord::new(request, applied, DAY.plus_secs(30)));
    house.tick(DAY.plus_secs(700));
    assert_eq!(status(&house), IncidentStatus::Resolved);
    assert_eq!(house.brain.incident(&id).unwrap().actions.len(), 1);
}

#[test]
fn dismissal_mutes_the_chain_and_raises_the_bar() {
    let mut house = House::new(&["Deniz"]);
    house.event(DAY, Some("plug-coffee"), arp_spoof()).event(
        DAY.plus_secs(8),
        Some("plug-coffee"),
        port_scan(),
    );
    let first = house.opened[0].clone();
    assert!(house.brain.close(&first.id, true, "admin", DAY.plus_secs(10)).is_some());
    assert!(house.brain.close(&first.id, true, "admin", DAY.plus_secs(10)).is_none(), "already closed");
    house.event(DAY.plus_secs(20), Some("plug-coffee"), arp_spoof()).event(
        DAY.plus_secs(22),
        Some("plug-coffee"),
        port_scan(),
    );
    assert_eq!(house.opened.len(), 1, "muted for ten minutes");

    let later = DAY.plus_secs(2_000);
    house.event(later, Some("plug-coffee"), arp_spoof()).event(
        later.plus_secs(5),
        Some("plug-coffee"),
        port_scan(),
    );
    let second = house.opened.last().unwrap();
    assert_eq!(house.opened.len(), 2);
    assert!((first.score_db - second.score_db - 6.0).abs() < 1e-9);
}

#[test]
fn maintenance_window_silences_physical_chains() {
    let mut house = House::new(&["Deniz"]);
    house.brain.set_maintenance(Some(NIGHT.plus_secs(3600)), "admin", NIGHT);
    for (ms, device, kind) in intrusion().into_iter().filter(|(_, _, k)| !matches!(k, EventKind::Lock { .. }))
    {
        house.event(NIGHT.plus_millis(ms), device, kind);
    }
    house.tick(NIGHT.plus_secs(80));
    assert!(house.opened.is_empty(), "{:?}", house.rules_opened());
}

#[test]
fn state_survives_a_restart() {
    let mut house = House::new(&["Deniz"]);
    house.event(DAY, Some("plug-coffee"), arp_spoof()).event(
        DAY.plus_secs(8),
        Some("plug-coffee"),
        port_scan(),
    );
    house.brain.set_trust(&"stranger".into(), TrustLevel::Trusted, "admin", DAY).unwrap();
    let json = serde_json::to_string(&house.brain.export_state()).unwrap();

    let mut fresh = House::new(&[]);
    fresh.brain.restore_state(serde_json::from_str(&json).unwrap());
    assert!(fresh.brain.context().shield_active());
    assert_eq!(fresh.brain.incidents().count(), 1);
    assert_eq!(fresh.brain.registry().get(&"stranger".into()).unwrap().trust, TrustLevel::Trusted);
    fresh.event(NIGHT.plus_secs(86_400), Some("cam-living"), exfiltration(false));
    fresh.event(NIGHT.plus_secs(86_401), Some("cam-living"), deviation());
    assert_eq!(fresh.opened.last().unwrap().id.as_str(), "KB-000002", "identifiers continue");
}

/// The usual first evening: KALE has seen the phone, then its owner adds it to the file. The old
/// entry must not come back and hide the protection.
#[test]
fn a_stranger_named_in_the_file_becomes_one_device_and_the_newer_decision_on_trust_wins() {
    let device = |id: &str, mac: [u8; 6], trust| {
        let mut d = Device::new(id, LocalizedText::same(id), DeviceClass::Phone);
        (d.mac, d.ip, d.trust) = (Some(MacAddr(mac)), Some(ip("192.168.1.60")), trust);
        d
    };
    let (phone, guest) = ([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]);
    let (stranger, other) = (DeviceId::from_mac(MacAddr(phone)), DeviceId::from_mac(MacAddr(guest)));
    let mut house = House::new(&[]);
    house.brain.registry_mut().upsert(device(stranger.as_str(), phone, TrustLevel::Unknown));
    house.brain.registry_mut().upsert(device(other.as_str(), guest, TrustLevel::Unknown));
    house.brain.set_trust(&"cam-living".into(), TrustLevel::Admin, "admin", DAY).unwrap();

    let restart = |state: BrainState, trust| {
        let devices = registry().iter().cloned().chain([device("phone", phone, trust)]).collect::<Vec<_>>();
        let mut fresh =
            House::with_devices(&[], RuleSet::builtin().unwrap(), DeviceRegistry::new(devices, []));
        fresh.brain.restore_state(state);
        fresh.brain
    };
    let brain = restart(house.brain.export_state(), TrustLevel::Trusted);
    let find = |id: &DeviceId| brain.registry().get(id).unwrap().clone();
    assert_eq!(brain.registry().by_mac(MacAddr(phone)).unwrap().id.as_str(), "phone");
    assert_eq!(brain.registry().by_ip(ip("192.168.1.60")).unwrap().id.as_str(), "phone");
    assert_eq!(brain.registry().iter().filter(|d| d.mac == Some(MacAddr(phone))).count(), 1);
    assert_eq!(find(&stranger).id.as_str(), "phone", "old records still find it");
    assert_eq!(find(&other).ip, None, "addresses in the file come first");
    assert_eq!(find(&"cam-living".into()).trust, TrustLevel::Admin, "chosen in the panel");

    // Then the file changes, which is the newer decision. What the panel said elsewhere still holds.
    let brain = restart(brain.export_state(), TrustLevel::Admin);
    for id in ["phone", "cam-living"] {
        assert_eq!(brain.registry().get(&id.into()).unwrap().trust, TrustLevel::Admin, "{id}");
    }
}

#[test]
fn operator_rules_extend_and_override_the_builtin_set() {
    let mut rules = RuleSet::builtin().unwrap();
    let count = rules.iter().count();
    let custom = r#"
        [[rule]]
        id = "HOME-1"
        title = { tr = "Garaj", en = "Garage" }
        why = { tr = "x", en = "x" }
        severity = "low"
        scope = "site"
        window_s = 60
        prior_db = 0.0
        [[rule.stage]]
        id = "open"
        label = { tr = "x", en = "x" }
        clause = [{ event = "contact", eq = { open = true }, db = 12.0 }]
    "#;
    rules.extend(RuleSet::parse(custom).unwrap()).unwrap();
    assert_eq!(rules.iter().count(), count + 1);
    assert!(RuleSet::parse(&custom.replace("window_s = 60", "window_s = 0")).is_err());
    assert!(RuleSet::parse(&custom.replace("event = \"contact\"", "event = \"nonsense\"")).is_err());
    assert!(RuleSet::parse(&custom.replace("severity", "severty")).is_err(), "typos must not pass silently");
}

/// The rule in config/rules.d is documentation that people copy, so it has to work.
/// On the first day every device is new. That says nothing about any of them.
#[test]
fn being_new_counts_against_a_device_except_on_the_first_day() {
    let alarm = |inventory: bool| {
        let mut house = House::new(&["Deniz"]);
        let mac = MacAddr([2, 0, 0, 0, 0, 9]);
        let newcomer = EventKind::RogueDevice { mac, ip: None, vendor: None, randomized: true, inventory };
        house.event(DAY, Some("stranger"), newcomer);
        house.event(DAY.plus_secs(60), Some("stranger"), port_scan());
        house.rules_opened().contains(&"KC-007")
    };
    assert!(alarm(false));
    assert!(!alarm(true));
}

#[test]
fn the_example_house_rule_does_what_it_promises() {
    let example = RuleSet::parse(include_str!("../../../config/rules.d/ornek-example.toml")).unwrap();
    let play = |residents: &[&str], apart_s: i64| {
        let mut rules = RuleSet::builtin().unwrap();
        rules.extend(example.clone()).unwrap();
        let mut house = House::with_rules(residents, rules);
        let stranger = EventKind::RogueDevice {
            mac: MacAddr([2, 0, 0, 0, 0, 9]),
            ip: None,
            vendor: None,
            randomized: true,
            inventory: false,
        };
        house.event(DAY, Some("window-living"), EventKind::Contact { open: true });
        house.event(DAY.plus_secs(apart_s), Some("stranger"), stranger);
        house.rules_opened().contains(&"EV-001")
    };
    assert!(play(&[], 120), "empty house, both within minutes");
    assert!(!play(&["Deniz"], 120), "somebody opened a window at home");
    assert!(!play(&[], 1200), "too far apart");
}

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::with_cases(128) })]

    /// Adapters deliver with different delays. The verdict must not depend on arrival order.
    #[test]
    fn verdict_is_independent_of_arrival_order(order in Just((0..intrusion().len()).collect::<Vec<_>>()).prop_shuffle()) {
        let events = intrusion();
        let mut house = House::new(&["Deniz"]);
        for i in order {
            let (ms, device, kind) = events[i].clone();
            house.event(NIGHT.plus_millis(ms), device, kind);
        }
        house.tick(NIGHT.plus_secs(80));
        let standing = house.standing();
        prop_assert_eq!(standing.len(), 1);
        prop_assert_eq!(standing[0].rule.as_str(), "KC-001");
        prop_assert_eq!(standing[0].evidence.len(), events.len(), "every signal is part of the explanation");
    }

    /// Everyday noise: any mix of harmless events, at any time, in any order, stays silent.
    #[test]
    fn harmless_noise_never_raises_an_incident(
        steps in prop::collection::vec((0usize..10, 0i64..600_000), 1..200),
        start_hour in 0i64..24,
    ) {
        let mut house = House::new(&["Deniz"]);
        let mut ts = NIGHT.plus_secs(start_hour * 3600);
        for (what, gap) in steps {
            ts = ts.plus_millis(gap);
            let (device, kind) = match what {
                0 => (Some("motion-hall"), EventKind::Motion { active: true }),
                1 => (Some("motion-hall"), EventKind::Motion { active: false }),
                2 => (Some("door-front"), EventKind::Contact { open: true }),
                3 => (Some("door-front"), EventKind::Contact { open: false }),
                4 => (Some("window-bed"), lqi_drop()),
                5 => (None, EventKind::Doorbell),
                6 => (Some("lock-front"), lock(LockState::Unlocked, LockMethod::Manual)),
                7 => (Some("cam-door"), EventKind::CameraDetection {
                    label: ObjectLabel::PersonWithPackage, situation: Situation::Courier, confidence: 0.9,
                    rationale: LocalizedText::default(), engine: "test".into(),
                }),
                8 => (Some("nas"), exfiltration(true)),
                _ => (None, presence("Ada", what % 2 == 1)),
            };
            house.event(ts, device, kind).tick(ts.plus_secs(3));
        }
        prop_assert!(house.opened.is_empty(), "{:?}", house.rules_opened());
    }
}
