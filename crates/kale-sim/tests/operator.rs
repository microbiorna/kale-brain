#![allow(clippy::unwrap_used)]
//! What an operator can do, and what KALE refuses to do, on a running house.

use axum::{Json, Router, routing::post};
use kale_core::{
    ActionKind, ActionRecord, ActionStatus, DeviceId, EventKind, IncidentStatus, LocalizedText, MacAddr,
    ShieldPolicy, Timestamp, TrustLevel,
    action::RollbackCause,
    device::Point,
    event::{AcousticClass, Situation},
    rules::RuleSet,
};
use kale_egress::{EgressPolicy, LocalHttp};
use kale_engine::{Command, CommandError, DevicePatch, SensorInput, Update};
use kale_physical::{
    acoustic::synth,
    privacy::Disposition,
    vault::{MasterKey, Vault},
    vision::vlm::{Vlm, VlmConfig},
};
use kale_sim::{Detail, Harness, HarnessOptions, House, Scenario, train};
use parking_lot::Mutex;
use serde_json::json;
use std::{sync::Arc, time::Duration};

/// Monday 28 December 2026, 06:00 in Istanbul.
const START: Timestamp = Timestamp(1_798_426_800_000);

fn options(seed: u64) -> HarnessOptions {
    HarnessOptions::new(seed, RuleSet::builtin().unwrap(), vec![])
}

fn block(device: &str, ttl: u32) -> Command {
    Command::Enforce { action: ActionKind::BlockInternet, device: Some(device.into()), ttl_s: Some(ttl) }
}

fn action(updates: &[Update]) -> ActionRecord {
    updates
        .iter()
        .find_map(|u| if let Update::Action(a) = u { Some((**a).clone()) } else { None })
        .expect("an action")
}

#[tokio::test]
async fn blocks_by_hand_are_reversible_and_respect_protected_devices() {
    let mut h = Harness::new(options(1)).unwrap();
    h.run_until(START.plus_secs(60)).await;
    let tv = House::host("tv").mac;
    let record = action(&h.orchestrator.command(block("tv", 600)).await.unwrap());
    assert!(matches!(record.status, ActionStatus::Applied { .. }) && record.request.by == "operator");
    assert!(record.detail.iter().any(|l| l.contains("add element inet kale nowan_mac")));
    assert!(h.switch().lock().is_offline(tv));
    assert_eq!(h.orchestrator.blocks().len(), 1);

    let released = action(
        &h.orchestrator.command(Command::Release { action: record.request.id.clone() }).await.unwrap(),
    );
    assert_eq!(released.status, ActionStatus::RolledBack { cause: RollbackCause::Operator });
    assert!(!h.switch().lock().is_offline(tv));
    assert!(matches!(
        h.orchestrator.command(Command::Release { action: record.request.id }).await,
        Err(CommandError::NotFound(_))
    ));

    // The block ends by itself in event time.
    h.orchestrator.command(block("tv", 30)).await.unwrap();
    h.run_until(START.plus_secs(100)).await;
    assert!(!h.switch().lock().is_offline(tv));
    assert!(
        h.actions.iter().any(|a| a.status == ActionStatus::RolledBack { cause: RollbackCause::TtlExpired })
    );

    for protected in ["gateway", "laptop", "kale", "phone-deniz"] {
        let refused = action(&h.orchestrator.command(block(protected, 60)).await.unwrap());
        assert!(matches!(refused.status, ActionStatus::Denied { .. }), "{protected}");
    }
    assert!(matches!(h.orchestrator.command(block("ghost", 60)).await, Err(CommandError::NotFound(_))));

    // Until further notice.
    let kept = action(&h.orchestrator.command(block("tv", 60)).await.unwrap()).request.id;
    h.orchestrator.command(Command::MakePermanent { action: kept }).await.unwrap();
    h.run_until(START.plus_secs(400)).await;
    assert!(h.switch().lock().is_offline(tv));
}

#[tokio::test]
async fn the_kill_switch_cuts_every_gadget_and_locks_the_doors() {
    let mut h = Harness::new(options(2)).unwrap();
    h.run_until(START.plus_secs(30)).await;
    let lockdown = Command::Enforce { action: ActionKind::Lockdown, device: None, ttl_s: Some(900) };
    let updates = h.orchestrator.command(lockdown).await.unwrap();
    let id = action(&updates).request.id.clone();
    let late = h.orchestrator.settle().await;
    assert!(late.iter().any(|u| matches!(u, Update::Action(a) if a.request.kind == ActionKind::LockDoors && matches!(a.status, ActionStatus::Applied { .. }))));
    {
        let switch = h.switch();
        let switch = switch.lock();
        for gadget in
            ["cam-door", "cam-living", "tv", "speaker", "plug-coffee", "thermostat", "vacuum", "printer"]
        {
            assert!(switch.is_offline(House::host(gadget).mac), "{gadget}");
        }
        for spared in ["nas", "laptop", "phone-ada", "gateway", "kale"] {
            assert!(!switch.is_offline(House::host(spared).mac), "{spared}");
        }
    }
    h.orchestrator.command(Command::Release { action: id }).await.unwrap();
    assert!(!h.switch().lock().is_offline(House::host("tv").mac));
}

#[tokio::test]
async fn the_siren_sounds_until_it_is_silenced_or_runs_out() {
    let mut h = Harness::new(options(12)).unwrap();
    h.run_until(START.plus_secs(30)).await;
    assert_eq!(h.orchestrator.siren_until(), None);
    let sound = Command::Enforce { action: ActionKind::SoundSiren, device: None, ttl_s: None };
    h.orchestrator.command(sound.clone()).await.unwrap();
    h.orchestrator.settle().await;
    h.run_until(START.plus_secs(32)).await;
    assert!(h.switch().lock().siren_is_on());
    assert_eq!(h.orchestrator.pulse().siren_until, h.orchestrator.siren_until());
    assert!(h.orchestrator.siren_until().unwrap() > START.plus_secs(180));

    h.orchestrator.command(Command::SilenceSiren).await.unwrap();
    h.run_until(START.plus_secs(34)).await;
    assert!(!h.switch().lock().siren_is_on());
    assert_eq!(h.orchestrator.siren_until(), None);

    h.orchestrator.command(sound).await.unwrap();
    h.orchestrator.settle().await;
    h.run_until(START.plus_secs(260)).await;
    assert_eq!(h.orchestrator.siren_until(), None, "sirens stop by themselves");
}

#[tokio::test]
async fn doors_are_never_locked_during_a_fire() {
    let mut h = Harness::new(options(3)).unwrap();
    h.run_until(START.plus_secs(30)).await;
    let pcm = Arc::new(synth::render(AcousticClass::SmokeAlarm, 1, 0.8, 0.01));
    h.orchestrator
        .feed(SensorInput::Audio { ts: START.plus_secs(31), microphone: "mic-hall".into(), pcm })
        .await;
    let lock = Command::Enforce { action: ActionKind::LockDoors, device: None, ttl_s: None };
    let record = action(&h.orchestrator.command(lock.clone()).await.unwrap());
    assert!(
        matches!(&record.status, ActionStatus::Denied { reason } if reason.en.contains("Life safety")),
        "{record:?}"
    );
    // A quarter of an hour later the house may be secured again.
    h.run_until(START.plus_secs(31 + 16 * 60)).await;
    h.orchestrator.command(lock).await.unwrap();
    let done = h.orchestrator.settle().await;
    assert!(matches!(action(&done).status, ActionStatus::Applied { .. }));
}

/// A detector reports smoke once, at the beginning. The fire may last much longer.
#[tokio::test]
async fn doors_stay_unlocked_for_as_long_as_a_detector_sounds() {
    let mut h = Harness::new(options(3)).unwrap();
    let report = |s: i64, smoke: bool| SensorInput::Mqtt {
        ts: START.plus_secs(s),
        topic: "zigbee2mqtt/kitchen smoke".into(),
        payload: serde_json::to_vec(&json!({ "smoke": smoke, "battery": 91 })).unwrap().into(),
    };
    let lock = || Command::Enforce { action: ActionKind::LockDoors, device: None, ttl_s: None };
    let refused = |record: ActionRecord| matches!(record.status, ActionStatus::Denied { reason } if reason.en.contains("Life safety"));

    h.run_until(START.plus_secs(30)).await;
    let quiet = h.orchestrator.feed(report(31, false)).await;
    assert!(!quiet.iter().any(|u| matches!(u, Update::Event(_))), "nothing burns, nothing is written down");
    h.orchestrator.feed(report(40, true)).await;
    h.run_until(START.plus_secs(50 * 60)).await;
    assert!(refused(action(&h.orchestrator.command(lock()).await.unwrap())), "it still burns");

    // KALE restarts in the middle of it.
    let saved = serde_json::to_string(&h.orchestrator.export_state()).unwrap();
    let now = START.plus_secs(50 * 60);
    let mut h = Harness::new(HarnessOptions { start: now, ..options(4) }).unwrap();
    h.orchestrator.restore_state(serde_json::from_str(&saved).unwrap(), now).await;
    h.run_until(START.plus_secs(51 * 60)).await;
    assert!(refused(action(&h.orchestrator.command(lock()).await.unwrap())), "a restart puts out no fire");

    h.orchestrator.feed(report(52 * 60, false)).await;
    h.run_until(START.plus_secs(66 * 60)).await;
    assert!(
        refused(action(&h.orchestrator.command(lock()).await.unwrap())),
        "fourteen minutes after the end"
    );
    h.run_until(START.plus_secs(68 * 60)).await;
    h.orchestrator.command(lock()).await.unwrap();
    assert!(matches!(action(&h.orchestrator.settle().await).status, ActionStatus::Applied { .. }));
}

#[tokio::test]
async fn cameras_look_away_while_people_are_home() {
    let mut h = Harness::new(options(4)).unwrap();
    h.set_detail(Detail::Live);
    h.run_until(START.plus_secs(8)).await;
    let (indoor, outdoor): (DeviceId, DeviceId) = ("cam-living".into(), "cam-garden".into());
    let engine = h.orchestrator.engine();
    assert!(engine.context().shield_active(), "Deniz and Ada are home at six in the morning");
    assert_eq!(engine.disposition(&indoor), Disposition::Blackout);
    assert!(engine.camera_image(&indoor).is_none());
    assert_eq!(engine.disposition(&outdoor), Disposition::MaskPeople);
    let (_, picture) = engine.camera_image(&outdoor).expect("outdoor cameras stay on");
    // The neighbour's window is black in every mode.
    assert_eq!(picture.data()[(picture.height() / 3) * picture.width() + 20], 0);

    h.orchestrator.command(Command::SetShield { policy: ShieldPolicy::Off }).await.unwrap();
    assert!(h.orchestrator.engine().camera_image(&indoor).is_some());
    h.orchestrator.command(Command::SetShield { policy: ShieldPolicy::On }).await.unwrap();
    assert!(h.orchestrator.engine().camera_image(&indoor).is_none());
    let snapshot = serde_json::to_value(h.orchestrator.snapshot()).unwrap();
    assert_eq!(snapshot["shield_active"], true);
    assert_eq!(snapshot["devices"].as_array().unwrap().len(), 34);
}

#[tokio::test]
async fn proposals_wait_for_an_operator() {
    // With the shield forced off this is not a privacy breach, so cutting the camera is only proposed.
    let dna = train(3, 11, START).await.unwrap();
    let mut h = Harness::new(HarnessOptions { dna, ..options(5) }).unwrap();
    h.orchestrator.command(Command::SetShield { policy: ShieldPolicy::Off }).await.unwrap();
    h.run_scenario(Scenario::SilentCameraLeak).await;
    let incident = h.incidents.values().find(|i| i.rule == "KC-012").expect("still noticed").clone();
    assert_eq!(incident.status, IncidentStatus::Open);
    let camera = House::host("cam-living").mac;
    assert!(!h.switch().lock().is_offline(camera));
    let proposal =
        incident.actions.iter().find(|a| a.status == ActionStatus::Proposed).unwrap().request.id.clone();
    h.orchestrator.command(Command::Approve { action: proposal.clone() }).await.unwrap();
    assert!(h.switch().lock().is_offline(camera));
    let status = h.orchestrator.engine().brain().incident(&incident.id).unwrap().status;
    assert_eq!(status, IncidentStatus::Contained);
    assert!(h.orchestrator.command(Command::Approve { action: proposal }).await.is_err(), "only once");

    // Marking it as a false alarm closes it.
    h.orchestrator
        .command(Command::CloseIncident { incident: incident.id.clone(), false_alarm: true })
        .await
        .unwrap();
    assert_eq!(
        h.orchestrator.engine().brain().incident(&incident.id).unwrap().status,
        IncidentStatus::Dismissed
    );
    assert!(
        h.orchestrator
            .command(Command::CloseIncident { incident: incident.id, false_alarm: true })
            .await
            .is_err()
    );
}

#[tokio::test]
async fn devices_can_be_vouched_for_renamed_and_relearned() {
    let dna = train(2, 11, START).await.unwrap();
    let mut h = Harness::new(HarnessOptions { dna, ..options(6) }).unwrap();
    // The guest arrives in the evening and is a stranger at first.
    h.run_until(START.plus_secs(13 * 3600 + 1800)).await;
    let guest = h
        .orchestrator
        .engine()
        .registry()
        .iter()
        .find(|d| d.name.tr == "misafir-telefonu")
        .expect("guest")
        .id
        .clone();
    let get = |h: &Harness, id: &DeviceId| h.orchestrator.engine().registry().get(id).unwrap().clone();
    assert_eq!(get(&h, &guest).trust, TrustLevel::Unknown);
    h.orchestrator
        .command(Command::SetTrust { device: guest.clone(), trust: TrustLevel::Trusted })
        .await
        .unwrap();
    let patch = DevicePatch {
        name: Some(LocalizedText::same("Ece'nin telefonu")),
        zone: Some("living".into()),
        ..DevicePatch::default()
    };
    h.orchestrator.command(Command::UpdateDevice { device: guest.clone(), patch }).await.unwrap();
    let entry = get(&h, &guest);
    assert_eq!(
        (entry.trust, entry.name.en.as_str(), entry.zone.unwrap().as_str()),
        (TrustLevel::Trusted, "Ece'nin telefonu", "living")
    );
    let nowhere = DevicePatch { zone: Some("attic".into()), ..DevicePatch::default() };
    assert!(h.orchestrator.command(Command::UpdateDevice { device: guest, patch: nowhere }).await.is_err());

    let tv: DeviceId = "tv".into();
    let approve =
        Command::ApproveDestination { device: tv.clone(), destination: "ekranicerik.example".into() };
    h.orchestrator.command(approve).await.unwrap();
    assert!(!h.orchestrator.engine().net().dna().is_unknown_destination(&tv, "ekranicerik.example"));
    h.orchestrator.command(Command::ForgetDna { device: tv.clone() }).await.unwrap();
    assert!(h.orchestrator.engine().net().dna().view(&tv).is_none());
    assert!(h.orchestrator.command(Command::ForgetDna { device: tv }).await.is_err());
    assert!(h.orchestrator.engine().brain().ledger().verify().unwrap().ok);
}

#[tokio::test]
async fn state_survives_a_restart_and_expired_blocks_are_lifted() {
    let dna = train(2, 11, START).await.unwrap();
    let mut h = Harness::new(HarnessOptions { dna, ..options(7) }).unwrap();
    h.run_until(START.plus_secs(120)).await;
    h.orchestrator.command(block("tv", 60)).await.unwrap();
    h.orchestrator.command(block("speaker", 3_600)).await.unwrap();
    h.orchestrator.command(Command::SetShield { policy: ShieldPolicy::On }).await.unwrap();
    // The TV is in the configuration file. What the operator says about it later counts more.
    let tv: DeviceId = "tv".into();
    let edit = |patch| Command::UpdateDevice { device: tv.clone(), patch };
    let spot = Point { x: 400.0, y: 500.0 };
    for patch in [
        DevicePatch { name: Some(LocalizedText::new("Projeksiyon", "Projector")), ..DevicePatch::default() },
        DevicePatch { position: Some(spot), ..DevicePatch::default() },
    ] {
        h.orchestrator.command(edit(patch)).await.unwrap();
    }
    let outside = DevicePatch { position: Some(Point { x: f64::NAN, y: 0.0 }), ..DevicePatch::default() };
    assert!(matches!(h.orchestrator.command(edit(outside)).await, Err(CommandError::Invalid(_))));
    let saved = serde_json::to_string(&h.orchestrator.export_state()).unwrap();

    let later = START.plus_secs(600);
    let mut fresh = Harness::new(HarnessOptions { start: later, ..options(8) }).unwrap();
    let updates = fresh.orchestrator.restore_state(serde_json::from_str(&saved).unwrap(), later).await;
    assert_eq!(action(&updates).status, ActionStatus::RolledBack { cause: RollbackCause::TtlExpired });
    assert!(fresh.switch().lock().is_offline(House::host("speaker").mac));
    assert!(!fresh.switch().lock().is_offline(House::host("tv").mac));
    assert_eq!(fresh.orchestrator.engine().context().shield, ShieldPolicy::On);
    let device = fresh.orchestrator.engine().registry().get(&tv).unwrap();
    assert_eq!((device.name.en.as_str(), device.position), ("Projector", Some(spot)));
    let (before, after) = (h.orchestrator.engine().net().dna(), fresh.orchestrator.engine().net().dna());
    assert_eq!(
        before.view(&"cam-door".into()).unwrap().fingerprint,
        after.view(&"cam-door".into()).unwrap().fingerprint
    );
}

/// The first evening in a real house: KALE has seen a computer, learned its habits and even cut it
/// off. Then its owner adds one line to the file.
#[tokio::test]
async fn a_line_in_the_file_brings_protection_and_keeps_what_was_learned() {
    let dna = train(2, 11, START).await.unwrap();
    let mut h = Harness::new(HarnessOptions { dna, ..options(7) }).unwrap();
    h.run_until(START.plus_secs(60)).await;
    h.orchestrator.command(block("tv", 3_600)).await.unwrap();
    let learned = h.orchestrator.engine().net().dna().profile(&"tv".into()).unwrap().windows;

    // What happened to the TV, told about the laptop before it had a name.
    let laptop = House::host("laptop").mac;
    let stranger = DeviceId::from_mac(laptop);
    let saved = serde_json::to_string(&h.orchestrator.export_state()).unwrap();
    let saved = saved
        .replace("\"tv\"", &json!(stranger).to_string())
        .replace(&House::host("tv").mac.to_string(), &laptop.to_string());
    let mut state: serde_json::Value = serde_json::from_str(&saved).unwrap();
    state["dna"].as_array_mut().unwrap().retain(|profile| profile["device"] != "laptop");

    let now = START.plus_secs(120);
    let mut fresh = Harness::new(HarnessOptions { start: now, ..options(8) }).unwrap();
    let updates = fresh.orchestrator.restore_state(serde_json::from_value(state).unwrap(), now).await;
    assert_eq!(action(&updates).status, ActionStatus::RolledBack { cause: RollbackCause::Protected });
    assert!(!fresh.switch().lock().is_offline(laptop) && fresh.orchestrator.blocks().is_empty());
    let engine = fresh.orchestrator.engine();
    assert_eq!(engine.registry().by_mac(laptop).unwrap().id.as_str(), "laptop");
    assert_eq!(engine.net().dna().profile(&"laptop".into()).unwrap().windows, learned);
    assert!(engine.net().dna().profile(&stranger).is_none());
}

/// The doors do not depend on the network: with nothing to cut off, they are still told to lock.
#[tokio::test]
async fn the_emergency_lock_reaches_the_doors_in_any_case() {
    let mut h = Harness::new(options(1)).unwrap();
    h.run_until(START.plus_secs(60)).await;
    let ids: Vec<DeviceId> = h.orchestrator.engine().registry().iter().map(|d| d.id.clone()).collect();
    for id in &ids {
        h.orchestrator.engine_mut().brain_mut().registry_mut().set_trust(id, TrustLevel::Admin);
    }
    let lockdown = Command::Enforce { action: ActionKind::Lockdown, device: None, ttl_s: None };
    let mut updates = h.orchestrator.command(lockdown).await.unwrap();
    updates.extend(h.orchestrator.settle().await);
    let status = |kind: ActionKind| {
        updates.iter().find_map(|u| match u {
            Update::Action(a) if a.request.kind == kind => Some(a.status.clone()),
            _ => None,
        })
    };
    assert!(matches!(status(ActionKind::Lockdown), Some(ActionStatus::Skipped { .. })));
    assert!(matches!(status(ActionKind::LockDoors), Some(ActionStatus::Applied { .. })));
}

/// "Dry-run changes nothing" is a promise about the whole house: no device loses its network, no door
/// gets a command, no siren sounds, and nobody reads that something was done.
#[tokio::test]
async fn a_dry_run_decides_everything_and_changes_nothing() {
    let mut h = Harness::new(HarnessOptions { dry_run: true, ..options(3) }).unwrap();
    h.run_scenario(Scenario::RfJamBreakIn).await;
    let brain = h.orchestrator.engine().brain();
    let incident = brain.incidents().find(|i| i.rule == "KC-001").expect("the break-in is noticed").clone();
    let state = |kind: &ActionKind| {
        &incident.actions.iter().find(|a| &a.request.kind == kind).expect("an answer").status
    };
    for kind in [ActionKind::IsolateUnknown, ActionKind::LockDoors, ActionKind::SoundSiren] {
        assert!(matches!(state(&kind), ActionStatus::Rehearsed { .. }), "{kind:?}: {:?}", state(&kind));
    }
    assert_eq!(incident.status, IncidentStatus::Open, "nothing has contained it");
    let text = incident.narrative(&brain.context().clock, |_| None);
    assert!(text.en.contains("Rehearsal, not carried out: ") && text.tr.contains("Deneme, uygulanmadı: "));
    let stranger = MacAddr([0x0a, 0x66, 0x13, 0x37, 0, 1]);
    let untouched = |h: &Harness| {
        let switch = h.switch();
        let switch = switch.lock();
        !switch.siren_is_on() && !switch.is_offline(stranger) && !switch.is_quarantined(stranger)
    };
    assert!(untouched(&h) && h.orchestrator.siren_until().is_none());

    // The same goes for what an operator does by hand, including the kill switch.
    for action in [ActionKind::SoundSiren, ActionKind::LockDoors, ActionKind::Lockdown] {
        h.orchestrator.command(Command::Enforce { action, device: None, ttl_s: None }).await.unwrap();
    }
    h.orchestrator.command(Command::SilenceSiren).await.unwrap();
    h.orchestrator.settle().await;
    assert!(untouched(&h) && !h.switch().lock().is_offline(House::host("tv").mac));
    assert!(h.switch().lock().commands().is_empty(), "no lock and no siren has heard anything");
}

/// Trust given in the panel counts at once, also against a block that is already running.
#[tokio::test]
async fn protecting_a_device_in_the_panel_ends_its_block() {
    let mut h = Harness::new(options(1)).unwrap();
    h.run_until(START.plus_secs(60)).await;
    h.orchestrator.command(block("tv", 600)).await.unwrap();
    assert!(h.switch().lock().is_offline(House::host("tv").mac));
    let protect = Command::SetTrust { device: "tv".into(), trust: TrustLevel::Admin };
    let record = action(&h.orchestrator.command(protect).await.unwrap());
    assert_eq!(record.status, ActionStatus::RolledBack { cause: RollbackCause::Protected });
    assert!(!h.switch().lock().is_offline(House::host("tv").mac) && h.orchestrator.blocks().is_empty());
}

#[tokio::test]
async fn the_vision_model_adds_a_second_opinion_to_the_record() {
    let answer = json!({ "situation": "forced_entry", "confidence": 0.95, "reason_tr": "Kişi kilidi zorluyor", "reason_en": "The person is prying the lock" });
    let app = Router::new().route(
        "/api/chat",
        post(move || async move { Json(json!({ "message": { "content": answer.to_string() } })) }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    let http = LocalHttp::new(Arc::new(EgressPolicy::default()), Duration::from_secs(5), None).unwrap();
    let vlm = Vlm::new(http, VlmConfig { url, model: "test-vl".into() });
    let dir = tempfile::tempdir().unwrap();
    let vault =
        Arc::new(Mutex::new(Vault::open(dir.path(), MasterKey::from_bytes([1; 32]), 1 << 30).unwrap()));
    let mut h = Harness::new(HarnessOptions { vlm: Some(vlm), vault: Some(vault), ..options(9) }).unwrap();
    h.run_scenario(Scenario::RfJamBreakIn).await;
    let opinions: Vec<_> = h
        .orchestrator
        .engine()
        .brain()
        .events()
        .filter_map(|e| match &e.kind {
            EventKind::CameraDetection { situation, confidence, engine, rationale, .. }
                if engine == "vlm:test-vl" =>
            {
                Some((*situation, *confidence, rationale.tr.clone()))
            }
            _ => None,
        })
        .collect();
    let (situation, confidence, reason) = opinions.last().expect("an opinion");
    assert_eq!(*situation, Situation::ForcedEntry);
    assert!(*confidence > 0.95 && reason.contains("VLM: Kişi kilidi zorluyor"), "{reason}");
}
