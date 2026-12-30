#![allow(clippy::unwrap_used)]
//! The proof that KALE works: raw signals in, verdicts and countermeasures out.

use kale_core::{dna::DnaProfile, rules::RuleSet};
use kale_physical::vault::{MasterKey, Vault};
use kale_sim::{Chaos, Harness, HarnessOptions, House, Scenario, ScenarioReport, run_drill, train};
use parking_lot::Mutex;
use std::sync::{Arc, OnceLock};

const START: kale_core::Timestamp = kale_core::Timestamp(1_798_426_800_000);

/// Three ordinary days, lived once and shared by all tests.
fn experience() -> Vec<DnaProfile> {
    static DNA: OnceLock<Vec<DnaProfile>> = OnceLock::new();
    DNA.get_or_init(|| {
        std::thread::spawn(|| {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            runtime.block_on(train(3, 11, START)).unwrap()
        })
        .join()
        .unwrap()
    })
    .clone()
}

fn options(seed: u64) -> HarnessOptions {
    HarnessOptions::new(seed, RuleSet::builtin().unwrap(), experience())
}

fn explain(report: &ScenarioReport) -> String {
    let failed: Vec<_> =
        report.checks.iter().filter(|c| !c.passed).map(|c| format!("{}: {}", c.name.en, c.detail)).collect();
    format!("{failed:?}\nincidents {:?}", report.incidents)
}

/// Who was on the other end of an incident.
fn counterparts(harness: &Harness, rule: &str) -> Vec<String> {
    let incident = harness.incidents.values().find(|i| i.rule == rule).expect(rule);
    let mut found: Vec<_> = incident.evidence.iter().filter_map(|e| e.counterpart.clone()).collect();
    found.sort();
    found.dedup();
    found
}

#[tokio::test]
async fn silent_camera_leak_is_cut_off() {
    let mut harness = Harness::new(options(1)).unwrap();
    let report = harness.run_scenario(Scenario::SilentCameraLeak).await;
    println!("{report:#?}");
    assert!(report.passed, "{}", explain(&report));
    assert_eq!(counterparts(&harness, "KC-002"), ["203.0.113.66"], "the incident names the receiver");
}

#[tokio::test]
async fn jamming_and_break_in_are_seen_as_one_attack() {
    let dir = tempfile::tempdir().unwrap();
    let vault =
        Arc::new(Mutex::new(Vault::open(dir.path(), MasterKey::from_bytes([3; 32]), 1 << 30).unwrap()));
    let mut harness = Harness::new(HarnessOptions { vault: Some(vault.clone()), ..options(2) }).unwrap();
    let report = harness.run_scenario(Scenario::RfJamBreakIn).await;
    println!("{report:#?}");
    assert!(report.passed, "{}", explain(&report));

    // The early warning came first and was folded into the full picture.
    let decisive = harness.incidents.values().find(|i| i.rule == "KC-001").unwrap();
    let warning = harness.incidents.values().find(|i| i.rule == "KC-004").expect("early warning");
    assert!(warning.opened_at < decisive.opened_at);
    assert_eq!(warning.merged_into.as_ref(), Some(&decisive.id));
    // The recording begins before the alarm, decrypts, and shows the person because the glass was broken.
    let vault = vault.lock();
    let of = |id| {
        vault
            .list()
            .find(move |c| c.camera.as_str() == "cam-door" && c.incident.as_ref() == Some(id))
            .expect("door clip")
            .clone()
    };
    assert!(of(&warning.id).masked, "an early warning does not lift the Privacy Shield");
    let clip = of(&decisive.id);
    assert!(!clip.masked && clip.frames.len() > 40, "{} frames, masked {}", clip.frames.len(), clip.masked);
    assert_eq!(vault.load(&clip.id).unwrap().frames.len(), clip.frames.len());
    let bundle = harness.orchestrator.engine_mut().brain_mut().export_bundle(&decisive.id).unwrap().unwrap();
    assert!(kale_core::ledger::verify_bundle(&bundle, None).is_ok());
}

#[tokio::test]
async fn hijacked_plug_is_quarantined() {
    let mut harness = Harness::new(options(3)).unwrap();
    let report = harness.run_scenario(Scenario::IotLateral).await;
    println!("{report:#?}");
    assert!(report.passed, "{}", explain(&report));
    let victims = counterparts(&harness, "KC-003");
    let address = |id| House::host(id).ip.to_string();
    assert!(victims.contains(&address("gateway")), "the impersonated gateway: {victims:?}");
    assert!(victims.contains(&address("nas")), "the scanned NAS: {victims:?}");
}

#[tokio::test]
async fn an_innocent_day_stays_silent() {
    let report = Harness::new(options(4)).unwrap().run_scenario(Scenario::InnocentDay).await;
    println!("{report:#?}");
    assert!(report.passed, "{}", explain(&report));
}

/// Runs one simulation per seed, spread over all cores.
fn for_each_seed(
    seeds: std::ops::Range<u64>,
    run: impl Fn(u64) -> ScenarioReport + Sync,
) -> Vec<(u64, ScenarioReport)> {
    let workers = std::thread::available_parallelism().map_or(4, usize::from).min(10);
    let next = std::sync::atomic::AtomicU64::new(seeds.start);
    let results = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    let seed = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if seed >= seeds.end {
                        break;
                    }
                    let report = run(seed);
                    results.lock().push((seed, report));
                }
            });
        }
    });
    results.into_inner()
}

fn play(options: HarnessOptions, scenario: Scenario) -> ScenarioReport {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async { Harness::new(options).unwrap().run_scenario(scenario).await })
}

/// The attacker improvises: different timing, order, tools and victims. The link is bad: signals
/// get lost, doubled, swapped and carry wrong timestamps. Every attack must still be caught.
#[test]
fn every_improvised_attack_is_caught_over_an_unreliable_link() {
    experience();
    for scenario in [Scenario::SilentCameraLeak, Scenario::RfJamBreakIn, Scenario::IotLateral] {
        let results = for_each_seed(100..124, |seed| {
            let chaos = Chaos { seed, loss: 0.03, duplicates: 0.03, skew_ms: 400 };
            play(HarnessOptions { chaos: Some(chaos), improvise: true, ..options(seed) }, scenario)
        });
        assert_eq!(results.len(), 24);
        let missed: Vec<_> = results
            .iter()
            .filter(|(_, r)| !r.passed)
            .map(|(s, r)| format!("seed {s}: {}", explain(r)))
            .collect();
        assert!(missed.is_empty(), "{scenario:?}: {} of 24 failed\n{}", missed.len(), missed.join("\n"));
        let slowest = results.iter().filter_map(|(_, r)| r.detected_after_s).fold(0.0, f64::max);
        println!("{scenario:?}: 24/24, slowest detection {slowest:.0} s");
    }
}

/// Zero false alarms is not a lucky seed: weeks of different ordinary days stay silent.
#[test]
fn weeks_of_innocent_days_raise_no_alarm() {
    experience();
    let results = for_each_seed(200..221, |seed| play(options(seed), Scenario::InnocentDay));
    let noisy: Vec<_> =
        results.iter().filter(|(_, r)| !r.passed).map(|(s, r)| format!("seed {s}: {}", explain(r))).collect();
    assert!(noisy.is_empty(), "{} of 21 days\n{}", noisy.len(), noisy.join("\n"));
    println!(
        "21 days, {} events, {} raw signals, 0 alarms",
        results.iter().map(|(_, r)| r.events).sum::<u64>(),
        results.iter().map(|(_, r)| r.signals).sum::<u64>()
    );
}

/// Microwave noise, a rebooting camera, wind and a door that opens, all at once and over a bad link.
#[test]
fn unlucky_days_stay_silent_too() {
    experience();
    let results = for_each_seed(300..314, |seed| {
        let chaos = Chaos { seed, loss: 0.02, duplicates: 0.02, skew_ms: 400 };
        play(HarnessOptions { unlucky: true, chaos: Some(chaos), ..options(seed) }, Scenario::InnocentDay)
    });
    let noisy: Vec<_> =
        results.iter().filter(|(_, r)| !r.passed).map(|(s, r)| format!("seed {s}: {}", explain(r))).collect();
    assert!(noisy.is_empty(), "{} of 14 days\n{}", noisy.len(), noisy.join("\n"));
}

#[tokio::test]
async fn the_drill_notices_a_broken_rule_set() {
    let good = run_drill(&RuleSet::builtin().unwrap(), 5).await.unwrap();
    assert!(good.iter().all(|r| r.passed), "{}", good.iter().map(explain).collect::<Vec<_>>().join("\n"));
    // An operator override that makes the lateral movement chain unreachable.
    let mut rules = RuleSet::builtin().unwrap();
    let broken = r#"
        [[rule]]
        id = "KC-003"
        title = { tr = "x", en = "x" }
        why = { tr = "x", en = "x" }
        severity = "critical"
        scope = "device"
        window_s = 600
        prior_db = -400.0
        [[rule.stage]]
        id = "s"
        label = { tr = "x", en = "x" }
        clause = [{ event = "arp_spoof", db = 1.0 }]
    "#;
    rules.extend(RuleSet::parse(broken).unwrap()).unwrap();
    let bad = run_drill(&rules, 5).await.unwrap();
    let verdicts: Vec<_> = bad.iter().map(|r| (r.scenario, r.passed)).collect();
    assert_eq!(verdicts[2], (Scenario::IotLateral, false));
    assert!(verdicts[0].1 && verdicts[1].1 && verdicts[3].1);
}

/// A much larger run on seeds that were never used for tuning. Takes minutes, so it is part of the
/// full verification only:
///
///   cargo test --release -p kale-sim --test scenarios soak -- --ignored --nocapture
#[test]
#[ignore = "long soak run"]
fn soak_on_unseen_seeds() {
    experience();
    let chaos = |seed| Some(Chaos { seed, loss: 0.03, duplicates: 0.03, skew_ms: 400 });
    let mut failures = Vec::new();
    let mut tally = |name: &str, results: Vec<(u64, ScenarioReport)>| {
        let bad: Vec<_> = results
            .iter()
            .filter(|(_, r)| !r.passed)
            .map(|(s, r)| format!("{name} seed {s}: {}", explain(r)))
            .collect();
        println!("SOAK {name}: {}/{} passed", results.len() - bad.len(), results.len());
        failures.extend(bad);
    };
    for scenario in [Scenario::SilentCameraLeak, Scenario::RfJamBreakIn, Scenario::IotLateral] {
        let run =
            |seed| play(HarnessOptions { chaos: chaos(seed), improvise: true, ..options(seed) }, scenario);
        tally(&format!("{scenario:?}"), for_each_seed(10_000..10_150, run));
    }
    tally("ordinary days", for_each_seed(20_000..20_150, |seed| play(options(seed), Scenario::InnocentDay)));
    let unlucky = |seed| {
        play(HarnessOptions { unlucky: true, chaos: chaos(seed), ..options(seed) }, Scenario::InnocentDay)
    };
    tally("unlucky days", for_each_seed(30_000..30_150, unlucky));
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
