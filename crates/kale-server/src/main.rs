//! `kaled`, the KALE-BRAIN service.

use anyhow::{Context, bail};
use clap::{Args, Parser, Subcommand};
use kale_core::{
    ledger::{EvidenceBundle, FileStore, LedgerSigner, verify_bundle, verify_reader},
    text::Lang,
};
use kale_egress::{EgressPolicy, LocalHttp, Method};
use kale_server::{
    config::{Config, TlsConfig},
    service::{Options, Service},
    sources, starter,
    storage::DataDir,
};
use kale_sim::{ScenarioReport, run_drill};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

#[derive(Parser)]
#[command(name = "kaled", version, about = "KALE-BRAIN: local cyber-physical security brain")]
struct Cli {
    /// Configuration file. Without one, defaults apply.
    #[arg(short, long, global = true, env = "KALE_CONFIG")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run the service.
    Run(RunArgs),
    /// Play all scenarios against the configured rules in a sandbox and report the result.
    Drill {
        #[arg(long, default_value_t = 7)]
        seed: u64,
        #[arg(long)]
        json: bool,
    },
    /// Check the configuration and exit.
    CheckConfig,
    /// Ask the running service whether it is well. For container health checks.
    Health {
        #[arg(long, env = "KALE_LISTEN")]
        listen: Option<SocketAddr>,
        #[arg(long, env = "KALE_DATA_DIR")]
        data: Option<PathBuf>,
    },
    /// Verify the whole event ledger.
    Verify {
        #[arg(long, env = "KALE_DATA_DIR")]
        data: Option<PathBuf>,
    },
    /// Verify an exported evidence bundle. Works without any other KALE data.
    VerifyBundle {
        file: PathBuf,
        /// Public key of the ledger, if known from another source.
        #[arg(long)]
        key: Option<String>,
    },
    /// Analyse a pcap or pcapng file and print what KALE would have noticed.
    Replay { file: PathBuf },
    /// Look for ONVIF cameras on the local network.
    DiscoverCameras {
        #[arg(long, default_value_t = 4)]
        seconds: u64,
    },
    /// Print the operator token.
    Token {
        #[arg(long, env = "KALE_DATA_DIR")]
        data: Option<PathBuf>,
        /// Replace it. Takes effect when the service restarts.
        #[arg(long)]
        rotate: bool,
        /// The token for sensors that deliver data through the API.
        #[arg(long)]
        sensor: bool,
    },
}

#[derive(Args)]
struct RunArgs {
    /// Run on the digital twin instead of the real house.
    #[arg(long, env = "KALE_DEMO")]
    demo: bool,
    #[arg(long, env = "KALE_LISTEN")]
    listen: Option<SocketAddr>,
    #[arg(long, env = "KALE_DATA_DIR")]
    data: Option<PathBuf>,
    #[arg(long, env = "KALE_DASHBOARD_DIR")]
    dashboard: Option<PathBuf>,
    /// Write a first configuration if there is none yet. It watches and changes nothing.
    #[arg(long, env = "KALE_INIT")]
    init: bool,
    /// Ask for the token in the demo as well.
    #[arg(long, env = "KALE_REQUIRE_AUTH")]
    require_auth: bool,
    #[arg(long, default_value_t = 1, env = "KALE_DEMO_SEED")]
    seed: u64,
    /// Start the demo at this hour of the day, 0 to 23, instead of now.
    #[arg(long, env = "KALE_DEMO_HOUR", value_parser = clap::value_parser!(u8).range(..24))]
    hour: Option<u8>,
}

fn main() -> anyhow::Result<()> {
    let filter = tracing_subscriber::EnvFilter::try_from_env("KALE_LOG")
        .unwrap_or_else(|_| "info,tract_core=warn,tract_linalg=warn".into());
    tracing_subscriber::fmt().with_env_filter(filter).with_target(false).compact().init();
    let cli = Cli::parse();
    let demo = matches!(&cli.command, Commands::Run(args) if args.demo);
    if let (Commands::Run(args), Some(path)) = (&cli.command, &cli.config)
        && args.init
        && !demo
        && !path.exists()
    {
        starter::write(path)?;
        tracing::info!("wrote a first configuration to {}: KALE watches and blocks nothing", path.display());
    }
    let config = match &cli.config {
        // The digital twin needs no house. A real one must not run on defaults by mistake.
        Some(path) if demo && !path.exists() => {
            tracing::info!("there is no {}, the digital twin runs on defaults", path.display());
            Config::default()
        }
        Some(path) => Config::load(path)?,
        None => Config::default(),
    };
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    match cli.command {
        Commands::Run(args) => runtime.block_on(run(config, args)),
        Commands::Drill { seed, json } => {
            let rules = sources::load_rules(config.house.rules_dir.as_deref())?;
            let reports = runtime.block_on(run_drill(&rules, seed))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&reports)?);
            } else {
                print_reports(&reports);
            }
            if reports.iter().all(|r| r.passed) { Ok(()) } else { bail!("the drill found gaps") }
        }
        Commands::CheckConfig => {
            let rules = sources::load_rules(config.house.rules_dir.as_deref())?;
            config.net()?;
            println!(
                "ok: {} devices, {} cameras, {} rules",
                config.devices.len(),
                config.cameras.len(),
                rules.iter().count()
            );
            Ok(())
        }
        Commands::Health { listen, data } => {
            let address = listen.unwrap_or(config.server.listen);
            let data = data.unwrap_or(config.server.data_dir);
            println!("{}", runtime.block_on(health(address, &config.server.tls, &data))?);
            Ok(())
        }
        Commands::Verify { data } => verify(&data.unwrap_or(config.server.data_dir)),
        Commands::VerifyBundle { file, key } => {
            let text =
                std::fs::read_to_string(&file).with_context(|| format!("cannot read {}", file.display()))?;
            let bundle: EvidenceBundle = serde_json::from_str(&text).context("not an evidence bundle")?;
            let report = verify_bundle(&bundle, key.as_deref())?;
            println!("VALID  {} — {}", report.incident.id, report.incident.title.en);
            println!("       {} sealed entries, public key {}", report.entries, report.public_key);
            println!("{}", report.incident.narrative(&config.clock(), |_| None).get(Lang::En));
            if key.is_none() {
                println!(
                    "note: no --key given, so this proves integrity but not which KALE installation signed it"
                );
            }
            Ok(())
        }
        Commands::Replay { file } => {
            let result = sources::replay(&config, &file)?;
            let clock = config.clock();
            for (ts, device, kind) in &result.events {
                println!("{}  {device:<28} {}", clock.iso(*ts), kind.describe().en);
            }
            println!("{} frames, {} findings", result.frames, result.events.len());
            Ok(())
        }
        Commands::DiscoverCameras { seconds } => {
            let found = runtime.block_on(kale_physical::onvif::discover(Duration::from_secs(seconds)))?;
            for camera in &found {
                let name = camera.name.as_deref().unwrap_or("?");
                println!("{:<16} {name:<24} {}", camera.address, camera.services.join(" "));
            }
            println!("{} cameras", found.len());
            Ok(())
        }
        Commands::Token { data, rotate, sensor } => {
            let data = DataDir::open(&data.unwrap_or(config.server.data_dir))?;
            let name = if sensor { "sensor" } else { "operator" };
            println!("{}", if rotate { data.new_token(name)? } else { data.token(name)?.0 });
            Ok(())
        }
    }
}

async fn health(address: SocketAddr, tls: &TlsConfig, data: &std::path::Path) -> anyhow::Result<String> {
    let ip = match address.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => Ipv4Addr::LOCALHOST.into(),
        IpAddr::V6(ip) if ip.is_unspecified() => Ipv6Addr::LOCALHOST.into(),
        ip => ip,
    };
    let address = SocketAddr::new(ip, address.port());
    let (policy, limit) = (Arc::new(EgressPolicy::default()), Duration::from_secs(5));
    let (scheme, ca) = match tls {
        TlsConfig::Off => ("http", None),
        TlsConfig::SelfSigned => ("https", Some(data.join("keys/tls.crt"))),
        TlsConfig::Files { .. } => {
            // The certificate names a host this command does not know, so an open door has to do.
            policy.connect(&ip.to_string(), address.port(), limit).await?;
            return Ok("listening".into());
        }
    };
    let http = LocalHttp::new(policy, limit, ca.as_deref())?;
    let request = http.request(Method::GET, &format!("{scheme}://{address}/api/health"))?;
    Ok(request.send().await?.error_for_status()?.text().await?)
}

fn verify(root: &std::path::Path) -> anyhow::Result<()> {
    let path = root.join("ledger/ledger.jsonl");
    if !path.exists() {
        bail!("no ledger at {}", path.display());
    }
    let signer = LedgerSigner::load_or_create(&root.join("keys/ledger.ed25519"))?;
    let report = verify_reader(&FileStore::open(&path)?, &signer.public_key(), None)?;
    match report.fault {
        None => {
            println!(
                "INTACT  {} entries, {} checkpoints, public key {}",
                report.entries, report.checkpoints, report.public_key
            );
            Ok(())
        }
        Some(fault) => bail!("TAMPERED at entry {}: {:?}", fault.seq, fault.kind),
    }
}

fn print_reports(reports: &[ScenarioReport]) {
    for r in reports {
        println!("{}  {}", if r.passed { "PASS" } else { "FAIL" }, r.title.en);
        if let Some(s) = r.detected_after_s {
            println!(
                "      detected after {s:.0} s, contained after {:.0} s",
                r.contained_after_s.unwrap_or(f64::NAN)
            );
        }
        for c in &r.checks {
            println!("      {} {}  {}", if c.passed { "+" } else { "-" }, c.name.en, c.detail);
        }
    }
}

async fn run(mut config: Config, args: RunArgs) -> anyhow::Result<()> {
    if let Some(listen) = args.listen {
        config.server.listen = listen;
    }
    if let Some(dir) = args.data {
        config.server.data_dir = dir;
    }
    if let Some(dir) = args.dashboard {
        config.server.dashboard_dir = dir;
    }
    let options =
        Options { demo: args.demo, require_auth: args.require_auth, seed: args.seed, hour: args.hour };
    let service = Service::start(&config, options).await?;
    announce(&config, &service, args.demo);
    signal().await;
    tracing::info!("stopping");
    service.stop().await
}

fn announce(config: &Config, service: &Service, demo: bool) {
    let address = service.address;
    let host = if address.ip().is_unspecified() { "localhost".to_owned() } else { address.ip().to_string() };
    let url = format!("{}://{host}:{}/", if service.secure { "https" } else { "http" }, address.port());
    tracing::info!(%url, mode = if demo { "digital twin" } else { "live" }, "KALE-BRAIN is awake");
    match &service.first_token {
        // Shown once. The fragment never leaves the browser.
        Some(token) => tracing::info!("sign in here: {url}#token={token}"),
        None if service.auth_required => tracing::info!("sign in with the operator token (kaled token)"),
        None => {}
    }
    if !demo && !address.ip().is_loopback() && config.server.tls == TlsConfig::Off {
        tracing::warn!(
            "listening on the network without TLS: the token can be read by any device on the LAN, set server.tls"
        );
    }
}

async fn signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = term.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
            return;
        }
    }
    tokio::signal::ctrl_c().await.ok();
}
