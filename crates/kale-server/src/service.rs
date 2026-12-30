//! Starts and stops the whole service.

use crate::{
    api::{AppState, router},
    auth::Auth,
    config::Config,
    door::{self, Door, Peer},
    runtime::{Demo, Runtime, World},
    sources::{self, Links},
    storage::DataDir,
};
use anyhow::Context;
use kale_core::{
    rules::RuleSet,
    time::{Clock, LocalClock, SystemClock},
};
use kale_egress::EgressPolicy;
use kale_sim::{Detail, Harness, HarnessOptions, train};
use std::{io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{sync::watch, task::JoinHandle};

#[derive(Clone, Copy, Debug)]
pub struct Options {
    /// Run on the digital twin instead of the real house.
    pub demo: bool,
    /// Ask for the token in the demo as well.
    pub require_auth: bool,
    pub seed: u64,
    /// Local hour at which the digital twin starts. Without it, the twin starts now.
    pub hour: Option<u8>,
}

pub struct Service {
    pub address: SocketAddr,
    pub secure: bool,
    pub auth_required: bool,
    /// The operator token, if it was created just now.
    pub first_token: Option<String>,
    stop: watch::Sender<bool>,
    main_loop: JoinHandle<()>,
    server: JoinHandle<io::Result<()>>,
    /// Dropping them closes captures, cameras and connections.
    _links: Links,
}

impl Service {
    pub async fn start(config: &Config, options: Options) -> anyhow::Result<Self> {
        let rules = sources::load_rules(config.house.rules_dir.as_deref())?;
        let data = DataDir::open(&config.server.data_dir)?;
        let (operator, new) = data.token("operator")?;
        let (sensor, _) = data.token("sensor")?;
        let auth_required = !options.demo || options.require_auth;
        let auth =
            Arc::new(Auth::new(&operator, &sensor, auth_required, config.server.allowed_hosts.clone()));

        let mut links = Links::default();
        let (runtime, handle) = if options.demo {
            let twin = demo(config, &rules, &data, options).await?;
            Runtime::new(World::Demo(Box::new(Demo::new(twin))), None, rules)
        } else {
            let live = sources::live(config, &rules, &data).await?;
            links = live.links;
            let world = World::Live { orchestrator: Box::new(live.orchestrator), data: data.clone() };
            Runtime::new(world, Some(live.inputs), rules)
        };

        let tls = door::tls(&config.server.tls, &data, &config.server.allowed_hosts)?;
        let secure = tls.is_some();
        let door = Door::open(config.server.listen, tls).await?;
        let address = door.address();
        let (stop, stopped) = watch::channel(false);
        let main_loop = tokio::spawn(runtime.run(stopped.clone()));
        let app = router(AppState::new(handle, auth, secure), config.server.dashboard_dir.clone());
        let mut closing = stopped;
        let server = axum::serve(door, app.into_make_service_with_connect_info::<Peer>())
            .with_graceful_shutdown(async move { closing.changed().await.unwrap_or(()) });
        Ok(Self {
            address,
            secure,
            auth_required,
            first_token: (auth_required && new).then_some(operator),
            stop,
            main_loop,
            server: tokio::spawn(async move { server.await }),
            _links: links,
        })
    }

    /// Saves the state, flushes the ledger and closes all connections.
    pub async fn stop(self) -> anyhow::Result<()> {
        self.stop.send(true).ok();
        self.main_loop.await.context("main loop")?;
        // Open live connections would keep the server waiting for ever.
        tokio::time::timeout(Duration::from_secs(2), self.server).await.ok();
        Ok(())
    }
}

/// Trains the twin on three ordinary days and lets it live through the last hour.
async fn demo(config: &Config, rules: &RuleSet, data: &DataDir, options: Options) -> anyhow::Result<Harness> {
    let scratch = data.scratch("demo")?;
    let Options { seed, hour, .. } = options;
    let now = SystemClock.now();
    let last = |hour: u8| LocalClock::default().next_at(now.plus_secs(-86_400), hour.into(), 0);
    let now = hour.map_or(now, last);
    let start = now.plus_secs(-3_600);
    tracing::info!("the digital twin is living through three ordinary days to learn what is normal");
    let trained = tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        Ok(runtime.block_on(train(3, seed, start))?)
    });
    let dna = trained.await??;
    let (ledger, _) = scratch.ledger()?;
    let policy = Arc::new(EgressPolicy::new(config.egress.allow.iter().cloned()));
    let options = HarnessOptions {
        start,
        vault: Some(scratch.vault(&config.vault)?),
        vlm: sources::vlm(config, &policy)?,
        ..HarnessOptions::new(seed, rules.clone(), dna)
    };
    let mut harness = Harness::with_ledger(options, ledger)?;
    harness.run_until(now).await;
    harness.set_detail(Detail::Live);
    Ok(harness)
}
