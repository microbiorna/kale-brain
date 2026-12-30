//! The twin itself: a deterministic event loop that turns life and attacks into raw signals.

use crate::{
    attack::{self, Attack, Scenario},
    house::{DECOY, DOORBELL, House, PEOPLE, SSID, ZIGBEE_TOPIC},
    life::{Life, Planner},
    stage::{Act, PARCEL, daylight},
    switch::{HouseCommand, Switch},
    traffic::{self, HABITS, Service, Transfer, When},
};
use kale_core::{MacAddr, Timestamp, event::StreamReason, time::LocalClock};
use kale_engine::SensorInput;
use kale_net::{
    RawFrame,
    craft::{self, Host, Tcp, TlsStack},
    net::registrable_domain,
};
use kale_physical::{
    acoustic,
    rf::{ble, wifi},
    vision::synth::{Backdrop, Scene},
};
use parking_lot::Mutex;
use rand::{Rng, RngExt, SeedableRng};
use rand_chacha::ChaCha8Rng;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
    sync::Arc,
};

/// How much of the world is simulated in full.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Detail {
    /// Every camera streams, internal video traffic flows. For the live view.
    Live,
    /// Cameras render only while something happens in front of them. For replaying hours quickly.
    Fast,
}

const FRAME_MS: i64 = 200;
/// The background model needs a few seconds of empty scene before the actors enter.
const WARM_UP_S: i64 = 6;
const GUEST: Host =
    Host { mac: MacAddr([0x06, 0x5e, 0x11, 0x90, 0x22, 0x07]), ip: Ipv4Addr::new(192, 168, 1, 120) };
pub(crate) const INTRUDER: Host =
    Host { mac: MacAddr([0x0a, 0x66, 0x13, 0x37, 0x00, 0x01]), ip: Ipv4Addr::new(192, 168, 1, 166) };
const TAG: MacAddr = MacAddr([0xe1, 0x44, 0x09, 0x1c, 0x5d, 0x02]);

enum Task {
    PlanDay,
    Habit(usize),
    Transfer(Box<Transfer>),
    Arp(&'static str),
    Report(usize),
    Camera { index: usize, generation: u32 },
    WarmUp { camera: &'static str, seconds: i64 },
    Radio,
    Stream(usize),
    Life(Life),
    Rest(&'static str),
    Close(&'static str),
    Tag { left: u32 },
    GuestVisit { until: Timestamp },
    CameraBack(&'static str),
    LockReport { state: &'static str, source: &'static str, action: &'static str, person: Option<usize> },
    Attack(Attack),
}

struct Node {
    id: &'static str,
    topic: String,
    base_lqi: f64,
    /// How much the kitchen's microwave oven hurts this node.
    kitchen: f64,
    active: bool,
}

struct Camera {
    id: &'static str,
    backdrop: Backdrop,
    online: bool,
    generation: u32,
    rolling_until: Timestamp,
    play: Option<(Timestamp, Act)>,
    parcel: bool,
}

pub struct Twin {
    now: Timestamp,
    clock: LocalClock,
    rng: ChaCha8Rng,
    detail: Detail,
    tasks: BTreeMap<(Timestamp, u64), Task>,
    /// Signals already produced but not yet due.
    signals: BTreeMap<(Timestamp, u64), SensorInput>,
    sequence: u64,
    switch: Arc<Mutex<Switch>>,
    nodes: Vec<Node>,
    cameras: Vec<Camera>,
    home: BTreeSet<&'static str>,
    resolved: BTreeSet<(MacAddr, String)>,
    jam: f64,
    microwave_until: Timestamp,
    storm_until: Timestamp,
    unlucky: bool,
    /// Cancels attack tasks that belong to an older run.
    attack_until: Timestamp,
}

impl Twin {
    pub fn new(seed: u64, start: Timestamp, clock: LocalClock) -> Self {
        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        let nodes = House::zigbee()
            .map(|(id, name, p)| {
                let reach = (p.x - 790.0).hypot(p.y - 214.0);
                Node {
                    id,
                    topic: format!("{ZIGBEE_TOPIC}/{name}"),
                    base_lqi: 214.0 - reach * 0.16,
                    kitchen: if matches!(id, "window-kitchen" | "motion-kitchen" | "door-patio") {
                        0.62
                    } else {
                        0.0
                    },
                    active: false,
                }
            })
            .collect();
        let cameras = House::cameras()
            .into_iter()
            .map(|(id, backdrop)| Camera {
                id: House::network_ids().find(|n| *n == id.as_str()).unwrap_or("cam-door"),
                backdrop,
                online: true,
                generation: 0,
                rolling_until: Timestamp::default(),
                play: None,
                parcel: false,
            })
            .collect();
        let hour = clock.hour(start);
        let away = |person: &str| match person {
            "Deniz" => (9..18).contains(&hour),
            _ => (14..17).contains(&hour),
        };
        let mut twin = Self {
            now: start,
            clock,
            detail: Detail::Fast,
            tasks: BTreeMap::new(),
            signals: BTreeMap::new(),
            sequence: 0,
            switch: Arc::default(),
            nodes,
            cameras,
            home: PEOPLE.into_iter().filter(|p| !away(p)).collect(),
            resolved: BTreeSet::new(),
            jam: 0.0,
            microwave_until: Timestamp::default(),
            storm_until: Timestamp::default(),
            unlucky: false,
            attack_until: Timestamp::default(),
            rng: ChaCha8Rng::seed_from_u64(rng.next_u64()),
        };
        twin.populate();
        twin
    }

    /// Days on which all false-alarm traps coincide.
    pub fn make_days_unlucky(&mut self) {
        self.unlucky = true;
        self.tasks.retain(|_, t| !matches!(t, Task::Life(_) | Task::WarmUp { .. }));
        self.plan_day(self.midnight_before(self.now));
    }

    fn populate(&mut self) {
        let start = self.now;
        for (i, habit) in HABITS.iter().enumerate() {
            let first = self.rng.random_range(0.0..habit.every_s);
            self.later(start.plus_millis((first * 1000.0) as i64), Task::Habit(i));
        }
        for id in House::network_ids() {
            let first = self.rng.random_range(0..300_000);
            self.later(start.plus_millis(first), Task::Arp(id));
        }
        for i in 0..self.nodes.len() {
            let first = self.rng.random_range(0..75_000);
            self.later(start.plus_millis(first), Task::Report(i));
        }
        for index in 0..self.cameras.len() {
            self.later(start.plus_millis(index as i64 * 50), Task::Camera { index, generation: 0 });
            self.later(start.plus_millis(index as i64 * 90), Task::Stream(index));
        }
        self.later(start, Task::Radio);
        let midnight = self.midnight_before(start);
        self.plan_day(midnight);
        self.later(self.clock.next_at(start, 0, 0), Task::PlanDay);
    }

    fn midnight_before(&self, ts: Timestamp) -> Timestamp {
        ts.plus_secs(-i64::from(self.clock.minute_of_day(ts)) * 60)
    }

    fn plan_day(&mut self, midnight: Timestamp) {
        let planner = Planner::new(self.clock.clone(), &mut self.rng, midnight);
        let plan = if self.unlucky { planner.unlucky_day() } else { planner.ordinary_day() };
        let now = self.now;
        for (ts, what) in plan.into_iter().filter(|(ts, _)| *ts > now) {
            if let Life::Play { camera, act } = what {
                self.schedule_play(ts, camera, act);
            }
            self.later(ts, Task::Life(what));
        }
    }

    fn schedule_play(&mut self, ts: Timestamp, camera: &'static str, act: Act) {
        let from = ts.plus_secs(-WARM_UP_S).max(self.now);
        self.later(from, Task::WarmUp { camera, seconds: WARM_UP_S + act.seconds() as i64 + 8 });
    }

    pub fn now(&self) -> Timestamp {
        self.now
    }
    pub fn clock(&self) -> LocalClock {
        self.clock.clone()
    }
    pub fn switch(&self) -> Arc<Mutex<Switch>> {
        self.switch.clone()
    }
    pub fn residents_home(&self) -> impl Iterator<Item = &'static str> {
        self.home.iter().copied()
    }
    pub fn set_detail(&mut self, detail: Detail) {
        if std::mem::replace(&mut self.detail, detail) != detail && detail == Detail::Live {
            // Wake the cameras from their slow heartbeat.
            for index in 0..self.cameras.len() {
                self.roll(index, 0);
            }
        }
    }

    /// Plants a scenario. It starts at `start`, which must not be in the past.
    pub fn stage(&mut self, scenario: Scenario, start: Timestamp, improvise: bool) {
        self.attack_until = start.plus_secs(scenario.seconds());
        for (ts, attack) in attack::script(scenario, start, &mut self.rng, improvise) {
            if attack == Attack::BreakIn {
                self.schedule_play(ts, "cam-door", Act::BreakIn);
            }
            self.later(ts, Task::Attack(attack));
        }
    }

    fn later(&mut self, ts: Timestamp, task: Task) {
        self.sequence += 1;
        self.tasks.insert((ts, self.sequence), task);
    }

    fn emit(&mut self, input: SensorInput) {
        self.sequence += 1;
        self.signals.insert((input.ts(), self.sequence), input);
    }

    /// Runs the world up to `to` and returns every signal due by then, in order.
    pub fn advance(&mut self, to: Timestamp) -> Vec<SensorInput> {
        self.obey();
        while let Some(entry) = self.tasks.first_entry() {
            if entry.key().0 > to {
                break;
            }
            let ((ts, _), task) = entry.remove_entry();
            self.now = self.now.max(ts);
            self.run(ts, task);
        }
        self.now = self.now.max(to);
        let rest = self.signals.split_off(&(to.plus_millis(1), 0));
        std::mem::replace(&mut self.signals, rest).into_values().collect()
    }

    /// Carries out what KALE told the lock and the siren to do.
    fn obey(&mut self) {
        let commands = std::mem::take(&mut self.switch.lock().commands);
        for command in commands {
            match command {
                HouseCommand::Lock => {
                    let state = if self.node("door-front").active { "not_fully_locked" } else { "locked" };
                    let report = Task::LockReport { state, source: "rf", action: "lock", person: None };
                    self.later(self.now.plus_millis(700), report);
                }
                HouseCommand::Siren(on) => self.switch.lock().set_siren(on),
            }
        }
    }

    fn node(&mut self, id: &str) -> &mut Node {
        let index = self.nodes.iter().position(|n| n.id == id).unwrap_or(0);
        &mut self.nodes[index]
    }

    fn camera(&mut self, id: &str) -> usize {
        self.cameras.iter().position(|c| c.id == id).unwrap_or(0)
    }

    fn run(&mut self, ts: Timestamp, task: Task) {
        match task {
            Task::PlanDay => {
                self.plan_day(ts);
                self.later(self.clock.next_at(ts, 0, 0), Task::PlanDay);
            }
            Task::Habit(i) => self.habit(ts, i),
            Task::Transfer(transfer) => self.transfer(ts, transfer),
            Task::Arp(id) => {
                if self.is_present(id) && id != "gateway" {
                    self.packet(craft::arp(ts, House::host(id), House::host("gateway"), false));
                }
                let next = self.rng.random_range(240_000..420_000);
                self.later(ts.plus_millis(next), Task::Arp(id));
            }
            Task::Report(i) => {
                self.report(ts, i, json!({}));
                let next = self.rng.random_range(62_000..88_000);
                self.later(ts.plus_millis(next), Task::Report(i));
            }
            Task::Camera { index, generation } => self.film(ts, index, generation),
            Task::WarmUp { camera, seconds } => {
                let index = self.camera(camera);
                self.roll(index, seconds);
            }
            Task::Radio => self.radio(ts),
            Task::Stream(index) => self.internal_stream(ts, index),
            Task::Life(what) => self.live(ts, what),
            Task::Rest(sensor) => {
                self.node(sensor).active = false;
                self.announce(ts, sensor, json!({}));
            }
            Task::Close(sensor) => {
                self.node(sensor).active = false;
                self.announce(ts, sensor, json!({}));
            }
            Task::Tag { left } => {
                let rssi = -70 - self.rng.random_range(0..12i16);
                self.emit(SensorInput::Ble {
                    ts,
                    address: TAG,
                    rssi,
                    data: ble::craft::find_my(true).into(),
                });
                if left > 0 {
                    self.later(ts.plus_secs(10), Task::Tag { left: left - 1 });
                }
            }
            Task::GuestVisit { until } => {
                let site = self.rng.random_range(0..traffic::SITES);
                let (host, ip) = traffic::site(site);
                self.session(ts, GUEST, Some(&host), ip, 443, TlsStack::Browser, 5_000, 180_000);
                if ts < until {
                    let next = self.rng.random_range(30_000..140_000);
                    self.later(ts.plus_millis(next), Task::GuestVisit { until });
                }
            }
            Task::CameraBack(id) => {
                let index = self.camera(id);
                self.cameras[index].online = true;
                self.roll(index, 0);
            }
            Task::LockReport { state, source, action, person } => {
                self.node("lock-front").active = state == "unlocked";
                let mut extra = json!({ "action": action, "action_source_name": source });
                if let Some(p) = person {
                    extra["action_user"] = json!(p + 1);
                }
                extra["lock_state"] = json!(state);
                self.announce(ts, "lock-front", extra);
            }
            Task::Attack(attack) => {
                if ts <= self.attack_until {
                    self.attack(ts, attack);
                }
            }
        }
    }

    // ── Network ────────────────────────────────────────────────────────────────────────────────

    fn packet(&mut self, frame: RawFrame) {
        self.emit(SensorInput::Packet(frame));
    }

    fn is_present(&self, id: &str) -> bool {
        match id {
            "phone-deniz" => self.home.contains("Deniz"),
            "phone-ada" => self.home.contains("Ada"),
            _ => self.cameras.iter().find(|c| c.id == id).is_none_or(|c| c.online),
        }
    }

    fn applies(&self, when: When, ts: Timestamp) -> bool {
        let hour = self.clock.hour(ts);
        match when {
            When::Always => true,
            When::Hours(from, to) => (from..to).contains(&hour),
            When::Home(person, from, to) => self.home.contains(person) && (from..to).contains(&hour),
        }
    }

    fn habit(&mut self, ts: Timestamp, i: usize) {
        let habit = HABITS[i];
        let spread = self.rng.random_range(0.75..1.3);
        self.later(ts.plus_millis((habit.every_s * spread * 1000.0) as i64), Task::Habit(i));
        if !self.applies(habit.when, ts) || !self.is_present(habit.device) {
            return;
        }
        let host = House::host(habit.device);
        let scale = self.rng.random_range(0.7..1.4);
        let (up, down) = ((f64::from(habit.up) * scale) as u32, (f64::from(habit.down) * scale) as u32);
        match habit.service {
            Some(Service { host: name, ip, port }) => {
                self.session(ts, host, Some(name), ip, port, habit.stack, up, down)
            }
            None => {
                let site = self.rng.random_range(0..traffic::SITES);
                let (name, ip) = traffic::site(site);
                self.session(ts, host, Some(&name), ip, 443, habit.stack, up, down);
            }
        }
    }

    /// Looks a name up. Returns false when the resolver refuses to answer.
    fn resolve(&mut self, ts: Timestamp, who: Host, name: &str, answer: Option<Ipv4Addr>) -> bool {
        if !self.switch.lock().forward(who.mac, false, 80) {
            return false;
        }
        let answer = answer.filter(|_| !self.switch.lock().is_sinkholed(name));
        let gateway = House::host("gateway");
        let (id, port) = (self.rng.random(), self.rng.random_range(20_000..60_000));
        self.packet(craft::udp(ts, who, gateway, (port, 53), &craft::dns_query(id, name, 1)));
        self.packet(craft::udp(
            ts.plus_millis(9),
            gateway,
            who,
            (53, port),
            &craft::dns_answer(id, name, answer),
        ));
        answer.is_some()
    }

    #[allow(clippy::too_many_arguments)]
    fn session(
        &mut self,
        ts: Timestamp,
        who: Host,
        name: Option<&str>,
        ip: Ipv4Addr,
        port: u16,
        stack: TlsStack,
        up: u32,
        down: u32,
    ) {
        if let Some(name) = name {
            // Most lookups are answered from the device's own cache.
            let first = self.resolved.insert((who.mac, name.to_owned()));
            if (first || self.rng.random_bool(0.3)) && !self.resolve(ts, who, name, Some(ip)) {
                return;
            }
        }
        if !self.switch.lock().forward(who.mac, true, u64::from(up)) {
            return;
        }
        let (wan, sport) = (House::wan(ip), self.rng.random_range(30_000..60_000));
        self.packet(craft::tcp(ts.plus_millis(20), who, wan, Tcp::syn((sport, port))));
        let hello = craft::tls_record(&craft::client_hello(stack, name));
        let mut seq = 2;
        for part in hello.chunks(1_400) {
            self.packet(craft::tcp(ts.plus_millis(45), who, wan, Tcp::data((sport, port), seq, part)));
            seq = seq.wrapping_add(part.len() as u32);
        }
        for (bytes, from, to, ports, after) in
            [(up, who, wan, (sport, port), 80), (down, wan, who, (port, sport), 110)]
        {
            let mut left = bytes as usize;
            while left > 0 {
                let chunk = left.min(60_000);
                self.packet(craft::tcp(
                    ts.plus_millis(after),
                    from,
                    to,
                    Tcp::bulk(ports, seq, &[0x17, 3, 3, 0x40, 0], chunk),
                ));
                left -= chunk;
            }
        }
    }

    fn start_transfer(
        &mut self,
        ts: Timestamp,
        device: &'static str,
        service: Service,
        up_bps: u64,
        down_bps: u64,
        minutes: i64,
    ) {
        let who = House::host(device);
        self.session(ts, who, Some(service.host), service.ip, service.port, TlsStack::Embedded, 2_000, 2_000);
        let ports = (self.rng.random_range(30_000..60_000), service.port);
        let until = ts.plus_secs(minutes * 60);
        let transfer = Transfer { device, ip: service.ip, ports, up_bps, down_bps, until, hostile: false };
        self.later(ts.plus_millis(200), Task::Transfer(Box::new(transfer)));
    }

    fn transfer(&mut self, ts: Timestamp, transfer: Box<Transfer>) {
        if ts >= transfer.until {
            return;
        }
        let who = House::host(transfer.device);
        let step_ms = if self.detail == Detail::Live || transfer.hostile { 500 } else { 2_000 };
        let up = transfer.up_bps / 8 * step_ms / 1000;
        if !self.switch.lock().forward(who.mac, true, up) {
            // Cut off. An implant keeps knocking, honest software gives up.
            if transfer.hostile {
                self.later(ts.plus_secs(5), Task::Transfer(transfer));
            }
            return;
        }
        // Downloads and calls carry no information for detection, so they are thinned out when
        // hours are replayed. Pure uploads are always complete.
        let thin = if self.detail == Detail::Fast && transfer.down_bps > 0 { 10 } else { 1 };
        let down = transfer.down_bps / 8 * step_ms / 1000 / thin;
        let wan = House::wan(transfer.ip);
        let (sport, dport) = transfer.ports;
        for (total, from, to, ports) in
            [(up / thin, who, wan, (sport, dport)), (down, wan, who, (dport, sport))]
        {
            let mut left = total as usize;
            while left > 0 {
                let chunk = left.min(60_000);
                let offset = self.rng.random_range(0..step_ms as i64);
                self.packet(craft::tcp(
                    ts.plus_millis(offset),
                    from,
                    to,
                    Tcp::bulk(ports, 9, &[0x17, 3, 3, 0x40, 0], chunk),
                ));
                left -= chunk;
            }
        }
        self.later(ts.plus_millis(step_ms as i64), Task::Transfer(transfer));
    }

    /// Cameras stream to the recorder in the house. Shown on the topology, irrelevant for replay.
    fn internal_stream(&mut self, ts: Timestamp, index: usize) {
        if self.detail == Detail::Fast {
            self.later(ts.plus_secs(30), Task::Stream(index));
            return;
        }
        let camera = House::host(self.cameras[index].id);
        if self.cameras[index].online && self.switch.lock().forward(camera.mac, false, 60_000) {
            let kale = House::host("kale");
            let bytes = self.rng.random_range(38_000..62_000);
            self.packet(craft::tcp(
                ts,
                camera,
                kale,
                Tcp::bulk((554, 41_000 + index as u16), 5, &[0x24, 0, 5, 0x78], bytes),
            ));
        }
        self.later(ts.plus_millis(250), Task::Stream(index));
    }

    fn join(&mut self, ts: Timestamp, who: Host, name: &str) {
        let (gateway, everyone) =
            (House::host("gateway"), Host { mac: MacAddr::BROADCAST, ip: Ipv4Addr::BROADCAST });
        let nobody = Host { mac: who.mac, ip: Ipv4Addr::UNSPECIFIED };
        self.packet(craft::udp(
            ts,
            nobody,
            everyone,
            (68, 67),
            &craft::dhcp(1, who.mac, Ipv4Addr::UNSPECIFIED, None, Some(name)),
        ));
        self.packet(craft::udp(
            ts.plus_millis(30),
            gateway,
            who,
            (67, 68),
            &craft::dhcp(5, who.mac, who.ip, Some(gateway.ip), None),
        ));
        self.packet(craft::arp(ts.plus_millis(60), who, gateway, false));
    }

    // ── Radio ──────────────────────────────────────────────────────────────────────────────────

    fn radio(&mut self, ts: Timestamp) {
        let ap = House::host("ap").mac;
        self.emit(SensorInput::Wifi { ts, frame: wifi::craft::beacon(ap, SSID, false).into() });
        for (i, person) in PEOPLE.into_iter().enumerate() {
            if self.home.contains(person) {
                // Phones rotate their Bluetooth address every quarter of an hour.
                let epoch = (ts.0 / 900_000) as u8;
                let address = MacAddr([0x4e, 0x21, i as u8, epoch, epoch ^ 0x5a, 0x33]);
                self.emit(SensorInput::Ble { ts, address, rssi: -58, data: ble::craft::phone().into() });
            }
        }
        self.later(ts.plus_secs(if self.detail == Detail::Live { 10 } else { 60 }), Task::Radio);
    }

    fn deauth(&mut self, ts: Timestamp, frames: u16, spacing_ms: i64) {
        let (ap, victim) = (House::host("ap").mac, House::host("cam-garden").mac);
        for i in 0..frames {
            let frame = wifi::craft::deauth(victim, ap, 7);
            self.emit(SensorInput::Wifi {
                ts: ts.plus_millis(i64::from(i) * spacing_ms),
                frame: frame.into(),
            });
        }
    }

    fn link_quality(&mut self, i: usize, ts: Timestamp) -> u8 {
        let node = &self.nodes[i];
        let oven = if ts < self.microwave_until { node.kitchen } else { 0.0 };
        let clean = node.base_lqi * (1.0 - self.jam.max(oven));
        let noise = (self.rng.random::<f64>() + self.rng.random::<f64>() - 1.0) * 14.0;
        (clean + noise).clamp(3.0, 255.0) as u8
    }

    fn announce(&mut self, ts: Timestamp, id: &str, extra: Value) {
        if let Some(i) = self.nodes.iter().position(|n| n.id == id) {
            self.report(ts, i, extra);
        }
    }

    /// Publishes a node's full state the way Zigbee2MQTT does.
    fn report(&mut self, ts: Timestamp, i: usize, extra: Value) {
        let lqi = self.link_quality(i, ts);
        let node = &self.nodes[i];
        let mut state = json!({ "linkquality": lqi, "battery": 87, "voltage": 2985 });
        match node.id {
            "lock-front" => {
                state["state"] = json!(if node.active { "UNLOCK" } else { "LOCK" });
                state["lock_state"] = json!(if node.active { "unlocked" } else { "locked" });
            }
            "vibration-front" => state["vibration"] = json!(false),
            "siren" => state["warning"] = Value::Null,
            id if id.starts_with("motion-") => state["occupancy"] = json!(node.active),
            _ => state["contact"] = json!(!node.active),
        }
        if let (Value::Object(state), Value::Object(extra)) = (&mut state, extra) {
            state.extend(extra);
        }
        let (topic, payload) = (node.topic.clone(), state.to_string().into());
        self.emit(SensorInput::Mqtt { ts, topic, payload });
    }

    // ── Cameras and sound ──────────────────────────────────────────────────────────────────────

    /// Restarts a camera's frame loop so that it streams for at least `seconds`.
    fn roll(&mut self, index: usize, seconds: i64) {
        let until = self.now.plus_secs(seconds);
        let camera = &mut self.cameras[index];
        camera.rolling_until = camera.rolling_until.max(until);
        camera.generation += 1;
        let generation = camera.generation;
        self.later(self.now, Task::Camera { index, generation });
    }

    fn film(&mut self, ts: Timestamp, index: usize, generation: u32) {
        if self.cameras[index].generation != generation || !self.cameras[index].online {
            return;
        }
        let id = self.cameras[index].id;
        let streaming = self.detail == Detail::Live || ts < self.cameras[index].rolling_until;
        if streaming {
            let frame = Arc::new(self.picture(ts, index));
            self.emit(SensorInput::Image { ts, camera: id.into(), frame });
        } else {
            self.emit(SensorInput::CameraHealth {
                ts,
                camera: id.into(),
                online: true,
                reason: StreamReason::Connected,
            });
        }
        self.later(
            ts.plus_millis(if streaming { FRAME_MS } else { 4_000 }),
            Task::Camera { index, generation },
        );
    }

    fn picture(&mut self, ts: Timestamp, index: usize) -> kale_physical::vision::Frame {
        let hour = self.clock.minute_of_day(ts) as f32 / 60.0;
        let camera = &mut self.cameras[index];
        let outside = daylight(hour);
        let indoors = matches!(camera.backdrop, Backdrop::Living | Backdrop::Nursery);
        // Lamps are on in the evening.
        let light = if indoors && (17.0..23.5).contains(&hour) { outside.max(0.55) } else { outside };
        let mut scene = Scene::quiet(light);
        scene.backdrop = camera.backdrop;
        scene.time = (ts.0 % 3_600_000) as f32 / 1000.0;
        scene.wind = if ts < self.storm_until { 1.1 } else { 0.25 };
        if let Some((start, act)) = camera.play {
            let t = ts.secs_since(start) as f32;
            let (actors, parcel) = act.at(t);
            scene.actors = actors;
            camera.parcel |= parcel;
            if t > act.seconds() {
                // Whoever comes home takes the parcel in.
                camera.parcel &= act != Act::Arrive;
                camera.play = None;
            }
        }
        scene.parcel = camera.parcel.then_some(PARCEL);
        scene.render(&mut self.rng)
    }

    fn play(&mut self, ts: Timestamp, camera: &'static str, act: Act) {
        let index = self.camera(camera);
        self.cameras[index].play = Some((ts, act));
    }

    fn sound(&mut self, ts: Timestamp, class: kale_core::event::AcousticClass, gain: f64) {
        let pcm = Arc::new(acoustic::synth::render(class, self.rng.next_u64(), gain, 0.008));
        self.emit(SensorInput::Audio { ts, microphone: "mic-hall".into(), pcm });
    }

    // ── Everyday life ──────────────────────────────────────────────────────────────────────────

    fn live(&mut self, ts: Timestamp, what: Life) {
        match what {
            Life::Motion { sensor, seconds } => {
                self.node(sensor).active = true;
                self.announce(ts, sensor, json!({}));
                self.later(ts.plus_secs(seconds), Task::Rest(sensor));
            }
            Life::Opening { sensor, seconds } => {
                self.node(sensor).active = true;
                self.announce(ts, sensor, json!({}));
                self.later(ts.plus_secs(seconds), Task::Close(sensor));
            }
            Life::FrontDoor { from_inside, person } => {
                let person = PEOPLE.iter().position(|p| *p == person);
                let (source, action) =
                    if from_inside { ("manual", "manual_unlock") } else { ("keypad", "unlock") };
                // The two sensors race each other to the coordinator.
                let lock_delay = self.rng.random_range(0..1_400);
                self.later(
                    ts.plus_millis(lock_delay),
                    Task::LockReport { state: "unlocked", source, action, person },
                );
                self.later(
                    ts.plus_millis(900),
                    Task::Life(Life::Opening { sensor: "door-front", seconds: 9 }),
                );
            }
            Life::LockUp { automatic } => {
                let (source, action) =
                    if automatic { ("self", "auto_lock") } else { ("manual", "manual_lock") };
                self.later(ts, Task::LockReport { state: "locked", source, action, person: None });
            }
            Life::Leave { person } => {
                self.home.remove(person);
            }
            Life::Arrive { person } => {
                if self.home.insert(person) {
                    let id = if person == "Deniz" { "phone-deniz" } else { "phone-ada" };
                    self.join(ts, House::host(id), id);
                }
            }
            Life::Relay { device, on } => {
                // The plugs speak MQTT directly.
                let topic = format!("{ZIGBEE_TOPIC}/{device}");
                self.emit(SensorInput::Mqtt {
                    ts,
                    topic,
                    payload: json!({ "state": if on { "ON" } else { "OFF" } }).to_string().into(),
                });
            }
            Life::Play { camera, act } => self.play(ts, camera, act),
            Life::Doorbell => {
                // The bell is integrated through Home Assistant.
                let ring = |at: Timestamp| {
                    let attributes = json!({ "device_class": "doorbell", "friendly_name": "Kapı Zili", "event_type": "ring" });
                    json!({ "entity_id": DOORBELL, "state": self.clock.iso(at), "attributes": attributes })
                };
                let (old, new) = (ring(ts.plus_secs(-86_400)), ring(ts));
                self.emit(SensorInput::HaState { ts, old, new });
            }
            Life::Television { minutes } => {
                self.start_transfer(ts, "tv", traffic::TV_STREAM, 60_000, 5_000_000, minutes)
            }
            Life::KidsVideo { minutes } => {
                self.start_transfer(ts, "tablet", traffic::KIDS_VIDEO, 40_000, 2_500_000, minutes)
            }
            Life::VideoCall { minutes } => {
                let relay = Ipv4Addr::new(192, 0, 2, self.rng.random_range(100..250));
                let service = Service { host: "medya.gorusmeodasi.example", ip: relay, port: 443 };
                self.start_transfer(ts, "laptop", service, 2_400_000, 2_900_000, minutes);
            }
            Life::PhotoSync { phone } => {
                if self.is_present(phone) {
                    self.start_transfer(ts, phone, traffic::PHOTOS, 5_000_000, 0, 3);
                }
            }
            Life::Backup { minutes } => {
                self.start_transfer(ts, "nas", traffic::BACKUP, 8_000_000, 0, minutes)
            }
            Life::Microwave { seconds } => self.microwave_until = ts.plus_secs(seconds),
            Life::Wind { knocks } => {
                self.storm_until = ts.plus_secs(240);
                for i in 0..knocks {
                    let strength = self.rng.random_range(18..70);
                    let at = ts.plus_secs(i64::from(i) * 23);
                    self.shake(at, strength);
                }
            }
            Life::CameraRestart { camera } => {
                let index = self.camera(camera);
                self.cameras[index].online = false;
                self.emit(SensorInput::CameraHealth {
                    ts,
                    camera: camera.into(),
                    online: false,
                    reason: StreamReason::Restart,
                });
                self.later(ts.plus_secs(45), Task::CameraBack(camera));
            }
            Life::Roaming => {
                let frames = self.rng.random_range(2..7);
                self.deauth(ts, frames, 180);
            }
            Life::PassingTag => self.later(ts, Task::Tag { left: 36 }),
            Life::Guest { minutes } => {
                self.join(ts, GUEST, "misafir-telefonu");
                self.later(ts.plus_secs(8), Task::GuestVisit { until: ts.plus_secs(minutes * 60) });
            }
            Life::Sound(class) => self.sound(ts, class, 0.6),
            Life::NewTvServer => {
                let ip = Ipv4Addr::new(198, 51, 100, 77);
                self.session(
                    ts,
                    House::host("tv"),
                    Some("yeni.ekranicerik.example"),
                    ip,
                    443,
                    TlsStack::Embedded,
                    3_000,
                    900_000,
                );
            }
        }
    }

    fn shake(&mut self, ts: Timestamp, strength: u8) {
        self.announce(
            ts,
            "vibration-front",
            json!({ "vibration": true, "action": "vibration", "strength": strength }),
        );
        self.later(ts.plus_millis(2_500), Task::Rest("vibration-front"));
    }

    // ── Attacks ────────────────────────────────────────────────────────────────────────────────

    fn attack(&mut self, ts: Timestamp, what: Attack) {
        let plug = House::host("plug-coffee");
        match what {
            Attack::Knock => {
                self.session(
                    ts,
                    House::host("cam-living"),
                    None,
                    traffic::DROP_ZONE,
                    443,
                    TlsStack::Implant,
                    900,
                    300,
                );
            }
            Attack::Upload => {
                let transfer = Transfer {
                    device: "cam-living",
                    ip: traffic::DROP_ZONE,
                    ports: (47_113, 443),
                    up_bps: 8_000_000,
                    down_bps: 0,
                    until: self.attack_until,
                    hostile: true,
                };
                self.later(ts, Task::Transfer(Box::new(transfer)));
            }
            Attack::LaptopJoins => self.join(ts, INTRUDER, "DESKTOP-7Q2F"),
            Attack::Jam(level) => self.jam = level,
            Attack::WeakReport(id) => self.announce(ts, id, json!({})),
            Attack::Deauth { frames } => self.deauth(ts, frames, 26),
            Attack::CameraDown(id) => {
                let index = self.camera(id);
                self.cameras[index].online = false;
            }
            Attack::BreakIn => self.play(ts, "cam-door", Act::BreakIn),
            Attack::Shake { strength } => self.shake(ts, strength),
            Attack::Thud => self.sound(ts, kale_core::event::AcousticClass::Impact, 0.9),
            Attack::ForceLock => {
                self.node("lock-front").active = true;
                self.announce(ts, "lock-front", json!({ "alarm_code": 6 }));
            }
            Attack::DoorFlungOpen => {
                self.node("door-front").active = true;
                self.announce(ts, "door-front", json!({}));
            }
            Attack::MotionInHall => self.live(ts, Life::Motion { sensor: "motion-hall", seconds: 40 }),
            Attack::Restore => {
                self.jam = 0.0;
                self.node("door-front").active = false;
                self.announce(ts, "door-front", json!({}));
                self.later(
                    ts.plus_secs(4),
                    Task::LockReport {
                        state: "locked",
                        source: "manual",
                        action: "manual_lock",
                        person: Some(0),
                    },
                );
                self.switch.lock().set_siren(false);
                for index in 0..self.cameras.len() {
                    if !self.cameras[index].online {
                        let id = self.cameras[index].id;
                        self.later(ts.plus_secs(2), Task::CameraBack(id));
                    }
                }
            }
            Attack::Lookup => {
                let len = self.rng.random_range(12..18);
                let name: String = (0..len).map(|_| char::from(self.rng.random_range(b'a'..=b'z'))).collect();
                self.resolve(ts, plug, &format!("{name}.example"), None);
            }
            Attack::LookupController => {
                let name = "gw3.c2-panel.example";
                debug_assert_eq!(registrable_domain(name), "c2-panel.example");
                self.resolve(ts, plug, name, Some(traffic::DROP_ZONE));
            }
            Attack::Poison => {
                if self.switch.lock().forward(plug.mac, false, 60) {
                    let forged = Host { mac: plug.mac, ip: House::host("gateway").ip };
                    let victim = if ts.0 % 2 == 0 { "nas" } else { "laptop" };
                    self.packet(craft::arp(ts, forged, House::host(victim), true));
                }
            }
            Attack::Probe { host, port } => {
                if self.switch.lock().forward(plug.mac, false, 60) {
                    let target = if host == "decoy" {
                        Host { mac: MacAddr([0xa0, 0xb1, 0xc2, 0xfe, 0, 0xfa]), ip: DECOY }
                    } else {
                        House::host(host)
                    };
                    let sport = self.rng.random_range(30_000..60_000);
                    self.packet(craft::tcp(ts, plug, target, Tcp::syn((sport, port))));
                }
            }
        }
    }
}
