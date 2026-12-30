//! MQTT 3.1.1 client with automatic reconnection.
//!
//! Small on purpose: it speaks exactly the part of the protocol KALE needs, and every connection,
//! including each reconnection, goes through the egress guard.

use bytes::{Buf, Bytes, BytesMut};
use kale_egress::{EgressError, EgressPolicy, tls_config};
use serde::{Deserialize, Serialize};
use std::{collections::VecDeque, path::PathBuf, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::{Instant, interval_at, timeout},
};
use tokio_rustls::{TlsConnector, rustls::pki_types::ServerName};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct MqttConfig {
    pub host: String,
    pub port: u16,
    pub client_id: String,
    pub username: Option<String>,
    #[serde(skip_serializing)]
    pub password: Option<String>,
    pub tls: bool,
    pub ca_file: Option<PathBuf>,
}

impl Default for MqttConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".into(),
            port: 1883,
            client_id: "kale-brain".into(),
            username: None,
            password: None,
            tls: false,
            ca_file: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MqttEvent {
    Connected,
    Disconnected(String),
    Message { topic: String, payload: Vec<u8> },
}

const KEEP_ALIVE: Duration = Duration::from_secs(20);
const CONNECT_LIMIT: Duration = Duration::from_secs(10);
/// How long a command may wait for the broker's confirmation. A lock command that arrives a minute
/// late helps nobody.
const CONFIRM_LIMIT: Duration = Duration::from_secs(10);
const FIRST_DELAY: Duration = Duration::from_millis(500);
const MAX_DELAY: Duration = Duration::from_secs(30);
/// Zigbee2MQTT's device list is the largest message there is, a few hundred kilobytes.
const MAX_PACKET: usize = 4 << 20;

#[derive(Debug, thiserror::Error)]
pub enum MqttError {
    #[error(transparent)]
    Egress(#[from] EgressError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("the broker refused the connection: {0}")]
    Refused(&'static str),
    #[error("the broker broke the protocol: {0}")]
    Protocol(&'static str),
    #[error("the broker stopped answering")]
    Silent,
    #[error("the broker closed the connection")]
    Closed,
}

struct Outgoing {
    topic: String,
    payload: Vec<u8>,
    retain: bool,
    confirmed: oneshot::Sender<()>,
}

#[derive(Clone)]
pub struct MqttPublisher(mpsc::Sender<Outgoing>);

impl MqttPublisher {
    /// Returns once the broker has confirmed the message.
    pub async fn publish(
        &self,
        topic: &str,
        payload: impl Into<Vec<u8>>,
        retain: bool,
    ) -> Result<(), String> {
        if topic.is_empty() || topic.len() > usize::from(u16::MAX) || topic.contains(['+', '#', '\0']) {
            return Err(format!("{topic:?} is not a topic"));
        }
        let (confirmed, answer) = oneshot::channel();
        let message = Outgoing { topic: topic.to_owned(), payload: payload.into(), retain, confirmed };
        let work = async {
            self.0.send(message).await.map_err(|_| "the MQTT connection was closed")?;
            answer.await.map_err(|_| "the MQTT connection was closed")
        };
        timeout(CONFIRM_LIMIT, work).await.map_err(|_| "the MQTT broker did not confirm the message")??;
        Ok(())
    }
}

/// A running connection. Dropping it disconnects.
pub struct MqttLink {
    publisher: MqttPublisher,
    task: JoinHandle<()>,
}

impl Drop for MqttLink {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MqttLink {
    pub fn publisher(&self) -> MqttPublisher {
        self.publisher.clone()
    }
}

/// Connects and keeps the given topics subscribed across reconnects.
pub async fn connect(
    cfg: &MqttConfig,
    policy: &EgressPolicy,
    topics: Vec<String>,
    events: mpsc::Sender<MqttEvent>,
) -> Result<MqttLink, EgressError> {
    // A forbidden or unknown host is a mistake in the configuration and worth an error right away.
    policy.resolve(&cfg.host, cfg.port).await?;
    let tls = if cfg.tls { Some(TlsConnector::from(tls_config(cfg.ca_file.as_deref())?)) } else { None };
    let (commands, queue) = mpsc::channel(64);
    let client = Client {
        cfg: cfg.clone(),
        policy: policy.clone(),
        tls,
        topics,
        events,
        queue,
        in_flight: VecDeque::new(),
        next_id: 0,
    };
    Ok(MqttLink { publisher: MqttPublisher(commands), task: tokio::spawn(client.run()) })
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

struct Client {
    cfg: MqttConfig,
    policy: EgressPolicy,
    tls: Option<TlsConnector>,
    topics: Vec<String>,
    events: mpsc::Sender<MqttEvent>,
    queue: mpsc::Receiver<Outgoing>,
    /// Sent but not confirmed. Repeated after a reconnection while somebody still waits.
    in_flight: VecDeque<(u16, Outgoing)>,
    next_id: u16,
}

impl Client {
    async fn run(mut self) {
        let mut delay = FIRST_DELAY;
        let mut reported = String::new();
        loop {
            let mut up = false;
            let error = match self.session(&mut up).await {
                Ok(()) => return,
                Err(error) => error.to_string(),
            };
            if up {
                delay = FIRST_DELAY;
                if self.events.send(MqttEvent::Disconnected(error)).await.is_err() {
                    return;
                }
            } else if reported != error {
                tracing::warn!(host = %self.cfg.host, %error, "MQTT connection failed, retrying");
                reported = error;
            }
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(MAX_DELAY);
        }
    }

    async fn open(&self) -> Result<Box<dyn Stream>, MqttError> {
        let tcp = self.policy.connect(&self.cfg.host, self.cfg.port, CONNECT_LIMIT).await?;
        tcp.set_nodelay(true)?;
        let Some(tls) = &self.tls else { return Ok(Box::new(tcp)) };
        let name = ServerName::try_from(self.cfg.host.clone())
            .map_err(|_| EgressError::Invalid(self.cfg.host.clone()))?;
        let stream =
            timeout(CONNECT_LIMIT, tls.connect(name, tcp)).await.map_err(|_| MqttError::Silent)??;
        Ok(Box::new(stream))
    }

    fn id(&mut self) -> u16 {
        // Zero is not a valid packet id.
        self.next_id = self.next_id.checked_add(1).unwrap_or(1);
        self.next_id
    }

    /// One connection from start to end. `Ok` means that nobody listens to the events any more.
    async fn session(&mut self, up: &mut bool) -> Result<(), MqttError> {
        let (mut reader, mut writer) = tokio::io::split(self.open().await?);
        let mut buffer = BytesMut::with_capacity(4096);
        writer.write_all(&connect_packet(&self.cfg)).await?;
        let answer = timeout(CONNECT_LIMIT, read_packet(&mut reader, &mut buffer)).await;
        let (kind, body) = answer.map_err(|_| MqttError::Silent)??;
        if kind != 0x20 || body.len() != 2 {
            return Err(MqttError::Protocol("expected CONNACK"));
        }
        match body[1] {
            0 => {}
            4 | 5 => return Err(MqttError::Refused("wrong user name or password")),
            2 => return Err(MqttError::Refused("client id rejected")),
            _ => return Err(MqttError::Refused("service unavailable")),
        }
        let mut hello = Vec::new();
        for topic in self.topics.clone() {
            hello.extend(subscribe_packet(self.id(), &topic));
        }
        self.in_flight.retain(|(_, message)| !message.confirmed.is_closed());
        for (id, message) in &self.in_flight {
            hello.extend(publish_packet(*id, message, true));
        }
        writer.write_all(&hello).await?;
        *up = true;
        if self.events.send(MqttEvent::Connected).await.is_err() {
            return Ok(());
        }

        let mut ping = interval_at(Instant::now() + KEEP_ALIVE, KEEP_ALIVE);
        let mut heard = Instant::now();
        loop {
            tokio::select! {
                packet = read_packet(&mut reader, &mut buffer) => {
                    heard = Instant::now();
                    let (kind, body) = packet?;
                    match kind >> 4 {
                        3 => {
                            let (topic, id, payload) = parse_publish(kind, body)?;
                            let message = MqttEvent::Message { topic, payload: payload.to_vec() };
                            if self.events.send(message).await.is_err() {
                                return Ok(());
                            }
                            if let Some(id) = id {
                                writer.write_all(&packet_with(0x40, &id.to_be_bytes())).await?;
                            }
                        }
                        4 => {
                            let id = body.get(..2).map(|b| u16::from_be_bytes([b[0], b[1]]));
                            if let Some(at) = self.in_flight.iter().position(|(i, _)| Some(*i) == id)
                                && let Some((_, message)) = self.in_flight.remove(at)
                            {
                                let _ = message.confirmed.send(());
                            }
                        }
                        9 if body.get(2) == Some(&0x80) => {
                            tracing::warn!(host = %self.cfg.host, "the MQTT broker refused a subscription");
                        }
                        9 | 13 => {}
                        _ => return Err(MqttError::Protocol("unexpected packet")),
                    }
                }
                Some(message) = self.queue.recv() => {
                    if message.confirmed.is_closed() {
                        continue;
                    }
                    let id = self.id();
                    let packet = publish_packet(id, &message, false);
                    self.in_flight.push_back((id, message));
                    writer.write_all(&packet).await?;
                }
                _ = ping.tick() => {
                    if heard.elapsed() > KEEP_ALIVE * 3 / 2 {
                        return Err(MqttError::Silent);
                    }
                    writer.write_all(&packet_with(0xc0, &[])).await?;
                }
            }
        }
    }
}

fn packet_with(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 5);
    out.push(kind);
    let mut rest = body.len();
    loop {
        let digit = (rest % 128) as u8;
        rest /= 128;
        out.push(if rest > 0 { digit | 0x80 } else { digit });
        if rest == 0 {
            break;
        }
    }
    out.extend_from_slice(body);
    out
}

/// Strings carry their length in two bytes. Longer ones cannot be expressed and are cut.
fn put_text(out: &mut Vec<u8>, text: &str) {
    let bytes = &text.as_bytes()[..text.len().min(usize::from(u16::MAX))];
    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn connect_packet(cfg: &MqttConfig) -> Vec<u8> {
    // Clean session: KALE wants the present, not what it missed.
    let mut flags = 0x02;
    if cfg.username.is_some() {
        flags |= 0x80;
        if cfg.password.is_some() {
            flags |= 0x40;
        }
    }
    let mut body = Vec::new();
    put_text(&mut body, "MQTT");
    body.extend_from_slice(&[4, flags]);
    body.extend_from_slice(&(KEEP_ALIVE.as_secs() as u16 * 2).to_be_bytes());
    put_text(&mut body, &cfg.client_id);
    if let Some(user) = &cfg.username {
        put_text(&mut body, user);
        if let Some(password) = &cfg.password {
            put_text(&mut body, password);
        }
    }
    packet_with(0x10, &body)
}

fn subscribe_packet(id: u16, topic: &str) -> Vec<u8> {
    let mut body = id.to_be_bytes().to_vec();
    put_text(&mut body, topic);
    body.push(1);
    packet_with(0x82, &body)
}

fn publish_packet(id: u16, message: &Outgoing, again: bool) -> Vec<u8> {
    let mut body = Vec::with_capacity(message.topic.len() + message.payload.len() + 4);
    put_text(&mut body, &message.topic);
    body.extend_from_slice(&id.to_be_bytes());
    body.extend_from_slice(&message.payload);
    packet_with(0x32 | u8::from(message.retain) | u8::from(again) << 3, &body)
}

fn parse_publish(kind: u8, mut body: Bytes) -> Result<(String, Option<u16>, Bytes), MqttError> {
    let short = || MqttError::Protocol("PUBLISH is cut off");
    let length = usize::from(body.try_get_u16().map_err(|_| short())?);
    if body.len() < length {
        return Err(short());
    }
    let topic = String::from_utf8_lossy(&body.split_to(length)).into_owned();
    let id = match (kind >> 1) & 3 {
        0 => None,
        1 => Some(body.try_get_u16().map_err(|_| short())?),
        _ => return Err(MqttError::Protocol("a quality of service nobody asked for")),
    };
    Ok((topic, id, body))
}

/// The next packet in the buffer, if it is complete.
fn take_packet(buffer: &mut BytesMut) -> Result<Option<(u8, Bytes)>, MqttError> {
    let (mut length, mut at) = (0usize, 1);
    loop {
        let Some(byte) = buffer.get(at) else {
            return if at > 4 { Err(MqttError::Protocol("length never ends")) } else { Ok(None) };
        };
        length |= usize::from(byte & 0x7f) << (7 * (at - 1));
        at += 1;
        if byte & 0x80 == 0 {
            break;
        }
        if at > 4 {
            return Err(MqttError::Protocol("length never ends"));
        }
    }
    if length > MAX_PACKET {
        return Err(MqttError::Protocol("packet is too large"));
    }
    if buffer.len() < at + length {
        return Ok(None);
    }
    let kind = buffer[0];
    buffer.advance(at);
    Ok(Some((kind, buffer.split_to(length).freeze())))
}

/// Safe to cancel: whatever has arrived stays in the buffer.
async fn read_packet(
    reader: &mut (impl AsyncRead + Unpin),
    buffer: &mut BytesMut,
) -> Result<(u8, Bytes), MqttError> {
    loop {
        if let Some(packet) = take_packet(buffer)? {
            return Ok(packet);
        }
        if reader.read_buf(buffer).await? == 0 {
            return Err(MqttError::Closed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn outgoing(topic: &str, payload: &[u8], retain: bool) -> Outgoing {
        Outgoing { topic: topic.into(), payload: payload.into(), retain, confirmed: oneshot::channel().0 }
    }

    #[test]
    fn packets_match_the_specification() {
        let cfg = MqttConfig {
            client_id: "k".into(),
            username: Some("u".into()),
            password: Some("p".into()),
            ..MqttConfig::default()
        };
        assert_eq!(connect_packet(&cfg), b"\x10\x13\x00\x04MQTT\x04\xc2\x00\x28\x00\x01k\x00\x01u\x00\x01p");
        assert_eq!(subscribe_packet(10, "a/b"), b"\x82\x08\x00\x0a\x00\x03a/b\x01");
        assert_eq!(publish_packet(7, &outgoing("a", b"hi", true), true), b"\x3b\x07\x00\x01a\x00\x07hi");
        // Examples from section 2.2.3 of the standard.
        for (size, digits) in [(127, vec![0x7f]), (128, vec![0x80, 1]), (16_384, vec![0x80, 0x80, 1])] {
            assert_eq!(&packet_with(0x30, &vec![0; size])[1..=digits.len()], digits);
        }
    }

    #[test]
    fn broken_packets_are_errors_not_panics() {
        let mut endless = BytesMut::from(&[0x30, 0xff, 0xff, 0xff, 0xff, 1][..]);
        assert!(take_packet(&mut endless).is_err());
        let mut huge = BytesMut::from(&[0x30, 0xff, 0xff, 0xff, 0x7f][..]);
        assert!(take_packet(&mut huge).is_err());
        for (kind, body) in
            [(0x30, &b"\x00\x09abc"[..]), (0x32, b"\x00\x01a\x00"), (0x34, b"\x00\x01a\x00\x01")]
        {
            assert!(parse_publish(kind, Bytes::copy_from_slice(body)).is_err());
        }
    }

    proptest! {
        /// Whatever a broker sends and however the network cuts it into pieces.
        #[test]
        fn messages_survive_any_fragmentation(
            topic in "[a-zığüşöç/]{1,40}",
            payload in proptest::collection::vec(any::<u8>(), 0..600),
            piece in 1usize..64,
        ) {
            let wire = [publish_packet(9, &outgoing(&topic, &payload, false), false), packet_with(0xd0, &[])].concat();
            let (mut buffer, mut seen) = (BytesMut::new(), Vec::new());
            for chunk in wire.chunks(piece) {
                buffer.extend_from_slice(chunk);
                while let Some(packet) = take_packet(&mut buffer).unwrap() {
                    seen.push(packet);
                }
            }
            prop_assert_eq!(seen.len(), 2);
            let (got, id, body) = parse_publish(seen[0].0, seen[0].1.clone()).unwrap();
            prop_assert_eq!((got, id, body.to_vec()), (topic, Some(9), payload));
        }

        #[test]
        fn garbage_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..200)) {
            let mut buffer = BytesMut::from(&bytes[..]);
            while let Ok(Some((kind, body))) = take_packet(&mut buffer) {
                let _ = parse_publish(kind, body);
            }
        }
    }
}
