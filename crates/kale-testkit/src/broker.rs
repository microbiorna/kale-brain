//! A small MQTT 3.1.1 broker: CONNECT with optional credentials, SUBSCRIBE with wildcards,
//! PUBLISH with QoS 0 and 1, retained messages and PING.

use parking_lot::Mutex;
use std::{collections::BTreeMap, net::SocketAddr, sync::Arc};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, tcp::OwnedReadHalf},
    sync::broadcast,
    task::JoinHandle,
};

type Message = (String, Vec<u8>);

#[derive(Clone)]
enum Signal {
    Publish(Message),
    Kick,
}

struct Shared {
    credentials: Option<(String, String)>,
    signals: broadcast::Sender<Signal>,
    received: Mutex<Vec<Message>>,
    retained: Mutex<BTreeMap<String, Vec<u8>>>,
    subscriptions: Mutex<Vec<String>>,
}

pub struct Broker {
    pub address: SocketAddr,
    shared: Arc<Shared>,
    task: JoinHandle<()>,
}

impl Drop for Broker {
    fn drop(&mut self) {
        self.task.abort();
        let _ = self.shared.signals.send(Signal::Kick);
    }
}

impl Broker {
    pub async fn start(credentials: Option<(&str, &str)>) -> Self {
        Self::start_at("127.0.0.1:0".parse().unwrap(), credentials).await
    }

    pub async fn start_at(address: SocketAddr, credentials: Option<(&str, &str)>) -> Self {
        let listener = TcpListener::bind(address).await.unwrap();
        let address = listener.local_addr().unwrap();
        let shared = Arc::new(Shared {
            credentials: credentials.map(|(u, p)| (u.to_owned(), p.to_owned())),
            signals: broadcast::channel(1024).0,
            received: Mutex::default(),
            retained: Mutex::default(),
            subscriptions: Mutex::default(),
        });
        let state = shared.clone();
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let state = state.clone();
                tokio::spawn(async move { serve(stream, state).await });
            }
        });
        Self { address, shared, task }
    }

    /// Sends a message to every matching subscriber.
    pub fn publish(&self, topic: &str, payload: impl Into<Vec<u8>>) {
        let _ = self.shared.signals.send(Signal::Publish((topic.to_owned(), payload.into())));
    }

    /// Messages published by clients.
    pub fn received(&self) -> Vec<Message> {
        self.shared.received.lock().clone()
    }

    pub fn subscriptions(&self) -> Vec<String> {
        self.shared.subscriptions.lock().clone()
    }

    /// Drops every connection, as a restarting broker would.
    pub fn kick_all(&self) {
        self.shared.subscriptions.lock().clear();
        let _ = self.shared.signals.send(Signal::Kick);
    }
}

fn matches(filter: &str, topic: &str) -> bool {
    let mut levels = topic.split('/');
    for part in filter.split('/') {
        match (part, levels.next()) {
            ("#", _) => return true,
            ("+", Some(_)) => {}
            (a, Some(b)) if a == b => {}
            _ => return false,
        }
    }
    levels.next().is_none()
}

async fn read_packet(stream: &mut OwnedReadHalf) -> Option<(u8, Vec<u8>)> {
    let kind = stream.read_u8().await.ok()?;
    let (mut len, mut shift) = (0usize, 0);
    loop {
        let b = stream.read_u8().await.ok()?;
        len |= usize::from(b & 0x7f) << shift;
        shift += 7;
        if b & 0x80 == 0 {
            break;
        }
    }
    let mut body = vec![0; len];
    stream.read_exact(&mut body).await.ok()?;
    Some((kind, body))
}

fn packet(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind];
    let mut len = body.len();
    loop {
        let b = (len % 128) as u8;
        len /= 128;
        out.push(if len > 0 { b | 0x80 } else { b });
        if len == 0 {
            break;
        }
    }
    out.extend_from_slice(body);
    out
}

fn publish_packet((topic, payload): &Message) -> Vec<u8> {
    let mut body = (topic.len() as u16).to_be_bytes().to_vec();
    body.extend_from_slice(topic.as_bytes());
    body.extend_from_slice(payload);
    packet(0x30, &body)
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> &'a [u8] {
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        head
    }
    fn u16(&mut self) -> u16 {
        u16::from_be_bytes(self.take(2).try_into().unwrap())
    }
    fn text(&mut self) -> String {
        let n = usize::from(self.u16());
        String::from_utf8(self.take(n).to_vec()).unwrap()
    }
}

async fn serve(stream: TcpStream, shared: Arc<Shared>) -> Option<()> {
    let (mut reader, mut writer) = stream.into_split();
    let (kind, body) = read_packet(&mut reader).await?;
    assert_eq!(kind, 0x10, "first packet must be CONNECT");
    let mut c = Cursor(&body);
    assert_eq!((c.text().as_str(), c.take(1)), ("MQTT", [4].as_slice()));
    let flags = c.take(1)[0];
    c.take(2);
    c.text();
    let user = (flags & 0x80 != 0).then(|| c.text());
    let password = (flags & 0x40 != 0).then(|| c.text());
    if let Some((u, p)) = &shared.credentials
        && (user.as_ref(), password.as_ref()) != (Some(u), Some(p))
    {
        writer.write_all(&packet(0x20, &[0, 5])).await.ok()?;
        return None;
    }
    let mut signals = shared.signals.subscribe();
    writer.write_all(&packet(0x20, &[0, 0])).await.ok()?;
    let mut filters: Vec<String> = Vec::new();
    loop {
        tokio::select! {
            signal = signals.recv() => match signal.ok()? {
                Signal::Kick => return None,
                Signal::Publish(message) if filters.iter().any(|f| matches(f, &message.0)) => {
                    writer.write_all(&publish_packet(&message)).await.ok()?;
                }
                Signal::Publish(_) => {}
            },
            incoming = read_packet(&mut reader) => {
                let (kind, body) = incoming?;
                let mut c = Cursor(&body);
                match kind >> 4 {
                    3 => {
                        let topic = c.text();
                        if (kind >> 1) & 3 > 0 {
                            let id = c.u16().to_be_bytes();
                            writer.write_all(&packet(0x40, &id)).await.ok()?;
                        }
                        let message = (topic, c.0.to_vec());
                        if kind & 1 == 1 {
                            shared.retained.lock().insert(message.0.clone(), message.1.clone());
                        }
                        shared.received.lock().push(message.clone());
                        let _ = shared.signals.send(Signal::Publish(message));
                    }
                    8 => {
                        let mut ack = c.take(2).to_vec();
                        while !c.0.is_empty() {
                            let filter = c.text();
                            ack.push(c.take(1)[0].min(1));
                            shared.subscriptions.lock().push(filter.clone());
                            filters.push(filter);
                        }
                        writer.write_all(&packet(0x90, &ack)).await.ok()?;
                        let retained: Vec<Message> = shared.retained.lock().iter().map(|(t, p)| (t.clone(), p.clone())).collect();
                        for message in retained.iter().filter(|(t, _)| filters.iter().any(|f| matches(f, t))) {
                            writer.write_all(&publish_packet(message)).await.ok()?;
                        }
                    }
                    12 => writer.write_all(&packet(0xd0, &[])).await.ok()?,
                    14 => return None,
                    _ => {}
                }
            }
        }
    }
}
