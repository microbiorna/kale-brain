//! Low-interaction decoy services. Nothing legitimate ever connects to them, so a single touch is
//! already meaningful. They greet like the real thing, read a little, and hang up.

use crate::sentinel::service_name;
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Semaphore, mpsc},
    task::JoinHandle,
};

const MAX_SESSIONS: usize = 64;
const PATIENCE: Duration = Duration::from_secs(4);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Touch {
    pub service: String,
    pub port: u16,
    pub source: IpAddr,
    /// First bytes sent by the visitor, printable characters only.
    pub preview: Option<String>,
}

pub struct Honeypot {
    addresses: Vec<SocketAddr>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for Honeypot {
    fn drop(&mut self) {
        self.tasks.iter().for_each(JoinHandle::abort);
    }
}

fn greeting(service: &str) -> &'static [u8] {
    match service {
        "ssh" => b"SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u1\r\n",
        "telnet" => b"\xff\xfb\x01\xff\xfb\x03\r\nBusyBox v1.19.4\r\n\r\nlogin: ",
        "ftp" => b"220 (vsFTPd 3.0.3)\r\n",
        _ => b"",
    }
}

fn reply(service: &str) -> &'static [u8] {
    match service {
        "http" => b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"IP Camera\"\r\nServer: App-webs/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        "rtsp" => b"RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\nWWW-Authenticate: Digest realm=\"IP Camera\", nonce=\"5f2d1c\"\r\n\r\n",
        "telnet" => b"\r\nLogin incorrect\r\n",
        _ => b"",
    }
}

impl Honeypot {
    /// Listens on every address. The service imitated depends on the port number.
    pub async fn start(listen: &[SocketAddr], touches: mpsc::Sender<Touch>) -> io::Result<Self> {
        let sessions = Arc::new(Semaphore::new(MAX_SESSIONS));
        let mut pot = Self { addresses: Vec::new(), tasks: Vec::new() };
        for address in listen {
            let listener = TcpListener::bind(address).await?;
            let local = listener.local_addr()?;
            let service = service_name(if address.port() == 0 { local.port() } else { address.port() });
            pot.addresses.push(local);
            pot.tasks.push(tokio::spawn(accept_loop(
                listener,
                service,
                local.port(),
                touches.clone(),
                sessions.clone(),
            )));
        }
        Ok(pot)
    }

    pub fn addresses(&self) -> &[SocketAddr] {
        &self.addresses
    }
}

async fn accept_loop(
    listener: TcpListener,
    service: &'static str,
    port: u16,
    touches: mpsc::Sender<Touch>,
    sessions: Arc<Semaphore>,
) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                tracing::warn!(%error, port, "decoy accept failed");
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        // Beyond the limit visitors are dropped, but the touch is still reported.
        let permit = sessions.clone().try_acquire_owned().ok();
        let touches = touches.clone();
        tokio::spawn(async move {
            let preview = match permit {
                Some(_permit) => {
                    tokio::time::timeout(PATIENCE, converse(stream, service)).await.unwrap_or_default()
                }
                None => None,
            };
            let touch =
                Touch { service: service.to_owned(), port, source: peer.ip().to_canonical(), preview };
            if touches.send(touch).await.is_err() {
                tracing::debug!("decoy touch dropped, engine is shutting down");
            }
        });
    }
}

async fn converse(mut stream: TcpStream, service: &str) -> Option<String> {
    stream.write_all(greeting(service)).await.ok()?;
    let mut buffer = [0u8; 256];
    let read = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buffer)).await.ok()?.ok()?;
    stream.write_all(reply(service)).await.ok();
    stream.shutdown().await.ok();
    let text: String = buffer[..read]
        .iter()
        .filter(|b| b.is_ascii_graphic() || **b == b' ')
        .take(120)
        .map(|b| char::from(*b))
        .collect();
    (!text.is_empty()).then_some(text)
}
