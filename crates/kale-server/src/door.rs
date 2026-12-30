//! The listening socket, with or without TLS. Handshakes run on their own tasks so that one slow
//! client cannot keep others out.

use crate::{
    config::TlsConfig,
    storage::{DataDir, write_private},
};
use anyhow::Context;
use axum::{
    extract::connect_info::Connected,
    serve::{IncomingStream, Listener},
};
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use std::{io, net::SocketAddr, path::Path, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    sync::mpsc,
    task::JoinHandle,
};
use tokio_rustls::TlsAcceptor;

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> Stream for T {}

pub struct Door {
    accepted: mpsc::Receiver<(Box<dyn Stream>, SocketAddr)>,
    address: SocketAddr,
    task: JoinHandle<()>,
}

impl Drop for Door {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Address of the client.
#[derive(Clone, Copy, Debug)]
pub struct Peer(pub SocketAddr);

impl Connected<IncomingStream<'_, Door>> for Peer {
    fn connect_info(stream: IncomingStream<'_, Door>) -> Self {
        Self(*stream.remote_addr())
    }
}

impl Listener for Door {
    type Io = Box<dyn Stream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.accepted.recv().await {
            Some(connection) => connection,
            None => std::future::pending().await,
        }
    }
    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(self.address)
    }
}

impl Door {
    pub async fn open(address: SocketAddr, tls: Option<Arc<ServerConfig>>) -> anyhow::Result<Self> {
        let listener =
            TcpListener::bind(address).await.with_context(|| format!("cannot listen on {address}"))?;
        let address = listener.local_addr()?;
        let (tx, accepted) = mpsc::channel(64);
        let acceptor = tls.map(TlsAcceptor::from);
        let task = tokio::spawn(async move {
            loop {
                let (stream, peer) = match listener.accept().await {
                    Ok(connection) => connection,
                    Err(error) => {
                        tracing::warn!(%error, "accept failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                stream.set_nodelay(true).ok();
                let (tx, acceptor) = (tx.clone(), acceptor.clone());
                tokio::spawn(async move {
                    let stream: Box<dyn Stream> = match acceptor {
                        None => Box::new(stream),
                        Some(acceptor) => {
                            match tokio::time::timeout(Duration::from_secs(8), acceptor.accept(stream)).await
                            {
                                Ok(Ok(stream)) => Box::new(stream),
                                _ => return,
                            }
                        }
                    };
                    let _ = tx.send((stream, peer)).await;
                });
            }
        });
        Ok(Self { accepted, address, task })
    }

    pub fn address(&self) -> SocketAddr {
        self.address
    }
}

pub fn tls(cfg: &TlsConfig, data: &DataDir, names: &[String]) -> anyhow::Result<Option<Arc<ServerConfig>>> {
    let (cert, key) = match cfg {
        TlsConfig::Off => return Ok(None),
        TlsConfig::Files { cert, key } => (cert.clone(), key.clone()),
        TlsConfig::SelfSigned => {
            let (cert, key) = (data.path("keys/tls.crt"), data.path("keys/tls.key"));
            if !cert.exists() || !key.exists() {
                let mut subjects =
                    vec!["localhost".to_owned(), "kale.local".to_owned(), "127.0.0.1".to_owned()];
                subjects.extend(names.iter().cloned());
                let made = rcgen::generate_simple_self_signed(subjects)?;
                write_private(&key, made.signing_key.serialize_pem().as_bytes())?;
                write_private(&cert, made.cert.pem().as_bytes())?;
            }
            (cert, key)
        }
    };
    let show = |p: &Path| p.display().to_string();
    let chain = CertificateDer::pem_file_iter(&cert)
        .and_then(|certs| certs.collect::<Result<Vec<_>, _>>())
        .with_context(|| format!("certificate {}", show(&cert)))?;
    let key = PrivateKeyDer::from_pem_file(&key).with_context(|| format!("private key {}", show(&key)))?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    Ok(Some(Arc::new(config)))
}
