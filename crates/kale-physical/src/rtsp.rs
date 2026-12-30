//! RTSP camera client: H.264 or MJPEG over TCP, decoded in software.
//!
//! Point it at the camera's sub-stream. Every frame has to be decoded to follow the stream, but
//! only a few per second are handed to analysis.

use crate::vision::Frame;
use futures_util::StreamExt;
use kale_core::{DeviceId, Timestamp, event::StreamReason, time::Clock};
use kale_egress::{EgressError, EgressPolicy};
use openh264::{decoder::Decoder, formats::YUVSource};
use retina::{
    client::{
        Credentials, PlayOptions, Session, SessionOptions, SetupOptions, TcpTransportOptions, Transport,
    },
    codec::{CodecItem, FrameFormat},
};
use serde::{Deserialize, Serialize};
use std::{sync::Arc, time::Duration};
use tokio::{sync::mpsc, task::JoinHandle, time::timeout};
use url::Url;

const STALL: Duration = Duration::from_secs(10);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RtspCamera {
    pub device: DeviceId,
    /// `rtsp://192.168.1.20/stream2`, without credentials.
    pub url: String,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default, skip_serializing)]
    pub password: Option<String>,
    /// Frames per second handed to analysis.
    #[serde(default = "default_fps")]
    pub fps: f32,
}

fn default_fps() -> f32 {
    4.0
}

#[derive(Clone, Debug)]
pub enum CameraMessage {
    Frame { device: DeviceId, ts: Timestamp, frame: Arc<Frame> },
    Health { device: DeviceId, ts: Timestamp, online: bool, reason: StreamReason },
}

#[derive(Debug, thiserror::Error)]
pub enum RtspError {
    #[error(transparent)]
    Egress(#[from] EgressError),
    #[error("camera address: {0}")]
    Url(#[from] url::ParseError),
    #[error("RTSP: {0}")]
    Session(#[from] retina::Error),
    #[error("no H.264 or MJPEG stream, the camera offers: {0}")]
    Codec(String),
    #[error("decoder: {0}")]
    Decoder(String),
    #[error("no video for {} seconds", STALL.as_secs())]
    Stalled,
    #[error("stream ended")]
    Ended,
}

impl RtspError {
    fn reason(&self) -> StreamReason {
        match self {
            Self::Egress(EgressError::Io(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                StreamReason::Refused
            }
            Self::Session(e) if e.to_string().contains("refused") => StreamReason::Refused,
            Self::Ended => StreamReason::Restart,
            _ => StreamReason::Timeout,
        }
    }
}

/// A supervised camera connection. Dropping it closes the stream.
pub struct CameraLink(JoinHandle<()>);

impl Drop for CameraLink {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Keeps a camera connected and reports frames and health changes.
pub fn watch(
    camera: RtspCamera,
    policy: Arc<EgressPolicy>,
    clock: Arc<dyn Clock>,
    out: mpsc::Sender<CameraMessage>,
) -> CameraLink {
    CameraLink(tokio::spawn(async move {
        let mut delay = Duration::from_secs(1);
        let mut online = false;
        loop {
            let error = stream(&camera, &policy, &clock, &out, &mut online).await;
            tracing::warn!(camera = %camera.device, %error, "camera stream interrupted");
            if online {
                online = false;
                delay = Duration::from_secs(1);
                let message = CameraMessage::Health {
                    device: camera.device.clone(),
                    ts: clock.now(),
                    online,
                    reason: error.reason(),
                };
                if out.send(message).await.is_err() {
                    return;
                }
            }
            if out.is_closed() {
                return;
            }
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(Duration::from_secs(30));
        }
    }))
}

async fn stream(
    camera: &RtspCamera,
    policy: &EgressPolicy,
    clock: &Arc<dyn Clock>,
    out: &mpsc::Sender<CameraMessage>,
    online: &mut bool,
) -> RtspError {
    match try_stream(camera, policy, clock, out, online).await {
        Ok(()) => RtspError::Ended,
        Err(e) => e,
    }
}

async fn try_stream(
    camera: &RtspCamera,
    policy: &EgressPolicy,
    clock: &Arc<dyn Clock>,
    out: &mpsc::Sender<CameraMessage>,
    online: &mut bool,
) -> Result<(), RtspError> {
    let mut url = Url::parse(&camera.url)?;
    let host = url.host_str().unwrap_or_default().to_owned();
    let address = policy.resolve(&host, url.port().unwrap_or(554)).await?[0];
    // Connect to the address that was checked, not to whatever the name resolves to next.
    if url.set_ip_host(address.ip()).is_err() {
        return Err(EgressError::Invalid(camera.url.clone()).into());
    }
    let creds = camera
        .username
        .clone()
        .map(|username| Credentials { username, password: camera.password.clone().unwrap_or_default() });
    let options = SessionOptions::default().creds(creds).user_agent("kale-brain".into());
    let mut session =
        timeout(STALL, Session::describe(url, options)).await.map_err(|_| RtspError::Stalled)??;
    let video = session
        .streams()
        .iter()
        .position(|s| s.media() == "video" && matches!(s.encoding_name(), "h264" | "jpeg"));
    let Some(video) = video else {
        let offered: Vec<_> =
            session.streams().iter().map(|s| format!("{}/{}", s.media(), s.encoding_name())).collect();
        return Err(RtspError::Codec(offered.join(", ")));
    };
    let jpeg = session.streams()[video].encoding_name() == "jpeg";
    let setup = SetupOptions::default()
        .transport(Transport::Tcp(TcpTransportOptions::default()))
        .frame_format(FrameFormat::SIMPLE);
    session.setup(video, setup).await?;
    let mut packets = session.play(PlayOptions::default()).await?.demuxed()?;

    let (decode_tx, decode_rx) = std::sync::mpsc::sync_channel::<(Timestamp, Vec<u8>)>(32);
    let worker =
        Worker { device: camera.device.clone(), fps: camera.fps.clamp(0.2, 15.0), jpeg, out: out.clone() };
    let decoder = tokio::task::spawn_blocking(move || worker.run(decode_rx));

    let result = loop {
        match timeout(STALL, packets.next()).await {
            Err(_) => break Err(RtspError::Stalled),
            Ok(None) => break Ok(()),
            Ok(Some(Err(e))) => break Err(e.into()),
            Ok(Some(Ok(CodecItem::VideoFrame(frame)))) => {
                let ts = clock.now();
                if !*online {
                    *online = true;
                    let up = CameraMessage::Health {
                        device: camera.device.clone(),
                        ts,
                        online: true,
                        reason: StreamReason::Connected,
                    };
                    if out.send(up).await.is_err() {
                        break Ok(());
                    }
                }
                // A full queue means the CPU cannot keep up; the decoder resynchronises at the
                // next key frame.
                if let Err(std::sync::mpsc::TrySendError::Disconnected(_)) =
                    decode_tx.try_send((ts, frame.into_data()))
                {
                    break Err(RtspError::Decoder("worker stopped".into()));
                }
            }
            Ok(Some(Ok(_))) => {}
        }
    };
    drop(decode_tx);
    match decoder.await {
        Ok(Ok(())) => result,
        Ok(Err(e)) => Err(e),
        Err(e) => Err(RtspError::Decoder(e.to_string())),
    }
}

struct Worker {
    device: DeviceId,
    fps: f32,
    jpeg: bool,
    out: mpsc::Sender<CameraMessage>,
}

impl Worker {
    fn run(self, packets: std::sync::mpsc::Receiver<(Timestamp, Vec<u8>)>) -> Result<(), RtspError> {
        let mut decoder = Decoder::new().map_err(|e| RtspError::Decoder(e.to_string()))?;
        let gap_ms = (1000.0 / self.fps) as i64;
        let mut next = Timestamp::default();
        while let Ok((ts, data)) = packets.recv() {
            let due = ts >= next;
            let frame = if self.jpeg {
                if due { Frame::from_jpeg(&data).ok() } else { None }
            } else {
                // Damaged packets are skipped, the stream recovers at the next key frame.
                match decoder.decode(&data) {
                    Ok(Some(yuv)) if due => {
                        let (w, h) = yuv.dimensions();
                        let mut rgb = vec![0u8; w * h * 3];
                        yuv.write_rgb8(&mut rgb);
                        Frame::rgb(w, h, rgb).ok()
                    }
                    _ => None,
                }
            };
            if let Some(frame) = frame {
                next = ts.plus_millis(gap_ms);
                let message =
                    CameraMessage::Frame { device: self.device.clone(), ts, frame: Arc::new(frame) };
                if self.out.blocking_send(message).is_err() {
                    break;
                }
            }
        }
        Ok(())
    }
}
