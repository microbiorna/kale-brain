//! An RTSP camera that streams real H.264 over interleaved TCP.

use base64::{Engine as _, prelude::BASE64_STANDARD};
use openh264::{encoder::Encoder, formats::YUVBuffer};
use parking_lot::Mutex;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinHandle,
};

/// Encodes grey images as one H.264 access unit each. Width and height must be even.
pub fn encode_h264(width: usize, height: usize, images: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut encoder = Encoder::new().unwrap();
    images
        .iter()
        .map(|luma| {
            assert_eq!(luma.len(), width * height);
            let mut yuv = luma.clone();
            yuv.resize(width * height * 3 / 2, 128);
            encoder.encode(&YUVBuffer::from_vec(yuv, width, height)).unwrap().to_vec()
        })
        .collect()
}

/// Splits an Annex B stream into NAL units.
fn nal_units(stream: &[u8]) -> Vec<&[u8]> {
    let mut starts = Vec::new();
    let mut i = 0;
    while i + 3 <= stream.len() {
        if stream[i..i + 3] == [0, 0, 1] {
            starts.push(i + 3);
            i += 3;
        } else {
            i += 1;
        }
    }
    starts
        .iter()
        .enumerate()
        .map(|(n, start)| {
            let mut end = starts.get(n + 1).map_or(stream.len(), |next| next - 3);
            while end > *start && stream[end - 1] == 0 {
                end -= 1;
            }
            &stream[*start..end]
        })
        .collect()
}

pub struct Camera {
    pub address: SocketAddr,
    power: watch::Sender<bool>,
    sessions: Arc<Mutex<u32>>,
    task: JoinHandle<()>,
}

impl Drop for Camera {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Camera {
    /// Plays the access units in a loop at the given rate, protected by HTTP Basic credentials.
    pub async fn start(units: Vec<Vec<u8>>, fps: u32, credentials: Option<(&str, &str)>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (power, powered) = watch::channel(true);
        let sessions = Arc::new(Mutex::new(0));
        let secret =
            credentials.map(|(u, p)| format!("Basic {}", BASE64_STANDARD.encode(format!("{u}:{p}"))));
        let (units, count) = (Arc::new(units), sessions.clone());
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                if !*powered.borrow() {
                    continue;
                }
                let session = Session {
                    units: units.clone(),
                    fps,
                    secret: secret.clone(),
                    power: powered.clone(),
                    count: count.clone(),
                };
                tokio::spawn(session.run(stream));
            }
        });
        Self { address, power, sessions, task }
    }

    pub fn url(&self) -> String {
        format!("rtsp://{}/stream", self.address)
    }

    /// Unplugs or replugs the camera.
    pub fn set_power(&self, on: bool) {
        self.power.send_replace(on);
    }

    /// Streams played so far.
    pub fn sessions(&self) -> u32 {
        *self.sessions.lock()
    }
}

struct Session {
    units: Arc<Vec<Vec<u8>>>,
    fps: u32,
    secret: Option<String>,
    power: watch::Receiver<bool>,
    count: Arc<Mutex<u32>>,
}

impl Session {
    async fn run(mut self, stream: TcpStream) -> Option<()> {
        let (reader, mut writer) = stream.into_split();
        let mut lines = BufReader::new(reader).lines();
        loop {
            let request = lines.next_line().await.ok()??;
            let mut words = request.split(' ');
            let (method, url) = (words.next()?.to_owned(), words.next()?.to_owned());
            let (mut cseq, mut auth) = (String::new(), None);
            loop {
                let line = lines.next_line().await.ok()??;
                if line.is_empty() {
                    break;
                }
                let (name, value) = line.split_once(':')?;
                match name.to_ascii_lowercase().as_str() {
                    "cseq" => value.trim().clone_into(&mut cseq),
                    "authorization" => auth = Some(value.trim().to_owned()),
                    _ => {}
                }
            }
            if self.secret.is_some() && auth != self.secret && method != "OPTIONS" {
                let refusal = format!(
                    "RTSP/1.0 401 Unauthorized\r\nCSeq: {cseq}\r\nWWW-Authenticate: Basic realm=\"camera\"\r\n\r\n"
                );
                writer.write_all(refusal.as_bytes()).await.ok()?;
                continue;
            }
            let (headers, body) = match method.as_str() {
                "DESCRIBE" => {
                    (format!("Content-Type: application/sdp\r\nContent-Base: {url}/\r\n"), self.sdp())
                }
                "SETUP" => (
                    "Transport: RTP/AVP/TCP;unicast;interleaved=0-1\r\nSession: 12345678\r\n".into(),
                    String::new(),
                ),
                "PLAY" => (
                    format!("Session: 12345678\r\nRTP-Info: url={url}/trackID=0;seq=1;rtptime=0\r\n"),
                    String::new(),
                ),
                _ => (
                    "Public: OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN, GET_PARAMETER\r\n".into(),
                    String::new(),
                ),
            };
            let length =
                if body.is_empty() { String::new() } else { format!("Content-Length: {}\r\n", body.len()) };
            writer
                .write_all(
                    format!("RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\n{headers}{length}\r\n{body}").as_bytes(),
                )
                .await
                .ok()?;
            if method == "PLAY" {
                *self.count.lock() += 1;
                return self.play(&mut writer).await;
            }
        }
    }

    fn sdp(&self) -> String {
        let find = |kind: u8| {
            let unit = self.units[0].clone();
            let nal = nal_units(&unit).into_iter().find(|n| n[0] & 0x1f == kind).map(<[u8]>::to_vec).unwrap();
            (BASE64_STANDARD.encode(&nal), nal)
        };
        let ((sps, raw), (pps, _)) = (find(7), find(8));
        let profile = raw[1..4].iter().map(|b| format!("{b:02X}")).collect::<String>();
        format!(
            "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=camera\r\nc=IN IP4 0.0.0.0\r\nt=0 0\r\na=control:*\r\nm=video 0 RTP/AVP 96\r\n\
             a=rtpmap:96 H264/90000\r\na=fmtp:96 packetization-mode=1;profile-level-id={profile};sprop-parameter-sets={sps},{pps}\r\na=control:trackID=0\r\n"
        )
    }

    async fn play(&mut self, writer: &mut (impl AsyncWriteExt + Unpin)) -> Option<()> {
        let mut seq = 1u16;
        let mut tick = tokio::time::interval(Duration::from_millis(u64::from(1000 / self.fps)));
        for n in 0u32.. {
            tokio::select! {
                _ = tick.tick() => {}
                _ = self.power.wait_for(|on| !on) => return None,
            }
            // Restart at a key frame each round so that late joiners can decode.
            let unit = &self.units[n as usize % self.units.len()];
            let nals = nal_units(unit);
            let timestamp = n.wrapping_mul(90_000 / self.fps);
            let mut out = Vec::new();
            for (i, nal) in nals.iter().enumerate() {
                let last_nal = i + 1 == nals.len();
                if nal.len() <= 1400 {
                    rtp(&mut out, &mut seq, timestamp, last_nal, &[nal]);
                    continue;
                }
                // Fragmentation units (RFC 6184, FU-A).
                let (indicator, kind) = (nal[0] & 0xe0 | 28, nal[0] & 0x1f);
                let pieces: Vec<&[u8]> = nal[1..].chunks(1300).collect();
                for (j, piece) in pieces.iter().enumerate() {
                    let (first, last) = (j == 0, j + 1 == pieces.len());
                    let header = u8::from(first) << 7 | u8::from(last) << 6 | kind;
                    rtp(&mut out, &mut seq, timestamp, last && last_nal, &[&[indicator, header], piece]);
                }
            }
            writer.write_all(&out).await.ok()?;
        }
        None
    }
}

fn rtp(out: &mut Vec<u8>, seq: &mut u16, timestamp: u32, marker: bool, parts: &[&[u8]]) {
    let len = 12 + parts.iter().map(|p| p.len()).sum::<usize>();
    out.extend_from_slice(&[b'$', 0]);
    out.extend_from_slice(&(len as u16).to_be_bytes());
    out.extend_from_slice(&[0x80, u8::from(marker) << 7 | 96]);
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&timestamp.to_be_bytes());
    out.extend_from_slice(&0x4b41_4c45u32.to_be_bytes());
    parts.iter().for_each(|p| out.extend_from_slice(p));
    *seq = seq.wrapping_add(1);
}
