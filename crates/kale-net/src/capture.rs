//! Frame sources: capture files and live interfaces.

use crate::packet::{LinkType, RawFrame};
use bytes::Bytes;
use kale_core::{Timestamp, time::Clock};
use pcap_file::{
    DataLink,
    pcap::PcapReader,
    pcapng::{Block, PcapNgReader},
};
use pnet_datalink::{Channel, Config};
use std::{
    fs::File,
    io::{self, BufReader, Read, Seek, SeekFrom},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
    time::Duration,
};

#[derive(Debug, thiserror::Error)]
pub enum CaptureError {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("capture file: {0}")]
    Format(String),
    #[error("unsupported link type {0:?}")]
    LinkType(DataLink),
    #[error("interface {0} not found")]
    NoInterface(String),
}

fn link_type(link: DataLink) -> Result<LinkType, CaptureError> {
    match link {
        DataLink::ETHERNET => Ok(LinkType::Ethernet),
        DataLink::RAW | DataLink::IPV4 | DataLink::IPV6 => Ok(LinkType::RawIp),
        DataLink::IEEE802_11_RADIOTAP => Ok(LinkType::Radiotap),
        other => Err(CaptureError::LinkType(other)),
    }
}

fn timestamp(d: Duration) -> Timestamp {
    Timestamp(i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Replays a pcap or pcapng file in order. Returns the number of frames delivered.
pub fn read_file(path: &Path, mut sink: impl FnMut(RawFrame)) -> Result<u64, CaptureError> {
    let format = |e: &dyn std::fmt::Display| CaptureError::Format(e.to_string());
    let mut file = File::open(path)?;
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic)?;
    file.seek(SeekFrom::Start(0))?;
    let file = BufReader::new(file);
    let mut count = 0;
    if magic == [0x0a, 0x0d, 0x0d, 0x0a] {
        let mut reader = PcapNgReader::new(file).map_err(|e| format(&e))?;
        while let Some(block) = reader.next_block() {
            let (block, state) = block.map_err(|e| format(&e))?;
            let Block::EnhancedPacket(p) = block else { continue };
            let Some(interface) = state.interfaces().get(p.interface_id as usize) else { continue };
            let link = link_type(interface.linktype)?;
            sink(RawFrame {
                ts: timestamp(p.timestamp),
                link,
                data: Bytes::copy_from_slice(&p.data),
                wire_len: p.original_len,
            });
            count += 1;
        }
    } else {
        let mut reader = PcapReader::new(file).map_err(|e| format(&e))?;
        let link = link_type(reader.header().datalink)?;
        while let Some(packet) = reader.next_packet() {
            let p = packet.map_err(|e| format(&e))?;
            sink(RawFrame {
                ts: timestamp(p.timestamp()),
                link,
                data: Bytes::copy_from_slice(p.data()),
                wire_len: p.orig_len(),
            });
            count += 1;
        }
    }
    Ok(count)
}

/// A running capture thread. Dropping it stops the capture.
pub struct LiveCapture {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Drop for LiveCapture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            // The read timeout bounds how long this can take.
            if thread.join().is_err() {
                tracing::warn!("capture thread ended with a panic");
            }
        }
    }
}

impl LiveCapture {
    pub fn is_running(&self) -> bool {
        self.thread.as_ref().is_some_and(|t| !t.is_finished())
    }
}

/// Captures from a network interface. Needs CAP_NET_RAW on Linux or access to /dev/bpf on macOS.
/// The sink returns false to end the capture.
pub fn open_live(
    interface: &str,
    clock: Arc<dyn Clock>,
    mut sink: impl FnMut(RawFrame) -> bool + Send + 'static,
) -> Result<LiveCapture, CaptureError> {
    let device = pnet_datalink::interfaces()
        .into_iter()
        .find(|i| i.name == interface)
        .ok_or_else(|| CaptureError::NoInterface(interface.to_owned()))?;
    let link = interface_link_type(interface);
    let config = Config {
        read_buffer_size: 1 << 18,
        read_timeout: Some(Duration::from_millis(250)),
        promiscuous: true,
        ..Config::default()
    };
    let mut receiver = match pnet_datalink::channel(&device, config)? {
        Channel::Ethernet(_, receiver) => receiver,
        _ => return Err(CaptureError::Format("unexpected channel type".into())),
    };
    let stop = Arc::new(AtomicBool::new(false));
    let stopped = stop.clone();
    let name = interface.to_owned();
    let thread = std::thread::Builder::new().name(format!("capture-{name}")).spawn(move || {
        while !stopped.load(Ordering::Relaxed) {
            match receiver.next() {
                Ok(data) => {
                    let wire_len = u32::try_from(data.len()).unwrap_or(u32::MAX);
                    if !sink(RawFrame { ts: clock.now(), link, data: Bytes::copy_from_slice(data), wire_len })
                    {
                        break;
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => {
                    tracing::error!(interface = %name, error = %e, "capture stopped");
                    break;
                }
            }
        }
    })?;
    Ok(LiveCapture { stop, thread: Some(thread) })
}

/// Linux reports the hardware type in sysfs: 803 is a monitor-mode radio, 65534 a tunnel.
fn interface_link_type(interface: &str) -> LinkType {
    match std::fs::read_to_string(format!("/sys/class/net/{interface}/type")).ok().as_deref().map(str::trim) {
        Some("803") => LinkType::Radiotap,
        Some("65534") => LinkType::RawIp,
        _ => LinkType::Ethernet,
    }
}
