use bytes::Bytes;
use kale_core::{DeviceId, MacAddr, Timestamp, event::StreamReason};
use kale_net::{RawFrame, honeypot::Touch};
use kale_physical::vision::Frame;
use serde_json::Value;
use std::sync::Arc;

/// Everything KALE can sense, exactly as it arrives from the outside.
#[derive(Clone, Debug)]
pub enum SensorInput {
    /// A captured frame: Ethernet, bare IP, or 802.11 with a radiotap header.
    Packet(RawFrame),
    /// An 802.11 management frame without capture header.
    Wifi {
        ts: Timestamp,
        frame: Bytes,
    },
    /// A BLE advertisement with its raw AD structures.
    Ble {
        ts: Timestamp,
        address: MacAddr,
        rssi: i16,
        data: Bytes,
    },
    Mqtt {
        ts: Timestamp,
        topic: String,
        payload: Bytes,
    },
    /// All Home Assistant states, sent once per connection.
    HaStates {
        ts: Timestamp,
        states: Vec<Value>,
    },
    HaState {
        ts: Timestamp,
        old: Value,
        new: Value,
    },
    Image {
        ts: Timestamp,
        camera: DeviceId,
        frame: Arc<Frame>,
    },
    CameraHealth {
        ts: Timestamp,
        camera: DeviceId,
        online: bool,
        reason: StreamReason,
    },
    /// 16 kHz mono PCM. Analysed and dropped, never stored.
    Audio {
        ts: Timestamp,
        microphone: DeviceId,
        pcm: Arc<Vec<i16>>,
    },
    Decoy {
        ts: Timestamp,
        touch: Touch,
    },
    /// Connection state of an adapter.
    Adapter {
        ts: Timestamp,
        name: String,
        online: bool,
        detail: String,
    },
}

impl SensorInput {
    pub fn ts(&self) -> Timestamp {
        match self {
            Self::Packet(frame) => frame.ts,
            Self::Wifi { ts, .. }
            | Self::Ble { ts, .. }
            | Self::Mqtt { ts, .. }
            | Self::HaStates { ts, .. }
            | Self::HaState { ts, .. }
            | Self::Image { ts, .. }
            | Self::CameraHealth { ts, .. }
            | Self::Audio { ts, .. }
            | Self::Decoy { ts, .. }
            | Self::Adapter { ts, .. } => *ts,
        }
    }

    /// Moves the input in time. Used to model clock skew between sensors.
    pub fn set_ts(&mut self, value: Timestamp) {
        match self {
            Self::Packet(frame) => frame.ts = value,
            Self::Wifi { ts, .. }
            | Self::Ble { ts, .. }
            | Self::Mqtt { ts, .. }
            | Self::HaStates { ts, .. }
            | Self::HaState { ts, .. }
            | Self::Image { ts, .. }
            | Self::CameraHealth { ts, .. }
            | Self::Audio { ts, .. }
            | Self::Decoy { ts, .. }
            | Self::Adapter { ts, .. } => *ts = value,
        }
    }
}
