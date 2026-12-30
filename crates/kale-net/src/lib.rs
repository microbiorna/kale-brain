//! KALE-BRAIN network layer: passive packet analysis, IoT anomaly detection and quarantine that
//! always knows how to undo itself.

pub mod capture;
pub mod craft;
pub mod detect;
pub mod dhcp;
pub mod dns;
pub mod enforce;
pub mod honeypot;
pub mod net;
pub mod oui;
pub mod packet;
pub mod quarantine;
pub mod quic;
pub mod sentinel;
pub mod surroundings;
pub mod tls;

pub use net::{IpNet, is_private_ip};
pub use packet::{LinkType, RawFrame};
pub use sentinel::{FlowPeer, FlowView, NetConfig, NetSentinel};
