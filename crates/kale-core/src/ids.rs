use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use std::{fmt, str::FromStr};

macro_rules! string_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            pub fn new(id: impl Into<String>) -> Self {
                Self(id.into())
            }
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
        impl From<&str> for $name {
            fn from(value: &str) -> Self {
                Self(value.to_owned())
            }
        }
    };
}

string_id!(DeviceId);
string_id!(ZoneId);
string_id!(IncidentId);
string_id!(ActionId);

impl DeviceId {
    /// Identifier for a device known only by its hardware address.
    pub fn from_mac(mac: MacAddr) -> Self {
        Self(format!("mac-{}", hex::encode(mac.0)))
    }

    /// The hardware address in such an identifier.
    pub fn as_mac(&self) -> Option<MacAddr> {
        let mut mac = [0; 6];
        hex::decode_to_slice(self.0.strip_prefix("mac-")?, &mut mac).ok()?;
        Some(MacAddr(mac))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct MacAddr(pub [u8; 6]);

impl MacAddr {
    pub const BROADCAST: Self = Self([0xff; 6]);
    pub const ZERO: Self = Self([0; 6]);

    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        bytes.get(..6).and_then(|b| b.try_into().ok()).map(Self)
    }
    pub fn is_multicast(self) -> bool {
        self.0[0] & 0x01 != 0
    }
    /// Locally administered unicast addresses are what phones use for MAC randomisation.
    pub fn is_randomized(self) -> bool {
        self.0[0] & 0x02 != 0 && !self.is_multicast()
    }
    pub fn oui(self) -> [u8; 3] {
        [self.0[0], self.0[1], self.0[2]]
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = self.0;
        write!(f, "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", b[0], b[1], b[2], b[3], b[4], b[5])
    }
}

impl fmt::Debug for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("invalid MAC address")]
pub struct InvalidMac;

impl FromStr for MacAddr {
    type Err = InvalidMac;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut out = [0u8; 6];
        let mut parts = s.split([':', '-']);
        for slot in &mut out {
            let part = parts.next().filter(|p| p.len() == 2).ok_or(InvalidMac)?;
            *slot = u8::from_str_radix(part, 16).map_err(|_| InvalidMac)?;
        }
        if parts.next().is_some() { Err(InvalidMac) } else { Ok(Self(out)) }
    }
}

impl Serialize for MacAddr {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for MacAddr {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(|_| de::Error::custom("invalid MAC address"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_round_trip_and_flags() {
        let mac: MacAddr = "DA-a1-19-00-01-ff".parse().unwrap();
        assert_eq!(mac.to_string(), "da:a1:19:00:01:ff");
        assert!(mac.is_randomized());
        assert!(!"00:11:32:aa:bb:cc".parse::<MacAddr>().unwrap().is_randomized());
        assert!(MacAddr::BROADCAST.is_multicast() && !MacAddr::BROADCAST.is_randomized());
        for bad in ["", "00:11", "00:11:22:33:44:55:66", "0:1:2:3:4:5", "zz:11:22:33:44:55"] {
            assert_eq!(bad.parse::<MacAddr>(), Err(InvalidMac), "{bad}");
        }
    }
}
