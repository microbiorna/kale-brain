//! Vendor lookup from the hardware address prefix, using a table generated from the IEEE registry.

use kale_core::MacAddr;
use std::{collections::HashMap, sync::LazyLock};

static TABLE: LazyLock<HashMap<[u8; 3], &'static str>> = LazyLock::new(|| {
    include_str!("../data/oui.tsv")
        .lines()
        .filter_map(|line| line.split_once('\t'))
        .flat_map(|(vendor, prefixes)| prefixes.split(' ').map(move |p| (p, vendor)))
        .filter_map(|(prefix, vendor)| {
            let mut key = [0u8; 3];
            hex::decode_to_slice(prefix, &mut key).ok()?;
            Some((key, vendor))
        })
        .collect()
});

/// Made-up addresses that mean something all the same.
const VIRTUAL: [(&[u8], &str); 2] = [(&[0x52, 0x54, 0x00], "QEMU/KVM"), (&[0x02, 0x42], "Docker")];

pub fn vendor(mac: MacAddr) -> Option<&'static str> {
    if mac.is_randomized() {
        return VIRTUAL.iter().find(|(prefix, _)| mac.0.starts_with(prefix)).map(|(_, name)| *name);
    }
    TABLE.get(&mac.oui()).copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vendors_resolve_and_randomised_addresses_do_not() {
        assert_eq!(vendor("b8:27:eb:00:00:01".parse().unwrap()), Some("Raspberry Pi"));
        assert_eq!(vendor("00:11:32:aa:bb:cc".parse().unwrap()), Some("Synology"));
        assert_eq!(vendor("02:11:32:aa:bb:cc".parse().unwrap()), None);
        assert_eq!(vendor("52:54:00:aa:bb:cc".parse().unwrap()), Some("QEMU/KVM"));
        assert!(TABLE.len() > 9_000);
    }
}
