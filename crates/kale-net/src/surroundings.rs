//! What the machine itself can tell about the network it stands in. Used once, to write the first
//! configuration of a house.

use crate::net::IpNet;
use kale_core::MacAddr;
use pnet_datalink::NetworkInterface;
use std::net::{IpAddr, Ipv4Addr};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Surroundings {
    /// The interface that faces the house.
    pub interface: String,
    pub address: Ipv4Addr,
    pub mac: MacAddr,
    pub lan: IpNet,
    pub gateway: Ipv4Addr,
    /// Missing if the machine has not talked to the gateway lately.
    pub gateway_mac: Option<MacAddr>,
}

/// Reads the kernel's routes and neighbours. `None` where they do not exist, or without a gateway.
pub fn look_around() -> Option<Surroundings> {
    let read = |path: &str| std::fs::read_to_string(path).unwrap_or_default();
    let real = |name: &str| {
        let folder = std::path::Path::new("/sys/class/net").join(name);
        folder.join("bridge").exists() || folder.join("device").exists()
    };
    find(&read("/proc/net/route"), &read("/proc/net/arp"), &pnet_datalink::interfaces(), real)
}

fn find(
    routes: &str,
    neighbours: &str,
    interfaces: &[NetworkInterface],
    real: impl Fn(&str) -> bool,
) -> Option<Surroundings> {
    let mut ways: Vec<(bool, u32, &str, Ipv4Addr)> = routes
        .lines()
        .filter_map(|line| {
            let [name, destination, gateway, _, _, _, metric, mask, ..] =
                line.split_whitespace().collect::<Vec<_>>()[..]
            else {
                return None;
            };
            let gateway = Ipv4Addr::from(u32::from_str_radix(gateway, 16).ok()?.to_le_bytes());
            let default = destination == "00000000" && mask == "00000000" && !gateway.is_unspecified();
            // Some systems put a virtual interface in front of the real one. It would show only the
            // machine's own traffic, so bridges and network cards come first.
            default.then_some((!real(name), metric.parse().ok()?, name, gateway))
        })
        .collect();
    ways.sort_unstable();
    ways.into_iter().find_map(|(_, _, name, gateway)| {
        let card = interfaces.iter().find(|i| i.name == name)?;
        let (address, lan) = card.ips.iter().find_map(|net| {
            let IpAddr::V4(address) = net.ip() else { return None };
            let lan = IpNet::new(net.ip(), net.prefix())?;
            lan.contains(IpAddr::V4(gateway)).then_some((address, lan))
        })?;
        Some(Surroundings {
            interface: name.to_owned(),
            address,
            mac: MacAddr(card.mac?.octets()),
            lan,
            gateway,
            gateway_mac: neighbour(neighbours, gateway),
        })
    })
}

fn neighbour(table: &str, address: Ipv4Addr) -> Option<MacAddr> {
    table.lines().find_map(|line| {
        let [ip, _, _, mac, ..] = line.split_whitespace().collect::<Vec<_>>()[..] else { return None };
        (ip.parse() == Ok(address)).then(|| mac.parse().ok())?.filter(|mac| *mac != MacAddr::ZERO)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: &str = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n";
    const ARP: &str = "IP address       HW type     Flags       HW address            Mask     Device\n\
        192.168.7.9      0x1         0x0         00:00:00:00:00:00     *        br0\n\
        192.168.7.1      0x1         0x2         74:83:c2:00:00:01     *        shim-br0\n";

    fn card(name: &str, mac: &str, ips: &[&str]) -> NetworkInterface {
        NetworkInterface {
            name: name.into(),
            description: String::new(),
            index: 1,
            mac: Some(mac.parse().unwrap()),
            ips: ips.iter().map(|ip| ip.parse().unwrap()).collect(),
            flags: 0,
        }
    }

    #[test]
    fn a_plain_server_finds_its_card_and_gateway() {
        let routes = format!(
            "{HEAD}eth0\t00000000\t0107A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
             eth0\t0007A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"
        );
        let cards = [
            card("lo", "00:00:00:00:00:00", &["127.0.0.1/8"]),
            card("eth0", "02:00:00:00:00:05", &["fe80::1/64", "192.168.7.5/24"]),
        ];
        let found = find(&routes, ARP, &cards, |name| name == "eth0").unwrap();
        assert_eq!(
            found,
            Surroundings {
                interface: "eth0".into(),
                address: Ipv4Addr::new(192, 168, 7, 5),
                mac: "02:00:00:00:00:05".parse().unwrap(),
                lan: "192.168.7.0/24".parse().unwrap(),
                gateway: Ipv4Addr::new(192, 168, 7, 1),
                gateway_mac: Some("74:83:c2:00:00:01".parse().unwrap()),
            }
        );
        let silent = find(&routes, "", &cards, |_| true).unwrap();
        assert_eq!(silent.gateway_mac, None);
    }

    /// Unraid with "host access to custom networks" routes through a child of the bridge. Listening
    /// there would show KALE nothing but its own machine.
    #[test]
    fn the_bridge_wins_over_the_virtual_interface_in_front_of_it() {
        let routes = format!(
            "{HEAD}shim-br0\t00000000\t0107A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n\
             br0\t00000000\t0107A8C0\t0003\t0\t0\t5\t00000000\t0\t0\t0\n"
        );
        let cards = [
            card("shim-br0", "02:00:00:00:00:14", &["192.168.7.14/24"]),
            card("br0", "02:00:00:00:00:14", &["192.168.7.14/24"]),
        ];
        assert_eq!(find(&routes, ARP, &cards, |name| name == "br0").unwrap().interface, "br0");
        assert_eq!(
            find(&routes, ARP, &cards, |_| false).unwrap().interface,
            "shim-br0",
            "better than nothing"
        );
    }

    #[test]
    fn without_a_gateway_there_is_nothing_to_write_down() {
        assert_eq!(find(HEAD, ARP, &[], |_| true), None);
        assert_eq!(find("", "", &[], |_| true), None);
        let elsewhere = format!("{HEAD}tun0\t00000000\t0100000A\t0003\t0\t0\t0\t00000000\t0\t0\t0\n");
        assert_eq!(
            find(&elsewhere, ARP, &[card("tun0", "02:00:00:00:00:01", &["10.9.0.2/32"])], |_| true),
            None
        );
    }
}
