# Changelog

Versions follow [Semantic Versioning](https://semver.org). Before 1.0 the configuration file may change between minor versions; such changes are named here.

## 0.1.1 (2026-12-30)

Please update if you have connected Home Assistant or MQTT.

- **A dry-run now changes nothing in the whole house.** In 0.1.0 it held back network blocks only: with Home Assistant or MQTT connected, an alarm really locked the doors and sounded the siren. Both are only recorded now, as are AdGuard Home and Unbound.
- **The panel and the notifications no longer claim that something was done.** During a trial they say "Rehearsal, not carried out", an incident stays open instead of "contained", and devices are not drawn as cut off.
- A block from the trial does not become real when you choose a driver later.
- **The emergency lock works in a house whose devices have no type yet.** It failed there and left the doors alone. It now also cuts off devices that KALE does not know, and tells the doors to lock whatever becomes of the network.

## 0.1.0 (2026-12-30)

The first public release.

- **One verdict from many signals.** Eleven attack chains over network packets, Zigbee2MQTT, Home Assistant, RTSP and ONVIF cameras, sound, and Wi-Fi and Bluetooth frames. Every alarm shows how much each piece of evidence counted.
- **Reactions that end by themselves.** Quarantine and internet blocks with nftables, iptables, AdGuard Home or Unbound, door locks, siren, encrypted clips. Your own computers, the gateway and KALE can never be blocked.
- **Dry-run from the start.** KALE writes down what it would have done and changes nothing until you choose a driver.
- **A first configuration that writes itself.** With `KALE_INIT=true` a new installation recognises its network, protects the router and the server, and starts watching. The Unraid template uses this.
- **Doors stay unlocked** for as long as a smoke, gas or carbon monoxide detector sounds.
- **A signed log** that the browser and the command line can check independently.
- **A simulated house** with four scenarios, to look around without connecting anything.
- **Images for amd64 and arm64**, release archives, a systemd unit and an Unraid template.

Tested on a simulated house and against real Linux kernels, a real Mosquitto and a real browser. It has watched one real network for some hours, not for months. [Security and limits](docs/en/security.md) lists what was tested and how.
