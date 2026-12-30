<div align="center">

<img src="docs/assets/icon.png" width="76" alt="">

# KALE-BRAIN

**Smart home security is split in two: one half watches the doors, the other half watches the network.<br>
KALE-BRAIN reads both in one service on your own hardware. No cloud.**

<img src="docs/badges/zero-cloud.svg" alt="Cloud: zero"> <img src="docs/badges/rust-bun.svg" alt="Built with Rust and Bun"> <img src="docs/badges/out-of-sample.svg" alt="Out-of-sample runs: 750 of 750, simulated"> <img src="docs/badges/known-cves.svg" alt="Known CVEs in dependencies: 0 on 2026-12-30"> <img src="docs/badges/ledger.svg" alt="Ledger: local, Ed25519"> <a href="LICENSE"><img src="docs/badges/license.svg" alt="License: AGPL-3.0"></a>

[Try it](#try-it) · [Compare](#how-it-compares) · [How it is built](#how-it-is-built) · [Not tested yet](#what-is-not-tested-yet) · [Your house](#connect-your-own-house) · [Türkçe](README.tr.md)

<img src="docs/assets/demo-attack.webp" width="960" alt="A break-in on the simulated house: Zigbee sensors fade, the garden camera is thrown off the Wi-Fi, the lock is forced. KALE links the three steps on the floor plan, explains them and isolates two unknown devices.">

<sub>A simulated break-in at ten times real speed. The quiet minutes before it run faster still.</sub>

</div>

A door sensor that goes quiet looks like a flat battery. A camera that drops off the Wi-Fi looks like an update. A lock that reports force could be a child leaning on the handle. Each of these has a harmless explanation, and each one shows up in a different app.

When all three happen within three minutes, it is a burglary. I wanted something that notices that.

KALE-BRAIN listens to raw network packets, Zigbee2MQTT, Home Assistant, cameras and Wi-Fi/Bluetooth frames. It adds up the evidence, tells you what it thinks is going on and why, and can react for a limited time: take unknown devices off the network, lock the doors, sound the siren. *Kale* is Turkish for castle.

**Status:** 0.1.0, the first public release. Nearly all testing happened on a simulated house; it has only just started to watch a real network. So it starts in dry-run: it tells you what it would have done and changes nothing.

## Try it

```bash
docker run --rm -p 127.0.0.1:5253:5253 -e KALE_DEMO=true -e KALE_LISTEN=0.0.0.0:5253 ghcr.io/microbiorna/kale-brain
```

Open <http://127.0.0.1:5253> and press **Start** next to *RF Jamming and Break-in*. There is no account, and the demo does not touch your network. The button at the top right switches to English.

You are looking at a simulated house with more than 30 devices. It produces Ethernet frames, Zigbee messages, 802.11 frames and camera pictures, and the detectors get nothing but those. No alarm is scripted.

Things worth clicking:

1. The numbers 1, 2, 3 on the plan are the steps of the attack. The same steps are explained on the right.
2. **Look into it** shows how much each piece of evidence counted.
3. **Ledger**, then *Verify in this browser*, then *Change one letter*.
4. Any device can be quarantined with one click and brought back with another.

From the source code: `./scripts/dev-up.sh`. The first build takes a few minutes, later starts about five seconds.

![The break-in on the floor plan, with the three steps and the evidence for them](docs/assets/hero-attack-chain.png)

## How it compares

It does not replace a video recorder or a firewall. It covers what falls between them.

| | [Frigate](https://frigate.video) | [Firewalla](https://firewalla.com) | Cloud cameras | **KALE-BRAIN** |
|---|---|---|---|---|
| What it is | Local video recorder with object detection | Firewall appliance | A camera and its vendor's service | Correlates network, radio, sensors and cameras |
| Understands camera pictures | Yes, its strength | No | Yes | Basic: people, a door being forced. Does not record |
| Door, motion and lock sensors | Through Home Assistant | No | The vendor's own | Zigbee2MQTT, Home Assistant |
| Radio jamming, Wi-Fi deauthentication | – | – | – | Yes |
| Watches network traffic | No | Yes, its strength | No | Yes, where the traffic passes it |
| Cuts off a hijacked device | No | Blocks, and quarantines new devices[^fw] | No | For a limited time, also between neighbours on one Linux bridge |
| One verdict from all of it | No | No | No | Yes, with the weight of every piece of evidence |
| Data stays in the house | By default[^fr] | Mostly. Device metadata and hashed lookups go to its cloud[^fp] | Not by default | Yes, other connections are refused in code |
| History that shows tampering | – | – | – | Signed, can be checked offline |
| Proven in real homes | For years | Yes | Yes | **Not yet** |

<sub>A dash means I found nothing about it in the documentation in December 2026. If I got something wrong, please open an issue.</sub>

[^fw]: [New Device Quarantine](https://help.firewalla.com/hc/en-us/articles/360058853313-Firewalla-New-Device-Quarantine). Keeping a device away from others on the same LAN needs its access point.
[^fr]: Frigate+ and cloud providers for generative descriptions are optional and send images out. See the [Frigate documentation](https://docs.frigate.video/).
[^fp]: [Questions related to privacy and data visibility](https://help.firewalla.com/hc/en-us/articles/360012760073-Questions-related-to-privacy-and-data-visibility).

## How it is built

**Quarantine has to work on layer 2.** My first version put the MAC of a hijacked plug into an nftables set and dropped it in the `inet` table. The tests were green, because they used two subnets. With both devices on one bridge, the plug talked to the NAS as if nothing had happened: bridged frames never reach `inet`. There is now a second table in the `bridge` family. The timeouts live in the kernel sets, so a block ends on time even if KALE has crashed. [The test](crates/kale-net/tests/linux_kernel.rs) builds a small house out of network namespaces on a real kernel and tries to get through with real packets.

**750 runs on seeds I never tuned on.** In 450 of them an intruder improvises while 3% of the signals get lost, 3% arrive twice and clocks are off by up to 400 ms. The other 300 are ordinary days, and on half of those everything that could cause a false alarm happens at once. All 450 attacks were caught and stopped, and no ordinary day raised an alarm. A block only counts if the bytes really stop flowing. This tells me that the logic holds. It tells nobody anything about a real house. ([code](crates/kale-sim/tests/scenarios.rs))

**The first real network found what the simulator could not.** Within minutes three things were wrong. A computer I had just added to the configuration showed up twice, and the old entry hid the protection of the new one. The server kept changing its address, because its containers have addresses of their own behind the same network card. And the names of cloud load balancers were taken for malware. While fixing these I found a worse one: an attacker whose very first packet claims to be the router *became* the router in the inventory, and the router is never blocked. An address now belongs to whoever has been using it, and a borrowed one is not written down. ([tests](crates/kale-net/tests/detection.rs))

**Doors must not lock during a fire.** The worst bug I found was in this rule. It expired 15 minutes after the first smoke report, but a detector reports smoke once and a fire can last an hour. Now a door stays unlocked for as long as any smoke, gas or carbon monoxide detector sounds and for 15 minutes after, no matter what else is going on. [The test](crates/kale-sim/tests/operator.rs) lets it burn for 50 minutes and restarts KALE in the middle.

**A small MQTT client of my own.** The library I started with brought in five known advisories through its TLS stack and resolved host names a second time, behind the guard that keeps KALE inside the local network. KALE needs only a small part of MQTT 3.1.1, so I built [just that part](crates/kale-physical/src/mqtt.rs). It is under 500 lines and runs against a real Mosquitto in the tests. The downside: far fewer people have read it.

**The browser can check the ledger itself.** Every event and decision is chained with BLAKE3 and signed with Ed25519. The panel can download the raw entries and [redo all the arithmetic](apps/dashboard/src/lib/ledger.ts), so you do not depend on the server's answer. The page still comes from KALE, of course. If you suspect KALE itself, export an evidence bundle and check it on another computer with `kaled verify-bundle`.

![The browser has verified every entry itself and finds the one letter that was changed](docs/assets/browser-ledger-verify.png)

**Evidence is counted in decibels.** A break-in starts at -40 dB, which is how unlikely it normally is. Every piece of evidence adds something, a harmless circumstance subtracts, and the alarm goes off at +10. Turing and Good counted this way at Bletchley Park. The nice thing about it is that "why did it go off?" is answered by the sum itself.

![The evidence staircase from minus 40 to plus 42 decibels](docs/assets/evidence-staircase.png)

**No connections to the outside.** All outgoing connections go through [one guard](crates/kale-egress/src/lib.rs) that accepts private addresses only and also checks what a name really resolved to. The panel loads nothing from other servers.

## What it watches

| | |
|---|---|
| **Network** | ARP spoofing, port scans, exfiltration, command-and-control traffic, rogue DHCP, TLS fingerprints (JA4), QUIC. It learns what is normal for each device |
| **Sensors and cameras** | Zigbee2MQTT, Home Assistant, RTSP and ONVIF cameras, sounds such as breaking glass |
| **Radio** | Zigbee jamming, Wi-Fi deauthentication, impostor access points, BLE trackers |
| **What it can do** | Cut internet access, quarantine, block by DNS, lock doors, sound a siren, keep an encrypted clip. Every block ends by itself, can be undone with one click and never touches your own computers |
| **Privacy** | While somebody is home, indoor cameras are dark and people are masked outdoors |

![A camera that sends video to an unknown server is cut off from the internet](docs/assets/exfiltration-blocked.png)

<sub>A camera starts sending video to a server it has never talked to. Twenty seconds later it is cut off, and the rest of the house stays online.</sub>

```mermaid
flowchart LR
  net[Network packets] --> sentinel[kale-net]
  z2m[Zigbee2MQTT, HA] --> physical[kale-physical]
  rf[Wi-Fi, BLE] --> physical
  cam[Cameras, sound] --> physical
  sentinel --> core[kale-core<br/>correlation, behaviour, ledger]
  physical --> core
  twin[kale-sim<br/>simulated house] -.raw signals.-> sentinel
  twin -.raw signals.-> physical
  core --> act[Quarantine, locks,<br/>siren, clip, notification]
  core --> panel[Panel]
```

The core is Rust, the panel is React built with Bun. `crates/` holds the core, `apps/dashboard` the panel, `infra/` and `deploy/` the images, templates and releases.

## What is not tested yet

- **A real burglary, obviously, and long use in a real house.** All detection numbers here come from a simulator I built for this project, so the tests share my assumptions.
- **The weights are set by hand.** There is no data set of burglaries to learn them from. Read the probability in the panel as the result of a sum, not as a measured frequency.
- **Real cameras.** RTSP and ONVIF were tested against a server that speaks the protocols. The person detector was trained on synthetic scenes, and I do not know how it does in your garden. H.265 is not decoded.
- **Traffic it cannot see.** Exfiltration and scans need KALE on the router, on a bridge in front of it, or on a mirror port. Traffic between two ports of a hardware switch cannot be blocked at all.
- **Anything but Linux in live mode.** Blocking needs nftables or iptables, or a router you can reach over SSH.
- **Wi-Fi attacks without a monitor-mode adapter.** Zigbee jamming does not need one; it shows in link quality and lost nodes.
- **No review from outside the project.** That includes the MQTT client and the ledger format.

It is not a certified alarm system. [Security and limits](docs/en/security.md) has the threat model and the full list of what was tested and how.

## Connect your own house

**Unraid:** run this in the terminal of the server, then choose *kale-brain* under Docker, Add Container.

```bash
curl -fsSL https://raw.githubusercontent.com/microbiorna/unraid-templates/main/kale-brain.xml -o /boot/config/plugins/dockerMan/templates-user/my-kale-brain.xml
```

Nothing has to be filled in. KALE finds your network, writes its first configuration and starts in dry-run. The container does not even have permission to change a firewall.

**Docker, systemd, Home Assistant, MQTT, cameras, radio:** see [Installation](docs/en/installation.md). [Usage](docs/en/usage.md) covers the panel, alarms, privacy and writing your own rules.

Let it watch for a week or more before you allow it to act.

## Run the tests

```bash
./scripts/verify-all.sh
```

This runs the lints, the unit and property tests, nftables and packet capture on a real Linux kernel, a real Mosquitto, the 750 runs, the panel in Chromium, a check of the dependencies for known vulnerabilities, and a test that quarantines a device in the kernel firewall of the production image. The pictures on this page come from the running program (`./scripts/showcase.sh`).

## About

I designed KALE-BRAIN and decide what goes in. AI coding tools helped along the way. Design decisions are written down in [docs/DECISIONS.md](docs/DECISIONS.md) (in Turkish).

[AGPL-3.0-or-later](LICENSE). Found a security problem? See [SECURITY.md](SECURITY.md). Typeface: Commissioner (OFL-1.1).
