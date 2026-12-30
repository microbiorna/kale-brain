# Security and limits

[Türkçe](../tr/guvenlik.md)

## How KALE protects itself

- **No connections to the outside.** Every outgoing connection passes a single check that allows local addresses only. The result of name resolution is checked as well: if a name later points to a public address, no connection is made. Exceptions are written by hand into `[egress] allow`.
- **The panel.** The operator key is created on the first start. A session lasts twelve hours, and at most eight wrong attempts per minute are accepted. Requests that change something can only come from the panel itself; a page on the internet cannot use it, even if it points its own domain at this machine. The page is served with a content policy that allows no outside source at all.
- **Sensors have their own key.** A captured ESP32 can deliver data and nothing else: it cannot read anything or open a door.
- **The vault.** Clips are encrypted with ChaCha20-Poly1305. With a passphrase, the key is not stored on disk but derived with Argon2id.
- **The ledger.** Entries are chained with BLAKE3 and signed with Ed25519. The whole history is verified on every start; a damaged ledger is not deleted but set aside as evidence.
- **The container.** Its file system is read-only. The demo runs without root; live mode gets raw sockets and firewall access and nothing else.

## How KALE protects you from KALE

A wrong decision must not leave the house without a network:

- Administrator devices, the gateway and KALE itself cannot be blocked. The firewall is not touched before at least one administrator device is defined.
- An intruder who borrows the address of your computer does not take your computer down with it: a block leaves out every address that a protected device uses.
- An automatic block lasts one hour at most. The kernel keeps the time as well: the block ends even if KALE crashes or the machine hangs.
- At most five automatic blocks at a time and twelve per hour.
- If the `health_targets` stop answering after a block, it is undone at once.
- Doors are not locked while a smoke, gas or carbon monoxide detector sounds, however long that takes, nor for 15 minutes after. Detectors on Zigbee2MQTT and Home Assistant are recognised by themselves, a microphone recognises the sound of a smoke alarm.

These numbers can be changed under `[enforcement.policy]`.

## What it does not protect against

- **If the machine that runs KALE is taken over**, the attacker also has the key of the ledger and can write a new history from the beginning. Only traces kept elsewhere reveal that: the witness in your browser and evidence bundles you downloaded earlier.
- **It cannot judge traffic it does not see.** Without a mirror port, and away from the router, exfiltration and scans go unnoticed.
- **It does not read encrypted content.** It judges by destination, volume, time and fingerprint. Data that leaks slowly through a familiar server may be missed.
- **Separating two devices on one switch** needs the nftables driver and a bridge under KALE's control that carries the traffic. What passes between two ports of a hardware switch never reaches the router and cannot be blocked. The `iptables` driver needs `br_netfilter` for this. The most solid measure is a separate VLAN for smart devices.
- **DNS blocking** does not stop a device that connects to an IP address directly.
- **Without power or internet**, KALE cannot tell anybody outside. A battery and a cellular line are not its job.
- It is not a certified alarm system and does not meet the requirements of insurers or authorities.

## What was tested, and what was not

To be honest about it:

| Tested | How |
|---|---|
| Detection and response | On a digital twin producing raw signals, with 750 days and attacks never used for tuning, including message loss, duplicates and clock skew |
| nftables, iptables, packet capture, Unbound | On a real Linux kernel, with real packets |
| MQTT | With a real Mosquitto |
| Vision-language model | With a real Ollama |
| The panel | In Chromium, against the real service |
| Watching a real network | The first hours of 0.1.0 on one home server with containers and virtual machines, in dry-run |

| Not tested | What that means |
|---|---|
| Real cameras | RTSP and ONVIF were tested with a test server that speaks the real protocol. Watch your own camera closely for the first days. |
| The silhouette model on real footage | It was trained on synthetic scenes. It is right in 98 percent of held-out synthetic scenes; how well it does in a real garden, **we do not know**. |
| Real Home Assistant and Zigbee2MQTT installations | Their interfaces were tested with servers that produce the same messages. |
| Real sound recordings | The sound classifier was tuned with synthetic sounds. |
| Real attackers | Success on the digital twin is no guarantee for your house. |

This is why KALE starts in `dry-run`. Watch first, then give it power.
