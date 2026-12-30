# Security

## Reporting a problem

Please do not open a public issue. Use **[Report a vulnerability](https://github.com/microbiorna/kale-brain/security/advisories/new)** under the Security tab; only the maintainer can read it.

Tell me the version, what an attacker could do, and the steps to get there. Use the simulated house or made-up data, never recordings of real people. I answer as soon as I can and tell you when the fix is out. If you like, the release notes name you.

## Supported versions

| Version | Fixes |
| --- | --- |
| 0.1.x | Yes |

## What counts as a vulnerability

- Reaching the panel or the API without the key, or doing more with a sensor's key than delivering data
- Making KALE connect to an address outside the local network
- Getting a device that is marked `admin` blocked, or a block that does not end
- Making KALE lock a door while a smoke or gas detector sounds
- Changing the log without the check noticing
- Seeing a picture from a camera while the Privacy Shield keeps it dark
- A network packet, a Zigbee message, a radio frame or a picture that crashes KALE

An attack that KALE does not notice is a bug, not a vulnerability. Please open a normal issue for it, with a capture file if you can share one.

## What is known and accepted

- Whoever controls the machine that runs KALE also holds the keys of the log and can write a new history. Evidence bundles kept elsewhere reveal that.
- Without TLS (`tls = "off"`) the key of the panel can be read by others on the same network.

[Security and limits](docs/en/security.md) has the full threat model.
