# Installation

[Türkçe](../tr/kurulum.md)

Open the demo first, get to know the panel, then connect your own house. The demo touches no device.

## 1. Demo: the simulated house

With nothing but Docker:

```bash
docker run --rm -p 127.0.0.1:5253:5253 -e KALE_DEMO=true -e KALE_LISTEN=0.0.0.0:5253 ghcr.io/microbiorna/kale-brain
```

Panel: <http://127.0.0.1:5253>. The demo asks for no key, and this command makes it reachable from this machine only. Start an attack under "Live scenario". The button at the top right switches to English. The house lives by the clock: add `-e KALE_DEMO_HOUR=3` to see it at night, or 15 when everybody is out.

From the source code, `docker compose up -d` builds the same image. With Rust and Bun installed, `./scripts/dev-up.sh` starts the demo directly; with `--background` it gives the terminal back, and `./scripts/dev-down.sh` stops it.

Release archives need neither compiler nor internet on the machine they run on. They contain the program or a Docker image, for amd64 and arm64. `./scripts/build-release.sh` makes them, and [their README](../../deploy/release/README.md) explains how to use them.

## 2. Where should KALE run?

KALE judges only the traffic it can see. The options, best first:

| Place | What it sees | Blocking |
|---|---|---|
| A Linux router itself, or a bridge in front of it | All traffic | `nftables`, directly |
| A server on a mirror (SPAN) port | All traffic | `nft` on the router over SSH |
| Any server on the network (Unraid, mini PC) | Broadcasts such as ARP and DHCP, and everything to and from this server and its virtual machines. If the DNS server of the house runs there, also every name that is asked for | DNS level, with AdGuard Home or Unbound |

With the third option, KALE misses uploads and scans that do not involve this server. Sensors, cameras and radio work in full. The cheapest improvement is a switch with a mirror port.

## 3. Configuration

On Unraid, and wherever `KALE_INIT=true` is set, KALE writes the first configuration itself: it finds the network card and the gateway, protects both the gateway and its own server, and only watches. Everything else is in the file as well, ready to be switched on. An existing file is never changed.

By hand, from the source code:

```bash
cp config/kale.example.toml config/kale.toml
umask 077
openssl rand -base64 24 > config/secrets/mqtt_password
```

In `config/kale.toml`, in this order:

1. **`[house]`**: time zone and night hours.
2. **`[[zones]]`**: rooms, as rectangles on a plan of 1200 by 760 units.
3. **`[[devices]]`**: at least the router, KALE itself and your own computer. Give these three `trust = "admin"`: they are never blocked. KALE refuses to touch the firewall before an administrator device is defined.
4. The connections you use: `[mqtt]`, `[home_assistant]`, `[[cameras]]`, `[network]`. Delete the sections you do not use.

Devices that are not listed are not lost: KALE adds them to the panel as "unknown" once it sees them. You can give them a name, type and room there. If you add one to the file later, it stays the same device and keeps what KALE has learned about it.

KALE recognises a device by its hardware address (`mac`):

- Phones and Macs invent one for every network and may change it. Choose a fixed one for your home network (iOS and macOS: Private Wi-Fi Address, Fixed), or your own computer is a stranger again one day.
- Containers with an address of their own, as on `br0` in Unraid, share the hardware address of the server. To tell them apart, list them with `ip` and leave out `mac`.

`trust` can be changed in the file and in the panel; the later decision counts. A device that becomes `admin` is freed at once, even if a block is running.

Check the file:

```bash
COMPOSE_PROFILES=live docker compose run --rm --build kale check-config
```

Typing errors never pass silently; every unknown field is an error.

## 4. Running it

### Docker (Linux)

This one only watches. It writes its configuration on the first start and has no permission to change a firewall:

```bash
docker run -d --name kale-brain --network host --restart unless-stopped --user 0:0 \
  --read-only --tmpfs /tmp --cap-drop ALL --cap-add NET_RAW --cap-add DAC_OVERRIDE --cap-add FOWNER \
  -v kale-config:/etc/kale -v kale-data:/var/lib/kale -e KALE_CONFIG=/etc/kale/kale.toml \
  -e KALE_INIT=true -e KALE_LISTEN=0.0.0.0:5253 ghcr.io/microbiorna/kale-brain
```

The first start prints a sign-in link:

```bash
docker logs kale-brain
```

It is printed once. To see the key later: `docker exec kale-brain kaled token`. The configuration is in the volume `kale-config`; `docker exec kale-brain kaled check-config` checks it, `docker restart kale-brain` applies it.

With the source code there is a Compose file, which also has an MQTT broker and the permissions for nftables:

```bash
COMPOSE_PROFILES=live docker compose up -d --build
```

To make this permanent, change `COMPOSE_PROFILES=demo` to `live` in `.env`. Without an MQTT broker of your own, use `live,mqtt`; the password comes from `config/secrets/mqtt_password` and the user is `kale`.

### Unraid

1. In the terminal of the server:

   ```bash
   curl -fsSL https://raw.githubusercontent.com/microbiorna/unraid-templates/main/kale-brain.xml -o /boot/config/plugins/dockerMan/templates-user/my-kale-brain.xml
   ```

2. On the Docker tab, choose "Add Container", then the template `kale-brain`, then "Apply". Nothing has to be filled in.
3. The address and the sign-in link are in the log of the container.
4. The first start wrote `/mnt/user/appdata/kale-brain/config/kale.toml`. Find `my-computer` in it, remove the `#` signs, enter the hardware address of your own computer and restart the container. Home Assistant, MQTT, cameras and Ollama are prepared in the same file; the passwords go into `/mnt/user/appdata/kale-brain/secrets/`, one file each.

KALE watches and blocks nothing: the driver is `dry-run`, and the container has no permission to change a firewall. **Profile** `true` starts the simulated house instead. For the `nftables` driver on this server, add `--cap-add=NET_ADMIN` under "Extra Parameters". That only makes sense if the traffic of the house passes through it; for a router elsewhere, see section 6.

### Without Docker (systemd)

Follow the commands at the top of `infra/systemd/kaled.service`. The service runs as its own user with nothing but raw sockets and firewall access.

## 5. Connections

### Home Assistant

1. In Home Assistant, open the **Security** tab of your profile and create a long-lived access token.
2. Write it as a single line into the file `ha_token` in the folder for secrets: `config/secrets/`, or `/mnt/user/appdata/kale-brain/secrets/` on Unraid.
3. `[home_assistant] url = "http://<address>:8123"`.
4. Add the entity ids to the `aliases` of your devices: `"binary_sensor.front_door"`, `"lock.front_door"`.

KALE listens to state changes and calls services to lock doors and sound the siren. `person.` entities tell who is home.

### MQTT and Zigbee2MQTT

Filling in `[mqtt]` is enough. The device list comes from Zigbee2MQTT by itself, and types such as door sensor, motion sensor or smoke detector are recognised. To put a device on the plan, choose its room in the panel or add its Zigbee2MQTT name to `aliases` in `kale.toml`. Jamming detection uses `linkquality`, which Zigbee2MQTT publishes by default.

### Cameras

- The stream has to be **H.264 or MJPEG**. H.265 is not decoded.
- Use the sub-stream: 640x360 at 4 frames per second is enough.
- If you do not know the address: `kaled discover-cameras`. With `onvif = "http://.../onvif/device_service"` instead of an RTSP address, KALE asks the camera itself.
- `door` tells where the door is in the picture. Forced-entry detection depends on it.
- Areas in `private_zones`, such as a neighbour's window, are always black.

### Network

`interface` is the interface that sees the traffic of the house: the bridge on a router, the network card on a mirror port. `gateway` and `[network.pinned]` pin the real MAC address of the gateway, which is how ARP spoofing is recognised. Write one or two addresses that belong to nobody into `decoys`: whoever touches them is suspicious.

### Wi-Fi radio (optional)

With a USB adapter that supports monitor mode:

```bash
sudo iw dev wlan1 interface add wlan1mon type monitor
```

```bash
sudo ip link set wlan1mon up
```

Then `monitor_interface = "wlan1mon"`. KALE now sees deauthentication attacks and impostor access points. The interface has to stay on the channel of your network.

### Data straight from sensors (optional)

Sensors such as an ESP32 use a separate key that may only deliver data: `kaled token --sensor`.

| Address | Body |
|---|---|
| `POST /api/ingest/wifi` | A raw 802.11 management frame, with or without radiotap header |
| `POST /api/ingest/ble` | `{"address":"aa:bb:cc:dd:ee:ff","rssi":-61,"data":"1eff4c00..."}` |
| `POST /api/ingest/audio/<device>` | 16 kHz mono 16-bit PCM, at least 250 ms |

An example for sound (Linux, USB microphone). Sound is classified in memory and dropped at once; speech is never stored:

```bash
while arecord -q -f S16_LE -r 16000 -c 1 -d 1 -t raw | curl -ks --data-binary @- -H "Authorization: Bearer $KALE_SENSOR_TOKEN" https://192.168.1.5:5253/api/ingest/audio/mic-hall; do :; done
```

### Notifications (optional)

Under `[notify]`: the Home Assistant mobile app, a Matrix room or a webhook. Webhook bodies are signed with HMAC-SHA256 (`secret`).

### Local vision-language model (optional)

With Ollama installed, `[vision.ollama]` lets a vision model give a second opinion. It can never overrule a forced entry, only change the confidence.

## 6. Allowing KALE to act

KALE starts with `driver = "dry-run"`: it shows what it would do and changes nothing. That goes for the whole house: no device is blocked, no door is locked, no siren sounds, and AdGuard Home or Unbound are left alone even if they are filled in. The panel and the notifications say that it is a trial.

`driver = "none"` leaves the network alone but does lock doors and sound the siren.

1. **Run it like this for at least a week.** Behavioural DNA starts to know a device after at least 24 hours and 240 minutes with traffic.
2. Close false alarms as "False alarm" in the panel; the same chain needs stronger evidence next time.
3. Run `kaled drill` to see that the rules catch the four scenarios.
4. Then choose the driver: `nftables` if KALE is on the router. For a separate router, over SSH:

```toml
[enforcement]
driver = "nftables"
command_prefix = ["ssh", "-i", "/run/secrets/router_key", "-o", "BatchMode=yes", "-o", "UserKnownHostsFile=/etc/kale/known_hosts", "root@192.168.1.1"]
```

If you cannot reach the router, `driver = "none"` with `[enforcement.adguard]` or `[enforcement.unbound]` blocks by DNS only. That does not stop a device which connects to an IP address directly.

Every automatic block is limited in time, and the kernel keeps its own timeout as well: the block ends even if KALE crashes.

## 7. TLS

`tls = "self-signed"` creates a certificate on the first start; the browser warns once. With a certificate of your own: `tls = { files = { cert = "...", key = "..." } }`.

## 8. Backup and updates

The data directory (`/var/lib/kale`) is all you need to back up: keys, ledger, learned behaviour and encrypted clips. Without the `keys/` folder the clips cannot be opened.

Unraid finds updates by itself. With the Docker command above: `docker pull ghcr.io/microbiorna/kale-brain`, `docker rm -f kale-brain`, then the same command again. From the source code:

```bash
git pull && COMPOSE_PROFILES=live docker compose up -d --build
```

[CHANGELOG.md](../../CHANGELOG.md) says what is new.
