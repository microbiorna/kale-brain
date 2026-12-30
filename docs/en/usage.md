# Usage

[Türkçe](../tr/kullanim.md)

## Watch

The first screen answers three questions: how is the house, what is KALE watching, what happened in the last hour.

- **Floor plan.** Doors and windows show their real state. The cone in front of a camera is what it sees; with the shield on, a line closes the lens, and hatching means that people are masked. The ring around Zigbee devices is their signal strength. Threads are traffic: their width is the volume, and dots travel the way the data travels. The horizon at the top carries the names of the servers.
- **Chains being watched.** Single suspicious signals collect here. There is no alarm until a bar reaches its line. Most never do, and that is good.
- **Recent events.** Every mark is one event sealed in the ledger. Point at it, or use the arrow keys.

Click a device for its live picture (cameras), its traffic, its behavioural DNA and its buttons.

## When an alarm comes

1. The headline says what happened, the numbers below say **how**. The same numbers stand on the plan where the attack passed.
2. "What was done" lists the steps KALE took by itself. Blocks show when they end and have a **Lift the block** button.
3. A "Carry out" button means that KALE leaves a step to you.
4. **Look into it** opens the evidence staircase: the weight of every link, from the initial probability to the verdict. 10 dB make the hypothesis ten times more likely, 20 dB a hundred times.
5. When it is over, **Close as resolved**. If it was no threat, **False alarm**: the chain stays silent for ten minutes and needs stronger evidence next time (6 dB each time, 18 dB at most).

**Download evidence bundle** gives you the incident with all evidence and signatures in one file. It verifies on its own; nothing but the `kaled` program is needed, not even KALE's data:

```bash
kaled verify-bundle bundle.json --key <public key>
```

## Acting by hand

| Button | What it does | Undo |
|---|---|---|
| Cut internet access | The device stays on the home network but cannot leave it | One click, or when the time runs out |
| Quarantine | The device cannot reach anything | One click, or when the time runs out |
| Lockdown | All smart devices, and those KALE does not know, lose the internet and the doors are told to lock. Phones and computers that you have approved are not affected, nor is the router | "Lift the lockdown" |

The lockdown has to be held down. With the keyboard, press Enter twice.

Administrator devices, KALE itself and the gateway cannot be blocked in any way. Doors are not locked while a smoke or gas detector sounds.

## Privacy Shield

- **Automatic**: while somebody is home, indoor cameras are dark and people are masked on outdoor cameras. When nobody is home, the cameras open.
- **On** and **Off** override this until you change them.
- In a critical incident such as a break-in, the shield is suspended for a while. Every time, this is written to the ledger.

The shield does not hide a picture, it never **makes** one: a frame from a dark camera does not leave KALE.

## House mode and maintenance

KALE learns who is home from phones with an `owner` or from `person.` entities in Home Assistant, and switches between Home and Away by itself. Without either, the mode you choose applies, and unless that is Away, somebody is assumed to be home: if that is wrong, cameras stay dark longer than necessary, never the other way round. While you install devices or change the network, turn on maintenance under "Maintenance and manual actions": KALE keeps watching, but the threshold for alarms rises sharply.

## Devices

On the first day KALE takes stock: whatever it finds is listed as "unknown", and being new does not count against a device yet. From the second day on, a newcomer is a clue.

A new device on the network appears as "unknown". If it is yours, **Approve as trusted**, then **Edit** its name, type and room. The type matters: a port scan from a "Smart plug" is far more suspicious than one from a computer.

**Behavioural DNA** shows the usual hours, servers and upload volume of a device. If a large update changed it, **Learn from scratch**.

## Vault

In critical incidents, camera recordings that begin a few seconds before the alarm are kept here. Clips are encrypted with ChaCha20-Poly1305 and decrypted frame by frame, only while somebody watches. A deleted clip cannot be recovered.

## Ledger

Every event, alarm, response and operator action is sealed into a chain. There are three independent checks:

1. **Verify on the server**: KALE checks its own chain.
2. **Verify in this browser**: your browser downloads the raw entries and does all the arithmetic itself, so you do not depend on the server's answer. The page that does this still comes from KALE. If you suspect KALE itself, check an exported evidence bundle on another computer.
3. **Witness**: your browser remembers the last entry it saw. If history is rolled back, it tells you on the next visit.

On the command line: `kaled verify --data <data directory>`.

## Live scenarios and drills

The demo plays four scenarios. KALE does not know what is coming; the twin produces raw network packets, Zigbee messages, radio frames and camera pictures. A real installation has a **Drill** in the same place: it tests your loaded rules on a separate twin and does not touch the house.

## Your own rules

There is an example in `config/rules.d/`. To use it, in `kale.toml`:

```toml
[house]
rules_dir = "/etc/kale/rules.d"
```

A rule consists of an initial probability, the links of the chain, circumstances and responses. A rule with the `id` of a built-in one replaces it. Run `kaled check-config` and `kaled drill` after a change.

## Commands

| Command | What it does |
|---|---|
| `kaled run [--demo]` | Starts the service |
| `kaled check-config` | Checks configuration and rules |
| `kaled drill` | Plays the four scenarios on a separate twin and prints the result |
| `kaled replay capture.pcap` | Shows what KALE would have noticed in a network capture |
| `kaled verify` | Verifies the whole ledger |
| `kaled verify-bundle <file> --key <key>` | Verifies an evidence bundle |
| `kaled discover-cameras` | Looks for ONVIF cameras on the network |
| `kaled token [--rotate] [--sensor]` | Prints the operator or sensor key, or replaces it |
| `kaled health` | Asks the running service whether it is well |
