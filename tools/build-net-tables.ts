// Regenerates the two static tables used by kale-net. Run only when refreshing the data:
//   bun tools/build-net-tables.ts <oui.csv from IEEE> <word list>
// The results are committed, so building and running KALE never needs the network.
import { readFileSync, writeFileSync } from "node:fs";

const [ouiPath, wordsPath] = process.argv.slice(2);
if (!ouiPath || !wordsPath) throw new Error("usage: build-net-tables.ts <oui.csv> <words>");
const dataDir = new URL("../crates/kale-net/data/", import.meta.url).pathname;

// Vendors commonly found in homes and small offices, with the short name shown to the user.
const vendors: [RegExp, string][] = [
  [/^espressif/i, "Espressif"], [/^raspberry pi/i, "Raspberry Pi"], [/^hangzhou hikvision/i, "Hikvision"],
  [/^zhejiang dahua/i, "Dahua"], [/^ubiquiti/i, "Ubiquiti"], [/^tp-link|^tplink/i, "TP-Link"],
  [/^xiaomi|^beijing xiaomi/i, "Xiaomi"], [/^synology/i, "Synology"], [/^qnap/i, "QNAP"], [/^apple/i, "Apple"],
  [/^samsung electronics|^samsung electro/i, "Samsung"], [/^google/i, "Google"], [/^nest labs/i, "Nest"],
  [/^amazon tech/i, "Amazon"], [/^sonos/i, "Sonos"], [/^signify|^philips lighting/i, "Philips Hue"],
  [/^tuya/i, "Tuya"], [/^lg electronics|^lg innotek/i, "LG"], [/^sony (interactive|corp|video|home)/i, "Sony"],
  [/^intel corp/i, "Intel"], [/^axis comm/i, "Axis"], [/^reolink/i, "Reolink"], [/^shelly|^allterco/i, "Shelly"],
  [/^silicon lab/i, "Silicon Labs"], [/^texas instruments/i, "Texas Instruments"], [/^nordic semi/i, "Nordic"],
  [/^hewlett packard|^hp inc/i, "HP"], [/^brother industries/i, "Brother"], [/^seiko epson/i, "Epson"],
  [/^canon inc/i, "Canon"], [/^asustek/i, "ASUS"], [/^netgear/i, "Netgear"], [/^d-link/i, "D-Link"],
  [/^avm /i, "AVM"], [/^mikrotik|^routerboard/i, "MikroTik"], [/^huawei (tech|device)/i, "Huawei"],
  [/^zte corp/i, "ZTE"], [/^arcelik|^arçelik/i, "Arçelik"], [/^vestel/i, "Vestel"], [/^roborock/i, "Roborock"],
  [/^irobot/i, "iRobot"], [/^ecovacs/i, "Ecovacs"], [/^ring llc/i, "Ring"], [/^wyze/i, "Wyze"],
  [/^hui zhou gaoshengda/i, "Gaoshengda"], [/^aqara|^lumi united/i, "Aqara"], [/^bosch/i, "Bosch"],
  [/^tado/i, "tado°"], [/^honeywell/i, "Honeywell"], [/^murata/i, "Murata"], [/^azurewave/i, "AzureWave"],
  [/^realtek semi/i, "Realtek"], [/^lenovo/i, "Lenovo"], [/^dell inc/i, "Dell"], [/^micro-star/i, "MSI"],
  [/^super micro/i, "Supermicro"], [/^giga-byte/i, "Gigabyte"], [/^zigbee|^dresden elektronik/i, "dresden elektronik"],
];
const rows = new Map<string, string[]>();
for (const line of readFileSync(ouiPath, "utf8").split("\n").slice(1)) {
  const m = line.match(/^MA-L,([0-9A-F]{6}),(?:"((?:[^"]|"")*)"|([^,]*)),/);
  if (!m) continue;
  const org = (m[2] ?? m[3] ?? "").trim();
  const hit = vendors.find(([re]) => re.test(org));
  if (hit) rows.set(hit[1], [...(rows.get(hit[1]) ?? []), m[1]!.toLowerCase()]);
}
writeFileSync(`${dataDir}oui.tsv`,
  [...rows].sort((a, b) => a[0].localeCompare(b[0])).map(([v, p]) => `${v}\t${p.sort().join(" ")}`).join("\n") + "\n");

// Character bigrams of names people choose. '^' marks the start of a label, '$' the end.
const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789-";
const index = (c: string) => (c === "^" || c === "$" ? alphabet.length : alphabet.indexOf(c));
const size = alphabet.length + 1;
const counts = Array.from({ length: size }, () => new Float64Array(size).fill(0.5));
const learn = (word: string, weight: number) => {
  const w = `^${word}$`;
  for (let i = 0; i + 1 < w.length; i++) {
    const [a, b] = [index(w[i]!), index(w[i + 1]!)];
    if (a >= 0 && b >= 0) counts[a]![b]! += weight;
  }
};
const words = readFileSync(wordsPath, "utf8").split("\n").map((w) => w.trim()).filter((w) => /^[a-z]{3,14}$/.test(w));
const labels = readFileSync(`${dataDir}labels.txt`, "utf8").split(/\s+/).filter((w) => /^[a-z0-9-]+$/.test(w));
for (const w of words) learn(w, 1);
// Brand names, abbreviations and Turkish words are few but are what real host names look like.
const boost = (words.length / labels.length) * 0.6;
for (const w of labels) learn(w, boost);
const table = counts.map((row) => {
  const total = row.reduce((a, b) => a + b, 0);
  return Array.from(row, (v) => Math.round(Math.log2(v / total) * 100)).join(" ");
});
writeFileSync(`${dataDir}bigrams.txt`, table.join("\n") + "\n");
console.log(`oui: ${[...rows.values()].flat().length} prefixes, ${rows.size} vendors; bigrams from ${words.length} words + ${labels.length} labels`);
