// Reads deploy/unraid/kale-brain.xml the way Unraid does.
//   bun tools/unraid-template.ts check
//       the rules of Community Applications, https://ca.unraid.net/submit/help/xml-field-reference
//   bun tools/unraid-template.ts command [Name=x] [Network=bridge] [/etc/kale=/tmp/kale] [KALE_DEMO=true] ...
//       the arguments Unraid would give to docker run, one per line
import { existsSync, readFileSync } from "node:fs";

const TEMPLATE = new URL("../deploy/unraid/kale-brain.xml", import.meta.url).pathname;
const CATEGORIES = new Set(
  (
    "AI: Backup: Cloud: Crypto: Downloaders: Drivers: GameServers: HomeAutomation: MediaApp: MediaServer: Network: " +
    "Network:DNS Network:FTP Network:Management Network:Messenger Network:Proxy Network:Voip Network:VPN " +
    "Network:Privacy Network:Web Network:Other Productivity: Security: Tools: Tools:System Tools:Utilities Other:"
  ).split(" "),
);
const ATTRIBUTES = ["Name", "Target", "Default", "Mode", "Description", "Type", "Display", "Required", "Mask"] as const;
type Setting = Record<(typeof ATTRIBUTES)[number], string> & { value: string };

const [command, ...rest] = process.argv.slice(2);
const xml = readFileSync(TEMPLATE, "utf8").replace(/<!--[\s\S]*?-->/g, "");
const plain = (text: string) =>
  text.replaceAll("&lt;", "<").replaceAll("&gt;", ">").replaceAll("&quot;", '"').replaceAll("&amp;", "&");
const all = (tag: string) =>
  [...xml.matchAll(new RegExp(`<${tag}>([^<]*)</${tag}>|<${tag}\\s*/>`, "g"))].map((m) => plain(m[1] ?? ""));
const field = (tag: string) => all(tag)[0] ?? "";

const settings: Setting[] = [...xml.matchAll(/<Config\b([^>]*?)(?:\/>|>([^<]*)<\/Config>)/g)].map(([, inside, text]) => {
  const given = Object.fromEntries([...(inside ?? "").matchAll(/(\w+)="([^"]*)"/g)].map((m) => [m[1], plain(m[2] ?? "")]));
  for (const name of ATTRIBUTES) if (!(name in given)) throw new Error(`a Config lacks ${name}: ${inside}`);
  // Several defaults of a variable become a list to choose from, and the first is the default.
  const first = given.Type === "Variable" ? (given.Default ?? "").split("|")[0] : given.Default;
  return { ...given, value: plain(text ?? "") || first || "" } as Setting;
});

function check(): string[] {
  const found: string[] = [];
  const must = (fine: boolean, complaint: string) => void (fine || found.push(complaint));
  must(/<Container version="2">/.test(xml), "the root has to be Container, version 2");
  must(/^[A-Za-z0-9][\w.-]*$/.test(field("Name")), "Name has characters Docker does not allow");
  must(/:[\w.-]+$/.test(field("Repository")), "Repository has no tag");
  for (const tag of ["Support", "Project"]) must(/^https:\/\/github\.com\//.test(field(tag)), `${tag} is missing`);
  // Pictures from any other place are not shown.
  for (const picture of [field("Icon"), ...all("Screenshot")]) {
    must(picture.startsWith("https://raw.githubusercontent.com/"), `not a host for pictures: ${picture}`);
    // Those of this repository have to exist here, or they would be missing after a release.
    const [, own] = /\/kale-brain\/main\/(.+)$/.exec(picture) ?? [];
    must(!own || existsSync(new URL(`../${own}`, import.meta.url)), `there is no ${own}`);
  }
  must(["bridge", "host", "none"].includes(field("Network")), "Network is unknown");
  must(field("Overview").length > 80, "Overview is empty or too short");
  for (const category of field("Category").split(" ")) must(CATEGORIES.has(category), `no such Category: ${category}`);
  must(/^https?:\/\/\[IP\]:\[PORT:\d+\]/.test(field("WebUI")), "WebUI has the wrong form");
  must(!/[;|<>`]|&&|\$\(/.test(field("PostArgs")), "PostArgs would be blocked");
  must(!field("ExtraParams").includes("--cpuset-cpus"), "ExtraParams must not pin processors");
  for (const once of ["Requires", "ExtraSearchTerms", "Overview"]) must(all(once).length <= 1, `${once} appears twice`);
  must(!/\[|\]|https?:/.test(field("Requires")), "Requires may not contain brackets or addresses");
  must(settings.length > 0, "there is nothing to configure");
  // Installing it must not be able to cut anybody off.
  must(!field("ExtraParams").includes("NET_ADMIN"), "the container may change the firewall right away");
  for (const s of settings) {
    const modes = { Path: ["rw", "ro", "rw,slave", "ro,slave"], Port: ["tcp", "udp"], Variable: [""] }[s.Type];
    must(modes !== undefined, `${s.Name}: unknown Type`);
    must(modes?.includes(s.Mode) ?? false, `${s.Name}: Mode ${s.Mode} does not fit ${s.Type}`);
    must(["always", "advanced", "always-hide", "advanced-hide"].includes(s.Display), `${s.Name}: unknown Display`);
    must([s.Required, s.Mask].every((v) => v === "true" || v === "false"), `${s.Name}: Required or Mask is not a yes or no`);
    must(s.Description.length > 0, `${s.Name}: no Description`);
    if (s.Type === "Path") must(s.Default.startsWith("/mnt/user/appdata/"), `${s.Name}: not below appdata`);
  }
  const targets = settings.map((s) => s.Target);
  must(new Set(targets).size === targets.length, "two settings have the same Target");
  return found;
}

/** What Unraid puts together when somebody presses Apply. */
function docker(changes: Map<string, string>): string[] {
  const take = (key: string, otherwise: string) => {
    const value = changes.get(key);
    changes.delete(key);
    return value ?? otherwise;
  };
  const network = take("Network", field("Network"));
  const args = [`--name=${take("Name", field("Name"))}`, `--net=${network}`, "--pids-limit", "2048"];
  const image = take("Repository", field("Repository"));
  for (const s of settings) {
    const value = take(s.Target, s.value);
    if (s.Type === "Variable") args.push("-e", `${s.Target}=${value}`);
    if (s.Type === "Path") args.push("-v", `${value}:${s.Target}:${s.Mode}`);
    if (s.Type === "Port" && network === "bridge") args.push("-p", `${value}:${s.Target}/${s.Mode}`);
  }
  if (changes.size > 0) throw new Error(`the template has no ${[...changes.keys()].join(", ")}`);
  args.push(...field("ExtraParams").split(" "), image, ...field("PostArgs").split(" "));
  return args;
}

if (command === "check") {
  const complaints = check();
  for (const complaint of complaints) console.error(complaint);
  if (complaints.length > 0) process.exit(1);
  console.log(`${settings.length} settings, nothing to complain about`);
} else if (command === "command") {
  const changes = new Map(rest.map((change) => [change.slice(0, change.indexOf("=")), change.slice(change.indexOf("=") + 1)]));
  console.log(docker(changes).join("\n"));
} else {
  console.error("usage: unraid-template.ts check | command [name=value ...]");
  process.exit(2);
}
