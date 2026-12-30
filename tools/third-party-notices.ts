// Collects the licences of everything that ends up in the binary and in the dashboard. Whoever
// passes KALE on has to pass these on as well.
//   bun tools/third-party-notices.ts <target triple> > THIRD-PARTY-NOTICES.txt
// The image build runs it, see infra/docker/Dockerfile.
import { spawnSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";

interface Package {
  id: string;
  name: string;
  version: string;
  license: string | null;
  source: string | null;
  repository: string | null;
  manifest_path: string;
}
interface Metadata {
  packages: Package[];
  resolve: { nodes: { id: string; deps: { pkg: string; dep_kinds: { kind: string | null }[] }[] }[] };
}
interface Part {
  name: string;
  license: string;
  from: string;
  texts: string[];
}

const triple = process.argv[2];
if (!triple) throw new Error("usage: third-party-notices.ts <target triple>");
const root = new URL("..", import.meta.url).pathname;

/** Licence files of a package. Crates that carry a C library keep its licence some folders down. */
function licences(folder: string, depth: number): string[] {
  if (!existsSync(folder)) return [];
  return readdirSync(folder, { withFileTypes: true }).flatMap((entry) => {
    const path = join(folder, entry.name);
    if (entry.isDirectory()) return depth > 0 && entry.name !== "node_modules" ? licences(path, depth - 1) : [];
    const fits = /^(un)?licen[cs]e|^copying|^copyright|^notice/i.test(entry.name) && !/\.(rs|c|h|py|go)$/.test(entry.name);
    return entry.isFile() && fits ? [readFileSync(path, "utf8").replaceAll("\r\n", "\n").trim()] : [];
  });
}

function crates(): Part[] {
  const args = ["metadata", "--format-version=1", "--locked", `--filter-platform=${triple}`];
  const asked = spawnSync("cargo", args, { cwd: root, maxBuffer: 1 << 28, encoding: "utf8" });
  if (asked.status !== 0) throw new Error(asked.stderr);
  const { packages, resolve }: Metadata = JSON.parse(asked.stdout);
  const byId = new Map(packages.map((p) => [p.id, p]));
  const nodes = new Map(resolve.nodes.map((n) => [n.id, n]));
  const server = packages.find((p) => p.name === "kale-server");
  if (!server) throw new Error("kale-server is not in the workspace");
  // Tests and build scripts are not part of what is passed on.
  const [seen, queue] = [new Set([server.id]), [server.id]];
  for (let id = queue.pop(); id; id = queue.pop()) {
    for (const dep of nodes.get(id)?.deps ?? []) {
      if (seen.has(dep.pkg) || !dep.dep_kinds.some((k) => k.kind === null)) continue;
      seen.add(dep.pkg);
      queue.push(dep.pkg);
    }
  }
  return [...seen].flatMap((id) => {
    const p = byId.get(id);
    if (!p?.source) return [];
    const texts = licences(dirname(p.manifest_path), 3);
    return [{ name: `${p.name} ${p.version}`, license: p.license ?? "see below", from: p.repository ?? "", texts }];
  });
}

function dashboard(): Part[] {
  const modules = join(root, "apps/dashboard/node_modules");
  const manifest = (folder: string) => JSON.parse(readFileSync(join(folder, "package.json"), "utf8"));
  const [seen, queue] = [new Map<string, Part>(), Object.keys(manifest(join(root, "apps/dashboard")).dependencies)];
  for (let name = queue.pop(); name; name = queue.pop()) {
    if (seen.has(name)) continue;
    const about = manifest(join(modules, name));
    const texts = licences(join(modules, name), 0);
    seen.set(name, { name: `${name} ${about.version}`, license: about.license, from: about.homepage ?? "", texts });
    queue.push(...Object.keys(about.dependencies ?? {}));
  }
  return [...seen.values()];
}

const parts = [...crates(), ...dashboard()].sort((a, b) => a.name.localeCompare(b.name, "en"));
const nameless = parts.filter((p) => p.texts.length === 0);
// The same text comes with many packages. Printing it once keeps the file readable.
const shared = new Map<string, string[]>();
for (const part of parts) for (const text of new Set(part.texts)) shared.set(text, [...(shared.get(text) ?? []), part.name]);

const line = "=".repeat(98);
const out = [
  "KALE-BRAIN contains the following software of other people. Thank you.",
  "",
  ...parts.map((p) => `  ${p.name.padEnd(40)} ${p.license}${p.from ? `  ${p.from}` : ""}`),
  "",
  ...(nameless.length > 0
    ? [`No licence file comes with these packages, their licence is named above: ${nameless.map((p) => p.name).join(", ")}`, ""]
    : []),
  ...[...shared].flatMap(([text, names]) => [line, names.join(", "), line, "", text, "", ""]),
];
process.stdout.write(`${out.join("\n")}\n`);
process.stderr.write(`${parts.length} packages, ${shared.size} licence texts, ${nameless.length} without a file\n`);
