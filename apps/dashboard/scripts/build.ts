// Bundles the dashboard into dist/. Everything it needs is inside: fonts, styles, scripts.
import { copyFile, mkdir, rm } from "node:fs/promises";

const root = new URL("..", import.meta.url).pathname;
const out = `${root}dist`;
await rm(out, { recursive: true, force: true });

const result = await Bun.build({
  entrypoints: [`${root}index.html`],
  outdir: out,
  minify: true,
  target: "browser",
  publicPath: "/",
  // The bundler would turn fonts into data: addresses, which the server's security policy forbids.
  external: ["/fonts/*"],
  naming: { asset: "assets/[name]-[hash].[ext]", chunk: "assets/[name]-[hash].[ext]" },
  define: { "process.env.NODE_ENV": JSON.stringify("production") },
});
if (!result.success) {
  for (const log of result.logs) process.stderr.write(`${log}\n`);
  process.exit(1);
}

const font = `${root}node_modules/@fontsource-variable/commissioner`;
await mkdir(`${out}/fonts`);
await copyFile(`${font}/files/commissioner-latin-full-normal.woff2`, `${out}/fonts/commissioner-latin.woff2`);
await copyFile(`${font}/files/commissioner-latin-ext-full-normal.woff2`, `${out}/fonts/commissioner-latin-ext.woff2`);
await copyFile(`${font}/LICENSE`, `${out}/fonts/LICENSE.txt`);

for (const file of result.outputs) {
  process.stdout.write(`${(file.size / 1024).toFixed(1).padStart(8)} KB  ${file.path.replace(root, "")}\n`);
}
