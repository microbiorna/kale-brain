// Starts a real kaled for each test file and fails a test on any error the browser reports.
import { type ChildProcess, spawn } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import AxeBuilder from "@axe-core/playwright";
import { test as base, expect, type Page } from "@playwright/test";
import type { Snapshot } from "../src/api/types.ts";

const root = join(import.meta.dirname, "../../..");
export const KALED = process.env.KALED_BIN ?? join(root, "target/release/kaled");

export interface Kale {
  url: string;
  /** What the service printed so far. */
  log: () => string;
  snapshot: () => Promise<Snapshot>;
}

function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const probe = createServer();
    probe.once("error", reject);
    probe.listen(0, "127.0.0.1", () => {
      const address = probe.address();
      probe.close(() =>
        address && typeof address === "object" ? resolve(address.port) : reject(new Error("no port")),
      );
    });
  });
}

export type RunningKale = Kale & { port: number; stop: () => Promise<void> };

export async function startKale(options: { port?: number; flags?: string[] } = {}): Promise<RunningKale> {
  for (const [path, remedy] of [
    [KALED, "cargo build --release -p kale-server"],
    [join(root, "apps/dashboard/dist/index.html"), "bun run build"],
  ] as const) {
    if (!existsSync(path)) throw new Error(`${path} is missing. Run: ${remedy}`);
  }
  const data = mkdtempSync(join(tmpdir(), "kale-e2e-"));
  const port = options.port ?? (await freePort());
  const url = `http://127.0.0.1:${port}`;
  // The house lives by the clock. A fixed hour keeps the tests from depending on when they run;
  // KALE_DEMO_HOUR=15 shows whether they would survive an empty house.
  const flags = ["--hour", process.env.KALE_DEMO_HOUR ?? "10", ...(options.flags ?? [])];
  const args = ["run", "--demo", "--seed", "7", "--listen", `127.0.0.1:${port}`, "--data", data, ...flags];
  const child: ChildProcess = spawn(KALED, args, { cwd: root, env: { ...process.env, NO_COLOR: "1" } });
  let output = "";
  for (const stream of [child.stdout, child.stderr]) stream?.on("data", (chunk) => (output += String(chunk)));
  const stop = () =>
    new Promise<void>((resolve) => {
      child.once("exit", () => {
        rmSync(data, { recursive: true, force: true });
        resolve();
      });
      child.kill("SIGTERM");
    });
  for (let i = 0; i < 240; i += 1) {
    if (child.exitCode !== null) throw new Error(`kaled stopped early:\n${output}`);
    const ready = await fetch(`${url}/api/health`).then(
      (r) => r.ok,
      () => false,
    );
    if (ready) {
      const snapshot = async () => (await (await fetch(`${url}/api/snapshot`)).json()).data as Snapshot;
      return { url, port, log: () => output, snapshot, stop };
    }
    await new Promise((done) => setTimeout(done, 250));
  }
  await stop();
  throw new Error(`kaled did not answer:\n${output}`);
}

/** Collects everything a browser would complain about. */
export function listenForTrouble(page: Page): string[] {
  const trouble: string[] = [];
  page.on("console", (message) => {
    if (message.type() === "error" || message.type() === "warning") trouble.push(`console: ${message.text()}`);
  });
  page.on("pageerror", (error) => trouble.push(`exception: ${error.message}`));
  page.on("requestfailed", (request) => {
    // Leaving a page cancels what was still loading. That is not a fault.
    if (request.failure()?.errorText !== "net::ERR_ABORTED") trouble.push(`request failed: ${request.url()}`);
  });
  page.on("response", (response) => {
    if (response.status() >= 400) trouble.push(`${response.status()} ${response.url()}`);
  });
  page.on("request", (request) => {
    const { protocol, hostname } = new URL(request.url());
    if (protocol.startsWith("http") && hostname !== "127.0.0.1") trouble.push(`left the house: ${request.url()}`);
  });
  return trouble;
}

/** The house a worker is busy with. The next file must not inherit its alarms and blocks. */
interface Tenancy {
  file?: string;
  kale?: RunningKale;
}

export const test = base.extend<{ page: Page; kale: Kale }, { tenancy: Tenancy }>({
  tenancy: [
    // biome-ignore lint/correctness/noEmptyPattern: Playwright reads the pattern to find dependencies
    async ({}, use) => {
      const tenancy: Tenancy = {};
      await use(tenancy);
      await tenancy.kale?.stop();
    },
    { scope: "worker", timeout: 90_000 },
  ],
  kale: async ({ tenancy }, use, info) => {
    if (!tenancy.kale || tenancy.file !== info.file) {
      await tenancy.kale?.stop();
      delete tenancy.kale;
      tenancy.kale = await startKale();
      tenancy.file = info.file;
    }
    await use(tenancy.kale);
  },
  baseURL: async ({ kale }, use) => use(kale.url),
  page: async ({ page }, use) => {
    const trouble = listenForTrouble(page);
    await use(page);
    expect(trouble, "the browser had nothing to complain about").toEqual([]);
  },
});

export { expect };

/** Runs the axe rules on what is on screen right now. */
export async function expectAccessible(page: Page, where: string): Promise<void> {
  const { violations } = await new AxeBuilder({ page }).analyze();
  const found = violations.map((v) => `${where} ${v.id}: ${v.nodes[0]?.target} ${v.nodes[0]?.failureSummary}`);
  expect(found).toEqual([]);
}

/** The device on the floor plan. */
export const onPlan = (page: Page, device: string) => page.locator(`.node[data-device="${device}"]`);

/** Starts a scenario with the button an operator would press. */
export async function playScenario(page: Page, id: string, speed: number): Promise<void> {
  await page.goto(`/?speed=${speed}`);
  await page.locator(`button[data-scenario="${id}"]`).click();
  await expect(page.locator(".playing")).toBeVisible();
}
