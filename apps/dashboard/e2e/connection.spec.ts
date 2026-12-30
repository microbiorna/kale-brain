import { test as base, expect } from "@playwright/test";
import { listenForTrouble, startKale } from "./kale.ts";

// This file breaks connections and enters wrong keys on purpose, so it checks the browser's
// complaints itself.
const test = base;

test("the panel says so when the service stops, and recovers when it returns", async ({ page }) => {
  const first = await startKale();
  await page.goto(first.url);
  await expect(page.getByRole("heading", { level: 1 })).toContainText("Ev sakin");
  await first.stop();
  await expect(page.getByRole("alert")).toContainText("bağlantı koptu");
  const second = await startKale({ port: first.port });
  await expect(page.getByRole("alert")).toHaveCount(0);
  const clock = page.locator(".clock");
  const before = await clock.textContent();
  await expect(clock).not.toHaveText(before ?? "");
  await second.stop();
});

test("a protected panel opens only with the key", async ({ page, request }) => {
  const kale = await startKale({ flags: ["--require-auth"] });
  const token = /#token=([\w-]+)/.exec(kale.log())?.[1];
  expect(token, "the first start prints a link").toBeTruthy();

  for (const path of ["/api/snapshot", "/api/ledger", "/api/clips", "/api/cameras/cam-living/image"]) {
    expect((await request.get(kale.url + path)).status(), path).toBe(401);
  }
  const trouble = listenForTrouble(page);
  await page.goto(kale.url);
  await expect(page.getByRole("heading", { name: "Kapı kapalı" })).toBeVisible();
  expect(trouble).toEqual([]);

  await page.getByLabel("Yönetici anahtarı").fill("not-the-key");
  await page.getByRole("button", { name: "Giriş yap" }).click();
  await expect(page.getByRole("alert")).toContainText("Bu anahtar yanlış");
  // The refusal itself is the only thing the browser noticed.
  expect(trouble.every((t) => t.includes("401"))).toBe(true);
  trouble.length = 0;

  await page.getByLabel("Yönetici anahtarı").fill(token ?? "");
  await page.getByRole("button", { name: "Giriş yap" }).click();
  await expect(page.getByRole("heading", { level: 1 })).toContainText("Ev sakin");
  await page.reload();
  await expect(page.getByRole("heading", { level: 1 })).toContainText("Ev sakin");
  await page.getByRole("button", { name: "Çıkış yap" }).click();
  await expect(page.getByRole("heading", { name: "Kapı kapalı" })).toBeVisible();
  await page.reload();
  await expect(page.getByRole("heading", { name: "Kapı kapalı" })).toBeVisible();

  // The printed link signs in and leaves no key behind in the address bar.
  await page.goto(`${kale.url}/ledger#token=${token}`);
  await expect(page.getByRole("heading", { level: 1 })).toContainText("Defter");
  expect(page.url()).toBe(`${kale.url}/ledger`);

  // Also when it is pasted into the tab with the closed gate, which loads no new page.
  await page.getByRole("button", { name: "Çıkış yap" }).click();
  await expect(page.getByRole("heading", { name: "Kapı kapalı" })).toBeVisible();
  await page.evaluate((hash) => window.location.assign(hash), `#token=${token}`);
  await expect(page.getByRole("heading", { level: 1 })).toContainText("Defter");
  expect(page.url()).toBe(`${kale.url}/ledger`);
  expect(trouble).toEqual([]);
  await kale.stop();
});
