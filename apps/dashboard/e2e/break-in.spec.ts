import { execFileSync } from "node:child_process";
import { expect, expectAccessible, KALED, onPlan, playScenario, test } from "./kale.ts";

test("a break-in appears live, is explained and can be handled from the panel", async ({ page, kale }, info) => {
  await playScenario(page, "rf_jam_break_in", 4);
  // Somebody is reading further down when it happens.
  await page.locator(".watch-side").evaluate((column) => column.scrollTo(0, column.scrollHeight));

  // The alarm on the floor plan.
  const alarm = page.locator('[data-tone="alarm"][data-rule="KC-001"]');
  await expect(alarm).toBeVisible({ timeout: 90_000 });
  await expect(alarm.getByRole("heading", { level: 1 })).toHaveText("Koordineli fiziksel-siber izinsiz giriş");
  await expect(alarm.getByRole("heading", { level: 1 }), "scrolls into view by itself").toBeInViewport();
  await expect(page).toHaveTitle(/^! Koordineli/);
  await expect(page.locator(".plan")).toHaveAttribute("data-focus", "4");
  await expect(page.locator(".chain-line")).toHaveCount(1);
  await expect(page.locator(".stop[data-lead]")).toHaveText(["1", "2", "3"]);
  await expect(onPlan(page, "cam-garden")).toHaveAttribute("data-involved", "true");
  await expect(onPlan(page, "tv")).toHaveAttribute("data-involved", "false");
  // Once the chain has drawn itself, the alarm has to be readable for everybody.
  await page.waitForFunction(() =>
    document
      .getAnimations()
      .every((a) => a.playState !== "running" || a.effect?.getTiming().iterations === Number.POSITIVE_INFINITY),
  );
  await expectAccessible(page, "alarm");

  // The same three links as words.
  await expect(alarm.locator(".links > li strong")).toHaveText([
    "RF bastırma",
    "Kameranın körleştirilmesi",
    "Fiziksel ihlal",
  ]);
  // What KALE did by itself.
  for (const action of ["isolate_unknown", "lock_doors", "sound_siren", "notify"]) {
    await expect(alarm.locator(`li[data-action="${action}"]`)).toHaveAttribute("data-state", "applied");
  }
  const attacker = page.locator('.node[data-blocked="isolate_unknown"]', { hasText: "DESKTOP-7Q2F" });
  await expect(attacker).toBeVisible();
  await page.getByRole("button", { name: "Sireni sustur" }).click();
  await expect(page.getByRole("button", { name: "Sireni sustur" })).toHaveCount(0);

  // The alarm on the timeline leads to the full reasoning.
  await page.locator(".span-links a", { hasText: "Koordineli" }).click();
  await expect(page).toHaveURL(/\/incidents\/KB-\d+$/);
  await expect(page.getByRole("heading", { name: "KALE neden alarm verdi?" })).toBeVisible();
  await expect(page.locator(".stair[data-step]")).toHaveCount(3);
  await expect(page.locator(".stair-total")).toContainText("%99,9");
  await page.locator('.stair[data-step="1"] summary').click();
  await expectAccessible(page, "incident");
  await expect(page.locator('.stair[data-step="1"] .more li').first()).toContainText("Zigbee");
  await page.getByRole("button", { name: "Tabloyu göster" }).click();
  const house = await kale.snapshot();
  const incident = house.incidents.find((i) => i.rule === "KC-001");
  await expect(page.locator(".why tbody tr")).toHaveCount(
    (incident?.evidence.length ?? 0) + (incident?.context.length ?? 0) + 2,
  );

  // The evidence bundle stands on its own: the command line verifies it without the service.
  const download = page.waitForEvent("download");
  await page.getByRole("link", { name: "Delil paketini indir" }).click();
  const bundle = info.outputPath("bundle.json");
  await (await download).saveAs(bundle);
  const verdict = execFileSync(KALED, ["verify-bundle", bundle, "--key", house.ledger.public_key]).toString();
  expect(verdict).toContain(incident?.id ?? "KB");

  // The twin grades KALE.
  await page.goto("/");
  await expect(page.locator(".report")).toHaveAttribute("data-passed", "true", { timeout: 90_000 });
  await expect(page.locator('.report li[data-passed="false"]')).toHaveCount(0);

  await page.getByRole("button", { name: "Çözüldü olarak kapat" }).click();
  await expect(page.locator('[data-tone="calm"]')).toBeVisible();
  await expect(page.locator(".plan")).not.toHaveAttribute("data-focus", /.*/);
});

test("the recording from before the alarm is in the vault", async ({ page }) => {
  await page.goto("/vault");
  const clips = page.locator(".split-list .list-row");
  await expect(clips.first()).toBeVisible();
  const count = await clips.count();
  await clips.filter({ hasText: "Kapı Kamerası" }).filter({ hasText: "Maskesiz" }).click();
  const image = page.locator(".player img");
  await expect(image).toBeVisible();
  await expect.poll(() => image.evaluate((i: HTMLImageElement) => i.naturalWidth)).toBeGreaterThan(100);

  const time = page.locator(".player-bar time");
  const start = await time.textContent();
  await page.getByRole("button", { name: "Oynat" }).click();
  await expect(time).not.toHaveText(start ?? "");
  await page.getByRole("button", { name: "Duraklat" }).click();
  await page.getByLabel("Kare").fill("0");
  await expect(time).toHaveText(start ?? "");

  await page.getByRole("button", { name: "Klibi sil" }).click();
  await page.getByRole("button", { name: "Vazgeç" }).click();
  await expect(clips).toHaveCount(count);
  await page.getByRole("button", { name: "Klibi sil" }).click();
  await page.getByRole("button", { name: "Kalıcı olarak sil" }).click();
  await expect(clips).toHaveCount(count - 1);
});
