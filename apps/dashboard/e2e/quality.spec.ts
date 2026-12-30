import { expect, expectAccessible, playScenario, test } from "./kale.ts";

const PAGES = ["/", "/?device=cam-door", "/incidents", "/devices", "/devices/tv", "/vault", "/ledger"];

for (const lang of ["tr", "en"] as const) {
  test(`every page is accessible (${lang})`, async ({ page }) => {
    await page.addInitScript((l) => localStorage.setItem("kale.lang", JSON.stringify(l)), lang);
    for (const path of PAGES) {
      await page.goto(path);
      await expect(page.getByRole("heading", { level: 1 }).first()).toBeVisible();
      await expectAccessible(page, path);
    }
  });
}

test("no page is wider than its window", async ({ page }) => {
  for (const [width, height] of [
    [360, 740],
    [768, 1024],
    [1100, 700],
    [1920, 1080],
  ] as const) {
    await page.setViewportSize({ width, height });
    for (const path of PAGES) {
      await page.goto(path);
      await expect(page.getByRole("heading", { level: 1 }).first()).toBeVisible();
      const overflow = await page.evaluate(
        () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
      );
      expect(overflow, `${path} at ${width}`).toBe(0);
    }
  }
});

test("an innocent day passes without a single alarm", async ({ page, kale }) => {
  await playScenario(page, "innocent_day", 40);
  await expect(page.locator(".report")).toHaveAttribute("data-passed", "true", { timeout: 140_000 });
  await expect(page.locator(".report")).toContainText("KALE sınavı geçti");
  const house = await kale.snapshot();
  expect(house.incidents).toEqual([]);
  expect(house.blocks).toEqual([]);
  expect(house.events.length).toBeGreaterThan(100);
});
