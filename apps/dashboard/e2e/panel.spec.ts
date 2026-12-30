import { expect, onPlan, test } from "./kale.ts";

test("the panel opens in Turkish with the house on it", async ({ page, kale }) => {
  await page.goto("/");
  await expect(page).toHaveTitle("Kale");
  await expect(page.locator("html")).toHaveAttribute("lang", "tr");
  await expect(page.getByRole("heading", { level: 1 })).toContainText("Ev sakin");
  const house = await kale.snapshot();
  await expect(page.locator(".node")).toHaveCount(house.devices.length);
  await expect(page.locator(".room-name")).toHaveText(house.zones.map((z) => z.name.tr));
  await expect(page.locator(".leaf")).toHaveCount(6);
  // The clock is the clock of the house, although this browser is in New York.
  const shown = await page.locator(".clock").textContent();
  const hour = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", timeZone: "Europe/Istanbul" }).format(house.now);
  expect(shown?.slice(0, 2)).toBe(hour);
});

test("the language changes at once and is remembered", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("button", { name: "Switch to English" }).click();
  await expect(page.locator("html")).toHaveAttribute("lang", "en");
  await expect(page.getByRole("heading", { level: 1 })).toContainText("All quiet");
  await expect(page.getByRole("link", { name: "Ledger" })).toBeVisible();
  await expect(onPlan(page, "cam-living")).toHaveAccessibleName(/Living Room Camera/);
  await page.reload();
  await expect(page.getByRole("heading", { level: 1 })).toContainText("All quiet");
  await page.getByRole("button", { name: "Türkçeye geç" }).click();
  await expect(page.getByRole("heading", { level: 1 })).toContainText("Ev sakin");
  await expect(page.getByRole("link", { name: "Defter" })).toBeVisible();
});

test("every section opens by link, by address and with the back button", async ({ page }) => {
  await page.goto("/");
  for (const [name, path, heading] of [
    ["Olaylar", "/incidents", "Olaylar"],
    ["Cihazlar", "/devices", "Cihazlar"],
    ["Kasa", "/vault", "Şifreli klipler"],
    ["Defter", "/ledger", /Defter \d+ kayıt tutuyor/],
  ] as const) {
    await page.getByRole("navigation", { name: "Bölümler" }).getByRole("link", { name }).click();
    await expect(page).toHaveURL(new RegExp(`${path}$`));
    await expect(page.getByRole("heading", { level: 1, name: heading })).toBeVisible();
  }
  await page.goBack();
  await expect(page).toHaveURL(/\/vault$/);
  await page.goto("/devices/cam-door");
  await expect(page.getByRole("heading", { name: "Kapı Kamerası" })).toBeVisible();
});
