import { expect, onPlan, test } from "./kale.ts";

test("the ledger is verified by the server, by this browser and against tampering", async ({ page, kale }) => {
  // Something to seal, so that the ledger holds a decision as well.
  await page.goto("/");
  await onPlan(page, "tv").click();
  await page.getByRole("button", { name: "İnternetini kes" }).click();
  await expect(onPlan(page, "tv")).toHaveAttribute("data-blocked", "block_internet");

  await page.getByRole("link", { name: "Defter" }).click();
  await expect(page.locator(".ledger")).toHaveAttribute("data-state", "plain");
  await page.getByRole("button", { name: "Sunucuda doğrula" }).click();
  await expect(page.locator('[data-check="server"]')).toHaveAttribute("data-passed", "true");
  await expect(page.locator(".ledger")).toHaveAttribute("data-state", "intact");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Defter sağlam");

  await page.getByRole("button", { name: "Bu tarayıcıda doğrula" }).click();
  const here = page.locator('[data-check="browser"]');
  await expect(here).toHaveAttribute("data-passed", "true");
  const checked = Number((await here.textContent())?.match(/\d+/)?.[0]);
  // At night little happens in the house, so there may be only a handful.
  expect(checked).toBeGreaterThan(1);
  expect(checked).toBeLessThanOrEqual((await kale.snapshot()).ledger.entries);

  await page.getByRole("button", { name: "Bir harfi değiştir" }).click();
  await expect(page.locator('[data-check="forged"]')).toContainText("içerik mühre uymuyor");
  await expect(page.locator(".ledger"), "the real ledger is untouched").toHaveAttribute("data-state", "intact");

  // The browser remembers what it saw and asks for it next time.
  await page.reload();
  await expect(page.locator('[data-check="witness"]')).toHaveAttribute("data-passed", "true");
  await page.locator(".payload summary").first().click();
  await expect(page.locator(".payload pre").first()).toBeVisible();
});

test("a forged answer from the server does not fool the browser", async ({ page }) => {
  await page.route("**/api/ledger?*", async (route) => {
    const response = await route.fetch();
    const entries = await response.json();
    for (const entry of entries) if (entry.seq === 5) entry.payload = entry.payload.replace(/\d/, "9");
    await route.fulfill({ response, json: entries });
  });
  await page.goto("/ledger");
  await page.getByRole("button", { name: "Bu tarayıcıda doğrula" }).click();
  await expect(page.locator('[data-check="browser"]')).toHaveAttribute("data-passed", "false");
  await expect(page.locator('[data-check="browser"]')).toContainText("5. kayıtta");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Defter bozulmuş");
});
