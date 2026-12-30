import { expect, onPlan, playScenario, test } from "./kale.ts";

test("a leaking camera is cut off by itself and restored with one click", async ({ page, kale }) => {
  await playScenario(page, "silent_camera_leak", 4);
  const camera = onPlan(page, "cam-living");
  await expect(camera).toHaveAttribute("data-blocked", "block_internet", { timeout: 90_000 });
  await expect(camera).toHaveAccessibleName(/İnternetsiz/);
  const alarm = page.locator('[data-tone="alarm"][data-rule="KC-002"]');
  await expect(alarm).toContainText("Durduruldu");
  // Where the pictures were going.
  await expect(page.locator('[data-trail="cam-living 203.0.113.66"]')).toHaveCount(1);
  await expect(page.locator('.server[data-flagged="true"]')).toHaveText("203.0.113.66");

  const blocked = alarm.locator('li[data-action="block_internet"]');
  await expect(blocked).toContainText("kendiliğinden kalkar");
  await blocked.getByRole("button", { name: "Engeli kaldır" }).click();
  await expect(camera).not.toHaveAttribute("data-blocked", /.*/);
  await expect(page.locator(".notice")).toContainText("Geri alındı");
  expect((await kale.snapshot()).blocks).toEqual([]);
});

test("a hijacked plug is quarantined by itself while it attacks its neighbours", async ({ page, kale }) => {
  await playScenario(page, "iot_lateral", 4);
  const plug = onPlan(page, "plug-coffee");
  await expect(plug).toHaveAttribute("data-blocked", "quarantine", { timeout: 120_000 });
  await expect(page.locator('[data-tone="alarm"][data-rule="KC-003"]')).toBeVisible();
  const { devices } = await kale.snapshot();
  for (const victim of ["gateway", "nas"]) {
    const { ip } = devices.find((d) => d.id === victim) ?? {};
    await expect(page.locator(`[data-trail="plug-coffee ${ip}"]`)).toHaveCount(1);
    await expect(onPlan(page, victim)).toHaveAttribute("data-involved", "true");
  }
});
