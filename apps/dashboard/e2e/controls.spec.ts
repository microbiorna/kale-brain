import { expect, onPlan, test } from "./kale.ts";

test("one click quarantines a device, one click brings it back", async ({ page, kale }) => {
  await page.goto("/");
  const plug = onPlan(page, "plug-coffee");
  await plug.click();
  const sheet = page.locator('[data-device-sheet="plug-coffee"]');
  await expect(sheet.getByRole("heading", { level: 1 })).toHaveText("Kahve Makinesi Prizi");
  await sheet.getByRole("button", { name: "Karantinaya al" }).click();
  await expect(plug).toHaveAttribute("data-blocked", "quarantine");
  await expect(sheet).toContainText("Karantinaya alındı");
  await expect(page.locator(".stump")).toHaveCount(1);
  await expect(page.locator(".notice")).toContainText("Kahve Makinesi Prizi");
  const [block] = (await kale.snapshot()).blocks;
  expect(block).toMatchObject({ kind: { type: "quarantine" }, devices: ["plug-coffee"], auto: false, by: "operator" });
  expect(block?.expires_at, "it ends by itself").toBeGreaterThan(0);

  await sheet.getByRole("button", { name: "Engeli kaldır" }).click();
  await expect(plug).not.toHaveAttribute("data-blocked", /.*/);
  await expect(page.locator(".stump")).toHaveCount(0);
  expect((await kale.snapshot()).blocks).toEqual([]);

  // The operator's own devices cannot be locked out.
  await onPlan(page, "laptop").click();
  await expect(page.locator('[data-device-sheet="laptop"]')).toContainText("engellenemez");
  await expect(page.getByRole("button", { name: "Karantinaya al" })).toHaveCount(0);
});

test("the lockdown needs a steady hand and can be lifted", async ({ page, kale }) => {
  await page.goto("/");
  const button = page.getByRole("button", { name: "Acil kilit" });
  await button.click();
  await expect(page.locator(".hold-hint").first()).toContainText("basılı tutun");
  expect((await kale.snapshot()).blocks, "a short click does nothing").toEqual([]);

  await button.hover();
  await page.mouse.down();
  await expect(page.getByRole("button", { name: "Acil kilidi kaldır" })).toBeVisible();
  await page.mouse.up();
  await expect(page.getByRole("heading", { level: 1 })).toContainText("Acil kilit devrede");
  await expect(onPlan(page, "tv")).toHaveAttribute("data-blocked", "lockdown");
  await expect(onPlan(page, "laptop")).not.toHaveAttribute("data-blocked", /.*/);
  await page.getByRole("button", { name: "Acil kilidi kaldır" }).click();
  await expect(page.getByRole("heading", { level: 1 })).toContainText("Ev sakin");
  await expect(onPlan(page, "tv")).not.toHaveAttribute("data-blocked", /.*/);

  // With the keyboard, the second press confirms.
  await page.getByRole("button", { name: "Acil kilit" }).focus();
  await page.keyboard.press("Enter");
  await page.keyboard.press("Enter");
  await page.getByRole("button", { name: "Acil kilidi kaldır" }).click();
  await expect(page.getByRole("button", { name: "Acil kilit" })).toBeVisible();
});

test("the Privacy Shield closes and opens the cameras", async ({ page, request, kale }) => {
  const shield = page.getByRole("group", { name: "Mahremiyet kalkanı" });
  await page.goto("/");
  // Left to itself, the shield is up only while somebody is home.
  await shield.getByRole("radio", { name: "Açık" }).check();
  await onPlan(page, "cam-living").click();
  const picture = page.locator(".picture");
  await expect(picture).toContainText("Mahremiyet kalkanı bu kamerayı kapalı tutuyor");
  expect((await request.get("/api/cameras/cam-living/image")).status(), "no picture leaves the service").toBe(204);
  await expect(page.locator(".shutter")).toHaveCount(2);

  await page.getByRole("button", { name: "Kapat" }).click();
  await shield.getByRole("radio", { name: "Kapalı" }).check();
  await expect(page.locator(".shield-state")).toContainText("Kameralar açık");
  await expect(page.locator(".shutter")).toHaveCount(0);
  await onPlan(page, "cam-living").click();
  await expect(picture.getByRole("img")).toBeVisible();

  await page.getByRole("button", { name: "Kapat" }).click();
  await shield.getByRole("radio", { name: "Otomatik" }).check();
  const { residents_home: home } = await kale.snapshot();
  await expect(page.locator(".shutter")).toHaveCount(home.length > 0 ? 2 : 0);
});

test("modes, maintenance and manual actions reach the house", async ({ page, kale }) => {
  await page.goto("/");
  await page.getByRole("group", { name: "Ev modu" }).getByRole("radio", { name: "Gece" }).check();
  await expect.poll(async () => (await kale.snapshot()).mode).toBe("night");
  await page.getByRole("group", { name: "Ev modu" }).getByRole("radio", { name: "Evde" }).check();

  await page.getByText("Bakım ve elle müdahale").click();
  await page.getByRole("button", { name: "30 dk başlat" }).click();
  await expect(page.locator(".manual")).toContainText("Bakım modu açık");
  await page.getByRole("button", { name: "Bakımı bitir" }).click();
  await expect(page.locator(".manual")).not.toContainText("Bakım modu açık");

  await page.getByRole("button", { name: "Klip kaydet" }).click();
  await expect(page.locator(".notice")).toContainText("Şifreli klip kaydedildi");
});

test("a device can be found, vouched for, moved and placed", async ({ page, kale }) => {
  await page.goto("/devices");
  await page.getByRole("searchbox").fill("yazici");
  await expect(page.locator("tbody tr")).toHaveCount(1);
  await page.getByRole("link", { name: "Yazıcı" }).click();
  const sheet = page.locator('[data-device-sheet="printer"]');
  await sheet.getByRole("button", { name: "Güveni kaldır" }).click();
  await expect(sheet).toContainText("Tanınmıyor");
  await sheet.getByRole("button", { name: "Güvenilir olarak onayla" }).click();
  await expect(sheet).toContainText("Güvenilir");

  await sheet.getByRole("button", { name: "Düzenle" }).click();
  await sheet.getByLabel("Ad", { exact: true }).fill("Lazer Yazıcı");
  await sheet.getByLabel("Oda").selectOption({ label: "Yatak Odası" });
  await sheet.getByRole("button", { name: "Kaydet" }).click();
  await expect(sheet.getByRole("heading", { level: 1 })).toHaveText("Lazer Yazıcı");
  const find = async () => (await kale.snapshot()).devices.find((d) => d.id === "printer");
  const moved = await find();
  expect(moved).toMatchObject({ zone: "bedroom", name: { tr: "Lazer Yazıcı" } });
  expect(moved?.position?.x, "it moved into the bedroom on the plan").toBeGreaterThan(820);

  await sheet.getByRole("link", { name: "Planda göster" }).click();
  await page.getByRole("button", { name: "Plana yerleştir" }).click();
  const plan = await page.locator(".placing").boundingBox();
  if (!plan) throw new Error("no plan");
  // The middle of the living room, at (470, 465) on the plan.
  await page.mouse.click(plan.x + (470 / 1200) * plan.width, plan.y + ((465 + 132) / 892) * plan.height);
  await expect.poll(async () => (await find())?.zone).toBe("living");
  expect((await find())?.position?.x).toBeGreaterThan(465);
  expect((await find())?.position?.x).toBeLessThan(475);
});
