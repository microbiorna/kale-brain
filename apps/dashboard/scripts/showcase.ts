// Takes the pictures and the frames of the animation in docs/assets from a real kaled on the digital
// twin. Nothing is staged: a scenario is started with its button and KALE does the rest.
//   ./scripts/showcase.sh                                     does everything
//   bun --bun run scripts/showcase.ts <pictures> <frames>     only this part
import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { type Browser, chromium, type Page } from "@playwright/test";
import { type RunningKale, startKale } from "../e2e/kale.ts";
import type { Lang } from "../src/api/types.ts";

const [pictures, frames] = process.argv.slice(2);
if (!pictures || !frames) throw new Error("usage: showcase.ts <folder for pictures> <folder for frames>");

const LANGS = ["en", "tr"] as const satisfies Lang[];
const BUTTONS = {
  en: { here: "Verify in this browser", forge: "Change one letter" },
  tr: { here: "Bu tarayıcıda doğrula", forge: "Bir harfi değiştir" },
};
const say = (text: string) => process.stdout.write(`${text}\n`);
const name = (base: string, lang: Lang) => `${pictures}/${base}${lang === "en" ? "" : `-${lang}`}.png`;

interface Look {
  width: number;
  height: number;
  scale: number;
}

async function open(browser: Browser, kale: RunningKale, lang: Lang, look: Look): Promise<Page> {
  const page = await browser.newPage({
    viewport: { width: look.width, height: look.height },
    deviceScaleFactor: look.scale,
    locale: lang === "en" ? "en-GB" : "tr-TR",
    timezoneId: "Europe/Istanbul",
  });
  await page.addInitScript((lang) => {
    window.localStorage.setItem("kale.lang", JSON.stringify(lang));
    window.localStorage.setItem("kale.range", JSON.stringify("15m"));
  }, lang);
  await page.goto(kale.url);
  await page.locator(".plan").waitFor();
  return page;
}

/** New entries set small animations off at any time. A picture shows how they end. */
const STILL = { animations: "disabled" } as const;

/** Finite animations have ended and the pointer lights nothing up. */
async function settle(page: Page): Promise<void> {
  await page.mouse.move(0, 0);
  await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur());
  await page.waitForFunction(() =>
    document
      .getAnimations()
      .every((a) => a.playState !== "running" || a.effect?.getTiming().iterations === Number.POSITIVE_INFINITY),
  );
}

/** Makes the window exactly as high as it takes for the column to end below an element, so that nothing is cut. */
async function endBelow(page: Page, selector: string, gap: number): Promise<void> {
  for (let i = 0; i < 12; i += 1) {
    const missing = await page.evaluate(
      ([selector, gap]) => {
        const column = document.querySelector(".watch-side")?.getBoundingClientRect();
        const last = document.querySelector(selector)?.getBoundingClientRect();
        if (!column || !last) throw new Error(`nothing matches ${selector}`);
        return Math.round(last.bottom + gap - column.bottom);
      },
      [selector, gap] as const,
    );
    if (missing === 0) return;
    const size = page.viewportSize();
    if (!size) return;
    // The plan grows with the window and takes room from the column, so small steps are needed.
    await page.setViewportSize({ width: size.width, height: size.height + Math.ceil(missing * 0.8) });
    await page.waitForTimeout(250);
  }
}

/** The icon for Unraid and the card that other sites show next to a link to the repository. */
async function takeCards(browser: Browser, plan: Buffer): Promise<void> {
  const root = new URL("..", import.meta.url).pathname;
  const mark = await readFile(`${root}src/mark.svg`, "utf8");
  const font = await readFile(`${root}dist/fonts/commissioner-latin.woff2`);
  const page = await browser.newPage({ viewport: { width: 256, height: 256 }, deviceScaleFactor: 2 });
  await page.setContent(`<body style="margin:0">${mark.replace("<svg", '<svg width="256" height="256"')}</body>`);
  await page.screenshot({ path: `${pictures}/icon.png`, omitBackground: true });
  await page.setViewportSize({ width: 1280, height: 640 });
  await page.setContent(`
    <style>
      @font-face { font-family: Commissioner; font-weight: 100 900; src: url(data:font/woff2;base64,${font.toString("base64")}) }
      body { margin: 0; height: 640px; background: #08232a; color: #efe8d8; font-family: Commissioner; overflow: hidden }
      img { position: absolute; left: 528px; top: -50px; width: 900px }
      section { position: absolute; left: 64px; top: 146px; width: 440px }
      svg { display: block; width: 84px; height: 84px; margin: 0 0 20px -13px }
      h1 { margin: 0 0 18px; font-size: 66px; font-weight: 680; line-height: 1 }
      p { margin: 0 0 26px; font-size: 31px; line-height: 1.32 }
      small { color: #9db9bb; font-size: 23px }
    </style>
    <img src="data:image/png;base64,${plan.toString("base64")}">
    <section>
      ${mark}
      <h1>KALE-BRAIN</h1>
      <p>One local brain for the doors, the cameras and the network of your home.</p>
      <small>No cloud. Rust and Bun. AGPL-3.0</small>
    </section>`);
  await page.evaluate(() => document.fonts.ready);
  await page.screenshot({ path: `${pictures}/social-preview.png` });
  await page.close();
}

async function takePictures(browser: Browser): Promise<void> {
  const look = { width: 1440, height: 940, scale: 2 };

  const burgled = await startKale();
  const watching = await Promise.all(LANGS.map((lang) => open(browser, burgled, lang, look)));
  await fetch(`${burgled.url}/api/scenarios/rf_jam_break_in?speed=4`, { method: "POST" });
  for (const [i, page] of watching.entries()) {
    const lang = LANGS[i] ?? "en";
    await page.locator('.stop[data-lead]:text-is("3")').waitFor({ timeout: 120_000 });
    await page.locator('article li[data-action="lock_doors"]').waitFor();
    await settle(page);
    await endBelow(page, 'article li[data-action="isolate_unknown"]', 7);
    await page.waitForTimeout(400);
    await page.screenshot({ ...STILL, path: name("hero-attack-chain", lang) });
    if (lang === "en") await takeCards(browser, await page.locator(".plan").screenshot(STILL));
    say(`hero-attack-chain ${lang}: ${JSON.stringify(page.viewportSize())}`);
  }
  for (const [i, page] of watching.entries()) {
    const lang = LANGS[i] ?? "en";
    await page.setViewportSize({ width: 1240, height: 1400 });
    await page.locator('.span-links a[href*="/incidents/"]').first().click();
    const why = page.locator(".why");
    await why.waitFor();
    await settle(page);
    const box = await why.boundingBox();
    if (!box) throw new Error("the evidence staircase is not on the page");
    const around = { x: box.x - 28, y: box.y - 20, width: box.width + 56, height: box.height + 36 };
    await page.screenshot({ ...STILL, path: name("evidence-staircase", lang), clip: around });

    await page.goto(`${burgled.url}/ledger`);
    await page.getByRole("button", { name: BUTTONS[lang].here }).click();
    await page.locator('[data-check="browser"][data-passed="true"]').waitFor();
    await page.getByRole("button", { name: BUTTONS[lang].forge }).click();
    const result = page.locator('[data-check="forged"]');
    await result.waitFor();
    await settle(page);
    const end = await result.boundingBox();
    if (!end) throw new Error("the tampering experiment has no result");
    const [width, height] = [1240, Math.round(end.y + end.height + 36)];
    const clip = { x: 0, y: 0, width, height };
    await page.screenshot({ ...STILL, path: name("browser-ledger-verify", lang), clip });
    say(`browser-ledger-verify ${lang}: ${width}x${height}`);
    await page.close();
  }
  await burgled.stop();

  const leaking = await startKale();
  const pages = await Promise.all(LANGS.map((lang) => open(browser, leaking, lang, look)));
  await fetch(`${leaking.url}/api/scenarios/silent_camera_leak?speed=2`, { method: "POST" });
  for (const [i, page] of pages.entries()) {
    const lang = LANGS[i] ?? "en";
    await page.locator('.node[data-device="cam-living"][data-blocked="block_internet"]').waitFor({ timeout: 120_000 });
    // The behavioural profile follows the upload by a few seconds.
    await page.locator("article .links > li").nth(1).waitFor();
    await settle(page);
    await endBelow(page, "article .situation-buttons", 13);
    await page.waitForTimeout(400);
    await page.screenshot({ ...STILL, path: name("exfiltration-blocked", lang) });
    say(`exfiltration-blocked ${lang}: ${JSON.stringify(page.viewportSize())}`);
    await page.close();
  }
  await leaking.stop();
}

// The animation is recorded in slow motion and played back at full speed. That leaves time to take
// every frame in full quality: the twin runs slower, and the page is given a slower clock.
const SLOW = 6;
const FPS = 20;
/** Seconds of house time in one second of the animation. */
const HOUSE_SPEED = 10;
/** Playback speed of this scenario in the panel, see `Scenario::playback_speed`. */
const SCENARIO_SPEED = 3;
const FRAME_MS = 1000 / FPS;

async function recordAttack(browser: Browser, lang: Lang): Promise<void> {
  const folder = `${frames}/${lang}`;
  await rm(folder, { recursive: true, force: true });
  await mkdir(folder, { recursive: true });
  const kale = await startKale();
  const context = await browser.newContext({
    viewport: { width: 1280, height: 788 },
    deviceScaleFactor: 1.5,
    locale: lang === "en" ? "en-GB" : "tr-TR",
    timezoneId: "Europe/Istanbul",
  });
  const page = await context.newPage();
  await page.addInitScript(
    ([lang, slow]) => {
      window.localStorage.setItem("kale.lang", JSON.stringify(lang));
      window.localStorage.setItem("kale.range", JSON.stringify("15m"));
      const real = window.requestAnimationFrame.bind(window);
      window.requestAnimationFrame = (step) => real((time) => step(time / slow));
      // Smooth scrolling follows the real clock and would look like a jump.
      const jump = Element.prototype.scrollTo;
      Element.prototype.scrollTo = function (this: Element, to?: ScrollToOptions | number, y?: number) {
        if (typeof to !== "object" || to.behavior !== "smooth") return jump.call(this, to as number, y as number);
        const [from, goal, began] = [this.scrollTop, to.top ?? 0, performance.now()];
        const step = () => {
          const part = Math.min(1, (performance.now() - began) / (450 * slow));
          this.scrollTop = from + (goal - from) * (1 - (1 - part) ** 3);
          if (part < 1) real(step);
        };
        step();
      } as typeof jump;
    },
    [lang, SLOW] as const,
  );
  const devtools = await context.newCDPSession(page);
  await devtools.send("Animation.enable");
  await devtools.send("Animation.setPlaybackRate", { playbackRate: 1 / SLOW });
  await page.goto(`${kale.url}/?speed=${HOUSE_SPEED / SLOW / SCENARIO_SPEED}`);
  const start = page.locator('button[data-scenario="rf_jam_break_in"]');
  await start.waitFor();
  await page.locator(".watch-side").evaluate((column) => {
    column.scrollTop = column.scrollHeight;
  });

  // Headless browsers draw no pointer, so the recording brings one.
  await page.evaluate(() => {
    const ns = "http://www.w3.org/2000/svg";
    const [pointer, arrow] = [document.createElementNS(ns, "svg"), document.createElementNS(ns, "path")];
    pointer.id = "pointer";
    pointer.setAttribute("viewBox", "0 0 20 28");
    arrow.setAttribute("d", "M1 1v21l5.2-4.8 3.4 8 3.6-1.5-3.4-7.9H17z");
    arrow.setAttribute("fill", "#fff");
    arrow.setAttribute("stroke", "#04161b");
    arrow.setAttribute("stroke-width", "1.5");
    pointer.append(arrow);
    Object.assign(pointer.style, { position: "fixed", left: "0", top: "0", width: "20px", zIndex: "99" });
    // The click is meant for the button underneath.
    pointer.style.pointerEvents = "none";
    document.body.append(pointer);
  });
  const point = async (x: number, y: number, seen = 1) => {
    await page.mouse.move(x, y);
    await page.evaluate(
      ([x, y, seen]) => {
        const pointer = document.getElementById("pointer");
        if (pointer) Object.assign(pointer.style, { translate: `${x}px ${y}px`, opacity: `${seen}` });
      },
      [x, y, seen] as const,
    );
  };

  let count = 0;
  let due = performance.now();
  let late = 0;
  const shoot = async () => {
    const wait = due - performance.now();
    if (wait > 0) await Bun.sleep(wait);
    else late = Math.max(late, -wait);
    due = Math.max(due, performance.now()) + FRAME_MS * SLOW;
    await page.screenshot({ path: `${folder}/${String(count).padStart(4, "0")}.png` });
    count += 1;
  };
  const seconds = (n: number) => Math.round(n * FPS);

  // A quiet house, and a hand that starts the attack.
  const target = await start.boundingBox();
  if (!target) throw new Error("the start button is not on the page");
  const [to, from] = [
    { x: target.x + target.width * 0.55, y: target.y + target.height * 0.55 },
    { x: target.x - 170, y: target.y - 150 },
  ];
  await point(from.x, from.y);
  for (let i = 0; i < seconds(0.35); i += 1) await shoot();
  for (let i = 1; i <= seconds(0.65); i += 1) {
    const part = i / seconds(0.65);
    const eased = part * part * (3 - 2 * part);
    await point(from.x + (to.x - from.x) * eased, from.y + (to.y - from.y) * eased);
    await shoot();
  }
  await page.mouse.down();
  await shoot();
  await page.mouse.up();
  await page.locator(".playing").waitFor({ timeout: 10_000 });
  await shoot();

  // The hours until three in the morning and the last quiet minute pass in a second.
  const begins = async () => {
    const { scenario, now } = await kale.snapshot();
    return scenario && scenario.phase !== "approaching" ? (scenario.starts_at - now) / 1000 : Number.POSITIVE_INFINITY;
  };
  let left = await begins();
  for (let next = 84; left > 1; left = await begins()) {
    if (left > next) {
      await Bun.sleep(60);
      continue;
    }
    next -= 7;
    due = performance.now();
    await point(to.x, to.y, Math.max(0, (next - 40) / 40));
    await shoot();
  }
  // Out of the way, or it would keep pointing at whatever appears there.
  await point(0, 0, 0);

  // The attack, until the third link of the chain stands on the plan and is drawn.
  due = performance.now();
  const third = page.locator('.stop[data-lead]:text-is("3")');
  for (let i = 0; i < seconds(11) && (await third.count()) === 0; i += 1) await shoot();
  for (let i = 0; i < seconds(1.7); i += 1) await shoot();
  // What KALE did about it.
  const distance = await page.evaluate(() => {
    const column = document.querySelector(".watch-side");
    const actions = document.querySelector("article .actions");
    const heading = actions?.previousElementSibling;
    if (!column || !heading) return 0;
    return heading.getBoundingClientRect().top - column.getBoundingClientRect().top - 26;
  });
  for (let i = 1, done = 0; i <= seconds(0.7); i += 1) {
    const part = i / seconds(0.7);
    const goal = Math.round(distance * part * part * (3 - 2 * part));
    await page.locator(".watch-side").evaluate((column, by) => column.scrollBy(0, by), goal - done);
    done = goal;
    await shoot();
  }
  for (let i = 0; i < seconds(1.7); i += 1) await shoot();

  await writeFile(`${folder}/frame-ms`, `${Math.round(FRAME_MS)}\n`);
  say(
    `demo-attack ${lang}: ${count} frames, ${(count / FPS).toFixed(1)} s, at most ${Math.round(late / SLOW)} ms late, ` +
      `house at ${HOUSE_SPEED} times real time`,
  );
  await context.close();
  await kale.stop();
}

await mkdir(pictures, { recursive: true });
const browser = await chromium.launch();
const only = process.env.SHOWCASE;
if (only !== "animation") await takePictures(browser);
if (only !== "pictures") for (const lang of LANGS) await recordAttack(browser, lang);
await browser.close();
