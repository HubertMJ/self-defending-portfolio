import { expect, test, type Page } from "@playwright/test";

// The hero's live map in ASCII mode (src/tui/map.ts): the cluster in characters, a round of the attack
// played on it. Layout: beside the name where the screen is wide, under it on a laptop, not shown on
// a phone, on the cell grid, never past the viewport's edge. Motion: 30 frames a second while on
// screen, none off screen, in a hidden tab or paused, one still frame under reduced motion. Story: a
// click plays the round through its phases, the words light in order, the SIEM's lines are typed, the
// pod comes back with a new name, and the caption's link leads to the real terminal. Cost: no long
// task while scrolling, on a desktop and on a slow phone; no canvas, no WebGL.

const URL = "/?mock=1&ascii=1";
const WIDTHS: [number, number][] = [[360, 780], [390, 844], [1280, 800], [1440, 900], [1920, 1080], [2560, 1440]];
const desktopOnly = () => test.skip(test.info().project.name !== "desktop", "the desktop profile");

const mapFrames = (page: Page) => page.evaluate(() => performance.getEntriesByName("map").length);

/** The page in the mode, the map drawn; the pointer on it, so no round starts of its own. */
async function openMap(page: Page): Promise<void> {
  await page.goto(URL);
  await expect(page.locator(".ascii-map__scene")).toBeVisible();
  await expect(page.locator(".ascii-map__wire")).not.toHaveText("");
  await page.locator(".ascii-map__scene").hover();
}

/** The phase word lit in the caption (0 to 3), or -1. */
const phase = (page: Page) => page.evaluate(() => Number(document.querySelector(".ascii-map__cap .on")?.className.match(/cap-(\d)/)?.[1] ?? -1));
/** The map as it is seen: its layers laid over each other, cell by cell. */
const picture = (page: Page) => page.evaluate(() => {
  const rows: string[][] = [];
  for (const p of document.querySelectorAll(".ascii-map__l")) (p.textContent ?? "").split("\n").forEach((row, r) => { rows[r] ??= []; [...row].forEach((g, c) => { if (g !== " ") rows[r][c] = g; }); });
  return rows.map((r) => Array.from(r, (g) => g ?? " ").join("")).join("\n");
});
/** The sandbox pod's name as the map shows it. */
const podName = async (page: Page) => (await picture(page)).match(/target-([0-9a-f]{4})/)?.[1] ?? "";

test("the map sits beside the name on a wide screen, under it on a laptop, and is not shown on a phone", async ({ page }) => {
  desktopOnly();
  test.setTimeout(60_000);
  for (const [w, h] of WIDTHS) {
    await page.setViewportSize({ width: w, height: h });
    if (w < 768) {
      await page.goto(URL);
      await page.waitForFunction(() => document.documentElement.classList.contains("ascii"));
      await page.waitForTimeout(400);
      const shown = await page.evaluate(() => { const m = document.querySelector<HTMLElement>(".ascii-map"); return !!m && !m.hidden && m.getBoundingClientRect().height > 0; });
      expect(shown, `${w}: no map on a phone`).toBe(false);
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth), `${w}: no horizontal overflow`).toBe(true);
      expect(await mapFrames(page), `${w}: nothing drawn`).toBe(0);
      continue;
    }
    await openMap(page);
    const l = await page.evaluate(() => {
      const map = document.querySelector<HTMLElement>(".ascii-map")!;
      const m = map.getBoundingClientRect();
      const scene = document.querySelector(".ascii-map__scene")!.getBoundingClientRect();
      const wrap = document.querySelector(".hero__statement")!.getBoundingClientRect();
      const lead = document.querySelector(".hero__lead")!.getBoundingClientRect();
      const words = Math.max(...[...document.querySelectorAll(".hero__copy > *, .hero__numbers:not([hidden])")].map((e) => e.getBoundingClientRect().right));
      const copy = document.querySelector(".hero__numbers:not([hidden])") ?? document.querySelector(".hero__copy")!;
      const cols = Math.max(...[...document.querySelectorAll(".ascii-map__l")].flatMap((p) => (p.textContent ?? "").split("\n").map((r) => [...r].length)));
      const rows = Math.max(...[...document.querySelectorAll(".ascii-map__l")].map((p) => (p.textContent ?? "").split("\n").length - 1));
      const cap = document.querySelector<HTMLElement>(".ascii-map__cap")!;
      const diagram = document.querySelector("#diagram")!.getBoundingClientRect();
      return { col: Number(getComputedStyle(document.documentElement).getPropertyValue("--col")), scrollW: document.documentElement.scrollWidth, clientW: document.documentElement.clientWidth, side: map.classList.contains("ascii-map--side"),
        left: m.left, right: m.right, top: m.top, bottom: m.bottom, width: scene.width, height: scene.height, x: scene.left, y: scene.top + scrollY, wrapLeft: wrap.left, leadRight: lead.right, words, copyBottom: copy.getBoundingClientRect().bottom,
        cols, rows, capScroll: cap.scrollWidth, capWidth: cap.getBoundingClientRect().width, diagramTop: diagram.top };
    });
    expect(l.scrollW, `${w}: no horizontal overflow`).toBeLessThanOrEqual(l.clientW);
    expect(l.right, `${w}: the map keeps clear of the edge`).toBeLessThanOrEqual(w - (l.side ? 64 : 0));
    expect(l.width % 8, `${w}: whole cells across`).toBe(0);
    expect(l.height % 16, `${w}: whole rows down`).toBe(0);
    expect(l.x % 8, `${w}: on a cell`).toBe(0);
    expect(l.y % 16, `${w}: on a row`).toBe(0);
    expect(l.cols * 8, `${w}: no row of the map wider than it`).toBeLessThanOrEqual(l.width);
    expect(l.rows * 16, `${w}: no more rows than it is tall`).toBeLessThanOrEqual(l.height);
    expect(l.capScroll, `${w}: the caption fits its row`).toBeLessThanOrEqual(Math.round(l.capWidth) + 1);
    expect(l.bottom, `${w}: above the architecture drawing`).toBeLessThanOrEqual(l.diagramTop);
    if (w >= 1440) {
      expect(l.side, `${w}: beside the name`).toBe(true);
      expect(Math.round(l.right), `${w}: flush with the column's right edge`).toBe(l.wrapLeft + l.col * 8);
      expect(l.left, `${w}: clear of the words`).toBeGreaterThanOrEqual(Math.max(l.leadRight, l.words));
      expect(l.width, `${w}: the wide map`).toBe(64 * 8);
    } else {
      expect(l.side, `${w}: under the words`).toBe(false);
      expect(l.top, `${w}: below the words`).toBeGreaterThanOrEqual(l.copyBottom);
      expect(l.width, `${w}: the narrow map`).toBe(48 * 8);
    }
  }
});

test("it draws thirty frames a second on screen, none off screen, in a hidden tab, or paused", async ({ page }) => {
  desktopOnly();
  await openMap(page);
  await page.waitForTimeout(500);
  const a = await mapFrames(page);
  await page.waitForTimeout(1000);
  const b = await mapFrames(page);
  expect(b - a, "frames in a second on screen").toBeGreaterThanOrEqual(24);
  expect(b - a).toBeLessThanOrEqual(32);
  // Paused by the visitor: nothing drawn, the words say so, and the field behind the page stops too.
  await page.locator(".ascii-map__pause").click();
  await expect(page.locator(".ascii-map__pause")).toHaveAttribute("aria-pressed", "true");
  await expect(page.locator(".ascii-map__pause")).toHaveAttribute("aria-label", "Play the animation");
  await expect(page.locator("html")).toHaveClass(/ascii-held/);
  await page.waitForTimeout(300);
  const c = await mapFrames(page);
  await page.waitForTimeout(800);
  expect(await mapFrames(page), "frames while paused").toBe(c);
  await page.locator(".ascii-map__pause").click();
  await expect(page.locator("html")).not.toHaveClass(/ascii-held/);
  await page.waitForTimeout(500);
  expect(await mapFrames(page), "frames once played again").toBeGreaterThan(c + 5);
  // Off screen: nothing drawn.
  await page.locator("#evidence").evaluate((el) => el.scrollIntoView({ block: "start", behavior: "instant" }));
  await page.waitForTimeout(400);
  const d = await mapFrames(page);
  await page.waitForTimeout(800);
  expect(await mapFrames(page), "frames off screen").toBe(d);
  // Hidden tab: nothing drawn.
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.waitForTimeout(300);
  await page.evaluate(() => { Object.defineProperty(document, "hidden", { value: true, configurable: true }); document.dispatchEvent(new Event("visibilitychange")); });
  await page.waitForTimeout(200);
  const e = await mapFrames(page);
  await page.waitForTimeout(800);
  expect(await mapFrames(page), "frames in a hidden tab").toBeLessThanOrEqual(e + 1);
});

test("under reduced motion it is one still frame: the round played out, the pod back, the SIEM's lines", async ({ page }) => {
  desktopOnly();
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.setViewportSize({ width: 1920, height: 1080 });
  await page.goto(URL);
  await expect(page.locator(".ascii-map__scene")).toBeVisible();
  await page.waitForTimeout(600);
  const scene = page.locator(".ascii-map__scene");
  const a = (await scene.screenshot()).toString("base64");
  await page.waitForTimeout(2200);
  expect((await scene.screenshot()).toString("base64"), "the same frame two seconds later").toBe(a);
  expect(await mapFrames(page), "no frame of the loop").toBe(0);
  await expect(page.locator(".ascii-map__respond")).toContainText(/target-[0-9a-f]{4}/);
  await expect(page.locator(".ascii-map__detect")).toContainText("alert");
  await expect(page.locator(".ascii-map__attack")).toContainText("attacker");
  await expect(page.locator(".ascii-map__cap .on")).toHaveText("record");
  const log = await picture(page);
  expect(log).toMatch(/falco  shell in container/);
  expect(log).toMatch(/talon  terminate target-[0-9a-f]{4} → target-[0-9a-f]{4} up/);
  expect(log).toMatch(/siem   3 events indexed ✓/);
  await expect(page.locator(".ascii-map__pause")).toBeHidden();
  expect(await page.evaluate(() => [...document.querySelectorAll(".ascii-map *")].flatMap((e) => e.getAnimations()).length)).toBe(0);
});

test("a click plays a round: the words light in order, the SIEM's lines are typed, the pod comes back renamed, and the link leads to the terminal", async ({ page }) => {
  desktopOnly();
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
  await page.setViewportSize({ width: 1920, height: 1080 });
  await openMap(page);
  await expect(page.locator(".ascii-map__cap a")).toHaveAttribute("href", "#attack");
  await expect(page.locator(".ascii-map__cap a")).toHaveText("attack");
  const before = await podName(page);
  expect(before).toMatch(/^[0-9a-f]{4}$/);
  await page.locator(".ascii-map__scene").click();
  const seen: number[] = [];
  let attacked = false, terminated = false;
  const until = Date.now() + 9000;
  while (Date.now() < until) {
    const ph = await phase(page);
    if (ph >= 0 && seen[seen.length - 1] !== ph) seen.push(ph);
    const red = await page.locator(".ascii-map__attack").textContent();
    if (red?.includes("attacker")) attacked = true;
    if (/× (terminated|killed)/.test(red ?? "")) terminated = true;
    if (ph === 3 && (await page.locator(".ascii-map__log").textContent())?.includes("indexed ✓")) break;
    await page.waitForTimeout(60);
  }
  expect(seen, "the phases in order").toEqual([0, 1, 2, 3]);
  expect(attacked, "the internet box an attacker").toBe(true);
  expect(terminated, "the pod terminated").toBe(true);
  const log = await picture(page);
  expect(log).toMatch(new RegExp(`\\d\\d:\\d\\d:\\d\\d  falco  shell in container  pod/target-${before}`));
  expect(log).toMatch(new RegExp(`\\d\\d:\\d\\d:\\d\\d  talon  terminate target-${before} → target-[0-9a-f]{4} up`));
  expect(log).toMatch(/\d\d:\d\d:\d\d  siem   3 events indexed ✓/);
  await expect.poll(() => podName(page), { timeout: 5000 }).not.toBe(before);
  // After the round the link says where the real one is, alone on its row, the pause at the row's end.
  await expect(page.locator(".ascii-map__cap a")).toHaveText("try it →", { timeout: 6000 });
  await expect(page.locator(".ascii-map__cap-1")).toBeHidden();
  const row = (await page.locator(".ascii-map__cap").boundingBox())!, btn = (await page.locator(".ascii-map__pause").boundingBox())!;
  expect(Math.round(btn.x + btn.width), "the pause at the row's end").toBe(Math.round(row.x + row.width));
  // It leads to the terminal on this page, under the sticky header.
  await page.locator(".ascii-map__cap a").click();
  await expect.poll(() => page.evaluate(() => location.hash)).toBe("#attack");
  const header = (await page.locator(".site-header").boundingBox())!;
  await expect.poll(async () => (await page.locator("#attack .eyebrow").boundingBox())!.y).toBeGreaterThanOrEqual(header.y + header.height - 1);
  // The terminal's window: inside it the app as it is with the mode off, the terminal or its start.
  await expect(page.locator("#attack-body")).toBeInViewport();
  expect(errors, "no error, no CSP or Trusted Types violation").toEqual([]);
});

test("a click during a round is kept for the next, which hits the pod that came back", async ({ page }) => {
  desktopOnly();
  await page.setViewportSize({ width: 1920, height: 1080 });
  await openMap(page);
  await page.locator(".ascii-map__scene").click();
  await page.waitForTimeout(1200);
  await page.locator(".ascii-map__scene").click();
  await expect.poll(() => page.evaluate(() => document.querySelector(".ascii-map__log")?.textContent ?? ""), { timeout: 9000 }).toMatch(/→ target-[0-9a-f]{4}/);
  const second = (await page.locator(".ascii-map__log").textContent())!.match(/→ target-([0-9a-f]{4})/)![1];
  // The second round follows at once, on the pod the first one brought up.
  await expect.poll(() => page.evaluate(() => document.querySelector(".ascii-map__log")?.textContent ?? ""), { timeout: 15000 }).toContain(`terminate target-${second}`);
});

/** Frame times, the map's own cost and long tasks over a stretch at rest and a scroll. */
async function cost(page: Page, touch: boolean) {
  await page.evaluate(() => {
    const w = window as unknown as { __perf: { long: number[]; frames: number[] } };
    w.__perf = { long: [], frames: [] };
    new PerformanceObserver((l) => { for (const e of l.getEntries()) w.__perf.long.push(Math.round(e.duration)); }).observe({ type: "longtask" });
    let last = performance.now();
    const tick = (t: number): void => { w.__perf.frames.push(t - last); last = t; requestAnimationFrame(tick); };
    requestAnimationFrame(tick);
    performance.clearMeasures("map");
  });
  await page.waitForTimeout(2000);
  if (touch) {
    // Through the page by wheel, then back up by touch, as a thumb does, from where the wheel left
    // it: the page's own phone test's scroll (ascii-cluster.spec.ts), so the two measure the same.
    const total = await page.evaluate(() => document.documentElement.scrollHeight - innerHeight);
    for (let y = 0; y < total; y += 240) { await page.mouse.wheel(0, 240); await page.waitForTimeout(16); }
    const cdp = await page.context().newCDPSession(page);
    for (let k = 0; k < 4; k++) {
      await cdp.send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [{ x: 200, y: 300 }] });
      for (let i = 1; i <= 16; i++) { await cdp.send("Input.dispatchTouchEvent", { type: "touchMove", touchPoints: [{ x: 200, y: 300 + i * 24 }] }); await page.waitForTimeout(8); }
      await cdp.send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
      await page.waitForTimeout(200);
    }
  } else for (let i = 0; i < 12; i++) { await page.mouse.wheel(0, 120); await page.waitForTimeout(16); }
  return page.evaluate(() => {
    const w = window as unknown as { __perf: { long: number[]; frames: number[] } };
    const frames = w.__perf.frames.slice(3);
    const map = performance.getEntriesByName("map").map((e) => e.duration);
    return { frames: frames.length, avg: frames.reduce((a, b) => a + b, 0) / frames.length, map: map.length, mapAvg: map.length ? map.reduce((a, b) => a + b, 0) / map.length : 0, mapMax: map.length ? Math.max(...map) : 0, long: w.__perf.long.filter((d) => d > 50) };
  });
}

test("a frame costs little on a desktop at 1920x1080, through a round and a scroll, with no long task", async ({ page }) => {
  desktopOnly();
  await page.setViewportSize({ width: 1920, height: 1080 });
  await openMap(page);
  await page.locator(".ascii-map__scene").click();
  await page.waitForTimeout(300);
  const p = await cost(page, false);
  console.log(`map 1920: average frame ${p.avg.toFixed(1)} ms, the map's ${p.mapAvg.toFixed(2)} ms a frame (max ${p.mapMax.toFixed(2)}) over ${p.map} frames, long tasks ${JSON.stringify(p.long)}`);
  expect(p.map, "frames drawn").toBeGreaterThan(40);
  // The page's own bound (ascii-cluster.spec.ts: the whole page scrolled at 1920): the map's share is its work, below.
  expect(p.avg, `average frame ${p.avg.toFixed(1)} ms`).toBeLessThan(33);
  expect(p.mapAvg, `the map's work ${p.mapAvg.toFixed(2)} ms a frame`).toBeLessThan(4);
  expect(p.long, "long tasks").toEqual([]);
});

test("on a slow phone (Pixel 7, CPU 4x) the map is not drawn and scrolling by touch has no long task @mobile", async ({ page, browserName }) => {
  test.setTimeout(90_000);
  test.skip(test.info().project.name !== "phone" || browserName !== "chromium", "the phone profile; CPU throttling and touch input are CDP");
  // Throttled once the page is in, as the page's own phone test is (ascii-cluster.spec.ts): what is
  // measured is the scroll, not the load.
  await page.goto(URL);
  await expect(page.locator("pre.ascii-dg:not([hidden])")).toContainText("Cloudflare");
  await page.waitForTimeout(1200);
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("Emulation.setCPUThrottlingRate", { rate: 4 });
  const p = await cost(page, true);
  console.log(`map phone x4: average frame ${p.avg.toFixed(1)} ms over ${p.frames} frames, map frames ${p.map}, long tasks ${JSON.stringify(p.long)}`);
  expect(await page.locator(".ascii-map").isHidden(), "no map on a phone").toBe(true);
  expect(p.map, "no frame of the map").toBe(0);
  expect(p.avg, `average frame ${p.avg.toFixed(1)} ms`).toBeLessThan(33);
  expect(p.long, "long tasks").toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});

test("the map makes no canvas and asks for no WebGL context, through a round", async ({ page }) => {
  desktopOnly();
  await page.addInitScript(() => {
    const w = window as unknown as { __gl: number };
    w.__gl = 0;
    const get = HTMLCanvasElement.prototype.getContext;
    HTMLCanvasElement.prototype.getContext = function (this: HTMLCanvasElement, kind: string, ...rest: unknown[]) {
      if (/webgl/i.test(kind)) w.__gl++;
      return (get as (...a: unknown[]) => unknown).call(this, kind, ...rest);
    } as typeof get;
  });
  await page.setViewportSize({ width: 1920, height: 1080 });
  await openMap(page);
  await page.locator(".ascii-map__scene").click();
  await expect.poll(() => phase(page), { timeout: 8000 }).toBe(3);
  expect(await page.evaluate(() => ({ gl: (window as unknown as { __gl: number }).__gl, canvases: document.querySelectorAll("canvas").length }))).toEqual({ gl: 0, canvases: 0 });
});
