import { expect, test, type Page } from "@playwright/test";
import { audit, scrollThrough, watch } from "./ascii-audit";

// The cluster page in ASCII mode (src/tui/cluster.css, src/tui/frames.ts, src/ascii): a TUI on one
// exact character grid, as the landing page is. Layout: at phone and desktop widths nothing overflows
// sideways, the cell is 8 px, the header, the words and the figures share one column's edges, the column centred on the axis, on whole cells, every
// framed box is a whole number of cells wide and rows tall and its frame of box-drawing characters is
// exactly its box, and no text leaves its box. The terminal still takes typing, answers, and scrolls
// its own pane. Motion: packets and flashes are the compositor's, the field is CSS, there is no canvas
// and no WebGL, nothing moves off screen or in a hidden tab, scrolling on a slow phone and on a desktop
// runs no long task, and the page never scrolls by itself. Off, the normal look is untouched.
// Run against the mock build (?mock=1) with Technical Mode on and every section open: every panel shows.

const PHONES: [number, number][] = [[360, 780], [390, 844], [412, 915]];
const DESKTOPS: [number, number][] = [[1440, 900], [1920, 1080], [2560, 1440]];
const URL = "/?mock=1&ascii=1";
/** The boxes the page frames (with Technical Mode on), by their frames' titles, in page order. */
const TITLES = ["architecture, live", "the tour", "terminal", "one click", "one click", "one click", "one click", "rate limits", "live run", "run history", "siem scenario", "incidents", "soc metrics", "siem health", "sigma rules", "seven layers", "latest run", "events", "the record", "posture", "verify"];

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    try {
      if (localStorage.getItem("tech") === null) localStorage.setItem("tech", "on");
      for (const id of ["correlation", "how", "evidence", "posture", "verify"]) if (localStorage.getItem("sdp:collapsed:" + id) === null) localStorage.setItem("sdp:collapsed:" + id, "0");
    } catch {
      /* storage blocked */
    }
  });
});

const cellPx = (page: Page) => page.evaluate(() => { const s = document.createElement("span"); s.textContent = "0".repeat(100); s.style.whiteSpace = "nowrap"; s.style.position = "absolute"; document.body.append(s); const w = s.getBoundingClientRect().width / 100; s.remove(); return Math.round(w * 100) / 100; });

/** The page in the mode, its panels drawn and framed. */
async function open(page: Page, url = URL) {
  await page.goto(url);
  await expect(page.locator("pre.ascii-dg:not([hidden])")).toContainText("Cloudflare");
  await expect(page.locator(".scenario.tui-box")).toHaveCount(4);
  await expect(page.locator(".evdetail.tui-box")).toHaveCount(1);
  await expect(page.locator(".corr-rules.tui-box")).toHaveCount(1);
  await page.waitForTimeout(500);
}

async function layout(page: Page) {
  return page.evaluate(() => {
    const mid = (el: Element): number => { const b = el.getBoundingClientRect(); return (b.left + b.right) / 2; };
    return {
      scrollW: document.documentElement.scrollWidth,
      clientW: document.documentElement.clientWidth,
      // Past the right edge, unless a pane that scrolls sideways (a wide table's) holds it within the screen.
      wide: [...document.querySelectorAll("body *")].filter((e) => e.getBoundingClientRect().right > innerWidth + 1 && getComputedStyle(e).position !== "fixed" && !e.closest(".ascii-src, .visually-hidden, .table-scroll")).map((e) => `${e.tagName}.${e.className}`).slice(0, 5),
      panes: [...document.querySelectorAll(".table-scroll")].filter((e) => e.getBoundingClientRect().right > innerWidth + 1).length,
      boxes: [...document.querySelectorAll<HTMLElement>(".tui-box")].filter((b) => b.getClientRects().length > 0).map((box) => {
        const b = box.getBoundingClientRect();
        const lines = (box.querySelector(":scope > .box__frame")?.textContent ?? "").split("\n");
        return { title: box.dataset.title, w: b.width, h: b.height, widths: [...new Set(lines.map((l) => [...l].length))], cols: Math.round(b.width / 8), rows: lines.length, boxRows: Math.round(b.height / 16) };
      }),
      axis: document.documentElement.clientWidth / 2,
      col: (() => { const cs = getComputedStyle(document.documentElement), l = Number(cs.getPropertyValue("--left")) * 8; return [l, l + Number(cs.getPropertyValue("--col")) * 8]; })(),
      full: { header: (() => { const b = document.querySelector(".site-header__inner")!.getBoundingClientRect(); return [b.left, b.right]; })(), figure: (() => { const b = document.querySelector("#diagram")!.getBoundingClientRect(); return [b.left, b.right]; })() },
      words: (() => { const b = document.querySelector(".hero__statement")!.getBoundingClientRect(); return [b.left, b.right]; })(),
      mids: { header: mid(document.querySelector(".site-header__inner")!), figure: mid(document.querySelector("#diagram")!), drawing: mid(document.querySelector("pre.ascii-dg:not([hidden])")!) },
      lefts: { column: document.querySelector(".hero__statement")!.getBoundingClientRect().left, figure: document.querySelector("#diagram")!.getBoundingClientRect().left, stage: document.querySelector(".attack-stage")!.getBoundingClientRect().left },
      eyebrows: [...document.querySelectorAll(".eyebrow")].filter((e) => e.getClientRects().length).map((e) => { const r = e.getBoundingClientRect(); return { open: getComputedStyle(e, "::before").content, close: getComputedStyle(e, "::after").content, right: r.right }; }),
      header: { h: document.querySelector<HTMLElement>(".site-header")!.getBoundingClientRect().height, var: getComputedStyle(document.documentElement).getPropertyValue("--header-h") },
    };
  });
}

/** Straightness: every run of drawn text (the drawing, its layers, the frames, the popup) renders at
 * exactly the cell's advance per character, each frame is as wide as its box, and no text in a box
 * leaves the box. */
async function straight(page: Page) {
  return page.evaluate(() => {
    const cw = 8;
    const problems: string[] = [];
    const runs = (root: Element): void => {
      const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
      const range = document.createRange();
      for (let n = walker.nextNode(); n; n = walker.nextNode()) {
        const text = n.nodeValue ?? "";
        if (!text.trim() || text.includes("\n")) continue;
        range.selectNodeContents(n);
        const r = range.getBoundingClientRect();
        const chars = [...text].length;
        if (Math.abs(r.width / chars - cw) > 0.05) problems.push(`${root.className}: "${text.slice(0, 20)}" ${chars} chars ${r.width.toFixed(2)} px`);
      }
    };
    for (const el of document.querySelectorAll("pre.ascii-dg:not([hidden]), .ascii-dg-fx:not([hidden]), .box__frame, .ascii-tip:not([hidden])")) if (el.getClientRects().length && getComputedStyle(el).display !== "none") runs(el);
    const dg = document.querySelector<HTMLElement>("pre.ascii-dg:not([hidden])");
    if (dg) {
      const cols = [...(dg.textContent ?? "").split("\n")[0]].length;
      if (Math.abs(dg.getBoundingClientRect().width - cols * cw) > 0.5) problems.push(`diagram ${cols} cols but ${dg.getBoundingClientRect().width} px wide`);
      const figure = dg.closest("#diagram")!.getBoundingClientRect();
      const d = dg.getBoundingClientRect();
      if (d.left < figure.left + cw - 0.5 || d.right > figure.right - cw + 0.5) problems.push(`diagram ${d.left}..${d.right} outside its figure ${figure.left}..${figure.right}`);
    }
    for (const box of document.querySelectorAll<HTMLElement>(".tui-box")) {
      if (!box.getClientRects().length) continue;
      const b = box.getBoundingClientRect();
      const frame = box.querySelector<HTMLElement>(":scope > .box__frame");
      if (!frame || Math.abs(frame.getBoundingClientRect().width - b.width) > 0.5 || Math.abs(frame.scrollWidth - Math.round(b.width)) > 1) problems.push(`frame of ${box.className} ${frame?.scrollWidth} px for a box ${b.width} px wide`);
      const walker = document.createTreeWalker(box, NodeFilter.SHOW_TEXT, {
        // Not the frame's own text, nor what is not drawn (a folded <details>' body, the screen readers' words).
        acceptNode: (n) => (n.parentElement?.closest(".box__frame, .ascii-dg-pk, .ascii-dg-lit, .visually-hidden, .ascii-src, #console-title, #timeline-title") || !n.parentElement?.checkVisibility({ contentVisibilityAuto: true, visibilityProperty: true }) ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_ACCEPT),
      });
      const range = document.createRange();
      for (let n = walker.nextNode(); n; n = walker.nextNode()) {
        if (!(n.nodeValue ?? "").trim()) continue;
        // Text a scrolling pane holds (the terminal's output, the history inside This run) is the pane's to clip.
        const pane = n.parentElement?.closest(".term__out, .thisrun, .table-scroll");
        const clip = pane && box.contains(pane) ? pane.getBoundingClientRect() : null;
        // Words a visually hidden element keeps for screen readers (clipped to a pixel) are not drawn.
        if ((n.parentElement?.getBoundingClientRect().width ?? 0) <= 1) continue;
        range.selectNodeContents(n);
        for (const whole of range.getClientRects()) {
          // What a scrolling pane shows of it: the rest is out of sight.
          const r = clip ? { left: Math.max(whole.left, clip.left), right: Math.min(whole.right, clip.right), top: Math.max(whole.top, clip.top), bottom: Math.min(whole.bottom, clip.bottom) } : whole;
          if (r.right - r.left < 1 || r.bottom - r.top < 1) continue;
          if (r.left < b.left + cw - 0.5 || r.right > b.right - cw + 0.5 || r.top < b.top - 0.5 || r.bottom > b.bottom + 0.5) problems.push(`${box.dataset.title}: "${(n.nodeValue ?? "").trim().slice(0, 24)}" ${Math.round(r.left)}..${Math.round(r.right)} leaves its box ${Math.round(b.left)}..${Math.round(b.right)}`);
        }
      }
    }
    return problems;
  });
}

async function checkLayout(page: Page, sizes: [number, number][]) {
  for (const [w, h] of sizes) {
    await page.setViewportSize({ width: w, height: h });
    await open(page);
    expect(await cellPx(page), `${w}x${h} cell`).toBe(8);
    const l = await layout(page);
    expect(l.wide, `${w}x${h} overflowing`).toEqual([]);
    expect(l.panes, `${w}x${h} a scrolling pane past the edge`).toBe(0);
    expect(l.scrollW, `${w}x${h} scrollWidth`).toBe(l.clientW);
    expect(l.boxes.map((b) => b.title)).toEqual(TITLES);
    for (const b of l.boxes) {
      expect(b.w % 8, `${w}x${h} ${b.title}: width ${b.w} on the cell`).toBeLessThan(0.01);
      expect(b.h % 16, `${w}x${h} ${b.title}: height ${b.h} on the row`).toBeLessThan(0.01);
      expect(b.widths, `${w}x${h} ${b.title}: frame line widths`).toEqual([b.cols]);
      expect(b.rows, `${w}x${h} ${b.title}: frame rows`).toBe(b.boxRows);
    }
    // One column: the header and the figure its whole width, the words from its left edge and not past
    // its right; the header, the figure and the drawing centred within a cell of the viewport's axis.
    for (const [name, e] of Object.entries(l.full)) expect(e, `${w}x${h}: ${name} the column's edges`).toEqual(l.col);
    expect(l.words[0], `${w}x${h}: the words from the column's left edge`).toBe(l.col[0]);
    expect(l.words[1], `${w}x${h}: the words not past the column's right edge`).toBeLessThanOrEqual(l.col[1]);
    for (const [name, x] of Object.entries(l.mids)) expect(Math.abs(x - l.axis), `${w}x${h}: ${name} off the axis by ${(x - l.axis).toFixed(1)} px`).toBeLessThanOrEqual(8);
    for (const [name, x] of Object.entries(l.lefts)) expect(x % 8, `${w}x${h}: ${name} on a cell`).toBe(0);
    // The sticky header a whole number of rows, and what sticks under it told so.
    expect(l.header.h % 16, `${w}x${h}: header ${l.header.h} px`).toBe(0);
    expect(l.header.var).toBe(`${l.header.h}px`);
    expect(l.eyebrows.length).toBeGreaterThanOrEqual(7);
    for (const e of l.eyebrows) {
      expect(e.open, `${w}x${h}: an eyebrow's opening bracket`).toMatch(/┌─\[/);
      expect(e.close, `${w}x${h}: an eyebrow's closing bracket`).toMatch(/\]──/);
      expect(e.right, `${w}x${h}: an eyebrow on screen`).toBeLessThanOrEqual(w);
    }
    expect(await straight(page), `${w}x${h}`).toEqual([]);
    await page.locator('svg.dg:visible [data-node="gateway"]').focus();
    await page.waitForTimeout(500);
    await expect(page.locator(".ascii-tip:not([hidden])")).toContainText("Gateway");
    expect(await straight(page), `${w}x${h} with the popup`).toEqual([]);
  }
}

test("on a phone nothing overflows, every box is whole cells and its frame is its box, at 360, 390 and 412", async ({ page }) => {
  test.skip(test.info().project.name !== "phone", "the phone profile");
  test.setTimeout(90_000);
  await checkLayout(page, PHONES);
});

test("on a desktop the header, the words and the figure share the column's edges, the column on the viewport's axis, and every frame is its box, at 1440, 1920 and 2560", async ({ page }) => {
  test.skip(test.info().project.name !== "desktop", "the desktop profile");
  test.setTimeout(90_000);
  await checkLayout(page, DESKTOPS);
});

// The terminal in the mode: framed, on the grid, and still a terminal. Typing goes into its input
// (and "ascii" typed there is a command, not the mode's switch), the answer comes back into its
// output, which scrolls inside itself; the page does not move.
test("the terminal takes typing, answers, scrolls its own pane and keeps its frame", async ({ page }) => {
  await open(page, "/?mock=1&ascii=1&mock-speed=0.3");
  const term = page.locator("#terminal");
  await term.getByRole("button", { name: /Open the terminal/ }).click();
  const input = term.locator("#term-input");
  await expect(input).toBeVisible();
  await expect(term).toHaveClass(/tui-box/);
  await expect(term.locator(":scope > .box__frame")).toHaveCount(1);
  await input.click();
  await page.keyboard.type("ascii");
  await page.keyboard.press("Enter");
  await expect(page.locator("html")).toHaveClass(/ascii/);
  await expect(term.locator(".term__out")).toContainText("not in this sandbox's catalogue");
  await input.click();
  await page.keyboard.type("id");
  await page.keyboard.press("Enter");
  await expect(term.locator(".term__out")).toContainText("uid=10001");
  for (const cmd of ["hostname", "ps", "ls -la /srv/shop", "grep Cap /proc/self/status", "id"]) {
    await input.fill(cmd);
    await input.press("Enter");
    await expect(input).toBeEnabled({ timeout: 10_000 });
    await page.waitForTimeout(300);
  }
  const out = term.locator(".term__out");
  await expect.poll(() => out.evaluate((e) => e.scrollHeight > e.clientHeight + 16)).toBe(true);
  // Its height is whole rows; it scrolls itself, not the page.
  expect(await out.evaluate((e) => e.getBoundingClientRect().height % 16)).toBe(0);
  await out.evaluate((e) => { e.scrollIntoView({ block: "center", behavior: "instant" }); e.scrollTop = 0; });
  await out.hover();
  const y = await page.evaluate(() => scrollY);
  await page.mouse.wheel(0, 200);
  await expect.poll(() => out.evaluate((e) => e.scrollTop)).toBeGreaterThan(0);
  expect(await page.evaluate(() => scrollY)).toBe(y);
  // Still framed, still whole cells and rows, the frame its box.
  const box = await term.evaluate((t) => { const b = t.getBoundingClientRect(); const lines = (t.querySelector(":scope > .box__frame")?.textContent ?? "").split("\n"); return { w: b.width, h: b.height, rows: lines.length, cols: [...new Set(lines.map((l) => [...l].length))] }; });
  expect(box.w % 8).toBe(0);
  expect(box.h % 16).toBe(0);
  expect(box.rows).toBe(box.h / 16);
  expect(box.cols).toEqual([box.w / 8]);
  // The input is on the grid: one row, its words at the cell's advance.
  expect(await input.evaluate((e) => e.getBoundingClientRect().height)).toBe(16);
  expect(await straight(page)).toEqual([]);
});

// The site's audit (ascii-audit.ts) at 390 on the phone and 1920 on the desktop: frames closed, text in
// its box, the eyebrows whole, no drawing empty, no overflow, no console error; again once the
// terminal has taken a command in the mock.
test("the audit: frames closed, text in its box, eyebrows whole, no empty drawing, no overflow, no console error, at 390 and 1920", async ({ page }) => {
  const name = test.info().project.name;
  test.skip(name !== "phone" && name !== "desktop", "the phone and the desktop profile");
  const errors = watch(page);
  await page.setViewportSize(name === "phone" ? { width: 390, height: 844 } : { width: 1920, height: 1080 });
  await open(page);
  await scrollThrough(page);
  expect(await audit(page)).toEqual([]);
  const term = page.locator("#terminal");
  await term.getByRole("button", { name: /Open the terminal/ }).click();
  const input = term.locator("#term-input");
  await input.fill("id");
  await input.press("Enter");
  await expect(term.locator(".term__out")).toContainText("uid=10001");
  await page.waitForTimeout(400);
  expect(await audit(page), "with the terminal open").toEqual([]);
  expect(errors).toEqual([]);
});

// The normal look is untouched when the mode is off, and the grid goes with the mode, by typing and by five taps on the title.
test("the normal look is untouched when the mode is off, and the grid comes and goes with it", async ({ page }) => {
  const look = () => page.evaluate(() => ({ font: getComputedStyle(document.body).fontFamily.includes("LabMono"), frames: document.querySelectorAll(".box__frame").length, cols: document.documentElement.style.getPropertyValue("--cols"), border: getComputedStyle(document.querySelector("#posture-panel")!).borderTopWidth, snap: document.querySelectorAll("[style*='--snap']").length }));
  await page.goto("/?mock=1");
  await expect(page.locator(".scenario")).toHaveCount(4);
  await expect(page.locator("html")).not.toHaveClass(/ascii/);
  expect(await look()).toEqual({ font: false, frames: 0, cols: "", border: "1px", snap: 0 });
  await page.keyboard.type("ascii");
  await expect(page.locator("html")).toHaveClass(/ascii/);
  await expect.poll(async () => (await look()).frames).toBe(TITLES.length);
  expect(await look()).toMatchObject({ font: true, border: "0px" });
  expect(Number((await look()).cols)).toBeGreaterThan(0);
  await page.keyboard.type("ascii");
  await expect(page.locator("html")).not.toHaveClass(/ascii/);
  expect(await look()).toEqual({ font: false, frames: 0, cols: "", border: "1px", snap: 0 });
  // Five quick taps on the title: on, and the choice is kept for the site's other pages.
  for (let i = 0; i < 5; i++) await page.locator("main h1").click();
  await expect(page.locator("html")).toHaveClass(/ascii/);
  expect(await page.evaluate(() => localStorage.getItem("ascii"))).toBe("1");
  await page.goto("/?mock=1");
  await expect(page.locator("html")).toHaveClass(/ascii/);
  await page.goto("/?mock=1&ascii=0");
  await expect(page.locator("html")).not.toHaveClass(/ascii/);
  expect(await page.evaluate(() => localStorage.getItem("ascii"))).toBe("0");
});

// No canvas and no WebGL anywhere on the page, in the mode, through a whole scroll.
test("the page makes no canvas and asks for no WebGL context", async ({ page }) => {
  await page.addInitScript(() => {
    const w = window as unknown as { __gl: number };
    w.__gl = 0;
    const get = HTMLCanvasElement.prototype.getContext;
    HTMLCanvasElement.prototype.getContext = function (this: HTMLCanvasElement, kind: string, ...rest: unknown[]) {
      if (/webgl/i.test(kind)) w.__gl++;
      return (get as (...a: unknown[]) => unknown).call(this, kind, ...rest);
    } as typeof get;
  });
  await open(page);
  const total = await page.evaluate(() => document.documentElement.scrollHeight - innerHeight);
  for (let y = 0; y < total; y += 600) { await page.mouse.wheel(0, 600); await page.waitForTimeout(40); }
  await page.waitForTimeout(1000);
  expect(await page.evaluate(() => ({ gl: (window as unknown as { __gl: number }).__gl, canvases: document.querySelectorAll("canvas").length }))).toEqual({ gl: 0, canvases: 0 });
});

/** Frame times and long tasks while the page is scrolled by wheel and (over CDP) by touch. */
async function scrollPerf(page: Page, touch: boolean) {
  await page.evaluate(() => {
    const w = window as unknown as { __perf: { long: number[]; frames: number[] } };
    w.__perf = { long: [], frames: [] };
    new PerformanceObserver((l) => { for (const e of l.getEntries()) w.__perf.long.push(Math.round(e.duration)); }).observe({ type: "longtask" });
    let last = performance.now();
    const tick = (t: number): void => { w.__perf.frames.push(t - last); last = t; requestAnimationFrame(tick); };
    requestAnimationFrame(tick);
  });
  const total = await page.evaluate(() => document.documentElement.scrollHeight - innerHeight);
  for (let y = 0; y < total; y += 240) { await page.mouse.wheel(0, 240); await page.waitForTimeout(16); }
  // Then (on a phone) back up by touch, as a thumb does, from where the wheel left the page.
  if (touch) {
    const cdp = await page.context().newCDPSession(page);
    for (let k = 0; k < 4; k++) {
      await cdp.send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [{ x: 200, y: 300 }] });
      for (let i = 1; i <= 16; i++) { await cdp.send("Input.dispatchTouchEvent", { type: "touchMove", touchPoints: [{ x: 200, y: 300 + i * 24 }] }); await page.waitForTimeout(8); }
      await cdp.send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
      await page.waitForTimeout(200);
    }
  }
  const perf = await page.evaluate(() => (window as unknown as { __perf: { long: number[]; frames: number[] } }).__perf);
  const frames = perf.frames.slice(3);
  return { avg: frames.reduce((a, b) => a + b, 0) / frames.length, frames: frames.length, long: perf.long.filter((d) => d > 50) };
}

test("scrolling on a slow phone has no long task and keeps its frames under 33 ms", async ({ page, browserName }) => {
  test.skip(test.info().project.name !== "phone" || browserName !== "chromium", "the phone profile; CPU throttling and touch input are CDP");
  test.setTimeout(90_000);
  await open(page);
  await page.waitForTimeout(1200);
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("Emulation.setCPUThrottlingRate", { rate: 4 });
  const p = await scrollPerf(page, true);
  console.log(`phone x4: average frame ${p.avg.toFixed(1)} ms over ${p.frames} frames, long tasks ${JSON.stringify(p.long)}`);
  expect(p.frames).toBeGreaterThan(30);
  expect(p.avg, `average frame ${p.avg.toFixed(1)} ms`).toBeLessThan(33);
  expect(p.long, "long tasks").toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});

test("scrolling on a desktop at 1920x1080 has no long task and keeps its frames under 33 ms", async ({ page }) => {
  test.skip(test.info().project.name !== "desktop", "the desktop profile");
  test.setTimeout(90_000);
  await page.setViewportSize({ width: 1920, height: 1080 });
  await open(page);
  await page.waitForTimeout(1200);
  const p = await scrollPerf(page, false);
  console.log(`desktop 1920: average frame ${p.avg.toFixed(1)} ms over ${p.frames} frames, long tasks ${JSON.stringify(p.long)}`);
  expect(p.frames).toBeGreaterThan(30);
  expect(p.avg, `average frame ${p.avg.toFixed(1)} ms`).toBeLessThan(33);
  expect(p.long, "long tasks").toEqual([]);
});

// The drawing's motion: packets ride (a dot and its tail of dots), a box reached flashes with its words
// untouched, and all of it waits while the drawing is off screen or the tab hidden.
test("packets ride the lines and boxes flash, the words stay, and the motion pauses off screen and in a hidden tab", async ({ page }) => {
  await open(page);
  const dg = page.locator("pre.ascii-dg:not([hidden])");
  await dg.evaluate((pre) => pre.scrollIntoView({ block: "center", behavior: "instant" }));
  await expect.poll(() => page.evaluate(() => [...document.querySelectorAll(".ascii-pk.pk")].some((e) => parseFloat(getComputedStyle(e).opacity) > 0.5)), { timeout: 8000 }).toBe(true);
  await expect.poll(() => page.locator(".ascii-dg-lit").count(), { timeout: 12000 }).toBeGreaterThan(0);
  expect(await page.locator(".ascii-dg-pk:not([hidden])").first().evaluate((el) => (el.textContent ?? "").replace(/[●•·\s]/g, ""))).toBe("");
  const letters = (): Promise<string> => dg.evaluate((pre) => (pre.textContent ?? "").replace(/[^\p{L}\p{N}\n]/gu, " "));
  const first = await letters();
  expect(first).toMatch(/Falco/);
  for (let i = 0; i < 4; i++) { await page.waitForTimeout(500); expect(await letters(), `sample ${i}`).toBe(first); }
  expect(await page.evaluate(() => [...document.querySelectorAll(".ascii-pk")].flatMap((e) => e.getAnimations()).flatMap((a) => (a.effect as KeyframeEffect).getKeyframes().flatMap((k) => Object.keys(k).filter((p) => !["offset", "computedOffset", "easing", "composite"].includes(p)))).filter((p, i, all) => all.indexOf(p) === i).sort())).toEqual(["opacity", "transform"]);
  const states = () => page.evaluate(() => [...new Set([...document.querySelectorAll(".ascii-dg-wrap")].flatMap((w) => [...w.querySelectorAll("*")].flatMap((e) => e.getAnimations())).map((a) => a.playState).filter((s) => s !== "finished"))].sort());
  await expect.poll(states).toEqual(["running"]);
  await page.evaluate(() => { Object.defineProperty(document, "hidden", { configurable: true, get: () => true }); document.dispatchEvent(new Event("visibilitychange")); });
  expect(await states()).toEqual(["paused"]);
  await page.evaluate(() => { Object.defineProperty(document, "hidden", { configurable: true, get: () => false }); document.dispatchEvent(new Event("visibilitychange")); });
  expect(await states()).toEqual(["running"]);
  // Off screen (far down the page): the drawing's motion waits, and nothing new is sent.
  await page.locator("#verify").evaluate((s) => s.scrollIntoView({ block: "start", behavior: "instant" }));
  await page.waitForTimeout(600);
  expect(await states()).not.toContain("running");
  const n = await page.locator(".ascii-pk").count();
  await page.waitForTimeout(1500);
  expect(await page.locator(".ascii-pk").count()).toBe(n);
});

// Under reduced motion nothing rides and nothing in the drawing or behind the page animates.
test("under reduced motion no packet rides and the drawing and the field stand still", async ({ page }) => {
  await page.emulateMedia({ reducedMotion: "reduce" });
  await open(page);
  const dg = page.locator("pre.ascii-dg:not([hidden])");
  await dg.evaluate((pre) => pre.scrollIntoView({ block: "center", behavior: "instant" }));
  await page.waitForTimeout(2500);
  expect(await page.locator(".ascii-pk").count()).toBe(0);
  expect(await page.locator(".ascii-dg-lit").count()).toBe(0);
  expect(await page.evaluate(() => [...document.querySelectorAll(".ascii-dg-wrap *")].flatMap((e) => e.getAnimations()).length)).toBe(0);
  expect(await page.evaluate(() => document.getAnimations().filter((x) => (x.effect as KeyframeEffect).target === document.body).length)).toBe(0);
});

// The page never scrolls by itself: not on arrival, not while the drawing and the panels move, not with a fragment.
test("the page never scrolls or jumps by itself", async ({ page }) => {
  await open(page);
  await page.waitForTimeout(2000);
  expect(await page.evaluate(() => scrollY)).toBe(0);
  await page.locator("#evidence").evaluate((s) => s.scrollIntoView({ block: "start", behavior: "instant" }));
  const y = await page.evaluate(() => scrollY);
  expect(y).toBeGreaterThan(0);
  await page.waitForTimeout(3000);
  expect(await page.evaluate(() => scrollY)).toBe(y);
});

// A section reached by a link stops under the sticky header; the tour's panel sticks under it; the popup keeps clear of it.
test("the sticky header stands in front: a section reached by a link, the tour and the popup stop under it", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page);
  await page.locator('.site-nav a[href="#how"]').click();
  const header = (await page.locator(".site-header").boundingBox())!;
  await expect.poll(async () => (await page.locator("#how .eyebrow").boundingBox())!.y).toBeGreaterThanOrEqual(header.y + header.height);
  // The tour beside the terminal, stuck a row under the header once the stage is scrolled to.
  expect(await page.locator(".tour").evaluate((t) => getComputedStyle(t).top)).toBe(`${header.height + 16}px`);
  const dg = page.locator("pre.ascii-dg:not([hidden])");
  await dg.evaluate((pre) => pre.scrollIntoView({ block: "center", behavior: "instant" }));
  const nodes = await page.locator("svg.dg:visible [data-node]").evaluateAll((els) => els.map((e) => e.getAttribute("data-node")!));
  expect(nodes.length).toBeGreaterThan(5);
  for (const id of nodes) {
    await page.locator(`svg.dg:visible [data-node="${id}"]`).focus();
    await expect(page.locator(".ascii-tip:not([hidden])")).toBeVisible();
    const tip = (await page.locator(".ascii-tip:not([hidden])").boundingBox())!;
    const h = (await page.locator(".site-header").boundingBox())!;
    expect(tip.y, `${id}: popup under the header`).toBeGreaterThanOrEqual(h.y + h.height);
    expect(tip.x + tip.width).toBeLessThanOrEqual(1440);
  }
});
