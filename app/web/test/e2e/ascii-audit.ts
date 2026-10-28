import type { Page } from "@playwright/test";

// The audit the subpages are held to in ASCII mode, the same file in the lab's, the cluster's and the
// work pages' repositories: every frame closed and exactly its box (whole cells and rows, ┌┐ │ │ └┘, one width), no
// text out of its box (what a scrolling pane clips is out of sight, not out of its box), every eyebrow
// whole (┌─[ before, ]── after, on screen), no drawing shown empty, nothing wider than the viewport.
// Console errors are collected by watch() from the moment the page opens.

/** The page's console errors and uncaught exceptions, from now on; `ignore` drops the expected ones. */
export function watch(page: Page, ignore: (text: string, url: string) => boolean = () => false): string[] {
  const errors: string[] = [];
  page.on("console", (m) => { if (m.type() === "error" && !ignore(m.text(), m.location().url)) errors.push(`console: ${m.text()} (${m.location().url})`); });
  page.on("pageerror", (e) => errors.push(`exception: ${e.message}`));
  return errors;
}

/** Scrolls the page through (so what mounts in view mounts) and back to the top. */
export async function scrollThrough(page: Page): Promise<void> {
  const h = await page.evaluate(() => document.documentElement.scrollHeight);
  for (let y = 0; y < h; y += 700) { await page.evaluate((y) => scrollTo({ top: y, behavior: "instant" }), y); await page.waitForTimeout(60); }
  await page.evaluate(() => scrollTo({ top: 0, behavior: "instant" }));
  await page.waitForTimeout(400);
}

/** What breaks the grid on the page as it is now, one line each; empty when nothing does. */
export async function audit(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const cw = 8, rh = 16;
    const out: string[] = [];
    const shown = (el: Element): boolean => el.getClientRects().length > 0 && el.checkVisibility({ visibilityProperty: true });
    const name = (el: Element): string => `${el.tagName.toLowerCase()}.${String(el.className).trim().replace(/\s+/g, ".").slice(0, 48)}`;
    const de = document.documentElement;
    if (de.scrollWidth > de.clientWidth) {
      const wide = [...document.querySelectorAll("body *")].filter((e) => e.getBoundingClientRect().right > de.clientWidth + 1 && getComputedStyle(e).position !== "fixed" && shown(e)).map(name).slice(0, 4);
      out.push(`overflow: ${de.scrollWidth} px wide in ${de.clientWidth}: ${wide.join(", ")}`);
    }
    for (const box of document.querySelectorAll<HTMLElement>(".tui-box")) {
      if (!shown(box)) continue;
      const at = `${name(box)}${box.dataset.title ? ` "${box.dataset.title}"` : ""}`;
      const fr = box.querySelector<HTMLElement>(":scope > .box__frame");
      if (!fr) { out.push(`${at}: no frame`); continue; }
      const cols = Math.round(box.offsetWidth / cw), rows = Math.round(box.offsetHeight / rh);
      const lines = (fr.textContent ?? "").split("\n").map((l) => [...l]);
      const widths = [...new Set(lines.map((l) => l.length))];
      const bad: string[] = [];
      if (Math.abs(box.offsetWidth - cols * cw) > 0.5 || Math.abs(box.offsetHeight - rows * rh) > 0.5) bad.push(`${box.offsetWidth}x${box.offsetHeight} px is not whole cells`);
      if (widths.length !== 1 || widths[0] !== cols) bad.push(`lines ${widths.join("/")} wide for ${cols} columns`);
      if (lines.length !== rows) bad.push(`${lines.length} lines for ${rows} rows`);
      if (lines.length >= 2) {
        const top = lines[0], bottom = lines[lines.length - 1];
        if (top[0] !== "┌" || top[top.length - 1] !== "┐" || bottom[0] !== "└" || bottom[bottom.length - 1] !== "┘" || lines.slice(1, -1).some((l) => l[0] !== "│" || l[l.length - 1] !== "│")) bad.push("not closed");
      }
      const f = fr.getBoundingClientRect(), b = box.getBoundingClientRect();
      if (Math.abs(f.left - b.left) > 0.5 || Math.abs(f.top - b.top) > 0.5 || Math.abs(f.width - b.width) > 0.5 || Math.abs(f.height - b.height) > 0.5) bad.push(`frame ${f.width}x${f.height} at ${f.left},${f.top}, box ${b.width}x${b.height} at ${b.left},${b.top}`);
      if (bad.length) out.push(`${at}: ${bad.join("; ")}`);
      // The text this box holds (a box inside it answers for its own), within its frame's sides.
      const walker = document.createTreeWalker(box, NodeFilter.SHOW_TEXT, { acceptNode: (n) => (n.parentElement?.closest(".box__frame, .ascii-dg-pk, .ascii-dg-lit, svg, .visually-hidden, [hidden]") ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_ACCEPT) });
      const range = document.createRange();
      for (let n = walker.nextNode(); n; n = walker.nextNode()) {
        const el = n.parentElement!;
        if (!(n.nodeValue ?? "").trim() || el.closest(".tui-box") !== box || !el.checkVisibility({ visibilityProperty: true })) continue;
        let clip = { l: -Infinity, r: Infinity, t: -Infinity, b: Infinity };
        for (let a: Element | null = el; a && a !== box; a = a.parentElement) {
          const cs = getComputedStyle(a);
          if (cs.overflowX === "visible" && cs.overflowY === "visible") continue;
          const r = a.getBoundingClientRect();
          clip = { l: Math.max(clip.l, r.left), r: Math.min(clip.r, r.right), t: Math.max(clip.t, r.top), b: Math.min(clip.b, r.bottom) };
        }
        range.selectNodeContents(n);
        for (const r of range.getClientRects()) {
          const l = Math.max(r.left, clip.l), rt = Math.min(r.right, clip.r), t = Math.max(r.top, clip.t), bt = Math.min(r.bottom, clip.b);
          if (rt - l < 1 || bt - t < 1) continue;
          if (l < b.left + cw - 0.5 || rt > b.right - cw + 0.5 || t < b.top - 0.5 || bt > b.bottom + 0.5) out.push(`"${(n.nodeValue ?? "").trim().slice(0, 30)}" at ${Math.round(l)}..${Math.round(rt)} x ${Math.round(t)}..${Math.round(bt)} leaves ${at} ${Math.round(b.left)}..${Math.round(b.right)} x ${Math.round(b.top)}..${Math.round(b.bottom)}`);
        }
      }
    }
    for (const e of document.querySelectorAll(".eyebrow")) {
      if (!shown(e)) continue;
      const before = getComputedStyle(e, "::before").content, after = getComputedStyle(e, "::after").content;
      if (!before.includes("┌─[") || !after.includes("]──") || e.getBoundingClientRect().right > de.clientWidth + 0.5) out.push(`eyebrow "${(e.textContent ?? "").trim().slice(0, 30)}": ${before} … ${after}`);
    }
    for (const pre of document.querySelectorAll<HTMLElement>("pre.ascii-dg")) {
      if (pre.hidden || !shown(pre)) continue;
      if (!(pre.textContent ?? "").trim() || pre.getBoundingClientRect().height < rh) out.push(`a drawing shown empty in ${name(pre.closest("figure") ?? pre.parentElement!)}`);
    }
    return [...new Set(out)];
  });
}
