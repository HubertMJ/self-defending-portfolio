// ASCII mode: a hidden second look for every page of the site, kept beside the normal one until the
// owner decides to switch. Off by default; typing "ascii" anywhere (or tapping the page's title five
// times, on a phone) turns it on or off, and ?ascii=1 / ?ascii=0 in a link does the same. The choice is
// stored under one key on the origin, so it follows the visitor from page to page.
//
// What it changes: the stylesheet's html.ascii block re-skins the page as a terminal; this module puts
// a slow field of characters behind it (unless the page draws its own in CSS), a block-letter banner
// over the title, and turns every diagram (any SVG with g[data-node]) into a character drawing that
// follows the SVG's own state each frame. The SVG stays in the page, visually hidden, so screen
// readers, keyboard focus and click handlers keep using it; the drawing shows the focused node and
// passes clicks on a box to its node. Everything is DOM and CSS: no canvas, no WebGL (the owner tried
// a full-page WebGL display and it stuttered even on a desktop).
//
// The same directory is copied into every repository that serves a page of the site.

import { pick, type Over } from "./grid";
import { fromSvg, wrap, type Drawing } from "./svg";
import { mountGrid } from "./tui";

import { KEY } from "./prepaint";

export { prepaintAscii } from "./prepaint";
const TICK_MS = 70;
const root = document.documentElement;
const calm = (): boolean => typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;

// ---------- block letters for the banner ----------
const FONT: Record<string, string[]> = {
  A: [" ███ ", "█   █", "█████", "█   █", "█   █"], B: ["████ ", "█   █", "████ ", "█   █", "████ "], C: [" ████", "█    ", "█    ", "█    ", " ████"],
  D: ["████ ", "█   █", "█   █", "█   █", "████ "], E: ["█████", "█    ", "████ ", "█    ", "█████"], F: ["█████", "█    ", "████ ", "█    ", "█    "],
  G: [" ████", "█    ", "█  ██", "█   █", " ████"], H: ["█   █", "█   █", "█████", "█   █", "█   █"], I: ["███", " █ ", " █ ", " █ ", "███"],
  J: ["  ███", "   █ ", "   █ ", "█  █ ", " ██  "], K: ["█   █", "█  █ ", "███  ", "█  █ ", "█   █"], L: ["█    ", "█    ", "█    ", "█    ", "█████"],
  M: ["█   █", "██ ██", "█ █ █", "█   █", "█   █"], N: ["█   █", "██  █", "█ █ █", "█  ██", "█   █"], O: [" ███ ", "█   █", "█   █", "█   █", " ███ "],
  P: ["████ ", "█   █", "████ ", "█    ", "█    "], Q: [" ███ ", "█   █", "█ █ █", "█  █ ", " ██ █"], R: ["████ ", "█   █", "████ ", "█  █ ", "█   █"],
  S: [" ████", "█    ", " ███ ", "    █", "████ "], T: ["█████", "  █  ", "  █  ", "  █  ", "  █  "], U: ["█   █", "█   █", "█   █", "█   █", " ███ "],
  V: ["█   █", "█   █", "█   █", " █ █ ", "  █  "], W: ["█   █", "█   █", "█ █ █", "██ ██", "█   █"], X: ["█   █", " █ █ ", "  █  ", " █ █ ", "█   █"],
  Y: ["█   █", " █ █ ", "  █  ", "  █  ", "  █  "], Z: ["█████", "   █ ", "  █  ", " █   ", "█████"],
  0: [" ███ ", "█  ██", "█ █ █", "██  █", " ███ "], 1: [" █ ", "██ ", " █ ", " █ ", "███"], 2: ["████ ", "    █", " ███ ", "█    ", "█████"],
  3: ["████ ", "    █", " ███ ", "    █", "████ "], 4: ["█   █", "█   █", "█████", "    █", "    █"], 5: ["█████", "█    ", "████ ", "    █", "████ "],
  6: [" ███ ", "█    ", "████ ", "█   █", " ███ "], 7: ["█████", "    █", "   █ ", "  █  ", "  █  "], 8: [" ███ ", "█   █", " ███ ", "█   █", " ███ "],
  9: [" ███ ", "█   █", " ████", "    █", " ███ "], ".": [" ", " ", " ", " ", "█"], "-": ["   ", "   ", "███", "   ", "   "],
  "/": ["    █", "   █ ", "  █  ", " █   ", "█    "], " ": ["  ", "  ", "  ", "  ", "  "],
  Ł: ["█    ", "█  █ ", "███  ", "█    ", "█████"],
};
/** The accents, drawn in a row of their own above the letter: the acute (Ń Ó Ś Ć Ź) and the dot (Ż). */
const ACCENT: Record<string, [string, string]> = { Ń: ["N", "  ██ "], Ó: ["O", "  ██ "], Ś: ["S", "  ██ "], Ć: ["C", "  ██ "], Ź: ["Z", "  ██ "], Ż: ["Z", "  █  "] };
const ACCENT_SLIM: Record<string, string> = { Ń: " ██", Ó: " ██", Ś: " ██", Ć: " ██", Ź: " ██", Ż: " █ " };
/** The same letters three cells wide, for a grid on a phone, where every cell is one character
 * and the wide letters do not fit a word across. */
const SLIM: Record<string, string[]> = {
  A: [" █ ", "█ █", "███", "█ █", "█ █"], B: ["██ ", "█ █", "██ ", "█ █", "██ "], C: ["███", "█  ", "█  ", "█  ", "███"], D: ["██ ", "█ █", "█ █", "█ █", "██ "],
  E: ["███", "█  ", "██ ", "█  ", "███"], F: ["███", "█  ", "██ ", "█  ", "█  "], G: ["███", "█  ", "█ █", "█ █", "███"], H: ["█ █", "█ █", "███", "█ █", "█ █"],
  I: ["███", " █ ", " █ ", " █ ", "███"], J: ["  █", "  █", "  █", "█ █", "███"], K: ["█ █", "█ █", "██ ", "█ █", "█ █"], L: ["█  ", "█  ", "█  ", "█  ", "███"],
  M: ["█ █", "███", "███", "█ █", "█ █"], N: ["██ ", "█ █", "█ █", "█ █", "█ █"], O: ["███", "█ █", "█ █", "█ █", "███"], P: ["███", "█ █", "███", "█  ", "█  "],
  Q: ["███", "█ █", "█ █", "███", "  █"], R: ["███", "█ █", "██ ", "█ █", "█ █"], S: ["███", "█  ", "███", "  █", "███"], T: ["███", " █ ", " █ ", " █ ", " █ "],
  U: ["█ █", "█ █", "█ █", "█ █", "███"], V: ["█ █", "█ █", "█ █", "█ █", " █ "], W: ["█ █", "█ █", "███", "███", "█ █"], X: ["█ █", "█ █", " █ ", "█ █", "█ █"],
  Y: ["█ █", "█ █", " █ ", " █ ", " █ "], Z: ["███", "  █", " █ ", "█  ", "███"], Ł: ["█  ", "█ █", "██ ", "█  ", "███"],
  0: ["███", "█ █", "█ █", "█ █", "███"], 1: [" █ ", "██ ", " █ ", " █ ", "███"], 2: ["███", "  █", "███", "█  ", "███"], 3: ["███", "  █", "███", "  █", "███"],
  4: ["█ █", "█ █", "███", "  █", "  █"], 5: ["███", "█  ", "███", "  █", "███"], 6: ["███", "█  ", "███", "█ █", "███"], 7: ["███", "  █", "  █", "  █", "  █"],
  8: ["███", "█ █", "███", "█ █", "███"], 9: ["███", "█ █", "███", "  █", "███"], ".": [" ", " ", " ", " ", "█"], "-": ["   ", "   ", "███", "   ", "   "],
  "/": ["  █", "  █", " █ ", "█  ", "█  "], " ": [" ", " ", " ", " ", " "],
};
/** Block letters, five cells wide (three with `slim`), five rows, with a sixth row above for the
 * accents when the text has an accented letter (Jabłoński keeps its ł and ń; other accents are
 * dropped); unknown characters are gaps. */
export const bigText = (s: string, slim = false): string[] => {
  const font = slim ? SLIM : FONT;
  const chars = [...s.toUpperCase()].map((ch) => (font[ch] || ACCENT[ch] ? ch : ch.normalize("NFD").replace(/[\u0300-\u036f]/g, "")));
  const accents = chars.some((ch) => ACCENT[ch]);
  const glyph = (ch: string): string[] => font[ACCENT[ch]?.[0] ?? ch] ?? font[" "];
  const rows = [0, 1, 2, 3, 4].map((r) => chars.map((ch) => glyph(ch)[r]).join(" "));
  if (!accents) return rows;
  return [chars.map((ch) => (ACCENT[ch] ? (slim ? ACCENT_SLIM[ch] : ACCENT[ch][1]) : " ".repeat([...glyph(ch)[0]].length))).join(" "), ...rows];
};

/** The largest font size, at most `max` px, at which the pre's drawn text fits its container. Measured
 * on the drawing itself, not assumed: some platforms round each glyph's advance to whole pixels. */
const fitted = new WeakMap<HTMLElement, string>();
/** The viewport's width, kept as it changes (setupAscii): reading innerWidth lays the page out first,
 * and a fit comes right after a drawing is rendered, so each read was a layout of its own. */
let vw = 0;
function fit(pre: HTMLElement, cols: number, max: number, styled: HTMLElement = pre): boolean {
  // On a page laid out on a grid, every drawn character is one cell: the cell's font, whatever was asked.
  if (cellFont) max = cellFont;
  // Nothing measured (a layout flush every frame would be) unless the window's width, the columns,
  // the size asked or the font changed since the last fit.
  const key = `${vw || innerWidth}:${cols}:${max}:${document.fonts?.check("12px LabMono") ?? true}`;
  if (fitted.get(pre) === key) return false;
  const avail = contentWidth(styled.parentElement);
  const fits = (size: number): boolean => {
    styled.style.setProperty("--fs", `${size.toFixed(2)}px`);
    return pre.scrollWidth <= avail + 0.5;
  };
  let fs = Math.min(max, avail / cols / 0.602);
  if (!fits(fs)) {
    let lo = 4, hi = fs;
    for (let i = 0; i < 8; i++) { const mid = (lo + hi) / 2; if (fits(mid)) lo = mid; else hi = mid; }
    fs = lo;
    fits(fs);
  }
  fitted.set(pre, key);
  return true;
}

/** The width a child of `el` can take: its box less its padding. */
function contentWidth(el: Element | null): number {
  if (!el) return innerWidth;
  const cs = getComputedStyle(el);
  return el.getBoundingClientRect().width - parseFloat(cs.paddingLeft) - parseFloat(cs.paddingRight) - parseFloat(cs.borderLeftWidth) - parseFloat(cs.borderRightWidth);
}

// ---------- the parts the mode adds, and how they are taken away ----------
interface View { svg: SVGSVGElement; pre: HTMLPreElement;
  /** The layer over the drawing with what stays lit (a box in a state, the focused one, a hot line): rebuilt when that changes, not each tick. */
  layer: HTMLPreElement;
  /** The packets' layer: a packet is five cells, each a span the compositor moves along its line (Web Animations, transform and opacity only). */
  pk: HTMLDivElement;
  /** A lit box's flash, one pre per box over its cells, made when first needed, faded by the compositor. */
  lit: Map<string, HTMLPreElement>;
  /** The animations under way, to pause while the drawing is off screen or the tab hidden. */
  anims: Set<Animation>;
  d: Drawing; dirty: boolean; onScreen: boolean; mo: MutationObserver; io: IntersectionObserver;
  /** The container's width, watched, and the last seen. */
  ro: ResizeObserver | null; cw: number;
  /** The cell's size in px, measured once and again only when the drawing is sized anew: every
   * packet and flash reading it afresh, after the DOM had changed, was a layout each. */
  cell: [number, number] | null;
  /** The drawing the pre holds: rendered once per drawing. */
  shown?: Drawing;
  /** What the layer last showed, so it is rebuilt only on a change. */
  litKey: string;
  wasLit: Map<Element, boolean>; wasState: Map<string, string>; t: number;
  /** When the next journey of the drawing's own sets out (performance.now() ms). */
  next: number;
  /** Under reduced motion: the one route that stays lit instead, its edges' indices and its boxes. */
  route: { edges: number[]; boxes: string[] } | null;
  /** The box under the pointer, and the popup beside it (or beside the focused node). */
  hover: string | null; tip: HTMLPreElement; tipFor: string | null; tipT: number }

let views: View[] = [];
let added: Element[] = [];
let timers: number[] = [];
let watch: MutationObserver | null = null;
let banner = "";
const cleanups: (() => void)[] = [];

/** How the mode is wanted: for a page laid out on a character grid (the landing page, the mock-up),
 * the font size of its cell, so every drawn character is one cell there too; the boxes the grid frames
 * (tui.ts), if this module is to lay the grid out with the mode; and whether this module draws the
 * field behind the page (a page on a grid draws its own in CSS). */
let cellFont: number | null = null, gridBoxes: string | null = null, wantField = true, extras: ((still: boolean) => () => void) | null = null;

/** The slow field of characters behind the page, gone again with the mode. */
function mountField(still: boolean): void {
  const bg = document.createElement("pre");
  bg.className = "ascii-bg";
  bg.setAttribute("aria-hidden", "true");
  document.body.prepend(bg);
  added.push(bg);
  const ramp = " .·:-=+";
  let ft = 0;
  const field = (): void => {
    const cols = Math.ceil(innerWidth / 8.4) + 1, rows = Math.ceil(innerHeight / 16.8) + 1;
    let out = "";
    for (let r = 0; r < rows; r++) {
      for (let c = 0; c < cols; c++) {
        const v = Math.sin(c * 0.09 + ft * 0.5) + Math.sin(r * 0.21 - ft * 0.35) + Math.sin((c + r * 1.7) * 0.045 + ft * 0.22);
        out += ramp[Math.max(0, Math.min(ramp.length - 1, Math.floor(((v + 3) / 6) * ramp.length)))];
      }
      out += "\n";
    }
    bg.textContent = out;
    ft += 0.05;
  };
  field();
  if (!still) timers.push(window.setInterval(() => { if (!document.hidden) field(); }, 100));
}

function mount(): void {
  const still = calm();
  if (wantField) mountField(still);
  if (gridBoxes) cleanups.push(mountGrid(gridBoxes));
  // What the page adds of its own in the mode (the landing page's shell in the hero), gone with it.
  if (extras) cleanups.push(extras(still));

  // The banner over the page's title.
  const h1 = document.querySelector("main h1");
  if (h1 && banner) {
    const pre = document.createElement("pre");
    pre.className = "ascii-banner";
    pre.setAttribute("aria-hidden", "true");
    const words = banner.split(" ");
    const draw = (): void => {
      const narrow = innerWidth <= 760 && words.length > 1;
      const rowsOf = (slim: boolean): string[] => (narrow ? words.flatMap((w, i) => [...(i ? [""] : []), ...bigText(w, slim)]) : bigText(banner, slim));
      let rows = rowsOf(false);
      // On a grid a cell is a character: letters that do not fit across are set slim, not shrunk.
      if (cellFont && Math.max(...rows.map((l) => [...l].length)) > Math.floor(contentWidth(pre.parentElement) / 8)) rows = rowsOf(true);
      const frag = document.createDocumentFragment();
      rows.forEach((line, i) => {
        let buf = "";
        for (const ch of line) {
          if (ch === "█" && !still && Math.random() < 0.005) {
            if (buf) frag.append(buf);
            buf = "";
            const s = document.createElement("span");
            s.className = "ascii-glitch";
            s.textContent = pick("▓▒░");
            frag.append(s);
          } else buf += ch;
        }
        frag.append(buf + (i < rows.length - 1 ? "\n" : ""));
      });
      pre.replaceChildren(frag);
      if (pre.isConnected) fit(pre, Math.max(...rows.map((l) => [...l].length)), 15);
    };
    h1.before(pre);
    draw();
    // When the banner spells the title itself (the landing page's name), the title steps back for
    // screen readers only, rather than saying it twice on screen.
    const plain = (x: string): string => x.normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/ł/gi, "l").toLowerCase().trim();
    if (plain(h1.textContent ?? "") === plain(banner)) {
      h1.classList.add("ascii-said");
      cleanups.push(() => h1.classList.remove("ascii-said"));
    }
    added.push(pre);
    if (!still) timers.push(window.setInterval(() => { if (!document.hidden) draw(); }, 320));
    let width = innerWidth;
    const onResize = (): void => { if (innerWidth !== width) { width = innerWidth; draw(); } };
    addEventListener("resize", onResize);
    cleanups.push(() => removeEventListener("resize", onResize));
  }

  // The diagrams, now and as pages mount new ones (the lab's incident drawing arrives with its data).
  scan();
  watch = new MutationObserver(() => scan());
  watch.observe(document.body, { childList: true, subtree: true });
  timers.push(window.setInterval(() => { if (!document.hidden) for (const v of views) frame(v, still); }, still ? 500 : TICK_MS));
  // Packets and flashes under way stop with the tab and go on when it is back.
  const onVisible = (): void => { for (const v of views) run(v, !document.hidden && v.onScreen); };
  document.addEventListener("visibilitychange", onVisible);
  cleanups.push(() => document.removeEventListener("visibilitychange", onVisible));
  // A change of width lays the drawings out again; a change of height alone (a phone's address bar
  // coming and going as the page scrolls) changes nothing here.
  let width = innerWidth;
  const onResize = (): void => { if (innerWidth === width) return; width = innerWidth; for (const v of views) v.dirty = true; };
  addEventListener("resize", onResize);
  cleanups.push(() => removeEventListener("resize", onResize));
}

function unmount(): void {
  timers.forEach(clearInterval);
  timers = [];
  watch?.disconnect();
  watch = null;
  for (const v of views) drop(v);
  views = [];
  added.forEach((el) => el.remove());
  added = [];
  cleanups.splice(0).forEach((f) => f());
}

/** A view's parts, taken away. */
function drop(v: View): void {
  v.mo.disconnect(); v.io.disconnect(); v.ro?.disconnect();
  for (const a of v.anims) a.cancel();
  v.anims.clear();
  v.pre.parentElement?.remove(); v.tip.remove(); v.svg.classList.remove("ascii-src");
}

/** The animations of a drawing, paused or playing. */
function run(v: View, on: boolean): void {
  for (const a of v.anims) if (on) a.play(); else a.pause();
}

function scan(): void {
  views = views.filter((v) => {
    if (v.svg.isConnected) return true;
    drop(v);
    return false;
  });
  for (const svg of document.querySelectorAll<SVGSVGElement>("svg")) {
    if (views.some((v) => v.svg === svg) || !svg.querySelector("g[data-node]")) continue;
    const narrow = /narrow/.test(svg.getAttribute("class") ?? "");
    // The drawing, rendered once per drawing; over it the layer of what stays lit, rebuilt when that
    // changes; over that the packets' layer, whose cells the compositor moves; all in a wrapper that
    // sizes them alike. A lit box's flash is a pre of its own in the wrapper, made when first needed.
    const wrap = document.createElement("div");
    wrap.className = "ascii-dg-wrap";
    const pre = document.createElement("pre");
    pre.className = `ascii-dg${narrow ? " ascii-dg--narrow" : ""}`;
    pre.setAttribute("aria-hidden", "true");
    const layer = document.createElement("pre");
    layer.className = "ascii-dg-fx";
    layer.setAttribute("aria-hidden", "true");
    const pk = document.createElement("div");
    pk.className = "ascii-dg-fx ascii-dg-pk";
    pk.setAttribute("aria-hidden", "true");
    wrap.append(pre, layer, pk);
    svg.after(wrap);
    svg.classList.add("ascii-src");
    const tip = document.createElement("pre");
    tip.className = "ascii-tip";
    tip.setAttribute("aria-hidden", "true");
    tip.hidden = true;
    // In a modal dialog (the vLLM mock-up's About drawer) the popup must sit in it: the dialog is above the page.
    (svg.closest("dialog") ?? document.body).append(tip);
    const v: View = { svg, pre, layer, pk, lit: new Map(), anims: new Set(), d: fromSvg(svg, columns(svg, narrow)), dirty: false, onScreen: true, mo: new MutationObserver(() => { v.dirty = true; }),
      // Off screen nothing is sent and what is under way waits; back on screen it goes on.
      io: new IntersectionObserver((es) => { for (const e of es) { v.onScreen = e.isIntersecting; run(v, v.onScreen && !document.hidden); } }), litKey: "", wasLit: new Map(), wasState: new Map(), t: 0,
      next: 0, route: null, hover: null, tip, tipFor: null, tipT: 0, ro: null, cw: -1, cell: null };
    // The container's width, watched: a drawing laid out while its container had no width (a shut
    // drawer, a hidden tab) is laid out again when it gets one, or another.
    const holder = svg.closest("figure") ?? svg.parentElement;
    if (holder && typeof ResizeObserver === "function") {
      v.ro = new ResizeObserver((es) => { const w = Math.round(es[es.length - 1].contentRect.width); if (v.cw >= 0 && w !== v.cw && w > 0) v.dirty = true; v.cw = w; });
      v.ro.observe(holder);
    }
    // Words and gauges change as a story plays: redraw the grid then (states are read every frame).
    v.mo.observe(svg, { subtree: true, characterData: true, childList: true, attributes: true, attributeFilter: ["data-on"] });
    v.io.observe(pre);
    const boxUnder = (e: MouseEvent) => {
      const rect = pre.getBoundingClientRect();
      const c = Math.floor(((e.clientX - rect.left) / rect.width) * v.d.g.w);
      const r = Math.floor(((e.clientY - rect.top) / rect.height) * v.d.g.rows);
      return v.d.g.boxAt(r, c);
    };
    let touch = false;
    pre.addEventListener("pointerdown", (e) => { touch = e.pointerType === "touch"; });
    pre.addEventListener("click", (e) => {
      const b = boxUnder(e);
      const el = b ? v.d.nodes.get(b.id) : undefined;
      if (!el) return;
      // On a touch screen the first tap on a box asks what it is (its node takes focus, the popup
      // shows); a second tap on the same box is the click.
      if (touch && document.activeElement !== el && !el.contains(document.activeElement) && typeof (el as HTMLElement).focus === "function") {
        (el as HTMLElement).focus({ preventScroll: true });
        if (document.activeElement === el) return;
      }
      el.dispatchEvent(new MouseEvent("click", { bubbles: true }));
    });
    // The popup follows a pointer that can hover; on a touch screen a tap opens the caption instead.
    if (matchMedia("(hover: hover)").matches) {
      pre.addEventListener("mousemove", (e) => { const b = boxUnder(e); v.hover = b?.id ?? null; pre.classList.toggle("ascii-dg--over", !!b); });
      pre.addEventListener("mouseleave", () => { v.hover = null; pre.classList.remove("ascii-dg--over"); });
    }
    views.push(v);
    frame(v, calm());
  }
}

/** A drawing's width in characters: 176 (48 for the phone variant); on a grid, no more than its
 * container holds at one cell a character, so it never shrinks below the cell. */
function columns(svg: SVGSVGElement, narrow: boolean): number {
  const max = narrow ? 48 : 176;
  if (!cellFont) return max;
  const el = svg.closest("figure") ?? svg.parentElement;
  return Math.max(24, Math.min(max, Math.floor(contentWidth(el) / 8)));
}

const TONE: Record<string, string> = { run: "r-attack", detect: "r-detect", record: "r-record", deliver: "r-entry", incident: "r-incident", respond: "r-respond" };
const STATE_K: Record<string, string> = { run: "b-attack", detect: "b-detect", record: "b-record", deliver: "b-entry", incident: "b-incident", respond: "b-respond" };

function frame(v: View, still: boolean): void {
  // The drawing follows its SVG: shown when the SVG's own layout would show it (wide or phone).
  // (Rects, not its own display: a page may hide the variant by hiding its container.)
  const shown = v.svg.getClientRects().length > 0;
  if (v.pre.hidden === shown) { v.pre.hidden = !shown; v.layer.hidden = !shown; v.pk.hidden = !shown; }
  if (!shown) { if (!v.tip.hidden) v.tip.hidden = true; return; }
  // Off screen: no drawing, but keep its size right (the font arriving, a resize), so nothing jumps
  // when it scrolls in.
  if (!v.onScreen && v.t > 0) { if (fit(v.pre, v.d.g.w, 14, v.pre.parentElement ?? v.pre)) v.cell = null; if (!v.tip.hidden) v.tip.hidden = true; return; }
  if (v.dirty) {
    v.d = fromSvg(v.svg, columns(v.svg, /narrow/.test(v.pre.className)));
    v.dirty = false;
    // The new grid has the same edges (only words and gauges change as a story plays): packets on
    // their way ride on along the old cells, which lie where the new ones do; the flashes are
    // made again for the new boxes.
    for (const el of v.lit.values()) el.remove();
    v.lit.clear();
    v.route = null;
  }
  const { g, edges, nodes } = v.d;
  const focus = document.activeElement;
  // Under reduced motion nothing rides: one whole route stays lit instead, the way to the page the
  // visitor is on (or the longest there is), its lines hot and its boxes on.
  if (still && !v.route) v.route = routeTo(v.d, [...nodes].find(([, el]) => el.getAttribute("aria-current") === "page")?.[0] ?? null);
  // What stays lit: a box in a state (the lab's story), the focused box, a hot line; its frame and a
  // fill of faint dots, so the lit node is the denser one. Its words are never touched. Rebuilt only
  // when it changes.
  const lit: [string, string, boolean][] = [];
  for (const b of g.boxes.values()) {
    const el = nodes.get(b.id);
    const st = el?.getAttribute("data-state") ?? "idle";
    const focused = !!(el && focus && (el === focus || el.contains(focus)));
    // A box just lit flashes: its frame doubles (inverted for the incident opening) and fades.
    if (st !== "idle" && (v.wasState.get(b.id) ?? "idle") === "idle" && !still) flash(v, b.id, st === "incident");
    v.wasState.set(b.id, st);
    if (st !== "idle" || focused || v.route?.boxes.includes(b.id)) lit.push([b.id, st !== "idle" ? STATE_K[st] ?? b.k : b.k, focused]);
  }
  const hot: [number, string][] = [];
  edges.forEach((e, i) => {
    const on = e.el?.getAttribute("data-lit") === "true";
    if (v.route?.edges.includes(i)) hot.push([i, e.k]);
    else if (on) {
      const k = TONE[e.el?.getAttribute("data-tone") ?? ""] ?? e.k;
      hot.push([i, k]);
      // A packet the page's own story sends rides at twice the pace, to arrive with the SVG's dot.
      if (!v.wasLit.get(e.el!) && !still) send(v, e, k, 2);
    }
    if (e.el) v.wasLit.set(e.el, on);
  });
  const key = `${v.shown === v.d ? "" : "new"}|${lit.map((x) => x.join(":")).join(",")}|${hot.map((x) => x.join(":")).join(",")}`;
  if (key !== v.litKey) {
    v.litKey = key;
    const over: Over = new Map();
    for (const [i, k] of hot) for (const [r, c] of edges[i].cells) over.set(r * g.w + c, [null, `hot ${k}`]);
    for (const [id, k, focused] of lit) {
      const b = g.boxes.get(id)!;
      const cls = focused ? "focus" : "on";
      for (const [r, c] of b.cells) over.set(r * g.w + c, [null, `${cls} ${k}`]);
      for (let r = b.r + 1; r < b.r + b.h - 1; r++) for (let c = b.c + 1; c < b.c + b.w - 1; c++) if (g.get(r, c) === " " && !over.has(r * g.w + c)) over.set(r * g.w + c, ["·", `fill ${cls} ${k}`]);
    }
    g.renderOver(v.layer, over);
  }
  // The drawing is rendered once per drawing.
  if (v.shown !== v.d) { g.render(v.pre); v.shown = v.d; }
  // Sized to the column it sits in: as large as 14px allows, never wider than its container.
  if (fit(v.pre, g.w, 14, v.pre.parentElement ?? v.pre)) v.cell = null;
  // The drawing's own traffic, so it keeps moving between runs: a journey from an entry to a
  // destination, the next setting out when the last is two thirds of the way (a little later, at
  // random), the first the moment the drawing is on screen (rendered and sized, above, so its cells
  // are where the packets go): one is always under way.
  if (!still && v.onScreen) {
    const now = performance.now();
    if (now >= v.next) v.next = now + journey(v) * 0.66 + Math.random() * 900;
  }
  popup(v, focus, still);
  v.t++;
}

/** The cell's size in the drawing, in px, from the drawing itself (the one the pre holds: a new grid
 * of the drawing has the same cells). */
function cellOf(v: View): [number, number] {
  if (v.cell) return v.cell;
  const r = v.pre.getBoundingClientRect();
  const { g } = v.shown ?? v.d;
  const cell: [number, number] = [r.width / g.w, r.height / g.rows];
  if (r.width > 0) v.cell = cell;
  return cell;
}

/** A way through the drawing: from a box nothing points at (an entry), along one outgoing line after
 * another, to a box with no way on (a destination); at a fork, the branch asked for (`to`) if it
 * leads there, else one at random. The route's edges by index, and every box on it. Null when the
 * drawing has no lines. */
export function routeTo(d: Drawing, to: string | null): { edges: number[]; boxes: string[] } | null {
  const { edges } = d;
  if (!edges.length) return null;
  const inbound = new Set(edges.map((e) => e.to));
  const entries = [...new Set(edges.map((e) => e.from).filter((f): f is string => !!f && !inbound.has(f)))];
  const start = entries.length ? pick(entries) : edges[0].from;
  // Which boxes lead on to `to`: the lines walked backwards from it.
  const leads = new Set<string>();
  if (to) {
    const queue = [to];
    while (queue.length) { const b = queue.pop()!; for (const e of edges) if (e.to === b && e.from && !leads.has(e.from)) { leads.add(e.from); queue.push(e.from); } }
  }
  const route = { edges: [] as number[], boxes: start ? [start] : [] };
  let at = start;
  for (let hop = 0; at && hop < 12; hop++) {
    const out = edges.map((e, i) => [e, i] as const).filter(([e]) => e.from === at && e.to && !route.boxes.includes(e.to));
    if (!out.length) break;
    const on = out.filter(([e]) => e.to === to || leads.has(e.to!));
    const [e, i] = pick(on.length ? on : out);
    route.edges.push(i);
    route.boxes.push(e.to!);
    at = e.to;
  }
  return route.edges.length ? route : null;
}

/** One journey of the drawing's own: a packet from an entry to a destination chosen at random, in the
 * destination's colour the whole way, each box on the way lit as it is reached. Returns how long it
 * takes, in ms. */
function journey(v: View): number {
  const route = routeTo(v.d, null);
  if (!route) return 0;
  const { edges, g } = v.d;
  const last = g.boxes.get(route.boxes[route.boxes.length - 1]);
  const k = last ? `r-${last.k.slice(2)}` : edges[route.edges[0]].k;
  let at = 0;
  for (const i of route.edges) at += send(v, edges[i], k, 1, at);
  return at;
}

/** A packet, B's light built A's way: a cluster of shade, █▓▒░ with a trail of dots behind it, each cell
 * a span the compositor steps along the line's cells, a cell a tick (`step` cells for a story's
 * packet), brightness and density falling off behind the head, in the route's full colour. Shade
 * only, on the line's cells: the words of a box are never under it. At the arrowhead the box it
 * reaches flashes. `delay` ms before it sets out; returns how long it rides, in ms. */
const TRAIL = ["█", "▓", "▒", "░", "•", "·"];
const TRAIL_OPACITY = [1, 0.95, 0.8, 0.65, 0.5, 0.35];
function send(v: View, e: Drawing["edges"][number], k: string, step: number, delay = 0): number {
  const cells = e.cells;
  const n = cells.length;
  if (n < 2 || typeof v.pk.animate !== "function") return 0;
  const [cw, rh] = cellOf(v);
  const ms = TICK_MS / step;
  const at = (i: number): string => `translate(${(cells[i][1] * cw).toFixed(2)}px, ${(cells[i][0] * rh).toFixed(2)}px)`;
  const spans: HTMLSpanElement[] = [];
  const anims: Animation[] = [];
  TRAIL.forEach((ch, t) => {
    const s = document.createElement("span");
    s.className = `ascii-pk ${t ? "hot" : "pk"} ${k}`;
    s.textContent = ch;
    v.pk.append(s);
    spans.push(s);
    // Cell t behind the head at every tick: hidden before it enters the line, gone past its end.
    // Before it sets out (the delay) and after it arrives the animation itself holds the cell hidden
    // (fill both, a hidden keyframe at each end), so its rest is never a matter of style.
    const steps = n + t;
    const frames: Keyframe[] = [{ transform: at(0), opacity: 0, offset: 0 }];
    for (let i = 0; i < steps; i++) {
      const p = i - t;
      frames.push({ transform: at(Math.max(0, Math.min(n - 1, p))), opacity: p < 0 ? 0 : TRAIL_OPACITY[t], offset: i / steps, easing: "steps(1, end)" });
    }
    frames.push({ ...frames[frames.length - 1], offset: 1 }, { transform: at(n - 1), opacity: 0, offset: 1 });
    const a = s.animate(frames, { duration: steps * ms, delay, fill: "both" });
    anims.push(a);
    v.anims.add(a);
    if (!v.onScreen || document.hidden) a.pause();
  });
  const done = (a: Animation): Promise<unknown> => a.finished.then(() => true, () => false);
  // The head's last cell is the arrowhead: the box it points at lights. Each cell goes as it arrives.
  void done(anims[0]).then((ok) => { if (ok && e.to) flash(v, e.to, false); });
  anims.forEach((a, i) => { void done(a).then(() => { v.anims.delete(a); spans[i].remove(); }); });
  return n * ms;
}

/** A box reached or lit: for a second and a half its frame doubles (╔═╗) in its full colour and its
 * inside fills with faint dots, fading out in steps; `strong` (the incident opening) inverts the
 * frame. One pre per box, over its cells, made once; its words are not in it, so they show through
 * untouched. */
const DOUBLE: Record<string, string> = { "┌": "╔", "┐": "╗", "└": "╚", "┘": "╝", "─": "═", "│": "║" };
function flash(v: View, id: string, strong: boolean): void {
  const { g } = v.d;
  const b = g.boxes.get(id);
  if (!b || typeof v.pk.animate !== "function") return;
  let el = v.lit.get(id);
  if (!el) {
    el = document.createElement("pre");
    el.className = "ascii-dg-fx ascii-dg-lit";
    el.setAttribute("aria-hidden", "true");
    const [cw, rh] = cellOf(v);
    el.style.setProperty("left", `${(b.c * cw).toFixed(2)}px`);
    el.style.setProperty("top", `${(b.r * rh).toFixed(2)}px`);
    const frag = document.createDocumentFragment();
    const span = (cls: string, s: string): void => { const x = document.createElement("span"); x.className = cls; x.textContent = s; frag.append(x); };
    const edge = (r: number): string => { let s = ""; for (let c = b.c; c < b.c + b.w; c++) s += DOUBLE[g.get(r, c)] ?? g.get(r, c); return s; };
    span(`on ${b.k}`, `${edge(b.r)}\n`);
    for (let r = b.r + 1; r < b.r + b.h - 1; r++) {
      let fill = "";
      for (let c = b.c + 1; c < b.c + b.w - 1; c++) fill += g.get(r, c) === " " ? "·" : " ";
      span(`on ${b.k}`, DOUBLE[g.get(r, b.c)] ?? g.get(r, b.c));
      span(`fill on ${b.k}`, fill);
      span(`on ${b.k}`, `${DOUBLE[g.get(r, b.c + b.w - 1)] ?? g.get(r, b.c + b.w - 1)}\n`);
    }
    span(`on ${b.k}`, edge(b.r + b.h - 1));
    el.replaceChildren(frag);
    v.pre.parentElement?.append(el);
    v.lit.set(id, el);
  }
  el.classList.toggle("inv", strong);
  for (const a of el.getAnimations()) { a.cancel(); v.anims.delete(a); }
  // Full for a moment, then down in steps: lit, not blinked.
  const a = el.animate([{ opacity: 1 }, { opacity: 1, offset: 0.3 }, { opacity: 0 }], { duration: TICK_MS * 22, easing: "steps(8, end)", fill: "none" });
  v.anims.add(a);
  if (!v.onScreen || document.hidden) a.pause();
  void a.finished.then(() => v.anims.delete(a), () => undefined);
}

const TIP_W = 36;

/** The short words of the box under the pointer (or of the focused node), in a small frame beside it,
 * typed in. Fixed to the screen and never in the flow, so nothing on the page moves. */
function popup(v: View, focus: Element | null, still: boolean): void {
  const { g, nodes } = v.d;
  const focused = [...nodes].find(([, el]) => focus && (el === focus || el.contains(focus)))?.[0] ?? null;
  const id = v.hover ?? focused;
  const el = id ? nodes.get(id) : undefined;
  const text = el?.getAttribute("data-tip");
  const b = id ? g.boxes.get(id) : undefined;
  if (!id || !text || !b) { if (!v.tip.hidden) v.tip.hidden = true; v.tipFor = null; return; }
  if (v.tipFor !== id) { v.tipFor = id; v.tipT = 0; }
  v.tipT++;
  const title = [...(el?.querySelector("text")?.textContent?.trim() ?? id)].slice(0, TIP_W - 6).join("");
  const body = wrap(text, TIP_W - 4);
  let left = still ? Infinity : v.tipT * 14; // characters revealed so far
  const frag = document.createDocumentFragment();
  const span = (cls: string, s: string): void => { const x = document.createElement("span"); x.className = cls; x.textContent = s; frag.append(x); };
  span("ascii-tip__f", "┌─ "); span("ascii-tip__t", title); span("ascii-tip__f", ` ${"─".repeat(Math.max(1, TIP_W - 5 - [...title].length))}┐\n`);
  for (const line of body) {
    const shown = [...line].slice(0, Math.max(0, left)).join("");
    left -= [...line].length;
    span("ascii-tip__f", "│ "); frag.append(shown.padEnd(TIP_W - 4)); span("ascii-tip__f", " │\n");
  }
  span("ascii-tip__f", `└${"─".repeat(TIP_W - 2)}┘`);
  v.tip.replaceChildren(frag);
  v.tip.hidden = false;
  // Beside the box: to its right if there is room, else to its left; with room for neither (a phone)
  // below the box, or above it. Kept on screen, and never under a sticky or fixed header.
  const rect = v.pre.getBoundingClientRect();
  const cw = rect.width / g.w, rh = rect.height / g.rows;
  const tw = v.tip.offsetWidth, th = v.tip.offsetHeight;
  const top = headerBottom() + 8;
  let x = rect.left + (b.c + b.w + 1) * cw, y = rect.top + b.r * rh;
  if (x + tw > innerWidth - 8) x = rect.left + (b.c - 1) * cw - tw;
  if (x < 8) {
    x = rect.left + b.c * cw;
    y = rect.top + (b.r + b.h) * rh + rh;
    if (y + th > innerHeight - 8) y = rect.top + b.r * rh - th - rh;
  }
  x = Math.max(8, Math.min(x, innerWidth - tw - 8));
  y = Math.max(top, Math.min(y, innerHeight - th - 8));
  v.tip.style.setProperty("left", `${Math.round(x)}px`);
  v.tip.style.setProperty("top", `${Math.round(y)}px`);
}

/** Where a header that stays on screen (sticky or fixed) ends, in viewport px; 0 without one. */
function headerBottom(): number {
  const h = document.querySelector("header, .site-header");
  if (!h) return 0;
  const pos = getComputedStyle(h).position;
  return pos === "sticky" || pos === "fixed" ? h.getBoundingClientRect().bottom : 0;
}

function toast(text: string): void {
  const t = document.createElement("p");
  t.className = "ascii-toast";
  t.setAttribute("role", "status");
  t.textContent = text;
  document.body.append(t);
  window.setTimeout(() => t.remove(), 4200);
}

function set(on: boolean, announce = true): void {
  if (on === root.classList.contains("ascii")) return;
  try { localStorage.setItem(KEY, on ? "1" : "0"); } catch { /* not kept: holds for this page view */ }
  if (on) { root.classList.add("ascii"); mount(); } else { unmount(); root.classList.remove("ascii"); }
  if (announce) toast(on ? "ASCII mode on — type “ascii” again to leave" : "ASCII mode off");
}

/** Wire the hidden switch, and mount the mode if the page opened in it. `title` is the banner's text
 * (none: no banner). `cell` says the page is laid out on a character grid of that font size; `grid`
 * names the boxes to frame on it when the mode is on (a page always in the mode lays its grid out
 * itself); `background: false` leaves out the field behind the page; `extras` mounts what the page adds
 * of its own in the mode (the landing page's shell in the hero) and returns what takes it away. */
export function setupAscii(title: string, opts: { cell?: number; grid?: string; background?: boolean; extras?: (still: boolean) => () => void } = {}): void {
  banner = title;
  cellFont = opts.cell ?? null;
  gridBoxes = opts.grid ?? null;
  wantField = opts.background ?? true;
  extras = opts.extras ?? null;
  vw = innerWidth;
  addEventListener("resize", () => { vw = innerWidth; });
  let typed = "";
  addEventListener("keydown", (e) => {
    const t = e.target as HTMLElement | null;
    if (e.ctrlKey || e.metaKey || e.altKey || (t && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName)))) return;
    typed = (typed + e.key.toLowerCase()).slice(-5);
    if (typed === "ascii") { typed = ""; set(!root.classList.contains("ascii")); }
  });
  // On a phone: five quick taps on the page's title, or on the banner that stands in for it in ASCII
  // mode (on the landing page it hides the title), so the way back is where the way in was.
  let taps: number[] = [];
  addEventListener("click", (e) => {
    const t = e.target as Element | null;
    if (!t?.closest?.("main h1, .ascii-banner")) return;
    const now = Date.now();
    taps = [...taps.filter((x) => now - x < 2500), now];
    if (taps.length >= 5) { taps = []; set(!root.classList.contains("ascii")); }
  });
  if (root.classList.contains("ascii")) mount();
}
