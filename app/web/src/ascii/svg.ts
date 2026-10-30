// An SVG diagram, read back as ASCII. Every diagram on the site is drawn the same way: nodes are
// <g data-node> holding a <rect> and lines of <text>; edges are orthogonal paths (M/L only); zones are
// rects whose class names a zone, with a zone-title text. So one reader turns any of them into a
// character grid: coordinates scaled so the widest label fits its box, words wrapped into the box's
// rows, lines walked cell by cell and trimmed at the boxes they join.

import { Grid, walk, type Cell, type Step } from "./grid";

/** A line: its cells in order, the box it leaves (`from`) and the one it points at (`to`), and its colour class. */
export interface Edge { el: Element | null; cells: Cell[]; from: string | null; to: string | null; k: string }
export interface Drawing { g: Grid; edges: Edge[]; nodes: Map<string, Element> }

const num = (v: string | null): number => (v ? parseFloat(v) || 0 : 0);
const cls = (el: Element | null): string => el?.getAttribute("class") ?? "";

/** The translate() of an element and its ancestors up to the svg (the only transform the diagrams use). */
function offset(el: Element, svg: Element): [number, number] {
  let x = 0, y = 0;
  for (let e: Element | null = el; e && e !== svg; e = e.parentElement) {
    const m = e.getAttribute("transform")?.match(/translate\(\s*(-?[\d.]+)[\s,]+(-?[\d.]+)/);
    if (m) { x += Number(m[1]); y += Number(m[2]); }
  }
  return [x, y];
}

/** The colour class of a node: its role--x class, the landing page's project colour (em-site,
 * em-project, em-lab, em-work on the node or its box group), or neutral. */
const role = (el: Element): string => {
  const all = `${cls(el)} ${cls(el.querySelector("g"))}`;
  return all.match(/role--([\w-]+)/)?.[1] ?? all.match(/\bem-(site|project|lab|work|path)\b/)?.[1] ?? "neutral";
};

/** Word-wrap one line to `w` characters, breaking at " · " or spaces; a word longer than the line
 * (a repository's name, a path on a phone) breaks after a hyphen or a slash rather than being cut. A
 * " · " that does not fit at a line's end is the break itself: no line starts with it. */
export function wrap(s: string, w: number): string[] {
  const out: string[] = [];
  let line = "";
  for (const word of s.split(/(?<= · )|(?<= )|(?<=-)(?=\S)|(?<=[^\s/]\/)(?=\S)/)) {
    if ([...(line + word).trimEnd()].length > w && line) {
      out.push(line.trimEnd());
      line = "";
      if (word.trim() === "·") continue;
    }
    line += word;
  }
  if (line.trim()) out.push(line.trimEnd());
  return out.map((l) => [...l].slice(0, w).join(""));
}

interface NodeIn { id: string; el: Element; x: number; y: number; w: number; h: number; lines: string[]; k: string; boxed: boolean }

export function fromSvg(svg: SVGSVGElement, maxCols: number): Drawing {
  const vb = (svg.getAttribute("viewBox") ?? "0 0 100 100").split(/[\s,]+/).map(Number);
  const nodes: NodeIn[] = [];
  // A node is any element carrying data-node: a <g>, or a link (<a>) around one.
  for (const el of svg.querySelectorAll("[data-node]")) {
    if (el.parentElement?.closest("[data-node]")) continue;
    const rect = el.querySelector("rect");
    const texts = [...el.querySelectorAll("text")].filter((t) => !t.hasAttribute("data-count"));
    let lines = texts.map((t) => (t.textContent ?? "").trim()).filter(Boolean);
    // A gauge (the incident's monitor): its pips and count as one line of [■][ ].
    const pips = [...el.querySelectorAll("rect[data-on]")];
    if (pips.length) {
      const count = el.querySelector("[data-count]")?.textContent?.trim() ?? "";
      lines = [...lines, `${pips.map((p) => (p.getAttribute("data-on") === "true" ? "[■]" : "[ ]")).join("")} ${count}`.trim()];
    }
    if (rect) {
      const [tx, ty] = offset(rect, svg);
      nodes.push({ id: el.getAttribute("data-node") ?? "", el, x: num(rect.getAttribute("x")) + tx, y: num(rect.getAttribute("y")) + ty,
        w: num(rect.getAttribute("width")), h: num(rect.getAttribute("height")), lines, k: `b-${role(el)}`, boxed: true });
    } else if (texts.length) {
      // A node drawn as words only (the landing page's destinations): placed where its words are.
      const [tx, ty] = offset(texts[0], svg);
      const x = num(texts[0].getAttribute("x")) + tx, y = num(texts[0].getAttribute("y")) + ty;
      const wid = Math.max(...lines.map((l) => [...l].length)) * 7;
      nodes.push({ id: el.getAttribute("data-node") ?? "", el, x: x - (texts[0].getAttribute("text-anchor") === "middle" ? wid / 2 : 0), y: y - 12,
        w: wid, h: lines.length * 16, lines, k: `b-${role(el)}`, boxed: false });
    }
  }
  // Scale: every box wide enough for its title and up to 26 characters of its words with a blank
  // column each side of them, tall enough for them wrapped.
  let sx = 0;
  for (const n of nodes) if (n.boxed) sx = Math.max(sx, (Math.min(26, Math.max(...n.lines.map((l) => [...l].length))) + 5) / n.w, ([...(n.lines[0] ?? "")].length + 5) / n.w);
  if (!sx) sx = 0.12;
  // Across, the boxes keep that scale and the room between them gives way first: the drawing's
  // width is cut into spans that a box covers and spans between boxes, and when the whole would not
  // fit, only the latter shrink, each down to no fewer than GAP columns (a line with a word on it,
  // a blank either side) or what it had. Only when the boxes alone do not fit does everything shrink
  // alike. Two columns of margin are not scaled with the drawing.
  const GAP = 9;
  const x0 = vb[0], x1 = vb[0] + vb[2];
  const spans: [number, number][] = nodes.map((n) => [Math.max(x0, n.x), Math.min(x1, n.x + n.w)] as [number, number]).filter(([a, b]) => b > a).sort((a, b) => a[0] - b[0]);
  const cover: [number, number][] = [];
  for (const [a, b] of spans) { const last = cover[cover.length - 1]; if (last && a <= last[1]) last[1] = Math.max(last[1], b); else cover.push([a, b]); }
  const segs: { a: number; b: number; box: boolean }[] = [];
  let at = x0;
  for (const [a, b] of cover) { if (a > at) segs.push({ a: at, b: a, box: false }); segs.push({ a, b, box: true }); at = b; }
  if (at < x1) segs.push({ a: at, b: x1, box: false });
  let sb = sx, sg = sx;
  const gapCols = (len: number, k: number): number => Math.max(Math.min(GAP, len * sb), len * k);
  const width = (k: number): number => segs.reduce((t, sg2) => t + (sg2.box ? (sg2.b - sg2.a) * sb : gapCols(sg2.b - sg2.a, k)), 0);
  if (width(sg) > maxCols - 2) {
    if (width(0) <= maxCols - 2) { let lo = 0, hi = sg; for (let i = 0; i < 30; i++) { const mid = (lo + hi) / 2; if (width(mid) > maxCols - 2) hi = mid; else lo = mid; } sg = lo; }
    else { sb = sg = sx * (maxCols - 2) / (vb[2] * sx); }
  }
  /** A point's column: through the spans, each at its own scale. */
  const Xf = (x: number): number => {
    let c = 0;
    for (const sg2 of segs) {
      const len = sg2.b - sg2.a, cols = sg2.box ? len * sb : gapCols(len, sg);
      if (x <= sg2.b) return c + (len ? ((x - sg2.a) / len) * cols : 0);
      c += cols;
    }
    return c + (x - x1) * sb;
  };
  const wrapped = new Map<NodeIn, string[]>();
  const titleRows = new Map<NodeIn, number>();
  let sy = 0;
  for (const n of nodes) {
    if (!n.boxed) { wrapped.set(n, n.lines); continue; }
    // The words keep a blank column from each side of their box, never touching its frame, unless a
    // word of theirs is longer than that leaves: a word is never cut.
    const inner = Math.max(4, Math.round(Xf(n.x + n.w)) - Math.round(Xf(n.x)) - 1);
    const longest = Math.max(0, ...n.lines.flatMap((l) => l.split(/\s+/)).map((w) => [...w].length));
    const iw = inner - 2 >= Math.min(longest, inner) ? inner - 2 : inner;
    // The title wraps like the words below it (on a narrow screen a box has fewer columns than its
    // name has letters): the box grows by a row rather than cutting the name.
    const title = wrap(n.lines[0] ?? "", iw);
    const ws = [...title, ...n.lines.slice(1).flatMap((l) => wrap(l, iw))];
    wrapped.set(n, ws);
    titleRows.set(n, Math.max(1, title.length));
    // Down, the scale a box of up to four rows of words needs: one with more grows by its own rows
    // (r1 below), so the tallest box does not stretch every box and every gap of the drawing.
    sy = Math.max(sy, (Math.min(ws.length, 4) + 2.2) / n.h);
  }
  if (!sy) sy = 0.06;
  const X = (x: number): number => Math.round(Xf(x));
  const Y = (y: number): number => Math.round((y - vb[1]) * sy);
  const g = new Grid(Math.ceil(Xf(x1) - 1e-6) + 2);
  g.put(Math.ceil(vb[3] * sy) + 1, 0, " ");

  // Zones, then their titles (lines pass behind a title).
  for (const r of svg.querySelectorAll("rect")) {
    if (r.closest("[data-node]") || !/zone/.test(`${cls(r)} ${cls(r.parentElement)}`)) continue;
    const [tx, ty] = offset(r, svg);
    const x = num(r.getAttribute("x")) + tx, y = num(r.getAttribute("y")) + ty;
    g.frame(Y(y), X(x), X(x + num(r.getAttribute("width"))) - X(x) + 1, Y(y + num(r.getAttribute("height"))) - Y(y) + 1);
  }
  const labels: { s: string; x: number; y: number; a: string }[] = [];
  for (const t of svg.querySelectorAll("text")) {
    if (t.closest("[data-node]")) continue;
    const [tx, ty] = offset(t, svg);
    const x = num(t.getAttribute("x")) + tx, y = num(t.getAttribute("y")) + ty;
    if (/zone/.test(cls(t))) {
      const main = [...t.childNodes].filter((c) => c.nodeType === 3).map((c) => c.textContent).join("").trim();
      const sub = [...t.querySelectorAll("tspan")].map((c) => c.textContent?.trim()).filter(Boolean).join(" ");
      // On the frame's top edge when the frame is just above, as a terminal draws a titled box.
      const r = [Y(y) - 1, Y(y) - 2].find((rr) => /^[┄╭]$/.test(g.get(rr, X(x)))) ?? Y(y);
      // A zone's name in capitals, as a terminal heading; a subtitle drawn as its own text stays as written.
      const isSub = /sub/.test(cls(t));
      // A subtitle of its own wider than the room left to its zone's right edge (or the drawing's)
      // wraps into the rows under it.
      let end = g.w;
      for (let c = X(x) + 1; c < g.w; c++) if (/^[┆╮╯]$/.test(g.get(r, c))) { end = c; break; }
      if (isSub) wrap(main, Math.max(8, end - 2 - X(x))).forEach((l, i) => g.put(r + i, X(x), ` ${l} `, "z-s"));
      else g.put(r, X(x), ` ${main.toUpperCase()} `, "z-t");
      if (sub) g.put(r, X(x) + [...main].length + 3, `${sub} `, "z-s");
    } else {
      const s = (t.textContent ?? "").trim();
      if (s) labels.push({ s, x, y, a: t.getAttribute("text-anchor") ?? "start" });
    }
  }

  // Boxes, with their words centred in their rows.
  const boxes: { n: NodeIn; r0: number; c0: number; r1: number; c1: number }[] = [];
  const map = new Map<string, Element>();
  for (const n of nodes) {
    map.set(n.id, n.el);
    const ws = wrapped.get(n) ?? n.lines;
    if (!n.boxed) {
      ws.forEach((l, i) => g.put(Y(n.y + 12) + i, X(n.x), l, i === 0 ? `${n.k}-t` : `${n.k}-s`));
      continue;
    }
    const r0 = Y(n.y), c0 = X(n.x), c1 = X(n.x + n.w), r1 = Math.max(r0 + ws.length + 1, Y(n.y + n.h));
    g.box(n.id, r0, c0, c1 - c0 + 1, r1 - r0 + 1, n.k, ws, Math.floor((r1 - r0 - 1 - ws.length) / 2), titleRows.get(n) ?? 1);
    boxes.push({ n, r0, c0, r1, c1 });
  }
  const boxAt = (r: number, c: number) => boxes.find((b) => r >= b.r0 && r <= b.r1 && c >= b.c0 && c <= b.c1);

  // Edges: one drawn path per edge (not its glow or draw-in copy), walked and trimmed at the boxes.
  const edges: Edge[] = [];
  const seen = new Set<Element>();
  for (const p of svg.querySelectorAll("path")) {
    const c = cls(p);
    if (p.closest("defs, marker, [data-node]") || !/line|edge/.test(c) || /head|glow|draw|arrow/.test(c)) continue;
    const group = p.closest("[data-edge]");
    if (group) { if (seen.has(group)) continue; seen.add(group); }
    const n = (p.getAttribute("d") ?? "").match(/-?\d*\.?\d+(?:e-?\d+)?/gi)?.map(Number) ?? [];
    const [tx, ty] = offset(p, svg);
    const pts: Cell[] = [];
    for (let i = 0; i + 1 < n.length; i += 2) pts.push([Y(n[i + 1] + ty), X(n[i] + tx)]);
    if (pts.length < 2) continue;
    const cells: Step[] = walk(pts);
    while (cells.length && boxAt(cells[cells.length - 1][0], cells[cells.length - 1][1])) cells.pop();
    while (cells.length && boxAt(cells[0][0], cells[0][1])) cells.shift();
    if (!cells.length) continue;
    const end = cells[cells.length - 1], start = cells[0];
    const to = boxAt(end[0] + end[2], end[1] + end[3])?.n ?? null;
    const from = boxAt(start[0] - start[2], start[1] - start[3])?.n ?? null;
    const k = to ? `r-${to.k.slice(2)}` : "r-neutral";
    edges.push({ el: group ?? p, cells: g.line(cells, k), from: from?.id ?? null, to: to?.id ?? null, k });
  }

  // Edge labels, where they find blank cells next to their spot: a blank cell each side of them
  // where there is one, so a label never runs into a frame or a line.
  for (const l of labels) {
    const len = [...l.s].length;
    const r = Y(l.y) - 1, c = X(l.x) - (l.a === "middle" ? Math.floor(len / 2) : l.a === "end" ? len : 0);
    const spots = [[r, c], [r - 1, c], [r + 1, c], [r, c + 1], [r, c - 1], [r, c + 2], [r, c - 2]];
    const spot = spots.find(([rr, cc]) => g.blank(rr, cc - 1, len + 2)) ?? spots.slice(0, 5).find(([rr, cc]) => g.blank(rr, cc, len));
    if (spot) g.put(spot[0], spot[1], l.s, "lbl");
  }
  return { g, edges, nodes: map };
}
