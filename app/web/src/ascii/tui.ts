// A page laid out on one exact character grid (the landing page in ASCII mode, src/terminal; the
// mock-up, src/mock): one mono font at the size whose advance is 8 px, 16 px lines, every width in ch
// and every height in rows, so everything lands on a cell. Here: the page's columns and where they
// start, measured from the real cell, and the frames of box-drawing characters round the boxes, each
// drawn to its box's measured size. No canvas, no animation: a frame is text.

/** LabMono's advance is 1233/2048 em: 8 px at this font size (the stylesheets' --cell). */
export const CELL = 13.2879;
/** The cell's width and the row's height, in px, as the stylesheets lay them out. */
export const CELL_PX = 8, ROW_PX = 16;
/** The column on a desktop, in cells: the header, the words, the hero and every figure share its
 * edges; the measure, the words' width, inside it at its left edge; the figure, the vLLM mock-up's
 * app alone, wider and centred on the same axis. */
export const COLUMN = 120, MEASURE = 96, FIGURE = 180;

let cell = CELL_PX, width = 0;

/** The page's columns and where they start, for the stylesheet: the column (120, or what a narrow
 * screen holds less two of gutter each side) and the whole-cell offset that centres it; the measure
 * (96 at most) at the column's left edge; the figure (the app's) likewise, wider, centred on the same
 * axis. From the document's width and the design's 8 px
 * cell before first paint (the render-blocking script calls this when the page opens in the mode);
 * measured again once the font is in, in case a phone scaled the text (iOS, kept from it by
 * text-size-adjust); then only when the width changes (a phone's address bar changes the height
 * alone as the page scrolls). */
/** The width the grid is laid out for: the document's, but never wider than the device's screen in
 * its current orientation. iOS Safari widens the layout viewport to fit content that overflows at
 * first layout, and a grid measured from that wider viewport keeps it wide (two columns of cards and
 * small text on a phone); the screen's own width breaks that loop. A desktop's screen is never
 * narrower than its window, so there the document's width stands. */
export function gridWidth(): number {
  const doc = document.documentElement.clientWidth;
  const sw = typeof screen === "undefined" ? 0 : matchMedia("(orientation: landscape)").matches ? Math.max(screen.width, screen.height) : Math.min(screen.width, screen.height);
  return sw > 0 ? Math.min(doc, sw) : doc;
}

export function columns(): void {
  width = gridWidth();
  const total = Math.floor(width / cell);
  const col = Math.max(20, Math.min(COLUMN, total - 4)), fig = Math.max(20, Math.min(FIGURE, total - 4));
  const st = document.documentElement.style;
  st.setProperty("--col", String(col));
  st.setProperty("--cols", String(Math.min(MEASURE, col)));
  st.setProperty("--left", String(Math.max(0, Math.floor((total - col) / 2))));
  st.setProperty("--fig", String(fig));
  st.setProperty("--fig-left", String(Math.max(0, Math.floor((total - fig) / 2))));
}

/** The real advance of the page's font, measured on a hundred characters; the columns are laid out
 * again if it is not the cell assumed. */
export function measure(): void {
  const s = document.createElement("span");
  s.textContent = "0".repeat(100);
  s.style.setProperty("position", "absolute");
  s.style.setProperty("visibility", "hidden");
  s.style.setProperty("white-space", "nowrap"); // the page wraps anywhere; the ruler must not
  document.body.append(s);
  const cw = s.getBoundingClientRect().width / 100;
  s.remove();
  if (cw > 4 && Math.abs(cw - cell) > 0.05) { cell = cw; columns(); }
}

/** When the grid's font is in (fetched now if the page did not use it before): then the cell can be
 * measured. */
export const fontReady = (): Promise<unknown> =>
  typeof document.fonts?.load === "function" ? Promise.all([document.fonts.load(`${CELL}px LabMono`), document.fonts.load(`700 ${CELL}px LabMono`)]).catch(() => undefined) : Promise.resolve();

/** A frame of box-drawing characters round `el` (marked .tui-box for the stylesheet), its title
 * (data-title) on the top edge, redrawn when its size changes. Returns what takes it away again. */
export function frame(el: HTMLElement): () => void {
  const pre = document.createElement("pre");
  pre.className = "box__frame";
  pre.setAttribute("aria-hidden", "true");
  el.classList.add("tui-box");
  el.prepend(pre);
  // The box made up to whole rows (--snap, a last line of nothing in the stylesheet): words set on
  // lines that are not the grid's (the hybrid's 24 px) would end it between rows, and its frame a
  // half row off its edge.
  let snap = 0;
  const draw = (): void => {
    const natural = el.getBoundingClientRect().height - snap;
    const next = Math.max(0, Math.ceil(natural / ROW_PX - 0.001) * ROW_PX - natural);
    if (Math.abs(next - snap) > 0.01) { snap = next; el.style.setProperty("--snap", `${snap}px`); }
    const cols = Math.round(el.offsetWidth / CELL_PX), rows = Math.round(el.offsetHeight / ROW_PX);
    if (cols < 4 || rows < 2) { pre.replaceChildren(); return; }
    const frag = document.createDocumentFragment();
    const title = el.dataset.title ? ` ${el.dataset.title.toUpperCase()} ` : "";
    const tl = [...title].length;
    if (title && tl + 4 <= cols) {
      frag.append("┌─");
      const t = document.createElement("span"); t.className = "t"; t.textContent = title; frag.append(t);
      frag.append(`${"─".repeat(cols - 3 - tl)}┐\n`);
    } else frag.append(`┌${"─".repeat(cols - 2)}┐\n`);
    frag.append(`${`│${" ".repeat(cols - 2)}│\n`.repeat(rows - 2)}└${"─".repeat(cols - 2)}┘`);
    pre.replaceChildren(frag);
  };
  draw();
  const ro = new ResizeObserver(draw);
  ro.observe(el);
  // A box whose content is replaced wholesale (a panel redrawn, a copy picked) loses its frame with
  // it: put back at once, in the same task, before anything is painted without it (a frame that comes
  // back a frame later blinks).
  const mo = new MutationObserver(() => { if (pre.parentElement !== el) { el.prepend(pre); draw(); } });
  mo.observe(el, { childList: true });
  return () => { mo.disconnect(); ro.disconnect(); pre.remove(); el.classList.remove("tui-box"); el.style.removeProperty("--snap"); };
}

/** The grid for a page that turns the mode on and off: the columns now and on a change of width, the
 * cell measured once the font is in, and a frame round every element `boxes` matches. Returns what
 * takes it all away. */
export function mountGrid(boxes: string): () => void {
  columns();
  let gone = false;
  void fontReady().then(() => { if (!gone) requestAnimationFrame(() => { if (!gone) measure(); }); });
  const onResize = (): void => { if (gridWidth() !== width) columns(); };
  addEventListener("resize", onResize);
  const frames = [...document.querySelectorAll<HTMLElement>(boxes)].map(frame);
  return () => {
    gone = true;
    removeEventListener("resize", onResize);
    frames.forEach((off) => off());
    for (const p of ["--col", "--cols", "--left", "--fig", "--fig-left"]) document.documentElement.style.removeProperty(p);
  };
}
