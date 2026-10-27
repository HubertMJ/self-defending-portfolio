// The cluster page's boxes on the character grid in ASCII mode (src/tui/cluster.css). Most of this
// page's boxes are drawn by its panels after load and redrawn as runs play out (a panel's content is
// replaced wholesale, its frame with it), so a frame here is kept, not drawn once: every box the
// selector matches gets one as it appears, gets it back when its content was replaced, and loses it
// when it goes. Each box is also kept a whole number of rows tall (--snap, the height of a last
// line of nothing that makes up the last row), so its frame of box-drawing characters is exactly the box and what follows it starts
// on a row; the boxes the grid frames itself (setupAscii's `grid`) are kept on the rows too. Mounted
// with the mode (setupAscii's extras); returns what takes it all away again.

import { ROW_PX, frame } from "../ascii/tui";

interface Box {
  off: () => void;
  ro: ResizeObserver;
  snap: number;
}

/** Frames every element `selector` matches, titled by `titles` where the HTML gives none. */
export function mountFrames(selector: string, titles: Record<string, string> = {}): () => void {
  const boxes = new Map<HTMLElement, Box>();
  const framed = (el: HTMLElement): boolean => [...el.children].some((c) => c.classList.contains("box__frame"));
  const snapOf = (el: HTMLElement, b: Box): void => {
    const natural = el.getBoundingClientRect().height - b.snap;
    // Layout is in 1/64 px, so the remainder is exact: no rounding, or the box ends a hair off the row.
    const snap = Math.max(0, Math.ceil(natural / ROW_PX - 0.001) * ROW_PX - natural);
    if (Math.abs(snap - b.snap) < 0.001) return;
    b.snap = snap;
    el.style.setProperty("--snap", `${b.snap}px`);
  };
  const add = (el: HTMLElement): void => {
    if (!el.dataset.title) for (const [sel, t] of Object.entries(titles)) if (el.matches(sel)) { el.dataset.title = t; break; }
    // A box the grid framed already (setupAscii's `grid`, whose content stays) is only kept on the rows.
    const b: Box = { off: framed(el) ? () => undefined : frame(el), ro: new ResizeObserver(() => snapOf(el, b)), snap: 0 };
    b.ro.observe(el);
    boxes.set(el, b);
  };
  const remove = (el: HTMLElement, b: Box): void => {
    b.ro.disconnect();
    b.off();
    el.style.removeProperty("--snap");
    boxes.delete(el);
  };
  const sync = (): void => {
    for (const [el, b] of boxes) {
      if (!el.isConnected || !el.matches(selector)) remove(el, b);
      else if (!framed(el)) { b.ro.disconnect(); b.off(); boxes.delete(el); add(el); }
    }
    for (const el of document.querySelectorAll<HTMLElement>(selector)) if (!boxes.has(el)) add(el);
  };
  sync();
  // At most once a frame, and not for the frames' own redraws nor the drawings' packets (a few a second).
  let queued = 0;
  const mo = new MutationObserver((records) => {
    if (queued || records.every((r) => (r.target as Element).closest?.(".box__frame, .ascii-dg-wrap"))) return;
    queued = requestAnimationFrame(() => { queued = 0; sync(); });
  });
  mo.observe(document.body, { childList: true, subtree: true });
  return () => {
    mo.disconnect();
    cancelAnimationFrame(queued);
    for (const [el, b] of boxes) remove(el, b);
  };
}
