// The cluster page's boxes on the character grid in ASCII mode (src/tui/cluster.css). Most of this
// page's boxes are drawn by its panels after load and redrawn as runs play out, so a frame here is
// kept, not drawn once: every box the selector matches gets one as it appears and loses it when it
// goes (a box's frame keeps itself through its content being replaced, and its box on whole rows:
// src/ascii/tui.ts). Mounted with the mode (setupAscii's extras); returns what takes it all away again.

import { frame } from "../ascii/tui";

/** Frames every element `selector` matches, titled by `titles` where the HTML gives none. */
export function mountFrames(selector: string, titles: Record<string, string> = {}): () => void {
  const boxes = new Map<HTMLElement, () => void>();
  const framed = (el: HTMLElement): boolean => [...el.children].some((c) => c.classList.contains("box__frame"));
  const add = (el: HTMLElement): void => {
    if (!el.dataset.title) for (const [sel, t] of Object.entries(titles)) if (el.matches(sel)) { el.dataset.title = t; break; }
    // A box the grid framed already (setupAscii's `grid`) is left to it.
    boxes.set(el, framed(el) ? () => undefined : frame(el));
  };
  const sync = (): void => {
    for (const [el, off] of boxes) if (!el.isConnected || !el.matches(selector)) { off(); boxes.delete(el); }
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
    for (const off of boxes.values()) off();
    boxes.clear();
  };
}
