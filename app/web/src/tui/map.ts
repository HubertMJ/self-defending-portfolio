// The cluster page's hero in ASCII mode (mounted by main.ts with the mode's extras): the cluster as a
// live mini map in characters on the page's cell grid, as the landing page draws its turning shell
// (a small grid rebuilt every frame, 30 a second, text in <pre>s, one a colour). The node k3s01 holds
// the gateway, the sandbox pod with two pods beside it, Falco and Talon; the SIEM is its own VM
// under it. The cluster's own traffic runs from the internet through the gateway to the pods, and
// the sandbox pod's syscalls trickle down to Falco.
//
// Then the page's story, played on the map. Now and then, or when the visitor clicks it, a packet
// comes in from the internet, through the gateway, into the sandbox pod: the pod goes red, a shell
// running in it (attack); its syscalls reach Falco, which flashes (detect); the alert goes to Talon,
// whose answer runs back to the pod, which is terminated, greys out and is gone, and a new one comes
// up green (respond); and each of it is a line typed into the SIEM's box (record). The caption's first
// word is a link to the real thing: the terminal on this page, a sandbox pod of the visitor's own.
//
// Cost: ~1100 cells, each frame well under a millisecond of work and a text node a colour rewritten
// only when it changed. Nothing while off screen, in a hidden tab, paused by the visitor, or under
// reduced motion (one still frame then: the round played out). No canvas, no WebGL, no HTML strings,
// no inline styles but the sizes set through CSSOM. Not shown on a phone. The styles are cluster.css's.

import { gridWidth } from "../ascii/tui";

const FPS = 30;
const CELL_W = 8, ROW_H = 16;

/** The layers, each a <pre> of its own colour (cluster.css): the boxes' dotted insides, the nodes' frames, the lines and the
 * pods' frames, words, the gateway (dim and lit), the pods' names, Falco and Talon (dim and lit),
 * the attack and what it leaves, a pod terminated, the traffic, and the SIEM's lines. */
const LAYERS = ["fill", "far", "wire", "label", "gw", "gwlit", "pod", "falco", "detect", "talon", "respond", "attack", "threat", "dead", "entry", "log", "logdim"] as const;
type Layer = (typeof LAYERS)[number];
const LI = Object.fromEntries(LAYERS.map((l, i) => [l, i + 1])) as Record<Layer, number>;

type Pt = [number, number]; // [column, row]
interface Box { x: number; y: number; w: number; h: number }
type BoxId = "internet" | "k3s01" | "gateway" | "pod" | "shop" | "api" | "falco" | "talon" | "siem";
type PathId = "in" | "toPod" | "toShop" | "toApi" | "sys" | "alert" | "kill" | "log";
interface Layout { W: number; H: number; form: "wide" | "narrow"; boxes: Record<BoxId, Box>; paths: Record<PathId, Pt[]> }

/** The map at 64 columns (beside the words on a wide screen) and at 48 (beside them where there is
 * less room, and under them on a laptop). A path runs from a box's border to the cell before the
 * next box's, corner to corner. */
const LAYOUTS: Layout[] = [
  {
    W: 64, H: 17, form: "wide",
    boxes: {
      internet: { x: 0, y: 1, w: 12, h: 3 }, k3s01: { x: 15, y: 0, w: 49, h: 11 },
      gateway: { x: 18, y: 1, w: 11, h: 3 }, pod: { x: 33, y: 1, w: 15, h: 4 },
      shop: { x: 17, y: 7, w: 7, h: 3 }, api: { x: 25, y: 7, w: 7, h: 3 },
      falco: { x: 33, y: 7, w: 15, h: 3 }, talon: { x: 51, y: 7, w: 11, h: 3 },
      siem: { x: 0, y: 12, w: 64, h: 5 },
    },
    paths: {
      in: [[11, 2], [17, 2]], toPod: [[28, 2], [32, 2]], toShop: [[20, 3], [20, 6]], toApi: [[27, 3], [27, 6]],
      sys: [[40, 4], [40, 6]], alert: [[47, 8], [50, 8]], kill: [[56, 7], [56, 3], [48, 3]], log: [[40, 9], [40, 11]],
    },
  },
  {
    W: 48, H: 17, form: "narrow",
    boxes: {
      internet: { x: 0, y: 1, w: 10, h: 3 }, k3s01: { x: 11, y: 0, w: 37, h: 11 },
      gateway: { x: 13, y: 1, w: 9, h: 3 }, pod: { x: 25, y: 1, w: 13, h: 4 },
      shop: { x: 12, y: 7, w: 6, h: 3 }, api: { x: 19, y: 7, w: 5, h: 3 },
      falco: { x: 25, y: 7, w: 13, h: 3 }, talon: { x: 40, y: 7, w: 7, h: 3 },
      siem: { x: 0, y: 12, w: 48, h: 5 },
    },
    paths: {
      in: [[9, 2], [12, 2]], toPod: [[21, 2], [24, 2]], toShop: [[15, 3], [15, 6]], toApi: [[21, 3], [21, 6]],
      sys: [[31, 4], [31, 6]], alert: [[37, 8], [39, 8]], kill: [[43, 7], [43, 3], [38, 3]], log: [[31, 9], [31, 11]],
    },
  },
];
/** The nodes' titles, and the words in the boxes, by form. */
const WORDS = {
  wide: { k3s01: "k3s01", siem: "siem01 · opensearch", kill: "× terminated", alert: "falco ▸ alert" },
  narrow: { k3s01: "k3s01", siem: "siem01", kill: "× killed", alert: "falco alert" },
};
/** The SIEM's lines, one a source, typed as the phases happen; `{t}` the clock, `{p}` the pod hit, `{q}` the one scheduled for it. */
const LOG = {
  wide: ["{t}  falco  shell in container  pod/target-{p}", "{t}  talon  terminate target-{p} → target-{q} up", "{t}  siem   3 events indexed ✓"],
  narrow: ["{t} falco shell in target-{p}", "{t} talon kill {p} → {q} up", "{t} siem  3 events indexed ✓"],
};
const IDLE_LOG = { wide: "{t}  siem   listening: falco, talon", narrow: "{t} siem  listening" };
/** Where each line's source word starts, and its colour. */
const SOURCE: Layer[] = ["detect", "respond", "respond"];
const TYPE_CPS = 60;

/** The caption: the phases' words, the first a link to the terminal; after a round, that link alone. */
const CAPTION = ["attack", "detect", "respond", "record"];
const REAL = "try it →";

/** The pace: the attack's packet, the answer's, the syscalls', and the cluster's own traffic, in
 * cells a second; the packet waits this long (in cells) in the gateway. */
const FLY_CPS = 20, SYS_CPS = 8, TRAFFIC_CPS = 13, DWELL = 3;
/** After a round: the words held and the link saying where the real one is. */
const REST = 8;

interface Round { at: number; pod: string; next: string; clock: number; T: Timing }
interface Timing { hit: number; sys: number; det: number; resp: number; talon: number; kill: number; gone: number; back: number; up: number; rec: number; lines: number[]; end: number }
/** A packet of the cluster's own: its cells, when it set out, its pace and colour. */
interface Packet { cells: number[]; at: number; cps: number; layer: number; head: string }

export function mountMap(host: HTMLElement, still: boolean): () => void {
  const el = document.createElement("div");
  el.className = "ascii-map";
  const scene = document.createElement("div");
  scene.className = "ascii-map__scene";
  scene.setAttribute("aria-hidden", "true");
  const pres = LAYERS.map((l) => {
    const p = document.createElement("pre");
    p.className = `ascii-map__l ascii-map__${l}`;
    p.append(document.createTextNode(""));
    scene.append(p);
    return p;
  });
  // The caption: the phases, the first a link to the terminal on this page; the pause control at its end.
  const cap = document.createElement("p");
  cap.className = "ascii-map__cap";
  const link = document.createElement("a");
  link.className = "ascii-map__cap-0";
  link.href = "#attack";
  const capSpans: HTMLElement[] = [link, ...[1, 2, 3].map((i) => { const s = document.createElement("span"); s.className = `ascii-map__cap-${i}`; return s; })];
  CAPTION.forEach((w, i) => {
    capSpans[i].textContent = w;
    if (i) { const g = document.createElement("span"); g.className = "ascii-map__gap"; g.textContent = " ▸ "; cap.append(g); }
    cap.append(capSpans[i]);
  });
  const pause = document.createElement("button");
  pause.type = "button";
  pause.className = "ascii-map__pause";
  cap.append(pause);
  el.append(scene, cap);
  host.append(el);

  // ---------- size: beside the words where the screen is wide, under them where it is not ----------
  let L = LAYOUTS[0], W = 0, H = 0, side = false;
  let ch: string[] = [], ly = new Uint8Array(0), baseCh: string[] = [], baseLy = new Uint8Array(0);
  const route = {} as Record<PathId, number[]>; // each path's cells after its start, by index
  const shown: string[] = LAYERS.map(() => "");
  function size(): void {
    const cs = getComputedStyle(document.documentElement);
    const total = Math.floor(gridWidth() / CELL_W);
    const left = parseInt(cs.getPropertyValue("--left")) || 0, cols = parseInt(cs.getPropertyValue("--cols")) || 40;
    // Beside the hero's words (74 columns with their gap) when at least 48 columns are left to the
    // viewport's edge, eight of them kept clear: the wide map where 64 are, the narrow one otherwise.
    // Under the words on a laptop, narrow; on a phone not at all (the words are the page there).
    const room = total - left - 74 - 8;
    side = room >= 48;
    L = LAYOUTS[side && room >= 64 ? 0 : 1];
    W = L.W; H = L.H;
    el.classList.toggle("ascii-map--side", side);
    host.classList.toggle("ascii-map-side", side);
    el.hidden = !side && cols < 60;
    el.style.setProperty("--map-w", `${W * CELL_W}px`);
    el.style.setProperty("--map-h", `${H * ROW_H}px`);
    host.style.setProperty("--map-rows", side ? String(H + 1) : "0");
    round = null;
    packets.length = 0;
    build();
    shown.fill("\0");
  }

  // ---------- the map at rest ----------
  const at = (c: number, r: number): number => r * W + c;
  const put = (c: number, r: number, g: string, l: number): void => { if (c >= 0 && c < W && r >= 0 && r < H) { const i = at(c, r); ch[i] = g; ly[i] = l; } };
  const tint = (i: number, l: number): void => { if (ch[i] !== " ") ly[i] = l; };
  /** A box's frame (dashed: a node's), its title in the top line. */
  function frameBox(b: Box, l: number, title = "", dashed = false): void {
    const [hz, vt] = dashed ? ["╌", "╎"] : ["─", "│"];
    for (let c = b.x; c < b.x + b.w; c++) { put(c, b.y, hz, l); put(c, b.y + b.h - 1, hz, l); }
    for (let r = b.y; r < b.y + b.h; r++) { put(b.x, r, vt, l); put(b.x + b.w - 1, r, vt, l); }
    put(b.x, b.y, "┌", l); put(b.x + b.w - 1, b.y, "┐", l); put(b.x, b.y + b.h - 1, "└", l); put(b.x + b.w - 1, b.y + b.h - 1, "┘", l);
    if (title) [...` ${title} `].forEach((g, k) => put(b.x + 1 + k, b.y, g, g === " " ? l : LI.label));
  }
  /** Writes `s` centred in a box's inside row `row`, the rest of the row (and the spaces between its
   * words) dotted, as the architecture drawing's boxes are. */
  function say(b: Box, row: number, s: string, l: number): void {
    const r = b.y + 1 + row, inner = b.w - 2, cs = [...s];
    for (let c = b.x + 1; c < b.x + b.w - 1; c++) put(c, r, "·", LI.fill);
    const from = b.x + 1 + Math.floor((inner - cs.length) / 2);
    cs.forEach((g, k) => { if (g !== " ") put(from + k, r, g, l); });
  }
  /** A box's dotted inside lit in the colour `l`. */
  const glow = (b: Box, l: number): void => { for (let r = b.y + 1; r < b.y + b.h - 1; r++) for (let c = b.x + 1; c < b.x + b.w - 1; c++) { const i = at(c, r); if (ly[i] === LI.fill) ly[i] = l; } };
  const erase = (b: Box): void => { for (let r = b.y; r < b.y + b.h; r++) for (let c = b.x; c < b.x + b.w; c++) put(c, r, " ", 0); };
  const frameOf = (b: Box): number[] => { const out: number[] = []; for (let r = b.y; r < b.y + b.h; r++) for (let c = b.x; c < b.x + b.w; c++) if (r === b.y || r === b.y + b.h - 1 || c === b.x || c === b.x + b.w - 1) out.push(at(c, r)); return out; };
  /** A path's cells with their glyphs: a tee where it leaves its box, its runs and corners, the arrow. */
  function pathCells(pts: Pt[], dashed: boolean): [number, string][] {
    const out: [number, string][] = [];
    const dir = (a: Pt, b: Pt): string => (b[0] > a[0] ? "R" : b[0] < a[0] ? "L" : b[1] > a[1] ? "D" : "U");
    const first = dir(pts[0], pts[1]);
    out.push([at(pts[0][0], pts[0][1]), { R: "├", L: "┤", D: "┬", U: "┴" }[first]!]);
    for (let s = 0; s < pts.length - 1; s++) {
      const [a, b] = [pts[s], pts[s + 1]], d = dir(a, b);
      const n = Math.abs(b[0] - a[0]) + Math.abs(b[1] - a[1]);
      for (let k = 1; k <= n; k++) {
        const c = a[0] + Math.sign(b[0] - a[0]) * k, r = a[1] + Math.sign(b[1] - a[1]) * k;
        let g = d === "R" || d === "L" ? (dashed ? "┄" : "─") : dashed ? "┆" : "│";
        if (k === n && s < pts.length - 2) {
          // A corner: the side it came in by and the side it leaves by.
          const e = dir(b, pts[s + 2]);
          const sides = new Set([{ R: "L", L: "R", D: "U", U: "D" }[d]!, e]);
          g = sides.has("D") ? (sides.has("L") ? "┐" : "┌") : sides.has("L") ? "┘" : "└";
        }
        if (k === n && s === pts.length - 2) g = { R: "▶", L: "◀", D: "▼", U: "▲" }[d]!;
        out.push([at(c, r), g]);
      }
    }
    return out;
  }
  const B = (id: BoxId): Box => L.boxes[id];
  let podId = hex4();
  /** The map at rest, with the pod `id` in the sandbox. */
  function rest(id: string): void {
    ch = new Array(W * H).fill(" ");
    ly = new Uint8Array(W * H);
    const words = WORDS[L.form];
    frameBox(B("k3s01"), LI.far, words.k3s01, true);
    frameBox(B("siem"), LI.far, words.siem, true);
    frameBox(B("internet"), LI.wire); say(B("internet"), 0, "internet", LI.label);
    frameBox(B("gateway"), LI.gw); say(B("gateway"), 0, "gateway", LI.gwlit);
    frameBox(B("pod"), LI.wire); say(B("pod"), 0, "sandbox pod", LI.pod); say(B("pod"), 1, `target-${id}`, LI.label);
    frameBox(B("shop"), LI.wire); say(B("shop"), 0, "shop", LI.pod);
    frameBox(B("api"), LI.wire); say(B("api"), 0, "api", LI.pod);
    frameBox(B("falco"), LI.falco); say(B("falco"), 0, "falco", LI.detect);
    frameBox(B("talon"), LI.talon); say(B("talon"), 0, "talon", LI.respond);
    const colour: Record<PathId, number> = { in: LI.wire, toPod: LI.wire, toShop: LI.wire, toApi: LI.wire, sys: LI.far, alert: LI.falco, kill: LI.talon, log: LI.far };
    for (const id of Object.keys(L.paths) as PathId[]) {
      const cells = pathCells(L.paths[id], id === "sys");
      for (const [i, g] of cells) { ch[i] = g; ly[i] = colour[id]; }
      route[id] = cells.slice(1).map(([i]) => i);
    }
  }
  function build(): void {
    rest(podId);
    baseCh = ch.slice();
    baseLy = ly.slice();
  }

  // ---------- the state ----------
  let t0 = performance.now(), last = -1, raf = 0, on = !still, seen = false, held = false, heldAt = 0, over = false;
  let round: Round | null = null, pending = false, nextRound = 2.5, real = 0, phaseShown = -2;
  // The SIEM's lines as the last round left them (or the idle one), and whether they are dimmed.
  let logLines: string[] = [], logDim = false;
  const packets: Packet[] = [];
  let nextTraffic = 0.3, nextSys = 1, nextLog = 2.4;

  /** A round's moments, in seconds from its start, from the paths' lengths on this map. */
  function timing(): Timing {
    const hit = (route.in.length + DWELL + route.toPod.length) / FLY_CPS;
    const sys = hit + 0.35, det = sys + route.sys.length / SYS_CPS;
    const logFly = route.log.length / FLY_CPS;
    const resp = det + 1.3, talon = resp + route.alert.length / FLY_CPS, kill = talon + route.kill.length / FLY_CPS;
    const gone = kill + 1.0, back = gone + 0.35, up = back + 0.45, rec = up + 0.25;
    const lines = [det + 0.3 + logFly, kill + 0.2 + logFly, rec + logFly];
    const end = lines[2] + LOG[L.form][2].length / TYPE_CPS + 1.2;
    return { hit, sys, det, resp, talon, kill, gone, back, up, rec, lines, end };
  }
  function start(now: number): void {
    round = { at: now, pod: podId, next: hex4(), clock: Date.now(), T: timing() };
    nextRound = now + round.T.end + REST + 2 + Math.random() * 4;
    real = 0;
  }
  const lineOf = (j: number, r: Round): string => LOG[L.form][j].replace("{t}", clock(new Date(r.clock + r.T.lines[j] * 1000))).replace(/\{p\}/g, r.pod).replace("{q}", r.next);

  // ---------- one frame ----------
  function draw(t: number, summary = false): void {
    const sec = (t - t0) / 1000;
    ch = baseCh.slice();
    ly = baseLy.slice();
    const rt = round ? sec - round.at : -1;
    const T = round?.T;
    const words = WORDS[L.form];

    // The cluster's own traffic: from the internet through the gateway to the shop and the api; the
    // sandbox pod's syscalls down to Falco; now and then a heartbeat to the SIEM. None in from the
    // internet while the attack's way is marked, so the two never meet.
    if (!still) {
      const flying = round !== null && rt < T!.gone;
      if (sec >= nextTraffic) {
        nextTraffic = sec + 0.7 + Math.random() * 0.9;
        if (!flying) packets.push({ cells: [...route.in, ...Array(DWELL).fill(-1), ...(Math.random() < 0.5 ? route.toShop : route.toApi)], at: sec, cps: TRAFFIC_CPS, layer: LI.entry, head: "•" });
      }
      if (sec >= nextSys) { nextSys = sec + 1.2 + Math.random() * 1.4; packets.push({ cells: route.sys, at: sec, cps: SYS_CPS / 2, layer: LI.falco, head: "·" }); }
      if (sec >= nextLog) { nextLog = sec + 2.5 + Math.random() * 2; packets.push({ cells: route.log, at: sec, cps: SYS_CPS / 2, layer: LI.wire, head: "·" }); }
      for (let k = packets.length - 1; k >= 0; k--) {
        const p = packets[k];
        const n = Math.floor((sec - p.at) * p.cps);
        if (n >= p.cells.length + 2) { packets.splice(k, 1); continue; }
        // The head, and the line lit behind it for two cells.
        for (let tail = 2; tail >= 0; tail--) {
          const i = p.cells[n - tail];
          if (i === undefined || i < 0) continue;
          if (tail === 0) { ch[i] = p.head; ly[i] = p.layer; } else tint(i, p.layer);
        }
        // Through the gateway: its frame lit while the packet is in it.
        if (p.cells[n] === -1) { for (const i of frameOf(B("gateway"))) ly[i] = LI.gwlit; glow(B("gateway"), LI.gw); }
      }
    }

    if (round && T) {
      const pod = B("pod");
      // Attack: the internet box an attacker, the packet in through the gateway to the pod; the way it
      // came stays dark red until the pod is gone.
      if (rt < T.kill || summary) { say(B("internet"), 0, "attacker", LI.attack); for (const i of frameOf(B("internet"))) ly[i] = rt < T.hit ? LI.attack : LI.threat; glow(B("internet"), LI.threat); }
      const way = [...route.in, ...Array(DWELL).fill(-1), ...route.toPod];
      const s = rt * FLY_CPS;
      if (rt < T.gone || summary) way.forEach((i, k) => { if (i >= 0 && (k < s - 1 || summary)) tint(i, LI.threat); });
      if (rt < T.hit && !summary) {
        const k = Math.floor(s);
        for (let tail = 2; tail >= 0; tail--) { const i = way[k - tail]; if (i !== undefined && i >= 0) { ch[i] = tail ? "∙" : "●"; ly[i] = LI.attack; } }
        if (way[k] === -1) { for (const i of frameOf(B("gateway"))) ly[i] = LI.gwlit; glow(B("gateway"), LI.threat); }
      }
      // The pod: red with a shell running in it, then terminated, grey, gone, and a new one up green.
      if (summary || rt >= T.up) {
        const fresh = summary || rt < T.up + 1.5;
        say(pod, 1, `target-${round.next}`, fresh ? LI.respond : LI.label);
        if (fresh) { for (const i of frameOf(pod)) ly[i] = LI.respond; glow(pod, LI.talon); }
      } else if (rt >= T.back) {
        erase(pod);
        const rows = Math.min(pod.h, 1 + Math.floor(((rt - T.back) / (T.up - T.back)) * pod.h));
        const keep = ch.slice(), kept = ly.slice();
        frameBox(pod, LI.respond); say(pod, 0, "sandbox pod", LI.respond); say(pod, 1, `target-${round.next}`, LI.respond);
        for (let r = pod.y + rows; r < pod.y + pod.h; r++) for (let c = pod.x; c < pod.x + pod.w; c++) { const i = at(c, r); ch[i] = keep[i]; ly[i] = kept[i]; }
      } else if (rt >= T.gone) erase(pod);
      else if (rt >= T.kill + 0.5) {
        for (const i of frameOf(pod)) ly[i] = LI.dead;
        say(pod, 0, words.kill, LI.dead); say(pod, 1, `target-${round.pod}`, LI.dead); glow(pod, LI.dead);
      } else if (rt >= T.kill) {
        for (const i of frameOf(pod)) ly[i] = LI.attack;
        say(pod, 0, words.kill, LI.attack); say(pod, 1, `target-${round.pod}`, LI.threat); glow(pod, LI.threat);
      } else if (rt >= T.hit) {
        for (const i of frameOf(pod)) ly[i] = LI.attack;
        say(pod, 0, "sandbox pod", LI.attack); say(pod, 1, `target-${round.pod}`, LI.threat);
        // The shell at work: the pod's dots dark red, a flicker of denser characters among them, ten times a second.
        let seed = Math.floor(rt * 10) * 7919 + 1;
        for (let r = pod.y + 1; r < pod.y + pod.h - 1; r++) for (let c = pod.x + 1; c < pod.x + pod.w - 1; c++) {
          seed = (seed * 1103515245 + 12345) & 0x7fffffff;
          const i = at(c, r);
          if (ly[i] === LI.fill) { ly[i] = LI.threat; if (!still && seed % 4 === 0) ch[i] = ":+*"[seed % 3]; }
        }
      }
      // Detect: the pod's syscalls reach Falco, which flashes and says so until the answer is in.
      if (rt >= T.sys && rt < T.det && !summary) { const i = route.sys[Math.min(route.sys.length - 1, Math.floor((rt - T.sys) * SYS_CPS))]; ch[i] = "●"; ly[i] = LI.detect; }
      if ((rt >= T.det && rt < T.rec) || summary) {
        const blink = !summary && rt < T.det + 0.6 && Math.floor((rt - T.det) * 8) % 2 === 1;
        for (const i of frameOf(B("falco"))) ly[i] = blink ? LI.falco : LI.detect;
        say(B("falco"), 0, words.alert, LI.detect);
        glow(B("falco"), blink ? LI.fill : LI.falco);
      }
      // Respond: the alert to Talon, and Talon's answer back to the pod.
      if ((rt >= T.resp && rt < T.up + 1.5) || summary) {
        const k = Math.floor((rt - T.resp) * FLY_CPS);
        route.alert.forEach((i, j) => { if (j < k || summary) tint(i, LI.detect); });
        if (k < route.alert.length && !summary) { const i = route.alert[k]; ch[i] = "●"; ly[i] = LI.detect; }
      }
      if ((rt >= T.talon && rt < T.up + 1.5) || summary) {
        for (const i of frameOf(B("talon"))) ly[i] = LI.respond;
        glow(B("talon"), LI.talon);
        const k = Math.floor((rt - T.talon) * FLY_CPS);
        route.kill.forEach((i, j) => { if (j < k || summary) tint(i, LI.respond); });
        if (k < route.kill.length && !summary) { const i = route.kill[k]; ch[i] = "●"; ly[i] = LI.respond; }
      }
      // Record: each line goes down to the SIEM and is typed there; the box lit as the last comes in.
      T.lines.forEach((lt, j) => {
        const from = lt - route.log.length / FLY_CPS;
        if (rt >= from && rt < lt && !summary) { const i = route.log[Math.floor((rt - from) * FLY_CPS)]; ch[i] = "●"; ly[i] = LI[SOURCE[j]]; }
      });
      if (!summary && rt >= T.lines[2] && rt < T.lines[2] + 0.5) for (const i of frameOf(B("siem"))) ly[i] = LI.respond;
      if (rt >= T.lines[0] || summary) {
        logLines = T.lines.map((lt, j) => (summary ? lineOf(j, round!) : rt >= lt ? lineOf(j, round!).slice(0, Math.floor((rt - lt) * TYPE_CPS)) : ""));
        logDim = false;
      }
      if (rt >= T.end && !summary) {
        podId = round.next;
        build();
        round = null;
        real = sec + REST;
        if (pending) { pending = false; start(sec); }
      }
    }
    // The SIEM's lines in its box, the source of each in its colour.
    const siem = B("siem");
    logLines.forEach((line, j) => {
      const r = siem.y + 1 + j;
      [...line].slice(0, siem.w - 4).forEach((g, k) => put(siem.x + 2 + k, r, g, g === " " ? 0 : logDim ? LI.logdim : LI.log));
      if (!logDim) { const m = /^\S+\s+(\S+)/.exec(line); if (m) for (let k = m[0].length - m[1].length; k < m[0].length; k++) ly[at(siem.x + 2 + k, r)] = LI[SOURCE[j]]; }
    });
    if (real && sec >= real) { real = 0; logDim = true; }

    // The caption: the phase's word lit; after a round the link says where the real one is, for a while.
    const ph = summary ? 3 : !round ? -1 : rt < T!.det ? 0 : rt < T!.resp ? 1 : rt < T!.rec ? 2 : 3;
    if (ph !== phaseShown) { phaseShown = ph; capSpans.forEach((s, i) => s.classList.toggle("on", i === ph)); }
    const say0 = !round && real ? REAL : CAPTION[0];
    if (link.textContent !== say0) { link.textContent = say0; cap.classList.toggle("ascii-map__cap--real", say0 === REAL); }

    // Text out, a node a layer, rewritten only when it changed.
    for (let l = 0; l < LAYERS.length; l++) {
      let out = "";
      for (let r = 0; r < H; r++) {
        let row = "", end = 0;
        for (let c = 0; c < W; c++) { const i = r * W + c; if (ly[i] === l + 1) { row += ch[i]; end = row.length; } else row += " "; }
        out += row.slice(0, end) + "\n";
      }
      if (out !== shown[l]) { shown[l] = out; (pres[l].firstChild as Text).data = out; }
    }
    // The next round of its own, unless the pointer is on the map.
    if (!round && !still && !summary && sec >= nextRound && !over) start(sec);
  }

  // ---------- the loop: 30 frames a second while on screen and in view; one frame when still ----------
  function tick(t: number): void {
    raf = 0;
    if (!on || !seen || held || document.hidden) return;
    if (t - last >= 1000 / FPS - 1) {
      last = t;
      performance.mark("map:start");
      draw(t);
      performance.measure("map", "map:start");
      performance.clearMarks("map:start");
    }
    raf = requestAnimationFrame(tick);
  }
  const run = (): void => { if (!raf && on && seen && !held && !document.hidden) raf = requestAnimationFrame(tick); };
  // Not drawn until the observer has found it on screen (never, hidden on a phone).
  const io = new IntersectionObserver((es) => { seen = es.some((e) => e.isIntersecting); if (seen) run(); });
  io.observe(el);
  const onVisible = (): void => { if (!document.hidden) run(); };
  document.addEventListener("visibilitychange", onVisible);
  // The pause control: the visitor's own, over and above reduced motion. Time stands still with it,
  // and so does the field behind the page (tui.css, html.ascii-held).
  const setHeld = (h: boolean): void => {
    if (h === held) return;
    held = h;
    pause.textContent = h ? "▶" : "‖";
    pause.setAttribute("aria-label", h ? "Play the animation" : "Pause the animation");
    pause.setAttribute("aria-pressed", h ? "true" : "false");
    document.documentElement.classList.toggle("ascii-held", h);
    if (h) heldAt = performance.now();
    else { t0 += performance.now() - heldAt; run(); }
  };
  pause.setAttribute("aria-label", "Pause the animation");
  pause.setAttribute("aria-pressed", "false");
  pause.textContent = "‖";
  pause.addEventListener("click", () => setHeld(!held));
  if (still) pause.hidden = true;
  // A click on the map plays a round: now, or the moment the one under way is over.
  const onClick = (): void => {
    if (still) return;
    setHeld(false);
    if (round) pending = true; else start((performance.now() - t0) / 1000);
  };
  scene.addEventListener("pointerenter", () => { over = true; });
  scene.addEventListener("pointerleave", () => { over = false; });
  scene.addEventListener("click", onClick);
  /** The one still frame: the round played out, every step of it on the map, the words that say so. */
  const stillFrame = (): void => {
    el.classList.add("ascii-map--still");
    const now = performance.now();
    start((now - t0) / 1000);
    draw(now, true);
  };
  let width = innerWidth;
  const onResize = (): void => { if (innerWidth === width) return; width = innerWidth; size(); if (still) stillFrame(); };
  addEventListener("resize", onResize);
  size();
  logLines = [IDLE_LOG[L.form].replace("{t}", clock(new Date()))];
  logDim = true;
  if (still) stillFrame(); else run();

  return () => {
    on = false;
    if (raf) cancelAnimationFrame(raf);
    io.disconnect();
    document.removeEventListener("visibilitychange", onVisible);
    removeEventListener("resize", onResize);
    document.documentElement.classList.remove("ascii-held");
    el.remove();
    host.classList.remove("ascii-map-side");
    host.style.removeProperty("--map-rows");
  };
}

function hex4(): string { return Math.floor(Math.random() * 0xffff).toString(16).padStart(4, "0"); }
function clock(d: Date): string { return [d.getHours(), d.getMinutes(), d.getSeconds()].map((x) => String(x).padStart(2, "0")).join(":"); }
