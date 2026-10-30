import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, expect, test } from "vitest";

// src/ascii (the mode, the grid, the drawings, the shared stylesheets, the font) is one module copied
// into every repository that serves a page of the site, as src/node-panel is. This file is identical in
// each of them too: it pins the copy's fingerprint, and where another repository's checkout on the
// module sits beside this one it compares the two byte for byte. A checkout still on the module's
// earlier shape (without this file) is left alone.

const root = resolve(__dirname, "..", "..");
const MODULE = join("src", "ascii");
const files = (dir: string): string[] => readdirSync(dir).sort().flatMap((f) => (statSync(join(dir, f)).isDirectory() ? files(join(dir, f)).map((x) => join(f, x)) : [f]));
const fingerprint = (dir: string) => {
  const h = createHash("sha256");
  for (const f of files(dir)) h.update(`${f}\n`).update(readFileSync(join(dir, f))).update("\n--\n");
  return h.digest("hex");
};
/** Change the module in one repository, copy it to the others, and update this line in each. */
const PINNED = "ac127db8d9c0539c96ade09760e9b7318f1bce17c5e36028515b473cabdaa2cf";

describe("the ASCII mode's module", () => {
  test("is the copy every repository carries", () => {
    expect(fingerprint(join(root, MODULE))).toBe(PINNED);
  });

  test("matches a sibling checkout's copy byte for byte, where one on the module is beside this one", () => {
    // The web apps sit at different depths of their repositories (detection-lab's in web/, the
    // cluster's in app/web/), so the neighbours are looked for from a few levels up.
    const peers = ["site-ascii-real", "site-ascii", "hubertjablon.ski", "work-mockups-ascii", "work-mockups", "detlab-b4/web", "detection-lab/web", "sdp-labfix/app/web", "self-defending-portfolio/app/web"];
    const dirs = [1, 2, 3].flatMap((up) => peers.map((peer) => resolve(root, ...Array(up).fill(".."), ...peer.split("/"))));
    for (const dir of new Set(dirs)) {
      if (dir === root || !existsSync(join(dir, MODULE)) || !existsSync(join(dir, "test", "unit", "ascii-copies.test.ts"))) continue;
      const mine = files(join(root, MODULE)), theirs = files(join(dir, MODULE));
      expect(theirs, `${dir}: the module's files`).toEqual(mine);
      for (const f of mine) expect(readFileSync(join(dir, MODULE, f)), `${dir}/${MODULE}/${f}`).toEqual(readFileSync(join(root, MODULE, f)));
    }
  });
});
