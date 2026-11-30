import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { describe, expect, it } from "vitest";

/**
 * jsdom does no layout, so the 1280px and 400px rules are checked on the stylesheet:
 * every row wraps and nothing has a fixed width wider than a phone. It is read from disk:
 * Vitest replaces imported CSS (even ?raw) with an empty string.
 */
const css = readFileSync(resolve(import.meta.dirname, "Access.module.css"), "utf8");

describe("access styles", () => {
  it("wrap every row, so the controls fit 400px", () => {
    for (const selector of [".sessionHeader", ".countdown", ".actions,\n.controls,\n.extend"]) {
      const start = css.indexOf(`${selector} {`);
      expect(start, selector).toBeGreaterThan(-1);
      expect(css.slice(start, css.indexOf("}", start)), selector).toContain("flex-wrap: wrap");
    }
  });

  it("use no fixed pixel widths and break long ids", () => {
    expect(css.match(/(min-|max-)?width:\s*\d+px/g)).toBeNull();
    expect(css).toContain("overflow-wrap: anywhere");
    expect(css).toMatch(/grid-template-columns: repeat\(auto-fit, minmax\(10rem, 1fr\)\)/);
  });
});
