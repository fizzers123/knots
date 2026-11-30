import { readdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";

import { describe, expect, it } from "vitest";

const DIR = import.meta.dirname;
/**
 * Read from disk: Vitest replaces imported CSS with an empty string. These are static
 * layout checks for 1280px and 400px (jsdom has no layout engine; the shell tests its own
 * CSS the same way). VS-042 checks both widths in a real browser.
 */
const css: Record<string, string> = Object.fromEntries(
  readdirSync(DIR)
    .filter((file) => file.endsWith(".module.css"))
    .map((file) => [file, readFileSync(resolve(DIR, file), "utf8")]),
);

describe("activity CSS", () => {
  it("covers the feed, composer, attachments and markdown modules", () => {
    expect(Object.keys(css).sort()).toEqual([
      "ActivityFeed.module.css",
      "Attachments.module.css",
      "Markdown.module.css",
      "MarkdownComposer.module.css",
    ]);
  });

  it("has no fixed width that could overflow a 400px viewport", () => {
    for (const [file, source] of Object.entries(css)) {
      for (const match of source.matchAll(/(?:^|[\s;{])(?:min-)?width:\s*([\d.]+)(rem|px)/g)) {
        const px = Number(match[1]) * (match[2] === "rem" ? 16 : 1);
        expect(px, `${file}: ${match[0]}`).toBeLessThanOrEqual(240);
      }
    }
  });

  it("wraps toolbars, headers and footers instead of overflowing", () => {
    const feed = css["ActivityFeed.module.css"] ?? "";
    const composer = css["MarkdownComposer.module.css"] ?? "";
    for (const selector of [".top", ".filter", ".note", ".cardHeader"]) {
      expect(feed, selector).toMatch(new RegExp(`\\${selector} \\{[^}]*flex-wrap: wrap`));
    }
    for (const selector of [".header", ".footer"]) {
      expect(composer, selector).toMatch(new RegExp(`\\${selector} \\{[^}]*flex-wrap: wrap`));
    }
    expect(composer).toMatch(/\.tabs,\s*\.toolbar \{[^}]*flex-wrap: wrap/);
  });

  it("lets long words, code and tables scroll inside the card", () => {
    const markdown = css["Markdown.module.css"] ?? "";
    expect(markdown).toMatch(/\.markdown \{[^}]*overflow-wrap: anywhere/);
    expect(markdown).toMatch(/\.markdown pre \{[^}]*overflow-x: auto/);
    expect(markdown).toMatch(/\.markdown table \{[^}]*overflow-x: auto/);
  });

  it("gives buttons a touch target of at least 36px", () => {
    const composer = css["MarkdownComposer.module.css"] ?? "";
    expect(composer).toMatch(/\.tab,\s*\.tool \{[^}]*min-height: 2\.25rem/);
    expect(composer).toMatch(/\.send \{[^}]*min-height: 2\.25rem/);
  });

  it("keeps a visible focus ring on the visually replaced radio buttons", () => {
    expect(css["ActivityFeed.module.css"]).toMatch(
      /\.filterInput:focus-visible \+ span \{[^}]*outline: var\(--focus-ring-width\) solid var\(--color-focus\)/,
    );
  });
});
