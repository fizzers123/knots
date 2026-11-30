import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { describe, expect, it } from "vitest";

/** Read from disk: Vitest replaces imported CSS (even ?raw) with an empty string. */
const css = readFileSync(resolve(import.meta.dirname, "Actions.module.css"), "utf8");

describe("Actions.module.css, responsive at 1280px and 400px (the shell collapses below 64rem)", () => {
  it("stacks details and stretches buttons on narrow screens (400px)", () => {
    const narrow = /@media \(max-width: 40rem\) \{([\s\S]*)\}\s*$/.exec(css)?.[1] ?? "";
    expect(narrow).toContain(".details {\n    grid-template-columns: minmax(0, 1fr);");
    expect(narrow).toMatch(/\.buttons > button,[\s\S]*width: 100%/);
  });

  it("lets long API values wrap instead of widening the page", () => {
    expect(css).toMatch(/\.targets code \{\s*overflow-wrap: anywhere;/);
    expect(css).toMatch(/\.actionTitle \{[^}]*overflow-wrap: anywhere;/);
    expect(css).toMatch(/\.runner \{[^}]*min-width: 0;/);
  });

  it("keeps touch targets at least 44px high", () => {
    for (const name of ["actionButton", "primary,\n.secondary,\n.danger"]) {
      const block =
        new RegExp(`\\.${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")} \\{([^}]*)\\}`).exec(
          css,
        )?.[1] ?? "";
      expect(block, name).toContain("min-height: 2.75rem");
    }
  });
});
