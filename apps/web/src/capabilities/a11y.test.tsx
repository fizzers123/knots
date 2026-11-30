import { screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { applyTheme } from "../shell/theme";
import { NOTEBOOK_PATH, openAs } from "./test/fixtures";

/**
 * Offline accessibility checks of Platform › Capabilities in the light and the dark theme,
 * following src/shell/a11y.test.tsx: names, labels, unique ids and references, one h1 and
 * no skipped heading level, no positive tabindex and no inline style (strict CSP).
 */
const NAMED_ROLES = ["button", "link", "table", "group", "img", "region", "article"];

interface Page {
  path: string;
  ready: RegExp;
  /** The role of the element that says the page is ready; a table by default. */
  role?: "table" | "region";
  /** Who opens it; admin2 by default. The edit page as admin1, whose draft the fixture is. */
  as?: string;
}

const PAGES: readonly Page[] = [
  { path: "/admin/capabilities", ready: /Capabilities with/ },
  { path: "/admin/capabilities/detection", ready: /Fields of alerts/ },
  { path: NOTEBOOK_PATH, ready: /The requests this notebook may send/ },
  {
    path: `${NOTEBOOK_PATH}?view=evidence&version=3`,
    ready: /Evidence of version 3/,
    role: "region",
  },
  { path: `${NOTEBOOK_PATH}/edit`, ready: /^Editor$/, role: "region", as: "admin1" },
];

const main = () => screen.getByRole("main");

async function open(page: Page) {
  const rendered = await openAs(page.path, ["platform_admin"], page.as ?? "admin2");
  const ready = await within(main()).findAllByRole(page.role ?? "table", { name: page.ready });
  expect(ready.length).toBeGreaterThan(0);
  await new Promise((resolve) => setTimeout(resolve, 50));
  return rendered;
}

describe.each(["light", "dark"] as const)("capability pages, %s theme", (theme) => {
  beforeEach(() => applyTheme(theme));
  afterEach(() => applyTheme("system"));

  describe.each(PAGES)("$path", (page) => {
    it("names every interactive and structural element", { timeout: 20_000 }, async () => {
      expect(document.documentElement.dataset.theme).toBe(theme);
      await open(page);
      for (const role of NAMED_ROLES) {
        const all = within(main()).queryAllByRole(role);
        const named = within(main()).queryAllByRole(role, { name: /\S/ });
        expect(named.length, role).toBe(all.length);
      }
    });

    it("uses unique ids and valid id references", { timeout: 20_000 }, async () => {
      await open(page);
      const ids = [...document.querySelectorAll("[id]")].map((el) => el.id);
      expect(new Set(ids).size).toBe(ids.length);
      for (const attr of ["aria-labelledby", "aria-describedby", "aria-controls", "for"]) {
        for (const el of document.querySelectorAll(`[${attr}]`)) {
          for (const ref of (el.getAttribute(attr) ?? "").split(/\s+/).filter(Boolean)) {
            expect(document.getElementById(ref), `${attr}=${ref}`).not.toBeNull();
          }
        }
      }
    });

    it("has one h1 and never skips a heading level", { timeout: 20_000 }, async () => {
      await open(page);
      expect(main().querySelectorAll("h1")).toHaveLength(1);
      let previous = 1;
      for (const heading of main().querySelectorAll("h1, h2, h3, h4, h5, h6")) {
        const level = Number(heading.tagName.slice(1));
        expect(level, heading.textContent ?? "").toBeLessThanOrEqual(previous + 1);
        previous = level;
      }
    });

    it("has no positive tabindex and no inline style", { timeout: 20_000 }, async () => {
      await open(page);
      for (const el of main().querySelectorAll("[tabindex]")) {
        expect(Number(el.getAttribute("tabindex"))).toBeLessThanOrEqual(0);
      }
      expect(main().querySelectorAll("[style]")).toHaveLength(0);
    });
  });
});
