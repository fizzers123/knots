import { screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { serveMe } from "../findings/test/helpers";
import { renderApp } from "../shell/test/render";
import { applyTheme } from "../shell/theme";

/**
 * Offline accessibility checks of the audit trail in the light and the dark theme, as in
 * src/shell/a11y.test.tsx: names, labels, unique ids and references, headings, no
 * positive tabindex and no inline style. Contrast is tested per theme in tokens.test.ts.
 */
const NAMED_ROLES = ["button", "link", "table", "group", "region", "combobox", "textbox"];

const main = () => screen.getByRole("main");

const PAGES = [
  {
    path: "/audit?resource=ticket%3A*",
    ready: "Audit records, newest first. Times in Zurich time.",
  },
  { path: "/tickets/SEC-INC-48213", ready: "Audit records of SEC-INC-48213, newest first" },
] as const;

/** On the work item only this feature's section; the other sections test their own. */
function featureSection(page: (typeof PAGES)[number]): HTMLElement {
  return page.path === "/tickets/SEC-INC-48213"
    ? screen.getByRole("region", { name: "Audit trail" })
    : main();
}

async function open(page: (typeof PAGES)[number]) {
  serveMe(["auditor"], [], "iaudit");
  const rendered = await renderApp(page.path, { entityDrawer: false });
  await within(main()).findByRole("table", { name: page.ready });
  return rendered;
}

describe.each(["light", "dark"] as const)("audit trail, %s theme", (theme) => {
  beforeEach(() => applyTheme(theme));
  afterEach(() => applyTheme("system"));

  describe.each(PAGES)("$path", (page) => {
    it("names every interactive and structural element", async () => {
      expect(document.documentElement.dataset.theme).toBe(theme);
      await open(page);
      const section = featureSection(page);
      for (const role of NAMED_ROLES) {
        const all = within(section).queryAllByRole(role);
        const named = within(section).queryAllByRole(role, { name: /\S/ });
        expect(named.length, role).toBe(all.length);
      }
    });

    it("uses unique ids, valid references and labelled controls", async () => {
      await open(page);
      const ids = [...document.querySelectorAll("[id]")].map((el) => el.id);
      expect(new Set(ids).size).toBe(ids.length);
      for (const attr of ["aria-labelledby", "aria-describedby", "aria-controls", "for", "list"]) {
        for (const el of document.querySelectorAll(`[${attr}]`)) {
          for (const ref of (el.getAttribute(attr) ?? "").split(/\s+/)) {
            expect(document.getElementById(ref), `${attr}=${ref}`).not.toBeNull();
          }
        }
      }
      const scope = featureSection(page);
      for (const control of scope.querySelectorAll("input, select, textarea")) {
        const label = document.querySelector(`label[for="${control.id}"]`);
        expect(label?.textContent?.trim(), control.outerHTML).toBeTruthy();
      }
    });

    it("has one h1, no skipped heading level, no positive tabindex, no inline style", async () => {
      await open(page);
      expect(main().querySelectorAll("h1")).toHaveLength(1);
      let previous = 1;
      for (const heading of main().querySelectorAll("h1, h2, h3, h4, h5, h6")) {
        const level = Number(heading.tagName.slice(1));
        expect(level, heading.textContent ?? "").toBeLessThanOrEqual(previous + 1);
        previous = level;
      }
      for (const el of main().querySelectorAll("[tabindex]")) {
        expect(Number(el.getAttribute("tabindex"))).toBeLessThanOrEqual(0);
      }
      expect(main().querySelectorAll("[style]")).toHaveLength(0);
    });
  });
});
