import { screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { serveMe } from "../findings/test/helpers";
import { renderApp } from "../shell/test/render";
import { applyTheme } from "../shell/theme";

const NAMED_ROLES = ["button", "link", "table", "group", "img", "region", "article"];

/**
 * The admin views checked offline in the light and the dark theme, as in
 * src/shell/a11y.test.tsx. The sources dashboard and its chart merged into Platform ›
 * Capabilities (NB-070), checked in src/capabilities/a11y.test.tsx; contrast is tested per
 * theme in tokens.test.ts.
 */
const PAGES = [
  {
    path: "/admin/automations",
    roles: ["soc_lead"],
    ready: "Phishing triage for reported mails",
  },
] as const;

const main = () => screen.getByRole("main");

async function open(page: (typeof PAGES)[number]) {
  serveMe([...page.roles], [], "pfrei");
  const rendered = await renderApp(page.path, { entityDrawer: false });
  await within(main()).findByRole("article", { name: page.ready });
  await runsAndSectionsSettled();
  return rendered;
}

async function runsAndSectionsSettled() {
  await within(main()).findAllByRole("table");
}

describe.each(["light", "dark"] as const)("admin views, %s theme", (theme) => {
  beforeEach(() => applyTheme(theme));
  afterEach(() => applyTheme("system"));

  describe.each(PAGES)("$path", (page) => {
    it("names every interactive and structural element", async () => {
      expect(document.documentElement.dataset.theme).toBe(theme);
      await open(page);
      for (const role of NAMED_ROLES) {
        const all = within(main()).queryAllByRole(role);
        const named = within(main()).queryAllByRole(role, { name: /\S/ });
        expect(named.length, role).toBe(all.length);
      }
    });

    it("uses unique ids and valid id references", async () => {
      const { user } = await open(page);
      const reasonFormToggle = within(main()).queryAllByRole("button", {
        name: /Enable|Disable/,
      })[0];
      if (reasonFormToggle !== undefined) await user.click(reasonFormToggle);
      const ids = [...document.querySelectorAll("[id]")].map((el) => el.id);
      expect(new Set(ids).size).toBe(ids.length);
      for (const attr of ["aria-labelledby", "aria-describedby", "aria-controls", "for"]) {
        for (const el of document.querySelectorAll(`[${attr}]`)) {
          for (const ref of (el.getAttribute(attr) ?? "").split(/\s+/)) {
            expect(document.getElementById(ref), `${attr}=${ref}`).not.toBeNull();
          }
        }
      }
      for (const control of main().querySelectorAll("input, select, textarea")) {
        const label = document.querySelector(`label[for="${control.id}"]`);
        expect(label?.textContent?.trim(), control.outerHTML).toBeTruthy();
      }
    });

    it("has one h1 and never skips a heading level", async () => {
      await open(page);
      expect(main().querySelectorAll("h1")).toHaveLength(1);
      let previous = 1;
      for (const heading of main().querySelectorAll("h1, h2, h3, h4, h5, h6")) {
        const level = Number(heading.tagName.slice(1));
        expect(level, heading.textContent ?? "").toBeLessThanOrEqual(previous + 1);
        previous = level;
      }
    });

    it("has no positive tabindex and no inline style", async () => {
      await open(page);
      for (const el of main().querySelectorAll("[tabindex]")) {
        expect(Number(el.getAttribute("tabindex"))).toBeLessThanOrEqual(0);
      }
      expect(main().querySelectorAll("[style]")).toHaveLength(0);
    });
  });
});
