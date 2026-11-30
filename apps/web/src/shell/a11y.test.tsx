import { screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import indexHtml from "../../index.html?raw";
import { renderApp } from "./test/render";
import { applyTheme } from "./theme";

/**
 * Offline accessibility checks that stand in for Lighthouse's accessibility audit
 * (Lighthouse itself must be run manually, see README): landmarks, names, labels,
 * headings, ids, tab order and focus handling, in the light and the dark theme.
 * Contrast is checked per theme in tokens.test.ts.
 */
async function renderLoaded(path = "/") {
  const rendered = await renderApp(path);
  const nav = screen.getByRole("navigation", { name: "Main navigation" });
  await within(nav).findByRole("link", { name: /SOC L2/ });
  await within(nav).findByRole("link", { name: "NIS2 measures" });
  return rendered;
}

const NAMED_ROLES = ["button", "link", "combobox", "textbox", "searchbox", "navigation", "search"];

describe.each(["light", "dark"] as const)("%s theme", (theme) => {
  beforeEach(() => {
    applyTheme(theme);
  });

  afterEach(() => {
    applyTheme("system");
  });

  it("is applied to the document", () => {
    expect(document.documentElement.dataset.theme).toBe(theme);
  });

  describe("document", () => {
    it("declares language, title, description and a zoomable viewport", () => {
      const doc = new DOMParser().parseFromString(indexHtml, "text/html");
      expect(doc.documentElement.lang).toBe("en");
      expect(doc.title).toBe("KNOTS");
      expect(doc.querySelector('meta[name="description"]')?.getAttribute("content")).toBeTruthy();
      const viewport = doc.querySelector('meta[name="viewport"]')?.getAttribute("content") ?? "";
      expect(viewport).toContain("width=device-width");
      expect(viewport).not.toMatch(/user-scalable\s*=\s*(no|0)|maximum-scale\s*=\s*1(\.0)?\b/);
    });

    it("sets the language on the live document", async () => {
      document.documentElement.lang = "";
      await renderLoaded();
      expect(document.documentElement.lang).toBe("en");
    });
  });

  describe("landmarks", () => {
    it("has exactly one banner, main navigation, search and main; any other navigation has a name of its own", async () => {
      await renderLoaded();
      expect(screen.getAllByRole("banner")).toHaveLength(1);
      expect(screen.getAllByRole("main")).toHaveLength(1);
      expect(screen.getAllByRole("search")).toHaveLength(1);
      expect(screen.getAllByRole("navigation", { name: "Main navigation" })).toHaveLength(1);
    });

    it("keeps all content inside landmarks (except the skip link)", async () => {
      const { container } = await renderLoaded();
      const app = container.firstElementChild;
      const children = [...(app?.children ?? [])].map((el) => el.tagName.toLowerCase());
      expect(children).toEqual(["a", "header", "nav", "main"]);
    });
  });

  describe("names and labels", () => {
    it.each(NAMED_ROLES)("gives every %s an accessible name", async (role) => {
      await renderLoaded();
      const all = screen.queryAllByRole(role);
      const named = screen.queryAllByRole(role, { name: /\S/ });
      expect(named.length).toBe(all.length);
    });

    it("labels every form control", async () => {
      await renderLoaded();
      for (const control of document.querySelectorAll("input, select, textarea")) {
        const id = control.getAttribute("id");
        const label = id === null ? null : document.querySelector(`label[for="${id}"]`);
        expect(label?.textContent?.trim(), control.outerHTML).toBeTruthy();
      }
    });

    it("hides decorative icons from assistive technology", async () => {
      await renderLoaded();
      for (const svg of document.querySelectorAll("svg")) {
        expect(svg.getAttribute("aria-hidden")).toBe("true");
        expect(svg.getAttribute("focusable")).toBe("false");
      }
    });

    it("uses unique ids and valid id references", async () => {
      await renderLoaded();
      const ids = [...document.querySelectorAll("[id]")].map((el) => el.id);
      expect(new Set(ids).size).toBe(ids.length);
      for (const attr of ["aria-labelledby", "aria-describedby", "aria-controls", "for"]) {
        for (const el of document.querySelectorAll(`[${attr}]`)) {
          for (const ref of (el.getAttribute(attr) ?? "").split(/\s+/)) {
            expect(document.getElementById(ref), `${attr}=${ref}`).not.toBeNull();
          }
        }
      }
    });

    it("only puts list items inside lists", async () => {
      await renderLoaded();
      for (const list of document.querySelectorAll("ul, ol")) {
        for (const child of list.children) expect(child.tagName).toBe("LI");
      }
    });
  });

  describe("headings", () => {
    it("has one h1 in main and never skips a level", async () => {
      await renderLoaded();
      const main = screen.getByRole("main");
      expect(main.querySelectorAll("h1")).toHaveLength(1);
      let previous = 1;
      for (const heading of document.querySelectorAll("h1, h2, h3, h4, h5, h6")) {
        const level = Number(heading.tagName.slice(1));
        expect(level, heading.textContent ?? "").toBeLessThanOrEqual(previous + 1);
        previous = level;
      }
    });
  });

  describe("keyboard", () => {
    it("never uses a positive tabindex", async () => {
      await renderLoaded();
      for (const el of document.querySelectorAll("[tabindex]")) {
        expect(Number(el.getAttribute("tabindex"))).toBeLessThanOrEqual(0);
      }
    });

    it("tabs through skip link, top bar and navigation in visual order, each sidebar group's heading button before its entries", async () => {
      const { user } = await renderLoaded();
      const order: string[] = [];
      for (let i = 0; i < 17; i += 1) {
        await user.tab();
        const el = document.activeElement;
        order.push(
          `${el?.tagName.toLowerCase() ?? "?"}:${el?.getAttribute("aria-label") ?? el?.textContent?.trim() ?? ""}`,
        );
      }
      expect(order.slice(0, 2)).toEqual(["a:Skip to main content", "button:Open navigation"]);
      expect(order[2]).toBe("a:KNOTS");
      expect(order[3]).toMatch(/^input:/);
      const newMenuOfTheTypesTheRoleCreates = order[4];
      expect(newMenuOfTheTypesTheRoleCreates).toBe("button:New");
      const roleSwitcherNamedWorkingAsWithTheRoleAsDescription = order[5];
      expect(roleSwitcherNamedWorkingAsWithTheRoleAsDescription).toBe("button:Working as");
      const userMenuBehindTheInitials = order[6];
      expect(userMenuBehindTheInitials).toBe("button:Account and settings of R. Keller");
      expect(order[7]).toBe("button:My work");
      expect(order[8]).toMatch(/^a:Approvals/);
      expect(order[9]).toBe("a:Shift handovers");
      const signalPageForTheRolesThatReadIt = order[10];
      expect(signalPageForTheRolesThatReadIt).toBe("a:Signals");
      expect(order[11]).toBe("a:Suppressions");
      expect(order[12]).toBe("button:Compliance");
      expect(order[13]).toBe("a:NIS2 measures");
      expect(order[14]).toBe("a:Reporting deadlines");
      expect(order[15]).toBe("button:Detection and response");
      expect(order[16]).toMatch(/^a:SOC L2/);
    });

    it("folds a group from the keyboard and keeps focus on its heading", async () => {
      const { user } = await renderLoaded();
      const toggle = screen.getByRole("button", { name: "Detection and response" });
      toggle.focus();
      await user.keyboard("{Enter}");
      expect(toggle.getAttribute("aria-expanded")).toBe("false");
      expect(document.activeElement).toBe(toggle);
      expect(screen.queryByRole("link", { name: /SOC L2/ })).toBeNull();
      await user.keyboard(" ");
      expect(toggle.getAttribute("aria-expanded")).toBe("true");
      expect(screen.getByRole("link", { name: /SOC L2/ })).toBeTruthy();
    });

    it("moves focus to the main area with the skip link", async () => {
      const { user } = await renderLoaded();
      await user.tab();
      expect(document.activeElement?.textContent).toBe("Skip to main content");
      await user.keyboard("{Enter}");
      expect(document.activeElement).toBe(screen.getByRole("main"));
    });
  });
});
