import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { I18nProvider } from "../i18n";
import { appCatalogs } from "../i18n/registry";
import type { Catalogs } from "../i18n/types";
import { applyTheme } from "../shell/theme";
import { Gallery } from "./test/Gallery";
import { renderUi } from "./test/render";

/**
 * The offline accessibility checks of the app (src/shell/a11y.test.tsx,
 * src/ticket/a11y.test.tsx: the repository's stand-in for axe, which is not a dependency),
 * applied to every component of the kit in the light and the dark theme. Contrast is checked
 * in tokens.test.ts and, for the kit's derived fills, in badges.test.tsx.
 */
function renderGallery() {
  return renderUi(
    <main>
      <Gallery />
    </main>,
  );
}

const NAMED_ROLES = [
  "button",
  "link",
  "tab",
  "tablist",
  "tabpanel",
  "region",
  "navigation",
  "table",
  "heading",
];

const FOCUSABLE = 'a[href], button:not([disabled]), [tabindex]:not([tabindex="-1"])';

describe.each(["light", "dark"] as const)("UI kit accessibility, %s theme", (theme) => {
  beforeEach(() => {
    applyTheme(theme);
  });

  afterEach(() => {
    applyTheme("system");
  });

  it("is applied to the document", () => {
    expect(document.documentElement.dataset.theme).toBe(theme);
  });

  it.each(NAMED_ROLES)("gives every %s an accessible name", (role) => {
    renderGallery();
    const all = screen.queryAllByRole(role);
    expect(all.length, role).toBeGreaterThan(0);
    expect(screen.queryAllByRole(role, { name: /\S/ })).toHaveLength(all.length);
  });

  it("labels every window section by its title", () => {
    renderGallery();
    for (const section of document.querySelectorAll("section")) {
      const id = section.getAttribute("aria-labelledby") ?? "";
      expect(document.getElementById(id)?.tagName, section.outerHTML.slice(0, 80)).toMatch(/^H\d$/);
    }
  });

  it("uses unique ids and valid id references", () => {
    renderGallery();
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

  it("has one h1 and never skips a heading level", () => {
    renderGallery();
    const main = screen.getByRole("main");
    expect(main.querySelectorAll("h1")).toHaveLength(1);
    let previous = 1;
    for (const heading of main.querySelectorAll("h1, h2, h3, h4, h5, h6")) {
      const level = Number(heading.tagName.slice(1));
      expect(level, heading.textContent ?? "").toBeLessThanOrEqual(previous + 1);
      previous = level;
    }
  });

  it("only puts list items in lists, never uses a positive tabindex, hides every icon", () => {
    renderGallery();
    for (const list of document.querySelectorAll("ul, ol")) {
      for (const child of list.children) expect(child.tagName).toBe("LI");
    }
    for (const el of document.querySelectorAll("[tabindex]")) {
      expect(Number(el.getAttribute("tabindex"))).toBeLessThanOrEqual(0);
    }
    for (const svg of document.querySelectorAll("svg")) {
      expect(svg.getAttribute("aria-hidden")).toBe("true");
      expect(svg.getAttribute("focusable")).toBe("false");
    }
  });

  it("lets Tab reach every control once, in document order", async () => {
    const { user } = renderGallery();
    const expected = [...document.querySelectorAll<HTMLElement>(FOCUSABLE)].filter(
      (el) =>
        el.tabIndex >= 0 &&
        el.closest("[hidden]") === null &&
        el.getAttribute("aria-disabled") !== "true",
    );
    const reached: Element[] = [];
    for (let i = 0; i < expected.length; i += 1) {
      await user.tab();
      if (document.activeElement !== null) reached.push(document.activeElement);
    }
    expect(reached).toEqual(expected);
  });

  it("makes scrollable boxes reachable by keyboard", () => {
    renderGallery();
    const tableBoxes = screen.getAllByRole("region").filter((r) => r.tagName === "DIV");
    expect(tableBoxes.length).toBeGreaterThan(0);
    for (const box of tableBoxes) expect(box.getAttribute("tabindex")).toBe("0");
    for (const panel of screen.getAllByRole("tabpanel")) {
      expect(panel.getAttribute("tabindex")).toBe("0");
    }
  });

  it("marks the one active window, whose controls ring in the bar's focus colour", async () => {
    const { user } = renderGallery();
    const active = () => document.querySelectorAll('section[data-active="true"]');
    expect(active()).toHaveLength(1);
    await user.click(screen.getByRole("button", { name: "Collapse My queue" }));
    expect(active()).toHaveLength(1);
    expect(active()[0]?.getAttribute("aria-labelledby")).toBe(
      screen.getByRole("heading", { name: "My queue" }).id,
    );
  });

  it("restores a window opened over the page with Escape and returns focus", async () => {
    const { user } = renderGallery();
    const open = screen.getByRole("button", { name: "Open Context over the page" });
    open.focus();
    await user.keyboard("{Enter}");
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Restore Context" }));
    await user.keyboard("{Escape}");
    expect(document.activeElement).toBe(open);
    expect(open.getAttribute("aria-pressed")).toBe("false");
  });
});

describe("strings", () => {
  it("come from the catalog for every name the kit itself gives", () => {
    const base = appCatalogs();
    const marked: Catalogs = {
      ...base,
      en: Object.fromEntries(Object.entries(base.en).map(([key, text]) => [key, `⟦${text}⟧`])),
    };
    render(
      <I18nProvider catalogs={marked}>
        <main>
          <Gallery />
        </main>
      </I18nProvider>,
    );
    const kitNamed = [
      ...document.querySelectorAll("section [aria-label]"),
      ...document.querySelectorAll("nav[aria-label]"),
    ].filter((el) => el.getAttribute("role") !== "tablist");
    expect(kitNamed.length).toBeGreaterThan(10);
    for (const el of kitNamed) expect(el.getAttribute("aria-label")).toMatch(/^⟦.+⟧$/);
    for (const el of document.querySelectorAll(".visually-hidden")) {
      if (el.tagName !== "CAPTION") expect(el.textContent).toMatch(/⟦.+⟧/);
    }
    const nav = screen.getByRole("navigation", { name: /Browse the list/ });
    for (const link of within(nav).getAllByRole("link")) {
      expect(link.textContent).toMatch(/⟦.+⟧/);
    }
  });
});

describe("layout rules (1440px and 390px)", () => {
  const css = (file: string) => readFileSync(resolve(import.meta.dirname, file), "utf8");

  it("scrolls tab strips and tables inside their box instead of cutting them off", () => {
    expect(css("Tabs.module.css")).toMatch(/\.list\s*\{[^}]*overflow-x: auto/);
    expect(css("DataTable.module.css")).toMatch(/\.scroll\s*\{[^}]*overflow-x: auto/);
    expect(css("DataTable.module.css")).toMatch(/\.table td\s*\{[^}]*overflow-wrap: anywhere/);
  });

  it("makes the scroll box the containing block of a table's visually hidden caption and headers, so they never widen or lengthen the document", () => {
    expect(css("DataTable.module.css")).toMatch(/\.scroll\s*\{[^}]*position: relative/);
  });

  it("uses the section 3.2 window metrics and the green bar's own focus colour", () => {
    const window = css("Window.module.css");
    expect(window).toMatch(/width: var\(--window-control-width\)/);
    expect(window).toMatch(/height: var\(--window-control-height\)/);
    expect(window).toMatch(/gap: var\(--window-control-gap\)/);
    expect(window).toMatch(
      /\[data-active="true"\] \.bar :focus-visible\s*\{\s*outline-color: var\(--color-focus-on-titlebar-active\)/,
    );
    expect(window).toMatch(/\[data-maximized="true"\]\s*\{[^}]*position: fixed/);
  });

  it("has no fixed width above 390px outside a media query", () => {
    for (const file of [
      "Window.module.css",
      "PageHeader.module.css",
      "badges.module.css",
      "Tabs.module.css",
      "DataTable.module.css",
      "Button.module.css",
    ]) {
      const outside = css(file).replace(
        /@(media|container)[^{]*\{(?:[^{}]*\{[^}]*\})*[^}]*\}/g,
        "",
      );
      for (const match of outside.matchAll(/(?:^|[^-])width:\s*([\d.]+)(rem|px)/g)) {
        const px = Number(match[1]) * (match[2] === "rem" ? 16 : 1);
        expect(px, `${file} ${match[0]}`).toBeLessThanOrEqual(390);
      }
    }
  });

  it("presses buttons for 80 ms only through the token that reduced motion turns off", () => {
    expect(css("Window.module.css")).toMatch(/transition:[^;]*var\(--duration-press\)/);
    expect(css("Window.module.css")).not.toMatch(/transition:[^;]*\d+ms/);
  });
});
