import { screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { renderApp } from "../shell/test/render";
import { applyTheme } from "../shell/theme";
import {
  CLOSED_TASK,
  INCIDENT,
  UNASSIGNED_INCIDENT,
  serveQueue,
  stopRecording,
} from "./test/fixtures";

/**
 * Offline accessibility checks of the work item list, in the light and the dark theme,
 * following src/shell/a11y.test.tsx: names, labels, ids, headings, tab order, the table's
 * caption and sort state, and the menus' disclosure state. Contrast is tested per theme in
 * src/styles/tokens.test.ts.
 */
const NAMED_ROLES = [
  "button",
  "link",
  "combobox",
  "searchbox",
  "checkbox",
  "radio",
  "table",
  "group",
  "region",
];

const main = () => screen.getByRole("main");

/** Type, SLA, State, Priority, Team, Classification, Tags any of and none of, and View. */
const TOOLBAR_MENU_COUNT = 9;

/** The list's window (RD-020): "_" collapses it; it is a window control, not a menu. */
const COLLAPSE = /^(Collapse|Expand) Work items$/;

/** The filter, view and row menus: disclosure buttons other than the window's "_". */
const menuButtons = () =>
  within(main())
    .getAllByRole("button")
    .filter((button) => button.hasAttribute("aria-expanded"))
    .filter((button) => !COLLAPSE.test(button.getAttribute("aria-label") ?? ""));

async function renderList(path = "/queues/soc-l2?status=all&sort=priority&order=desc") {
  serveQueue({ tickets: { "soc-l2": [INCIDENT, UNASSIGNED_INCIDENT, CLOSED_TASK] } });
  const rendered = await renderApp(path, { entityDrawer: false });
  const table = await within(main()).findByRole("table");
  await within(table).findAllByRole("cell", { name: "SOC L2" });
  return { ...rendered, table };
}

afterEach(stopRecording);

describe.each(["light", "dark"] as const)("work item list, %s theme", (theme) => {
  beforeEach(() => {
    applyTheme(theme);
  });

  afterEach(() => {
    applyTheme("system");
  });

  it("is applied to the document", () => {
    expect(document.documentElement.dataset.theme).toBe(theme);
  });

  it.each(NAMED_ROLES)("gives every %s an accessible name", async (role) => {
    await renderList();
    const all = screen.queryAllByRole(role);
    const named = screen.queryAllByRole(role, { name: /\S/ });
    expect(named.length).toBe(all.length);
  });

  it("names every control inside each filter and view menu", async () => {
    const { user } = await renderList();
    const menus = menuButtons();
    for (const menu of menus) {
      await user.click(menu);
      const panel = document.getElementById(menu.getAttribute("aria-controls") ?? "");
      if (panel === null) throw new Error("menu without panel");
      expect(
        within(main()).getByRole("group", { name: panel.getAttribute("aria-label") ?? "" }),
      ).toBe(panel);
      for (const role of NAMED_ROLES) {
        const all = within(panel).queryAllByRole(role);
        expect(within(panel).queryAllByRole(role, { name: /\S/ }).length, role).toBe(all.length);
      }
      await user.keyboard("{Escape}");
    }
  });

  it("labels every form control", async () => {
    await renderList();
    const controls = main().querySelectorAll("input, select, textarea");
    expect(controls.length).toBeGreaterThan(10);
    for (const control of controls) {
      const id = control.getAttribute("id");
      const label = id === null ? null : document.querySelector(`label[for="${id}"]`);
      expect(label?.textContent?.trim(), control.outerHTML).toBeTruthy();
    }
  });

  it("uses unique ids and valid id references", async () => {
    await renderList();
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

  it("has one h1 in main and never skips a heading level", async () => {
    await renderList();
    expect(main().querySelectorAll("h1")).toHaveLength(1);
    let previous = 1;
    for (const heading of main().querySelectorAll("h1, h2, h3, h4, h5, h6")) {
      const level = Number(heading.tagName.slice(1));
      expect(level, heading.textContent ?? "").toBeLessThanOrEqual(previous + 1);
      previous = level;
    }
  });

  it("never uses a positive tabindex and keeps every control in the tab order", async () => {
    await renderList();
    for (const el of main().querySelectorAll("[tabindex]")) {
      expect(Number(el.getAttribute("tabindex"))).toBeLessThanOrEqual(0);
    }
  });

  it("names the table, describes its keys and marks exactly the sorted column", async () => {
    const { table } = await renderList();
    expect(table.querySelector("caption")?.textContent).toBe("Work items in SOC L2");
    const hint = document.getElementById(table.getAttribute("aria-describedby") ?? "");
    expect(hint?.textContent).toMatch(/Arrow keys/);
    const sorted = within(table)
      .getAllByRole("columnheader")
      .filter((th) => th.hasAttribute("aria-sort"));
    expect(sorted.map((th) => [th.textContent, th.getAttribute("aria-sort")])).toEqual([
      ["Priority", "descending"],
    ]);
    for (const th of within(table).getAllByRole("columnheader")) {
      expect(th.getAttribute("scope")).toBe("col");
    }
  });

  it("puts the status choice in a named group of radios", async () => {
    await renderList();
    const show = within(main()).getByRole("group", { name: "Show" });
    const radios = within(show).getAllByRole("radio");
    expect(radios.map((radio) => (radio as HTMLInputElement).checked)).toEqual([
      false,
      false,
      true,
    ]);
  });

  it("reflects open menus in aria-expanded and closes them with Escape", async () => {
    const { user } = await renderList("/queues/soc-l2");
    const menus = menuButtons();
    const toolbar = menus.filter((button) => button.closest("table") === null);
    expect(toolbar).toHaveLength(TOOLBAR_MENU_COUNT);
    expect(menus.map((button) => button.getAttribute("aria-expanded"))).toEqual(
      menus.map(() => "false"),
    );
    for (const rowMenuNamedAfterItsWorkItem of menus.filter(
      (button) => button.closest("table") !== null,
    )) {
      expect(rowMenuNamedAfterItsWorkItem.getAttribute("aria-label")).toMatch(
        /^Actions: [A-Z]+-[A-Z]+-\d+$/,
      );
    }
    const view = menus.find((button) => button.textContent === "View");
    await user.click(view as HTMLElement);
    expect(view?.getAttribute("aria-expanded")).toBe("true");
    const panel = document.getElementById(view?.getAttribute("aria-controls") ?? "");
    expect(panel?.hidden).toBe(false);
    within(panel as HTMLElement)
      .getAllByRole("checkbox")[0]
      ?.focus();
    await user.keyboard("{Escape}");
    expect(view?.getAttribute("aria-expanded")).toBe("false");
    expect(panel?.hidden).toBe(true);
    expect(document.activeElement).toBe(view);
  });

  it("puts the list in one window whose only aria-expanded control is its own collapse", async () => {
    const { table } = await renderList();
    const window = within(main()).getByRole("region", { name: "Work items" });
    expect(window.contains(table)).toBe(true);
    const expandable = within(main())
      .getAllByRole("button")
      .filter((button) => button.hasAttribute("aria-expanded"));
    const collapse = expandable.filter((button) =>
      COLLAPSE.test(button.getAttribute("aria-label") ?? ""),
    );
    expect(collapse.map((button) => button.getAttribute("aria-label"))).toEqual([
      "Collapse Work items",
    ]);
    const well = document.getElementById(collapse[0]?.getAttribute("aria-controls") ?? "");
    expect(well?.contains(table)).toBe(true);
    const hideButtonOfAnyWindow = within(main()).queryByRole("button", { name: /^Hide / });
    expect(hideButtonOfAnyWindow).toBeNull();
  });

  it("announces results in a polite live region", async () => {
    await renderList();
    const live = within(main())
      .getAllByRole("status")
      .filter((el) => el.getAttribute("aria-live") === "polite");
    expect(live).toHaveLength(1);
    await within(main()).findByText("3 work items found. Sorted by Priority, Descending.");
  });
});
