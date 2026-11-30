import { screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { serveMe } from "../findings/test/helpers";
import { renderApp } from "../shell/test/render";
import { applyTheme } from "../shell/theme";
import { serveConfig } from "./test/fixtures";

/**
 * Offline accessibility checks of the access configuration views, in the light and the
 * dark theme, following src/flows/a11y.test.tsx: names, labels, unique ids, one h1 and no
 * skipped heading levels, no inline style; and the dialogs' name, description and focus.
 */
const NAMED_ROLES = [
  "button",
  "link",
  "combobox",
  "checkbox",
  "radio",
  "textbox",
  "table",
  "region",
  "dialog",
  "img",
];

const PAGES: readonly [string, string, RegExp, string[]][] = [
  ["domains", "/admin/access-config", /Access configuration/, ["platform_admin"]],
  ["version", "/admin/access-config/rbac/versions/2", /version 2/, ["platform_admin"]],
  ["diff", "/admin/access-config/rbac/versions/2/diff", /against v1/, ["platform_admin"]],
  ["impact", "/admin/access-config/rbac/versions/2/impact", /Impact report/, ["auditor"]],
  ["evidence", "/admin/access-config/rbac/versions/2/evidence", /Evidence bundle/, ["auditor"]],
  ["simulation", "/admin/access-config/rbac/simulation", /What would/, ["auditor"]],
  ["as-of", "/admin/access-config/rbac/as-of", /Rules in force/, ["auditor"]],
];

const NESTED_QUERIES_SETTLE_MS = 80;

/**
 * The page header shows at once (RD-025): wait for the windows and for every loading
 * notice to go, then let the nested queries (gate, impact, shadow, runs) settle.
 */
async function render(path: string, heading: RegExp, roles: string[], id = "admin2") {
  serveMe(roles, [], id);
  serveConfig();
  const rendered = await renderApp(path, { entityDrawer: false });
  const main = screen.getByRole("main");
  await within(main).findByRole("heading", { level: 1, name: heading });
  await within(main).findAllByRole("region");
  await waitFor(() => expect(within(main).queryByText("Loading…")).toBeNull());
  await new Promise((resolve) => setTimeout(resolve, NESTED_QUERIES_SETTLE_MS));
  return { ...rendered, main };
}

function headingProblems(root: HTMLElement): string[] {
  const levels = [...root.querySelectorAll("h1, h2, h3, h4, h5, h6")].map((h) =>
    Number(h.tagName.slice(1)),
  );
  const problems: string[] = [];
  if (levels.filter((level) => level === 1).length !== 1) problems.push("not exactly one h1");
  levels.forEach((level, index) => {
    const previous = levels[index - 1];
    if (previous !== undefined && level > previous + 1) problems.push(`h${previous} → h${level}`);
  });
  return problems;
}

function structureProblems(root: HTMLElement): void {
  for (const role of NAMED_ROLES) {
    const all = within(root).queryAllByRole(role);
    const named = within(root).queryAllByRole(role, { name: /\S/ });
    expect(named.length, role).toBe(all.length);
  }
  for (const control of root.querySelectorAll("input, select, textarea")) {
    const id = control.getAttribute("id");
    const labelled =
      (id !== null && document.querySelector(`label[for="${id}"]`) !== null) ||
      control.closest("label") !== null;
    expect(labelled, control.outerHTML).toBe(true);
  }
  const ids = [...document.querySelectorAll("[id]")].map((element) => element.id);
  expect(new Set(ids).size).toBe(ids.length);
  for (const element of root.querySelectorAll("[aria-describedby], [aria-labelledby]")) {
    for (const attribute of ["aria-describedby", "aria-labelledby"]) {
      for (const ref of (element.getAttribute(attribute) ?? "").split(/\s+/).filter(Boolean)) {
        expect(document.getElementById(ref), `${attribute}=${ref}`).not.toBeNull();
      }
    }
  }
  expect(root.querySelector("[style]")).toBeNull();
}

describe.each(["light", "dark"] as const)(
  "access configuration views, %s theme",
  { timeout: 20_000 },
  (theme) => {
    beforeEach(() => applyTheme(theme));
    afterEach(() => applyTheme("system"));

    it.each(PAGES)("%s: names, labels, ids and headings", async (_name, path, heading, roles) => {
      const { main } = await render(path, heading, roles);
      structureProblems(main);
      expect(headingProblems(main)).toEqual([]);
    });

    it("the promote dialog is named, described, labelled and takes focus", async () => {
      const { user, main } = await render("/admin/access-config/rbac/versions/2", /version 2/, [
        "platform_admin",
      ]);
      const promote = within(main).getByRole("button", { name: "Promote to PROD" });
      await waitFor(() => expect((promote as HTMLButtonElement).disabled).toBe(false));
      await user.click(promote);
      const dialog = screen.getByRole("dialog", { name: /Promote version 2/ });
      expect(dialog.getAttribute("aria-modal")).toBe("true");
      expect(dialog.getAttribute("aria-describedby")).not.toBeNull();
      expect(dialog.contains(document.activeElement)).toBe(true);
      structureProblems(dialog);
      const justification = within(dialog).getByRole("textbox", { name: "Justification" });
      expect(justification.getAttribute("aria-required")).toBe("true");
      expect(justification.getAttribute("aria-describedby")).toMatch(/\S+ \S+/);
      await user.keyboard("{Escape}");
      expect(screen.queryByRole("dialog")).toBeNull();
      expect(document.activeElement).toBe(promote);
    });

    it("the deploy dialog keeps Tab inside", async () => {
      const { user, main } = await render(
        "/admin/access-config/rbac/versions/3",
        /version 3/,
        ["platform_admin"],
        "admin1",
      );
      await user.click(within(main).getByRole("button", { name: "Deploy to TEST" }));
      const dialog = screen.getByRole("dialog", { name: /Deploy version 3/ });
      structureProblems(dialog);
      for (let i = 0; i < 6; i += 1) {
        await user.tab();
        expect(dialog.contains(document.activeElement)).toBe(true);
      }
    });
  },
);
