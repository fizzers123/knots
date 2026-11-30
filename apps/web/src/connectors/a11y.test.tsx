import { screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { serveMe } from "../findings/test/helpers";
import { renderApp } from "../shell/test/render";
import { applyTheme } from "../shell/theme";
import { MDE, serveConnectors, XDR } from "./test/fixtures";

const NAMED_ROLES = [
  "button",
  "link",
  "combobox",
  "checkbox",
  "radio",
  "table",
  "region",
  "dialog",
];

const PAGES: readonly [string, string, RegExp][] = [
  ["connector", `/admin/connectors/${XDR}`, /Defender XDR/],
  ["version", `/admin/connectors/${XDR}/versions/2`, /version 2/],
  ["evidence", `/admin/connectors/${XDR}/versions/2/evidence`, /Evidence/],
  ["action", `/admin/connectors/${MDE}/actions/endpoint.isolate`, /endpoint.isolate/],
];

async function render(path: string, heading: RegExp, id = "admin2") {
  serveMe(["platform_admin"], [], id);
  serveConnectors({ caller: id });
  const rendered = await renderApp(path, { entityDrawer: false });
  const main = screen.getByRole("main");
  await within(main).findByRole("heading", { level: 1, name: heading });
  await nestedQueriesSettled();
  return { ...rendered, main };
}

/** The nested queries of a connector page: versions, gate, diff, runs, topology. */
async function nestedQueriesSettled() {
  await new Promise((resolve) => setTimeout(resolve, 80));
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

describe.each(["light", "dark"] as const)(
  "connector views, %s theme",
  { timeout: 20_000 },
  (theme) => {
    beforeEach(() => applyTheme(theme));
    afterEach(() => applyTheme("system"));

    it.each(PAGES)("%s: names, labels, ids and headings", async (_name, path, heading) => {
      const { main } = await render(path, heading);
      for (const role of NAMED_ROLES) {
        const all = within(main).queryAllByRole(role);
        const named = within(main).queryAllByRole(role, { name: /\S/ });
        expect(named.length, role).toBe(all.length);
      }
      for (const control of main.querySelectorAll("input, select, textarea")) {
        const id = control.getAttribute("id");
        const labelled =
          (id !== null && document.querySelector(`label[for="${id}"]`) !== null) ||
          control.closest("label") !== null;
        expect(labelled, control.outerHTML).toBe(true);
      }
      const ids = [...document.querySelectorAll("[id]")].map((element) => element.id);
      expect(new Set(ids).size).toBe(ids.length);
      for (const element of main.querySelectorAll("[aria-describedby]")) {
        for (const ref of (element.getAttribute("aria-describedby") ?? "").split(" ")) {
          expect(document.getElementById(ref), ref).not.toBeNull();
        }
      }
      expect(headingProblems(main)).toEqual([]);
    });
  },
);

describe("the promote dialog", { timeout: 20_000 }, () => {
  it("is named, described, takes focus, keeps it and closes on Escape", async () => {
    const { main, user } = await render(`/admin/connectors/${XDR}/versions/2`, /version 2/);
    const button = within(main).getByRole("button", { name: "Promote to PROD" });
    await waitFor(() => expect(button).toHaveProperty("disabled", false));
    await user.click(button);
    const dialog = await screen.findByRole("dialog", { name: /Promote defender-xdr version 2/ });
    expect(dialog.getAttribute("aria-modal")).toBe("true");
    const description = document.getElementById(dialog.getAttribute("aria-describedby") ?? "");
    expect(description?.textContent).toContain("Confirm the commit and hashes");
    expect(document.activeElement).toBe(
      within(dialog).getByRole("textbox", { name: "Justification" }),
    );
    for (let i = 0; i < 12; i += 1) {
      await user.tab();
      expect(dialog.contains(document.activeElement)).toBe(true);
    }
    await user.keyboard("{Escape}");
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(document.activeElement).toBe(button);
  });
});
