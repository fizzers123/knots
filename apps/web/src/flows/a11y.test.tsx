import { screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { serveMe } from "../findings/test/helpers";
import { renderApp } from "../shell/test/render";
import { applyTheme } from "../shell/theme";
import { FLOW_ID, serveFlows } from "./test/fixtures";

const NESTED_QUERIES_SETTLE_MS = 50;

/** The runs, the report and the content load after the page's h1. */
function nestedQueriesSettled(): Promise<unknown> {
  return new Promise((resolve) => setTimeout(resolve, NESTED_QUERIES_SETTLE_MS));
}

const NAMED_ROLES = ["button", "link", "combobox", "checkbox", "table", "region", "dialog"];

const PAGES: readonly [string, string, RegExp][] = [
  ["flow", `/admin/flows/${FLOW_ID}`, /Defender XDR/],
  ["version", `/admin/flows/${FLOW_ID}/versions/2`, /version 2/],
  ["diff", `/admin/flows/${FLOW_ID}/diff?from=1&to=2`, /Compare versions/],
];

async function render(path: string, heading: RegExp, id = "admin2") {
  serveMe(["platform_admin"], [], id);
  serveFlows();
  const rendered = await renderApp(path, { entityDrawer: false });
  const main = screen.getByRole("main");
  await within(main).findByRole("heading", { level: 1, name: heading });
  await nestedQueriesSettled();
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

describe.each(["light", "dark"] as const)("flows views, %s theme", { timeout: 20_000 }, (theme) => {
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
      expect(id !== null && document.querySelector(`label[for="${id}"]`) !== null).toBe(true);
    }
    const ids = [...document.querySelectorAll("[id]")].map((element) => element.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const element of main.querySelectorAll("[aria-describedby], [aria-labelledby]")) {
      for (const attribute of ["aria-describedby", "aria-labelledby"]) {
        for (const ref of (element.getAttribute(attribute) ?? "").split(/\s+/).filter(Boolean)) {
          expect(document.getElementById(ref), `${attribute}=${ref}`).not.toBeNull();
        }
      }
    }
    expect(headingProblems(main)).toEqual([]);
    expect(main.querySelector("[style]")).toBeNull();
  });

  it("the promote dialog is named, described and takes focus", async () => {
    const { user, main } = await render(`/admin/flows/${FLOW_ID}/versions/2`, /version 2/);
    await within(main).findByText(/Markdown cell 0/);
    await user.click(within(main).getByRole("button", { name: "Promote to PROD" }));
    const dialog = screen.getByRole("dialog", { name: /Promote/ });
    expect(dialog.getAttribute("aria-modal")).toBe("true");
    expect(dialog.getAttribute("aria-describedby")).not.toBeNull();
    expect(dialog.contains(document.activeElement)).toBe(true);
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(document.activeElement?.textContent).toBe("Promote to PROD");
  });
});
