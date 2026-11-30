import { screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { serveMe } from "../findings/test/helpers";
import { FLOW_ID, serveFlows } from "../flows/test/fixtures";
import {
  INCIDENT,
  serveQueue,
  stopRecording,
  ticket as queueTicket,
} from "../queues/test/fixtures";
import { renderApp } from "../shell/test/render";
import { applyTheme } from "../shell/theme";
import { serveTicketStory, ticket } from "../ticket/test/fixtures";
import { serveCatalog } from "./test/fixtures";

/**
 * Offline accessibility checks of the LV-021 screens, in the light and the dark theme,
 * following src/shell/a11y.test.tsx: names, labels, unique ids and valid references, one
 * h1 and no skipped heading levels, no inline style. Covers the tag catalog, a work item
 * with the test item banner and tags, a list with test items shown, the version page's
 * content tests and the canary health on the admin home and the flows overview.
 */
const NAMED_ROLES = [
  "button",
  "link",
  "combobox",
  "checkbox",
  "switch",
  "table",
  "region",
  "dialog",
  "list",
];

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

function check(main: HTMLElement) {
  for (const role of NAMED_ROLES.filter((r) => r !== "list")) {
    const all = within(main).queryAllByRole(role);
    const named = within(main).queryAllByRole(role, { name: /\S/ });
    expect(named.length, role).toBe(all.length);
  }
  for (const control of main.querySelectorAll("input, select, textarea")) {
    const id = control.getAttribute("id");
    const labelled =
      (id !== null && document.querySelector(`label[for="${id}"]`) !== null) ||
      control.closest("label") !== null ||
      control.hasAttribute("aria-label") ||
      control.hasAttribute("aria-labelledby");
    expect(labelled, control.outerHTML).toBe(true);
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
  const decorativeIconsAndMarks = main.querySelectorAll("svg");
  for (const svg of decorativeIconsAndMarks) {
    expect(svg.getAttribute("aria-hidden"), "svg").toBe("true");
  }
  expect(headingProblems(main)).toEqual([]);
  expect(main.querySelector("[style]")).toBeNull();
}

const settle = () => new Promise((resolve) => setTimeout(resolve, 80));

afterEach(() => stopRecording());

describe.each(["light", "dark"] as const)(
  "LV-021 screens, %s theme",
  { timeout: 20_000 },
  (theme) => {
    beforeEach(() => applyTheme(theme));
    afterEach(() => applyTheme("system"));

    it("the tag catalog for a SOC lead", async () => {
      serveMe(["soc_lead"], ["soc-l2"], "pfrei");
      serveCatalog();
      await renderApp("/admin/tags", { entityDrawer: false });
      const main = screen.getByRole("main");
      await within(main).findByRole("region", { name: "Team tags" });
      await settle();
      check(main);
    });

    it("the edit dialog of a tag is named, described and takes focus", async () => {
      serveMe(["soc_lead"], ["soc-l2"], "pfrei");
      serveCatalog();
      const { user } = await renderApp("/admin/tags", { entityDrawer: false });
      await user.click(await screen.findByRole("button", { name: "Edit Third party" }));
      const dialog = screen.getByRole("dialog", { name: /Edit the tag/ });
      expect(dialog.getAttribute("aria-modal")).toBe("true");
      expect(dialog.getAttribute("aria-describedby")).not.toBeNull();
      expect(dialog.contains(document.activeElement)).toBe(true);
      await user.keyboard("{Escape}");
      expect(screen.queryByRole("dialog")).toBeNull();
    });

    it("a work item tagged testing and with team tags, picker open", async () => {
      serveCatalog();
      serveTicketStory({ ticket: { ...ticket, tags: ["testing", "third-party"] } });
      const { user } = await renderApp(`/tickets/${ticket.id}`, { entityDrawer: false });
      const main = screen.getByRole("main");
      await within(main).findByRole("heading", { level: 1, name: ticket.title });
      await within(main).findByText("Third party");
      await user.click(within(main).getByRole("button", { name: "Add tag" }));
      await settle();
      check(main);
      expect(within(main).getByRole("region", { name: "Test item" })).toBeTruthy();
    });

    it("a list with test items shown", async () => {
      serveCatalog();
      serveQueue({
        tickets: {
          "soc-l2": [
            { ...INCIDENT, tags: ["third-party"] },
            queueTicket({ id: "SEC-INC-48301", type: "incident", tags: ["testing"] }),
          ],
        },
      });
      await renderApp("/queues/soc-l2?testing=show", { entityDrawer: false });
      const main = screen.getByRole("main");
      await within(main).findByRole("link", { name: "SEC-INC-48301" });
      await settle();
      check(main);
    });

    it("the version page with its checklist, scenarios and shadow runs", async () => {
      serveMe(["platform_admin"], [], "admin2");
      serveFlows();
      await renderApp(`/admin/flows/${FLOW_ID}/versions/2`, { entityDrawer: false });
      const main = screen.getByRole("main");
      await within(main).findByText(/Every check passed/);
      await within(main).findByText(/Markdown cell 0/);
      await settle();
      check(main);
    });

    it("canary health on the admin home and the rollback dialog", async () => {
      serveMe(["platform_admin"], [], "admin2");
      serveFlows();
      const { user } = await renderApp("/", { entityDrawer: false });
      const main = screen.getByRole("main");
      const card = await within(main).findByRole("region", { name: "PROD canaries" });
      await within(card).findByRole("list", { name: /Steps of the last canary run/ });
      await settle();
      check(main);
      await user.click(within(card).getByRole("button", { name: /Roll back to v/ }));
      const dialog = screen.getByRole("dialog", { name: /Roll back/ });
      expect(dialog.getAttribute("aria-describedby")).not.toBeNull();
      expect(dialog.contains(document.activeElement)).toBe(true);
      await user.keyboard("{Escape}");
      expect(screen.queryByRole("dialog")).toBeNull();
      expect(document.activeElement?.textContent).toMatch(/Roll back to v/);
    });
  },
);
