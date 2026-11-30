import { operations } from "@vibesoar/contracts-ts";
import { screen, within } from "@testing-library/react";
import { http, HttpResponse, type JsonBodyType } from "msw";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { serveMe } from "../findings/test/helpers";
import { FLOW_ID, serveFlows } from "../flows/test/fixtures";
import { renderApp } from "../shell/test/render";
import { apiUrl, server } from "../shell/test/server";
import { applyTheme } from "../shell/theme";
import { serveTicketStory, TICKET_ID } from "../ticket/test/fixtures";

const NAMED_ROLES = [
  "button",
  "link",
  "combobox",
  "checkbox",
  "table",
  "region",
  "dialog",
  "article",
  "spinbutton",
];

/**
 * Offline accessibility checks of the LY-021 views in the light and the dark theme: Admin →
 * Layers, Admin → Flows' bands, the flow page's counts and reprocessing, the reprocess,
 * recorded shadow and deactivate dialogs, the Lineage panel and the raw view. Names,
 * labels, unique ids, references that resolve, one h1 and no skipped heading level, no
 * inline style; dialogs named, described and holding focus.
 */
function check(root: HTMLElement): void {
  for (const role of NAMED_ROLES) {
    const all = within(root).queryAllByRole(role);
    const named = within(root).queryAllByRole(role, { name: /\S/ });
    expect(named.length, role).toBe(all.length);
  }
  for (const control of root.querySelectorAll("input, select, textarea")) {
    const id = control.getAttribute("id");
    expect(id !== null && document.querySelector(`label[for="${id}"]`) !== null, id ?? "").toBe(
      true,
    );
  }
  const ids = [...document.querySelectorAll("[id]")].map((element) => element.id);
  expect(new Set(ids).size).toBe(ids.length);
  for (const element of document.querySelectorAll(
    "[aria-describedby], [aria-labelledby], [aria-controls]",
  )) {
    for (const attribute of ["aria-describedby", "aria-labelledby", "aria-controls"]) {
      for (const ref of (element.getAttribute(attribute) ?? "").split(/\s+/).filter(Boolean)) {
        expect(document.getElementById(ref), `${attribute}=${ref}`).not.toBeNull();
      }
    }
  }
  expect(document.querySelector("[style]")).toBeNull();
}

async function expectTabToStayInside(
  dialog: HTMLElement,
  user: Awaited<ReturnType<typeof renderApp>>["user"],
): Promise<void> {
  for (let i = 0; i < 6; i += 1) {
    await user.tab();
    expect(dialog.contains(document.activeElement)).toBe(true);
  }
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

const settle = () => new Promise((resolve) => setTimeout(resolve, 60));
const main = () => screen.getByRole("main");

function serveExternal(): void {
  const detail = operations["getLayerBackend"]?.response as { backend: JsonBodyType };
  const builtin = (operations["listLayerBackends"]?.response as JsonBodyType[])[0];
  server.use(
    http.get(apiUrl("/layers/backends"), () =>
      HttpResponse.json([builtin, detail.backend] as JsonBodyType),
    ),
  );
}

function expectDialog(name: RegExp): HTMLElement {
  const dialog = screen.getByRole("dialog", { name });
  expect(dialog.getAttribute("aria-modal")).toBe("true");
  expect(dialog.getAttribute("aria-describedby")).not.toBeNull();
  expect(dialog.contains(document.activeElement)).toBe(true);
  check(dialog);
  return dialog;
}

describe.each(["light", "dark"] as const)(
  "LY-021 views, %s theme",
  { timeout: 30_000 },
  (theme) => {
    beforeEach(() => applyTheme(theme));
    afterEach(() => applyTheme("system"));

    it("Admin → Layers and the deactivate dialog", async () => {
      serveExternal();
      serveMe(["platform_admin"], [], "admin2");
      const { user } = await renderApp("/admin/layers", { entityDrawer: false });
      await within(main()).findByRole("article", { name: "Backend databricks" });
      await within(main()).findByRole("table", { name: /Activations and deactivations/ });
      await settle();
      check(main());
      expect(headingProblems(main())).toEqual([]);
      const open = within(main()).getByRole("button", { name: "Deactivate databricks" });
      await user.click(open);
      expectDialog(/Deactivate the backend/);
      await user.keyboard("{Escape}");
      expect(screen.queryByRole("dialog")).toBeNull();
      expect(document.activeElement).toBe(open);
    });

    it("the flow page and the reprocess dialog", async () => {
      serveMe(["platform_admin"], [], "admin1");
      serveFlows();
      const { user } = await renderApp(`/admin/flows/${FLOW_ID}`, { entityDrawer: false });
      const section = await within(main()).findByRole("region", {
        name: "Reprocessing rejected items",
      });
      await within(section).findByRole("table");
      await settle();
      check(main());
      expect(headingProblems(main())).toEqual([]);
      await user.click(within(section).getByRole("button", { name: "Reprocess rejected items" }));
      expectDialog(/Reprocess rejected items of/);
    });

    it("the SOC lead's approval dialog", async () => {
      serveMe(["soc_lead"], [], "kzimmermann");
      serveFlows();
      server.use(
        http.get(apiUrl(`/flows/${FLOW_ID}/reprocess-runs`), () =>
          HttpResponse.json({
            items: [
              {
                id: "5d7f9b1c-3e5a-4c7e-8a9b-0d2f4b6d8f1a",
                flowId: FLOW_ID,
                flowVersion: 1,
                windowFrom: "2026-10-27T00:00:00Z",
                windowTo: "2026-10-28T00:00:00Z",
                reasonCode: "vendor_schema_change",
                justification: "The vendor renamed the severity field; bank change CHG-48292.",
                status: "requested",
                requestedBy: "admin1",
                requestedAt: "2026-10-28T08:00:00Z",
              },
            ],
            nextCursor: null,
          }),
        ),
      );
      const { user } = await renderApp(`/admin/flows/${FLOW_ID}`, { entityDrawer: false });
      const approve = await within(main()).findByRole("button", {
        name: "Approve the reprocess request of admin1",
      });
      await settle();
      check(main());
      await user.click(approve);
      expectDialog(/Approve reprocessing/);
    });

    it("the recorded shadow dialog", async () => {
      serveMe(["platform_admin"], [], "admin2");
      serveFlows();
      const { user } = await renderApp(`/admin/flows/${FLOW_ID}/versions/2`, {
        entityDrawer: false,
      });
      const button = await within(main()).findByRole("button", {
        name: "Shadow run on recorded batches",
      });
      await user.click(button);
      expectDialog(/on recorded batches/);
    });

    it("the Lineage panel and the raw view", async () => {
      serveMe(["incident_responder"], ["soc-l2"], "rkeller");
      serveTicketStory();
      const { user } = await renderApp(`/tickets/${TICKET_ID}`, { entityDrawer: false });
      const panel = await screen.findByRole("region", { name: "Lineage" });
      const toggle = within(panel).getByRole("button", { name: "Show lineage" });
      await user.click(toggle);
      expect(toggle.getAttribute("aria-expanded")).toBe("true");
      await within(panel).findByRole("table", { name: /Signals and the Bronze items/ });
      await settle();
      check(panel);
      expect(headingProblems(main())).toEqual([]);
      for (const region of within(panel).getAllByRole("region")) {
        expect(region.getAttribute("tabindex")).toBe("0");
      }
      const open = within(panel).getByRole("button", { name: /Open the raw item/ });
      await user.click(open);
      const dialog = screen.getByRole("dialog", { name: "Raw item" });
      await within(dialog).findByLabelText("Raw payload");
      expect(dialog.getAttribute("aria-modal")).toBe("true");
      expect(dialog.contains(document.activeElement)).toBe(true);
      check(dialog);
      await expectTabToStayInside(dialog, user);
      await user.keyboard("{Escape}");
      expect(document.activeElement).toBe(open);
    });
  },
);
