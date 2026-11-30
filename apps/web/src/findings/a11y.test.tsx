import { screen, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";
import { FORM_TYPING_TIMEOUT_MS, serveMe, serveTicket, useFixedClock } from "./test/helpers";

beforeEach(useFixedClock);
afterEach(() => {
  vi.useRealTimers();
});

/**
 * Offline accessibility checks of the KN-026 views with their forms open: accessible
 * names, labelled controls, unique ids and valid references, heading order.
 */
function checkPage() {
  const main = screen.getByRole("main");
  for (const role of ["button", "link", "combobox", "tab", "tabpanel", "region", "group"]) {
    const all = within(main).queryAllByRole(role);
    expect(within(main).queryAllByRole(role, { name: /\S/ }).length, role).toBe(all.length);
  }
  for (const control of main.querySelectorAll("input, select, textarea")) {
    const id = control.getAttribute("id");
    const labelledBy = control.getAttribute("aria-labelledby");
    const label =
      (id === null ? null : document.querySelector(`label[for="${id}"]`)) ??
      control.closest("label") ??
      (labelledBy === null ? null : document.getElementById(labelledBy));
    expect(label?.textContent?.trim(), control.outerHTML).toBeTruthy();
  }
  const ids = [...document.querySelectorAll("[id]")].map((el) => el.id);
  expect(new Set(ids).size).toBe(ids.length);
  for (const attr of ["aria-labelledby", "aria-describedby", "aria-controls", "for"]) {
    for (const el of document.querySelectorAll(`[${attr}]`)) {
      for (const ref of (el.getAttribute(attr) ?? "").split(/\s+/).filter(Boolean)) {
        expect(document.getElementById(ref), `${attr}=${ref}`).not.toBeNull();
      }
    }
  }
  expect(main.querySelectorAll("h1")).toHaveLength(1);
  let previous = 1;
  for (const heading of main.querySelectorAll("h1, h2, h3, h4, h5, h6")) {
    const level = Number(heading.tagName.slice(1));
    expect(level, heading.textContent ?? "").toBeLessThanOrEqual(previous + 1);
    previous = level;
  }
  for (const el of document.querySelectorAll("[tabindex]")) {
    expect(Number(el.getAttribute("tabindex"))).toBeLessThanOrEqual(0);
  }
}

async function openWorkItem(id: string, type: string, state: string, region: string) {
  serveMe(["analyst_l2"]);
  serveTicket({ id, type, title: "Example work item", state });
  const rendered = await renderApp(`/tickets/${id}`);
  const panel = await screen.findByRole("region", { name: region });
  return { ...rendered, panel };
}

describe("KN-026 views accessibility", { timeout: FORM_TYPING_TIMEOUT_MS }, () => {
  it("security report triage with the conversion form", async () => {
    const { user, panel } = await openWorkItem(
      "SEC-RPT-50120",
      "security_report",
      "triage",
      "Triage",
    );
    await user.click(await within(panel).findByRole("button", { name: "Convert to incident" }));
    await user.click(within(panel).getByRole("button", { name: "Convert to incident" }));
    checkPage();
  });

  it("advisory with the children form", async () => {
    const { user, panel } = await openWorkItem(
      "SEC-ADV-50190",
      "threat_advisory",
      "applicable",
      "Applicability",
    );
    await within(panel).findByText("AA-1520");
    await user.click(
      await within(panel).findByRole("button", { name: "Create hunts and vulnerabilities" }),
    );
    checkPage();
  });

  it("finding with the edit form", async () => {
    const { user, panel } = await openWorkItem("SEC-FND-50140", "finding", "open", "Finding");
    await user.click(await within(panel).findByRole("button", { name: "Edit finding" }));
    await user.click(within(panel).getByRole("button", { name: "Add evidence" }));
    await user.clear(within(panel).getByLabelText("Remediation owner"));
    await user.click(within(panel).getByRole("button", { name: "Save finding" }));
    checkPage();
  });

  it("exception with the edit form", async () => {
    const { user, panel } = await openWorkItem(
      "SEC-EXC-50210",
      "security_exception",
      "assessing",
      "Exception",
    );
    await user.click(await within(panel).findByRole("button", { name: "Edit exception" }));
    await user.clear(within(panel).getByLabelText("Risk owner"));
    await user.click(within(panel).getByRole("button", { name: "Save exception" }));
    checkPage();
  });

  it("shift handovers with the write form", async () => {
    serveMe(["analyst_l1"]);
    server.use(
      http.get(apiUrl("/shift-handovers"), () =>
        HttpResponse.json({
          items: [
            {
              id: "c1e3a5f7-9b1d-4f3a-8c5e-7a9b1d3f5e7a",
              team: "soc-l2",
              shiftStart: "2026-10-29T22:00:00Z",
              shiftEnd: "2026-10-30T06:00:00Z",
              author: "avogel",
              notesMd: "Quiet night.",
              html: "<p>Quiet night.</p>",
              openItems: [{ ticketId: "SEC-INC-48213", kind: "open_case", note: "" }],
              createdAt: "2026-10-30T05:55:00Z",
            },
          ],
          nextCursor: null,
        }),
      ),
    );
    const { user } = await renderApp("/shift-handovers");
    await screen.findByRole("article");
    await user.click(await screen.findByRole("button", { name: "Write handover" }));
    await user.click(screen.getByRole("button", { name: "Add watch item or decision" }));
    await user.click(screen.getByRole("button", { name: "Publish handover" }));
    checkPage();
  });
});
