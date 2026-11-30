import { operations } from "@vibesoar/contracts-ts";
import { screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { renderApp } from "../shell/test/render";
import { apiUrl, server } from "../shell/test/server";
import { applyTheme } from "../shell/theme";
import { IN_FLIGHT_POLL_MS } from "./RunList";
import { me, RUN_INBOX_ITEM } from "./test/fixtures";

const TICKET = "SEC-INC-48213";

function serveInbox(items: unknown[]) {
  server.use(
    http.get(apiUrl("/approvals/inbox"), () => HttpResponse.json({ items, nextCursor: null })),
    http.get(apiUrl("/me"), () =>
      HttpResponse.json(me({ id: "msteiner", displayName: "M. Steiner", roles: ["approver"] })),
    ),
  );
}

async function openTicket() {
  const rendered = await renderApp(`/tickets/${TICKET}`);
  const rail = await screen.findByRole("complementary", { name: "Work item details" });
  return { ...rendered, rail };
}

function card(rail: HTMLElement, name: string): HTMLElement {
  return within(rail).getByRole("heading", { level: 2, name }).closest("section") as HTMLElement;
}

describe("next steps on the ticket page", () => {
  it("shows the suggestions and the catalog, and runs nothing from a click", async () => {
    serveInbox([]);
    const posted: unknown[] = [];
    server.use(
      http.post(apiUrl("/tickets/:ticketId/action-runs"), async ({ request }) => {
        posted.push(await request.json());
        return HttpResponse.json({}, { status: 500 });
      }),
    );
    const { user, rail } = await openTicket();
    const actions = await within(rail).findByRole("region", { name: "Actions" });
    expect(card(rail, "Next steps").contains(actions)).toBe(true);
    const all = await within(actions).findByRole("button", { name: "All actions…" });
    const suggested = within(actions).queryByRole("list", { name: "Suggested actions" });
    const first = suggested === null ? null : within(suggested).queryAllByRole("button").at(0);
    await user.click(first ?? all);
    expect(await screen.findByRole("dialog")).toBeTruthy();
    expect(posted).toEqual([]);
  });

  it("puts the decision panel first for whoever may decide a step on this work item", async () => {
    serveInbox([RUN_INBOX_ITEM, { ...RUN_INBOX_ITEM, ticketId: "SEC-INC-48240", subjectId: "x" }]);
    const sent: unknown[] = [];
    server.use(
      http.post(apiUrl("/approvals/:approvalId/decision"), async ({ request }) => {
        sent.push(await request.json());
        return HttpResponse.json(operations.decideApproval?.response as Record<string, unknown>);
      }),
    );
    const { user, rail } = await openTicket();
    const decision = await within(rail).findByRole("region", { name: "Your decision is needed" });
    const nextSteps = card(rail, "Next steps");
    expect(nextSteps.contains(decision)).toBe(true);
    const actions = within(nextSteps).getByRole("region", { name: "Actions" });
    const actionsFollowTheDecision =
      decision.compareDocumentPosition(actions) & Node.DOCUMENT_POSITION_FOLLOWING;
    expect(actionsFollowTheDecision).toBeTruthy();
    const thisWorkItemsRequestOnly = within(decision).getAllByRole("article");
    expect(thisWorkItemsRequestOnly).toHaveLength(1);
    await user.type(within(decision).getByRole("textbox"), "Checked both mailboxes.");
    await user.click(
      within(decision).getByRole("button", {
        name: "Approve Purge mail from mailboxes (SEC-INC-48213)",
      }),
    );
    await within(decision).findByText("You approved Purge mail from mailboxes (SEC-INC-48213).");
    expect(sent).toEqual([{ decision: "approve", note: "Checked both mailboxes." }]);
  });

  it("shows no decision panel when nothing on this work item waits for the user", async () => {
    serveInbox([{ ...RUN_INBOX_ITEM, ticketId: "SEC-INC-48240", subjectId: "x" }]);
    const { rail } = await openTicket();
    await within(rail).findByRole("region", { name: "Actions" });
    expect(within(rail).queryByRole("region", { name: "Your decision is needed" })).toBeNull();
  });
});

describe("recent runs on the ticket page", () => {
  it("is its own rail window after the other cards: one heading, no hide control (RD-022, ADR 0020 U2)", async () => {
    serveInbox([]);
    const { rail } = await openTicket();
    await waitFor(() => {
      const titles = within(rail)
        .getAllByRole("heading", { level: 2 })
        .map((h) => h.textContent);
      expect(titles[0]).toBe("Next steps");
      expect(titles.at(-1)).toBe("Recent runs");
    });
    const runs = within(rail).getByRole("region", { name: "Recent runs" });
    expect(await within(runs).findByText(/Requested by/)).toBeTruthy();
    expect(runs.getAttribute("data-window-id")).toBe("ticket.recent-runs");
    expect(within(runs).getAllByRole("heading")).toHaveLength(1);
    expect(within(runs).queryByRole("button", { name: /^Hide/ })).toBeNull();
    const actions = within(rail).getByRole("region", { name: "Actions" });
    expect(actions.contains(runs)).toBe(false);
  });

  it("shows a run's outcome once the worker finishes it, without a reload (FT-094)", async () => {
    serveInbox([]);
    const listed = operations.listActionRuns?.response as Record<string, unknown>[];
    const run = { ...listed[0], status: "queued", finishedAt: null };
    let asked = 0;
    server.use(
      http.get(apiUrl(`/tickets/${TICKET}/action-runs`), () => {
        asked += 1;
        return HttpResponse.json([asked < 3 ? run : { ...run, status: "succeeded" }]);
      }),
    );
    const { rail } = await openTicket();
    const runs = await within(rail).findByRole("region", { name: "Recent runs" });
    expect(await within(runs).findByText("Queued")).toBeTruthy();
    expect(await within(runs).findByText("Succeeded", {}, { timeout: 8000 })).toBeTruthy();
    expect(within(runs).queryByText("Queued")).toBeNull();
    const requestsOnceNothingIsInFlight = asked;
    await new Promise((resolve) => setTimeout(resolve, IN_FLIGHT_POLL_MS + 500));
    expect(asked).toBe(requestsOnceNothingIsInFlight);
  }, 15_000);

  it("is left out while the work item has no runs", async () => {
    serveInbox([]);
    server.use(http.get(apiUrl(`/tickets/${TICKET}/action-runs`), () => HttpResponse.json([])));
    const { rail } = await openTicket();
    await within(rail).findByRole("region", { name: "Actions" });
    await waitFor(() =>
      expect(within(rail).queryByRole("region", { name: "Recent runs" })).toBeNull(),
    );
  });
});

describe.each(["light", "dark"] as const)("runner sheet, %s theme", (theme) => {
  beforeEach(() => applyTheme(theme));
  afterEach(() => applyTheme("system"));

  it("is a labelled modal dialog whose controls all have names", async () => {
    serveInbox([]);
    const { user, rail } = await openTicket();
    await user.click(await within(rail).findByRole("button", { name: "All actions…" }));
    const catalog = screen.getByRole("dialog", { name: "All actions" });
    expect(catalog.getAttribute("aria-modal")).toBe("true");
    const greenTitleBarWithTheClose = catalog.querySelector(".titlebar-active");
    expect(greenTitleBarWithTheClose).not.toBeNull();
    expect(
      within(greenTitleBarWithTheClose as HTMLElement).getByRole("button", { name: "Close" }),
    ).toBeTruthy();
    const first = within(catalog)
      .getAllByRole("button")
      .find((b) => b.textContent !== "");
    if (first === undefined) throw new Error("empty catalog");
    await user.click(first);
    const runner = screen.getByRole("dialog", { name: /^Run: / });
    for (const role of ["button", "textbox", "combobox", "checkbox"]) {
      const all = within(runner).queryAllByRole(role);
      expect(within(runner).queryAllByRole(role, { name: /\S/ })).toHaveLength(all.length);
    }
    for (const control of runner.querySelectorAll("input, select, textarea")) {
      expect(runner.querySelector(`label[for="${control.id}"]`), control.id).not.toBeNull();
    }
    expect(document.documentElement.dataset.theme).toBe(theme);
  });
});
