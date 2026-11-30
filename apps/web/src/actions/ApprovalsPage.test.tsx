import { screen, waitFor, within } from "@testing-library/react";
import { operations } from "@vibesoar/contracts-ts";
import { http, HttpResponse } from "msw";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { appCatalogs, type Catalogs } from "../i18n";
import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";
import { applyTheme } from "../shell/theme";
import { request as peekRequest } from "../entities/test/workItems";
import { serveTicketStory } from "../ticket/test/fixtures";
import type { Approval, ApprovalInboxItem, Me } from "./queries";
import { approval, inboxItem, ISOLATE, me, run, RUN_INBOX_ITEM } from "./test/fixtures";

const RUN_ID = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d";
const APPROVER = me({ id: "nammann", displayName: "N. Ammann", roles: ["approver"] });

const MY_RUN = approval({
  id: "22222222-2222-4222-8222-222222222222",
  subjectType: "action_run",
  subjectId: RUN_ID,
  requestedBy: "nammann",
  approverGroupId: null,
});

function serve(
  items: ApprovalInboxItem[],
  session: Me | null = APPROVER,
  pending: Approval[] = [],
) {
  server.use(
    http.get(apiUrl("/approvals/inbox"), () => HttpResponse.json({ items, nextCursor: null })),
    http.get(apiUrl("/approvals"), () => HttpResponse.json({ items: pending, nextCursor: null })),
    http.get(apiUrl("/actions"), () => HttpResponse.json([ISOLATE])),
    http.get(apiUrl("/action-runs/:runId"), () =>
      HttpResponse.json(
        run({
          status: "waiting_for_approval",
          requestedBy: "nammann",
          targetDetails: [
            {
              entityId: "device:laptop-zh-0412",
              kind: "device",
              label: "LAPTOP-ZH-0412",
              ownerName: "Jana Meier",
            },
          ],
        }),
      ),
    ),
    http.get(apiUrl("/me"), () =>
      session === null
        ? HttpResponse.json({ code: "unavailable", message: "x" }, { status: 503 })
        : HttpResponse.json(session),
    ),
  );
}

interface Sent {
  path: string;
  body: unknown;
}

/** Records decisions on both endpoints; `status` other than 200 answers with an error. */
function recordDecisions(status = 200, code = "conflict") {
  const sent: Sent[] = [];
  const answer = async (request: Request, path: string, ok: () => Response) => {
    sent.push({ path, body: await request.json() });
    return status === 200 ? ok() : HttpResponse.json({ code, message: "x" }, { status });
  };
  server.use(
    http.post(apiUrl("/tickets/:ticketId/decision"), ({ request, params }) =>
      answer(request, `tickets/${String(params.ticketId)}`, () =>
        HttpResponse.json(operations.decideTicket?.response as Record<string, unknown>),
      ),
    ),
    http.post(apiUrl("/approvals/:approvalId/decision"), ({ request, params }) =>
      answer(request, `approvals/${String(params.approvalId)}`, () =>
        HttpResponse.json({
          ...approval({ id: String(params.approvalId), subjectType: "action_run" }),
          decision: "approve",
          approverId: "nammann",
          decidedAt: "2026-10-30T08:00:00Z",
        }),
      ),
    ),
  );
  return sent;
}

async function waiting() {
  return screen.findByRole("region", { name: "Waiting for a decision" });
}

describe("approvals inbox", () => {
  it("shows one card per request with everything needed to decide", async () => {
    serve([inboxItem()]);
    await renderApp("/approvals");
    expect((await screen.findByRole("heading", { level: 1 })).textContent).toBe("Approvals");
    const forYou = await waiting();
    expect(within(forYou).getByRole("heading", { level: 2 }).textContent).toBe(
      "Waiting for a decision",
    );
    expect(within(forYou).getByText("1 request")).toBeTruthy();
    const card = within(forYou).getByRole("article");
    const idOpensThePeekOverTheInbox = within(card).getByRole("link", { name: "ACC-REQ-48258" });
    expect(idOpensThePeekOverTheInbox.getAttribute("href")).toBe("/approvals?peek=ACC-REQ-48258");
    const text = card.textContent ?? "";
    for (const expected of [
      "Access request",
      "Medium risk",
      "Step 2 of 2",
      "Payments Hub: release payments for Jana Meier",
      "Requested byJana Meier",
      "ForJana Meier",
      "RequestPayments release (application role)",
      "The line manager, then the service or group owner",
      "Segregation of duties conflict",
      "payments-release must not be held together with payments-entry.",
      "Step 1 of 2: Line manager Approved by D. Roth on Oct 30, 2026, 9:15 AM",
      "Step 2 of 2: Service or group owner Your decision",
    ]) {
      expect(text).toContain(expected);
    }
    const steps = within(card).getByRole("list", { name: "Approval steps" });
    expect(within(steps).getAllByRole("listitem")[1]?.getAttribute("aria-current")).toBe("step");
  });

  it("summarises firewall rules, action runs and access sessions", async () => {
    serve([
      inboxItem({
        subjectId: "FW-REQ-48300",
        ticketId: "FW-REQ-48300",
        ticketType: "firewall_request",
        entitlement: null,
        sodConflicts: [],
        firewallRule: {
          sourceId: "zone:office-clients",
          sourceName: "Office-Clients",
          destinationId: "device:fs-zh01",
          destinationName: "FS-ZH01",
          service: "smb",
          environment: "PROD",
          temporaryUntil: "2026-12-31T23:00:00Z",
        },
        rule: "owner_then_team",
      }),
      RUN_INBOX_ITEM,
      inboxItem({
        subjectType: "access_session",
        subjectId: "44444444-4444-4444-8444-444444444444",
        approvalId: "55555555-5555-4555-8555-555555555555",
        ticketId: "SEC-INC-48213",
        ticketType: "incident",
        entitlement: null,
        sodConflicts: [],
        requestedForId: null,
        requestedForName: null,
        access: { targetEntityId: "device:fs-zh01", role: "local-admin" },
        rule: "access_session",
      }),
    ]);
    await renderApp("/approvals");
    const cards = within(await waiting()).getAllByRole("article");
    expect(cards).toHaveLength(3);
    const [fw, runCard, session] = cards.map((card) => card.textContent ?? "");
    expect(fw).toContain("SourceOffice-ClientsDestinationFS-ZH01ServiceSMB (445) · PROD");
    expect(fw).toContain("Temporary until Jan 1, 2027, 12:00 AM");
    expect(runCard).toContain("ActionPurge mail from mailboxes, 2 targets");
    expect(runCard).toContain("High risk");
    expect(session).toContain("Rolelocal-adminTarget");
  });

  it("approves a request ticket with one click through decideTicket", async () => {
    serve([inboxItem()]);
    const sent = recordDecisions();
    const { user } = await renderApp("/approvals");
    const forYou = await waiting();
    const note = within(forYou).getByRole("textbox", { name: "Note (required for a rejection)" });
    await user.type(note, "Owner agrees.");
    await user.click(within(forYou).getByRole("button", { name: "Approve ACC-REQ-48258" }));
    expect((await screen.findByText("You approved ACC-REQ-48258.")).getAttribute("role")).toBe(
      "status",
    );
    expect(sent).toEqual([
      { path: "tickets/ACC-REQ-48258", body: { decision: "approve", noteMd: "Owner agrees." } },
    ]);
  });

  it("explains a conflicting decision", async () => {
    serve([inboxItem()]);
    recordDecisions(409);
    const { user } = await renderApp("/approvals");
    const forYou = await waiting();
    await user.click(within(forYou).getByRole("button", { name: "Approve ACC-REQ-48258" }));
    expect((await within(forYou).findByRole("alert")).textContent).toContain(
      "This request changed in the meantime.",
    );
  });

  it("decides runs and sessions through decideApproval with the inbox's step", async () => {
    serve([RUN_INBOX_ITEM]);
    const sent = recordDecisions();
    const { user } = await renderApp("/approvals");
    const forYou = await waiting();
    const approve = within(forYou).getByRole("button", {
      name: "Approve Purge mail from mailboxes (SEC-INC-48213)",
    });
    await user.click(approve);
    const note = within(forYou).getByRole("textbox", {
      name: "Note (required for high risk and for a rejection)",
    });
    expect(note.getAttribute("aria-invalid")).toBe("true");
    expect(document.activeElement).toBe(note);
    expect(within(forYou).getByText("High risk: give a note for your approval.")).toBeTruthy();
    expect(sent).toEqual([]);
    await user.type(note, "Both mailboxes.");
    await user.click(approve);
    expect(
      (
        await screen.findByText("You approved Purge mail from mailboxes (SEC-INC-48213).")
      ).getAttribute("role"),
    ).toBe("status");
    expect(sent).toEqual([
      {
        path: `approvals/${RUN_INBOX_ITEM.approvalId ?? ""}`,
        body: { decision: "approve", note: "Both mailboxes." },
      },
    ]);
  });

  it("needs a reason to reject", async () => {
    serve([inboxItem()]);
    const sent = recordDecisions();
    const { user } = await renderApp("/approvals");
    const forYou = await waiting();
    await user.click(within(forYou).getByRole("button", { name: "Reject ACC-REQ-48258" }));
    expect(within(forYou).getByText("Give a reason for the rejection.")).toBeTruthy();
    expect(sent).toEqual([]);
  });

  it("offers a step-up link when the decision needs a fresh MFA", async () => {
    serve([RUN_INBOX_ITEM]);
    recordDecisions(401, "step_up_required");
    const { user } = await renderApp("/approvals");
    const forYou = await waiting();
    await user.type(within(forYou).getByRole("textbox"), "ok");
    await user.click(within(forYou).getByRole("button", { name: /^Approve/ }));
    const alert = await within(forYou).findByRole("alert");
    expect(alert.textContent).toContain("This decision needs a fresh MFA confirmation.");
    expect(within(alert).getByRole("link", { name: "Verify with MFA" }).getAttribute("href")).toBe(
      "/api/v1/auth/step-up?returnTo=%2Fapprovals",
    );
  });

  it("never offers a decision on the user's own request or the person it is for", async () => {
    serve([
      inboxItem({ requestedBy: "nammann" }),
      inboxItem({
        subjectId: "ACC-REQ-48259",
        ticketId: "ACC-REQ-48259",
        requestedForId: "nammann",
      }),
    ]);
    await renderApp("/approvals");
    const forYou = await waiting();
    expect(within(forYou).getAllByText(/You requested this/)).toHaveLength(2);
    expect(within(forYou).queryByRole("button", { name: /Approve/ })).toBeNull();
  });

  it("never offers a second step to the person who decided the first", async () => {
    serve([inboxItem()], me({ id: "droth", roles: ["employee"] }));
    await renderApp("/approvals");
    const forYou = await waiting();
    expect(within(forYou).queryByRole("button", { name: /Approve/ })).toBeNull();
  });

  it("offers no decisions while the session is unknown (deny by default)", async () => {
    serve([inboxItem()], null);
    await renderApp("/approvals");
    const forYou = await waiting();
    expect(await within(forYou).findByText(/Your session could not be loaded/)).toBeDefined();
    expect(within(forYou).queryByRole("button", { name: /Approve/ })).toBeNull();
  });

  it("lists the user's own pending requests apart, read only", async () => {
    serve([], APPROVER, [MY_RUN]);
    await renderApp("/approvals");
    const mine = await screen.findByRole("region", { name: "Your requests" });
    expect(await within(mine).findByText("Isolate device")).toBeDefined();
    expect(within(mine).getByText("LAPTOP-ZH-0412")).toBeDefined();
    expect(within(mine).getByText("device:laptop-zh-0412")).toBeDefined();
    expect(within(mine).getByText(/You requested this/)).toBeDefined();
    expect(screen.queryByRole("button", { name: /Approve|Reject/ })).toBeNull();
  });

  it("shows an empty state", async () => {
    serve([]);
    await renderApp("/approvals");
    expect(await screen.findByText("Nothing is waiting for your decision.")).toBeDefined();
    expect(screen.queryByRole("region", { name: "Your requests" })).toBeNull();
  });

  it("renders only catalog text (marked) or API data", async () => {
    serve([inboxItem(), RUN_INBOX_ITEM], APPROVER, [MY_RUN]);
    const base = appCatalogs();
    const marked: Catalogs = {
      ...base,
      en: Object.fromEntries(Object.entries(base.en).map(([key, text]) => [key, `⟦${text}⟧`])),
    };
    await renderApp("/approvals", { catalogs: marked });
    const main = screen.getByRole("main");
    await within(main).findByText("device:laptop-zh-0412");
    await within(main).findAllByRole("button", { name: /Approve/ });

    const apiData = new Set([
      "ACC-REQ-48258",
      "SEC-INC-48213",
      "Payments Hub: release payments for Jana Meier",
      "Malware contained on LAPTOP-ZH-0412",
      "Jana Meier",
      "R. Keller",
      "Isolate device",
      "LAPTOP-ZH-0412",
      "device:laptop-zh-0412",
      "Oct 29, 2026, 3:45 PM",
      ":",
    ]);
    const walker = document.createTreeWalker(main, NodeFilter.SHOW_TEXT);
    const offenders: string[] = [];
    for (let node = walker.nextNode(); node !== null; node = walker.nextNode()) {
      const text = node.textContent?.trim() ?? "";
      if (text !== "" && !text.includes("⟦") && !apiData.has(text)) offenders.push(text);
    }
    for (const element of main.querySelectorAll("[aria-label]")) {
      const value = element.getAttribute("aria-label") ?? "";
      if (!value.includes("⟦")) offenders.push(`aria-label=${value}`);
    }
    expect(offenders).toEqual([]);
  });
});

const PEEKED = { ...peekRequest, id: "ACC-REQ-48258", type: "access_request" as const };

/** Window controls: collapse and open over the page, never hide (ADR 0020 U2). */
function expectCollapseButNeverHide(forYou: HTMLElement) {
  expect(
    within(forYou).getByRole("button", { name: "Collapse Waiting for a decision" }),
  ).toBeTruthy();
  expect(within(forYou).queryByRole("button", { name: /^Hide/ })).toBeNull();
}

describe("approvals inbox as windows (RD-022)", () => {
  it("has the page header My work › Approvals and the inbox as a window of small request windows", async () => {
    serve([inboxItem(), RUN_INBOX_ITEM], APPROVER, [MY_RUN]);
    await renderApp("/approvals");
    const main = screen.getByRole("main");
    const crumbs = within(main).getByRole("navigation", { name: "Breadcrumb" });
    expect(
      within(crumbs)
        .getAllByRole("listitem")
        .map((li) => li.textContent),
    ).toEqual(["My work", "Approvals"]);
    expect(within(crumbs).getByText("Approvals").getAttribute("aria-current")).toBe("page");
    expect(within(main).getAllByRole("heading", { level: 1 })).toHaveLength(1);

    const forYou = await waiting();
    expect(forYou.getAttribute("data-window-id")).toBe("approvals.inbox");
    expectCollapseButNeverHide(forYou);
    const requestWindows = within(forYou).getAllByRole("article");
    expect(requestWindows).toHaveLength(2);
    expect(requestWindows[0]?.textContent).toMatch(/^Access requestStep 2 of 2Medium risk/);
    expect(requestWindows[1]?.textContent).toMatch(/^IncidentStep 1 of 1High risk/);
    const mine = await screen.findByRole("region", { name: "Your requests" });
    expect(mine.getAttribute("data-window-id")).toBe("approvals.mine");
    expect(within(mine).queryByRole("button", { name: /^Hide/ })).toBeNull();
  });

  it("opens a card's work item in the side peek; the list stays mounted underneath", async () => {
    serve([inboxItem(), RUN_INBOX_ITEM]);
    serveTicketStory({ ticket: PEEKED, sections: [] });
    const { user, router } = await renderApp("/approvals");
    const main = screen.getByRole("main");
    const forYou = await waiting();
    const card = within(forYou).getAllByRole("article")[0] as HTMLElement;
    main.scrollTop = 300;

    const link = within(card).getByRole("link", { name: "ACC-REQ-48258" });
    await user.click(link);
    const peek = await screen.findByRole("complementary", { name: PEEKED.title });
    expect(router.state.location.pathname).toBe("/approvals");
    expect(router.state.location.search).toEqual({ peek: "ACC-REQ-48258" });
    expect(card.isConnected).toBe(true);
    expect(main.scrollTop).toBe(300);
    const decisionInTheReadOnlyPeek = within(peek).queryByRole("button", {
      name: /^Approve|^Reject/,
    });
    expect(decisionInTheReadOnlyPeek).toBeNull();

    await user.keyboard("{Escape}");
    await waitFor(() =>
      expect(screen.queryByRole("complementary", { name: PEEKED.title })).toBeNull(),
    );
    expect(router.state.location.search).toEqual({});
    expect(card.isConnected).toBe(true);
    expect(main.scrollTop).toBe(300);
    expect(document.activeElement).toBe(link);
  });

  it("Back closes the peek and keeps the inbox as it was, with the note typed into a card", async () => {
    serve([inboxItem()]);
    serveTicketStory({ ticket: PEEKED, sections: [] });
    const { user, router } = await renderApp("/approvals");
    const main = screen.getByRole("main");
    const card = within(await waiting()).getByRole("article");
    const note = within(card).getByRole("textbox", { name: "Note (required for a rejection)" });
    await user.type(note, "Draft note.");
    main.scrollTop = 200;

    await user.click(within(card).getByRole("link", { name: "ACC-REQ-48258" }));
    await screen.findByRole("complementary", { name: PEEKED.title });
    router.history.back();
    await waitFor(() =>
      expect(screen.queryByRole("complementary", { name: PEEKED.title })).toBeNull(),
    );
    expect(router.state.location.pathname).toBe("/approvals");
    expect(card.isConnected).toBe(true);
    expect(main.scrollTop).toBe(200);
    expect((note as HTMLTextAreaElement).value).toBe("Draft note.");
  });

  it("links the caller's own requests to the peek as well, still without any button", async () => {
    serve([], APPROVER, [MY_RUN]);
    await renderApp("/approvals");
    const mine = await screen.findByRole("region", { name: "Your requests" });
    const ticketLink = await within(mine).findByRole("link", { name: "SEC-INC-48213" });
    expect(ticketLink.getAttribute("href")).toBe("/approvals?peek=SEC-INC-48213");
    const items = within(mine).getAllByRole("listitem");
    for (const item of items) {
      expect(within(item).queryAllByRole("button")).toHaveLength(0);
    }
  });
});

describe.each(["light", "dark"] as const)("approvals inbox, %s theme", (theme) => {
  beforeEach(() => applyTheme(theme));
  afterEach(() => applyTheme("system"));

  it("names every control, labels every field and keeps the heading order", async () => {
    serve([inboxItem(), RUN_INBOX_ITEM]);
    await renderApp("/approvals");
    const main = screen.getByRole("main");
    await within(main).findAllByRole("article");
    for (const role of ["button", "link", "textbox"]) {
      const all = within(main).queryAllByRole(role);
      expect(within(main).queryAllByRole(role, { name: /\S/ })).toHaveLength(all.length);
    }
    const levels = within(main)
      .getAllByRole("heading")
      .map((h) => Number(h.tagName.slice(1)));
    for (let i = 1; i < levels.length; i += 1) {
      expect((levels[i] ?? 0) - (levels[i - 1] ?? 0)).toBeLessThanOrEqual(1);
    }
    expect(document.documentElement.dataset.theme).toBe(theme);
  });
});
