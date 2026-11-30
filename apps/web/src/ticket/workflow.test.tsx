import { screen, waitFor, within } from "@testing-library/react";
import { schemas } from "@vibesoar/contracts-ts";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";
import { serveTicketStory, ticket, TICKET_ID, workflows } from "./test/fixtures";
import type { Ticket } from "./types";
import {
  allowedNextStates,
  allowedSeverities,
  isDowngrade,
  isFinalState,
  resolvePath,
  visibleTransitions,
  workflowFor,
} from "./workflow";

const incident = workflowFor(workflows, "incident");
const request = workflowFor(workflows, "firewall_request");
const task = workflowFor(workflows, "vulnerability");
const report = workflowFor(workflows, "security_report");

describe("workflow rules", () => {
  it("finds the workflow for a ticket type", () => {
    expect(incident?.id).toBe("incident");
    expect(workflowFor(workflows, "vulnerability")?.id).toBe("task");
    expect(workflowFor([], "incident")).toBeUndefined();
  });

  it("allows only states one transition away, in workflow order", () => {
    if (incident === undefined || request === undefined) throw new Error("fixture");
    expect(allowedNextStates(incident, "contained")).toEqual(["eradication"]);
    expect(allowedNextStates(incident, "in_progress")).toEqual(["contained", "resolved"]);
    expect(allowedNextStates(incident, "resolved")).toEqual(["in_progress"]);
    expect(allowedNextStates(request, "waiting_for_approval")).toEqual(["approved", "rejected"]);
    expect(allowedNextStates(request, "closed")).toEqual([]);
    expect(allowedNextStates(incident, "unknown")).toEqual([]);
  });

  it("offers every other severity until the workflow ends", () => {
    if (incident === undefined || request === undefined) throw new Error("fixture");
    expect(allowedSeverities(incident, ticket)).toEqual(["low", "medium", "critical"]);
    expect(isFinalState(request, "closed")).toBe(true);
    const closed = { ...ticket, type: "firewall_request", state: "closed" } as Ticket;
    expect(allowedSeverities(request, closed)).toEqual([]);
  });

  it("knows a downgrade", () => {
    expect(isDowngrade("high", "low")).toBe(true);
    expect(isDowngrade("high", "critical")).toBe(false);
    expect(isDowngrade("high", "high")).toBe(false);
    expect(isDowngrade(null, "low")).toBe(false);
  });

  it("never offers a decision outcome or a target with its own form as a state button (a leaver needs no approval; a report is converted or closed through the triage panel)", () => {
    if (request === undefined || report === undefined) throw new Error("fixture");
    const waiting = { type: "access_request", state: "waiting_for_approval" } as const;
    expect(allowedNextStates(request, waiting.state)).toEqual(["approved", "rejected"]);
    expect(visibleTransitions(request, waiting)).toEqual([]);
    const leaverNeedsNoApproval = { ...waiting, type: "leaver" } as const;
    expect(visibleTransitions(request, leaverNeedsNoApproval)).toEqual(["approved"]);
    expect(visibleTransitions(request, { type: "access_request", state: "approved" })).toEqual([
      "implemented",
    ]);
    expect(visibleTransitions(report, { type: "security_report", state: "new" })).toEqual([
      "triage",
    ]);
    expect(visibleTransitions(report, { type: "security_report", state: "triage" })).toEqual([]);
  });

  it("finds the remaining steps to resolve cases and tasks, never requests", () => {
    if (incident === undefined || request === undefined || task === undefined) {
      throw new Error("fixture");
    }
    expect(resolvePath(incident, { type: "incident", state: "contained" })).toEqual([
      "eradication",
      "recovery",
      "resolved",
    ]);
    expect(resolvePath(incident, { type: "incident", state: "in_progress" })).toEqual(["resolved"]);
    expect(resolvePath(incident, { type: "incident", state: "resolved" })).toEqual([]);
    expect(resolvePath(task, { type: "vulnerability", state: "open" })).toEqual([
      "in_progress",
      "resolved",
    ]);
    expect(resolvePath(request, { type: "firewall_request", state: "approved" })).toEqual([]);
  });
});

async function openTicket(path = `/tickets/${TICKET_ID}`) {
  const rendered = await renderApp(path);
  await screen.findByRole("heading", { level: 1 });
  return rendered;
}

async function waitUntilMeAnsweredAndTheHeaderSettled(): Promise<void> {
  await waitFor(() => expect(screen.queryByText("Loading workflow…")).toBeNull());
}

function options(select: HTMLElement) {
  return within(select)
    .getAllByRole("option")
    .map((option) => option.textContent);
}

describe("state and severity controls", () => {
  it("offer only the allowed transitions and severities", async () => {
    serveTicketStory();
    await openTicket();
    const group = await screen.findByRole("group", { name: "Change the state" });
    expect(
      within(group)
        .getAllByRole("button")
        .map((b) => b.textContent),
    ).toEqual(["Move to Eradication", "Resolve…"]);
    const severity = screen.getByLabelText("Severity", { selector: "select" });
    expect(options(severity)).toEqual(["Low", "Medium", "High", "Critical"]);
  });

  it("starts the severity control on the current severity, so nothing changes by accident", async () => {
    serveTicketStory();
    let requests = 0;
    server.use(
      http.patch(apiUrl(`/tickets/${TICKET_ID}`), () => {
        requests += 1;
        return HttpResponse.json(ticket);
      }),
    );
    const { user } = await openTicket();
    const severity = await screen.findByLabelText<HTMLSelectElement>("Severity", {
      selector: "select",
    });
    expect(severity.value).toBe("high");
    const button = screen.getByRole<HTMLButtonElement>("button", { name: "Change severity" });
    expect(button.disabled).toBe(true);
    await user.click(button);
    expect(requests).toBe(0);
  });

  it("changes the state through the transitions endpoint, and the new state's transitions replace the old ones", async () => {
    serveTicketStory();
    let body: unknown;
    server.use(
      http.post(apiUrl(`/tickets/${TICKET_ID}/transitions`), async ({ request: req }) => {
        body = await req.json();
        return HttpResponse.json({ ...ticket, state: "eradication" });
      }),
    );
    const { user } = await openTicket();
    await user.click(await screen.findByRole("button", { name: "Move to Eradication" }));
    await waitFor(() => expect(body).toEqual({ toState: "eradication" }));
    expect(await screen.findByRole("button", { name: "Move to Recovery" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Move to Eradication" })).toBeNull();
    const state = screen.getByText("State", { selector: "dt" }).nextElementSibling;
    expect(state?.textContent).toBe("Eradication");
  });

  it("changes the severity with a ticket update, keyboard only; an upgrade needs no confirmation and the control then sits on the new severity", async () => {
    serveTicketStory();
    let body: unknown;
    server.use(
      http.patch(apiUrl(`/tickets/${TICKET_ID}`), async ({ request: req }) => {
        body = await req.json();
        return HttpResponse.json({ ...ticket, priority: "critical" });
      }),
    );
    const { user } = await openTicket();
    const select = await screen.findByLabelText("Severity", { selector: "select" });
    await user.selectOptions(select, "critical");
    screen.getByRole("button", { name: "Change severity" }).focus();
    await user.keyboard("{Enter}");
    await waitFor(() => expect(body).toEqual({ priority: "critical" }));
    expect(screen.queryByRole("dialog")).toBeNull();
    await waitFor(() =>
      expect(
        screen.getByLabelText<HTMLSelectElement>("Severity", { selector: "select" }).value,
      ).toBe("critical"),
    );
  });

  it("asks for confirmation and a required reason before lowering the severity, sends nothing before it and keeps the severity on Cancel", async () => {
    serveTicketStory();
    const calls: string[] = [];
    let update: unknown;
    let comment: unknown;
    server.use(
      http.patch(apiUrl(`/tickets/${TICKET_ID}`), async ({ request: req }) => {
        calls.push("update");
        update = await req.json();
        return HttpResponse.json({ ...ticket, priority: "low" });
      }),
      http.post(apiUrl(`/tickets/${TICKET_ID}/comments`), async ({ request: req }) => {
        calls.push("comment");
        comment = await req.json();
        return HttpResponse.json({
          id: "6f1c2a90-4b6e-4d1a-9c55-2e8f0b6d4a13",
          ticketId: TICKET_ID,
          kind: "comment",
          actorId: "rkeller",
          textMd: "x",
          createdAt: "2026-10-27T09:00:00Z",
        });
      }),
    );
    const { user } = await openTicket();
    const select = await screen.findByLabelText("Severity", { selector: "select" });
    await user.selectOptions(select, "low");
    await user.click(screen.getByRole("button", { name: "Change severity" }));

    const dialog = await screen.findByRole("dialog", {
      name: "Lower the severity from High to Low?",
    });
    expect(calls).toEqual([]);
    const confirm = within(dialog).getByRole<HTMLButtonElement>("button", { name: "Lower to Low" });
    expect(confirm.disabled).toBe(true);
    expect(document.activeElement).toBe(within(dialog).getByLabelText("Reason"));

    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(calls).toEqual([]);

    await user.click(screen.getByRole("button", { name: "Change severity" }));
    const again = await screen.findByRole("dialog");
    await user.type(within(again).getByLabelText("Reason"), "Sandbox verdict was a false positive");
    await user.click(within(again).getByRole("button", { name: "Lower to Low" }));
    await waitFor(() => expect(calls).toEqual(["update", "comment"]));
    expect(update).toEqual({ priority: "low" });
    expect(comment).toMatchObject({
      textMd: "Severity lowered from High to Low. Reason: Sandbox verdict was a false positive",
    });
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  });

  it("closes the downgrade dialog with Escape without a change", async () => {
    serveTicketStory();
    let requests = 0;
    server.use(
      http.patch(apiUrl(`/tickets/${TICKET_ID}`), () => {
        requests += 1;
        return HttpResponse.json(ticket);
      }),
    );
    const { user } = await openTicket();
    await user.selectOptions(
      await screen.findByLabelText("Severity", { selector: "select" }),
      "medium",
    );
    await user.click(screen.getByRole("button", { name: "Change severity" }));
    await screen.findByRole("dialog");
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(requests).toBe(0);
  });

  it("explains a rejected transition (409 invalid_transition)", async () => {
    serveTicketStory();
    server.use(
      http.post(apiUrl(`/tickets/${TICKET_ID}/transitions`), () =>
        HttpResponse.json(
          {
            code: "invalid_transition",
            message: "invalid transition",
            details: {
              fromState: "contained",
              toState: "eradication",
              allowedNextStates: ["eradication"],
            },
          },
          { status: 409 },
        ),
      ),
    );
    const { user } = await openTicket();
    await user.click(await screen.findByRole("button", { name: "Move to Eradication" }));
    expect((await screen.findByRole("alert")).textContent).toContain("no longer allowed");
  });

  it("resolves through every remaining step, one audited call each, in order", async () => {
    serveTicketStory();
    const bodies: unknown[] = [];
    server.use(
      http.post(apiUrl(`/tickets/${TICKET_ID}/transitions`), async ({ request: req }) => {
        const body = (await req.json()) as { toState: string };
        bodies.push(body);
        return HttpResponse.json({ ...ticket, state: body.toState });
      }),
    );
    const { user } = await openTicket();
    await user.click(await screen.findByRole("button", { name: "Resolve…" }));
    const dialog = await screen.findByRole("dialog", { name: `Resolve ${TICKET_ID}?` });
    expect(
      within(dialog)
        .getAllByRole("listitem")
        .map((li) => li.textContent),
    ).toEqual(["Eradication", "Recovery", "Resolved"]);
    expect(bodies).toEqual([]);
    await user.type(within(dialog).getByLabelText(/Resolution note/), "Reimaged, password reset.");
    await user.click(within(dialog).getByRole("button", { name: "Move to Resolved" }));
    await waitFor(() =>
      expect(bodies).toEqual([
        { toState: "eradication" },
        { toState: "recovery" },
        { toState: "resolved", noteMd: "Reimaged, password reset." },
      ]),
    );
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  });

  it("stops resolving at the first refusal and says which steps were saved", async () => {
    serveTicketStory();
    const states: string[] = [];
    server.use(
      http.post(apiUrl(`/tickets/${TICKET_ID}/transitions`), async ({ request: req }) => {
        const { toState } = (await req.json()) as { toState: string };
        states.push(toState);
        if (toState === "recovery") {
          return HttpResponse.json({ code: "forbidden", message: "x" }, { status: 403 });
        }
        return HttpResponse.json({ ...ticket, state: toState });
      }),
    );
    const { user } = await openTicket();
    await user.click(await screen.findByRole("button", { name: "Resolve…" }));
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("button", { name: "Move to Resolved" }));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toBe(
      "Stopped before Recovery: You are not allowed to change this work item. Saved before that: Eradication.",
    );
    expect(states).toEqual(["eradication", "recovery"]);
  });

  it('asks before a single step closes the work item: no "Resolve…", the direct button asks', async () => {
    serveTicketStory({ ticket: { ...ticket, state: "in_progress" } });
    const bodies: unknown[] = [];
    server.use(
      http.post(apiUrl(`/tickets/${TICKET_ID}/transitions`), async ({ request: req }) => {
        bodies.push(await req.json());
        return HttpResponse.json({ ...ticket, state: "resolved" });
      }),
    );
    const { user } = await openTicket();
    const group = await screen.findByRole("group", { name: "Change the state" });
    expect(
      within(group)
        .getAllByRole("button")
        .map((b) => b.textContent),
    ).toEqual(["Move to Contained", "Move to Resolved"]);
    await user.click(within(group).getByRole("button", { name: "Move to Resolved" }));
    const dialog = await screen.findByRole("dialog", { name: `Move ${TICKET_ID} to Resolved?` });
    expect(bodies).toEqual([]);
    await user.click(within(dialog).getByRole("button", { name: "Move to Resolved" }));
    await waitFor(() => expect(bodies).toEqual([{ toState: "resolved" }]));
  });

  it("leaves the decision of a waiting request to the approvers", async () => {
    const waiting: Ticket = schemas.GetTicketResponse.parse({
      ...ticket,
      id: "ACC-REQ-48258",
      type: "access_request",
      state: "waiting_for_approval",
      sla: [],
    });
    serveTicketStory({ ticket: waiting, sections: [] });
    await openTicket("/tickets/ACC-REQ-48258");
    expect(await screen.findByText(/decided by the approvers/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Move to Approved" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Move to Rejected" })).toBeNull();
  });

  it("locks state and severity at the end of the workflow", async () => {
    const closed: Ticket = schemas.GetTicketResponse.parse({
      ...ticket,
      id: "FW-REQ-31402",
      type: "firewall_request",
      title: "SMB access to FS-ZH01 for Finance",
      state: "closed",
      sla: [],
    });
    serveTicketStory({ ticket: closed, sections: [] });
    await openTicket("/tickets/FW-REQ-31402");
    expect(await screen.findByText(/The workflow ends here/)).toBeTruthy();
    expect(screen.getByText(/Severity is fixed/)).toBeTruthy();
    expect(screen.queryByRole("group", { name: "Change the state" })).toBeNull();
  });

  it("is read only when the workflow is unavailable", async () => {
    serveTicketStory();
    server.use(
      http.get(apiUrl("/workflows"), () =>
        HttpResponse.json({ code: "unavailable", message: "x" }, { status: 503 }),
      ),
    );
    await openTicket();
    expect(await screen.findByText(/The workflow is unavailable/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Move to Eradication" })).toBeNull();
  });
});

describe("who sees the state and severity controls (NFR-04)", () => {
  function serveMe(user: { id: string; roles: string[]; groupIds?: string[] }) {
    server.use(
      http.get(apiUrl("/me"), () =>
        HttpResponse.json({
          user: { displayName: user.id, ...user },
          expiresAt: "2099-10-27T09:30:00Z",
          idleExpiresAt: "2099-10-27T08:05:00Z",
          stepUpAt: null,
        }),
      ),
    );
  }

  it.each([
    ["auditor", { id: "auditor1", roles: ["auditor"], groupIds: ["internal-audit"] }],
    ["approver", { id: "msteiner", roles: ["approver"], groupIds: ["network-security"] }],
    ["platform admin", { id: "admin1", roles: ["platform_admin"], groupIds: ["soc-l2"] }],
    ["analyst outside the group", { id: "avogel", roles: ["analyst_l1"], groupIds: ["soc-l1"] }],
  ])("hides them from the %s", async (_name, user) => {
    serveTicketStory();
    serveMe(user);
    await openTicket();
    await screen.findByRole("heading", { level: 1 });
    await waitUntilMeAnsweredAndTheHeaderSettled();
    expect(screen.queryByRole("group", { name: "Change the state" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Move to Eradication" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Change severity" })).toBeNull();
  });

  it("shows them to the assignee even outside the group", async () => {
    serveTicketStory();
    serveMe({ id: "rkeller", roles: ["analyst_l2"], groupIds: [] });
    await openTicket();
    expect(await screen.findByRole("button", { name: "Move to Eradication" })).toBeTruthy();
  });

  it("decides from the roles and scope (unit)", async () => {
    const { mayWorkTicket } = await import("./WorkflowControls");
    const member = { id: "x", roles: ["analyst_l1"], groupIds: ["soc-l2"] };
    expect(mayWorkTicket(member, ticket)).toBe(true);
    expect(mayWorkTicket({ ...member, roles: ["auditor"] }, ticket)).toBe(false);
    expect(mayWorkTicket({ ...member, groupIds: [] }, ticket)).toBe(false);
    expect(mayWorkTicket(undefined, ticket)).toBe(false);
  });
});
