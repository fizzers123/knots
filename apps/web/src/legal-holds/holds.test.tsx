import { screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { apiError, capture, serveMe, serveTicket } from "../findings/test/helpers";
import { renderApp } from "../shell/test/render";
import { apiUrl, server } from "../shell/test/server";

/**
 * The legal hold panel and page (AN-025, ADR 0029 IR7, on AN-024's routes): the banner on
 * a held work item for its readers (id, since when, a waiting release; never Legal's
 * reference or reason, and no hold read), each hold in full for the auditor (read only) and
 * for Legal (tasks, release with four-eyes: never the requester, never the orderer), the
 * order form, each refusal by its code, and the insider outage on a release.
 */
const INCIDENT = {
  id: "SEC-INC-48198",
  type: "incident",
  title: "DLP: client list copied to removable media",
  state: "in_progress",
  classification: "confidential",
  assignmentGroupId: "soc-l2",
};
const BANNER = { id: "LH-3", since: "2026-11-02T09:00:00Z", releaseRequested: false };
const TASK_ID = "3a849da2-b1c5-46d7-92e3-6d7e8f90a1b8";
const REASON = "Legal's matter on the client list requires the evidence to be kept.";

function hold(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: "LH-3",
    legalReference: "LH-2026-019",
    reason: REASON,
    status: "active",
    orderedBy: "ylang",
    orderedAt: "2026-11-02T09:00:00Z",
    ticketIds: ["SEC-INC-48198", "SEC-ITP-48401"],
    objectCounts: { ticket: 2, signal: 1, bronze_row: 3 },
    tasks: [
      {
        id: TASK_ID,
        product: "exchange",
        objectRef: "Subject A's mailbox",
        createdBy: "ylang",
        createdAt: "2026-11-02T09:05:00Z",
      },
    ],
    release: null,
    releasedAt: null,
    ...overrides,
  };
}

const RELEASE_PENDING = {
  status: "release_requested",
  release: {
    id: "4b95aeb3-c2d6-47e8-a3f4-7e8f90a1b2c9",
    requestedBy: "ylang",
    requestedAt: "2026-11-10T09:00:00Z",
    reason: "Legal's matter is closed; the evidence may follow normal retention.",
  },
};

function serveHolds(items: Record<string, unknown>[]): string[] {
  const asked: string[] = [];
  server.use(
    http.get(apiUrl("/legal-holds"), ({ request }) => {
      asked.push(new URL(request.url).searchParams.toString());
      return HttpResponse.json({ items, nextCursor: null });
    }),
  );
  return asked;
}

async function openTicket(
  who: { id: string; roles: string[]; groups: string[] },
  holds = [hold()],
) {
  serveMe(who.roles, who.groups, who.id);
  server.use(
    http.get(apiUrl(`/tickets/${INCIDENT.id}`), () =>
      HttpResponse.json({
        descriptionMd: "",
        priority: "high",
        cidFields: [],
        assigneeId: null,
        requesterId: null,
        parentId: null,
        createdAt: "2026-10-27T07:42:00Z",
        updatedAt: "2026-10-27T08:05:00Z",
        slaPolicyId: null,
        sla: [],
        ...INCIDENT,
        legalHolds: [BANNER],
      }),
    ),
  );
  const asked = serveHolds(holds);
  const rendered = await renderApp(`/tickets/${INCIDENT.id}`);
  const panel = await screen.findByTestId("legal-hold-panel");
  return { ...rendered, panel, asked };
}

async function openPage(who: { id: string; roles: string[]; groups: string[] }, holds = [hold()]) {
  serveMe(who.roles, who.groups, who.id);
  const asked = serveHolds(holds);
  const rendered = await renderApp("/legal-holds");
  return { ...rendered, asked };
}

const RKELLER = { id: "rkeller", roles: ["analyst_l2"], groups: ["soc-l2"] };
const AWEBER = { id: "aweber", roles: ["auditor"], groups: [] };
const YLANG = { id: "ylang", roles: ["legal_counsel"], groups: ["legal"] };
const MKESSLER = { id: "mkessler", roles: ["legal_counsel"], groups: ["legal"] };

describe("the hold panel on a held work item", { timeout: 20_000 }, () => {
  it("shows the work item's readers the banner only, without reading the hold", async () => {
    const { panel, asked } = await openTicket(RKELLER);
    expect(within(panel).getByText("LH-3")).toBeTruthy();
    expect(within(panel).getByText(/Legal holds the evidence of this work item/)).toBeTruthy();
    expect(panel.querySelector("time")?.getAttribute("dateTime")).toBe(BANNER.since);
    expect(panel.textContent).not.toContain("LH-2026-019");
    expect(panel.textContent).not.toContain(REASON);
    expect(asked).toEqual([]);
  });

  it("shows the auditor each hold in full, read only", async () => {
    const { panel, asked } = await openTicket(AWEBER);
    const card = await within(panel).findByRole("article", { name: "Legal hold LH-3" });
    expect(within(card).getByText("LH-2026-019")).toBeTruthy();
    expect(within(card).getByText(REASON)).toBeTruthy();
    expect(within(card).getByText("Raw rows: 3")).toBeTruthy();
    expect(within(card).getByText("Not confirmed yet")).toBeTruthy();
    expect(within(card).getByRole("link", { name: "SEC-ITP-48401" }).getAttribute("href")).toBe(
      "/insider-cases/SEC-ITP-48401",
    );
    expect(within(card).queryByRole("button")).toBeNull();
    expect(asked).toEqual([`ticketId=${INCIDENT.id}&limit=50`]);
  });

  it("shows nothing on a work item without a hold", async () => {
    serveMe(RKELLER.roles, RKELLER.groups, RKELLER.id);
    serveTicket(INCIDENT);
    await renderApp(`/tickets/${INCIDENT.id}`);
    await screen.findByText(INCIDENT.title);
    expect(screen.queryByTestId("legal-hold-panel")).toBeNull();
  });
});

describe("Legal's holds page", { timeout: 20_000 }, () => {
  it("adds and confirms an external hold", async () => {
    const added = capture("post", "/legal-holds/LH-3/tasks", 200, hold());
    const confirmed = capture("post", `/legal-holds/LH-3/tasks/${TASK_ID}/confirm`, 200, hold());
    const { user } = await openPage(YLANG);
    const card = await screen.findByRole("article", { name: "Legal hold LH-3" });
    const confirm = within(card).getByRole("form", { name: "Confirm" });
    await user.type(within(confirm).getByLabelText("The product's reference"), "EXO-LH-7781");
    await user.click(within(confirm).getByRole("button", { name: "Confirm" }));
    await waitFor(() =>
      expect(confirmed.bodies).toEqual([{ productReference: "EXO-LH-7781", note: "" }]),
    );
    const add = within(card).getByRole("form", { name: "Add an external hold" });
    await user.type(within(add).getByLabelText("Product (id)"), "onedrive");
    await user.type(within(add).getByLabelText(/What to hold/), "Subject A's OneDrive");
    await user.click(within(add).getByRole("button", { name: "Add an external hold" }));
    await waitFor(() =>
      expect(added.bodies).toEqual([{ product: "onedrive", objectRef: "Subject A's OneDrive" }]),
    );
  });

  it("requests a release with a reason", async () => {
    const asked = capture("post", "/legal-holds/LH-3/release", 200, hold(RELEASE_PENDING));
    const { user } = await openPage(YLANG);
    const card = await screen.findByRole("article", { name: "Legal hold LH-3" });
    await user.click(within(card).getByRole("button", { name: "Request the release" }));
    const form = within(card).getByRole("form", { name: "Request the release" });
    await user.type(
      within(form).getByLabelText("Reason"),
      "Legal's matter is closed; the evidence may follow normal retention.",
    );
    await user.click(within(form).getByRole("button", { name: "Request the release" }));
    await waitFor(() =>
      expect(asked.bodies).toEqual([
        { reason: "Legal's matter is closed; the evidence may follow normal retention." },
      ]),
    );
  });

  it("four-eyes: a second counsel decides the release, the requester and orderer cannot", async () => {
    const decided = capture("post", "/legal-holds/LH-3/release/decision", 200, hold());
    const { user } = await openPage(MKESSLER, [hold(RELEASE_PENDING)]);
    const card = await screen.findByRole("article", { name: "Legal hold LH-3" });
    expect(within(card).getByText(/Waits for a second person/)).toBeTruthy();
    const group = within(card).getByRole("group", { name: "Decide the release" });
    await user.click(within(group).getByRole("button", { name: "Release the hold" }));
    await waitFor(() => expect(decided.bodies).toEqual([{ decision: "approve", note: "" }]));
  });

  it("offers the requester of the release, who ordered the hold, no decision", async () => {
    await openPage(YLANG, [hold(RELEASE_PENDING)]);
    const card = await screen.findByRole("article", { name: "Legal hold LH-3" });
    expect(within(card).queryByRole("group", { name: "Decide the release" })).toBeNull();
    expect(within(card).queryByRole("button", { name: "Request the release" })).toBeNull();
  });

  it.each([
    [403, "hold_orderer", "You ordered this hold, so another person decides its release."],
    [403, "release_requester", "You asked for this release, so another person decides it."],
    [409, "no_open_release", "No release waits for a decision."],
    [
      503,
      "insider_config_unavailable",
      "Not available right now: this hold covers an insider case and the insider configuration cannot be loaded.",
    ],
  ])("explains a refused release decision (%s %s) by its code", async (status, reason, text) => {
    capture(
      "post",
      "/legal-holds/LH-3/release/decision",
      status,
      apiError(status === 503 ? "internal" : "forbidden", "server text u10227", { reason }),
    );
    const { user } = await openPage(MKESSLER, [hold(RELEASE_PENDING)]);
    const card = await screen.findByRole("article", { name: "Legal hold LH-3" });
    await user.click(within(card).getByRole("button", { name: "Keep the hold" }));
    expect((await within(card).findByRole("alert")).textContent).toBe(text);
    expect(card.textContent).not.toContain("server text");
  });

  it("orders a hold over work items by id, with children and links", async () => {
    const ordered = capture("post", "/legal-holds", 201, hold());
    const { user } = await openPage(YLANG, []);
    expect(await screen.findByText("No legal hold matches.")).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Order a legal hold" }));
    const form = screen.getByRole("form", { name: "Order a legal hold" });
    await user.type(within(form).getByLabelText("Legal's reference"), "LH-2026-019");
    await user.type(within(form).getByLabelText("Reason"), REASON);
    await user.type(within(form).getByLabelText(/Work items/), "SEC-INC-48198, SEC-ITP-48401");
    await user.click(within(form).getByRole("button", { name: "Order the hold" }));
    await waitFor(() =>
      expect(ordered.bodies).toEqual([
        {
          legalReference: "LH-2026-019",
          reason: REASON,
          ticketIds: ["SEC-INC-48198", "SEC-ITP-48401"],
          includeChildren: true,
          includeLinks: true,
        },
      ]),
    );
    expect((await screen.findByText(/Legal hold ordered/)).textContent).toContain("LH-3");
  });

  it("refuses an order that would hold too much, by its code", async () => {
    capture("post", "/legal-holds", 409, apiError("conflict", "x", { reason: "hold_too_large" }));
    const { user } = await openPage(YLANG, []);
    await user.click(await screen.findByRole("button", { name: "Order a legal hold" }));
    const form = screen.getByRole("form", { name: "Order a legal hold" });
    await user.type(within(form).getByLabelText("Legal's reference"), "LH-2026-020");
    await user.type(within(form).getByLabelText("Reason"), REASON);
    await user.type(within(form).getByLabelText(/Work items/), "SEC-INC-48198");
    await user.click(within(form).getByRole("button", { name: "Order the hold" }));
    expect((await within(form).findByRole("alert")).textContent).toMatch(/at most 50 work items/);
  });

  it("shows the auditor every hold without any action", async () => {
    await openPage(AWEBER, [hold(RELEASE_PENDING)]);
    const card = await screen.findByRole("article", { name: "Legal hold LH-3" });
    expect(within(card).getByText("Release requested")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Order a legal hold" })).toBeNull();
    expect(within(card).queryByRole("button")).toBeNull();
  });

  it("tells everyone else that only Legal and internal audit see holds, without a read", async () => {
    const { asked } = await openPage(RKELLER);
    expect(await screen.findByText("Only Legal and internal audit see legal holds.")).toBeTruthy();
    expect(asked).toEqual([]);
  });
});
