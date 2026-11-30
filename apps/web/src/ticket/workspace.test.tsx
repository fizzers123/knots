import { screen, waitFor, within } from "@testing-library/react";
import { schemas } from "@vibesoar/contracts-ts";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";
import { CID_MASK, sections, serveTicketStory, ticket, TICKET_ID } from "./test/fixtures";
import type { Ticket } from "./types";

/**
 * The UX of the ticket workspace (WP1): summary strip, tabs per type, rail cards per role,
 * description as markdown and the page's keys.
 */
const PATH = `/tickets/${TICKET_ID}`;

async function openIncident(path = PATH) {
  const rendered = await renderApp(path);
  await screen.findByRole("heading", { level: 1, name: ticket.title });
  const summary = await screen.findByRole("region", { name: "Summary" });
  return { ...rendered, summary };
}

function factOf(summary: HTMLElement, term: string): HTMLElement {
  const button = within(summary).getByRole("button", { name: new RegExp(`^${term} \\(`) });
  return button.closest("div") as HTMLElement;
}

function value(fact: HTMLElement): string {
  return fact.querySelector("dd")?.textContent ?? "";
}

describe("summary strip", () => {
  it("shows the case at a glance: device, user, C2 and rule (rule #12 on the device's paths has no request), mail, sandbox, exploitable (only this fact says Tenable is degraded)", async () => {
    serveTicketStory();
    const { summary } = await openIncident();
    const device = factOf(summary, "Device");
    await waitFor(() => expect(value(device)).toContain("Client Workplace"));
    expect(value(device)).toContain("LAPTOP-ZH-0412");
    expect(value(device)).toContain("Isolated");
    expect(within(device).getByRole("img", { name: "Environment PROD" })).toBeTruthy();
    expect(within(device).getByRole("img", { name: "Criticality Tier 2" })).toBeTruthy();
    expect(value(device)).toContain("Owner Nadia Ammann");

    expect(value(factOf(summary, "User"))).toBe("Jana MeierRisk high");
    const c2 = factOf(summary, "C2");
    expect(value(c2)).toContain("203.0.113.47");
    expect(within(c2).getByRole("link", { name: "Rule #40" }).getAttribute("href")).toBe(
      "/rules/40",
    );
    expect(value(c2)).toContain("1 rule without request");
    expect(value(factOf(summary, "Mail"))).toBe("2 mails in the campaign2 still in mailboxes");
    expect(value(factOf(summary, "Sandbox"))).toBe("MaliciousVaultLeech Stealer");
    expect(value(factOf(summary, "Exploitable"))).toBe("Yes, 1 findingPartly unavailable");
    expect(value(factOf(summary, "Mail"))).not.toContain("Partly unavailable");
  });

  it("opens the drawer from an entity and the tab from a term", async () => {
    serveTicketStory();
    const { user, router, summary } = await openIncident();
    const device = factOf(summary, "Device");
    expect(
      decodeURIComponent(
        within(device).getByRole("link", { name: "LAPTOP-ZH-0412" }).getAttribute("href") ?? "",
      ),
    ).toBe(`${PATH}?entity=device:laptop-zh-0412`);
    await user.click(within(summary).getByRole("button", { name: "C2 (open the Network tab)" }));
    await waitFor(() => expect(router.state.location.search).toEqual({ tab: "network" }));
    expect(screen.getByRole("tab", { name: /^Network/ }).getAttribute("aria-selected")).toBe(
      "true",
    );
  });

  it("degrades only the facts of unavailable, pending or masked sections", async () => {
    const changed = sections.map((s) =>
      s.kind === "email"
        ? { ...s, status: "pending", data: {} }
        : s.kind === "sandbox"
          ? { ...s, status: "unavailable", data: {} }
          : s.kind === "identity_risk"
            ? { ...s, message: CID_MASK, data: {}, maskedFields: ["message", "data"] }
            : s,
    );
    serveTicketStory({ sections: changed });
    const { summary } = await openIncident();
    expect(value(factOf(summary, "Mail"))).toBe("Collecting…");
    expect(value(factOf(summary, "Sandbox"))).toBe("No data");
    expect(value(factOf(summary, "User"))).toContain("Client data masked");
    expect(document.body.textContent).not.toContain(CID_MASK);
    expect(value(factOf(summary, "Device"))).toContain("Isolated");
  });

  it("keeps the device fact when the inventory is down, without its inventory details", async () => {
    serveTicketStory();
    server.use(
      http.get(apiUrl(`/tickets/${TICKET_ID}/services`), () =>
        HttpResponse.json({ code: "unavailable", message: "x" }, { status: 503 }),
      ),
    );
    const { summary } = await openIncident();
    const device = factOf(summary, "Device");
    expect(value(device)).toContain("Isolated");
    expect(value(device)).not.toContain("Client Workplace");
  });

  it("drops the old findings and section lists from the overview", async () => {
    serveTicketStory();
    await openIncident();
    const overview = document.getElementById("ticket-panel-overview") as HTMLElement;
    expect(overview.textContent).not.toContain("Key findings");
    expect(overview.textContent).not.toContain("Context sections");
  });
});

const accessRequest: Ticket = schemas.GetTicketResponse.parse({
  ...ticket,
  id: "ACC-REQ-48258",
  type: "access_request",
  title: "Payments Hub: release payments for Jana Meier",
  descriptionMd: "Requested in the staff portal.",
  state: "waiting_for_approval",
  priority: null,
  classification: "internal",
  assignmentGroupId: "iam",
  assigneeId: null,
  requesterId: "jmeier",
  sla: [],
});

describe("work item types and roles", () => {
  it("shows a request's own details instead of the incident tabs, with no affected user and no incident sections", async () => {
    serveTicketStory({ ticket: accessRequest, sections: [] });
    await renderApp(`/tickets/${accessRequest.id}`);
    await screen.findByRole("heading", { level: 1, name: accessRequest.title });
    expect(screen.queryByRole("tablist", { name: "Context" })).toBeNull();
    expect(screen.queryByRole("region", { name: "Summary" })).toBeNull();
    const details = screen.getByRole("region", { name: "Details" });
    const progress = (await within(details).findByText("Approval and progress")).closest(
      "section",
    ) as HTMLElement;
    const current = progress.querySelector('[aria-current="step"]');
    expect(current?.textContent).toBe("Waiting for approvalnow");
    expect(
      within(progress)
        .getAllByRole("listitem")
        .map((li) => li.firstChild?.textContent),
    ).toEqual(["Open", "Waiting for approval", "Approved", "Implemented", "Closed"]);
    expect(details.textContent).toContain("links back to ACC-REQ-48258");
    expect(screen.queryByText("Affected user")).toBeNull();
  });

  it("shows only the sections a non-case work item really has", async () => {
    const vulnerability: Ticket = schemas.GetTicketResponse.parse({
      ...ticket,
      id: "SEC-VUL-48236",
      type: "vulnerability",
      state: "open",
    });
    serveTicketStory({
      ticket: vulnerability,
      sections: sections.filter((s) => s.kind === "endpoint" || s.kind === "vulnerabilities"),
    });
    await renderApp(`/tickets/${vulnerability.id}`);
    const tablist = await screen.findByRole("tablist", { name: "Context" });
    await waitFor(() =>
      expect(
        within(tablist)
          .getAllByRole("tab")
          .map((tab) => tab.id),
      ).toEqual(["ticket-tab-overview", "ticket-tab-endpoint", "ticket-tab-vulnerabilities"]),
    );
  });

  it("hides the cards a role may not read instead of red errors (approver on a request), and keeps the requester's login when the directory is not readable", async () => {
    serveTicketStory({ ticket: accessRequest, sections: [] });
    const forbidden = () => HttpResponse.json({ code: "forbidden", message: "x" }, { status: 403 });
    const noActionRunsSoNoRecentRunsCard = () => HttpResponse.json([]);
    server.use(
      http.get(apiUrl("/me"), () =>
        HttpResponse.json({
          user: { id: "droth", displayName: "D. Roth", roles: ["approver"], groupIds: [] },
          expiresAt: "2099-10-27T09:30:00Z",
          idleExpiresAt: "2099-10-27T08:05:00Z",
          stepUpAt: null,
        }),
      ),
      http.get(apiUrl(`/tickets/${accessRequest.id}/reporting`), forbidden),
      http.get(apiUrl(`/tickets/${accessRequest.id}/access-sessions`), forbidden),
      http.get(apiUrl(`/tickets/${accessRequest.id}/children`), forbidden),
      http.get(apiUrl("/users"), forbidden),
      http.get(apiUrl(`/tickets/${accessRequest.id}/action-runs`), noActionRunsSoNoRecentRunsCard),
    );
    await renderApp(`/tickets/${accessRequest.id}`);
    await screen.findByRole("heading", { level: 1, name: accessRequest.title });
    const rail = within(screen.getByRole("complementary", { name: "Work item details" }));
    await waitFor(() =>
      expect(rail.getAllByRole("heading", { level: 2 }).map((h) => h.textContent)).toEqual([
        "Next steps",
        "Assignment",
      ]),
    );
    expect(rail.queryByText(/could not be loaded/i)).toBeNull();
    expect(rail.getByText("jmeier")).toBeTruthy();
  });

  it("shows display names from the team list", async () => {
    serveTicketStory({ ticket: { ...accessRequest, assignmentGroupId: "soc-l2" } });
    await renderApp(`/tickets/${accessRequest.id}`);
    const rail = within(await screen.findByRole("complementary", { name: "Work item details" }));
    expect(await rail.findByText("Jana Meier")).toBeTruthy();
  });
});

describe("description (markdown)", () => {
  it("renders the description through the server's markdown, sanitized again by DOMPurify, which removes what the allowlist does not know", async () => {
    let body: unknown;
    serveTicketStory({
      ticket: { ...ticket, descriptionMd: "Reached `203.0.113.47` <img src=x onerror=alert(1)>" },
    });
    server.use(
      http.post(apiUrl("/markdown/preview"), async ({ request }) => {
        body = await request.json();
        return HttpResponse.json({
          html: '<p>Reached <code>203.0.113.47</code> <img src="x" onerror="alert(1)"></p>',
        });
      }),
    );
    await openIncident();
    const overview = document.getElementById("ticket-panel-overview") as HTMLElement;
    await waitFor(() => expect(overview.querySelector("code")?.textContent).toBe("203.0.113.47"));
    expect(body).toEqual({
      textMd: "Reached `203.0.113.47` <img src=x onerror=alert(1)>",
      ticketId: TICKET_ID,
    });
    expect(overview.querySelector("img")).toBeNull();
    expect(overview.innerHTML).not.toContain("onerror");
  });

  it("never sends or renders masked client data", async () => {
    let previews = 0;
    serveTicketStory({
      ticket: {
        ...ticket,
        classification: "cid",
        descriptionMd: CID_MASK,
        maskedFields: ["descriptionMd"],
      },
    });
    server.use(
      http.post(apiUrl("/markdown/preview"), () => {
        previews += 1;
        return HttpResponse.json({ html: "<p>x</p>" });
      }),
    );
    await openIncident();
    const overview = document.getElementById("ticket-panel-overview") as HTMLElement;
    expect(overview.querySelector('[data-cid-masked="true"]')).not.toBeNull();
    expect(previews).toBe(0);
  });

  it("shows the text as it is when the preview fails", async () => {
    serveTicketStory();
    server.use(
      http.post(apiUrl("/markdown/preview"), () =>
        HttpResponse.json({ code: "unavailable", message: "x" }, { status: 503 }),
      ),
    );
    await openIncident();
    const overview = document.getElementById("ticket-panel-overview") as HTMLElement;
    expect(overview.textContent).toContain(ticket.descriptionMd);
  });
});

describe("keyboard", () => {
  it("opens tabs with 1–8 and focuses the comment box with c, where typing never switches tabs", async () => {
    serveTicketStory();
    const { user, router } = await openIncident();
    await user.keyboard("3");
    await waitFor(() => expect(router.state.location.search).toEqual({ tab: "network" }));
    await waitFor(() =>
      expect(document.activeElement).toBe(screen.getByRole("tab", { name: /^Network/ })),
    );
    await user.keyboard("1");
    await waitFor(() => expect(router.state.location.search).toEqual({}));

    const composer = await screen.findByRole("textbox", { name: "Add a comment" });
    await user.keyboard("c");
    expect(document.activeElement).toBe(composer);
    await user.keyboard("2");
    expect(router.state.location.search).toEqual({});
    expect((composer as HTMLTextAreaElement).value).toBe("2");
  });

  it("assigns with a, with the same confirmation as the button, whose keys are not shortcuts", async () => {
    serveTicketStory({ ticket: { ...ticket, assigneeId: "lmarti" } });
    let body: unknown;
    server.use(
      http.post(apiUrl(`/tickets/${TICKET_ID}/assignment`), async ({ request }) => {
        body = await request.json();
        return HttpResponse.json(ticket);
      }),
    );
    const { user } = await openIncident();
    await screen.findByRole("button", { name: "Assign to me" });
    await user.keyboard("a");
    const dialog = await screen.findByRole("dialog", { name: "Take over from L. Marti?" });
    await user.keyboard("a");
    expect(body).toBeUndefined();
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(body).toBeUndefined();
  });

  it("binds no state change, approval or run to a key", async () => {
    serveTicketStory();
    const requests: string[] = [];
    server.events.on("request:start", ({ request }) => {
      if (request.method !== "GET")
        requests.push(`${request.method} ${new URL(request.url).pathname}`);
    });
    const { user } = await openIncident();
    await screen.findByRole("button", { name: "Move to Eradication" });
    document.body.focus();
    await user.keyboard("rnesdpxy{Enter} ");
    expect(requests.filter((r) => !r.endsWith("/markdown/preview"))).toEqual([]);
    expect(screen.queryByRole("dialog")).toBeNull();
    server.events.removeAllListeners();
  });
});
