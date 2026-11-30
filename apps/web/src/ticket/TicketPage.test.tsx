import { screen, waitFor, within } from "@testing-library/react";
import { schemas } from "@vibesoar/contracts-ts";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { appCatalogs, type Catalogs } from "../i18n";
import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";
import {
  childTicket,
  CID_MASK,
  connectors,
  sections,
  serveTicketStory,
  ticket,
  TICKET_ID,
} from "./test/fixtures";
import { TAB_IDS } from "./types";

const PATH = `/tickets/${TICKET_ID}`;

async function openTicket(path = PATH, catalogs?: Catalogs) {
  const rendered = await renderApp(path, catalogs === undefined ? {} : { catalogs });
  await screen.findByRole("heading", { level: 1, name: ticket.title });
  await contextAndRailDataArrived();
  return rendered;
}

/** Context and rail data arrive after the ticket. */
async function contextAndRailDataArrived(): Promise<void> {
  await screen.findAllByRole("link", { name: "Jana Meier" });
}

function href(link: HTMLElement) {
  return decodeURIComponent(link.getAttribute("href") ?? "");
}

function panel(tab: string) {
  return document.getElementById(`ticket-panel-${tab}`) as HTMLElement;
}

describe("header", () => {
  it("shows ID, title, state, severity, next SLA (one chip, every clock on demand), team, assignee, source, affected user (opens the drawer, VS-033) and reporting (only an urgent duty)", async () => {
    serveTicketStory();
    const { user } = await openTicket();
    const header = screen
      .getByRole("heading", { level: 1 })
      .closest("[data-page-header]") as HTMLElement;
    const h = within(header);
    expect(h.getByText(TICKET_ID)).toBeTruthy();
    expect(h.getByText("Incident")).toBeTruthy();
    expect(h.getByText("Confidential")).toBeTruthy();

    const fact = (term: string) =>
      h.getByText(term, { selector: "dt" }).nextElementSibling as HTMLElement;
    expect(fact("State").textContent).toBe("Contained");
    expect(fact("Severity").textContent).toBe("High");
    expect(fact("SLA").textContent).toMatch(/^Resolution: .* left/);
    const clocks = within(fact("SLA")).getByRole("list", { hidden: true });
    expect(clocks.hidden).toBe(true);
    await user.click(within(fact("SLA")).getByRole("button", { name: "All 2 clocks" }));
    expect(clocks.hidden).toBe(false);
    expect(clocks.textContent).toMatch(/Containment\s*Met/);
    expect(clocks.textContent).toMatch(/Resolution\s*Running/);
    expect(fact("Team").textContent).toBe("SOC L2");
    await waitFor(() => expect(fact("Assignee").textContent).toBe("R. Keller (you)"));
    expect(fact("Source").textContent).toBe("Microsoft Defender for Endpoint");
    expect(fact("Affected user").textContent).toBe("Jana Meier");
    expect(href(h.getByRole("link", { name: "Jana Meier" }))).toBe(
      `/tickets/${TICKET_ID}?entity=user:jmeier`,
    );

    const overdueFinmaChip = await h.findByRole("link", { name: /^FINMA .*: Overdue by / });
    expect(overdueFinmaChip.getAttribute("href")).toBe("#ticket-rail-reporting");
  });

  it("shows the next breached clock first", async () => {
    serveTicketStory({
      ticket: schemas.GetTicketResponse.parse({
        ...ticket,
        sla: [
          { name: "analyst-review", dueAt: "2026-10-27T11:42:00Z", metAt: null, breached: true },
          { name: "resolution", dueAt: "2099-10-30T07:42:00Z", metAt: null, breached: false },
        ],
      }),
    });
    await openTicket();
    const header = screen
      .getByRole("heading", { level: 1 })
      .closest("[data-page-header]") as HTMLElement;
    const sla = within(header).getByText("SLA", { selector: "dt" }).nextElementSibling;
    expect(sla?.textContent).toMatch(/^Analyst review: breached, Overdue by/);
  });

  it("shows a not-found page for an unknown ticket", async () => {
    server.use(
      http.get(apiUrl("/tickets/SEC-INC-99999"), () =>
        HttpResponse.json({ code: "not_found", message: "Not found" }, { status: 404 }),
      ),
    );
    await renderApp("/tickets/SEC-INC-99999");
    expect(
      await screen.findByRole("heading", { level: 1, name: "Work item not found" }),
    ).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Try again" })).toBeNull();
  });
});

describe("context tabs", () => {
  it('renders every tab of SEC-INC-48213 from mock data, each with its count, the vulnerabilities tab also with a hidden "Degraded" mark', async () => {
    serveTicketStory();
    await openTicket();
    const tabs = within(screen.getByRole("tablist", { name: "Context" })).getAllByRole("tab");
    expect(tabs.map((tab) => tab.textContent)).toEqual([
      "Overview",
      "Endpoint 1(1 item)",
      "Network 2(2 items)",
      "Email 1(1 item)",
      "Sandbox 1(1 item)",
      "Identity and risk 1(1 item)",
      "Vulnerabilities 1(1 item)Degraded",
      "Access 2(2 items)",
    ]);
    expect(tabs.map((tab) => tab.getAttribute("aria-keyshortcuts"))).toEqual([
      "1",
      "2",
      "3",
      "4",
      "5",
      "6",
      "7",
      "8",
    ]);

    const expectations: Record<string, string[]> = {
      overview: ["Credential stealer reached C2", "Description"],
      endpoint: [
        "laptop-zh-0412.corp.privatbank.example",
        "Information stealing malware communicating with a known C2 server",
        "Isolated",
        "Automated investigation",
      ],
      network: ["Zone diagram", "Office-Clients", "Srv-Finance", "FW-REQ-31402", "msteiner"],
      email: ["Offene Rechnung 2026-10 / Outstanding invoice", "tmuster@privatbank.example"],
      sandbox: ["VaultLeech Stealer", "Rechnung_2026-10.pdf.exe", "update-check.example"],
      identity_risk: ["Jana Meier", "Leaked credentials", "At risk", "203.0.113.88"],
      vulnerabilities: [
        "7-Zip < 24.09 Mark-of-the-Web Bypass (CVE-2025-0411)",
        "Exploit available",
      ],
      access: ["GG-Client-Advisory", "ACC-JNR-20117", "FS-ZH01 Finance"],
    };
    for (const tab of TAB_IDS) {
      const text = panel(tab).textContent ?? "";
      for (const expected of expectations[tab] ?? []) expect(text, tab).toContain(expected);
    }
  });

  it("links firewall rules to the request ticket that created them (provenance), in the side peek over the case keeping the tab (RD-011), and flags a rule without one", async () => {
    serveTicketStory();
    const { user } = await openTicket();
    await user.click(screen.getByRole("tab", { name: /^Network/ }));
    const network = within(panel("network"));
    const diagram = network.getByRole("figure", { name: "Zone diagram" });
    const flows = [...diagram.querySelectorAll("ol > li > span:first-child")].map(
      (sentence) => sentence.textContent,
    );
    expect(flows).toEqual([
      "Office-Clients to DMZ-Proxy through rule #12 (PROXY, accept). 9 sessions. No request.",
      "Office-Clients to Srv-Finance through rule #88 (SMB, accept). 4 sessions.",
    ]);
    expect(diagram.textContent).toContain("LAPTOP-ZH-0412 is in zone office-clients");
    const request = new URL(
      network.getByRole("link", { name: "FW-REQ-31402" }).getAttribute("href") ?? "",
      "http://knots.example",
    );
    expect(request.pathname).toBe(PATH);
    expect(request.searchParams.get("peek")).toBe("FW-REQ-31402");
    expect(request.searchParams.get("tab")).toBe("network");
    const rule12WithoutRequestTicketFlagged = network.getByText(/No request created this rule/);
    expect(rule12WithoutRequestTicketFlagged).toBeTruthy();
  });

  it("lists the connections to the ticket's indicators: the proxy to the C2, through #40, the proxy's rule, shown as text since it is not one of this work item's rules", async () => {
    serveTicketStory();
    const { user } = await openTicket();
    await user.click(screen.getByRole("tab", { name: /^Network/ }));
    const network = within(panel("network"));
    const table = network.getByRole("table", { name: "Connections to the work item's indicators" });
    const row = within(table).getAllByRole("row")[1];
    expect(row?.textContent).toContain("198.51.100.10");
    expect(row?.textContent).toContain("203.0.113.47:443");
    expect(row?.textContent).toContain("Rule #40");
    expect(within(table).getByRole("link", { name: "203.0.113.47:443" })).toBeTruthy();
    expect(within(table).queryByRole("link", { name: "Rule #40" })).toBeNull();
  });

  it("links the rule in both connection tables when it is one of the section's rules (BD-006): SEC-INC-48240, where the device itself reaches the C2 through rule #61 (no request)", async () => {
    const network = sections.find((s) => s.kind === "network");
    const data = (network?.data ?? {}) as Record<string, unknown>;
    const rule61 = {
      entityId: "firewall_rule:fw-zh-01-61",
      policyId: 61,
      name: "Srv-Payments-Test-to-Internet",
      srcZones: ["Srv-Payments-Test"],
      dstZones: ["Internet"],
      services: ["HTTPS"],
      action: "accept",
      provenance: { requestTicketId: null, reason: "No request on record." },
      provenanceLink: null,
      orphaned: true,
    };
    const withRule61 = sections.map((section) =>
      section.kind !== "network"
        ? section
        : {
            ...section,
            data: {
              ...data,
              paths: [
                {
                  deviceId: "device:pay-zh-t-app01",
                  dstIp: "203.0.113.150",
                  dstPort: 443,
                  app: "HTTPS",
                  policyId: 61,
                  action: "accept",
                  sessions: 10,
                  ruleId: "firewall_rule:fw-zh-01-61",
                },
              ],
              indicatorTraffic: [
                {
                  srcIp: "198.51.100.203",
                  srcDeviceId: "device:pay-zh-t-app01",
                  dstIp: "203.0.113.150",
                  indicatorId: "ip:203.0.113.150",
                  dstPort: 443,
                  app: "HTTPS",
                  policyId: 61,
                  action: "accept",
                  sessions: 10,
                },
              ],
              rules: [rule61],
            },
          },
    );
    serveTicketStory({ sections: withRule61 });
    const { user } = await openTicket();
    await user.click(screen.getByRole("tab", { name: /^Network/ }));
    const tab = within(panel("network"));
    const observed = tab.getByRole("table", { name: "Observed connections" });
    const [observedRule] = within(observed).getAllByRole("link").slice(-1);
    expect(href(observedRule as HTMLElement)).toContain("firewall_rule:fw-zh-01-61");
    const indicators = tab.getByRole("table", {
      name: "Connections to the work item's indicators",
    });
    const link = within(indicators).getByRole("link", { name: "Rule #61" });
    expect(href(link)).toContain("firewall_rule:fw-zh-01-61");
  });

  it("moves between tabs with arrow keys, Home and End, keeps the tab in the URL, and Tab leaves the tab list into the selected panel", async () => {
    serveTicketStory();
    const { user, router } = await openTicket();
    const overview = screen.getByRole("tab", { name: "Overview" });
    expect(overview.getAttribute("aria-selected")).toBe("true");
    expect(overview.tabIndex).toBe(0);
    expect(screen.getByRole("tab", { name: /^Network/ }).tabIndex).toBe(-1);

    overview.focus();
    await user.keyboard("{ArrowRight}");
    const endpoint = screen.getByRole("tab", { name: /^Endpoint/ });
    expect(document.activeElement).toBe(endpoint);
    expect(endpoint.getAttribute("aria-selected")).toBe("true");
    expect(panel("endpoint").hidden).toBe(false);
    expect(panel("overview").hidden).toBe(true);
    await waitFor(() => expect(router.state.location.search).toEqual({ tab: "endpoint" }));

    await user.keyboard("{End}");
    expect(document.activeElement).toBe(screen.getByRole("tab", { name: /^Access/ }));
    await user.keyboard("{ArrowRight}");
    expect(document.activeElement).toBe(overview);
    await user.keyboard("{ArrowLeft}");
    expect(document.activeElement).toBe(screen.getByRole("tab", { name: /^Access/ }));
    await user.keyboard("{Home}");
    expect(document.activeElement).toBe(overview);
    await waitFor(() => expect(router.state.location.search).toEqual({}));

    await user.tab();
    expect(document.activeElement).toBe(panel("overview"));
  });

  it("opens the tab named in the URL and from the summary strip", async () => {
    serveTicketStory();
    const { user } = await openTicket(`${PATH}?tab=sandbox`);
    expect(screen.getByRole("tab", { name: /^Sandbox/ }).getAttribute("aria-selected")).toBe(
      "true",
    );
    const summary = screen.getByRole("region", { name: "Summary" });
    await user.click(within(summary).getByRole("button", { name: "Mail (open the Email tab)" }));
    expect(screen.getByRole("tab", { name: /^Email/ }).getAttribute("aria-selected")).toBe("true");
    expect(document.activeElement).toBe(screen.getByRole("tab", { name: /^Email/ }));
  });
});

describe("entity drawer (VS-033)", () => {
  it("opens entity mentions over the ticket and keeps the drawer when switching tabs", async () => {
    serveTicketStory();
    const { user, router } = await openTicket();
    const header = screen
      .getByRole("heading", { level: 1 })
      .closest("[data-page-header]") as HTMLElement;
    await user.click(within(header).getByRole("link", { name: "Jana Meier" }));
    await waitFor(() =>
      expect(router.state.location.search).toMatchObject({ entity: "user:jmeier" }),
    );
    expect(router.state.location.pathname).toBe(PATH);
    await user.click(screen.getByRole("tab", { name: /^Network/ }));
    await waitFor(() =>
      expect(router.state.location.search).toMatchObject({
        entity: "user:jmeier",
        tab: "network",
      }),
    );
    expect(screen.getByRole("heading", { level: 1, name: ticket.title })).toBeTruthy();
  });
});

describe("degraded sections (NFR-12)", () => {
  it("marks a degraded section, names the product and keeps its data, and other sections are not affected", async () => {
    serveTicketStory();
    const { user } = await openTicket();
    await user.click(screen.getByRole("tab", { name: /Vulnerabilities/ }));
    const vulnerabilities = within(panel("vulnerabilities"));
    const note = vulnerabilities.getByRole("note", { name: "Partly unavailable" });
    expect(note.textContent).toContain("Tenable did not answer");
    expect(note.textContent).toContain("tenable: no answer within 12 s");
    expect(note.textContent).toContain("paused after repeated failures");
    expect(vulnerabilities.getByText("Exploit available")).toBeTruthy();
    expect(within(panel("endpoint")).queryByRole("note")).toBeNull();
  });

  it("degrades an ok section when its connector is down right now", async () => {
    serveTicketStory();
    server.use(
      http.get(apiUrl("/connectors"), () =>
        HttpResponse.json(
          connectors.map((c) => (c.id === "defender-endpoint" ? { ...c, state: "down" } : c)),
        ),
      ),
    );
    const { user } = await openTicket();
    await user.click(screen.getByRole("tab", { name: /Endpoint/ }));
    const note = within(panel("endpoint")).getByRole("note", { name: "Partly unavailable" });
    expect(note.textContent).toContain("Microsoft Defender for Endpoint did not answer");
    expect(screen.getByRole("tab", { name: /Endpoint/ }).textContent).toBe(
      "Endpoint 1(1 item)Degraded",
    );
  });

  it("shows pending and unavailable sections", async () => {
    const changed = sections.map((s) =>
      s.kind === "email"
        ? { ...s, status: "pending", data: {} }
        : s.kind === "sandbox"
          ? {
              ...s,
              status: "unavailable",
              source: null,
              message: "No file on this ticket.",
              data: {},
            }
          : s,
    );
    serveTicketStory({ sections: changed });
    const { user } = await openTicket();
    await user.click(screen.getByRole("tab", { name: /Email/ }));
    expect(within(panel("email")).getByRole("status").textContent).toBe(
      "Collecting context from defender-office…",
    );
    expect(panel("sandbox").textContent).toContain(
      "No data for this section. No file on this ticket.",
    );
  });

  it("keeps header and rail when the whole context request fails", async () => {
    serveTicketStory();
    server.use(
      http.get(apiUrl(`/tickets/${TICKET_ID}/context`), () =>
        HttpResponse.json({ code: "unavailable", message: "x" }, { status: 503 }),
      ),
    );
    const { user } = await renderApp(PATH);
    await screen.findByRole("heading", { level: 1, name: ticket.title });
    await user.click(screen.getByRole("tab", { name: /^Network/ }));
    const alert = await within(panel("network")).findByRole("alert");
    expect(alert.textContent).toContain("The context could not be loaded");
    expect(screen.getByRole("complementary", { name: "Work item details" })).toBeTruthy();
    expect(await screen.findByRole("button", { name: "Move to Eradication" })).toBeTruthy();
  });
});

describe("CID masking (NFR-07)", () => {
  it("shows labelled placeholders instead of masked client data", async () => {
    const cidTicket = schemas.GetTicketResponse.parse({
      ...ticket,
      classification: "cid",
      title: CID_MASK,
      descriptionMd: CID_MASK,
      maskedFields: ["title", "descriptionMd"],
    });
    const masked = sections.map((s) => ({
      ...s,
      message: CID_MASK,
      data: {},
      maskedFields: ["message", "data"],
    }));
    serveTicketStory({ ticket: cidTicket, sections: masked });
    await renderApp(PATH);
    const title = await screen.findByRole("heading", { level: 1 });
    await waitFor(() => expect(panel("endpoint").textContent).toContain("Client data masked"));
    expect(title.textContent).toContain("Client data masked");
    expect(title.textContent).toContain("need-to-know");
    expect(document.body.textContent).not.toContain(CID_MASK);
    expect(panel("overview").querySelectorAll('[data-cid-masked="true"]').length).toBe(1);
    for (const tab of TAB_IDS.slice(1)) {
      expect(panel(tab).textContent, tab).toContain("Client data masked");
    }
  });

  it("shows a real text that reads like the marker as text: only maskedFields masks (AN-079)", async () => {
    const cleared = schemas.GetTicketResponse.parse({
      ...ticket,
      classification: "cid",
      title: CID_MASK,
      descriptionMd: CID_MASK,
      descriptionHtml: `<p>${CID_MASK}</p>`,
      maskedFields: [],
    });
    const plain = sections.map((s) => ({ ...s, message: CID_MASK, maskedFields: [] }));
    serveTicketStory({ ticket: cleared, sections: plain });
    await renderApp(PATH);
    const title = await screen.findByRole("heading", { level: 1 });
    expect(title.textContent).toContain(CID_MASK);
    expect(title.textContent).not.toContain("Client data masked");
    await waitFor(() => expect(panel("overview").textContent).toContain(CID_MASK));
    expect(document.querySelector('[data-cid-masked="true"]')).toBeNull();
  });
});

type Rail = ReturnType<typeof within>;

/** Each card is a window (RD-021): collapse and open over the page, never a hide control. */
function expectEachCardAWindowWithoutAHideControl(rail: Rail): void {
  for (const title of ["Next steps", "Assignment", "Just-in-time access", "Child tasks"]) {
    const window = rail.getByRole("region", { name: title });
    expect(within(window).getByRole("button", { name: `Collapse ${title}` })).toBeTruthy();
    expect(within(window).queryByRole("button", { name: /^Hide / })).toBeNull();
  }
}

/** The access feature's card keeps its own "Privileged access" region, one level down. */
function expectTheAccessFeatureRegionOneLevelDown(rail: Rail): void {
  expect(
    within(rail.getByRole("region", { name: "Just-in-time access" })).getByRole("heading", {
      level: 3,
      name: "Privileged access",
    }),
  ).toBeTruthy();
}

/**
 * The compliance feature's reporting card (VS-037), last and collapsed to one line; it
 * opens by itself because the fixture's FINMA deadline is overdue.
 */
async function expectTheReportingCardOpenedByItselfOnTheOverdueFinmaDeadline(): Promise<void> {
  const reporting = within(document.getElementById("ticket-rail-reporting") as HTMLElement);
  await waitFor(() => expect(reporting.getByText(/^FINMA .*: Overdue by /)).toBeTruthy());
  expect(reporting.getByRole("button", { name: "Hide" }).getAttribute("aria-expanded")).toBe(
    "true",
  );
  await waitFor(() =>
    expect(reporting.getAllByRole("button", { name: "Show details" }).length).toBe(1),
  );
}

/** The access feature's card (VS-036), with Connect for the ticket's device. */
async function expectTheAccessCardWithConnectForTheDevice(
  access: () => HTMLElement,
): Promise<void> {
  await waitFor(() => expect(access().textContent).toContain("adm-rkeller"));
  expect(document.getElementById("ticket-rail-access")?.contains(access())).toBe(true);
  expect(within(access()).getByRole("button", { name: /LAPTOP-ZH-0412/ })).toBeTruthy();
}

/** The parent itself is never listed as its own child. */
async function expectChildTasksWithoutTheParentItself(childTasks: HTMLElement): Promise<void> {
  const children = within(childTasks);
  await children.findByRole("link", { name: childTicket.id });
  expect(children.queryByRole("link", { name: TICKET_ID })).toBeNull();
}

/**
 * Only catalog actions, with the reason derived from the context: no "Isolate device" (the
 * device is already isolated), no "Reset password" (not in the catalog). The actions panel
 * (VS-035) runs them, below the suggestions.
 */
function expectOnlyCatalogSuggestionsRunByTheActionsPanel(nextSteps: HTMLElement): void {
  const list = nextSteps.querySelector("ul") as HTMLElement;
  const suggestions = list.textContent ?? "";
  expect(suggestions).toContain("Block IP on the firewall");
  expect(suggestions).toContain("command and control server");
  expect(suggestions).toContain("Purge mails");
  expect(suggestions).toContain("Revoke sign-in sessions");
  expect(suggestions).not.toContain("Isolate device");
  expect(suggestions).not.toContain("Reset password");
  expect(within(nextSteps).getAllByRole("heading", { level: 3 }).length).toBeGreaterThan(0);
}

describe("right rail", () => {
  it("orders next steps, assignment, privileged access, child tasks, reporting and recent runs", async () => {
    serveTicketStory();
    await openTicket();
    const rail = within(screen.getByRole("complementary", { name: "Work item details" }));
    await waitFor(() =>
      expect(rail.getAllByRole("heading", { level: 2 }).map((h) => h.textContent)).toEqual([
        "Next steps",
        "Assignment",
        "Just-in-time access",
        "Child tasks",
        "Reporting clocks",
        "Recent runs",
      ]),
    );
    expectEachCardAWindowWithoutAHideControl(rail);
    expectTheAccessFeatureRegionOneLevelDown(rail);
    const card = (name: string) =>
      rail.getByRole("heading", { name }).closest("section") as HTMLElement;

    await expectTheReportingCardOpenedByItselfOnTheOverdueFinmaDeadline();
    await expectTheAccessCardWithConnectForTheDevice(() => card("Privileged access"));

    await waitFor(() => expect(card("Assignment").textContent).toContain("R. Keller (you)"));
    expect(card("Assignment").textContent).toContain("SOC L2");

    await expectChildTasksWithoutTheParentItself(card("Child tasks"));
    expectOnlyCatalogSuggestionsRunByTheActionsPanel(card("Next steps"));
  });

  it("lets a team member take an unassigned work item in one click", async () => {
    serveTicketStory({ ticket: { ...ticket, assigneeId: null } });
    let body: unknown;
    server.use(
      http.post(apiUrl(`/tickets/${TICKET_ID}/assignment`), async ({ request }) => {
        body = await request.json();
        return HttpResponse.json(ticket);
      }),
    );
    const { user } = await openTicket();
    const inTheHeaderAndTheRail = 2;
    expect(screen.getAllByText("Unassigned").length).toBe(inTheHeaderAndTheRail);
    await user.click(await screen.findByRole("button", { name: "Assign to me" }));
    expect(screen.queryByRole("dialog")).toBeNull();
    await waitFor(() => expect(body).toEqual({ assigneeId: "rkeller" }));
    await waitFor(() => expect(screen.getAllByText("R. Keller (you)").length).toBe(2));
  });

  it("asks before taking a work item over from another person, named by display name, not login", async () => {
    serveTicketStory({ ticket: { ...ticket, assigneeId: "lmarti" } });
    let body: unknown;
    server.use(
      http.post(apiUrl(`/tickets/${TICKET_ID}/assignment`), async ({ request }) => {
        body = await request.json();
        return HttpResponse.json(ticket);
      }),
    );
    const { user } = await openTicket();
    await waitFor(() => expect(screen.getAllByText("L. Marti").length).toBe(2));
    await user.click(await screen.findByRole("button", { name: "Assign to me" }));
    const dialog = await screen.findByRole("dialog", { name: "Take over from L. Marti?" });
    expect(body).toBeUndefined();
    await user.click(within(dialog).getByRole("button", { name: "Assign to me" }));
    await waitFor(() => expect(body).toEqual({ assigneeId: "rkeller" }));
  });
});

describe("i18n (NFR-14)", () => {
  it("renders only catalog text (marked) or API data on the ticket page", async () => {
    serveTicketStory();
    const base = appCatalogs();
    const marked: Catalogs = {
      ...base,
      en: Object.fromEntries(Object.entries(base.en).map(([key, text]) => [key, `⟦${text}⟧`])),
    };
    await renderApp(PATH, { catalogs: marked });
    await screen.findByRole("heading", { level: 1, name: ticket.title });
    await screen.findAllByRole("link", { name: "Jana Meier" });
    await waitFor(() => expect(document.body.textContent).toContain("VaultLeech"));

    const main = screen.getByRole("main");
    for (const element of main.querySelectorAll("[aria-label],[placeholder],[title]")) {
      for (const name of ["aria-label", "placeholder", "title"]) {
        const value = element.getAttribute(name);
        if (value !== null) expect(value, name).toContain("⟦");
      }
    }
    for (const label of main.querySelectorAll(
      "label, dt, th, caption, figcaption, button, [role=tab]",
    )) {
      const text = `${label.textContent ?? ""}${label.getAttribute("aria-label") ?? ""}`;
      expect(text, label.outerHTML).toContain("⟦");
    }
  });
});
