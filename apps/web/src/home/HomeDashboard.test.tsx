import { operations } from "@vibesoar/contracts-ts";
import { screen, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { serveFlows } from "../flows/test/fixtures";
import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";
import { homeCards } from "./HomeDashboard";

const session = operations.getMe?.response as {
  user: { id: string; displayName: string; roles: string[]; groupIds?: string[] };
};
const incident = (operations.listQueueTickets?.response as { items: Record<string, unknown>[] })
  .items[0];

function serveMe(id: string, roles: string[], groupIds: string[] = []) {
  server.use(
    http.get(apiUrl("/me"), () =>
      HttpResponse.json({ ...session, user: { id, displayName: id, roles, groupIds } }),
    ),
  );
}

/** A local time on the fixed test day, as an ISO timestamp. */
const at = (time: string) => new Date(`2026-10-27T${time}`).toISOString();

function ticket(id: string, extra: Record<string, unknown>) {
  return { ...incident, id, sla: [], ...extra };
}

async function card(name: string) {
  const heading = await screen.findByRole("heading", { level: 2, name });
  const section = heading.closest("section");
  if (section === null) throw new Error(`no card ${name}`);
  return section;
}

/** Only Date is faked: MSW and the query client keep their real timers. */
const FAKE_DATE_ONLY: Parameters<typeof vi.useFakeTimers>[0] = { toFake: ["Date"] };

beforeEach(() => {
  vi.useFakeTimers(FAKE_DATE_ONLY);
  vi.setSystemTime(new Date("2026-10-27T10:00:00"));
});

afterEach(() => {
  vi.useRealTimers();
});

describe("cards per role", () => {
  it("follows the policy", () => {
    expect(homeCards(["analyst_l1"])).toEqual({
      work: true,
      teamSla: true,
      approvals: false,
      routedApprovals: false,
      handover: true,
      requests: false,
      sources: false,
      reportingClocks: true,
      recentlyOpened: true,
      portalStart: false,
    });
    expect(homeCards(["analyst_l2"])).toMatchObject({ teamSla: true, approvals: true });
    expect(homeCards(["approver"])).toEqual({
      work: true,
      teamSla: false,
      approvals: true,
      routedApprovals: true,
      handover: false,
      requests: false,
      sources: false,
      reportingClocks: true,
      recentlyOpened: true,
      portalStart: false,
    });
    /**
     * Staff see the approvals card only while a routed step waits for them. The employee's
     * home is the portal start with their requests (ADR 0012).
     */
    const employeeHome = homeCards(["employee"]);
    expect(employeeHome).toEqual({
      work: false,
      teamSla: false,
      approvals: false,
      routedApprovals: true,
      handover: false,
      requests: true,
      sources: false,
      reportingClocks: false,
      recentlyOpened: false,
      portalStart: true,
    });
    /**
     * Staff who also have a business role get the business home; the portal stays a menu
     * group (RD-012: the mockup shows R. Keller no portal window).
     */
    const staffWithBusinessRoleHome = homeCards(["employee", "analyst_l2"]);
    expect(staffWithBusinessRoleHome).toMatchObject({
      work: true,
      requests: false,
      portalStart: false,
    });
    expect(homeCards(["platform_admin"])).toEqual({
      work: false,
      teamSla: false,
      approvals: false,
      routedApprovals: false,
      handover: false,
      requests: false,
      sources: true,
      reportingClocks: false,
      recentlyOpened: false,
      portalStart: false,
    });
    /** Auditors read flows and automations as evidence, but the sources view is for operators. */
    const auditorHome = homeCards(["auditor"]);
    expect(auditorHome.sources).toBe(false);
    expect(auditorHome.teamSla).toBe(false);
    expect(auditorHome).toMatchObject({ work: true, reportingClocks: true });
    expect(homeCards(["soc_lead"])).toEqual({
      work: true,
      teamSla: true,
      approvals: true,
      routedApprovals: false,
      handover: true,
      requests: false,
      sources: true,
      reportingClocks: true,
      recentlyOpened: true,
      portalStart: false,
    });
  });
});

describe("home page", () => {
  it("shows an analyst's counts, due today, SLA at risk and the latest handover", async () => {
    server.use(
      http.get(apiUrl("/queues"), () =>
        HttpResponse.json([
          { id: "mine", name: "Assigned to me", kind: "assigned_to_me", count: 4 },
          {
            id: "soc-l2",
            name: "SOC L2",
            kind: "group",
            capability: "detection",
            topic: "detection_response",
            count: 7,
          },
        ]),
      ),
      http.get(apiUrl("/queues/mine/tickets"), () =>
        HttpResponse.json({
          items: [
            ticket("SEC-VUL-48236", { type: "vulnerability", dueAt: at("15:00:00") }),
            ticket("SEC-INC-48240", {
              sla: [{ name: "response", dueAt: at("10:30:00"), metAt: null }],
            }),
            ticket("SEC-INC-48241", {
              sla: [{ name: "resolution", dueAt: "2026-10-25T10:00:00Z", breached: true }],
            }),
            ticket("SEC-INC-48242", {
              sla: [{ name: "response", dueAt: at("09:00:00"), metAt: at("08:00:00") }],
            }),
          ],
          nextCursor: null,
        }),
      ),
    );
    await renderApp("/");
    expect(screen.getByRole("heading", { level: 1 }).textContent).toBe("Home");
    const work = await card("My queue");
    expect(
      await within(work).findByRole("link", { name: "4 Open work items assigned to me" }),
    ).toBeTruthy();
    const due = await within(work).findByRole("link", { name: "2 Due today" });
    expect(due.getAttribute("href")).toBe("/queues/mine?sort=dueAt&order=asc");
    expect(within(work).getByRole("link", { name: "2 SLA at risk" }).getAttribute("href")).toBe(
      "/queues/mine?sla=breached%2Cat_risk&sort=slaDueAt&order=asc",
    );

    const handover = await card("Latest handover");
    expect(await within(handover).findByText(/^Team soc-l1, .* written by avogel\.$/)).toBeTruthy();
    expect(within(handover).getByText("2 open items handed over.")).toBeTruthy();
    const acknowledgerByNameFromTheDirectory = within(handover).getByText(
      "Acknowledged by R. Keller.",
    );
    expect(acknowledgerByNameFromTheDirectory).toBeTruthy();
    expect(
      within(handover).getByRole("link", { name: "All shift handovers" }).getAttribute("href"),
    ).toBe("/shift-handovers");
    expect(screen.queryByRole("heading", { name: "My requests" })).toBeNull();
    expect(screen.queryByRole("heading", { name: "Sources" })).toBeNull();
  });

  it("lists my next five work items by SLA deadline, asked from the API in that order", async () => {
    const searches: string[] = [];
    const items = Array.from({ length: 7 }, (_, index) =>
      ticket(`SEC-INC-4830${index}`, {
        title: `Case ${index}`,
        sla: [{ name: "response", dueAt: at(`1${index}:00:00`), metAt: null }],
      }),
    );
    server.use(
      http.get(apiUrl("/queues/mine/tickets"), ({ request }) => {
        searches.push(new URL(request.url).search);
        return HttpResponse.json({ items, nextCursor: null });
      }),
    );
    await renderApp("/");
    const work = await card("My queue");
    const next = await within(work).findByRole("table", { name: "Next by SLA deadline" });
    const ids = within(next)
      .getAllByRole("link", { name: /^SEC-INC-/ })
      .map((link) => link.textContent);
    expect(ids).toEqual([
      "SEC-INC-48300",
      "SEC-INC-48301",
      "SEC-INC-48302",
      "SEC-INC-48303",
      "SEC-INC-48304",
    ]);
    expect(within(work).getByRole("link", { name: "SEC-INC-48300" }).getAttribute("href")).toBe(
      "/tickets/SEC-INC-48300",
    );
    expect(new URLSearchParams(searches[0]).get("sort")).toBe("slaDueAt");
    expect(new URLSearchParams(searches[0]).get("order")).toBe("asc");
    expect(
      within(work)
        .getByRole("link", { name: "All work items assigned to me" })
        .getAttribute("href"),
    ).toBe("/queues/mine?sort=slaDueAt&order=asc");
  });

  it("shows my team's SLA from the queue counts, linked to the filtered queue", async () => {
    await renderApp("/");
    const needs = await card("Needs you now");
    const breached = (await within(needs).findByText("SLA breached · SOC L2")).closest("li");
    if (breached === null) throw new Error("no breached tile");
    expect(within(breached).getByText("1")).toBeTruthy();
    expect(within(breached).getByText("of 7 open work items")).toBeTruthy();
    expect(within(breached).getByRole("link", { name: "Show breached" }).getAttribute("href")).toBe(
      "/queues/soc-l2?sla=breached&sort=slaDueAt&order=asc",
    );
    const atRisk = within(needs).getByText("SLA at risk · SOC L2").closest("li");
    if (atRisk === null) throw new Error("no at-risk tile");
    expect(within(atRisk).getByText("2")).toBeTruthy();
    expect(within(atRisk).getByRole("link", { name: "Show at risk" }).getAttribute("href")).toBe(
      "/queues/soc-l2?sla=at_risk&sort=slaDueAt&order=asc",
    );
  });

  it("switches My queue to a team queue with a quick view", async () => {
    const searches: string[] = [];
    server.use(
      http.get(apiUrl("/queues/soc-l2/tickets"), ({ request }) => {
        searches.push(new URL(request.url).search);
        return HttpResponse.json({ items: [incident], nextCursor: null });
      }),
    );
    const { user } = await renderApp("/");
    const work = await card("My queue");
    const views = await within(work).findByRole("group", { name: "Quick views" });
    const team = await within(views).findByRole("button", { name: "SOC L2 7" });
    expect(team.getAttribute("aria-pressed")).toBe("false");
    await user.click(team);
    expect(team.getAttribute("aria-pressed")).toBe("true");
    const table = await within(work).findByRole("table", {
      name: "Next by SLA deadline in SOC L2",
    });
    expect(within(table).getByRole("link", { name: "SEC-INC-48213" })).toBeTruthy();
    expect(new URLSearchParams(searches[0]).get("sort")).toBe("slaDueAt");
    expect(
      within(work).getByRole("link", { name: "All work items in SOC L2" }).getAttribute("href"),
    ).toBe("/queues/soc-l2?sort=slaDueAt&order=asc");
    expect(within(work).getByRole("link", { name: "SLA breached" }).getAttribute("href")).toBe(
      "/queues/soc-l2?sla=breached&sort=slaDueAt&order=asc",
    );
  });

  it("tells an approver how many decisions wait, linked to Approvals", async () => {
    await renderApp("/");
    const needs = await card("Needs you now");
    const tile = (await within(needs).findByText("Your decision")).closest("li");
    if (tile === null) throw new Error("no decision tile");
    expect(await within(tile).findByText("1")).toBeTruthy();
    expect(
      within(tile).getByText("Payments Hub: release payments for jmeier, requested by J. Meier"),
    ).toBeTruthy();
    const link = within(tile).getByRole("link", { name: "Open Approvals" });
    expect(link.getAttribute("href")).toBe("/approvals");
  });

  it("shows staff the decision tile only while a routed step waits for them", async () => {
    serveMe("droth", ["employee"], ["finance"]);
    server.use(
      http.get(apiUrl("/queues"), () =>
        HttpResponse.json([{ id: "approvals", name: "Approvals", kind: "approvals", count: 1 }]),
      ),
    );
    const first = await renderApp("/");
    const needs = await card("Needs you now");
    expect(await within(needs).findByText("Your decision")).toBeTruthy();
    expect(within(needs).getByRole("link", { name: "Open Approvals" })).toBeTruthy();
    first.unmount();

    server.use(
      http.get(apiUrl("/approvals/inbox"), () =>
        HttpResponse.json({ items: [], nextCursor: null }),
      ),
    );
    await renderApp("/");
    await card("My requests");
    await vi.waitFor(() =>
      expect(screen.queryByRole("heading", { name: "Needs you now" })).toBeNull(),
    );
  });

  it("has no brand banner and no 'choose a queue' text: the work comes first", async () => {
    await renderApp("/");
    await card("My queue");
    expect(screen.queryByText("One platform. Every security process. Connected.")).toBeNull();
    expect(screen.queryByText(/Choose a queue/)).toBeNull();
    const topBarWithTheBrandMark = screen.getByRole("banner");
    expect(topBarWithTheBrandMark.textContent).toContain("KNOTS");
  });

  it("degrades one card when its route is not available yet", async () => {
    server.use(
      http.get(apiUrl("/shift-handovers"), () =>
        HttpResponse.json({ code: "not_found", message: "Not found" }, { status: 404 }),
      ),
    );
    await renderApp("/");
    const handover = await card("Latest handover");
    expect(await within(handover).findByText("This is not available yet.")).toBeTruthy();
    const unaffectedWork = await card("My queue");
    expect(await within(unaffectedWork).findByRole("link", { name: /Due today/ })).toBeTruthy();
  });

  it("shows an employee their requests in plain language", async () => {
    serveMe("jmeier", ["employee"], ["finance"]);
    await renderApp("/");
    const requests = await card("My requests");
    expect(await within(requests).findByText("Phishing mail reported by J. Meier")).toBeTruthy();
    expect(within(requests).getByText("SEC-RPT-50120 · Handled by the security team")).toBeTruthy();
    expect(
      within(requests).getByRole("link", { name: "All my requests" }).getAttribute("href"),
    ).toBe("/portal/requests");
    expect(screen.queryByRole("heading", { name: "My queue" })).toBeNull();
    expect(screen.queryByRole("heading", { name: "Latest handover" })).toBeNull();
  });

  it("starts an employee at the portal start, with the portal's own entries", async () => {
    serveMe("jmeier", ["employee"], ["finance"]);
    await renderApp("/");
    const start = await card("Staff portal");
    expect(
      within(start).getByRole("link", { name: "Report a phishing mail" }).getAttribute("href"),
    ).toBe("/portal/report?category=phishing_mail");
    for (const [name, href] of [
      ["Report a security issue", "/portal/report"],
      ["Request access", "/portal/access"],
      ["Request a firewall rule", "/portal/firewall"],
      ["My requests", "/portal/requests"],
    ] as const) {
      expect(within(start).getByRole("link", { name }).getAttribute("href")).toBe(href);
    }
    const hideButtonWithoutSideWindows = screen.queryByRole("button", { name: /from Home$/ });
    expect(hideButtonWithoutSideWindows).toBeNull();
  });

  it("shows a platform admin the health of the sources, counts only", async () => {
    serveMe("admin1", ["platform_admin"], ["platform"]);
    await renderApp("/");
    const sources = await card("Sources");
    expect(await within(sources).findByText("1 of 2 sources healthy.")).toBeTruthy();
    expect(within(sources).getByText("1 source needs attention.")).toBeTruthy();
    expect(
      within(sources)
        .getByRole("link", { name: "Open the sources dashboard" })
        .getAttribute("href"),
    ).toBe("/admin/sources");
    expect(screen.queryByRole("heading", { name: "My queue" })).toBeNull();
  });

  it("names the sources that need attention", async () => {
    serveMe("admin1", ["platform_admin"], ["platform"]);
    await renderApp("/");
    const sources = await card("Sources");
    const list = await within(sources).findByRole("list", { name: "Sources that need attention" });
    const items = within(list).getAllByRole("listitem");
    expect(items).toHaveLength(1);
    expect(within(items[0] as HTMLElement).getByRole("link").textContent).toMatch(
      / needs attention$/,
    );
  });

  it("links a second platform admin straight to the version waiting for promotion", async () => {
    serveMe("admin2", ["platform_admin"], ["platform"]);
    serveFlows();
    await renderApp("/");
    const waiting = await card("1 version waiting for your promotion");
    const link = within(waiting).getByRole("link", {
      name: "Review and promote Defender XDR: normalise alerts v2",
    });
    expect(link.getAttribute("href")).toBe(
      "/admin/flows/defender-xdr-normalise/versions/2#promote",
    );
  });

  it("shows the author no version of their own to promote", async () => {
    serveMe("admin1", ["platform_admin"], ["platform"]);
    serveFlows();
    await renderApp("/");
    await card("Sources");
    expect(screen.queryByRole("heading", { name: /waiting for your promotion/ })).toBeNull();
  });

  it("offers a retry when a card fails", async () => {
    serveMe("admin1", ["platform_admin"]);
    let calls = 0;
    server.use(
      http.get(apiUrl("/sources/stats"), () => {
        calls += 1;
        return HttpResponse.json({ code: "internal", message: "down" }, { status: 503 });
      }),
    );
    const { user } = await renderApp("/");
    const sources = await card("Sources");
    expect(await within(sources).findByText(/This could not be loaded\./)).toBeTruthy();
    await user.click(within(sources).getByRole("button", { name: "Try again" }));
    await vi.waitFor(() => expect(calls).toBe(2));
  });
});
