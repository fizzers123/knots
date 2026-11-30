import type { QueryClient } from "@tanstack/react-query";
import { screen, waitFor, within } from "@testing-library/react";
import { operations } from "@vibesoar/contracts-ts";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { appCatalogs, createTranslator, type Catalogs } from "../i18n";
import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";
import { ticketCrumbs, topicLabel } from "./BrowseNav";
import { meQueryOptions } from "./queries";
import { serveTicketStory, ticket, TICKET_ID } from "./test/fixtures";

/**
 * RD-021: the work item page as windows (ADR 0020 U1 to U3): the breadcrumb from the
 * team's topic, the windows of the main column and the rail (collapse and open over the
 * page, never hidden), and the auditor's "Audit trail" header action.
 */
const PATH = `/tickets/${TICKET_ID}`;

const SOC_L2 = {
  id: "soc-l2",
  name: "SOC L2",
  capability: "detection",
  topic: "detection_response",
  members: ["rkeller"],
} as const;

const SOC_L2_QUEUE = {
  id: "soc-l2",
  name: "SOC L2",
  kind: "group",
  capability: "detection",
  groupId: "soc-l2",
  topic: "detection_response",
  count: 7,
} as const;

/** The sidebar's topic headings (RD-003 adds them to the core catalog). */
function withTopics(): Catalogs {
  const base = appCatalogs();
  return {
    ...base,
    en: {
      ...base.en,
      "shell.topic.detection_response":
        base.en["shell.topic.detection_response"] ?? "Detection and response",
    },
  };
}

function serveMe(roles: string[]) {
  const me = operations["getMe"]?.response as { user: Record<string, unknown> };
  server.use(
    http.get(apiUrl("/me"), () => HttpResponse.json({ ...me, user: { ...me.user, roles } })),
  );
}

function serveTeam(queues: readonly unknown[]) {
  server.use(
    http.get(apiUrl("/assignment-groups"), () => HttpResponse.json([SOC_L2])),
    http.get(apiUrl("/queues"), () => HttpResponse.json(queues)),
  );
}

async function openTicket(catalogs?: Catalogs) {
  const rendered = await renderApp(PATH, catalogs === undefined ? {} : { catalogs });
  await screen.findByRole("heading", { level: 1, name: ticket.title });
  await screen.findAllByRole("link", { name: "Jana Meier" });
  return rendered;
}

function main() {
  return within(screen.getByRole("main"));
}

/** The header's decision is made once the session is known. */
async function waitUntilTheSessionIsKnown(queryClient: QueryClient): Promise<void> {
  await waitFor(() => expect(queryClient.getQueryData(meQueryOptions.queryKey)).toBeDefined());
}

describe("breadcrumb", () => {
  it("follows the sidebar: the team's topic (a heading without a page), the team's queue (a link), the work item (the page)", async () => {
    serveTicketStory();
    serveTeam([SOC_L2_QUEUE]);
    await openTicket(withTopics());
    const crumbs = main().getByRole("navigation", { name: "Breadcrumb" });
    await waitFor(() =>
      expect(
        within(crumbs)
          .getAllByRole("listitem")
          .map((item) => item.textContent),
      ).toEqual(["Detection and response", "SOC L2", TICKET_ID]),
    );
    expect(
      within(crumbs)
        .getAllByRole("link")
        .map((link) => link.getAttribute("href")),
    ).toEqual(["/queues/soc-l2"]);
    expect(within(crumbs).getByText(TICKET_ID).getAttribute("aria-current")).toBe("page");
  });

  it("links the team only when the person's own queues list it (U5)", async () => {
    serveTicketStory();
    serveTeam([]);
    await openTicket(withTopics());
    const crumbs = main().getByRole("navigation", { name: "Breadcrumb" });
    await within(crumbs).findByText("SOC L2");
    expect(within(crumbs).queryAllByRole("link")).toEqual([]);
  });

  it("never shows a raw catalog key for a topic the catalog does not name", () => {
    const base = appCatalogs();
    const strict = createTranslator(base, "en", { strict: true });
    const loose = createTranslator(base, "en");
    const named = createTranslator(
      { ...base, en: { ...base.en, "shell.topic.exposure": "Exposure" } },
      "en",
      { strict: true },
    );
    expect(topicLabel(strict, "not_a_topic")).toBeUndefined();
    expect(topicLabel(loose, "not_a_topic")).toBeUndefined();
    expect(topicLabel(loose, null)).toBeUndefined();
    expect(topicLabel(named, "exposure")).toBe("Exposure");
    expect(
      ticketCrumbs(loose, { id: "SEC-VUL-1", assignmentGroupId: null }, undefined, []),
    ).toEqual([{ label: "SEC-VUL-1", mono: true }]);
  });
});

describe("windows", () => {
  it("shows the header panel, then Summary, Context (the tab list, with the keys in its note) and Activity, and the rail as windows that can never be hidden (ADR 0020 U2)", async () => {
    serveTicketStory();
    await openTicket();
    const windows = [...document.querySelectorAll("main section[data-window-id]")].map((el) =>
      el.getAttribute("data-window-id"),
    );
    expect(windows).toEqual(
      expect.arrayContaining([
        "ticket.summary",
        "ticket.context",
        "ticket.activity",
        "ticket.next-steps",
        "ticket.assignment",
      ]),
    );
    const carriesThePageNeverARecordValue = /^ticket\.[a-z.-]+$/;
    for (const id of windows) expect(id).toMatch(carriesThePageNeverARecordValue);
    for (const name of ["Summary", "Context", "Activity"]) {
      const window = main().getByRole("region", { name });
      expect(within(window).getByRole("button", { name: `Collapse ${name}` })).toBeTruthy();
      expect(
        within(window).getByRole("button", { name: `Open ${name} over the page` }),
      ).toBeTruthy();
    }
    const context = main().getByRole("region", { name: "Context" });
    expect(within(context).getByRole("tablist", { name: "Context" })).toBeTruthy();
    expect(context.textContent).toContain("1 to 8 switch tabs");
    expect(main().queryAllByRole("button", { name: /^Hide .* from Home$/ })).toEqual([]);
  });

  it("collapses a window to its title bar and keeps its region name", async () => {
    serveTicketStory();
    const { user } = await openTicket();
    const summary = main().getByRole("region", { name: "Summary" });
    await user.click(within(summary).getByRole("button", { name: "Collapse Summary" }));
    expect(within(summary).queryByRole("term")).toBeNull();
    const expand = within(summary).getByRole("button", { name: "Expand Summary" });
    expect(expand.getAttribute("aria-expanded")).toBe("false");
    await user.click(expand);
    expect(within(summary).getAllByRole("term").length).toBeGreaterThan(0);
  });

  it("keeps a single region per name the operators read, which Playwright matches as a case-insensitive substring", async () => {
    serveTicketStory();
    await openTicket();
    for (const name of ["Summary", "Context", "Activity"]) {
      expect(main().getAllByRole("region", { name: new RegExp(name, "i") })).toHaveLength(1);
    }
    await waitFor(() =>
      expect(main().getAllByRole("region", { name: /privileged access/i })).toHaveLength(1),
    );
    const reportingCardWhileShown = document.getElementById("ticket-rail-reporting") as HTMLElement;
    await waitFor(() =>
      expect(
        within(reportingCardWhileShown).getAllByRole("region", { name: /reporting duty/i }),
      ).toHaveLength(1),
    );
  });
});

describe("Audit trail header action", () => {
  it("links internal audit to the audit trail filtered to this work item", async () => {
    serveTicketStory();
    serveMe(["auditor"]);
    await openTicket();
    const header = screen
      .getByRole("heading", { level: 1 })
      .closest("[data-page-header]") as HTMLElement;
    const link = await within(header).findByRole("link", { name: "Audit trail" });
    expect(decodeURIComponent(link.getAttribute("href") ?? "")).toBe(
      `/audit?resource=ticket:${TICKET_ID}`,
    );
  });

  it.each([["analyst_l2"], ["approver"], ["platform_admin"], ["incident_responder"]])(
    "is not offered to %s, who does not read the audit trail",
    async (role) => {
      serveTicketStory();
      serveMe([role]);
      const { queryClient } = await openTicket();
      await waitUntilTheSessionIsKnown(queryClient);
      const header = screen
        .getByRole("heading", { level: 1 })
        .closest("[data-page-header]") as HTMLElement;
      expect(within(header).queryByRole("link", { name: "Audit trail" })).toBeNull();
    },
  );
});

describe("side peek (RD-011)", () => {
  it("gives a case peeked over a case no duplicate ids", async () => {
    serveTicketStory();
    await renderApp(`${PATH}?peek=${TICKET_ID}`);
    await screen.findByRole("heading", { level: 1, name: ticket.title });
    await screen.findAllByRole("region", { name: "Summary" });
    await waitFor(() => expect(screen.getAllByRole("region", { name: "Summary" })).toHaveLength(2));
    const ids = [...document.querySelectorAll("[id]")].map((el) => el.id);
    const duplicates = ids.filter((id, index) => ids.indexOf(id) !== index);
    expect(duplicates).toEqual([]);
  });
});
