import { screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import type { QueryClient } from "@tanstack/react-query";
import type userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it } from "vitest";

import { appCatalogs, type Catalogs } from "../i18n";
import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";
import {
  ANALYST,
  APPROVER,
  AUDITOR,
  FIREWALL_REQUEST,
  INCIDENT,
  QUEUES,
  TEAMS,
  UNASSIGNED_INCIDENT,
  serveMutation,
  serveQueue,
  session,
  stopRecording,
  ticket,
} from "./test/fixtures";
import { WIDE_VIEWPORT_PX } from "./columns";
import type { User } from "./queries";

const JSDOM_WIDTH = window.innerWidth;
const DIRECTORY_DISPLAY_NAME = "R. Keller";

afterEach(() => {
  stopRecording();
  window.innerWidth = JSDOM_WIDTH;
});

/** jsdom has no matchMedia: the column defaults follow `innerWidth`. */
function setViewportWidth(px: number) {
  window.innerWidth = px;
}

const main = () => screen.getByRole("main");

/** Tab from the heading passes the filter bar and the sort headers before the rows' ID links. */
const TABS_PAST_THE_FILTERS_AND_SORT_HEADERS = 40;

async function openQueue(path: string) {
  const app = await renderApp(path);
  await within(main()).findByRole("heading", { level: 1 });
  return app;
}

/** Waits until the session query settled, so a missing button is a decision, not a race. */
async function sessionSettled(queryClient: QueryClient) {
  await waitFor(() => expect(queryClient.getQueryState(["me"])?.status).not.toBe("pending"));
}

async function rows() {
  const table = await within(main()).findByRole("table");
  return within(table).getAllByRole("row").slice(1);
}

/**
 * Buttons inside the rows (row actions), not the filter bar or the sort headers. Items of a
 * closed row menu count too: what matters is what is offered at all.
 */
function rowButtons(options?: { name: RegExp }) {
  const body = within(main()).queryByRole("table")?.querySelector("tbody");
  return body === null || body === undefined
    ? []
    : within(body as HTMLElement).queryAllByRole("button", { ...options, hidden: true });
}

/** Opens a row's compact action menu ("⋯", named "Actions: <id>"). */
async function openRowMenu(user: ReturnType<typeof userEvent.setup>, id: string) {
  await user.click(within(main()).getByRole("button", { name: `Actions: ${id}` }));
}

function defined<T>(value: T | undefined): T {
  if (value === undefined) throw new Error("expected a value");
  return value;
}

const pathname = (router: { state: { location: { pathname: string } } }) =>
  router.state.location.pathname;

describe("queue list", () => {
  it("shows ID, title, type, state, priority, team, assignee, updated, due and SLA", async () => {
    setViewportWidth(WIDE_VIEWPORT_PX);
    serveQueue();
    await openQueue("/queues/soc-l2");
    const heading = within(main()).getByRole("heading", { level: 1 });
    expect(heading.textContent).toBe("SOC L2");
    const table = await within(main()).findByRole("table", { name: "Work items in SOC L2" });
    const headers = within(table)
      .getAllByRole("columnheader")
      .map((th) => th.textContent);
    expect(headers).toEqual([
      "ID",
      "Title",
      "Type",
      "State",
      "Priority",
      "Team",
      "Assignee",
      "Updated",
      "Due",
      "SLA",
      "Tags",
      "Actions",
    ]);

    const teamNamesFromTheAssignmentGroups = { name: "SOC L2" };
    await within(table).findAllByRole("cell", teamNamesFromTheAssignmentGroups);
    const [first, second] = await rows();
    const cells = within(defined(first))
      .getAllByRole("cell")
      .map((td) => td.textContent);
    expect(cells.slice(0, 7)).toEqual([
      "SEC-INC-48213",
      "Malware contained on LAPTOP-ZH-0412",
      "Incident",
      "Contained",
      "High",
      "SOC L2",
      DIRECTORY_DISPLAY_NAME,
    ]);
    const updated = defined(first).querySelector("time");
    expect(updated?.getAttribute("dateTime")).toBe("2026-10-27T08:05:00Z");
    expect(updated?.textContent).not.toBe("");
    expect(cells[8]).toBe("—");
    expect(cells[9]).toBe("Breached");

    const secondCells = within(defined(second))
      .getAllByRole("cell")
      .map((td) => td.textContent);
    expect(secondCells[3]).toBe("New");
    expect(secondCells[4]).toBe("Critical");
    expect(secondCells[6]).toBe("Unassigned");
    expect(secondCells[9]).toMatch(/^Due .*2099/);
  });

  it("heads a team queue with its topic and a personal queue with My work (RD-020)", async () => {
    serveQueue();
    const { user } = await openQueue("/queues/soc-l2");
    const trail = () =>
      within(within(main()).getByRole("navigation", { name: "Breadcrumb" })).getAllByRole(
        "listitem",
      );
    expect(trail().map((item) => item.textContent)).toEqual(["Detection and response", "SOC L2"]);
    const [topicWithoutPage, queueAsCurrentPage] = trail();
    expect(within(defined(topicWithoutPage)).queryByRole("link")).toBeNull();
    expect(defined(queueAsCurrentPage).querySelector("[aria-current=page]")?.textContent).toBe(
      "SOC L2",
    );
    expect(within(main()).getByText("7 work items")).toBeTruthy();

    await user.click(await screen.findByRole("button", { name: "Network and firewall" }));
    await user.click(screen.getByRole("link", { name: /Network Security/ }));
    await within(main()).findByRole("heading", { level: 1, name: "Network Security" });
    expect(trail().map((item) => item.textContent)).toEqual([
      "Network and firewall",
      "Network Security",
    ]);

    await user.click(screen.getByRole("link", { name: /^Assigned to me/ }));
    await within(main()).findByRole("heading", { level: 1, name: "Assigned to me" });
    expect(trail().map((item) => item.textContent)).toEqual(["My work", "Assigned to me"]);
  });

  it("shows the list in a window with a table that scrolls sideways, never cut", async () => {
    serveQueue();
    await openQueue("/queues/soc-l2");
    const table = await within(main()).findByRole("table", { name: "Work items in SOC L2" });
    const window = within(main()).getByRole("region", { name: "Work items" });
    expect(window.tagName).toBe("SECTION");
    expect(window.textContent).toContain("Sorted by Created, Descending");
    const keyboardScrollableRegion = within(window).getByRole("region", {
      name: "Work items in SOC L2",
    });
    expect(keyboardScrollableRegion.contains(table)).toBe(true);
    expect(keyboardScrollableRegion.getAttribute("tabindex")).toBe("0");
    expect(keyboardScrollableRegion.dataset.stack).toBe("true");
    const raisedQuickViewToggles = within(window).getByRole("group", { name: "Quick views" });
    for (const button of within(raisedQuickViewToggles).getAllByRole("button")) {
      expect(button.className).toContain("bevel-button");
      expect(button.getAttribute("aria-pressed")).toBe("false");
    }
  });

  it("leaves Updated and Due out below 1440px but offers them in the View menu", async () => {
    setViewportWidth(1280);
    serveQueue();
    const { user } = await openQueue("/queues/soc-l2");
    const table = await within(main()).findByRole("table", { name: "Work items in SOC L2" });
    const headers = within(table)
      .getAllByRole("columnheader")
      .map((th) => th.textContent);
    expect(headers).toEqual([
      "ID",
      "Title",
      "Type",
      "State",
      "Priority",
      "Team",
      "Assignee",
      "SLA",
      "Tags",
      "Actions",
    ]);
    await user.click(within(main()).getByRole("button", { name: "View" }));
    const due = within(main()).getByRole("checkbox", { name: "Due" });
    expect((due as HTMLInputElement).checked).toBe(false);
    await user.click(due);
    expect(within(table).getByRole("columnheader", { name: "Due" })).toBeTruthy();
  });

  it("keeps the whole title for assistive technology and the tooltip, clamped visually", async () => {
    serveQueue();
    await openQueue("/queues/soc-l2");
    const [first] = await rows();
    const title = within(defined(first)).getByText("Malware contained on LAPTOP-ZH-0412");
    expect(title.getAttribute("title")).toBe("Malware contained on LAPTOP-ZH-0412");
  });

  it("renders API text as text, never as HTML", async () => {
    const evil = ticket({
      id: "SEC-INC-50001",
      type: "incident",
      title: '<img src=x onerror="alert(1)"> phishing',
    });
    serveQueue({ tickets: { "soc-l2": [evil] } });
    await openQueue("/queues/soc-l2");
    const [row] = await rows();
    expect(within(defined(row)).getByText('<img src=x onerror="alert(1)"> phishing')).toBeTruthy();
    expect(main().querySelector("img")).toBeNull();
  });

  it("shows the count from the API, not the number of loaded rows", async () => {
    serveQueue();
    await openQueue("/queues/soc-l2");
    expect(within(main()).getByText("7 work items")).toBeTruthy();
    await rows();
    expect(within(main()).getByText("Showing 2 of 2")).toBeTruthy();
  });

  it('counts "1 of 7 work items" in the heading while filters narrow the list', async () => {
    serveQueue();
    await openQueue("/queues/soc-l2?priority=critical");
    expect(await within(main()).findByText("1 of 7 work items")).toBeTruthy();
    expect(await rows()).toHaveLength(1);
  });

  it('serves "Assigned to me" and every group queue from their own endpoint', async () => {
    const api = serveQueue({
      tickets: { mine: [INCIDENT], "network-security": [FIREWALL_REQUEST] },
    });
    const { user } = await openQueue("/queues/mine");
    expect(within(main()).getByRole("heading", { level: 1 }).textContent).toBe("Assigned to me");
    expect(within(main()).getByText("2 work items")).toBeTruthy();
    expect((await rows()).map((row) => row.querySelector("a")?.textContent)).toEqual([
      "SEC-INC-48213",
    ]);

    const foldedTopicGroupOfAnotherTeam = await screen.findByRole("button", {
      name: "Network and firewall",
    });
    await user.click(foldedTopicGroupOfAnotherTeam);
    await user.click(screen.getByRole("link", { name: /Network Security/ }));
    await within(main()).findByRole("heading", { level: 1, name: "Network Security" });
    expect(within(main()).getByText("3 work items")).toBeTruthy();
    expect((await rows()).map((row) => row.querySelector("a")?.textContent)).toEqual([
      "FW-REQ-31555",
    ]);
    const ticketCalls = api.requests.filter((r) => r.path.endsWith("/tickets"));
    expect(ticketCalls.map((r) => r.path)).toEqual([
      "/api/v1/queues/mine/tickets",
      "/api/v1/queues/network-security/tickets",
    ]);
    expect(ticketCalls[0]?.search).toBe("?status=open&sort=createdAt&order=desc&limit=50");
  });

  it("loads further pages with the cursor", async () => {
    serveQueue();
    server.use(
      http.get(apiUrl("/queues/soc-l2/tickets"), ({ request }) => {
        const cursor = new URL(request.url).searchParams.get("cursor");
        return HttpResponse.json(
          cursor === null
            ? { items: [INCIDENT], nextCursor: "page-2", total: 2 }
            : { items: [UNASSIGNED_INCIDENT], nextCursor: null, total: 2 },
        );
      }),
    );
    const { user } = await openQueue("/queues/soc-l2");
    expect(await rows()).toHaveLength(1);
    await user.click(within(main()).getByRole("button", { name: "Load more work items" }));
    await waitFor(async () => expect(await rows()).toHaveLength(2));
    expect(within(main()).queryByRole("button", { name: "Load more work items" })).toBeNull();
  });

  it("says when a queue is empty", async () => {
    serveQueue({ tickets: { "soc-l2": [] } });
    await openQueue("/queues/soc-l2");
    expect(await within(main()).findByText("No open work items in this queue.")).toBeTruthy();
    expect(within(main()).queryByRole("table")).toBeNull();
  });
});

describe("opening tickets", () => {
  it("opens the ticket from every row with a click anywhere on the row", async () => {
    serveQueue();
    const { user, router } = await openQueue("/queues/soc-l2");
    for (const id of ["SEC-INC-48213", "SEC-INC-48220"]) {
      await router.navigate({ to: "/queues/$queueId", params: { queueId: "soc-l2" } });
      const row = (await rows()).find((r) => r.textContent?.includes(id));
      await user.click(defined(within(defined(row)).getAllByRole("cell")[2]));
      await waitFor(() => expect(pathname(router)).toBe(`/tickets/${id}`));
    }
  });

  it("opens the ticket from every row with the keyboard (Tab to the ID, Enter)", async () => {
    serveQueue({ me: session(AUDITOR) });
    const { user, router } = await openQueue("/queues/soc-l2");
    for (const id of ["SEC-INC-48213", "SEC-INC-48220"]) {
      await router.navigate({ to: "/queues/$queueId", params: { queueId: "soc-l2" } });
      await rows();
      within(main()).getByRole("heading", { level: 1 }).focus();
      const link = within(main()).getByRole("link", { name: id });
      for (
        let i = 0;
        i < TABS_PAST_THE_FILTERS_AND_SORT_HEADERS && document.activeElement !== link;
        i += 1
      )
        await user.tab();
      expect(document.activeElement).toBe(link);
      expect(link.getAttribute("href")).toBe(`/tickets/${id}`);
      await user.keyboard("{Enter}");
      await waitFor(() => expect(pathname(router)).toBe(`/tickets/${id}`));
    }
  });

  it("gives every ID link the ticket title as its description", async () => {
    serveQueue();
    await openQueue("/queues/soc-l2");
    for (const row of await rows()) {
      const link = within(row).getByRole("link");
      const described = document.getElementById(link.getAttribute("aria-describedby") ?? "");
      expect(described?.textContent).toBe(within(row).getAllByRole("cell")[1]?.textContent);
    }
  });

  it("does not open the ticket when a row action is used", async () => {
    serveQueue();
    serveMutation("/tickets/:ticketId/assignment", {
      ...UNASSIGNED_INCIDENT,
      assigneeId: "rkeller",
    });
    const { user, router } = await openQueue("/queues/soc-l2");
    await rows();
    await openRowMenu(user, "SEC-INC-48220");
    await user.click(within(main()).getByRole("button", { name: "Assign to me: SEC-INC-48220" }));
    await within(main()).findByText("SEC-INC-48220 is now assigned to you.");
    expect(pathname(router)).toBe("/queues/soc-l2");
  });
});

describe("assign to me", () => {
  it("assigns the ticket to the signed-in user and refreshes the counts", async () => {
    const api = serveQueue();
    const bodies = serveMutation("/tickets/:ticketId/assignment", {
      ...UNASSIGNED_INCIDENT,
      assigneeId: ANALYST.id,
    });
    const { user } = await openQueue("/queues/soc-l2");
    await rows();
    const alreadyAssignedToTheUser = rowButtons({ name: /SEC-INC-48213/ });
    expect(alreadyAssignedToTheUser).toEqual([]);

    api.setQueues(QUEUES.map((q) => (q.id === "soc-l2" ? { ...q, count: 6 } : q)));
    api.setTickets("soc-l2", [INCIDENT, { ...UNASSIGNED_INCIDENT, assigneeId: ANALYST.id }]);
    await openRowMenu(user, "SEC-INC-48220");
    const button = within(main()).getByRole("button", { name: "Assign to me: SEC-INC-48220" });
    expect(button.textContent).toBe("Assign to me");
    await user.click(button);

    await within(main()).findByText("SEC-INC-48220 is now assigned to you.");
    expect(bodies).toEqual([{ assigneeId: "rkeller" }]);
    await within(main()).findByText("6 work items");
    await waitFor(() => expect(rowButtons({ name: /^Assign to me/ })).toEqual([]));
  });

  it("reports a failed assignment without leaving the queue", async () => {
    serveQueue();
    serveMutation("/tickets/:ticketId/assignment", { code: "forbidden", message: "x" }, 403);
    const { user } = await openQueue("/queues/soc-l2");
    await rows();
    await openRowMenu(user, "SEC-INC-48220");
    await user.click(within(main()).getByRole("button", { name: "Assign to me: SEC-INC-48220" }));
    expect(
      await within(main()).findByText("SEC-INC-48220 could not be assigned to you. Try again."),
    ).toBeTruthy();
  });

  it("asks before taking a colleague's work item, and only assigns after a yes", async () => {
    const colleagues = { ...UNASSIGNED_INCIDENT, assigneeId: "avogel" };
    serveQueue({ tickets: { "soc-l2": [colleagues] } });
    server.use(
      http.get(apiUrl("/users"), () =>
        HttpResponse.json({
          items: [
            { id: "avogel", displayName: "A. Vogel" },
            { id: "rkeller", displayName: "R. Keller" },
          ],
          nextCursor: null,
        }),
      ),
    );
    const bodies = serveMutation("/tickets/:ticketId/assignment", {
      ...colleagues,
      assigneeId: ANALYST.id,
    });
    const { user } = await openQueue("/queues/soc-l2");
    await within(main()).findByRole("cell", { name: "A. Vogel" });

    await openRowMenu(user, "SEC-INC-48220");
    await user.click(within(main()).getByRole("button", { name: "Assign to me: SEC-INC-48220" }));
    let dialog = screen.getByRole("dialog", { name: "Take over SEC-INC-48220?" });
    expect(dialog.getAttribute("aria-modal")).toBe("true");
    expect(
      within(dialog).getByText("SEC-INC-48220 is assigned to A. Vogel. Assign it to you instead?"),
    ).toBeTruthy();
    const safeAnswer = within(dialog).getByRole("button", { name: "Cancel" });
    expect(document.activeElement).toBe(safeAnswer);
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog")).toBeNull();
    await waitFor(() =>
      expect(document.activeElement).toBe(
        within(main()).getByRole("button", { name: "Actions: SEC-INC-48220" }),
      ),
    );
    expect(bodies).toEqual([]);

    await openRowMenu(user, "SEC-INC-48220");
    await user.click(within(main()).getByRole("button", { name: "Assign to me: SEC-INC-48220" }));
    dialog = screen.getByRole("dialog", { name: "Take over SEC-INC-48220?" });
    await user.click(within(dialog).getByRole("button", { name: "Assign to me" }));
    await within(main()).findByText("SEC-INC-48220 is now assigned to you.");
    expect(bodies).toEqual([{ assigneeId: "rkeller" }]);
  });

  it("offers no actions to a read-only auditor, outside the group or without a session", async () => {
    for (const setup of [
      { me: session(AUDITOR) },
      { me: session({ ...ANALYST, groupIds: ["fw-ops"] }) },
      { meStatus: 401 },
    ]) {
      serveQueue(setup);
      const { unmount, queryClient } = await openQueue("/queues/soc-l2");
      await rows();
      await sessionSettled(queryClient);
      expect(rowButtons()).toEqual([]);
      unmount();
    }
  });
});

describe("approve and reject", () => {
  const approvals = { "network-security": [FIREWALL_REQUEST] };

  it("approves a request after confirmation, with an optional note", async () => {
    const api = serveQueue({ me: session(APPROVER), tickets: approvals });
    const bodies = serveMutation("/tickets/:ticketId/decision", {
      ...FIREWALL_REQUEST,
      state: "approved",
    });
    const { user, router } = await openQueue("/queues/network-security");
    await rows();
    api.setTickets("network-security", []);

    await openRowMenu(user, "FW-REQ-31555");
    await user.click(within(main()).getByRole("button", { name: "Approve: FW-REQ-31555" }));
    const dialog = screen.getByRole("dialog", { name: "Approve FW-REQ-31555" });
    expect(dialog.getAttribute("aria-modal")).toBe("true");
    const note = within(dialog).getByRole("textbox", { name: "Note (optional)" });
    expect(document.activeElement).toBe(note);
    await user.type(note, "Scope checked.");
    await user.click(within(dialog).getByRole("button", { name: "Approve" }));

    await within(main()).findByText("FW-REQ-31555 approved.");
    expect(bodies).toEqual([{ decision: "approve", noteMd: "Scope checked." }]);
    expect(screen.queryByRole("dialog")).toBeNull();
    await within(main()).findByText("No open work items in this queue.");
    expect(document.activeElement).toBe(within(main()).getByRole("heading", { level: 1 }));
    expect(pathname(router)).toBe("/queues/network-security");
  });

  it("requires a reason to reject and sends nothing without one", async () => {
    serveQueue({ me: session(APPROVER), tickets: approvals });
    const bodies = serveMutation("/tickets/:ticketId/decision", {
      ...FIREWALL_REQUEST,
      state: "rejected",
    });
    const { user } = await openQueue("/queues/network-security");
    await rows();
    await openRowMenu(user, "FW-REQ-31555");
    await user.click(within(main()).getByRole("button", { name: "Reject: FW-REQ-31555" }));
    const dialog = screen.getByRole("dialog", { name: "Reject FW-REQ-31555" });
    const reason = within(dialog).getByRole("textbox", { name: "Reason for the rejection" });

    await user.type(reason, "   ");
    await user.click(within(dialog).getByRole("button", { name: "Reject" }));
    expect(within(dialog).getByText("Give a reason for the rejection.")).toBeTruthy();
    expect(reason.getAttribute("aria-invalid")).toBe("true");
    expect(bodies).toEqual([]);

    await user.type(reason, "Too broad: all clients.");
    await user.keyboard("{Tab}{Tab}{Enter}");
    await within(main()).findByText("FW-REQ-31555 rejected.");
    expect(bodies).toEqual([{ decision: "reject", noteMd: "Too broad: all clients." }]);
  });

  it("explains a conflict and keeps the dialog open", async () => {
    serveQueue({ me: session(APPROVER), tickets: approvals });
    serveMutation("/tickets/:ticketId/decision", { code: "conflict", message: "x" }, 409);
    const { user } = await openQueue("/queues/network-security");
    await rows();
    await openRowMenu(user, "FW-REQ-31555");
    await user.click(within(main()).getByRole("button", { name: "Approve: FW-REQ-31555" }));
    const dialog = screen.getByRole("dialog");
    await user.click(within(dialog).getByRole("button", { name: "Approve" }));
    expect((await within(dialog).findByRole("alert")).textContent).toBe(
      "This request is no longer waiting for your decision. Reload the queue to see its state.",
    );
  });

  it("closes with Escape or Cancel and returns focus to the menu that opened it", async () => {
    serveQueue({ me: session(APPROVER), tickets: approvals });
    const { user } = await openQueue("/queues/network-security");
    await rows();
    const menu = within(main()).getByRole("button", { name: "Actions: FW-REQ-31555" });
    await user.click(menu);
    await user.click(within(main()).getByRole("button", { name: "Approve: FW-REQ-31555" }));
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog")).toBeNull();
    await waitFor(() => expect(document.activeElement).toBe(menu));

    await user.click(menu);
    await user.click(within(main()).getByRole("button", { name: "Reject: FW-REQ-31555" }));
    const dialog = screen.getByRole("dialog");
    await user.tab();
    await user.tab();
    expect(document.activeElement?.textContent).toBe("Reject");
    await user.tab();
    expect(document.activeElement).toBe(within(dialog).getByRole("textbox"));
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("dialog")).toBeNull();
    await waitFor(() => expect(document.activeElement).toBe(menu));
  });

  it("never offers approve or reject on the user's own request", async () => {
    const own = [
      { ...FIREWALL_REQUEST, id: "FW-REQ-31556", requesterId: APPROVER.id, createdBy: "rhuber" },
      { ...FIREWALL_REQUEST, id: "FW-REQ-31557", requesterId: "rhuber", createdBy: APPROVER.id },
      { ...FIREWALL_REQUEST, id: "FW-REQ-31558", requesterId: null, createdBy: null },
    ];
    serveQueue({
      me: session(APPROVER),
      tickets: { "network-security": [...own, FIREWALL_REQUEST] },
    });
    const { queryClient } = await openQueue("/queues/network-security");
    expect(await rows()).toHaveLength(4);
    await sessionSettled(queryClient);
    const offeredOnlyForSomeoneElsesRequest = rowButtons({ name: /^(Approve|Reject)/ }).map(
      (button) => button.getAttribute("aria-label"),
    );
    expect(offeredOnlyForSomeoneElsesRequest).toEqual([
      "Approve: FW-REQ-31555",
      "Reject: FW-REQ-31555",
    ]);
  });

  it("is not offered for incidents, other states or users without the approver role", async () => {
    const tickets = {
      "network-security": [
        { ...FIREWALL_REQUEST, id: "FW-REQ-31560", state: "approved" },
        { ...INCIDENT, requesterId: "rhuber", assignmentGroupId: "network-security" },
      ],
    };
    serveQueue({ me: session(APPROVER), tickets });
    const first = await openQueue("/queues/network-security");
    expect(await rows()).toHaveLength(2);
    await sessionSettled(first.queryClient);
    expect(rowButtons()).toEqual([]);
    first.unmount();

    serveQueue({
      me: session({ ...ANALYST, groupIds: ["network-security"] }),
      tickets: approvals,
    });
    await openQueue("/queues/network-security");
    await rows();
    expect(rowButtons({ name: /^(Approve|Reject)/ })).toEqual([]);
    expect(rowButtons({ name: /^Assign to me: FW-REQ-31555$/ })).toHaveLength(1);
  });
});

describe("errors and unknown queues", () => {
  it("shows not found for a queue the API does not list, without loading tickets", async () => {
    const api = serveQueue();
    await openQueue("/queues/unknown-queue");
    expect(within(main()).getByRole("heading", { level: 1 }).textContent).toBe("Queue not found");
    expect(api.requests.some((r) => r.path.includes("/queues/unknown-queue"))).toBe(false);
  });

  it("rejects a malformed queue id without calling the API for it", async () => {
    const api = serveQueue();
    await openQueue("/queues/BAD%20ID");
    expect(within(main()).getByRole("heading", { level: 1 }).textContent).toBe("Queue not found");
    expect(api.requests.some((r) => r.path.includes("/tickets"))).toBe(false);
  });

  it("shows a forbidden message for 403 and a retry for other errors", async () => {
    serveQueue();
    server.use(
      http.get(apiUrl("/queues/soc-l2/tickets"), () =>
        HttpResponse.json({ code: "forbidden", message: "x" }, { status: 403 }),
      ),
    );
    const first = await openQueue("/queues/soc-l2");
    expect((await within(main()).findByRole("alert")).textContent).toContain(
      "You do not have access to this queue.",
    );
    first.unmount();

    let calls = 0;
    server.use(
      http.get(apiUrl("/queues/soc-l2/tickets"), () => {
        calls += 1;
        return calls === 1
          ? HttpResponse.json({ code: "internal", message: "x" }, { status: 500 })
          : HttpResponse.json({ items: [INCIDENT], nextCursor: null });
      }),
    );
    const { user } = await openQueue("/queues/soc-l2");
    const alert = await within(main()).findByRole("alert");
    expect(alert.textContent).toContain("This queue could not be loaded.");
    await user.click(within(alert).getByRole("button", { name: "Try again" }));
    expect(await rows()).toHaveLength(1);
  });

  it("treats a response that fails the zod schema as an error, not as data", async () => {
    serveQueue();
    server.use(
      http.get(apiUrl("/queues/soc-l2/tickets"), () =>
        HttpResponse.json({ items: [{ ...INCIDENT, priority: "urgent" }], nextCursor: null }),
      ),
    );
    await openQueue("/queues/soc-l2");
    expect((await within(main()).findByRole("alert")).textContent).toContain(
      "This queue could not be loaded.",
    );
    expect(within(main()).queryByRole("table")).toBeNull();
  });

  it("shows an error when the queue list cannot be loaded", async () => {
    server.use(
      http.get(apiUrl("/queues"), () =>
        HttpResponse.json({ code: "internal", message: "x" }, { status: 500 }),
      ),
    );
    await renderApp("/queues/soc-l2");
    expect((await within(main()).findByRole("alert")).textContent).toContain(
      "This queue could not be loaded.",
    );
  });
});

describe("i18n (NFR-14)", () => {
  it("renders only catalog text or API data in the queue view", async () => {
    serveQueue({ me: session(APPROVER), tickets: { "network-security": [FIREWALL_REQUEST] } });
    const base = appCatalogs();
    const marked: Catalogs = {
      ...base,
      en: Object.fromEntries(Object.entries(base.en).map(([key, text]) => [key, `⟦${text}⟧`])),
    };
    await renderApp("/queues/network-security", { catalogs: marked });
    const table = await within(main()).findByRole("table");
    await within(main()).findByRole("cell", { name: "Network Security" });
    const teamNamesAndMemberIds = [
      "Network Security",
      "SOC L2",
      ...TEAMS.flatMap((team) => team.members),
    ];
    const ticketData = ["FW-REQ-31555", FIREWALL_REQUEST.title];
    const tagCatalogLabels = ["Migrated history", "Third party"];
    const insiderStubIdAndTeam = ["SEC-ITP-48401", "insider-risk"];
    const apiData = new Set([
      ...teamNamesAndMemberIds,
      DIRECTORY_DISPLAY_NAME,
      ...ticketData,
      ...tagCatalogLabels,
      ...insiderStubIdAndTeam,
    ]);
    const offenders: string[] = [];
    const walker = document.createTreeWalker(main(), NodeFilter.SHOW_TEXT);
    for (let node = walker.nextNode(); node !== null; node = walker.nextNode()) {
      const text = node.textContent?.trim() ?? "";
      const isApiDateFormattedByIntl = node.parentElement?.closest("time") !== null;
      if (text !== "" && !text.includes("⟦") && !apiData.has(text) && !isApiDateFormattedByIntl) {
        offenders.push(text);
      }
    }
    for (const element of table.querySelectorAll("[aria-label],[data-label]")) {
      for (const name of ["aria-label", "data-label"]) {
        const value = element.getAttribute(name);
        if (value !== null && !value.includes("⟦")) offenders.push(`${name}=${value}`);
      }
    }
    expect(offenders).toEqual([]);
  });
});

describe("Waiting for my approval", () => {
  it("keeps Approve and Reject visible in the row, for a line manager too", async () => {
    const manager: User = {
      id: "droth",
      displayName: "D. Roth",
      roles: ["employee"],
      groupIds: [],
    };
    const request = { ...FIREWALL_REQUEST, assignmentGroupId: null };
    serveQueue({ me: session(manager), tickets: { approvals: [request] } });
    const { queryClient } = await openQueue("/queues/approvals");
    await rows();
    await sessionSettled(queryClient);
    expect(within(main()).getByRole("button", { name: "Approve: FW-REQ-31555" })).toBeTruthy();
    expect(within(main()).getByRole("button", { name: "Reject: FW-REQ-31555" })).toBeTruthy();
    expect(within(main()).queryByRole("button", { name: /^Actions: / })).toBeNull();
  });
});
