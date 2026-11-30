import { screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { afterEach, describe, expect, it, vi } from "vitest";

import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";
import {
  CLOSED_TASK,
  INCIDENT,
  QUEUES,
  UNASSIGNED_INCIDENT,
  serveQueue,
  stopRecording,
  ticket,
  type QueueServer,
} from "./test/fixtures";
import { WIDE_VIEWPORT_PX } from "./columns";
import { SEARCH_DEBOUNCE_MS } from "./FilterBar";
import { VIEW_PREFS_KEY } from "./viewPrefs";

const JSDOM_WIDTH = window.innerWidth;

afterEach(() => {
  stopRecording();
  vi.restoreAllMocks();
  window.innerWidth = JSDOM_WIDTH;
});

/**
 * The work item list (KN-020): Open / Closed / All, filters, sort, the URL as the source of
 * the view, cursor paging per view, view settings per viewer, keyboard navigation,
 * announcements and the personal queues.
 */
const main = () => screen.getByRole("main");
const SOC = { "soc-l2": [INCIDENT, UNASSIGNED_INCIDENT, CLOSED_TASK] };

async function open(path: string) {
  const app = await renderApp(path, { entityDrawer: false });
  await within(main()).findByRole("heading", { level: 1 });
  return app;
}

async function ids() {
  const table = await within(main()).findByRole("table");
  return within(table)
    .getAllByRole("row")
    .slice(1)
    .map((row) => row.querySelector("a")?.textContent);
}

async function expectIds(expected: string[]) {
  await waitFor(async () => expect(await ids()).toEqual(expected));
}

/** The query string of the last list request, decoded. */
function lastListQuery(api: QueueServer): URLSearchParams {
  const calls = api.requests.filter((r) => r.path.endsWith("/tickets"));
  return new URLSearchParams(calls.at(-1)?.search ?? "");
}

const search = (router: { state: { location: { search: unknown } } }) =>
  router.state.location.search as Record<string, unknown>;

function header(name: string): HTMLElement {
  const th = within(main())
    .getAllByRole("columnheader")
    .find((cell) => cell.textContent === name);
  if (th === undefined) throw new Error(`no column ${name}`);
  return th;
}

type UserEvents = Awaited<ReturnType<typeof renderApp>>["user"];

/** Opens the filter or view menu whose button matches `name` and returns its panel. */
async function openMenu(user: UserEvents, label: string) {
  const name = new RegExp(`^${label}( \\d+ selected)?$`);
  const isMenuNotSortHeader = (candidate: HTMLElement) => candidate.hasAttribute("aria-expanded");
  const button = within(main()).getAllByRole("button", { name }).find(isMenuNotSortHeader);
  if (button === undefined) throw new Error(`no menu ${label}`);
  if (button.getAttribute("aria-expanded") !== "true") await user.click(button);
  const panel = document.getElementById(button.getAttribute("aria-controls") ?? "");
  if (panel === null) throw new Error("no panel");
  return panel;
}

describe("Open / Closed / All", () => {
  it("lists closed work items under Closed and All, never under Open", async () => {
    const api = serveQueue({ tickets: SOC });
    const { user, router } = await open("/queues/soc-l2");
    await expectIds(["SEC-INC-48213", "SEC-INC-48220"]);
    const show = within(main()).getByRole("group", { name: "Show" });
    expect(within(show).getByRole("radio", { name: "Open" })).toHaveProperty("checked", true);

    await user.click(within(show).getByRole("radio", { name: "Closed" }));
    await expectIds(["SEC-VUL-20417"]);
    expect(lastListQuery(api).get("status")).toBe("closed");
    expect(search(router).status).toBe("closed");
    const [row] = within(main()).getAllByRole("row").slice(1);
    expect(row?.textContent).toContain("Closed");

    await user.click(within(show).getByRole("radio", { name: "All" }));
    await expectIds(["SEC-INC-48213", "SEC-INC-48220", "SEC-VUL-20417"]);
    expect(lastListQuery(api).get("status")).toBe("all");

    await user.click(within(show).getByRole("radio", { name: "Open" }));
    await expectIds(["SEC-INC-48213", "SEC-INC-48220"]);
    const defaultStatusInTheUrl = search(router).status;
    expect(defaultStatusInTheUrl).toBeUndefined();
  });

  it("says so when a queue has no closed work items", async () => {
    serveQueue({ tickets: { "soc-l2": [INCIDENT] } });
    await open("/queues/soc-l2?status=closed");
    expect(await within(main()).findByText("No closed work items in this queue.")).toBeTruthy();
  });
});

describe("sorting", () => {
  it("sorts by a column header, marks it with aria-sort and toggles the order", async () => {
    const api = serveQueue({ tickets: SOC });
    const { user, router } = await open("/queues/soc-l2?status=all");
    await expectIds(["SEC-INC-48213", "SEC-INC-48220", "SEC-VUL-20417"]);
    const columnTheApiCannotSort = header("Actions");
    expect(within(columnTheApiCannotSort).queryByRole("button")).toBeNull();
    expect(
      within(main())
        .getAllByRole("columnheader")
        .filter((th) => th.hasAttribute("aria-sort")),
    ).toEqual([]);

    await user.click(within(header("Priority")).getByRole("button", { name: "Priority" }));
    await expectIds(["SEC-INC-48220", "SEC-INC-48213", "SEC-VUL-20417"]);
    expect(header("Priority").getAttribute("aria-sort")).toBe("descending");
    expect(lastListQuery(api).get("sort")).toBe("priority");
    expect(lastListQuery(api).get("order")).toBe("desc");
    expect(search(router)).toMatchObject({ sort: "priority", order: "desc" });

    await user.click(within(header("Priority")).getByRole("button", { name: "Priority" }));
    await expectIds(["SEC-VUL-20417", "SEC-INC-48213", "SEC-INC-48220"]);
    expect(header("Priority").getAttribute("aria-sort")).toBe("ascending");

    await user.click(within(header("ID")).getByRole("button", { name: "ID" }));
    await expectIds(["SEC-INC-48213", "SEC-INC-48220", "SEC-VUL-20417"]);
    expect(header("ID").getAttribute("aria-sort")).toBe("ascending");
    expect(header("Priority").hasAttribute("aria-sort")).toBe(false);
  });

  it("sorts from the View menu too (narrow screens hide the headers)", async () => {
    const api = serveQueue({ tickets: SOC });
    const { user } = await open("/queues/soc-l2");
    await ids();
    const panel = await openMenu(user, "View");
    await user.selectOptions(within(panel).getByRole("combobox", { name: "Sort by" }), "dueAt");
    await waitFor(() => expect(lastListQuery(api).get("sort")).toBe("dueAt"));
    await user.selectOptions(within(panel).getByRole("combobox", { name: "Order" }), "asc");
    await waitFor(() => expect(lastListQuery(api).get("order")).toBe("asc"));
    expect(header("Due").getAttribute("aria-sort")).toBe("ascending");
  });

  it("sorts by title, type, team and assignee through the API", async () => {
    const api = serveQueue({ tickets: SOC });
    const { user } = await open("/queues/soc-l2?status=all");
    await expectIds(["SEC-INC-48213", "SEC-INC-48220", "SEC-VUL-20417"]);
    for (const [name, sort] of [
      ["Title", "title"],
      ["Type", "type"],
      ["Team", "assignmentGroupId"],
      ["Assignee", "assigneeId"],
    ] as const) {
      await user.click(within(header(name)).getByRole("button", { name }));
      await waitFor(() => expect(lastListQuery(api).get("sort")).toBe(sort));
      expect(lastListQuery(api).get("order")).toBe("asc");
      expect(header(name).getAttribute("aria-sort")).toBe("ascending");
    }
  });
});

describe("filters", () => {
  it("filters by type, priority, team and assignee and clears them again", async () => {
    const api = serveQueue({ tickets: SOC });
    const { user, router } = await open("/queues/soc-l2?status=all");
    await expectIds(["SEC-INC-48213", "SEC-INC-48220", "SEC-VUL-20417"]);

    const types = await openMenu(user, "Type");
    await user.click(within(types).getByRole("checkbox", { name: "Incident" }));
    await expectIds(["SEC-INC-48213", "SEC-INC-48220"]);
    expect(lastListQuery(api).getAll("type")).toEqual(["incident"]);
    expect(within(main()).getByRole("button", { name: "Type 1 selected" })).toBeTruthy();
    await user.keyboard("{Escape}");
    expect(document.activeElement).toBe(
      within(main()).getByRole("button", { name: "Type 1 selected" }),
    );

    const priorities = await openMenu(user, "Priority");
    await user.click(within(priorities).getByRole("checkbox", { name: "Critical" }));
    await expectIds(["SEC-INC-48220"]);
    await user.click(within(priorities).getByRole("checkbox", { name: "High" }));
    await expectIds(["SEC-INC-48213", "SEC-INC-48220"]);
    expect(lastListQuery(api).getAll("priority")).toEqual(["high", "critical"]);
    expect(search(router)).toMatchObject({ type: "incident", priority: "high,critical" });

    const teams = await openMenu(user, "Team");
    await user.click(within(teams).getByRole("checkbox", { name: "SOC L2" }));
    await waitFor(() => expect(lastListQuery(api).getAll("assignmentGroupId")).toEqual(["soc-l2"]));

    await user.selectOptions(within(main()).getByRole("combobox", { name: "Assignee" }), "rkeller");
    await expectIds(["SEC-INC-48213"]);
    expect(lastListQuery(api).get("assigneeId")).toBe("rkeller");

    await user.click(
      within(main()).getAllByRole("button", { name: "Clear filters" })[0] as HTMLElement,
    );
    await expectIds(["SEC-INC-48213", "SEC-INC-48220", "SEC-VUL-20417"]);
    const statusIsNotAFilter = { status: "all" };
    expect(search(router)).toEqual(statusIsNotAFilter);
  });

  it("offers the states of the chosen types' workflows", async () => {
    serveQueue({ tickets: SOC });
    const { user } = await open("/queues/soc-l2");
    await ids();
    const types = await openMenu(user, "Type");
    await user.click(within(types).getByRole("checkbox", { name: "Incident" }));
    const states = await openMenu(user, "State");
    const labels = () =>
      within(states)
        .getAllByRole("checkbox")
        .map((box) => document.querySelector(`label[for="${box.id}"]`)?.textContent);
    await waitFor(() =>
      expect(labels()).toEqual([
        "New",
        "In progress",
        "Contained",
        "Eradication",
        "Recovery",
        "Resolved",
      ]),
    );
  });

  it("searches ID and title after typing settles, with at least two characters", async () => {
    const api = serveQueue({ tickets: SOC });
    const { user, router } = await open("/queues/soc-l2");
    await ids();
    const box = within(main()).getByRole("searchbox", { name: "Search ID or title" });
    await user.type(box, "F");
    await new Promise((resolve) => setTimeout(resolve, SEARCH_DEBOUNCE_MS + 100));
    expect(search(router).q).toBeUndefined();
    await user.type(box, "inance");
    await expectIds(["SEC-INC-48220"]);
    expect(lastListQuery(api).get("q")).toBe("Finance");
    expect(search(router).q).toBe("Finance");
    await user.clear(box);
    await user.type(box, "48213{Enter}");
    await expectIds(["SEC-INC-48213"]);
    expect(lastListQuery(api).get("q")).toBe("48213");
  });

  it("explains an empty result and offers to clear the filters", async () => {
    serveQueue({ tickets: SOC });
    const { user } = await open("/queues/soc-l2?q=nothing-matches");
    expect(await within(main()).findByText("No work items match these filters.")).toBeTruthy();
    const clear = within(main()).getAllByRole("button", { name: "Clear filters" });
    await user.click(clear.at(-1) as HTMLElement);
    await expectIds(["SEC-INC-48213", "SEC-INC-48220"]);
  });

  it("shows a server rejection of the view as an error with a retry", async () => {
    serveQueue({ tickets: SOC });
    server.use(
      http.get(apiUrl("/queues/soc-l2/tickets"), () =>
        HttpResponse.json({ code: "validation_error", message: "x" }, { status: 422 }),
      ),
    );
    await open("/queues/soc-l2?type=incident");
    expect((await within(main()).findByRole("alert")).textContent).toContain(
      "This view has filters the server does not accept.",
    );
  });
});

describe("the URL holds the view", () => {
  it("keeps sort and filters across a reload", async () => {
    window.innerWidth = WIDE_VIEWPORT_PX;
    const api = serveQueue({ tickets: SOC });
    const first = await open("/queues/soc-l2");
    await ids();
    await first.user.click(within(main()).getByRole("radio", { name: "All" }));
    const types = await openMenu(first.user, "Type");
    await first.user.click(within(types).getByRole("checkbox", { name: "Vulnerability" }));
    await first.user.click(within(types).getByRole("checkbox", { name: "Incident" }));
    await first.user.click(within(header("Due")).getByRole("button", { name: "Due" }));
    await expectIds(["SEC-VUL-20417", "SEC-INC-48213", "SEC-INC-48220"]);
    const href = first.router.state.location.href;
    expect(href).toContain("type=incident%2Cvulnerability");
    expect(href).toContain("sort=dueAt");
    first.unmount();

    const reloaded = await open(href);
    await expectIds(["SEC-VUL-20417", "SEC-INC-48213", "SEC-INC-48220"]);
    expect(header("Due").getAttribute("aria-sort")).toBe("ascending");
    expect(within(main()).getByRole("radio", { name: "All" })).toHaveProperty("checked", true);
    expect(within(main()).getByRole("button", { name: "Type 2 selected" })).toBeTruthy();
    const reopened = await openMenu(reloaded.user, "Type");
    expect(within(reopened).getByRole("checkbox", { name: "Incident" })).toHaveProperty(
      "checked",
      true,
    );
    expect(within(reopened).getByRole("checkbox", { name: "Vulnerability" })).toHaveProperty(
      "checked",
      true,
    );
    const query = lastListQuery(api);
    expect(query.getAll("type")).toEqual(["incident", "vulnerability"]);
    expect([query.get("status"), query.get("sort"), query.get("order")]).toEqual([
      "all",
      "dueAt",
      "asc",
    ]);
  });

  it("drops values the contract does not allow and keeps unrelated params", async () => {
    const api = serveQueue({ tickets: SOC });
    const { user, router } = await open(
      "/queues/soc-l2?type=incident,bogus&priority=urgent&sort=description&status=everything&q=F&entity=device:laptop-zh-0412",
    );
    await ids();
    const query = lastListQuery(api);
    expect(query.getAll("type")).toEqual(["incident"]);
    expect(query.getAll("priority")).toEqual([]);
    expect([query.get("status"), query.get("sort"), query.get("q")]).toEqual([
      "open",
      "createdAt",
      null,
    ]);

    await user.click(within(main()).getByRole("radio", { name: "Closed" }));
    await waitFor(() =>
      expect(search(router)).toEqual({
        type: "incident",
        status: "closed",
        entity: "device:laptop-zh-0412",
      }),
    );
  });

  it("keeps the plain queue URL clean", async () => {
    serveQueue({ tickets: { mine: [INCIDENT] } });
    const { router } = await open("/queues/mine");
    await ids();
    expect(router.state.location.href).toBe("/queues/mine");
  });

  it("pages each view with its own cursor", async () => {
    serveQueue();
    const seen: string[] = [];
    server.use(
      http.get(apiUrl("/queues/soc-l2/tickets"), ({ request }) => {
        const params = new URL(request.url).searchParams;
        seen.push(params.toString());
        return HttpResponse.json(
          params.get("cursor") === null
            ? { items: [INCIDENT], nextCursor: "page-2", total: 2 }
            : { items: [UNASSIGNED_INCIDENT], nextCursor: null, total: 2 },
        );
      }),
    );
    const { user } = await open("/queues/soc-l2?priority=high,critical&sort=priority&order=desc");
    await expectIds(["SEC-INC-48213"]);
    await user.click(within(main()).getByRole("button", { name: "Load more work items" }));
    await expectIds(["SEC-INC-48213", "SEC-INC-48220"]);
    const next = new URLSearchParams(seen.at(-1));
    expect(next.get("cursor")).toBe("page-2");
    expect(next.getAll("priority")).toEqual(["high", "critical"]);
    expect(next.get("sort")).toBe("priority");
  });
});

describe("view settings per viewer", () => {
  it("shows optional columns and density from the View menu and remembers them", async () => {
    serveQueue({ tickets: SOC });
    const first = await open("/queues/soc-l2");
    await ids();
    const panel = await openMenu(first.user, "View");
    await first.user.click(within(panel).getByRole("checkbox", { name: "Team" }));
    await first.user.click(within(panel).getByRole("checkbox", { name: "Created" }));
    await first.user.click(within(panel).getByRole("radio", { name: "Compact" }));
    const names = () =>
      within(main())
        .getAllByRole("columnheader")
        .map((th) => th.textContent);
    expect(names()).not.toContain("Team");
    expect(names()).toContain("Created");
    expect(within(main()).getByRole("table").dataset.density).toBe("compact");
    const stored = window.localStorage.getItem(VIEW_PREFS_KEY) ?? "";
    expect(JSON.parse(stored)).toMatchObject({ density: "compact" });
    first.unmount();

    await open("/queues/soc-l2");
    await ids();
    expect(names()).not.toContain("Team");
    expect(names()).toContain("Created");
    expect(within(main()).getByRole("table").dataset.density).toBe("compact");
    const columnsThatCannotBeSwitchedOff = names().slice(0, 2);
    expect(columnsThatCannotBeSwitchedOff).toEqual(["ID", "Title"]);
  });

  it("works with defaults when storage is blocked", async () => {
    vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => {
      throw new Error("blocked");
    });
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new Error("blocked");
    });
    serveQueue({ tickets: SOC });
    const { user } = await open("/queues/soc-l2");
    await ids();
    const panel = await openMenu(user, "View");
    await user.click(within(panel).getByRole("radio", { name: "Compact" }));
    expect(within(main()).getByRole("table").dataset.density).toBe("compact");
  });

  it("ignores malformed stored settings", async () => {
    window.localStorage.setItem(VIEW_PREFS_KEY, "{not json");
    serveQueue({ tickets: SOC });
    await open("/queues/soc-l2");
    await ids();
    expect(within(main()).getByRole("table").dataset.density).toBe("comfortable");
  });
});

describe("keyboard and screen readers", () => {
  it("moves between rows with the arrow keys, Home and End, and opens with Enter", async () => {
    serveQueue({ tickets: SOC });
    const { user, router } = await open("/queues/soc-l2?status=all");
    await expectIds(["SEC-INC-48213", "SEC-INC-48220", "SEC-VUL-20417"]);
    const link = (id: string) => within(main()).getByRole("link", { name: id });
    link("SEC-INC-48213").focus();
    await user.keyboard("{ArrowDown}");
    expect(document.activeElement).toBe(link("SEC-INC-48220"));
    await user.keyboard("{End}");
    expect(document.activeElement).toBe(link("SEC-VUL-20417"));
    await user.keyboard("{ArrowDown}");
    expect(document.activeElement).toBe(link("SEC-VUL-20417"));
    await user.keyboard("{Home}");
    expect(document.activeElement).toBe(link("SEC-INC-48213"));
    await user.keyboard("{ArrowUp}");
    expect(document.activeElement).toBe(link("SEC-INC-48213"));
    await user.keyboard("{ArrowDown}{Enter}");
    await waitFor(() => expect(router.state.location.pathname).toBe("/tickets/SEC-INC-48220"));
  });

  it("moves from a row action to the neighbouring row", async () => {
    serveQueue({ tickets: SOC });
    const { user } = await open("/queues/soc-l2");
    await ids();
    within(main()).getByRole("button", { name: "Actions: SEC-INC-48220" }).focus();
    await user.keyboard("{ArrowUp}");
    expect(document.activeElement).toBe(
      within(main()).getByRole("link", { name: "SEC-INC-48213" }),
    );
  });

  it("describes the table's keys and announces each new result", async () => {
    serveQueue({ tickets: SOC });
    const { user } = await open("/queues/soc-l2");
    await ids();
    const table = within(main()).getByRole("table");
    const hint = document.getElementById(table.getAttribute("aria-describedby") ?? "");
    expect(hint?.textContent).toContain("Arrow keys");
    const live = () =>
      within(main())
        .getAllByRole("status")
        .find((el) => el.getAttribute("aria-live") === "polite");
    await waitFor(() =>
      expect(live()?.textContent).toBe("2 work items found. Sorted by Created, Descending."),
    );
    await user.click(within(main()).getByRole("radio", { name: "Closed" }));
    await waitFor(() =>
      expect(live()?.textContent).toBe("1 work item found. Sorted by Created, Descending."),
    );
    await user.click(within(header("ID")).getByRole("button", { name: "ID" }));
    await waitFor(() =>
      expect(live()?.textContent).toBe("1 work item found. Sorted by ID, Ascending."),
    );
  });
});

describe("personal queues", () => {
  const personal = [
    ...QUEUES,
    { id: "involved", name: "Involved", kind: "involved" as const, capability: null, count: 1 },
    {
      id: "requested",
      name: "Requested by me",
      kind: "requested_by_me" as const,
      capability: null,
      count: 0,
    },
    { id: "watching", name: "Watching", kind: "watching" as const, capability: null, count: 1 },
  ];

  it("lists the involved, requested and watching queues from their own endpoint", async () => {
    const watched = { ...UNASSIGNED_INCIDENT, watching: true };
    const api = serveQueue({
      queues: personal,
      tickets: { involved: [INCIDENT, CLOSED_TASK], requested: [], watching: [watched] },
    });
    const first = await open("/queues/watching");
    await expectIds(["SEC-INC-48220"]);
    expect(within(main()).getByText("Watching", { selector: "td span" })).toBeTruthy();
    first.unmount();

    const second = await open("/queues/involved?status=all");
    await expectIds(["SEC-INC-48213", "SEC-VUL-20417"]);
    second.unmount();

    await open("/queues/requested");
    expect(await within(main()).findByText("You have no open requests.")).toBeTruthy();
    const paths = api.requests.filter((r) => r.path.endsWith("/tickets")).map((r) => r.path);
    expect(paths).toEqual([
      "/api/v1/queues/watching/tickets",
      "/api/v1/queues/involved/tickets",
      "/api/v1/queues/requested/tickets",
    ]);
  });

  it('hides the assignee filter on "Assigned to me"', async () => {
    serveQueue({ tickets: { mine: [INCIDENT], "soc-l2": [INCIDENT] } });
    const first = await open("/queues/mine");
    await ids();
    expect(within(main()).queryByRole("combobox", { name: "Assignee" })).toBeNull();
    first.unmount();
    await open("/queues/soc-l2");
    await ids();
    expect(within(main()).getByRole("combobox", { name: "Assignee" })).toBeTruthy();
  });

  it("shows the team id while team names are unavailable", async () => {
    serveQueue({ tickets: { "soc-l2": [ticket({ id: "SEC-INC-50002", type: "incident" })] } });
    server.use(
      http.get(apiUrl("/assignment-groups"), () =>
        HttpResponse.json({ code: "internal", message: "x" }, { status: 500 }),
      ),
    );
    await open("/queues/soc-l2");
    await ids();
    expect(within(main()).getByRole("cell", { name: "soc-l2" })).toBeTruthy();
  });
});

describe("SLA first (UX WP3)", () => {
  it("sorts by the next SLA deadline from the SLA header, soonest first", async () => {
    const api = serveQueue({ tickets: SOC });
    const { user, router } = await open("/queues/soc-l2?status=all");
    await expectIds(["SEC-INC-48213", "SEC-INC-48220", "SEC-VUL-20417"]);
    await user.click(within(header("SLA")).getByRole("button", { name: "SLA" }));
    await waitFor(() => expect(lastListQuery(api).get("sort")).toBe("slaDueAt"));
    expect(lastListQuery(api).get("order")).toBe("asc");
    expect(search(router)).toMatchObject({ sort: "slaDueAt", order: "asc" });
    expect(header("SLA").getAttribute("aria-sort")).toBe("ascending");
    const withoutAnOpenSlaClockLast = ["SEC-INC-48213", "SEC-INC-48220", "SEC-VUL-20417"];
    await expectIds(withoutAnOpenSlaClockLast);
    await within(main()).findByText("3 work items found. Sorted by SLA, Ascending.");
  });

  it("filters by SLA status through the API (breached, at risk)", async () => {
    const api = serveQueue({ tickets: SOC });
    const { user, router } = await open("/queues/soc-l2");
    await expectIds(["SEC-INC-48213", "SEC-INC-48220"]);
    const panel = await openMenu(user, "SLA");
    expect(
      within(panel)
        .getAllByRole("checkbox")
        .map((box) => box.closest("div")?.textContent),
    ).toEqual(["Breached", "At risk"]);
    await user.click(within(panel).getByRole("checkbox", { name: "Breached" }));
    await expectIds(["SEC-INC-48213"]);
    expect(lastListQuery(api).getAll("slaStatus")).toEqual(["breached"]);
    expect(search(router).sla).toBe("breached");
    expect(within(main()).getByText("1 of 7 work items")).toBeTruthy();
  });

  it("offers quick views as chips that set the URL and clear again", async () => {
    const api = serveQueue({ tickets: SOC });
    const { user, router } = await open("/queues/soc-l2");
    await expectIds(["SEC-INC-48213", "SEC-INC-48220"]);
    const chips = within(main()).getByRole("group", { name: "Quick views" });
    const high = within(chips).getByRole("button", { name: "High+ incidents by SLA" });
    expect(high.getAttribute("aria-pressed")).toBe("false");
    await user.click(high);
    await waitFor(() =>
      expect(search(router)).toMatchObject({
        type: "incident",
        priority: "high,critical",
        sort: "slaDueAt",
        order: "asc",
      }),
    );
    expect(high.getAttribute("aria-pressed")).toBe("true");
    await waitFor(() =>
      expect(lastListQuery(api).getAll("priority")).toEqual(["high", "critical"]),
    );
    expect(within(main()).getByRole("button", { name: "Priority 2 selected" })).toBeTruthy();

    await user.click(within(chips).getByRole("button", { name: "SLA breached" }));
    await waitFor(() => expect(search(router)).toMatchObject({ sla: "breached" }));
    expect(search(router).type).toBeUndefined();
    await expectIds(["SEC-INC-48213"]);

    await user.click(within(chips).getByRole("button", { name: "SLA breached" }));
    await waitFor(() => expect(search(router).sla).toBeUndefined());
    expect(search(router).sort).toBeUndefined();
  });

  it("has no quick views on the requester's own requests", async () => {
    serveQueue({
      queues: [
        ...QUEUES,
        { id: "requested", name: "Requested by me", kind: "requested_by_me", count: 0 },
      ],
      tickets: { requested: [] },
    });
    await open("/queues/requested");
    expect(within(main()).queryByRole("group", { name: "Quick views" })).toBeNull();
  });
});

describe("keyboard shortcuts in lists (UX WP3)", () => {
  it("moves with j and k from anywhere on the page, then Enter opens", async () => {
    serveQueue({ tickets: SOC });
    const { user, router } = await open("/queues/soc-l2?status=all");
    await expectIds(["SEC-INC-48213", "SEC-INC-48220", "SEC-VUL-20417"]);
    const link = (id: string) => within(main()).getByRole("link", { name: id });
    within(main()).getByRole("heading", { level: 1 }).focus();
    await user.keyboard("j");
    expect(document.activeElement).toBe(link("SEC-INC-48213"));
    await user.keyboard("jj");
    expect(document.activeElement).toBe(link("SEC-VUL-20417"));
    await user.keyboard("j");
    expect(document.activeElement).toBe(link("SEC-VUL-20417"));
    await user.keyboard("k");
    expect(document.activeElement).toBe(link("SEC-INC-48220"));
    await user.keyboard("{Enter}");
    await waitFor(() => expect(router.state.location.pathname).toBe("/tickets/SEC-INC-48220"));
  });

  it("leaves j and k to a text field", async () => {
    serveQueue({ tickets: SOC });
    const { user } = await open("/queues/soc-l2");
    await ids();
    const field = within(main()).getByRole("searchbox", { name: "Search ID or title" });
    await user.click(field);
    await user.keyboard("jk");
    expect((field as HTMLInputElement).value).toBe("jk");
    expect(document.activeElement).toBe(field);
  });
});
