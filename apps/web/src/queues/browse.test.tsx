import { screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { afterEach, describe, expect, it } from "vitest";

import { browsePosition, forgetList, rememberList } from "../shell/browse";
import { renderApp } from "../shell/test/render";
import { apiUrl, server } from "../shell/test/server";
import { serveCatalog } from "../tags/test/fixtures";
import {
  CLOSED_TASK,
  INCIDENT,
  UNASSIGNED_INCIDENT,
  serveQueue,
  stopRecording,
  ticket,
  type QueueServer,
} from "./test/fixtures";

afterEach(() => {
  stopRecording();
  forgetList();
});

/**
 * "Back to the list" and Previous / Next from a work item list (GP-002). The list a work item
 * was opened from is the list's own URL with its filters and sort, never the work item's:
 * opening an item must not overwrite the remembered list with the ticket page.
 */
const main = () => screen.getByRole("main");

/** `]` is Next and `[` Previous; user-event reads `[[` as a literal `[`. */
const NEXT_KEY = "]";
const PREVIOUS_KEY = "[[";

const CANARY = ticket({
  id: "SEC-INC-48301",
  type: "incident",
  title: "KNOTS canary: Defender XDR alert on canary-ws-01",
  state: "in_progress",
  tags: ["testing"],
});
const TAGGED = { ...INCIDENT, tags: ["phishing-campaign-2026-10", "third-party"] };
const OTHER_TAGGED = { ...UNASSIGNED_INCIDENT, tags: ["third-party"] };
const LIST = { "soc-l2": [TAGGED, OTHER_TAGGED, CANARY, CLOSED_TASK] };

/** The queue and each listed work item's page (the contract fixtures answer the rest). */
function serveList(): QueueServer {
  serveCatalog();
  const api = serveQueue({ tickets: LIST });
  server.use(
    http.get(apiUrl("/tickets/:ticketId"), ({ params }) => {
      const found = LIST["soc-l2"].find((item) => item.id === params.ticketId);
      return found === undefined
        ? HttpResponse.json({ code: "not_found", message: "Not found" }, { status: 404 })
        : HttpResponse.json(found);
    }),
  );
  return api;
}

/** The distinct query strings the list was fetched with. */
const listQueries = (api: QueueServer) =>
  new Set(
    api.requests.filter((r) => r.path.endsWith("/queues/soc-l2/tickets")).map((r) => r.search),
  );

type App = Awaited<ReturnType<typeof renderApp>>;

const here = (app: App) => app.router.state.location.href;

async function rowIds(): Promise<string[]> {
  const table = await within(main()).findByRole("table");
  return within(table)
    .getAllByRole("row")
    .slice(1)
    .map((row) => row.querySelector("a")?.textContent ?? "");
}

/** Opens the list at `path`, waits for `expected` rows, and returns the app. */
async function openList(path: string, expected: string[]): Promise<App> {
  const app = await renderApp(path, { entityDrawer: false });
  await within(main()).findByRole("heading", { level: 1 });
  await waitFor(async () => expect(await rowIds()).toEqual(expected));
  return app;
}

async function openItem(app: App, id: string) {
  const table = within(main()).getByRole("table");
  await app.user.click(within(table).getByRole("link", { name: id }));
  await waitFor(() => expect(app.router.state.location.pathname).toBe(`/tickets/${id}`));
  return screen.findByRole("navigation", { name: "Browse the list" });
}

const back = (nav: HTMLElement) => within(nav).getByRole("link", { name: /^← / });
const browseNav = () => screen.getByRole("navigation", { name: "Browse the list" });

/** The work item page of `id`, at `position` in the remembered list. */
async function expectAt(app: App, id: string, position: string) {
  await waitFor(() => {
    expect(app.router.state.location.pathname).toBe(`/tickets/${id}`);
    expect(within(browseNav()).getByText(position)).toBeTruthy();
  });
}

describe("back to the list", { timeout: 20_000 }, () => {
  it.each([
    ["a queue", "/queues/soc-l2", [TAGGED.id, OTHER_TAGGED.id]],
    [
      "a tag filter with sort",
      "/queues/soc-l2?tag=third-party&sort=priority&order=desc",
      [OTHER_TAGGED.id, TAGGED.id],
    ],
    ["Show test items", "/queues/soc-l2?testing=show", [TAGGED.id, OTHER_TAGGED.id, CANARY.id]],
    [
      "the search results",
      "/queues/soc-l2?status=all&q=finance",
      [OTHER_TAGGED.id, CLOSED_TASK.id],
    ],
  ])("returns from a work item to %s, URL equal", async (_name, path, expected) => {
    const api = serveList();
    const app = await openList(path, expected);
    const listHref = here(app);
    const fetchedBeforeTheItemOpened = [...listQueries(api)];
    const last = expected.at(-1) ?? "";

    const nav = await openItem(app, last);
    expect(back(nav).getAttribute("href")).toBe(listHref);
    expect([...listQueries(api)]).toEqual(fetchedBeforeTheItemOpened);

    await app.user.click(back(nav));
    await waitFor(() => expect(here(app)).toBe(listHref));
    await waitFor(async () => expect(await rowIds()).toEqual(expected));
  });

  it("walks the list with Previous, Next, [ and ], and still goes back to it", async () => {
    serveList();
    const path = "/queues/soc-l2?status=all&testing=show&sort=id&order=asc";
    const order = [TAGGED.id, OTHER_TAGGED.id, CANARY.id, CLOSED_TASK.id];
    const app = await openList(path, order);
    const listHref = here(app);

    const nav = await openItem(app, order[0] ?? "");
    expect(within(nav).getByText("1 of 4")).toBeTruthy();
    expect(within(nav).queryByRole("link", { name: "Previous" })).toBeNull();

    await app.user.click(within(nav).getByRole("link", { name: "Next" }));
    await expectAt(app, OTHER_TAGGED.id, "2 of 4");
    await app.user.keyboard(NEXT_KEY);
    await expectAt(app, CANARY.id, "3 of 4");
    await app.user.keyboard(PREVIOUS_KEY);
    await expectAt(app, OTHER_TAGGED.id, "2 of 4");
    await app.user.click(within(browseNav()).getByRole("link", { name: "Previous" }));
    await expectAt(app, TAGGED.id, "1 of 4");
    expect(back(browseNav()).getAttribute("href")).toBe(listHref);

    await app.user.click(back(browseNav()));
    await waitFor(() => expect(here(app)).toBe(listHref));
    await waitFor(async () => expect(await rowIds()).toEqual(order));
  });
});

describe("the list context is set when a work item is opened (RD-020)", { timeout: 20_000 }, () => {
  it("leaves the remembered list alone while a list is only looked at", async () => {
    serveList();
    rememberList({ caption: "Assigned to me", href: "/queues/mine", ids: [TAGGED.id] });
    const app = await openList("/queues/soc-l2", [TAGGED.id, OTHER_TAGGED.id]);
    expect(browsePosition(TAGGED.id)?.caption).toBe("Assigned to me");
    expect(browsePosition(OTHER_TAGGED.id)).toBeUndefined();

    const priority = within(main()).getByRole("columnheader", { name: "Priority" });
    await app.user.click(within(priority).getByRole("button"));
    await waitFor(() => expect(here(app)).toMatch(/sort=priority/));
    expect(browsePosition(TAGGED.id)?.caption).toBe("Assigned to me");

    const nav = await openItem(app, OTHER_TAGGED.id);
    expect(within(nav).getByText("1 of 2")).toBeTruthy();
    expect(back(nav).getAttribute("href")).toBe("/queues/soc-l2?sort=priority&order=desc");
  });

  it("is set by a click anywhere on the row, not only on the ID", async () => {
    serveList();
    const app = await openList("/queues/soc-l2", [TAGGED.id, OTHER_TAGGED.id]);
    expect(browsePosition(TAGGED.id)).toBeUndefined();
    const row = within(main()).getByRole("link", { name: OTHER_TAGGED.id }).closest("tr");
    const title = row?.querySelectorAll("td")[1];
    if (title === undefined) throw new Error("no title cell");
    await app.user.click(title);
    await waitFor(() =>
      expect(app.router.state.location.pathname).toBe(`/tickets/${OTHER_TAGGED.id}`),
    );
    const nav = await screen.findByRole("navigation", { name: "Browse the list" });
    expect(within(nav).getByText("2 of 2")).toBeTruthy();
    expect(within(nav).getByRole("link", { name: "Previous" }).getAttribute("href")).toBe(
      `/tickets/${TAGGED.id}`,
    );
  });
});
