import { screen, waitFor, within } from "@testing-library/react";
import { createRoute } from "@tanstack/react-router";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import type { RouteFactory } from "../shell/registry";
import { renderApp } from "../shell/test/render";
import { apiUrl, server } from "../shell/test/server";
import { EntityLink, useOpenEntity } from ".";
import * as entityRoutes from "./routes";
import { LAPTOP, RULE_88, RULE_88_NAME, STEINER, STEINER_COMMENT, serveGraph } from "./test/graph";
import { REQUEST_ID, REQUEST_TITLE, serveWorkItems } from "./test/workItems";

/** A page as another feature would write it: entity mentions (the shell hosts the drawer). */
function TicketLikePage() {
  return (
    <div>
      <h1>{"SEC-INC-48213"}</h1>
      <p>
        <EntityLink entityId={LAPTOP} />
      </p>
      <p>
        <EntityLink entityId={RULE_88} />
      </p>
    </div>
  );
}

/** The same mentions without a host (shell drawer off): links fall back to the entity page. */
function HostlessPage() {
  return (
    <p>
      <EntityLink entityId={RULE_88}>{"Rule #88"}</EntityLink>
    </p>
  );
}

const demoRoutes: RouteFactory = (parent) => [
  createRoute({ getParentRoute: () => parent, path: "/demo", component: TicketLikePage }),
  createRoute({ getParentRoute: () => parent, path: "/hostless", component: HostlessPage }),
  createRoute({
    getParentRoute: () => parent,
    path: "/tickets/$ticketId",
    component: () => <h1>{"Request ticket"}</h1>,
  }),
];

const featureModules = {
  "../demo/routes.tsx": { routes: demoRoutes },
  "../entities/routes.tsx": entityRoutes,
};

const focused = () => document.activeElement as HTMLElement;

/** "/" focuses search; the arrow keys and Enter pick the first hit. */
async function pickFromGlobalSearch(
  user: { keyboard: (text: string) => Promise<void> },
  query: string,
) {
  await user.keyboard("/");
  await user.keyboard(query);
  await screen.findByRole("listbox");
  await user.keyboard("{ArrowDown}{Enter}");
}

async function tabUntil(user: { tab: () => Promise<void> }, name: string, max = 40) {
  for (let i = 0; i < max; i += 1) {
    await user.tab();
    if (focused().tagName === "A" && focused().textContent === name) return focused();
  }
  throw new Error(`No link "${name}" within ${max} tab stops`);
}

describe("keyboard only (VS-033 acceptance): rule #88 to FW-REQ-31402 to M. Steiner's comment", () => {
  it("works on the entity page, starting from global search", async () => {
    serveGraph();
    server.use(
      http.get(apiUrl("/search"), () =>
        HttpResponse.json([{ kind: "entity", id: RULE_88, title: RULE_88_NAME }]),
      ),
    );
    const { user, router } = await renderApp("/");

    await pickFromGlobalSearch(user, "rule 88");
    const title = await screen.findByRole("heading", { level: 1, name: RULE_88_NAME });
    await waitFor(() => expect(focused()).toBe(title));

    const ticket = await tabUntil(user, "FW-REQ-31402");
    const hrefKeepingTheEntityTrailForBug3 = ticket.getAttribute("href");
    expect(hrefKeepingTheEntityTrailForBug3).toBe(
      `/tickets/FW-REQ-31402?entityTrail=${encodeURIComponent(JSON.stringify([RULE_88]))}`,
    );
    await screen.findByRole("link", { name: "M. Steiner" });
    const steiner = await tabUntil(user, "M. Steiner");
    expect(steiner).toHaveProperty("tagName", "A");
    const approvalCommentDescribingTheLink = document.getElementById(
      steiner.getAttribute("aria-describedby") ?? "",
    );
    expect(approvalCommentDescribingTheLink?.textContent).toBe(STEINER_COMMENT);

    await user.keyboard("{Enter}");
    const steinerTitle = await screen.findByRole("heading", { level: 1, name: "M. Steiner" });
    await waitFor(() => expect(focused()).toBe(steinerTitle));
    expect(router.state.location.search).toEqual({ entityTrail: [RULE_88] });
    await user.tab({ shift: true });
    expect(focused().textContent).toBe(`Back to ${RULE_88_NAME}`);
    await user.keyboard("{Enter}");
    const back = await screen.findByRole("heading", { level: 1, name: RULE_88_NAME });
    await waitFor(() => expect(focused()).toBe(back));

    await tabUntil(user, "FW-REQ-31402");
    await user.keyboard("{Enter}");
    await waitFor(() => expect(router.state.location.pathname).toBe("/tickets/FW-REQ-31402"));
  });

  it("works in the overlay drawer on top of another page, and Escape returns focus", async () => {
    serveGraph();
    const { user, router } = await renderApp("/demo?tab=activity", { featureModules });
    const main = screen.getByRole("main");

    const mentionKeepingThePage = await within(main).findByRole("link", { name: RULE_88_NAME });
    await waitFor(() => expect(mentionKeepingThePage.getAttribute("href")).toContain("/demo?"));
    await tabUntil(user, RULE_88_NAME);
    await user.keyboard("{Enter}");

    const drawer = await screen.findByRole("complementary", { name: RULE_88_NAME });
    const title = within(drawer).getByRole("heading", { level: 2, name: RULE_88_NAME });
    await waitFor(() => expect(focused()).toBe(title));
    expect(router.state.location.pathname).toBe("/demo");
    expect(router.state.location.search).toEqual({ tab: "activity", entity: RULE_88 });
    expect(screen.getByRole("heading", { level: 1, name: "SEC-INC-48213" })).toBeTruthy();

    const ticket = await tabUntil(user, "FW-REQ-31402");
    expect(drawer.contains(ticket)).toBe(true);
    await within(drawer).findByRole("link", { name: "M. Steiner" });
    const steiner = await tabUntil(user, "M. Steiner");
    expect(
      document.getElementById(steiner.getAttribute("aria-describedby") ?? "")?.textContent,
    ).toBe(STEINER_COMMENT);

    await user.keyboard("{Enter}");
    await screen.findByRole("complementary", { name: "M. Steiner" });
    expect(router.state.location.search).toEqual({
      tab: "activity",
      entity: STEINER,
      entityTrail: [RULE_88],
    });
    await waitFor(() =>
      expect(focused()).toBe(screen.getByRole("heading", { level: 2, name: "M. Steiner" })),
    );

    await user.tab({ shift: true });
    expect(focused().getAttribute("aria-label")).toBe("Close entity details");
    await user.tab({ shift: true });
    expect(focused().textContent).toBe(`Back to ${RULE_88_NAME}`);
    await user.keyboard("{Enter}");
    await screen.findByRole("complementary", { name: RULE_88_NAME });
    expect(router.state.location.search).toEqual({ tab: "activity", entity: RULE_88 });

    await user.keyboard("{Escape}");
    await waitFor(() => expect(screen.queryByRole("complementary")).toBeNull());
    expect(router.state.location.search).toEqual({ tab: "activity" });
    expect(focused()).toBe(mentionKeepingThePage);
  });

  it("closes with the close button", async () => {
    serveGraph();
    const { user } = await renderApp(`/demo?entity=${encodeURIComponent(LAPTOP)}`, {
      featureModules,
    });
    const drawer = await screen.findByRole("complementary", { name: "LAPTOP-ZH-0412" });
    await user.click(within(drawer).getByRole("button", { name: "Close entity details" }));
    await waitFor(() => expect(screen.queryByRole("complementary")).toBeNull());
    expect(focused()).toBe(screen.getByRole("main"));
  });
});

describe("entity links without a mounted host", () => {
  it("lead to the entity page", async () => {
    await renderApp("/hostless", { featureModules, entityDrawer: false });
    const link = await screen.findByRole("link", { name: "Rule #88" });
    expect(link.getAttribute("href")).toBe(`/entities/${encodeURIComponent(RULE_88)}`);
  });
});

describe("useOpenEntity", () => {
  function OpenFromCode() {
    const openEntity = useOpenEntity();
    return (
      <button type="button" onClick={() => openEntity(RULE_88)}>
        {"Open"}
      </button>
    );
  }
  const modules = {
    ...featureModules,
    "../code/routes.tsx": {
      routes: ((parent) => [
        createRoute({ getParentRoute: () => parent, path: "/code", component: OpenFromCode }),
      ]) satisfies RouteFactory,
    },
  };

  it("opens the entity page when no host is mounted", async () => {
    serveGraph();
    const { user, router } = await renderApp("/code", {
      featureModules: modules,
      entityDrawer: false,
    });
    await user.click(screen.getByRole("button", { name: "Open" }));
    await screen.findByRole("heading", { level: 1, name: RULE_88_NAME });
    expect(router.state.location.pathname).toBe(`/entities/${encodeURIComponent(RULE_88)}`);
  });
});

describe("leaving the graph for the request ticket (bug 3)", () => {
  it("keeps the trail through the side peek (RD-011), so the request ticket offers Back to Rule #88", async () => {
    serveGraph();
    serveWorkItems();
    const { user, router } = await renderApp(`/demo?entity=${encodeURIComponent(RULE_88)}`, {
      featureModules,
    });
    const drawer = await screen.findByRole("complementary", { name: RULE_88_NAME });
    const provenance = await within(drawer).findByRole("region", { name: "Provenance" });
    await user.click(await within(provenance).findByRole("link", { name: "FW-REQ-31402" }));

    const peek = await screen.findByRole("complementary", { name: REQUEST_TITLE });
    expect(router.state.location.pathname).toBe("/demo");
    expect(router.state.location.search).toEqual({ peek: REQUEST_ID, entityTrail: [RULE_88] });
    expect(within(peek).getByRole("link", { name: `Back to ${RULE_88_NAME}` })).toBeTruthy();
    await user.click(within(peek).getByRole("link", { name: "Open the page" }));

    await screen.findByRole("heading", { level: 1, name: "Request ticket" });
    expect(router.state.location.pathname).toBe("/tickets/FW-REQ-31402");
    expect(router.state.location.search).toEqual({ entityTrail: [RULE_88] });
    expect(screen.queryByRole("complementary")).toBeNull();

    const back = await screen.findByRole("link", { name: `Back to ${RULE_88_NAME}` });
    expect(screen.getByRole("navigation", { name: "Entity trail" }).contains(back)).toBe(true);
    await user.click(back);
    await screen.findByRole("complementary", { name: RULE_88_NAME });
    expect(router.state.location.pathname).toBe("/tickets/FW-REQ-31402");
    expect(router.state.location.search).toEqual({ entity: RULE_88 });
    expect(screen.queryByRole("navigation", { name: "Entity trail" })).toBeNull();
  });

  it("offers no trail link on a page reached without one", async () => {
    serveGraph();
    await renderApp("/tickets/FW-REQ-31402", { featureModules });
    await screen.findByRole("heading", { level: 1, name: "Request ticket" });
    expect(screen.queryByRole("navigation", { name: "Entity trail" })).toBeNull();
  });

  it("ignores a trail that holds no entity ids", async () => {
    serveGraph();
    const trail = encodeURIComponent(JSON.stringify(["not an id", 42, "/etc/passwd"]));
    await renderApp(`/tickets/FW-REQ-31402?entityTrail=${trail}`, { featureModules });
    await screen.findByRole("heading", { level: 1, name: "Request ticket" });
    expect(screen.queryByRole("navigation", { name: "Entity trail" })).toBeNull();
  });
});
