import { screen, waitFor, within } from "@testing-library/react";
import { createRoute } from "@tanstack/react-router";
import { schemas } from "@vibesoar/contracts-ts";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { appCatalogs, type Catalogs } from "../i18n";
import { featureRouteModules, type RouteFactory } from "../shell/registry";
import { applyTheme } from "../shell/theme";
import { renderApp } from "../shell/test/render";
import { requestedUrls, server } from "../shell/test/server";
import { CID_MASK, ticket as incident, TICKET_ID } from "../ticket/test/fixtures";
import { useOpenPeek, WorkItemLink } from ".";
import { RULE_88, RULE_88_NAME, serveGraph } from "./test/graph";
import { refuse, REQUEST_ID, REQUEST_TITLE, request, serveWorkItems } from "./test/workItems";

const focused = () => document.activeElement as HTMLElement;

/** The drawer host's overlay (entity drawer or peek); the ticket page's rail is an aside too. */
const overlay = () =>
  document.querySelector("[data-peek]") ??
  screen.queryByRole("complementary", { name: RULE_88_NAME });

async function tabUntil(user: { tab: () => Promise<void> }, name: string, max = 200) {
  for (let i = 0; i < max; i += 1) {
    await user.tab();
    if (focused().tagName === "A" && focused().textContent === name) return focused();
  }
  throw new Error(`No link "${name}" within ${max} tab stops`);
}

/** Non-GET requests (anything that could change a thing), except the markdown preview. */
function recordWrites(): string[] {
  const writes: string[] = [];
  server.events.on("request:start", ({ request: req }) => {
    if (req.method !== "GET" && !req.url.endsWith("/markdown/preview")) {
      writes.push(`${req.method} ${req.url}`);
    }
  });
  return writes;
}

async function openIncident(search = "?tab=network") {
  const rendered = await renderApp(`/tickets/${TICKET_ID}${search}`);
  const title = await screen.findByRole("heading", { level: 1, name: incident.title });
  return { ...rendered, title, main: screen.getByRole("main") };
}

/** From the incident's Network tab: rule #88 in the drawer, then its request in the peek. */
async function peekFromProvenance(user: Awaited<ReturnType<typeof openIncident>>["user"]) {
  const network = screen.getByRole("tabpanel", { name: /^Network/ });
  const rule = (await within(network).findAllByRole("link", { name: RULE_88_NAME }))[0];
  if (rule === undefined) throw new Error("no rule #88 link");
  rule.focus();
  await user.keyboard("{Enter}");
  const drawer = await screen.findByRole("complementary", { name: RULE_88_NAME });
  await within(drawer).findByRole("link", { name: REQUEST_ID });
  await tabUntil(user, REQUEST_ID);
  await user.keyboard("{Enter}");
  const peek = await screen.findByRole("complementary", { name: REQUEST_TITLE });
  return { rule, peek };
}

describe("the side peek over a case (RD-011 acceptance)", () => {
  it("opens the request of rule #88 next to the incident, keyboard only", async () => {
    serveGraph();
    serveWorkItems();
    const writes = recordWrites();
    const { user, router, title } = await openIncident();
    const { peek } = await peekFromProvenance(user);

    expect(router.state.location.pathname).toBe(`/tickets/${TICKET_ID}`);
    expect(router.state.location.search).toEqual({
      tab: "network",
      peek: REQUEST_ID,
      entityTrail: [RULE_88],
    });
    expect(title.isConnected).toBe(true);
    expect(screen.getByRole("tab", { name: /^Network/ }).getAttribute("aria-selected")).toBe(
      "true",
    );

    const peekTitle = within(peek).getByRole("heading", { level: 2, name: REQUEST_TITLE });
    await waitFor(() => expect(focused()).toBe(peekTitle));
    expect(within(peek).getAllByText(REQUEST_ID).length).toBeGreaterThan(0);
    expect(within(peek).getAllByText("Implemented").length).toBeGreaterThan(0);
    const details = within(peek).getByRole("region", { name: "Details" });
    await within(details).findByText("Finance staff need SMB access to FS-ZH01.");
    expect(within(details).getByText("Approval and progress")).toBeTruthy();

    const readOnlyButtons = within(peek)
      .getAllByRole("button")
      .map((b) => b.getAttribute("aria-label"));
    expect(readOnlyButtons).toEqual(["Close the side peek"]);
    expect(within(peek).getByRole("link", { name: `Back to ${RULE_88_NAME}` })).toBeTruthy();
    const openPage = within(peek).getByRole("link", { name: "Open the page" });
    expect(openPage.getAttribute("href")).toBe(
      `/tickets/${REQUEST_ID}?entityTrail=${encodeURIComponent(JSON.stringify([RULE_88]))}`,
    );

    await user.tab({ shift: true });
    expect(focused()).toBe(openPage);
    await user.tab({ shift: true });
    expect(focused().textContent).toBe(`Back to ${RULE_88_NAME}`);
    await user.tab({ shift: true });
    expect(focused().getAttribute("aria-label")).toBe("Close the side peek");
    expect(writes).toEqual([]);
  });

  it("Escape returns to the case with its tab, scroll position and focus", async () => {
    serveGraph();
    serveWorkItems();
    const { user, router, title, main } = await openIncident();
    main.scrollTop = 420;
    const { rule: ruleLinkWhereTheWalkStarted } = await peekFromProvenance(user);
    expect(main.scrollTop).toBe(420);

    await user.keyboard("{Escape}");
    await waitFor(() => expect(overlay()).toBeNull());
    expect(router.state.location.pathname).toBe(`/tickets/${TICKET_ID}`);
    expect(router.state.location.search).toEqual({ tab: "network" });
    expect(main.scrollTop).toBe(420);
    expect(title.isConnected).toBe(true);
    expect(screen.getByRole("tab", { name: /^Network/ }).getAttribute("aria-selected")).toBe(
      "true",
    );
    expect(focused()).toBe(ruleLinkWhereTheWalkStarted);
    const leftoverTrailOverTheCase = screen.queryByRole("navigation", { name: "Entity trail" });
    expect(leftoverTrailOverTheCase).toBeNull();
  });

  it("Back closes the peek, then the drawer, keeping the case's tab and scroll", async () => {
    serveGraph();
    serveWorkItems();
    const { user, router, title, main } = await openIncident();
    main.scrollTop = 420;
    await peekFromProvenance(user);

    router.history.back();
    await screen.findByRole("complementary", { name: RULE_88_NAME });
    expect(screen.queryByRole("complementary", { name: REQUEST_TITLE })).toBeNull();
    expect(router.state.location.search).toEqual({ tab: "network", entity: RULE_88 });

    router.history.back();
    await waitFor(() => expect(overlay()).toBeNull());
    expect(router.state.location.pathname).toBe(`/tickets/${TICKET_ID}`);
    expect(router.state.location.search).toEqual({ tab: "network" });
    expect(main.scrollTop).toBe(420);
    expect(title.isConnected).toBe(true);
  });

  it("keeps plain keys inside the peek: the case underneath does not act on them", async () => {
    serveGraph();
    serveWorkItems();
    const writes = recordWrites();
    const { user, router } = await openIncident();
    await peekFromProvenance(user);

    const ticketPageAssignAndTabKeys = "a2c";
    await user.keyboard(ticketPageAssignAndTabKeys);
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(router.state.location.search).toMatchObject({ tab: "network", peek: REQUEST_ID });
    expect(writes).toEqual([]);
  });

  it("opens the page from the peek, where the trail offers Back to Rule #88", async () => {
    serveGraph();
    serveWorkItems();
    const { user, router } = await openIncident();
    const { peek } = await peekFromProvenance(user);
    await user.click(within(peek).getByRole("link", { name: "Open the page" }));
    await screen.findByRole("heading", { level: 1, name: REQUEST_TITLE });
    expect(router.state.location.pathname).toBe(`/tickets/${REQUEST_ID}`);
    expect(router.state.location.search).toEqual({ entityTrail: [RULE_88] });
    expect(overlay()).toBeNull();
    expect(await screen.findByRole("link", { name: `Back to ${RULE_88_NAME}` })).toBeTruthy();
  });
});

describe("a case in the peek", () => {
  it("shows its header, summary strip and first context section; terms open the page", async () => {
    serveGraph();
    serveWorkItems();
    const { user, router } = await renderApp(`/tickets/${REQUEST_ID}?peek=${TICKET_ID}`);
    const peek = await screen.findByRole("complementary", { name: incident.title });
    await within(peek).findByRole("region", { name: "Summary" });
    const endpoint = within(peek).getByRole("region", { name: "Endpoint" });
    await within(endpoint).findAllByRole("link", { name: /LAPTOP-ZH-0412/i });
    expect(within(peek).getByText("Contained")).toBeTruthy();
    expect(within(peek).getAllByText("High").length).toBeGreaterThan(0);

    const summaryTermSlaClockOrClose = /\(open the .+ tab\)$|clock|^Close the side peek$/;
    for (const button of within(peek).getAllByRole("button")) {
      const name = button.getAttribute("aria-label") ?? button.textContent ?? "";
      expect(name).toMatch(summaryTermSlaClockOrClose);
    }
    expect(within(peek).queryByRole("button", { name: /Assign to me|Resolve|Move to/ })).toBeNull();

    const term = within(peek).getByRole("button", { name: /^Device/ });
    await user.click(term);
    await waitFor(() => expect(router.state.location.pathname).toBe(`/tickets/${TICKET_ID}`));
    expect(router.state.location.search).toEqual({ tab: "endpoint" });
    expect(overlay()).toBeNull();
  });
});

describe("the same calls and checks as the page", () => {
  it.each([403, 404] as const)(
    "a work item the API refuses (%s) shows the page's refusal",
    async (status) => {
      serveGraph();
      serveWorkItems();
      refuse(REQUEST_ID, status);
      requestedUrls.length = 0;
      const peeked = await openIncident(`?peek=${REQUEST_ID}`);
      const peek = await screen.findByRole("complementary", { name: "Work item not found" });
      const peekText = within(peek).getByRole("alert").textContent;
      expect(peekText).toBe(`${REQUEST_ID} does not exist or you have no access to it.`);
      expect(within(peek).queryByRole("link", { name: "Open the page" })).toBeNull();
      expect(within(peek).queryByText(REQUEST_TITLE)).toBeNull();
      const peekCalls = requestedUrls.filter((url) => url.includes(`/tickets/${REQUEST_ID}`));
      peeked.unmount();

      requestedUrls.length = 0;
      await renderApp(`/tickets/${REQUEST_ID}`);
      const page = await screen.findByRole("alert");
      expect(within(page).getByRole("heading", { level: 1 }).textContent).toBe(
        "Work item not found",
      );
      expect(page.textContent).toContain(peekText);
      const pageCalls = requestedUrls.filter((url) => url.includes(`/tickets/${REQUEST_ID}`));

      const onlyTheWorkItemItselfNoContextNoChildren = [
        `http://localhost:3000/api/v1/tickets/${REQUEST_ID}`,
      ];
      expect([...new Set(peekCalls)]).toEqual(onlyTheWorkItemItselfNoContextNoChildren);
      expect([...new Set(pageCalls)]).toEqual([...new Set(peekCalls)]);
    },
  );

  it("keeps masked client data masked", async () => {
    serveGraph();
    serveWorkItems({
      request: schemas.GetTicketResponse.parse({
        ...request,
        title: CID_MASK,
        descriptionMd: CID_MASK,
        classification: "cid",
        maskedFields: ["title", "descriptionMd"],
      }),
    });
    /**
     * What is sent for rendering; the case underneath may render its own text, so only
     * the marker is checked.
     */
    const previews: Promise<string>[] = [];
    server.events.on("request:start", ({ request: req }) => {
      if (req.url.endsWith("/markdown/preview")) previews.push(req.clone().text());
    });
    await openIncident(`?peek=${REQUEST_ID}`);
    const peek = await screen.findByRole("complementary", { name: /Client data masked/ });
    await within(peek).findByRole("region", { name: "Details" });
    expect(peek.textContent).not.toContain(CID_MASK);
    expect(peek.querySelectorAll('[data-cid-masked="true"]').length).toBeGreaterThanOrEqual(2);
    for (const body of await Promise.all(previews)) expect(body).not.toContain(CID_MASK);
  });

  it("ignores a peek value that is not a work item id", async () => {
    serveGraph();
    serveWorkItems();
    const bad = encodeURIComponent("../admin");
    requestedUrls.length = 0;
    await openIncident(`?peek=${bad}`);
    expect(overlay()).toBeNull();
    expect(requestedUrls.some((url) => url.includes("admin"))).toBe(false);
  });
});

describe("useOpenPeek and WorkItemLink", () => {
  function FromCode() {
    const openPeek = useOpenPeek();
    return (
      <>
        <h1>{"Approvals"}</h1>
        <p>
          <WorkItemLink ticketId={REQUEST_ID} />
        </p>
        <button type="button" onClick={() => openPeek(REQUEST_ID)}>
          {"Peek"}
        </button>
      </>
    );
  }
  const featureModules = {
    ...featureRouteModules,
    "../code/routes.tsx": {
      routes: ((parent) => [
        createRoute({ getParentRoute: () => parent, path: "/code", component: FromCode }),
      ]) satisfies RouteFactory,
    },
  };

  it("open the peek on the current page when the host is mounted", async () => {
    serveWorkItems();
    const { user, router } = await renderApp("/code?view=mine", { featureModules });
    const link = screen.getByRole("link", { name: REQUEST_ID });
    await waitFor(() =>
      expect(link.getAttribute("href")).toBe(`/code?view=mine&peek=${REQUEST_ID}`),
    );
    await user.click(screen.getByRole("button", { name: "Peek" }));
    await screen.findByRole("complementary", { name: REQUEST_TITLE });
    expect(router.state.location.pathname).toBe("/code");
    expect(router.state.location.search).toEqual({ view: "mine", peek: REQUEST_ID });
  });

  it("open the page when no host is mounted", async () => {
    serveWorkItems();
    const { user, router } = await renderApp("/code", { featureModules, entityDrawer: false });
    expect(screen.getByRole("link", { name: REQUEST_ID }).getAttribute("href")).toBe(
      `/tickets/${REQUEST_ID}`,
    );
    await user.click(screen.getByRole("button", { name: "Peek" }));
    await screen.findByRole("heading", { level: 1, name: REQUEST_TITLE });
    expect(router.state.location.pathname).toBe(`/tickets/${REQUEST_ID}`);
  });
});

describe.each(["light", "dark"] as const)("side peek accessibility, %s theme", (theme) => {
  beforeEach(() => {
    applyTheme(theme);
  });

  afterEach(() => {
    applyTheme("system");
  });

  async function openPeek(kind: "request over the incident" | "incident over a request") {
    serveGraph();
    serveWorkItems();
    if (kind === "request over the incident") {
      const rendered = await openIncident(`?tab=network&peek=${REQUEST_ID}`);
      const peek = await screen.findByRole("complementary", { name: REQUEST_TITLE });
      await within(peek).findByText("Finance staff need SMB access to FS-ZH01.");
      return { ...rendered, peek };
    }
    const rendered = await renderApp(`/tickets/${REQUEST_ID}?peek=${TICKET_ID}`);
    const peek = await screen.findByRole("complementary", { name: incident.title });
    await within(peek).findByRole("region", { name: "Summary" });
    await within(peek).findAllByRole("link", { name: /LAPTOP-ZH-0412/i });
    return { ...rendered, peek };
  }

  const KINDS = ["request over the incident", "incident over a request"] as const;

  it("is applied to the document", () => {
    expect(document.documentElement.dataset.theme).toBe(theme);
  });

  it.each(KINDS)("%s: names every control, region and heading", async (kind) => {
    const { peek } = await openPeek(kind);
    for (const role of ["button", "link", "region", "heading"]) {
      const all = within(peek).queryAllByRole(role);
      expect(within(peek).queryAllByRole(role, { name: /\S/ })).toHaveLength(all.length);
    }
  });

  it.each(KINDS)("%s: unique ids and valid id references on the whole page", async (kind) => {
    await openPeek(kind);
    const ids = [...document.querySelectorAll("[id]")].map((el) => el.id);
    expect(ids.filter((id, index) => ids.indexOf(id) !== index)).toEqual([]);
    for (const attr of ["aria-labelledby", "aria-describedby", "aria-controls", "for"]) {
      for (const el of document.querySelectorAll(`[${attr}]`)) {
        for (const ref of (el.getAttribute(attr) ?? "").split(/\s+/)) {
          expect(document.getElementById(ref), `${attr}=${ref}`).not.toBeNull();
        }
      }
    }
  });

  it.each(KINDS)("%s: headings start at h2 and never skip a level", async (kind) => {
    const { peek } = await openPeek(kind);
    let previous = 1;
    for (const heading of peek.querySelectorAll("h1, h2, h3, h4, h5, h6")) {
      const level = Number(heading.tagName.slice(1));
      expect(level, heading.textContent ?? "").toBeGreaterThanOrEqual(2);
      expect(level, heading.textContent ?? "").toBeLessThanOrEqual(previous + 1);
      previous = level;
    }
  });

  it.each(KINDS)("%s: lists, tabindex and icons", async (kind) => {
    const { peek } = await openPeek(kind);
    for (const list of peek.querySelectorAll("ul, ol")) {
      for (const child of list.children) expect(child.tagName).toBe("LI");
    }
    for (const el of peek.querySelectorAll("[tabindex]")) {
      expect(Number(el.getAttribute("tabindex"))).toBeLessThanOrEqual(0);
    }
    for (const svg of peek.querySelectorAll("svg")) {
      expect(svg.getAttribute("aria-hidden")).toBe("true");
    }
  });

  it("lets Tab reach every control of the peek in document order", async () => {
    const { user, peek } = await openPeek("incident over a request");
    const controls = [
      ...peek.querySelectorAll<HTMLElement>(
        'a[href], button:not([disabled]), [tabindex]:not([tabindex="-1"])',
      ),
    ].filter((el) => el.closest("[hidden]") === null);
    const title = within(peek).getByRole("heading", { level: 2, name: incident.title });
    await waitFor(() => expect(focused()).toBe(title));
    const after = controls.filter(
      (el) => title.compareDocumentPosition(el) & Node.DOCUMENT_POSITION_FOLLOWING,
    );
    expect(after.length).toBeGreaterThan(3);
    for (const expected of after) {
      await user.tab();
      expect(focused()).toBe(expected);
    }
  });
});

describe("strings", () => {
  it("the peek's own words come from the catalog", async () => {
    const base = appCatalogs();
    const marked: Catalogs = {
      ...base,
      en: Object.fromEntries(Object.entries(base.en).map(([key, text]) => [key, `⟦${text}⟧`])),
    };
    serveGraph();
    serveWorkItems();
    await renderApp(`/tickets/${TICKET_ID}?peek=${REQUEST_ID}`, { catalogs: marked });
    const peek = await screen.findByRole("complementary", { name: REQUEST_TITLE });
    expect(within(peek).getByText("⟦Side peek⟧")).toBeTruthy();
    expect(within(peek).getByRole("button", { name: "⟦Close the side peek⟧" })).toBeTruthy();
    expect(within(peek).getByRole("link", { name: "⟦Open the page⟧" })).toBeTruthy();
    for (const dt of peek.querySelectorAll("dt")) expect(dt.textContent).toMatch(/^⟦.+⟧$/);
  });
});
