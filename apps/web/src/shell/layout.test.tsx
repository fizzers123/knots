import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { groupQueues } from "./groupQueues";
import type { Queue } from "./queries";
import { apiUrl, server } from "./test/server";
import { renderApp } from "./test/render";

const QUEUES: Queue[] = [
  {
    id: "network-security",
    name: "Network Security",
    kind: "group",
    capability: "firewall_policy",
    topic: "network_firewall",
    count: 3,
  },
  { id: "approvals", name: "My approvals", kind: "approvals", capability: null, count: 1 },
  {
    id: "soc-l2",
    name: "SOC L2",
    kind: "group",
    capability: "detection",
    topic: "detection_response",
    count: 7,
  },
  {
    id: "soc-l1",
    name: "SOC L1",
    kind: "group",
    capability: "detection",
    topic: "detection_response",
    count: 12,
  },
  { id: "mine", name: "Assigned to me", kind: "assigned_to_me", count: 4 },
  {
    id: "service-desk",
    name: "IT Service Desk",
    kind: "group",
    capability: "ticketing",
    topic: "identity",
    count: 0,
  },
];

function serveQueues(body: unknown, status = 200) {
  server.use(http.get(apiUrl("/queues"), () => HttpResponse.json(body as never, { status })));
}

describe("groupQueues", () => {
  it("puts personal queues first, then my teams, involvement, and other teams by capability", () => {
    const grouped = groupQueues(
      [
        ...QUEUES,
        { id: "misc", name: "Unsorted", kind: "group", capability: null, count: 0 },
        { id: "watching", name: "Watching", kind: "watching", count: 2 },
        { id: "involved", name: "Involving me", kind: "involved", count: 5 },
      ],
      ["soc-l2"],
    );
    expect(grouped.personal.map((q) => q.id)).toEqual(["mine", "approvals"]);
    expect(grouped.myTeams.map((q) => q.id)).toEqual(["soc-l2"]);
    expect(grouped.involved.map((q) => q.id)).toEqual(["involved", "watching"]);
    expect(grouped.byCapability.map((g) => g.capability)).toEqual([
      "detection",
      "firewall_policy",
      "ticketing",
      "other",
    ]);
    expect(grouped.byCapability[0]?.queues.map((q) => q.id)).toEqual(["soc-l1"]);
  });

  it("leaves out capabilities without queues", () => {
    expect(groupQueues([]).byCapability).toEqual([]);
  });
});

describe("sidebar", () => {
  it("shows my work, compliance and the teams by topic, and New ▾ for creating", async () => {
    serveQueues(QUEUES);
    const { user } = await renderApp("/");
    const nav = screen.getByRole("navigation", { name: "Main navigation" });
    await within(nav).findByRole("heading", { name: "Detection and response" });

    /**
     * The default fixture user is rkeller (analyst_l2, team soc-l2): no Create, Teams,
     * Involved or capability headings any more (ADR 0020 U3).
     */
    const headings = within(nav)
      .getAllByRole("heading")
      .map((h) => `${h.tagName}:${h.textContent ?? ""}`);
    expect(headings).toEqual([
      "H2:My work",
      "H2:Compliance",
      "H2:Detection and response",
      "H2:Network and firewall",
      "H2:Identity",
    ]);
    const detection = within(nav).getByRole("region", { name: "Detection and response" });
    expect(
      within(detection)
        .getAllByRole("link")
        .map((link) => link.textContent),
    ).toEqual(["SOC L1 1212 work items", "SOC L2 77 work items"]);
    expect(within(detection).getByRole("link", { name: "SOC L2 7 work items" })).toBeTruthy();
    /** Topics without the person's own team start folded, with their total. */
    const network = within(nav).getByRole("button", { name: "Network and firewall" });
    expect(network.getAttribute("aria-expanded")).toBe("false");
    const identity = within(nav).getByRole("button", { name: "Identity" });
    expect(identity.getAttribute("aria-describedby")).toBeNull();
    /**
     * One "Approvals" entry replaces the approvals queue and the inbox page; its count is
     * the approvals queue's, spoken instead of the visible badge.
     */
    const approvals = await within(nav).findByRole("link", {
      name: "Approvals 1 waiting for your decision",
    });
    expect(approvals.getAttribute("href")).toBe("/approvals");
    expect(within(nav).queryByRole("link", { name: /^Waiting for my approval/ })).toBeNull();
    expect(within(nav).queryByRole("link", { name: /^Pending approvals/ })).toBeNull();
    const measuresOfTheOneFixtureFramework = await within(nav).findByRole("link", {
      name: "NIS2 measures",
    });
    expect(measuresOfTheOneFixtureFramework.getAttribute("href")).toBe("/compliance/frameworks");
    expect(
      within(nav).getByRole("link", { name: "Reporting deadlines" }).getAttribute("href"),
    ).toBe("/compliance/reporting");
    const createLinkLeftForNewInTheTopBar = within(nav).queryByRole("link", { name: "Incident" });
    expect(createLinkLeftForNewInTheTopBar).toBeNull();
    const newButton = screen.getByRole("button", { name: "New" });
    await user.click(newButton);
    const panel = document.getElementById(newButton.getAttribute("aria-controls") ?? "");
    expect(
      within(panel as HTMLElement)
        .getAllByRole("link")
        .map((link) => `${link.textContent ?? ""} ${link.getAttribute("href") ?? ""}`),
    ).toEqual([
      "Incident /create/incident",
      "Threat hunt /create/threat_hunt",
      "Problem /create/problem",
      "Vulnerability /create/vulnerability",
      "All work item types… /create",
    ]);
  });

  it("marks the current queue", async () => {
    await renderApp("/queues/soc-l2");
    const link = await screen.findByRole("link", { name: /SOC L2/ });
    expect(link.getAttribute("aria-current")).toBe("page");
  });

  it("shows a loading state while queues load", async () => {
    await renderApp("/");
    const nav = screen.getByRole("navigation", { name: "Main navigation" });
    expect(within(nav).getByRole("status").textContent).toBe("Loading queues…");
  });

  it("shows an error with retry when queues fail, and recovers", async () => {
    serveQueues({ code: "unavailable", message: "down" }, 503);
    const { user } = await renderApp("/");
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Queues could not be loaded.");
    expect(screen.queryByRole("link", { name: /SOC L2/ })).toBeNull();
    const complianceWhileQueuesAreDown = await screen.findByRole("link", { name: "NIS2 measures" });
    expect(complianceWhileQueuesAreDown).toBeTruthy();

    server.resetHandlers();
    await user.click(within(alert).getByRole("button", { name: "Try again" }));
    expect(await screen.findByRole("link", { name: /SOC L2/ })).toBeTruthy();
  });

  it("rejects a queue list that fails the contract schema", async () => {
    serveQueues([{ id: "Not A Valid Id!", name: "", kind: "group", count: -1 }]);
    await renderApp("/");
    expect((await screen.findByRole("alert")).textContent).toContain("Queues could not be loaded.");
    expect(screen.queryByText("Not A Valid Id!")).toBeNull();
  });

  it("says so when there are no queues", async () => {
    serveQueues([]);
    await renderApp("/");
    const nav = screen.getByRole("navigation", { name: "Main navigation" });
    expect(await within(nav).findByText("No queues available.")).toBeTruthy();
    expect(within(nav).queryByRole("heading", { name: "Detection and response" })).toBeNull();
    expect(within(nav).queryByRole("heading", { name: "Involved" })).toBeNull();
  });
});

const topBarCss = readFileSync(resolve(import.meta.dirname, "TopBar.module.css"), "utf8");
const sidebarCss = readFileSync(resolve(import.meta.dirname, "Sidebar.module.css"), "utf8");

/** The `@media` block of `css` that starts with `media`, braces included. */
function mediaRules(css: string, media: string): string {
  const start = css.indexOf(media);
  if (start === -1) return "";
  let depth = 0;
  for (let i = css.indexOf("{", start); i < css.length; i += 1) {
    if (css[i] === "{") depth += 1;
    if (css[i] === "}") depth -= 1;
    if (depth === 0) return css.slice(start, i + 1);
  }
  return css.slice(start);
}

describe("phones (390 px)", () => {
  const PHONE = "@media (max-width: 40rem)";

  it("keeps the role switcher, the user menu and the drawer button on the bar", async () => {
    window.innerWidth = 390;
    const { user } = await renderApp("/");
    await within(screen.getByRole("navigation", { name: "Main navigation" })).findByRole("link", {
      name: /SOC L2/,
    });
    const banner = screen.getByRole("banner");
    const reached: string[] = [];
    screen.getByRole("button", { name: "Open navigation" }).focus();
    for (let i = 0; i < 6; i += 1) {
      const el = document.activeElement;
      reached.push(
        `${el?.tagName.toLowerCase() ?? "?"}:${el?.getAttribute("aria-label") ?? el?.textContent?.trim() ?? ""}`,
      );
      await user.tab();
    }
    expect(reached).toEqual([
      "button:Open navigation",
      "a:KNOTS",
      "input:",
      "button:New",
      "button:Working as",
      "button:Account and settings of R. Keller",
    ]);
    expect(within(banner).getByRole("button", { name: "Working as" })).toBeTruthy();
    expect(within(banner).getByRole("button", { name: /^Account and settings/ })).toBeTruthy();
    const newNamedWhileOnlyItsPlusShows = within(banner).getByRole("button", { name: "New" });
    expect(newNamedWhileOnlyItsPlusShows).toBeTruthy();
    /** The phone rules hide nothing that must stay reachable; they clip labels instead. */
    const phone = mediaRules(topBarCss, PHONE);
    expect(phone).not.toBe("");
    for (const selector of [".role", ".avatar", ".menuButton", ".popover", ".newButton"]) {
      const block = new RegExp(`(^|[\\s,])\\${selector}\\s*[,{][^}]*display:\\s*none`);
      expect(phone, selector).not.toMatch(block);
    }
    const belowTheDrawerWidth = "@media (max-width: 63.99rem)";
    expect(mediaRules(topBarCss, belowTheDrawerWidth)).toMatch(
      /\.menuButton\s*\{\s*display:\s*inline-flex/,
    );
    expect(mediaRules(sidebarCss, belowTheDrawerWidth)).toMatch(/data-open="true"/);
  });

  it("opens the drawer and the user menu at 390 px", async () => {
    window.innerWidth = 390;
    const { user } = await renderApp("/");
    await user.click(screen.getByRole("button", { name: "Open navigation" }));
    expect(
      screen.getByRole("navigation", { name: "Main navigation" }).getAttribute("data-open"),
    ).toBe("true");
    await user.click(screen.getByRole("button", { name: "Close navigation" }));
    const account = await screen.findByRole("button", { name: /^Account and settings/ });
    await user.click(account);
    expect(screen.getByRole("button", { name: "Sign out" })).toBeTruthy();
  });
});

describe("narrow screens (navigation drawer)", () => {
  it("opens and closes the drawer from the menu button", async () => {
    const { user } = await renderApp("/");
    const button = screen.getByRole("button", { name: "Open navigation" });
    const nav = screen.getByRole("navigation", { name: "Main navigation" });
    expect(button.getAttribute("aria-controls")).toBe(nav.id);
    expect(button.getAttribute("aria-expanded")).toBe("false");
    expect(nav.getAttribute("data-open")).toBe("false");

    await user.click(button);
    expect(button.getAttribute("aria-expanded")).toBe("true");
    expect(button.getAttribute("aria-label")).toBe("Close navigation");
    expect(nav.getAttribute("data-open")).toBe("true");
    expect(document.activeElement).toBe(nav);

    await user.click(button);
    expect(nav.getAttribute("data-open")).toBe("false");
  });

  it("closes on Escape and returns focus to the menu button", async () => {
    const { user } = await renderApp("/");
    const button = screen.getByRole("button", { name: "Open navigation" });
    await user.click(button);
    await user.keyboard("{Escape}");
    expect(
      screen.getByRole("navigation", { name: "Main navigation" }).getAttribute("data-open"),
    ).toBe("false");
    expect(document.activeElement).toBe(button);
  });

  it("does not react to Escape while closed", async () => {
    const { user } = await renderApp("/");
    screen.getByRole("navigation", { name: "Main navigation" }).focus();
    await user.keyboard("{Escape}");
    expect(document.activeElement).toBe(
      screen.getByRole("navigation", { name: "Main navigation" }),
    );
  });

  it("closes after following a link", async () => {
    const { user, router } = await renderApp("/");
    await user.click(screen.getByRole("button", { name: "Open navigation" }));
    await user.click(screen.getByRole("link", { name: "Reporting deadlines" }));
    expect(
      screen.getByRole("navigation", { name: "Main navigation" }).getAttribute("data-open"),
    ).toBe("false");
    await waitFor(() => expect(router.state.location.pathname).toBe("/compliance/reporting"));
  });
});

describe("recently opened (RD-012)", () => {
  it("records a work item the tab starts on, before Home was ever shown", async () => {
    const { router } = await renderApp("/tickets/FW-REQ-31402");
    await screen.findByRole("heading", { level: 1 });
    await router.navigate({ to: "/rules/$ruleNumber", params: { ruleNumber: "88" } });
    await router.navigate({ to: "/" });
    const list = await screen.findByRole("list", {
      name: "Opened in this session, the latest first",
    });
    expect(
      within(list)
        .getAllByRole("link")
        .map((link) => link.textContent),
    ).toEqual(["Rule #88", "FW-REQ-31402"]);
  });
});

describe("main area", () => {
  it("shows Home at /", async () => {
    await renderApp("/");
    expect(screen.getByRole("heading", { level: 1 }).textContent).toBe("Home");
  });

  it("shows page not found for unknown paths inside the usable shell and links back", async () => {
    const { user, router } = await renderApp("/does-not-exist");
    expect((await screen.findByRole("heading", { level: 1 })).textContent).toBe("Page not found");
    expect(screen.getByRole("search")).toBeTruthy();
    await user.click(screen.getByRole("link", { name: "Back to Home" }));
    await waitFor(() => expect(router.state.location.pathname).toBe("/"));
  });
});
