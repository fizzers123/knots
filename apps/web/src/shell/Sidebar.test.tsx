import { operations } from "@vibesoar/contracts-ts";
import { screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it, vi } from "vitest";

import { DEMO_PEOPLE, serverQueues, type DemoLogin } from "./test/demoWorld";
import { apiUrl, server } from "./test/server";
import { renderApp } from "./test/render";

/**
 * The rendered topic sidebar (KN-021, RD-003). The groups per person are tested in
 * ./groupSidebar.test.ts; this covers the rendering: headings as disclosure buttons, the
 * folded state and its memory, the current page, landmarks and failures.
 */
const session = operations.getMe?.response as {
  user: { id: string; displayName: string; roles: string[]; groupIds?: string[] };
};

function serveMe(id: string, roles: readonly string[], groupIds: readonly string[] = []) {
  server.use(
    http.get(apiUrl("/me"), () =>
      HttpResponse.json({ ...session, user: { id, displayName: id, roles, groupIds } }),
    ),
  );
}

/** Signs in as a person of backlog section 2, with the queues the API lists for them. */
function servePerson(login: DemoLogin) {
  const person = DEMO_PEOPLE[login];
  serveMe(person.id, person.roles, person.groupIds);
  server.use(
    http.get(apiUrl("/queues"), () =>
      HttpResponse.json(serverQueues(person.roles, person.groupIds)),
    ),
  );
}

function nav() {
  return screen.getByRole("navigation", { name: "Main navigation" });
}

/** The group headings (their buttons): "Name" when open, "[Name]" when folded. */
function groups(): string[] {
  return within(nav())
    .getAllByRole("heading", { level: 2 })
    .map((heading) => {
      const button = within(heading).getByRole("button");
      const name = heading.textContent ?? "";
      return button.getAttribute("aria-expanded") === "true" ? name : `[${name}]`;
    });
}

function toggle(name: string) {
  return within(within(nav()).getByRole("region", { name })).getByRole("button", { name });
}

describe("groups per person", () => {
  it("gives an employee the portal first with Start, and nothing internal", async () => {
    servePerson("jmeier");
    await renderApp("/");
    await within(nav()).findByRole("link", { name: /Requested by me/ });
    expect(groups()).toEqual(["Portal", "My work"]);
    for (const [name, href] of [
      ["Start", "/portal"],
      ["Report a security issue", "/portal/report"],
      ["Request access", "/portal/access"],
      ["Request a firewall rule", "/portal/firewall"],
      ["My requests", "/portal/requests"],
    ] as const) {
      expect(within(nav()).getByRole("link", { name }).getAttribute("href")).toBe(href);
    }
    expect(within(nav()).queryByRole("link", { name: /measures|Control frameworks/ })).toBeNull();
    expect(screen.queryByRole("button", { name: "New" })).toBeNull();
  });

  it("gives a platform admin one Platform group without layer headings (NB-070) and the CTI sources (AN-041), and never asks for queues", async () => {
    serveMe("admin1", ["platform_admin"], ["platform"]);
    const asked: string[] = [];
    server.use(
      http.get(apiUrl("/queues"), ({ request }) => {
        asked.push(request.url);
        return HttpResponse.json([]);
      }),
    );
    await renderApp("/");
    await within(nav()).findByRole("link", { name: "Pipeline" });
    expect(groups()).toEqual(["Platform"]);
    const platform = within(nav()).getByRole("region", { name: "Platform" });
    const layerSubHeadingsTheCapabilityPageHolds = within(platform).queryAllByRole("heading", {
      level: 3,
    });
    expect(layerSubHeadingsTheCapabilityPageHolds).toEqual([]);
    expect(
      within(platform)
        .getAllByRole("link")
        .map((link) => `${link.textContent ?? ""} ${link.getAttribute("href") ?? ""}`),
    ).toEqual([
      "Capabilities /admin/capabilities",
      "Pipeline /admin/layers",
      "Topology /admin/topology",
      "CTI sources /cti/instances",
      "Access configuration /admin/access-config",
      "Automation rules /admin/automations",
    ]);
    expect(within(nav()).queryByRole("status")).toBeNull();
    expect(asked).toEqual([]);
  });

  it("folds an auditor's teams and platform, marked read only, with their totals", async () => {
    servePerson("auditor1");
    await renderApp("/");
    await within(nav()).findByRole("region", { name: "Exposure" });
    expect(groups()).toEqual([
      "My work",
      "Compliance",
      "[Detection and response]",
      "[Network and firewall]",
      "[Identity]",
      "[Exposure]",
      "[Platform]",
    ]);
    const detection = toggle("Detection and response");
    const meta = document.getElementById(detection.getAttribute("aria-describedby") ?? "");
    expect(meta?.textContent).toBe("read only2222 work items in this group");
    const foldedLink = within(nav()).queryByRole("link", { name: /^SOC L1/ });
    expect(foldedLink).toBeNull();
    const foldedList = document.getElementById(detection.getAttribute("aria-controls") ?? "");
    expect(foldedList?.hidden).toBe(true);
    expect(within(nav()).getByRole("link", { name: "Access configuration" })).toBeTruthy();
  });

  it("offers nothing for roles the contract does not know (deny by default)", async () => {
    serveMe("someone", []);
    await renderApp("/");
    await waitFor(() => expect(within(nav()).queryByRole("status")).toBeNull());
    expect(within(nav()).queryAllByRole("link")).toEqual([]);
    expect(within(nav()).queryAllByRole("heading")).toEqual([]);
  });
});

describe("folding", () => {
  it("opens and folds a group with its heading button and remembers the choice", async () => {
    servePerson("rkeller");
    const { user, unmount } = await renderApp("/");
    await within(nav()).findByRole("link", { name: /^SOC L2/ });
    expect(groups().at(-1)).toBe("[Portal]");
    const portal = toggle("Portal");
    expect(portal.getAttribute("aria-expanded")).toBe("false");
    await user.click(portal);
    expect(portal.getAttribute("aria-expanded")).toBe("true");
    expect(within(nav()).getByRole("link", { name: "Start" })).toBeTruthy();
    await user.click(toggle("Detection and response"));
    expect(within(nav()).queryByRole("link", { name: /^SOC L2/ })).toBeNull();
    const onlyGroupIdsStored: unknown = JSON.parse(
      window.localStorage.getItem("knots.sidebar.groups") ?? "{}",
    );
    expect(onlyGroupIdsStored).toEqual({
      portal: true,
      detection_response: false,
    });

    unmount();
    await renderApp("/");
    await within(nav()).findByRole("region", { name: "Detection and response" });
    expect(groups()).toEqual(["My work", "Compliance", "[Detection and response]", "Portal"]);
  });

  it("works when storage throws, for the page", async () => {
    servePerson("rkeller");
    const original = Object.getOwnPropertyDescriptor(window, "localStorage");
    Object.defineProperty(window, "localStorage", {
      configurable: true,
      get() {
        throw new Error("blocked");
      },
    });
    try {
      const { user } = await renderApp("/");
      await within(nav()).findByRole("link", { name: /^SOC L2/ });
      await user.click(toggle("Portal"));
      expect(toggle("Portal").getAttribute("aria-expanded")).toBe("true");
    } finally {
      if (original !== undefined) Object.defineProperty(window, "localStorage", original);
    }
  });

  it("opens the group with the current page even when the person folded it, keeps a fold on that page until another page of the group, and opens a folded topic for its queue", async () => {
    servePerson("rkeller");
    window.localStorage.setItem(
      "knots.sidebar.groups",
      JSON.stringify({ portal: false, detection_response: false }),
    );
    const { user, router } = await renderApp("/portal/requests");
    await within(nav()).findByRole("region", { name: "Detection and response" });
    const link = within(nav()).getByRole("link", { name: "My requests" });
    expect(link.getAttribute("aria-current")).toBe("page");
    expect(toggle("Portal").getAttribute("aria-expanded")).toBe("true");
    expect(toggle("Detection and response").getAttribute("aria-expanded")).toBe("false");

    await user.click(toggle("Portal"));
    expect(toggle("Portal").getAttribute("aria-expanded")).toBe("false");
    await router.navigate({ to: "/portal/report" });
    await waitFor(() => expect(toggle("Portal").getAttribute("aria-expanded")).toBe("true"));
    await router.navigate({ to: "/queues/$queueId", params: { queueId: "soc-l2" } });
    await waitFor(() =>
      expect(toggle("Detection and response").getAttribute("aria-expanded")).toBe("true"),
    );
  });
});

describe("the current page", () => {
  it("marks the current entry, and only one", async () => {
    servePerson("rkeller");
    await renderApp("/portal");
    const start = await within(nav()).findByRole("link", { name: "Start" });
    await waitFor(() => expect(start.getAttribute("aria-current")).toBe("page"));
    expect(nav().querySelectorAll('[aria-current="page"]')).toHaveLength(1);
  });

  it("marks the team queue of an open work item", async () => {
    servePerson("rkeller");
    await renderApp("/tickets/SEC-INC-48213");
    await screen.findByRole("heading", { level: 1 });
    const team = await within(nav()).findByRole("link", { name: /^SOC L2/ });
    await waitFor(() => expect(team.getAttribute("aria-current")).toBe("page"));
    expect(nav().querySelectorAll('[aria-current="page"]')).toHaveLength(1);
  });
});

describe("failures", () => {
  it("keeps the shell usable when the caller cannot be loaded, and retries", async () => {
    server.use(
      http.get(apiUrl("/me"), () =>
        HttpResponse.json({ code: "internal", message: "down" }, { status: 503 }),
      ),
    );
    const { user } = await renderApp("/");
    const alert = await within(nav()).findByRole("alert");
    expect(alert.textContent).toContain("The menu could not be loaded.");
    expect(screen.getByRole("main")).toBeTruthy();

    server.resetHandlers();
    await user.click(within(alert).getByRole("button", { name: "Try again" }));
    expect(await within(nav()).findByRole("link", { name: /SOC L2/ })).toBeTruthy();
  });

  it("fails loudly in dev for a team queue without a topic", async () => {
    const logged = vi.spyOn(console, "error").mockImplementation(() => undefined);
    server.use(
      http.get(apiUrl("/queues"), () =>
        HttpResponse.json([
          { id: "soc-l2", name: "SOC L2", kind: "group", capability: "detection", count: 7 },
        ]),
      ),
    );
    await renderApp("/");
    const alert = await within(nav()).findByRole("alert");
    expect(alert.textContent).toContain("The menu could not be loaded.");
    expect(within(nav()).queryByRole("link", { name: /SOC L2/ })).toBeNull();
    const errorReactCaught = logged.mock.calls.flat().map(String).join("\n");
    expect(errorReactCaught).toMatch(/error occurred in the <Menu>/);
    logged.mockRestore();
  });
});
