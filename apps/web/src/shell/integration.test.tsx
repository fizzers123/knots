import { screen, waitFor, within } from "@testing-library/react";
import { schemas } from "@vibesoar/contracts-ts";
import { http, HttpResponse } from "msw";
import { afterEach, describe, expect, it, vi } from "vitest";

import { ApiError } from "./api";
import { isUnauthenticated, loginUrl, redirectToLogin, resetLoginRedirect } from "./auth";
import { createQueryClient } from "./queryClient";
import { ruleNumberOf } from "./RulePage";
import { apiUrl, server } from "./test/server";
import { renderApp } from "./test/render";

/**
 * Shell integration wiring: the approvals link, rule references, the entity drawer
 * mounted by the layout, and the login redirect on an expired session.
 */
type FirewallRule = ReturnType<typeof schemas.ListFirewallRulesResponse.parse>[number];

function rule(id: string, policyId: number, firewall = "fw-zh-01"): FirewallRule {
  return schemas.ListFirewallRulesResponse.parse([
    {
      id,
      firewall,
      displayName: `Rule #${String(policyId)}`,
      rule: {
        policyId,
        name: "Office-Clients to Srv-Finance SMB",
        sourceZoneId: null,
        destinationZoneId: null,
        sourceAddresses: [],
        destinationAddresses: [],
        services: ["SMB"],
        ports: null,
        action: "accept",
        enabled: true,
      },
      hitCount: 1,
      orphaned: true,
      provenance: null,
    },
  ])[0] as FirewallRule;
}

describe("sidebar", () => {
  it("links to the approvals inbox with the number the inbox says the caller may decide now, spoken instead of the badge", async () => {
    server.use(
      http.get(apiUrl("/queues"), () =>
        HttpResponse.json([{ id: "approvals", name: "Approvals", kind: "approvals", count: 2 }]),
      ),
      http.get(apiUrl("/approvals/inbox"), () =>
        HttpResponse.json({ items: [], total: 3, nextCursor: null }),
      ),
    );
    await renderApp("/");
    const nav = screen.getByRole("navigation", { name: "Main navigation" });
    const link = await within(nav).findByRole("link", {
      name: "Approvals 3 waiting for your decision",
    });
    expect(link.getAttribute("href")).toBe("/approvals");
  });

  it("offers Approvals to an analyst who decides action runs, without a count yet", async () => {
    await renderApp("/");
    const nav = screen.getByRole("navigation", { name: "Main navigation" });
    const link = await within(nav).findByRole("link", { name: "Approvals" });
    expect(link.getAttribute("href")).toBe("/approvals");
  });
});

describe("rule references (/rules/<n>)", () => {
  it("parses only plain numbers", () => {
    expect(ruleNumberOf("88")).toBe(88);
    expect(ruleNumberOf("88a")).toBeUndefined();
    expect(ruleNumberOf("../88")).toBeUndefined();
    expect(ruleNumberOf(undefined)).toBeUndefined();
  });

  it("replaces itself with the rule's entity page", async () => {
    server.use(
      http.get(apiUrl("/firewall/rules"), () =>
        HttpResponse.json([
          rule("firewall_rule:fw-zh-01-12", 12),
          rule("firewall_rule:fw-zh-01-88", 88),
        ]),
      ),
    );
    const { router } = await renderApp("/rules/88");
    await waitFor(() => {
      expect(decodeURIComponent(router.state.location.pathname)).toBe(
        "/entities/firewall_rule:fw-zh-01-88",
      );
    });
  });

  it("says so when no visible rule has the number", async () => {
    server.use(http.get(apiUrl("/firewall/rules"), () => HttpResponse.json([])));
    await renderApp("/rules/7");
    expect(await screen.findByText("No firewall rule #7 is visible to you.")).toBeDefined();
  });

  it("lets the user choose when several firewalls have the number", async () => {
    server.use(
      http.get(apiUrl("/firewall/rules"), () =>
        HttpResponse.json([
          rule("firewall_rule:fw-zh-01-88", 88),
          rule("firewall_rule:fw-ge-01-88", 88, "fw-ge-01"),
        ]),
      ),
    );
    await renderApp("/rules/88");
    expect(await screen.findByRole("link", { name: "Rule #88 (fw-ge-01)" })).toBeDefined();
    expect(screen.getByRole("link", { name: "Rule #88 (fw-zh-01)" })).toBeDefined();
  });

  it("shows an error when the rules cannot be loaded", async () => {
    server.use(http.get(apiUrl("/firewall/rules"), () => new HttpResponse(null, { status: 500 })));
    await renderApp("/rules/88");
    expect((await screen.findByRole("alert")).textContent).toContain(
      "Firewall rules could not be loaded.",
    );
  });
});

describe("entity drawer", () => {
  it("is mounted by the layout, so ?entity= opens it on any page", async () => {
    await renderApp("/?entity=device:laptop-zh-0412");
    expect(await screen.findByRole("complementary", { name: "LAPTOP-ZH-0412" })).toBeDefined();
  });
});

describe("expired session", () => {
  afterEach(() => {
    resetLoginRedirect();
  });

  const at = (pathname: string, search = "", hash = "") => ({ pathname, search, hash });

  it("builds the login URL with the current page as returnTo", () => {
    expect(loginUrl(at("/tickets/SEC-INC-48213", "?tab=endpoint", "#activity"))).toBe(
      "/api/v1/auth/login?returnTo=%2Ftickets%2FSEC-INC-48213%3Ftab%3Dendpoint%23activity",
    );
  });

  it("recognises only 401 unauthenticated", () => {
    expect(isUnauthenticated(new ApiError("http", 401, "unauthenticated"))).toBe(true);
    expect(isUnauthenticated(new ApiError("http", 401, undefined))).toBe(true);
    expect(isUnauthenticated(new ApiError("http", 401, "step_up_required"))).toBe(false);
    expect(isUnauthenticated(new ApiError("http", 401, "mfa_required"))).toBe(false);
    expect(isUnauthenticated(new ApiError("http", 403, "forbidden"))).toBe(false);
    expect(isUnauthenticated(new Error("x"))).toBe(false);
  });

  it("redirects once and never from the auth routes", () => {
    const assign = vi.fn();
    expect(redirectToLogin({ location: at("/api/v1/auth/callback"), assign })).toBe(false);
    expect(redirectToLogin({ location: at("/queues/soc-l2"), assign })).toBe(true);
    expect(redirectToLogin({ location: at("/queues/soc-l2"), assign })).toBe(false);
    expect(assign.mock.calls).toEqual([["/api/v1/auth/login?returnTo=%2Fqueues%2Fsoc-l2"]]);
  });

  it("calls the handler when any query answers 401", async () => {
    const onUnauthenticated = vi.fn();
    const client = createQueryClient({ retry: false, onUnauthenticated });
    await expect(
      client.fetchQuery({
        queryKey: ["x"],
        queryFn: () => Promise.reject(new ApiError("http", 401, "unauthenticated")),
      }),
    ).rejects.toThrow();
    await expect(
      client.fetchQuery({
        queryKey: ["y"],
        queryFn: () => Promise.reject(new ApiError("http", 401, "step_up_required")),
      }),
    ).rejects.toThrow();
    expect(onUnauthenticated).toHaveBeenCalledTimes(1);
  });
});
