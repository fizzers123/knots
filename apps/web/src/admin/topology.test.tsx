import { act, screen, waitFor, within } from "@testing-library/react";
import { operations } from "@vibesoar/contracts-ts";
import { http, HttpResponse, type HttpHandler, type JsonBodyType } from "msw";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { serveMe } from "../findings/test/helpers";
import { apiUrl, requestedUrls, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";
import { applyTheme } from "../shell/theme";
import { maySeeTopology } from "./access";
import {
  ago,
  byAttention,
  durationParts,
  edgeMarkers,
  layoutStar,
  linkableFlowId,
  nodeCode,
  normalizeTopology,
  pointToPoint,
  signalsReason,
  span,
  TOPOLOGY_REFRESH_MS,
  type TopologyData,
} from "./topology";

type Json = Record<string, unknown>;
const FIXTURE = operations["getTopology"]?.response as Json;
const RAW_NODES = FIXTURE["nodes"] as Json[];

function fixture(): TopologyData {
  return normalizeTopology(FIXTURE as Parameters<typeof normalizeTopology>[0]);
}

const main = () => screen.getByRole("main");

async function open(roles: string[], overrides: HttpHandler[] = []) {
  server.use(...overrides);
  serveMe(roles, [], roles.includes("platform_admin") ? "admin2" : "pfrei");
  const rendered = await renderApp("/admin/topology", { entityDrawer: false });
  await within(main()).findByRole("heading", { level: 1, name: "Topology" });
  return rendered;
}

async function star() {
  return within(main()).findByRole("group", { name: /The live star/ });
}

describe("the star as data", () => {
  it("groups the nodes by capability in contract order, one ring around the hub", () => {
    const layout = layoutStar(fixture().nodes);
    expect(layout.groups.map((g) => [g.capability, g.count])).toEqual([
      ["detection", 2],
      ["firewall_policy", 1],
      ["ticketing", 1],
    ]);
    expect(layout.nodes.map((p) => p.node.id)).toEqual([
      "defender-endpoint",
      "defender-xdr",
      "fortigate",
      "servicenow-cmdb",
    ]);
    const [topNode] = layout.nodes;
    expect(topNode?.x).toBe(450);
    expect(topNode?.y).toBe(98);
    for (const placed of layout.nodes) {
      const distanceToTheRing = Math.hypot(placed.x - 450, placed.y - 360);
      expect(Math.round(distanceToTheRing)).toBe(262);
      const edgeStartFromTheHub = Math.hypot(placed.hx - 450, placed.hy - 360);
      expect(Math.round(edgeStartFromTheHub)).toBe(70);
    }
    expect(new Set(layout.nodes.map((p) => `${p.x},${p.y}`)).size).toBe(4);
    expect(layoutStar([])).toEqual({ nodes: [], groups: [] });
  });

  it("names nodes, counts the mesh and draws the arrows", () => {
    expect(nodeCode("defender-endpoint")).toBe("DE");
    expect(nodeCode("entra-id-protection")).toBe("EIP");
    expect(nodeCode("fortigate")).toBe("FO");
    expect(pointToPoint(16)).toBe(120);
    expect(pointToPoint(4)).toBe(6);
    expect(pointToPoint(1)).toBe(0);
    expect(edgeMarkers("reads")).toEqual({ toHub: true, toNode: false });
    expect(edgeMarkers("acts")).toEqual({ toHub: false, toNode: true });
    expect(edgeMarkers("both")).toEqual({ toHub: true, toNode: true });
  });

  it("measures time against the server's clock and orders by attention", () => {
    const now = "2026-10-31T09:00:00Z";
    expect(ago("2026-10-31T08:59:55Z", now)).toEqual({ unit: "seconds", value: 5 });
    expect(ago("2026-10-31T08:50:00Z", now)).toEqual({ unit: "minutes", value: 10 });
    expect(ago("2026-10-31T03:00:00Z", now)).toEqual({ unit: "hours", value: 6 });
    expect(ago("2026-10-27T09:00:00Z", now)).toEqual({ unit: "days", value: 4 });
    expect(ago("2026-10-31T09:00:05Z", now)).toEqual({ unit: "seconds", value: 0 });
    expect(durationParts(412)).toEqual({ unit: "ms", value: "412" });
    expect(durationParts(1830)).toEqual({ unit: "s", value: "1.8" });
    expect(byAttention(fixture().nodes).map((n) => n.id)).toEqual([
      "servicenow-cmdb",
      "fortigate",
      "defender-endpoint",
      "defender-xdr",
    ]);
  });

  it("explains unhealthy signals by the sources dashboard's rule", () => {
    const base = {
      state: "ok",
      pollState: "ok",
      signalsState: "ok",
      staleAfterSeconds: 30,
      lagSeconds: 42,
      errorRate: 0,
    } as const;
    expect(signalsReason(base)).toBeNull();
    expect(signalsReason({ ...base, signalsState: "degraded", lagSeconds: 7200 })).toEqual({
      kind: "lag",
      lagSeconds: 7200,
    });
    expect(signalsReason({ ...base, signalsState: "degraded", errorRate: 0.08 })).toEqual({
      kind: "errorRate",
      rate: 0.08,
    });
    expect(signalsReason({ ...base, signalsState: "down" })).toEqual({ kind: "state" });
    expect(span(7200)).toEqual({ unit: "hours", value: 2 });
    expect(span(1500)).toEqual({ unit: "minutes", value: 25 });
  });

  it("fills every default of the answer", () => {
    const sparse = normalizeTopology({
      ...(FIXTURE as Parameters<typeof normalizeTopology>[0]),
      nodes: [{ ...(RAW_NODES[1] as Json), stats: {}, flows: undefined } as never],
      live: undefined,
    });
    expect(sparse.live).toEqual([]);
    expect(sparse.nodes[0]?.flows).toEqual([]);
    expect(sparse.nodes[0]?.stats.calls24h).toBe(0);
    expect(sparse.nodes[0]?.stats.lastContactAt).toBeNull();
  });

  it("mirrors who reads it", () => {
    expect(maySeeTopology(["platform_admin"])).toBe(true);
    expect(maySeeTopology(["soc_lead"])).toBe(true);
    expect(maySeeTopology(["auditor"])).toBe(true);
    for (const role of ["analyst_l1", "analyst_l2", "incident_responder", "approver", "employee"]) {
      expect(maySeeTopology([role]), role).toBe(false);
    }
  });
});

describe("the page", () => {
  it("shows the scale, the simulated label and every product with its state", async () => {
    await open(["platform_admin"]);
    expect(
      await within(main()).findByText(
        "4 products. Without a core: 6 point-to-point integrations. With KNOTS: one core and 4 connectors.",
      ),
    ).toBeTruthy();
    expect(
      within(main()).getByText(/Simulated: every product here is the demo's mock world/),
    ).toBeTruthy();
    const metric = (key: string) => main().querySelector(`[data-metric="${key}"] dd`)?.textContent;
    expect(metric("products")).toBe("4");
    expect(metric("mesh")).toBe("6");
    expect(metric("connectors")).toBe("4");
    expect(metric("healthy")).toBe("2 of 4");
    expect(metric("entities")).toBe("412");
    expect(metric("audit")).toBe("913");

    const graph = await star();
    const nodes = within(graph).getAllByRole("button");
    expect(nodes.map((n) => n.getAttribute("data-node"))).toEqual([
      "defender-endpoint",
      "defender-xdr",
      "fortigate",
      "servicenow-cmdb",
    ]);
    expect(
      within(graph).getByRole("button", {
        name: "fortigate, Fortinet FortiGate, Degraded, reads and acts",
      }),
    ).toBeTruthy();
    expect(
      within(graph).getByRole("button", {
        name: "servicenow-cmdb, ServiceNow CMDB, Unavailable, reads",
      }),
    ).toBeTruthy();
    const edge = (id: string) => graph.querySelector(`[data-edge="${id}"]`);
    expect(edge("defender-xdr")?.getAttribute("data-direction")).toBe("reads");
    expect(edge("defender-xdr")?.getAttribute("marker-start")).toMatch(/^url\(#/);
    expect(edge("defender-xdr")?.getAttribute("marker-end")).toBeNull();
    expect(edge("fortigate")?.getAttribute("data-state")).toBe("degraded");
    expect(edge("servicenow-cmdb")?.getAttribute("data-state")).toBe("down");
    expect(graph.textContent).toContain("Firewall policy");
    const dashedSimulatedProducts = graph.querySelectorAll("circle[class*='discSimulated']");
    expect(dashedSimulatedProducts).toHaveLength(4);
  });

  it("opens a product: what KNOTS reads and does, its figures and its flows", async () => {
    const { user } = await open(["soc_lead"]);
    const graph = await star();
    await user.click(within(graph).getByRole("button", { name: /^defender-endpoint,/ }));
    const panel = await within(main()).findByRole("region", {
      name: "Microsoft Defender for Endpoint",
    });
    expect(within(panel).getByText("Isolate device")).toBeTruthy();
    expect(within(panel).getByText("endpoint.isolate")).toBeTruthy();
    expect(within(panel).getByText("High")).toBeTruthy();
    expect(within(panel).getByText("device_timeline")).toBeTruthy();
    expect(within(panel).getByText("Simulated")).toBeTruthy();
    expect(within(panel).getByText("Healthy, checked 5 s ago")).toBeTruthy();
    const facts = within(panel).getByText("Calls recorded").nextElementSibling;
    expect(facts?.textContent).toContain("14");
    expect(within(panel).getByText("Last contact").nextElementSibling?.textContent).toBe("5 s ago");
    expect(within(panel).getByText("Actions run").nextElementSibling?.textContent).toBe(
      "2 (all time: 5)",
    );
    expect(within(panel).getByText("No flow reads this product.")).toBeTruthy();

    await user.click(within(panel).getByRole("button", { name: "Back to the scale" }));
    expect(await within(main()).findByRole("region", { name: "The scale" })).toBeTruthy();

    await user.click(within(main()).getByRole("button", { name: "Details of defender-xdr" }));
    const source = await within(main()).findByRole("region", { name: "Microsoft Defender XDR" });
    expect(within(source).getByText(/^Healthy, last poll 5 s ago/)).toBeTruthy();
    expect(within(source).getByText("380 (7 days: 2,140)")).toBeTruthy();
    expect(within(source).getByText("No action: read only.")).toBeTruthy();
    const flow = source.querySelector('[data-flow="defender-xdr"]');
    expect(flow?.textContent).toContain("PROD v3");
    expect(flow?.textContent).toContain("288 runs, 0 failed");
    expect(flow?.textContent).toContain("Canary passing");
    expect(
      within(graph)
        .getByRole("button", { name: /^defender-xdr,/ })
        .getAttribute("aria-pressed"),
    ).toBe("true");
  });

  it("says why a polled source is degraded: its signals arrive late", async () => {
    const nodes = RAW_NODES.map((node) =>
      node["id"] === "defender-xdr"
        ? {
            ...node,
            state: "degraded",
            intake: {
              state: "degraded",
              pollState: "ok",
              signalsState: "degraded",
              lastPollAt: "2026-10-31T08:59:55Z",
              staleAfterSeconds: 30,
              lagSeconds: 4 * 3600,
              errorRate: 0,
            },
          }
        : node,
    );
    const { user } = await open(
      ["soc_lead"],
      [
        http.get(apiUrl("/topology"), () =>
          HttpResponse.json({ ...FIXTURE, nodes } as JsonBodyType),
        ),
      ],
    );
    await user.click(within(await star()).getByRole("button", { name: /^defender-xdr,/ }));
    const panel = await within(main()).findByRole("region", { name: "Microsoft Defender XDR" });
    expect(panel.querySelector('[data-fact="poll"]')?.textContent).toContain(
      "Healthy, last poll 5 s ago",
    );
    expect(panel.querySelector('[data-fact="signals"]')?.textContent).toBe(
      "Degraded: signals arrive 4 h late (limit 15 min)",
    );
  });

  it("shows a product's failed health check with its sanitized message", async () => {
    const { user } = await open(["platform_admin"]);
    await user.click(within(await star()).getByRole("button", { name: /^servicenow-cmdb,/ }));
    const panel = await within(main()).findByRole("region", { name: "ServiceNow CMDB" });
    expect(within(panel).getByText("cmdb: unreachable")).toBeTruthy();
    expect(within(panel).getAllByText("Unavailable").length).toBeGreaterThan(0);
  });

  it("counts the scale: entities, work items, runs and the audit chain head", async () => {
    await open(["platform_admin"]);
    const totals = await within(main()).findByRole("region", { name: "The scale, counted" });
    const card = (name: string) => totals.querySelector(`[data-card="${name}"]`);
    expect(card("entities")?.textContent).toContain("Devices121");
    expect(card("entities")?.textContent).toContain("655 links between them");
    expect(card("work-items")?.textContent).toContain("Incident9");
    expect(card("runs")?.textContent).toContain("1,765 in 24 h, 9,870 in 7 days");
    expect(card("runs")?.textContent).toContain("2,304 in 24 h, 5,120 in all");
    expect(card("audit")?.textContent).toContain("913 records, hash-chained");
    expect(card("audit")?.textContent).toContain("Head: record 913, hash 3f3f3f3f3f3f…");
    const verifyForAuditorsOnly = within(totals).queryByRole("button", {
      name: "Verify the audit chain",
    });
    expect(verifyForAuditorsOnly).toBeNull();
    expect(within(totals).getByText(/Auditors verify the chain/)).toBeTruthy();
  });

  it("lets auditors verify the audit chain", async () => {
    const { user } = await open(["auditor"]);
    const before = requestedUrls.length;
    const button = await within(main()).findByRole("button", { name: "Verify the audit chain" });
    expect(requestedUrls.slice(before).some((url) => url.includes("/audit/verify"))).toBe(false);
    await user.click(button);
    expect(
      await within(main()).findByText(
        /^Chain intact: 1,200 records checked, head 1,200 with hash bbbbbbbbbbbb…/,
      ),
    ).toBeTruthy();
    expect(requestedUrls.slice(before).some((url) => url.includes("/audit/verify"))).toBe(true);
    const sourcesDashboardAuditorsDoNotHave = within(main()).queryByRole("link", {
      name: "Sources",
    });
    expect(sourcesDashboardAuditorsDoNotHave).toBeNull();
    expect(within(main()).getByRole("link", { name: "Capabilities" })).toBeTruthy();
  });

  it("lists the live strip: ids, kinds, durations and outcomes, newest first", async () => {
    await open(["soc_lead"]);
    const strip = await within(main()).findByRole("region", { name: /It is real/ });
    const rows = within(strip).getAllByRole("listitem");
    expect(rows.map((row) => row.getAttribute("data-event"))).toEqual([
      "source_poll",
      "flow_run",
      "action_run",
    ]);
    expect(rows[1]?.textContent).toContain("defender-xdr · v3");
    expect(rows[1]?.textContent).toContain("412 ms");
    expect(rows[2]?.textContent).toContain("defender-endpoint · endpoint.isolate");
    expect(rows[2]?.textContent).toContain("1.8 s");
    expect(rows[2]?.textContent).toContain("OK");
  });
});

/**
 * The poll's interval runs on a fake clock moved by exactly one interval; the fetches,
 * the rendering and every other timer stay real. A loaded machine then waits on the
 * strip's change, not on a guess of how long the second poll takes (AN-121).
 */
async function oneInterval(ms: number) {
  await act(() => vi.advanceTimersByTimeAsync(ms));
}

describe("refresh", () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("polls every few seconds and the strip moves; pausing stops it", async () => {
    let calls = 0;
    const answer = () => {
      calls += 1;
      return HttpResponse.json({
        ...FIXTURE,
        live: [
          {
            kind: "flow_run",
            runId: `00000000-0000-4000-8000-00000000000${calls}`,
            flowId: "defender-xdr",
            connectorId: "defender-xdr",
            version: 3,
            at: `2026-10-31T09:00:0${calls}Z`,
            durationMs: 100 * calls,
            outcome: "ok",
          },
        ],
      } as JsonBodyType);
    };
    const { user, queryClient } = await open(
      ["platform_admin"],
      [http.get(apiUrl("/topology"), answer)],
    );
    const strip = await within(main()).findByRole("region", { name: /It is real/ });
    await within(strip).findByText("100 ms");
    expect(calls).toBe(1);
    expect(within(main()).getByText(/^Live, every 5 s/)).toBeTruthy();
    await oneInterval(TOPOLOGY_REFRESH_MS);
    await waitFor(() => expect(within(strip).getByText("200 ms")).toBeTruthy());
    expect(calls).toBe(2);
    await user.click(within(main()).getByRole("button", { name: "Pause live updates" }));
    expect(within(main()).getByText(/^Paused/)).toBeTruthy();
    await oneInterval(TOPOLOGY_REFRESH_MS + 500);
    await waitFor(() => expect(queryClient.isFetching()).toBe(0));
    expect(calls).toBe(2);
  }, 20_000);
});

describe("open a flow from a source's panel (GP-013)", () => {
  async function openXdr(roles: string[]) {
    const rendered = await open(roles);
    await rendered.user.click(within(await star()).getByRole("button", { name: /^defender-xdr,/ }));
    const panel = await within(main()).findByRole("region", { name: "Microsoft Defender XDR" });
    return { ...rendered, panel };
  }

  it.each([["platform_admin"], ["soc_lead"]])(
    "%s sees a button-styled link to the flow, named with its id",
    async (role) => {
      const { panel } = await openXdr([role]);
      const flow = panel.querySelector('[data-flow="defender-xdr"]') as HTMLElement;
      const link = within(flow).getByRole("link", { name: "Open flow defender-xdr" });
      expect(link.getAttribute("href")).toBe("/admin/flows/defender-xdr");
      expect(link.textContent).toBe("Open flow");
      expect(link.className).toMatch(/button/);
    },
  );

  it("is not offered to auditors: they keep the read-only list", async () => {
    const { panel } = await openXdr(["auditor"]);
    const flow = panel.querySelector('[data-flow="defender-xdr"]') as HTMLElement;
    expect(flow.textContent).toContain("PROD v3");
    expect(within(flow).queryByRole("link")).toBeNull();
    expect(within(panel).queryByText("Open flow")).toBeNull();
    expect(main().querySelector('a[href^="/admin/flows"]')).toBeNull();
  });

  it("is reachable by keyboard and opens the flow", async () => {
    const { panel, user, router } = await openXdr(["platform_admin"]);
    const link = within(panel).getByRole("link", { name: "Open flow defender-xdr" });
    within(panel).getByRole("button", { name: "Back to the scale" }).focus();
    for (let i = 0; i < 20 && document.activeElement !== link; i += 1) await user.tab();
    expect(document.activeElement).toBe(link);
    expect(link.getAttribute("href")).toBe("/admin/flows/defender-xdr");
    await user.keyboard("{Enter}");
    const notebookThatContinuesTheFlow =
      "/admin/capabilities/detection/notebooks/silver-defender-xdr";
    await waitFor(() => expect(router.state.location.pathname).toBe(notebookThatContinuesTheFlow));
  });

  it("links only well-formed flow ids, and only for roles with a flows view", () => {
    expect(linkableFlowId(["platform_admin"], "defender-xdr")).toBe("defender-xdr");
    expect(linkableFlowId(["soc_lead"], "cmdb-service-context")).toBe("cmdb-service-context");
    for (const bad of ["", "x", "Defender-XDR", "../secrets", "a/b", "1flow", "a b", "a?x=1"]) {
      expect(linkableFlowId(["platform_admin"], bad), bad).toBeUndefined();
    }
    expect(linkableFlowId(["platform_admin"], `a${"b".repeat(64)}`)).toBeUndefined();
    for (const role of ["auditor", "analyst_l1", "analyst_l2", "incident_responder", "approver"]) {
      expect(linkableFlowId([role], "defender-xdr"), role).toBeUndefined();
    }
    expect(linkableFlowId([], "defender-xdr")).toBeUndefined();
  });

  it("never links a flow id that breaks the contract: the answer is refused", async () => {
    const nodes = RAW_NODES.map((node) =>
      node["id"] === "defender-xdr"
        ? { ...node, flows: [{ ...(node["flows"] as Json[])[0], flowId: "../secrets" }] }
        : node,
    );
    await open(
      ["platform_admin"],
      [
        http.get(apiUrl("/topology"), () =>
          HttpResponse.json({ ...FIXTURE, nodes } as JsonBodyType),
        ),
      ],
    );
    expect((await within(main()).findByRole("alert")).textContent).toContain(
      "The topology could not be loaded.",
    );
    expect(main().querySelector('a[href^="/admin/flows"]')).toBeNull();
  });
});

describe("who and failures", () => {
  it.each([["analyst_l1"], ["analyst_l2"], ["incident_responder"], ["approver"]])(
    "%s gets no access and the page asks nothing",
    async (role) => {
      const before = requestedUrls.length;
      await open([role]);
      expect(await within(main()).findByText(/You have no access to the topology/)).toBeTruthy();
      expect(requestedUrls.slice(before).some((url) => url.endsWith("/api/v1/topology"))).toBe(
        false,
      );
    },
  );

  it("explains a failed load and retries", async () => {
    let fail = true;
    const { user } = await open(
      ["platform_admin"],
      [
        http.get(apiUrl("/topology"), () =>
          fail
            ? HttpResponse.json({ code: "internal", message: "x" }, { status: 500 })
            : HttpResponse.json(FIXTURE as JsonBodyType),
        ),
      ],
    );
    const alert = await within(main()).findByRole("alert");
    expect(alert.textContent).toContain("The topology could not be loaded.");
    fail = false;
    await user.click(within(alert).getByRole("button", { name: "Try again" }));
    expect(await star()).toBeTruthy();
  });

  it("refuses a body that breaks the contract", async () => {
    await open(
      ["platform_admin"],
      [
        http.get(apiUrl("/topology"), () =>
          HttpResponse.json({ ...FIXTURE, connectorMode: "real" } as JsonBodyType),
        ),
      ],
    );
    expect((await within(main()).findByRole("alert")).textContent).toContain(
      "The topology could not be loaded.",
    );
  });

  it("says when a configured installation has nothing to draw", async () => {
    await open(
      ["platform_admin"],
      [
        http.get(apiUrl("/topology"), () =>
          HttpResponse.json({
            ...FIXTURE,
            connectorMode: "configured",
            nodes: [],
            live: [],
          } as JsonBodyType),
        ),
      ],
    );
    expect(
      await within(main()).findByText("No connector or signal source is configured."),
    ).toBeTruthy();
    expect(
      within(main()).getByText("Connected products as configured by this installation."),
    ).toBeTruthy();
    expect(within(main()).getByText("Nothing ran yet.")).toBeTruthy();
  });
});

function expectEveryEdgeArrowToExist() {
  for (const edge of main().querySelectorAll("[data-edge]")) {
    for (const attr of ["marker-start", "marker-end"]) {
      const ref = /^url\(#(.+)\)$/.exec(edge.getAttribute(attr) ?? "")?.[1];
      if (ref !== undefined) expect(document.getElementById(ref), ref).not.toBeNull();
    }
  }
}

describe.each(["light", "dark"] as const)("accessibility and CSP, %s theme", (theme) => {
  beforeEach(() => applyTheme(theme));
  afterEach(() => applyTheme("system"));

  it("names every interactive and structural element, with unique ids and no inline style", async () => {
    const { user } = await open(["platform_admin"]);
    await user.click(within(await star()).getByRole("button", { name: /^fortigate,/ }));
    await within(main()).findByRole("region", { name: "Fortinet FortiGate" });
    for (const role of ["button", "link", "table", "group", "region"]) {
      const all = within(main()).queryAllByRole(role);
      const named = within(main()).queryAllByRole(role, { name: /\S/ });
      expect(named.length, role).toBe(all.length);
    }
    const ids = [...document.querySelectorAll("[id]")].map((el) => el.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const attr of ["aria-labelledby", "aria-describedby"]) {
      for (const el of document.querySelectorAll(`[${attr}]`)) {
        for (const ref of (el.getAttribute(attr) ?? "").split(/\s+/)) {
          expect(document.getElementById(ref), `${attr}=${ref}`).not.toBeNull();
        }
      }
    }
    expectEveryEdgeArrowToExist();
    expect(main().querySelectorAll("[style]")).toHaveLength(0);
    const headings = within(main())
      .getAllByRole("heading")
      .map((h) => Number(h.tagName[1]));
    expect(headings[0]).toBe(1);
    for (let i = 1; i < headings.length; i += 1) {
      expect((headings[i] ?? 0) - (headings[i - 1] ?? 0)).toBeLessThanOrEqual(1);
    }
  });
});
