import { createRoute } from "@tanstack/react-router";
import { screen, waitFor } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { serveMe } from "../findings/test/helpers";
import { appCatalogs, createTranslator } from "../i18n";
import type { RouteFactory } from "../shell/registry";
import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";
import { routes as adminRoutes } from "./routes";
import type { SourceStatsData } from "./api";
import { attentionReasons, byAttention, SourcesAttention } from "./attention";

const t = createTranslator(appCatalogs(), "en", { strict: true });

function source(fields: Partial<SourceStatsData>): SourceStatsData {
  return {
    sourceId: "sentinel",
    product: "Microsoft Sentinel",
    state: "ok",
    lastReceivedAt: "2026-10-27T09:00:00Z",
    received: 100,
    correlated: 10,
    suppressed: 5,
    falsePositive: 1,
    errors: 0,
    duplicates: 0,
    errorRate: 0,
    lagSeconds: 30,
    buckets: [],
    ...fields,
  };
}

const HEALTHY = source({ sourceId: "defender-xdr", product: "Microsoft Defender XDR" });
const DOWN = source({
  sourceId: "fortianalyzer",
  product: "FortiAnalyzer",
  state: "down",
  lastReceivedAt: "2026-10-27T06:00:00Z",
  lagSeconds: 1200,
});
const DEGRADED = source({
  sourceId: "proofpoint",
  product: "Proofpoint TAP",
  state: "degraded",
  errors: 12,
  errorRate: 0.107,
});

function serveReport(sources: SourceStatsData[]) {
  server.use(
    http.get(apiUrl("/sources/stats"), () =>
      HttpResponse.json({
        bucket: "hour",
        from: "2026-10-26T10:00:00Z",
        to: "2026-10-27T10:00:00Z",
        generatedAt: "2026-10-27T09:30:00Z",
        sources,
      }),
    ),
  );
}

describe("attentionReasons", () => {
  it("is empty for a healthy source", () => {
    expect(attentionReasons(HEALTHY, t, "en")).toEqual([]);
  });

  it("names silence and lag of a source that is down", () => {
    const reasons = attentionReasons(DOWN, t, "en");
    expect(reasons[0]).toMatch(/^No signals since Oct 27, 2026/);
    expect(reasons[1]).toBe("Signals arrive 20 min late (limit 15 min).");
  });

  it("names the rejected share, all-rejected and an empty window", () => {
    expect(attentionReasons(DEGRADED, t, "en")).toEqual([
      "10.7% of the items were rejected (limit 5%).",
    ]);
    expect(
      attentionReasons(
        source({ state: "down", received: 0, errors: 7, errorRate: 1, lastReceivedAt: null }),
        t,
        "en",
      ),
    ).toEqual(["All 7 items received were rejected as malformed."]);
    expect(
      attentionReasons(source({ state: "down", received: 0, lastReceivedAt: null }), t, "en"),
    ).toEqual(["Nothing received in this window."]);
  });

  it("names a paused connector, and the state when no cause is visible", () => {
    expect(attentionReasons(source({ state: "circuit_open" }), t, "en")).toEqual([
      "The connector paused after repeated errors.",
    ]);
    expect(attentionReasons(source({ state: "degraded" }), t, "en")).toEqual([
      "The source reports the state Degraded.",
    ]);
  });

  it("orders down before degraded before healthy", () => {
    expect([HEALTHY, DEGRADED, DOWN].sort(byAttention).map((s) => s.sourceId)).toEqual([
      "fortianalyzer",
      "proofpoint",
      "defender-xdr",
    ]);
  });
});

const hostRoutes: RouteFactory = (parent) => [
  createRoute({
    getParentRoute: () => parent,
    path: "/widget-host",
    component: () => (
      <>
        <h1>Host</h1>
        <SourcesAttention showHealthy />
      </>
    ),
  }),
];

async function renderWidget() {
  return renderApp("/widget-host", {
    entityDrawer: false,
    featureModules: {
      "../admin/routes.tsx": { routes: adminRoutes },
      "../widgethost/routes.tsx": { routes: hostRoutes },
    },
  });
}

describe("SourcesAttention (for the home page)", { timeout: 20_000 }, () => {
  it("lists the source that needs attention with a link to its card on its capability page", async () => {
    serveReport([HEALTHY, DOWN]);
    serveMe(["platform_admin"], [], "tadmin");
    await renderWidget();
    const fortiAnalyzerHomeInTheFixture = "/admin/capabilities/detection#source-fortianalyzer";
    await waitFor(() =>
      expect(
        screen.getByRole("link", { name: "FortiAnalyzer needs attention" }).getAttribute("href"),
      ).toBe(fortiAnalyzerHomeInTheFixture),
    );
  });

  it("says when all sources are healthy", async () => {
    serveReport([HEALTHY]);
    serveMe(["soc_lead"], [], "pfrei");
    await renderWidget();
    expect(await screen.findByText("All sources are healthy.")).toBeTruthy();
  });

  it("asks nothing and shows nothing for other roles", async () => {
    let asked = 0;
    server.use(
      http.get(apiUrl("/sources/stats"), () => {
        asked += 1;
        return HttpResponse.json({});
      }),
    );
    serveMe(["analyst_l2"]);
    await renderWidget();
    await screen.findByRole("heading", { level: 1, name: "Host" });
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(asked).toBe(0);
    expect(screen.queryByText(/needs attention|healthy/)).toBeNull();
  });
});
