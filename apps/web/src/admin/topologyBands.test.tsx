import { screen, within } from "@testing-library/react";
import { operations } from "@vibesoar/contracts-ts";
import { http, HttpResponse, type JsonBodyType } from "msw";
import { describe, expect, it } from "vitest";

import { serveMe } from "../findings/test/helpers";
import { renderApp } from "../shell/test/render";
import { apiUrl, server } from "../shell/test/server";

const main = () => screen.getByRole("main");
const FLOW = (operations["listFlows"]?.response as Record<string, unknown>[])[0] ?? {};

function serveLayersOfFlows(): void {
  server.use(
    http.get(apiUrl("/flows"), () =>
      HttpResponse.json([
        {
          ...FLOW,
          id: "defender-xdr",
          sourceId: "defender-xdr",
          stage: "normalise",
          layer: "silver",
        },
        {
          ...FLOW,
          id: "cmdb-service-context",
          sourceId: "servicenow-cmdb",
          stage: "enrich",
          layer: "gold",
        },
      ] as JsonBodyType),
    ),
  );
}

async function open(roles: string[]) {
  serveMe(roles, [], roles.includes("platform_admin") ? "admin2" : "pfrei");
  const rendered = await renderApp("/admin/topology", { entityDrawer: false });
  const bands = await within(main()).findByRole("region", { name: "By layer" });
  return { ...rendered, bands };
}

describe("the topology by layer", { timeout: 20_000 }, () => {
  it("draws three bands left to right with the star's nodes and the Bronze counts", async () => {
    serveLayersOfFlows();
    const { bands } = await open(["platform_admin"]);
    const order = [...bands.querySelectorAll("[data-band]")].map((b) =>
      b.getAttribute("data-band"),
    );
    expect(order).toEqual(["bronze", "silver", "gold"]);
    const literalLayerNames = within(bands)
      .getAllByRole("heading", { level: 3 })
      .map((h) => h.textContent);
    expect(literalLayerNames).toEqual(["Bronze", "Silver", "Gold"]);
    const hintsThatExplainTheNames = [
      ...bands.querySelectorAll("[data-band] > [data-band-hint]"),
    ].map((p) => p.textContent);
    expect(hintsThatExplainTheNames).toEqual([
      "Sources and connectors, with their Bronze items.",
      "Silver flows, signals and the entity graph.",
      "Gold flows, work items, actions, audit and capabilities.",
    ]);
    const bronze = within(bands).getByRole("region", { name: "Bronze" });
    const nodes = [...bronze.querySelectorAll("[data-band-node]")].map((n) =>
      n.getAttribute("data-band-node"),
    );
    expect(nodes.sort()).toEqual([
      "defender-endpoint",
      "defender-xdr",
      "fortigate",
      "servicenow-cmdb",
    ]);
    const xdr = bronze.querySelector('[data-band-node="defender-xdr"]') as HTMLElement;
    expect(await within(xdr).findByText(/12,400 Bronze items/)).toBeTruthy();
    expect(xdr.textContent).toContain("Signal source");
    expect(bronze.querySelector('[data-band-node="fortigate"]')?.textContent).toContain(
      "Connector",
    );

    const silver = within(bands).getByRole("region", { name: "Silver" });
    expect(
      await within(silver).findByRole("link", { name: "Open flow defender-xdr" }),
    ).toBeTruthy();
    expect(silver.querySelector('[data-store="signals24h"] dd')?.textContent).toBe("1,765");
    const gold = within(bands).getByRole("region", { name: "Gold" });
    const cmdb = within(gold).getByRole("link", { name: "Open flow cmdb-service-context" });
    expect(cmdb.getAttribute("href")).toBe("/admin/flows/cmdb-service-context");
    expect(gold.querySelector('[data-store="workItems"] dd')?.textContent).toBe("41");
    expect(gold.querySelector('[data-store="auditRecords"] dd')?.textContent).toBe("913");
    expect(gold.textContent).toMatch(/Detection.*Firewall policy.*Ticketing/);
  });

  it("a node of a band opens the same panel as the star", async () => {
    serveLayersOfFlows();
    const { user, bands } = await open(["soc_lead"]);
    const button = within(bands).getByRole("button", { name: "Show defender-xdr in the panel" });
    await user.click(button);
    expect(button.getAttribute("aria-pressed")).toBe("true");
    expect(
      await within(main()).findByRole("region", { name: "Microsoft Defender XDR" }),
    ).toBeTruthy();
    const star = within(main()).getByRole("group", { name: /The live star/ });
    expect(
      within(star)
        .getByRole("button", { name: /^defender-xdr,/ })
        .getAttribute("aria-pressed"),
    ).toBe("true");
  });

  it("gives auditors no flow links, only ids", async () => {
    serveLayersOfFlows();
    const { bands } = await open(["auditor"]);
    const silver = within(bands).getByRole("region", { name: "Silver" });
    expect(await within(silver).findByText("defender-xdr", { selector: "span" })).toBeTruthy();
    expect(within(bands).queryByRole("link")).toBeNull();
  });

  it("lists flows apart whose layer the flows list did not report", async () => {
    server.use(http.get(apiUrl("/flows"), () => HttpResponse.json([])));
    const { bands } = await open(["platform_admin"]);
    expect(
      await within(bands).findByText(/Flows whose layer the flows list did not report/),
    ).toBeTruthy();
    expect(within(bands).getByRole("region", { name: "Silver" }).textContent).toContain(
      "No flow in this layer.",
    );
  });

  it("degrades to the known parts when the layer counts fail", async () => {
    serveLayersOfFlows();
    server.use(
      http.get(apiUrl("/layers"), () =>
        HttpResponse.json({ code: "internal", message: "x" }, { status: 500 }),
      ),
    );
    const { bands } = await open(["platform_admin"]);
    expect(await within(bands).findByText(/Some layer counts could not be loaded/)).toBeTruthy();
    expect(within(main()).getByRole("group", { name: /The live star/ })).toBeTruthy();
    const xdr = bands.querySelector('[data-band-node="defender-xdr"]');
    expect(xdr?.textContent).toContain("Signal source");
    expect(xdr?.textContent).not.toContain("Bronze item");
  });
});
