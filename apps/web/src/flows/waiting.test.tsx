import { screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { serveMe } from "../findings/test/helpers";
import { renderApp } from "../shell/test/render";
import type { Flow, FlowVersion } from "./api";
import { promoteBlockers, versionsWaitingForPromotion } from "./permissions";
import {
  CMDB_FLOW,
  defenderFlow,
  FLOW_ID,
  FULL_REPORT,
  PARTIAL_REPORT,
  ROUTE_FLOW,
  serveFlows,
  version,
} from "./test/fixtures";

const main = () => screen.getByRole("main");
const flows = (list: unknown[]) => list as Flow[];

/** NB-070: the old flows list redirects to Platform › Capabilities, which lists them. */
const OLD_FLOWS_LIST = "/admin/flows";

/** The old version URL redirects to the notebook that continues the flow. */
const CONTINUING_NOTEBOOK = `/admin/capabilities/detection/notebooks/silver-${FLOW_ID}`;

describe("versionsWaitingForPromotion", () => {
  it("lists the TEST version for another admin", () => {
    expect(versionsWaitingForPromotion(flows([defenderFlow(), CMDB_FLOW]), "admin2")).toEqual([
      {
        flowId: FLOW_ID,
        flowName: "Defender XDR: normalise alerts",
        version: 2,
        commitSha: version(2).commitSha,
        author: "admin1",
        deployedBy: "admin1",
        deployedAt: "2026-10-27T07:10:00Z",
      },
    ]);
  });

  it("leaves out the caller's own commit and own deployment", () => {
    expect(versionsWaitingForPromotion(flows([defenderFlow()]), "admin1")).toEqual([]);
    const deployedByAdmin2 = defenderFlow({
      versions: [version(1), version(2, { author: "admin3", deployedBy: "admin2" }), version(3)],
    });
    expect(versionsWaitingForPromotion(flows([deployedByAdmin2]), "admin2")).toEqual([]);
    expect(versionsWaitingForPromotion(flows([deployedByAdmin2]), "admin1")).toHaveLength(1);
    expect(versionsWaitingForPromotion(flows([defenderFlow()]), undefined)).toEqual([]);
  });

  it("needs a passing report at 100% and a version in TEST", () => {
    const partial = defenderFlow({
      versions: [version(1), version(2, { testReport: PARTIAL_REPORT }), version(3)],
    });
    expect(versionsWaitingForPromotion(flows([partial]), "admin2")).toEqual([]);
    const noTest = defenderFlow({
      testVersion: null,
      versions: [version(1), version(3)],
    });
    expect(versionsWaitingForPromotion(flows([noTest, ROUTE_FLOW]), "admin2")).toEqual([]);
  });
});

describe("the deployer cannot promote", () => {
  const report = FULL_REPORT as FlowVersion["testReport"] & object;

  it("blocks the admin who deployed the version to TEST", () => {
    const v2 = version(2, { author: "admin3", deployedBy: "admin2" }) as unknown as FlowVersion;
    expect(promoteBlockers(v2, report, "admin2", "match").map((b) => b.key)).toEqual([
      "flows.blocker.ownDeployment",
    ]);
    expect(promoteBlockers(v2, report, "admin1", "match")).toEqual([]);
  });
});

describe("waiting for your promotion", { timeout: 20_000 }, () => {
  it("links from the capabilities list straight to the focused promote button", async () => {
    serveMe(["platform_admin"], [], "admin2");
    serveFlows();
    const { user, router } = await renderApp(OLD_FLOWS_LIST, { entityDrawer: false });
    const section = await within(main()).findByRole("region", {
      name: "1 version waiting for your promotion",
    });
    expect(section.textContent).toMatch(/Written by admin1, deployed to TEST by admin1/);
    await user.click(
      within(section).getByRole("link", {
        name: "Review and promote Defender XDR: normalise alerts v2",
      }),
    );
    await waitFor(() => expect(router.state.location.pathname).toBe(CONTINUING_NOTEBOOK));
    const promote = await within(main()).findByRole("button", { name: "Promote to PROD" });
    await waitFor(() => expect(document.activeElement).toBe(promote));
    await user.click(promote);
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByRole("button", { name: "Promote to PROD" })).toHaveProperty(
      "disabled",
      true,
    );
  });

  it("shows nothing to the author, and nothing to a SOC lead", async () => {
    serveMe(["platform_admin"], [], "admin1");
    serveFlows();
    await renderApp(OLD_FLOWS_LIST, { entityDrawer: false });
    await within(main()).findByRole("heading", { level: 1, name: "Capabilities" });
    expect(within(main()).queryByRole("region", { name: /waiting for your promotion/ })).toBeNull();
  });

  it("is not shown to a SOC lead (read only)", async () => {
    serveMe(["soc_lead"], [], "pfrei");
    serveFlows();
    await renderApp(OLD_FLOWS_LIST, { entityDrawer: false });
    await within(main()).findByRole("heading", { level: 1, name: "Capabilities" });
    expect(within(main()).queryByRole("region", { name: /waiting for your promotion/ })).toBeNull();
  });

  it("does not focus a blocked promote button (the author)", async () => {
    serveMe(["platform_admin"], [], "admin1");
    serveFlows();
    await renderApp(`/admin/flows/${FLOW_ID}/versions/2#promote`, { entityDrawer: false });
    const promote = await within(main()).findByRole("button", { name: "Promote to PROD" });
    await within(main()).findByText(/Markdown cell 0/);
    expect(promote).toHaveProperty("disabled", true);
    expect(document.activeElement).not.toBe(promote);
  });
});
