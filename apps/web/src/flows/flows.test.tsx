import { screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { capture, serveMe } from "../findings/test/helpers";
import { renderApp } from "../shell/test/render";
import { requestedUrls } from "../shell/test/server";
import { defenderFlow, FLOW_ID, flowsRequests, serveFlows, SHA, version } from "./test/fixtures";

const main = () => screen.getByRole("main");

/** NB-070: the old flows list redirects to Platform › Capabilities, where a flow is a notebook. */
const OLD_FLOWS_LIST = "/admin/flows";

async function open(path: string, roles: string[], id = "admin2") {
  serveMe(roles, [], id);
  serveFlows();
  const rendered = await renderApp(path, { entityDrawer: false });
  return rendered;
}

describe("access", { timeout: 20_000 }, () => {
  it.each([["analyst_l1"], ["analyst_l2"], ["incident_responder"], ["approver"], ["employee"]])(
    "%s sees no flows and none are requested",
    async (role) => {
      const since = requestedUrls.length;
      await open(OLD_FLOWS_LIST, [role]);
      expect((await within(main()).findByRole("alert")).textContent).toMatch(
        /Platform admins, SOC leads and internal audit/,
      );
      expect(within(main()).queryByRole("table")).toBeNull();
      expect(flowsRequests(since)).toEqual([]);
    },
  );

  it.each([
    `/admin/flows/${FLOW_ID}`,
    `/admin/flows/${FLOW_ID}/versions/2`,
    `/admin/flows/${FLOW_ID}/diff?from=1&to=2`,
  ])("an analyst gets no access on %s either", async (path) => {
    const since = requestedUrls.length;
    await open(path, ["analyst_l2"]);
    expect((await within(main()).findByRole("alert")).textContent).toMatch(/no access/);
    expect(flowsRequests(since)).toEqual([]);
  });

  it("the auditor reads the capabilities instead, and no flow is requested", async () => {
    const since = requestedUrls.length;
    await open(OLD_FLOWS_LIST, ["auditor"], "auditor1");
    await within(main()).findByRole("heading", { level: 1, name: "Capabilities" });
    expect(within(main()).getByText(/^Read only/)).toBeTruthy();
    expect(flowsRequests(since)).toEqual([]);
  });

  it("soc_lead reads flows without any control to change them", async () => {
    await open(OLD_FLOWS_LIST, ["soc_lead"], "lmueller");
    await within(main()).findByRole("heading", { level: 1, name: "Capabilities" });
    expect(within(main()).getByText(/^Read only/)).toBeTruthy();
    expect(within(main()).queryByRole("button", { name: "Sync from repository" })).toBeNull();
  });

  it("soc_lead sees a flow read-only", async () => {
    await open(`/admin/flows/${FLOW_ID}`, ["soc_lead"], "lmueller");
    await within(main()).findByRole("heading", { level: 1, name: /Defender XDR/ });
    expect(within(main()).queryByRole("button", { name: /Enable flow|Disable flow/ })).toBeNull();
  });

  it("soc_lead sees a version read-only", async () => {
    await open(`/admin/flows/${FLOW_ID}/versions/2`, ["soc_lead"], "lmueller");
    await within(main()).findByRole("heading", { level: 1, name: /version 2/ });
    expect(within(main()).queryByRole("button", { name: "Promote to PROD" })).toBeNull();
    expect(within(main()).queryByRole("button", { name: "Deploy to TEST" })).toBeNull();
  });
});

describe("sync from repository (on Platform › Capabilities)", { timeout: 20_000 }, () => {
  it("syncs the flow repository", async () => {
    const sync = capture("post", "/flows/sync", 200, {
      syncedAt: "2026-10-30T05:00:00Z",
      headCommitSha: SHA.v3,
      registered: [{ flowId: FLOW_ID, version: 3, commitSha: SHA.v3 }],
    });
    const { user } = await open(OLD_FLOWS_LIST, ["platform_admin"]);
    await user.click(await within(main()).findByRole("button", { name: "Sync from repository" }));
    expect(await within(main()).findByText(/1 new flow version registered/)).toBeTruthy();
    expect(sync.count()).toBe(1);
  });

  it("explains a repository outage", async () => {
    capture("post", "/flows/sync", 503, { code: "repository_unavailable", message: "secret path" });
    const { user } = await open(OLD_FLOWS_LIST, ["platform_admin"]);
    await user.click(await within(main()).findByRole("button", { name: "Sync from repository" }));
    const alert = await within(main()).findByRole("alert");
    expect(alert.textContent).toBe("The repository cannot be read right now.");
  });
});

describe("flow page", { timeout: 20_000 }, () => {
  it("shows TEST and PROD side by side and every version", async () => {
    await open(`/admin/flows/${FLOW_ID}`, ["platform_admin"]);
    const sides = await within(main()).findByRole("region", { name: "TEST and PROD" });
    const test = within(sides).getByRole("region", { name: "TEST" });
    const prod = within(sides).getByRole("region", { name: "PROD" });
    expect(within(test).getByRole("link", { name: "v2" })).toBeTruthy();
    expect(within(test).getByText("admin1")).toBeTruthy();
    expect(within(prod).getByRole("link", { name: "v1" })).toBeTruthy();
    expect(within(prod).getByText("by admin2")).toBeTruthy();
    expect(within(sides).getByRole("link", { name: "Compare PROD with TEST" })).toBeTruthy();

    const versions = within(main()).getByRole("table", { name: /Every commit/ });
    const rows = within(versions).getAllByRole("row").slice(1);
    expect(rows.map((row) => within(row).getAllByRole("rowheader")[0]?.textContent)).toEqual([
      "v3",
      "v2",
      "v1",
    ]);
    expect(rows[0]?.textContent).toMatch(/Draft.*87\.5%/);
  });

  it("disables a flow only with a reason", async () => {
    const disable = capture(
      "post",
      `/flows/${FLOW_ID}/disable`,
      200,
      defenderFlow({ enabled: false }),
    );
    const { user } = await open(`/admin/flows/${FLOW_ID}`, ["platform_admin"]);
    await user.click(await within(main()).findByRole("button", { name: "Disable flow" }));
    const dialog = screen.getByRole("dialog", { name: /Disable Defender XDR/ });
    const submit = within(dialog).getByRole("button", { name: "Disable flow" });
    expect((submit as HTMLButtonElement).disabled).toBe(true);
    await user.type(
      within(dialog).getByLabelText("Reason (required)"),
      "Noisy after schema change",
    );
    await user.click(submit);
    expect(await screen.findByText("Flow disabled.")).toBeTruthy();
    expect(disable.bodies).toEqual([{ reason: "Noisy after schema change" }]);
  });

  it("enables a disabled flow", async () => {
    serveMe(["platform_admin"], [], "admin2");
    serveFlows({ flow: defenderFlow({ enabled: false }) });
    const enable = capture("post", `/flows/${FLOW_ID}/enable`, 200, defenderFlow());
    const { user } = await renderApp(`/admin/flows/${FLOW_ID}`, { entityDrawer: false });
    await user.click(await within(main()).findByRole("button", { name: "Enable flow" }));
    const dialog = screen.getByRole("dialog");
    await user.type(within(dialog).getByRole("textbox"), "Fixed in v2");
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(enable.count()).toBe(0);
    await user.click(within(main()).getByRole("button", { name: "Enable flow" }));
    await user.type(within(screen.getByRole("dialog")).getByRole("textbox"), "Fixed in v2");
    await user.click(
      within(screen.getByRole("dialog")).getByRole("button", { name: "Enable flow" }),
    );
    expect(await screen.findByText("Flow enabled.")).toBeTruthy();
    expect(enable.bodies).toEqual([{ reason: "Fixed in v2" }]);
  });

  it("lists runs per environment with counts only", async () => {
    const { user } = await open(`/admin/flows/${FLOW_ID}`, ["platform_admin"]);
    const runs = await within(main()).findByRole("table", { name: /Recent flow runs/ });
    expect(within(runs).getAllByRole("row")).toHaveLength(3);
    await user.selectOptions(within(main()).getByLabelText("Environment"), "PROD");
    await within(main()).findByText("3 x schema: device id missing");
    const filtered = within(main()).getByRole("table", { name: /Recent flow runs/ });
    expect(within(filtered).getAllByRole("row")).toHaveLength(2);
  });

  it("validates API responses with the contract schema", async () => {
    serveMe(["platform_admin"], [], "admin2");
    serveFlows({ flow: defenderFlow({ versions: [version(1, { commitSha: "not-a-sha" })] }) });
    await renderApp(`/admin/flows/${FLOW_ID}`, { entityDrawer: false });
    expect((await within(main()).findByRole("alert")).textContent).toBe(
      "The server sent an answer KNOTS could not read.",
    );
  });
});
