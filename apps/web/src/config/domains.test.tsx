import { screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { capture, serveMe } from "../findings/test/helpers";
import { renderApp } from "../shell/test/render";
import { apiUrl, requestedUrls, server } from "../shell/test/server";
import { activation, asOf, domain, serveConfig, version } from "./test/fixtures";

/**
 * Admin → Access configuration, the domains page (CF-030): PROD and TEST, statuses,
 * "loaded by n of n processes", every version, sync for platform admins, the rollback a
 * degraded PROD version offers, the break-glass banner, and deny by default.
 */
const main = () => screen.getByRole("main");

async function open(roles: string[], id = "admin2", groups: string[] = []) {
  serveMe(roles, groups, id);
  const rendered = await renderApp("/admin/access-config", { entityDrawer: false });
  await within(main()).findByRole("heading", { level: 1, name: "Access configuration" });
  return rendered;
}

describe("access configuration: domains", { timeout: 20_000 }, () => {
  it("shows PROD, TEST, the processes and every version", async () => {
    serveConfig();
    await open(["platform_admin"]);
    const region = await within(main()).findByRole("region", { name: "Access rules (RBAC)" });
    expect(within(region).getByText("Loaded by 2 of 2 processes")).toBeTruthy();
    const loads = within(region).getByRole("table", { name: "What each process has loaded" });
    expect(within(loads).getByText("api:knots-api-1:7")).toBeTruthy();
    expect(within(loads).getByText("worker:knots-worker-1:3")).toBeTruthy();
    const versions = await within(region).findByRole("table", { name: "Versions, newest first" });
    const rows = within(versions).getAllByRole("row").slice(1);
    expect(rows).toHaveLength(3);
    expect(within(rows[0] as HTMLElement).getByText("Validated")).toBeTruthy();
    expect(within(rows[1] as HTMLElement).getByText("In TEST")).toBeTruthy();
    expect(within(rows[1] as HTMLElement).getByText("Wider")).toBeTruthy();
    expect(within(rows[2] as HTMLElement).getByText("In PROD")).toBeTruthy();
    expect(within(rows[2] as HTMLElement).getByText("Shipped baseline")).toBeTruthy();
    for (const link of within(region).getAllByRole("link", { name: "v2" })) {
      expect(link.getAttribute("href")).toBe("/admin/access-config/rbac/versions/2");
    }
  });

  it("warns when a process has not loaded PROD", async () => {
    serveConfig({ domains: [domain({ processes: 3, loadedBy: 2 })] });
    await open(["soc_lead"], "pfrei");
    expect(await within(main()).findByText("Loaded by 2 of 3 processes")).toBeTruthy();
  });

  it("lets a platform admin sync, and nobody else", async () => {
    serveConfig();
    const sync = capture("post", "/config/rbac/sync", 200, {
      domain: "rbac",
      syncedAt: "2026-11-03T10:00:00Z",
      headCommitSha: "0ade7c2cf97f75d009975f4d720d1fa6c19f4897",
      registered: [
        {
          domain: "rbac",
          version: 3,
          commitSha: "0ade7c2cf97f75d009975f4d720d1fa6c19f4897",
          status: "validated",
        },
      ],
    });
    const { user } = await open(["platform_admin"]);
    await user.click(
      await within(main()).findByRole("button", { name: "Sync from the repository" }),
    );
    expect(await within(main()).findByText("1 new version registered.")).toBeTruthy();
    expect(sync.count()).toBe(1);
  });

  it("lists the SLA policies as a domain of their own, without the matrix editor", async () => {
    const sla = domain({
      domain: "sla",
      prod: { domain: "sla", version: 1, status: "in_prod" },
      test: null,
      loads: [],
      processes: 0,
      loadedBy: 0,
    });
    serveConfig({ domains: [domain(), sla] });
    await open(["platform_admin"]);
    const region = await within(main()).findByRole("region", { name: "SLA policies" });
    expect(within(region).getByText(/A shorter target needs no owner approval/)).toBeTruthy();
    expect(within(region).getByRole("button", { name: "Sync from the repository" })).toBeTruthy();
    expect(within(region).queryByRole("link", { name: "Edit in the matrix editor" })).toBeNull();
    const rbac = within(main()).getByRole("region", { name: "Access rules (RBAC)" });
    expect(within(rbac).queryAllByRole("link").length).toBeGreaterThan(0);
  });

  it("is read only for a SOC lead", async () => {
    serveConfig();
    await open(["soc_lead"], "pfrei");
    await within(main()).findByRole("region", { name: "Access rules (RBAC)" });
    expect(within(main()).queryByRole("button", { name: "Sync from the repository" })).toBeNull();
  });

  it("offers the rollback of a degraded PROD version to platform admins", async () => {
    serveConfig({
      domains: [
        domain({
          prod: { domain: "rbac", version: 2, status: "degraded" },
          test: null,
          rollbackVersion: 1,
        }),
      ],
    });
    const rollback = capture("post", "/config/rbac/rollback", 200, domain());
    const { user } = await open(["platform_admin"], "admin1");
    expect(
      await within(main()).findByText("PROD v2 is degraded. A rollback to v1 is possible."),
    ).toBeTruthy();
    await user.click(within(main()).getByRole("button", { name: "Roll back" }));
    const dialog = screen.getByRole("dialog", { name: "Roll back from v2 to v1" });
    const submit = within(dialog).getByRole("button", { name: "Roll back" }) as HTMLButtonElement;
    expect(submit.disabled).toBe(true);
    await user.click(within(dialog).getByRole("checkbox", { name: /I confirm the rollback/ }));
    await user.type(
      within(dialog).getByRole("textbox", { name: "Reason" }),
      "SOC L1 lost their queue.",
    );
    expect(submit.disabled).toBe(false);
    await user.click(submit);
    await waitFor(() => expect(rollback.count()).toBe(1));
    expect(rollback.bodies[0]).toEqual({
      fromVersion: 2,
      toVersion: 1,
      reason: "SOC L1 lost their queue.",
    });
  });

  it("shows the reason when the rollback is refused", async () => {
    serveConfig({
      domains: [
        domain({ prod: { domain: "rbac", version: 2, status: "degraded" }, rollbackVersion: 1 }),
      ],
    });
    capture("post", "/config/rbac/rollback", 409, {
      code: "conflict",
      message: "Rollback refused",
      details: { reason: "restore_blocked" },
    });
    const { user } = await open(["platform_admin"], "admin1");
    await user.click(await within(main()).findByRole("button", { name: "Roll back" }));
    const dialog = screen.getByRole("dialog");
    await user.click(within(dialog).getByRole("checkbox"));
    await user.type(within(dialog).getByRole("textbox"), "Back to v1.");
    await user.click(within(dialog).getByRole("button", { name: "Roll back" }));
    expect(await within(dialog).findByText(/may not come back in one click/)).toBeTruthy();
  });

  it("shows the break-glass banner to platform admins and auditors", async () => {
    serveConfig({
      asOf: asOf({
        activation: activation({
          version: 1,
          fromVersion: 2,
          kind: "break_glass",
          activatedBy: "knots-break-glass",
          activatedAt: "2026-11-03T03:00:00Z",
        }),
      }),
    });
    await open(["auditor"], "auditor1");
    const banner = await within(main()).findByText("Break-glass activation of rbac");
    expect(banner.closest("[role=alert]")?.textContent).toMatch(
      /Version 1 replaced version 2 outside the life cycle/,
    );
  });

  it("never reads the point in time for a SOC lead (no banner)", async () => {
    serveConfig({
      asOf: asOf({ activation: activation({ kind: "break_glass", fromVersion: 2 }) }),
    });
    const before = requestedUrls.length;
    await open(["soc_lead"], "pfrei");
    await within(main()).findByRole("region", { name: "Access rules (RBAC)" });
    expect(requestedUrls.slice(before).some((url) => url.includes("/as-of"))).toBe(false);
    expect(within(main()).queryByText(/Break-glass/)).toBeNull();
  });

  it("denies other roles without asking the API", async () => {
    serveConfig();
    const before = requestedUrls.length;
    await open(["analyst_l2"], "rkeller", ["soc-l2"]);
    expect(await within(main()).findByText(/Your role has no access to it/)).toBeTruthy();
    expect(requestedUrls.slice(before).some((url) => url.includes("/config/"))).toBe(false);
  });

  it("explains a 403 to an approver outside the owner team", async () => {
    serveConfig();
    server.use(
      http.get(apiUrl("/config/domains"), () =>
        HttpResponse.json(
          { code: "forbidden", message: "x", details: { reason: "no_rule" } },
          { status: 403 },
        ),
      ),
    );
    await open(["approver"], "msteiner", ["network-security"]);
    expect(await within(main()).findByText(/You are not a member of it/)).toBeTruthy();
  });

  it("rejects a response that fails the contract", async () => {
    serveConfig({ domains: [{ ...domain(), loadedBy: "two" }] });
    await open(["platform_admin"]);
    expect(await within(main()).findByText(/did not match the contract/)).toBeTruthy();
  });

  it("lists a version without a change flag as none", async () => {
    serveConfig({ versions: [version(1)] });
    await open(["platform_admin"]);
    const versions = await within(main()).findByRole("table", { name: "Versions, newest first" });
    expect(within(versions).getAllByRole("row")).toHaveLength(2);
  });
});
