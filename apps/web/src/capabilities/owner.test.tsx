import { screen, within } from "@testing-library/react";
import { http } from "msw";
import { describe, expect, it } from "vitest";

import { apiUrl, server } from "../shell/test/server";
import { capabilityPage, json, openAs } from "./test/fixtures";

/**
 * The owner team on a capability page (FT-011, ADR 0024 O8) against MSW: the shipped
 * release, a baseline, a promoted change of owner, a pending owner, a missing and an
 * unknown owner in force, and a pending owner outside O2. Team names are the API's
 * (the directory), never this file's.
 */
const main = () => screen.getByRole("main");

const CISO = { groupId: "ciso-office", known: true };
const SOC_L2 = { groupId: "soc-l2", name: "SOC L2", known: true };
const SHIPPED = { team: CISO };
const BASELINE = {
  team: CISO,
  kind: "baseline",
  notebookId: "detection/bronze-defender-endpoint-requests",
  version: 1,
  activatedAt: "2026-10-29T10:00:00Z",
  activatedBy: "knots",
};
const PROMOTED = {
  team: SOC_L2,
  kind: "promote",
  notebookId: "detection/act-defender-endpoint-endpoint-isolate",
  version: 3,
  commitSha: "4f2a9c1e8b7d6a5f4e3d2c1b0a9f8e7d6c5b4a39",
  activatedAt: "2026-11-06T14:32:00Z",
  activatedBy: "admin2",
  approverIds: ["sbrunner"],
};
const HEAD = "9e1d7b0c2a4f6e8d0c2b4a6f8e0d2c4b6a8f0e2d";

async function ownerWindow(owner: Record<string, unknown>) {
  await openAs("/admin/capabilities/detection", ["soc_lead"], "pfrei", () =>
    server.use(http.get(apiUrl("/capabilities/detection"), () => json(capabilityPage({ owner })))),
  );
  return within(main()).findByRole("region", { name: "Owner team" });
}

describe("the owner team of a capability", { timeout: 20_000 }, () => {
  it("shows the shipped release's owner while nothing is activated", async () => {
    const owner = await ownerWindow({ inForce: SHIPPED, history: [SHIPPED] });
    expect(owner.textContent).toContain("In force: ciso-office (the configured owner group)");
    expect(owner.textContent).toContain("From the shipped release");
    expect(within(owner).queryByRole("status", { name: "Pending owner change" })).toBeNull();
    expect(owner.textContent).not.toContain("refused");
  });

  it("shows the baseline that put the owner in force, with its notebook", async () => {
    const owner = await ownerWindow({ inForce: BASELINE, history: [BASELINE] });
    expect(owner.textContent).toContain("Since the release baseline v1, Oct 29 10:00 UTC:");
    const link = within(owner).getAllByRole("link", {
      name: "bronze-defender-endpoint-requests.ipynb",
    })[0];
    expect(link?.getAttribute("href")).toBe(
      "/admin/capabilities/detection/notebooks/bronze-defender-endpoint-requests",
    );
  });

  it("shows a promoted change of owner with version, date, promoter, approver and the history", async () => {
    const owner = await ownerWindow({ inForce: PROMOTED, history: [PROMOTED, BASELINE] });
    const current = owner.textContent ?? "";
    expect(current).toContain("In force: SOC L2 (soc-l2)");
    expect(current).toContain("Since v3 was promoted by admin2, Nov 6 14:32 UTC:");
    expect(current).toContain("4f2a9c1");
    expect(current).toContain("owner approval by sbrunner");
    const history = within(owner).getByRole("table", {
      name: "Changes of the owner team in force",
    });
    const rows = within(history).getAllByRole("row").slice(1);
    expect(rows.map((row) => row.textContent)).toEqual([
      expect.stringContaining("SOC L2"),
      expect.stringContaining("ciso-office"),
    ]);
  });

  it("says a declared owner is pending, who approves it and when it moves", async () => {
    const owner = await ownerWindow({
      inForce: BASELINE,
      pending: { team: SOC_L2, commitSha: HEAD },
      history: [BASELINE],
    });
    const pending = within(owner).getByRole("status", { name: "Pending owner change" });
    expect(pending.textContent).toContain("Declared, not in force: SOC L2 (soc-l2) · 9e1d7b0");
    expect(pending.textContent).toContain(
      "Ownership moves to SOC L2 when the next request notebook of Detection is promoted from a commit that declares it; ciso-office (the owner in force) approves, a second platform admin promotes.",
    );
    expect(pending.textContent).not.toContain("refused");
    expect(owner.textContent).toContain("In force: ciso-office");
  });

  it("warns when the owner in force cannot be read", async () => {
    const missing = { ...PROMOTED, team: null };
    const owner = await ownerWindow({
      inForce: missing,
      pending: { team: SOC_L2, commitSha: HEAD },
      history: [missing, BASELINE],
    });
    expect(owner.textContent).toContain(
      "The owner team in force cannot be read: owner-approved changes are refused until it can.",
    );
    expect(owner.textContent).toContain(
      "It cannot be approved while the owner team in force cannot be read.",
    );
    expect(owner.textContent).toContain("unreadable");
    expect(owner.textContent).not.toContain("owner_team_missing");
  });

  it("warns when the owner in force is not an owner team of the capability", async () => {
    const unknown = {
      ...PROMOTED,
      team: { groupId: "insider-risk", name: "Insider Risk", known: false },
    };
    const owner = await ownerWindow({ inForce: unknown, history: [unknown, BASELINE] });
    expect(owner.textContent).toContain("In force: Insider Risk (insider-risk)");
    expect(owner.textContent).toContain(
      "Not an owner team of this capability (no assignment group of it, not the configured owner group): owner-approved changes are refused.",
    );
    expect(owner.textContent).not.toContain("owner_team_unknown");
  });

  it("warns that a pending owner outside the capability's teams will be refused", async () => {
    const owner = await ownerWindow({
      inForce: BASELINE,
      pending: { team: { groupId: "former-team", known: false }, commitSha: HEAD },
      history: [BASELINE],
    });
    const pending = within(owner).getByRole("status", { name: "Pending owner change" });
    expect(pending.textContent).toContain("former-team");
    expect(pending.textContent).not.toContain("(the configured owner group)");
    expect(pending.textContent).toContain(
      "The declared team is not an owner team of this capability: its promotion will be refused.",
    );
  });

  it("says when older changes are not shown", async () => {
    const owner = await ownerWindow({
      inForce: PROMOTED,
      history: [PROMOTED],
      historyTruncated: true,
    });
    expect(owner.textContent).toContain("Older activations are not shown.");
  });

  it("is shown to every reader of the page, from the contract's demo fixture", async () => {
    for (const [roles, id] of [
      [["platform_admin"], "admin2"],
      [["auditor"], "auditor1"],
    ] as const) {
      const { unmount } = await openAs("/admin/capabilities/detection", [...roles], id);
      const owner = await within(main()).findByRole("region", { name: "Owner team" });
      expect(owner.textContent).toContain("Declared, not in force: SOC L2 (soc-l2)");
      unmount();
    }
  });
});
