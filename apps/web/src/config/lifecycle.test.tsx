import { screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { capture, serveMe } from "../findings/test/helpers";
import { renderApp } from "../shell/test/render";
import {
  COMPILED,
  detail,
  gate,
  impact,
  IMPACT_SHA,
  JUSTIFICATION,
  serveConfig,
  SHA,
  SHADOW_ID,
  version,
  type ServeOptions,
} from "./test/fixtures";

/**
 * The version page and its life cycle against MSW (CF-030, ADR 0017, NFR-05): the gate
 * refuses the author with the reason shown and nothing is sent; the owner approves with
 * the hashes they saw; another platform admin promotes with the confirmations,
 * `restorePrevious` and a justification checked client side; deploy needs a justification;
 * a SOC lead marks PROD degraded; a refused promotion shows the server's gate.
 */
const main = () => screen.getByRole("main");

/** The page header shows at once (RD-025); the version's windows once it has loaded. */
async function openVersion(
  n: number,
  roles: string[],
  id: string,
  options: ServeOptions = {},
  groups: string[] = [],
) {
  serveMe(roles, groups, id);
  serveConfig(options);
  const rendered = await renderApp(`/admin/access-config/rbac/versions/${String(n)}`, {
    entityDrawer: false,
  });
  await within(main()).findByRole("heading", {
    level: 1,
    name: `Access rules (RBAC), version ${String(n)}`,
  });
  await within(main()).findByRole("region", { name: "Life cycle" });
  return rendered;
}

function button(name: string): HTMLButtonElement {
  return within(main()).getByRole("button", { name }) as HTMLButtonElement;
}

function explanation(element: HTMLElement): string {
  const id = element.getAttribute("aria-describedby");
  return id === null ? "" : (document.getElementById(id)?.textContent ?? "");
}

const LONG_REASON = "Reviewed with the CISO office; bank change CHG-48290 approved.";

describe("version life cycle", { timeout: 20_000 }, () => {
  it("shows the facts, the justification as text, checks, suites and the shadow chart", async () => {
    await openVersion(2, ["auditor"], "auditor1");
    const factsWindowNotTheGateCheck = within(main()).getByRole("region", {
      name: "Version and hashes",
    });
    expect(within(factsWindowNotTheGateCheck).getByText(JUSTIFICATION)).toBeTruthy();
    expect(within(main()).getByText(COMPILED.v2)).toBeTruthy();
    expect(within(main()).getByText("Guardrail suite (code)")).toBeTruthy();
    const runs = await within(main()).findByRole("table", {
      name: "Runs of both suites, newest first",
    });
    expect(within(runs).getByText("78 of 78 passed, 0 failed")).toBeTruthy();
    expect(
      await within(main()).findByRole("img", {
        name: "1,826 decisions: 1,814 the same, 12 newly allowed, 0 newly denied",
      }),
    ).toBeTruthy();
    const breakdown = within(main()).getByRole("table", { name: "Where the decisions differ" });
    expect(within(breakdown).getByText("need_to_know → allowed")).toBeTruthy();
    expect(within(main()).getByText(/Read only/)).toBeTruthy();
    expect(within(main()).queryByRole("button", { name: "Promote to PROD" })).toBeNull();
    expect(within(main()).queryByRole("button", { name: "Mark degraded" })).toBeNull();
  });

  it("refuses admin1 for its own version with the reason shown in the checklist too, and sends nothing", async () => {
    const promote = capture("post", "/config/rbac/versions/2/promote-prod", 200, version(2));
    const { user } = await openVersion(2, ["platform_admin"], "admin1", {
      gate: gate({ four_eyes: "own_commit", owner_approval: "owner_approval_missing" }),
    });
    await within(main()).findByText("The gate refuses the promotion for you.");
    const promoteButton = button("Promote to PROD");
    await waitFor(() =>
      expect(explanation(promoteButton)).toContain(
        "You wrote this version. Another platform admin promotes it.",
      ),
    );
    expect(promoteButton.disabled).toBe(true);
    const fourEyes = within(main()).getByText("Another platform admin (four-eyes)").closest("li");
    expect(fourEyes?.getAttribute("data-outcome")).toBe("failed");
    expect(fourEyes?.textContent).toContain("You wrote this version.");
    await user.click(promoteButton);
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(promote.count()).toBe(0);
  });

  it("blocks admin2 until the owner approved a wider change", async () => {
    await openVersion(2, ["platform_admin"], "admin2", {
      gate: gate({ owner_approval: "owner_approval_missing" }),
    });
    await within(main()).findByText("The gate refuses the promotion for you.");
    expect(explanation(button("Promote to PROD"))).toContain(
      "an approver of the owner team must approve first",
    );
  });

  it("sbrunner approves as owner with the compiled and impact hashes", async () => {
    const approve = capture("post", "/config/rbac/versions/2/approve-owner", 200, {
      id: "7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e47",
      subjectType: "config_version",
      subjectId: "7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e42",
      step: 1,
      requestedBy: "admin1",
      approverGroupId: "ciso-office",
      approverId: "sbrunner",
      decision: "approve",
      note: "CISO office approves.",
      decidedAt: "2026-11-03T09:30:00Z",
    });
    const { user } = await openVersion(
      2,
      ["approver"],
      "sbrunner",
      { gate: gate({ owner_approval: "owner_approval_missing", four_eyes: "promoter_not_admin" }) },
      ["ciso-office"],
    );
    const approveButton = await within(main()).findByRole("button", { name: "Approve as owner" });
    await waitFor(() => expect((approveButton as HTMLButtonElement).disabled).toBe(false));
    expect(within(main()).queryByRole("button", { name: "Promote to PROD" })).toBeNull();
    await user.click(approveButton);
    const dialog = screen.getByRole("dialog", { name: "Owner approval of version 2" });
    expect(within(dialog).getByText("1 person gains: pfrei")).toBeTruthy();
    expect(within(dialog).getByText(IMPACT_SHA)).toBeTruthy();
    const submit = within(dialog).getByRole("button", {
      name: "Approve as owner",
    }) as HTMLButtonElement;
    expect(submit.disabled).toBe(true);
    await user.click(within(dialog).getByRole("checkbox"));
    await user.type(within(dialog).getByRole("textbox", { name: "Note" }), "CISO office approves.");
    await user.click(submit);
    await waitFor(() => expect(approve.count()).toBe(1));
    expect(approve.bodies[0]).toEqual({
      compiledSha256: COMPILED.v2,
      impactSha256: IMPACT_SHA,
      note: "CISO office approves.",
    });
  });

  it("a changed impact report refuses the approval and asks for a new review", async () => {
    const NEW_IMPACT = "6".repeat(64);
    let reads = 0;
    capture("post", "/config/rbac/versions/2/approve-owner", 409, {
      code: "conflict",
      message: "x",
      details: { reason: "impact_not_reviewed" },
    });
    const { user } = await openVersion(
      2,
      ["approver"],
      "sbrunner",
      {
        impact: () => {
          reads += 1;
          return impact(reads > 1 ? { reportSha256: NEW_IMPACT } : {});
        },
      },
      ["ciso-office"],
    );
    const approveButton = await within(main()).findByRole("button", { name: "Approve as owner" });
    await waitFor(() => expect((approveButton as HTMLButtonElement).disabled).toBe(false));
    await user.click(approveButton);
    const dialog = screen.getByRole("dialog", { name: "Owner approval of version 2" });
    await user.click(within(dialog).getByRole("checkbox"));
    await user.type(within(dialog).getByRole("textbox", { name: "Note" }), "Approved.");
    await user.click(within(dialog).getByRole("button", { name: "Approve as owner" }));
    expect(
      await within(dialog).findByText(
        "The impact report changed since you saw it. Review the latest one.",
      ),
    ).toBeTruthy();
    expect(await within(dialog).findByText(NEW_IMPACT)).toBeTruthy();
    expect((within(dialog).getByRole("checkbox") as HTMLInputElement).checked).toBe(false);
  });

  it("offers the owner approval of a narrowing whose access cases changed", async () => {
    const narrowing = { wider: false, narrower: true };
    await openVersion(
      2,
      ["approver"],
      "sbrunner",
      {
        detail: detail(2, narrowing),
        impact: impact({
          ...narrowing,
          people: [],
          totals: { peopleGaining: 0, peopleLosing: 0, largestReadChange: 0 },
        }),
        gate: gate({ owner_approval: "owner_approval_missing", four_eyes: "promoter_not_admin" }),
      },
      ["ciso-office"],
    );
    const approveButton = await within(main()).findByRole("button", { name: "Approve as owner" });
    await waitFor(() => expect((approveButton as HTMLButtonElement).disabled).toBe(false));
  });

  it("no owner approval is offered when the gate waives it", async () => {
    const narrowing = { wider: false, narrower: true };
    await openVersion(
      2,
      ["approver"],
      "sbrunner",
      {
        detail: detail(2, narrowing),
        impact: impact({
          ...narrowing,
          people: [],
          totals: { peopleGaining: 0, peopleLosing: 0, largestReadChange: 0 },
        }),
        gate: gate({ four_eyes: "promoter_not_admin" }),
      },
      ["ciso-office"],
    );
    const approveButton = await within(main()).findByRole("button", { name: "Approve as owner" });
    await waitFor(() =>
      expect(explanation(approveButton)).toContain("no owner approval is needed"),
    );
    expect((approveButton as HTMLButtonElement).disabled).toBe(true);
  });

  it("the owner who wrote the version is told so", async () => {
    await openVersion(2, ["approver", "platform_admin"], "admin1", {}, ["ciso-office"]);
    const approveButton = await within(main()).findByRole("button", { name: "Approve as owner" });
    expect((approveButton as HTMLButtonElement).disabled).toBe(true);
    expect(explanation(approveButton)).toContain("cannot approve it as owner");
  });

  it("admin2 promotes after the owner approval with every confirmation, no emergency option for a gain", async () => {
    const promote = capture(
      "post",
      "/config/rbac/versions/2/promote-prod",
      200,
      version(2, {
        status: "in_prod",
        promotedBy: "admin2",
        promotedAt: "2026-11-03T10:05:00Z",
        restorePrevious: "allowed",
      }),
    );
    const { user } = await openVersion(2, ["platform_admin"], "admin2");
    await within(main()).findByText("Every check passes for you.");
    const promoteButton = button("Promote to PROD");
    await waitFor(() => expect(promoteButton.disabled).toBe(false));
    await user.click(promoteButton);
    const dialog = screen.getByRole("dialog", { name: "Promote version 2 to PROD" });
    expect(within(dialog).getByText(SHA.v2)).toBeTruthy();
    expect(within(dialog).getByText("Impact: 1 gaining, 0 losing.")).toBeTruthy();
    expect(within(dialog).queryByRole("checkbox", { name: /Emergency narrowing/ })).toBeNull();
    const submit = within(dialog).getByRole("button", {
      name: "Promote to PROD",
    }) as HTMLButtonElement;
    expect(submit.disabled).toBe(true);
    await user.click(
      within(dialog).getByRole("checkbox", { name: /commit and the compiled hash/ }),
    );
    await user.click(within(dialog).getByRole("checkbox", { name: /impact report/ }));
    await user.click(within(dialog).getByRole("checkbox", { name: /shadow evaluation/ }));
    await user.click(within(dialog).getByRole("radio", { name: "Allowed" }));
    const justification = within(dialog).getByRole("textbox", { name: "Justification" });
    await user.type(justification, "Too short");
    expect(
      within(dialog).getByText("The justification needs at least 20 characters."),
    ).toBeTruthy();
    expect(justification.getAttribute("aria-invalid")).toBe("true");
    await user.type(
      within(dialog).getByRole("textbox", { name: "Note" }),
      "Shadow and impact reviewed.",
    );
    expect(submit.disabled).toBe(true);
    await user.clear(justification);
    await user.type(justification, `  ${LONG_REASON}  `);
    expect(within(dialog).queryByText(/at least 20 characters/)).toBeNull();
    expect(submit.disabled).toBe(false);
    await user.click(submit);
    await waitFor(() => expect(promote.count()).toBe(1));
    expect(promote.bodies[0]).toEqual({
      commitSha: SHA.v2,
      compiledSha256: COMPILED.v2,
      impactSha256: IMPACT_SHA,
      reviewedShadowEvaluationIds: [SHADOW_ID],
      justification: LONG_REASON,
      restorePrevious: "allowed",
      emergency: false,
      note: "Shadow and impact reviewed.",
    });
  });

  it("refuses a justification with a line break before anything is sent", async () => {
    const { user } = await openVersion(2, ["platform_admin"], "admin2");
    await within(main()).findByText("Every check passes for you.");
    await waitFor(() => expect(button("Promote to PROD").disabled).toBe(false));
    await user.click(button("Promote to PROD"));
    const dialog = screen.getByRole("dialog");
    await user.type(
      within(dialog).getByRole("textbox", { name: "Justification" }),
      "First line of the reason{Enter}second line of it",
    );
    expect(within(dialog).getByText(/no line breaks or control characters/)).toBeTruthy();
  });

  it("shows the gate the server evaluated when the promotion is refused", async () => {
    capture("post", "/config/rbac/versions/2/promote-prod", 409, {
      code: "conflict",
      message: "Refused",
      details: {
        reason: "impact_not_reviewed",
        gate: gate({ impact_reviewed: "impact_not_reviewed" }),
      },
    });
    const { user } = await openVersion(2, ["platform_admin"], "admin2");
    await within(main()).findByText("Every check passes for you.");
    await waitFor(() => expect(button("Promote to PROD").disabled).toBe(false));
    await user.click(button("Promote to PROD"));
    const dialog = screen.getByRole("dialog");
    for (const box of within(dialog).getAllByRole("checkbox")) await user.click(box);
    await user.click(within(dialog).getByRole("radio", { name: "Blocked" }));
    await user.type(within(dialog).getByRole("textbox", { name: "Justification" }), LONG_REASON);
    await user.type(within(dialog).getByRole("textbox", { name: "Note" }), "Reviewed.");
    await user.click(within(dialog).getByRole("button", { name: "Promote to PROD" }));
    expect(
      await within(dialog).findAllByText(
        "The impact report changed since you saw it. Review the latest one.",
      ),
    ).not.toHaveLength(0);
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(await within(main()).findByText("The gate refuses the promotion for you.")).toBeTruthy();
  });

  it("offers the emergency narrowing only for a change that only narrows", async () => {
    const promote = capture("post", "/config/rbac/versions/2/promote-prod", 200, version(2));
    const narrowing = {
      wider: false,
      narrower: true,
      people: [
        {
          userId: "avogel",
          roleSet: ["analyst_l1"],
          lost: [{ action: "ticket.read", ticketType: "firewall_request", scope: "global" }],
        },
      ],
      totals: { peopleGaining: 0, peopleLosing: 1, largestReadChange: 4 },
      diff: [],
    };
    const { user } = await openVersion(2, ["platform_admin"], "admin2", {
      detail: () => detail(2, { wider: false, narrower: true }),
      gate: gate({ shadow: "shadow_insufficient" }),
      impact: () => ({ ...narrowingImpact(narrowing) }),
    });
    await within(main()).findByText("The gate refuses the promotion for you.");
    const promoteButton = button("Promote to PROD");
    await waitFor(() => expect(promoteButton.disabled).toBe(false));
    await user.click(promoteButton);
    const dialog = screen.getByRole("dialog");
    await user.click(
      within(dialog).getByRole("checkbox", { name: /commit and the compiled hash/ }),
    );
    await user.click(within(dialog).getByRole("checkbox", { name: /impact report/ }));
    await user.click(within(dialog).getByRole("checkbox", { name: /Emergency narrowing/ }));
    expect(within(dialog).queryByRole("checkbox", { name: /shadow evaluation/ })).toBeNull();
    await user.click(within(dialog).getByRole("radio", { name: "Blocked" }));
    await user.type(within(dialog).getByRole("textbox", { name: "Justification" }), LONG_REASON);
    await user.type(within(dialog).getByRole("textbox", { name: "Note" }), "GP-009 removed now.");
    await user.click(within(dialog).getByRole("button", { name: "Promote to PROD" }));
    await waitFor(() => expect(promote.count()).toBe(1));
    expect(promote.bodies[0]).toMatchObject({
      emergency: true,
      restorePrevious: "blocked",
      reviewedShadowEvaluationIds: [],
    });
  });

  it("deploys a validated version with the justification and the commit", async () => {
    const deploy = capture(
      "post",
      "/config/rbac/versions/3/deploy-test",
      200,
      version(3, {
        status: "in_test",
        deployedBy: "admin1",
        deployedAt: "2026-11-03T08:30:00Z",
        justification: LONG_REASON,
      }),
    );
    const { user } = await openVersion(3, ["platform_admin"], "admin1");
    expect(button("Promote to PROD").disabled).toBe(true);
    expect(explanation(button("Promote to PROD"))).toContain("Only the version in TEST");
    await user.click(button("Deploy to TEST"));
    const dialog = screen.getByRole("dialog", { name: "Deploy version 3 to TEST" });
    const submit = within(dialog).getByRole("button", {
      name: "Deploy to TEST",
    }) as HTMLButtonElement;
    expect(submit.disabled).toBe(true);
    const field = within(dialog).getByRole("textbox", { name: "Justification" });
    await user.type(field, "x".repeat(19));
    expect(submit.disabled).toBe(true);
    expect(within(dialog).getByText("19 characters")).toBeTruthy();
    await user.type(field, "x");
    expect(submit.disabled).toBe(false);
    await user.clear(field);
    await user.type(field, LONG_REASON);
    await user.click(submit);
    await waitFor(() => expect(deploy.count()).toBe(1));
    expect(deploy.bodies[0]).toEqual({ commitSha: SHA.v3, justification: LONG_REASON });
  });

  it("refuses a justification over 2000 characters", async () => {
    const { user } = await openVersion(3, ["platform_admin"], "admin1");
    await user.click(button("Deploy to TEST"));
    const dialog = screen.getByRole("dialog");
    const field = within(dialog).getByRole("textbox", { name: "Justification" });
    await user.click(field);
    await user.paste("y".repeat(2001));
    expect(within(dialog).getByText("The justification has at most 2000 characters.")).toBeTruthy();
    expect(
      (within(dialog).getByRole("button", { name: "Deploy to TEST" }) as HTMLButtonElement)
        .disabled,
    ).toBe(true);
  });

  it("a SOC lead marks the PROD version degraded with a reason", async () => {
    const degrade = capture(
      "post",
      "/config/rbac/versions/1/mark-degraded",
      200,
      version(1, {
        status: "degraded",
        degradedAt: "2026-11-03T11:00:00Z",
      }),
    );
    const { user } = await openVersion(1, ["soc_lead"], "pfrei");
    await user.click(button("Mark degraded"));
    const dialog = screen.getByRole("dialog", { name: "Mark version 1 degraded" });
    await user.type(
      within(dialog).getByRole("textbox", { name: "Reason" }),
      "SOC L1 lost their queue.",
    );
    await user.click(within(dialog).getByRole("button", { name: "Mark degraded" }));
    await waitFor(() => expect(degrade.count()).toBe(1));
    expect(degrade.bodies[0]).toEqual({ reason: "SOC L1 lost their queue." });
  });

  it("lists the schema paths and case ids of an invalid version", async () => {
    await openVersion(3, ["platform_admin"], "admin1", {
      detail: () =>
        detail(
          3,
          { status: "invalid", compiledSha256: null, schemaVersion: null },
          {
            checks: [
              {
                kind: "schema",
                passed: false,
                failureCount: 2,
                failures: [
                  {
                    path: "roles.platform_admin.actions.ticket.read",
                    reason: "business_action_for_admin",
                    guardrail: "G6",
                  },
                  { caseId: "l1-reads-any-fw-request", reason: "access_case_removed" },
                ],
                checkedAt: "2026-11-03T08:01:00Z",
              },
            ],
          },
        ),
    });
    expect(within(main()).getByText("roles.platform_admin.actions.ticket.read")).toBeTruthy();
    expect(within(main()).getByText("l1-reads-any-fw-request")).toBeTruthy();
    expect(within(main()).getByText("Failed: 2 failures", { exact: false })).toBeTruthy();
    expect(button("Deploy to TEST").disabled).toBe(true);
  });

  it("runs both suites on exactly the compiled hash", async () => {
    const run = capture("post", "/config/rbac/versions/2/access-test-runs", 202, {
      id: "7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e50",
      domain: "rbac",
      version: 2,
      environment: "TEST",
      status: "running",
      compiledSha256: COMPILED.v2,
      suiteSha256: "6".repeat(64),
      requestedBy: "admin2",
      startedAt: "2026-11-03T10:00:00Z",
    });
    const { user } = await openVersion(2, ["platform_admin"], "admin2");
    await user.click(button("Run both suites"));
    await waitFor(() => expect(run.count()).toBe(1));
    expect(run.bodies[0]).toEqual({ compiledSha256: COMPILED.v2 });
  });
});

function narrowingImpact(fields: Record<string, unknown>): Record<string, unknown> {
  return {
    id: "7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e44",
    domain: "rbac",
    version: 2,
    againstVersion: 1,
    directorySyncedAt: "2026-11-02T08:00:00Z",
    computedAt: "2026-11-02T09:00:00Z",
    reportSha256: IMPACT_SHA,
    ...fields,
  };
}
