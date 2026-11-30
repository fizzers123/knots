import { screen, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { apiError, capture, serveMe } from "../findings/test/helpers";
import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";

const PHISHING = {
  id: "phishing-triage-on-report",
  name: "Phishing triage for reported mails",
  description: "Purges a reported mail from every mailbox once SOC L1 confirms it.",
  trigger: { kind: "signal_received", signalKind: "reported_mail" },
  conditions: [{ field: "sourceId", op: "equals", value: "report-phishing" }],
  playbookId: "phishing-purge",
  enabled: true,
  requiresApproval: true,
  maxRiskClass: "medium",
  enableRequestedBy: "pfrei",
  enableRequestedAt: "2026-10-21T07:40:00Z",
  enabledBy: "msteiner",
  enabledAt: "2026-10-21T08:00:00Z",
  updatedAt: "2026-10-21T08:00:00Z",
};

const ISOLATE = {
  id: "isolate-critical-edr",
  name: "Isolate devices on critical EDR alerts",
  trigger: { kind: "signal_received", signalKind: "alert" },
  conditions: [
    { field: "sourceId", op: "in", value: ["defender-xdr", "defender-endpoint"] },
    { field: "severity", op: "equals", value: "critical" },
  ],
  playbookId: "credential-stealer-response",
  enabled: false,
  requiresApproval: true,
  maxRiskClass: "high",
  updatedAt: "2026-10-27T08:05:00Z",
};

const TAG = {
  id: "tag-new-reports",
  name: "Tag new security reports",
  trigger: { kind: "ticket_created", ticketTypes: ["security_report", "incident"] },
  conditions: [],
  playbookId: "tag-only",
  enabled: false,
  requiresApproval: false,
  maxRiskClass: null,
  updatedAt: "2026-10-27T08:05:00Z",
};

const REQUESTED = {
  ...ISOLATE,
  enableRequestedBy: "pfrei",
  enableRequestedAt: "2026-10-27T07:42:00Z",
};

const RUNS: Record<string, unknown[]> = {
  [PHISHING.id]: [
    {
      id: "7e9a1c3e-5f7b-4a9d-b1e3-f5a7c9e1b3d5",
      ruleId: PHISHING.id,
      triggeredAt: "2026-10-27T07:31:06Z",
      triggerRef: "signal:7e9a1c3e-5f7b-4a9d-b1e3-f5a7c9e1b3d5",
      ticketId: "SEC-RPT-50120",
      playbookRunId: "3c9e1f2a-7b4d-4e6a-9c1b-2d3e4f5a6b7c",
      status: "succeeded",
    },
  ],
  [ISOLATE.id]: [
    {
      id: "c1e3a5f7-9b1d-4f3a-8c5e-7a9b1d3f5e7a",
      ruleId: ISOLATE.id,
      triggeredAt: "2026-10-27T08:05:00Z",
      triggerRef: "signal:2d4f6a8c-0e1b-4d3f-a5c7-e9f1b3d5a7c9",
      status: "skipped",
      message: "Rule is off: enabling waits for a second approver.",
    },
  ],
};

/** Serves the rules; `rules` may be replaced between calls to model the server state. */
function serveRules(initial: Record<string, unknown>[] = [PHISHING, ISOLATE, TAG]) {
  const state = { rules: initial };
  server.use(
    http.get(apiUrl("/automations"), () => HttpResponse.json(state.rules)),
    http.get(apiUrl("/automations/:id/runs"), ({ params }) =>
      HttpResponse.json({ items: RUNS[String(params.id)] ?? [], nextCursor: null }),
    ),
  );
  return state;
}

async function openRules(roles: string[], id: string) {
  serveMe(roles, [], id);
  const rendered = await renderApp("/admin/automations", { entityDrawer: false });
  await screen.findByRole("heading", { level: 1, name: "Automation rules" });
  return rendered;
}

const rule = (name: string) =>
  screen.findByRole("article", { name }).then((element) => within(element));

describe("automation rules", { timeout: 20_000 }, () => {
  it("lists trigger, conditions, response playbook, risk, state and runs", async () => {
    serveRules();
    await openRules(["soc_lead"], "pfrei");
    const phishing = await rule(PHISHING.name);
    const fact = (name: string) =>
      phishing.getByText(name, { selector: "dt" }).nextElementSibling?.textContent;
    expect(fact("Trigger")).toBe("A signal arrives: reported mail");
    expect(fact("Conditions")).toBe("Source is report-phishing");
    expect(fact("Response playbook")).toBe("phishing-purge");
    expect(fact("Highest action risk")).toBe("Medium");
    expect(phishing.getByText("Enabled")).toBeTruthy();
    expect(phishing.getByText("Four-eyes")).toBeTruthy();
    expect(phishing.getByText(/Enabled by msteiner .* Enable requested by pfrei/)).toBeTruthy();

    const runs = await phishing.findByRole("table", { name: `Recent runs of ${PHISHING.name}` });
    const cells = within(runs).getAllByRole("cell");
    expect(cells.map((cell) => cell.textContent)).toContain("Succeeded");
    expect(within(runs).getByRole("link", { name: "SEC-RPT-50120" })).toBeTruthy();

    const isolate = await rule(ISOLATE.name);
    expect(
      isolate.getByText("Conditions", { selector: "dt" }).nextElementSibling?.textContent,
    ).toBe("Source is one of defender-xdr, defender-endpoint" + "Severity is critical");
    expect(isolate.getByText("Disabled")).toBeTruthy();
    const skipped = await isolate.findByRole("table");
    expect(within(skipped).getByText("Skipped")).toBeTruthy();
    expect(within(skipped).getByText(/waits for a second approver/)).toBeTruthy();

    const tag = await rule(TAG.name);
    expect(tag.getByText("Trigger", { selector: "dt" }).nextElementSibling?.textContent).toBe(
      "A work item is created: Security report, Incident",
    );
    expect(tag.getByText("None: every trigger runs it")).toBeTruthy();
    expect(tag.getByText("No actions")).toBeTruthy();
    expect(await tag.findByText("No runs yet.")).toBeTruthy();
  });

  it("runs the four-eyes enable flow between two SOC leads", async () => {
    const state = serveRules([ISOLATE]);
    const request = capture("post", `/automations/${ISOLATE.id}/enable`, 200, REQUESTED);
    const firstSocLead = await openRules(["soc_lead"], "pfrei");
    let isolate = await rule(ISOLATE.name);
    expect(isolate.getByText(/Enabling needs two SOC leads/)).toBeTruthy();

    await firstSocLead.user.click(isolate.getByRole("button", { name: "Request enable" }));
    await firstSocLead.user.click(isolate.getByRole("button", { name: "Send enable request" }));
    expect(isolate.getByText(/Enter a reason/)).toBeTruthy();
    expect(request.count()).toBe(0);
    await firstSocLead.user.type(isolate.getByLabelText(/Reason/), "Playbook reviewed.");
    state.rules = [REQUESTED];
    await firstSocLead.user.click(isolate.getByRole("button", { name: "Send enable request" }));
    expect((await isolate.findByRole("status")).textContent).toMatch(/Enable requested/);
    expect(request.bodies).toEqual([{ reason: "Playbook reviewed." }]);
    expect(isolate.getByTestId("enable-request").textContent).toMatch(
      /^Enable requested by pfrei, waiting for a second SOC lead\./,
    );

    const requesterCannotApprove = isolate.getByRole("button", { name: "Approve and enable" });
    expect((requesterCannotApprove as HTMLButtonElement).disabled).toBe(true);
    const why = document.getElementById(
      requesterCannotApprove.getAttribute("aria-describedby") ?? "",
    );
    expect(why?.textContent).toMatch(/You requested enabling this automation/);
    firstSocLead.unmount();

    const approved = {
      ...REQUESTED,
      enabled: true,
      enabledBy: "msteiner",
      enabledAt: "2026-10-27T09:00:00Z",
    };
    const approve = capture("post", `/automations/${ISOLATE.id}/enable`, 200, approved);
    const secondSocLead = await openRules(["soc_lead"], "msteiner");
    isolate = await rule(ISOLATE.name);
    expect(isolate.getByTestId("enable-request").textContent).toMatch(/requested by pfrei/);
    await secondSocLead.user.click(isolate.getByRole("button", { name: "Approve and enable" }));
    await secondSocLead.user.type(isolate.getByLabelText(/Reason/), "Second review done.");
    state.rules = [approved];
    await secondSocLead.user.click(isolate.getByRole("button", { name: "Confirm approval" }));
    expect((await isolate.findByRole("status")).textContent).toBe("Automation enabled.");
    expect(approve.bodies).toEqual([{ reason: "Second review done." }]);
    expect(isolate.getByText("Enabled")).toBeTruthy();
    expect(isolate.getByRole("button", { name: "Disable" })).toBeTruthy();
    expect(isolate.queryByTestId("enable-request")).toBeNull();
  });

  it("explains the server's four-eyes refusal", async () => {
    serveRules([ISOLATE]);
    capture(
      "post",
      `/automations/${ISOLATE.id}/enable`,
      403,
      apiError("second_person_required", "x"),
    );
    const { user } = await openRules(["soc_lead"], "pfrei");
    const isolate = await rule(ISOLATE.name);
    await user.click(isolate.getByRole("button", { name: "Request enable" }));
    await user.type(isolate.getByLabelText(/Reason/), "Playbook reviewed.");
    await user.click(isolate.getByRole("button", { name: "Send enable request" }));
    expect((await isolate.findByRole("alert")).textContent).toMatch(
      /a second SOC lead must approve it/,
    );
  });

  it("enables a rule without four-eyes in one step and disables one", async () => {
    serveRules([TAG, PHISHING]);
    const enable = capture("post", `/automations/${TAG.id}/enable`, 200, {
      ...TAG,
      enabled: true,
      enabledBy: "pfrei",
      enabledAt: "2026-10-27T09:00:00Z",
    });
    const disable = capture("post", `/automations/${PHISHING.id}/disable`, 200, {
      ...PHISHING,
      enabled: false,
      enabledBy: null,
      enabledAt: null,
      enableRequestedBy: null,
      enableRequestedAt: null,
    });
    const { user } = await openRules(["soc_lead"], "pfrei");
    const tag = await rule(TAG.name);
    await user.click(tag.getByRole("button", { name: "Enable" }));
    await user.type(tag.getByLabelText(/Reason/), "Tagging only.");
    await user.click(tag.getByRole("button", { name: "Confirm enable" }));
    expect((await tag.findByRole("status")).textContent).toBe("Automation enabled.");
    expect(enable.count()).toBe(1);

    const phishing = await rule(PHISHING.name);
    await user.click(phishing.getByRole("button", { name: "Disable" }));
    await user.type(phishing.getByLabelText(/Reason/), "Mail gateway migration.");
    await user.click(phishing.getByRole("button", { name: "Confirm disable" }));
    expect((await phishing.findByRole("status")).textContent).toBe("Automation disabled.");
    expect(disable.bodies).toEqual([{ reason: "Mail gateway migration." }]);
  });

  it("is read only for a platform admin, without work item links", async () => {
    serveRules();
    await openRules(["platform_admin"], "tadmin");
    expect(await screen.findByText(/Read only\. SOC leads enable and disable/)).toBeTruthy();
    const phishing = await rule(PHISHING.name);
    await phishing.findByRole("table");
    expect(screen.queryAllByRole("button", { name: /Enable|Disable|Approve/ })).toHaveLength(0);
    expect(phishing.queryByRole("link", { name: "SEC-RPT-50120" })).toBeNull();
    expect(phishing.getByText("SEC-RPT-50120")).toBeTruthy();
  });

  it.each([["analyst_l2"], ["auditor"], ["approver"], ["employee"]])(
    "tells %s there is no access",
    async (role) => {
      const calls: string[] = [];
      server.use(
        http.get(apiUrl("/automations"), ({ request }) => {
          calls.push(request.url);
          return HttpResponse.json([]);
        }),
      );
      await openRules([role], "rkeller");
      expect((await screen.findByRole("alert")).textContent).toMatch(/no access/);
      expect(calls).toEqual([]);
    },
  );

  it("keeps the rule when its runs fail to load", async () => {
    serveRules([PHISHING]);
    server.use(
      http.get(apiUrl("/automations/:id/runs"), () =>
        HttpResponse.json({ code: "unavailable", message: "x" }, { status: 503 }),
      ),
    );
    await openRules(["soc_lead"], "pfrei");
    const phishing = await rule(PHISHING.name);
    expect((await phishing.findByRole("alert")).textContent).toMatch(/runs could not be loaded/);
    expect(phishing.getByRole("button", { name: "Disable" })).toBeTruthy();
  });
});
