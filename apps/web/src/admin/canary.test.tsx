import { screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse, type JsonBodyType } from "msw";
import { describe, expect, it } from "vitest";

import { capture, serveMe } from "../findings/test/helpers";
import { serveFlows } from "../flows/test/fixtures";
import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";
import {
  byCanaryAttention,
  canaryState,
  mayRollback,
  maySeeCanaries,
  offersRollback,
} from "./canary";
import type { CanaryHealth } from "./canaryApi";

type Json = Record<string, unknown>;

const DEGRADED: Json = {
  subject: "flow",
  flowId: "defender-xdr-normalise",
  name: "Defender XDR: normalise alerts",
  version: 2,
  status: "failing",
  lastRunId: "5a7c9e1b-3d5f-4a7c-9e1b-3d5f7a9c1e3b",
  lastRunAt: "2026-10-30T08:15:00Z",
  lastFailureAt: "2026-10-30T08:16:30Z",
  lastFailedStep: "signal_stored",
  consecutiveFailures: 2,
  degraded: true,
  rollbackVersion: 1,
};
const FAILING_AUTOMATION: Json = {
  subject: "automation",
  automationId: "isolate-critical-edr",
  name: "Isolate on critical EDR alert",
  status: "failing",
  lastRunId: "6b8d0f2a-4c6e-4b8d-8f2a-4c6e8b0d2f4a",
  lastRunAt: "2026-10-30T08:15:00Z",
  lastFailureAt: "2026-10-30T08:15:40Z",
  lastFailedStep: "automation_dry_run",
  consecutiveFailures: 1,
};
const PASSING: Json = {
  subject: "automation",
  automationId: "phishing-triage-on-report",
  name: "Phishing triage for reported mails",
  status: "passing",
  lastRunId: "8c1e3a5f-7b9d-4c1e-8a5f-7b9d1c3e5a7f",
  lastRunAt: "2026-10-30T08:15:00Z",
};
const UNKNOWN: Json = {
  subject: "flow",
  flowId: "cmdb-enrich-hosts",
  name: "Enrich hosts from the CMDB",
  version: 1,
  status: "unknown",
};

function failedRun(fields: Json = {}): Json {
  return {
    id: "5a7c9e1b-3d5f-4a7c-9e1b-3d5f7a9c1e3b",
    flowId: "defender-xdr-normalise",
    version: 2,
    trigger: "promotion",
    status: "failed",
    startedAt: "2026-10-30T08:15:00Z",
    endedAt: "2026-10-30T08:16:30Z",
    steps: [
      { name: "event_injected", status: "passed", durationMs: 40 },
      {
        name: "signal_stored",
        status: "failed",
        durationMs: 90_000,
        message: "No signal in 90 s; 1 record rejected (entityRefs).",
      },
      { name: "work_item_correlated", status: "skipped" },
    ],
    ...fields,
  };
}

function serveCanaries(items: Json[], runs: Json[] = [failedRun()]): void {
  server.use(
    http.get(apiUrl("/canary/overview"), () =>
      HttpResponse.json({
        generatedAt: "2026-10-30T08:20:00Z",
        intervalMinutes: 15,
        items,
      } as JsonBodyType),
    ),
    http.get(apiUrl("/canary/runs"), ({ request }) => {
      const flowId = new URL(request.url).searchParams.get("flowId");
      const items_ = runs.filter((run) => flowId === null || run.flowId === flowId);
      return HttpResponse.json({ items: items_, nextCursor: null } as JsonBodyType);
    }),
  );
}

const main = () => screen.getByRole("main");

async function openFlows(roles = ["platform_admin"], id = "admin2") {
  serveMe(roles, [], id);
  serveFlows();
  const rendered = await renderApp("/admin/flows", { entityDrawer: false });
  const panel = await within(main()).findByRole("region", { name: "PROD canaries" });
  await within(panel).findByText(/passing\. Canaries run every/);
  return { ...rendered, panel };
}

function card(panel: HTMLElement, name: string): HTMLElement {
  return within(panel).getByRole("heading", { name }).closest("li") as HTMLElement;
}

describe("canary health on the flows overview", { timeout: 20_000 }, () => {
  it("lists degraded and failing first, each with its state, last failure and last run", async () => {
    serveCanaries([PASSING, UNKNOWN, FAILING_AUTOMATION, DEGRADED]);
    const { panel } = await openFlows();
    await within(panel).findByText("1 of 4 passing. Canaries run every 15 minutes.");
    const names = within(panel)
      .getAllByRole("heading", { level: 3 })
      .map((heading) => heading.textContent);
    expect(names).toEqual([
      "Defender XDR: normalise alerts",
      "Isolate on critical EDR alert",
      "Enrich hosts from the CMDB",
      "Phishing triage for reported mails",
    ]);
    const degraded = card(panel, "Defender XDR: normalise alerts");
    expect(degraded.dataset.state).toBe("degraded");
    expect(within(degraded).getByText("Degraded")).toBeTruthy();
    expect(within(degraded).getByText("PROD v2")).toBeTruthy();
    expect(degraded.textContent).toContain(
      "Degraded: the canary failed at the step “Signal stored” after the version went to PROD (2 failed runs in a row).",
    );
    const steps = await within(degraded).findByRole("list", {
      name: "Steps of the last canary run of Defender XDR: normalise alerts",
    });
    const lines = within(steps).getAllByRole("listitem");
    expect(lines.map((line) => line.dataset.status)).toEqual(["passed", "failed", "skipped"]);
    expect(lines[1]?.textContent).toContain("Signal stored");
    expect(lines[1]?.textContent).toContain("90 s");
    expect(lines[1]?.textContent).toContain("No signal in 90 s; 1 record rejected (entityRefs).");
    expect(degraded.textContent).toContain("Last run (after a promotion), started");

    const failing = card(panel, "Isolate on critical EDR alert");
    expect(failing.textContent).toContain(
      "Failing at the step “Automation dry run” (1 failed run).",
    );
    expect(within(failing).queryByRole("button")).toBeNull();
    expect(card(panel, "Enrich hosts from the CMDB").textContent).toContain(
      "No finished canary run yet",
    );
    expect(card(panel, "Phishing triage for reported mails").textContent).toContain("Passing.");
  });

  it("rolls a degraded flow back with a reason; the versions are named again", async () => {
    serveCanaries([DEGRADED]);
    const rollback = capture("post", "/flows/defender-xdr-normalise/rollback", 200, {
      id: "defender-xdr-normalise",
      name: "Defender XDR: normalise alerts",
      stage: "normalise",
      repositoryPath: "flows/defender-xdr-normalise/",
      enabled: true,
      prodVersion: 1,
      testVersion: null,
      versions: [],
    });
    const { user, panel } = await openFlows();
    const item = card(panel, "Defender XDR: normalise alerts");
    await user.click(within(item).getByRole("button", { name: "Roll back to v1" }));
    const dialog = screen.getByRole("dialog", {
      name: "Roll back Defender XDR: normalise alerts to version 1",
    });
    expect(dialog.textContent).toContain("Version 2, degraded");
    expect(dialog.textContent).toContain("Signal stored");
    expect(dialog.textContent).toMatch(/No second person is needed/);
    const submit = within(dialog).getByRole("button", { name: "Roll back to v1" });
    expect((submit as HTMLButtonElement).disabled).toBe(true);
    await user.type(within(dialog).getByLabelText("Reason (required)"), "Canary drops signals.");
    await user.click(submit);
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(rollback.bodies).toEqual([
      { fromVersion: 2, toVersion: 1, reason: "Canary drops signals." },
    ]);
    expect(
      await within(panel).findByText(
        "Defender XDR: normalise alerts rolled back to v1. A rollback canary runs now.",
      ),
    ).toBeTruthy();
  });

  it.each([
    ["not_degraded", /no longer degraded/],
    ["no_previous_version", /no earlier PROD version/],
    ["version_mismatch", /PROD changed since this page loaded/],
    ["refused_by_database", /The database refused the rollback/],
  ])("explains a refused rollback (%s), never the message", async (reason, text) => {
    serveCanaries([DEGRADED]);
    capture("post", "/flows/defender-xdr-normalise/rollback", 409, {
      code: "conflict",
      message: "internal detail",
      details: { reason },
    });
    const { user, panel } = await openFlows();
    await user.click(await within(panel).findByRole("button", { name: "Roll back to v1" }));
    const dialog = screen.getByRole("dialog");
    await user.type(within(dialog).getByRole("textbox"), "Broken.");
    await user.click(within(dialog).getByRole("button", { name: "Roll back to v1" }));
    const alert = await within(dialog).findByRole("alert");
    expect(alert.textContent).toMatch(text);
    expect(alert.textContent).not.toContain("internal detail");
  });

  it("a SOC lead sees the degraded flow but not the rollback button", async () => {
    serveCanaries([DEGRADED]);
    const { panel } = await openFlows(["soc_lead"], "pfrei");
    const item = card(panel, "Defender XDR: normalise alerts");
    expect(within(item).queryByRole("button")).toBeNull();
    expect(item.textContent).toContain("A platform admin can roll PROD back to v1.");
  });

  it("a canary that could not run says so with its error class", async () => {
    serveCanaries(
      [
        {
          ...UNKNOWN,
          lastRunId: "7e9a1c3e-5b7d-4f9a-8c1e-3b5d7f9a1c3e",
          lastRunAt: "2026-10-30T08:15:00Z",
        },
      ],
      [
        {
          id: "7e9a1c3e-5b7d-4f9a-8c1e-3b5d7f9a1c3e",
          flowId: "cmdb-enrich-hosts",
          version: 1,
          trigger: "schedule",
          status: "error",
          startedAt: "2026-10-30T08:15:00Z",
          endedAt: "2026-10-30T08:15:01Z",
          steps: [{ name: "event_injected", status: "failed" }],
          errorSummary: "WorldUnavailable",
        },
      ],
    );
    const { panel } = await openFlows();
    const item = card(panel, "Enrich hosts from the CMDB");
    expect(await within(item).findByText(/The canary itself could not run/)).toBeTruthy();
    expect(item.textContent).toContain("WorldUnavailable");
  });
});

describe("canary health on the admin home", { timeout: 20_000 }, () => {
  it("lists only what needs attention, with the rollback one click away", async () => {
    serveCanaries([PASSING, DEGRADED]);
    serveMe(["platform_admin"], [], "admin2");
    serveFlows();
    await renderApp("/", { entityDrawer: false });
    const home = await screen.findByRole("region", { name: "PROD canaries" });
    await within(home).findByText("1 of 2 passing. Canaries run every 15 minutes.");
    expect(within(home).queryByText("Phishing triage for reported mails")).toBeNull();
    expect(within(home).getByRole("button", { name: "Roll back to v1" })).toBeTruthy();
    expect(within(home).getByRole("link", { name: "All canaries on the flows page" })).toBeTruthy();
  });

  it("is not shown to analysts and asks nothing", async () => {
    let asked = 0;
    server.use(
      http.get(apiUrl("/canary/overview"), () => {
        asked += 1;
        return HttpResponse.json({ generatedAt: "2026-10-30T08:20:00Z", items: [] });
      }),
    );
    serveMe(["analyst_l2"], ["soc-l2"], "rkeller");
    await renderApp("/", { entityDrawer: false });
    await screen.findByText(/R\. Keller/, { selector: "p" });
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(screen.queryByRole("region", { name: "PROD canaries" })).toBeNull();
    expect(asked).toBe(0);
  });
});

describe("canary rules (units)", () => {
  const health = (fields: Json) => fields as unknown as CanaryHealth;

  it("mirrors canary.read and flow.rollback", () => {
    expect(maySeeCanaries(["platform_admin"])).toBe(true);
    expect(maySeeCanaries(["soc_lead"])).toBe(true);
    expect(maySeeCanaries(["auditor"])).toBe(false);
    expect(maySeeCanaries(["analyst_l2"])).toBe(false);
    expect(maySeeCanaries(undefined)).toBe(false);
    expect(mayRollback(["platform_admin"])).toBe(true);
    expect(mayRollback(["soc_lead"])).toBe(false);
  });

  it("derives the state and offers rollback only for a degraded flow with a target", () => {
    expect(canaryState(health(DEGRADED))).toBe("degraded");
    expect(canaryState(health(FAILING_AUTOMATION))).toBe("failing");
    expect(canaryState(health(PASSING))).toBe("passing");
    expect(canaryState(health(UNKNOWN))).toBe("unknown");
    expect(offersRollback(health(DEGRADED))).toBe(true);
    expect(offersRollback(health({ ...DEGRADED, rollbackVersion: null }))).toBe(false);
    expect(offersRollback(health({ ...DEGRADED, degraded: false }))).toBe(false);
    expect(
      [PASSING, UNKNOWN, FAILING_AUTOMATION, DEGRADED]
        .map(health)
        .sort(byCanaryAttention)
        .map((i) => i.name),
    ).toEqual([
      "Defender XDR: normalise alerts",
      "Isolate on critical EDR alert",
      "Enrich hosts from the CMDB",
      "Phishing triage for reported mails",
    ]);
  });
});

describe("automation rules: canaries and scenario tests", { timeout: 20_000 }, () => {
  it("shows the rules' canaries and each rule's scenario results with the failed fields", async () => {
    serveCanaries([PASSING, DEGRADED]);
    server.use(
      http.get(apiUrl("/automations/:ruleId/scenarios"), () =>
        HttpResponse.json([
          {
            id: "purge-reported-mail",
            automationId: "phishing-triage-on-report",
            name: "A confirmed report purges the mail",
            path: "flows/automations/phishing-triage-on-report/scenarios/purge-reported-mail.yaml",
            sha256: "7902699be42c8a8e46fbbb4501726517e86b22c56a189f7625a6da49081b2451",
            inputs: [
              {
                product: "mail-gateway",
                kind: "reported_mail",
                payloadRef: "payloads/report.json",
              },
            ],
            expect: {
              automationRuns: [
                { id: "purge-dry-run", ruleId: "phishing-triage-on-report", outcome: "succeeded" },
              ],
            },
          },
        ]),
      ),
      http.get(apiUrl("/automations/:ruleId/scenario-runs"), () =>
        HttpResponse.json({
          items: [
            {
              id: "5a7c9e1b-3d5f-4a7c-9e1b-3d5f7a9c1e3b",
              automationId: "phishing-triage-on-report",
              commitSha: "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3",
              scenarioId: "purge-reported-mail",
              scenarioSha256: "7902699be42c8a8e46fbbb4501726517e86b22c56a189f7625a6da49081b2451",
              environment: "TEST",
              status: "failed",
              startedAt: "2026-10-30T08:05:00Z",
              endedAt: "2026-10-30T08:05:40Z",
              failures: [
                { expectationId: "purge-dry-run", reason: "mismatch", fields: ["outcome"] },
              ],
            },
          ],
          nextCursor: null,
        }),
      ),
    );
    serveMe(["soc_lead"], ["soc-l2"], "pfrei");
    await renderApp("/admin/automations", { entityDrawer: false });
    const canaries = await within(main()).findByRole("region", { name: "PROD canaries" });
    const automationRule = "Phishing triage for reported mails";
    const flowShownOnTheFlowsPageOnly = "Defender XDR: normalise alerts";
    expect(await within(canaries).findByText(automationRule)).toBeTruthy();
    expect(within(canaries).queryByText(flowShownOnTheFlowsPageOnly)).toBeNull();
    const results = await within(main()).findByRole("region", { name: "Scenario tests" });
    const card = await within(results).findByRole("heading", {
      level: 4,
      name: "A confirmed report purges the mail",
    });
    const item = card.closest("li") as HTMLElement;
    expect(within(item).getByText("Failed")).toBeTruthy();
    expect(item.textContent).toContain("Different values in: outcome");
    expect(results.textContent).toContain("0 of 1 scenarios passed on TEST (dry runs only)");
  });
});
