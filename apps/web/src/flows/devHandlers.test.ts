import {
  addTicketTag,
  getCanaryOverview,
  getFlow,
  getFlowPromotionGate,
  getMe,
  getTicket,
  listCanaryRuns,
  listConnectors,
  listDecisionPoints,
  getFlowVersionContent,
  listFlows,
  listFlowScenarioRuns,
  listFlowScenarios,
  listFlowShadowRuns,
  listQueueTickets,
  listTags,
  removeTicketTag,
  rollbackFlow,
  schemas,
} from "@vibesoar/contracts-ts";
import { describe, expect, it } from "vitest";

import { handlers as adminHandlers } from "../admin/devHandlers";
import { callApi } from "../shell/api";
import { server } from "../shell/test/server";
import { handlers as tagHandlers } from "../tags/devHandlers";
import { handlers as flowHandlers } from "./devHandlers";

function useDevMocks() {
  server.use(...adminHandlers, ...flowHandlers, ...tagHandlers);
}

describe("dev mocks of the content tests and canaries", () => {
  it("serve a failed scenario, a ready version and a degraded flow, all valid", async () => {
    useDevMocks();
    const flows = await callApi(listFlows(), schemas.ListFlowsResponse);
    expect(flows.filter((flow) => flow.decisionPoint == null).map((flow) => flow.id)).toEqual([
      "defender-xdr-normalise",
      "entra-signins-normalise",
      "fortianalyzer-normalise",
    ]);
    for (const flow of flows) {
      await callApi(getFlow(flow.id), schemas.GetFlowResponse);
      for (const version of flow.versions ?? []) {
        await callApi(
          listFlowScenarios(flow.id, version.version),
          schemas.ListFlowScenariosResponse,
        );
        await callApi(
          listFlowScenarioRuns(flow.id, version.version),
          schemas.ListFlowScenarioRunsResponse,
        );
        await callApi(
          listFlowShadowRuns(flow.id, version.version),
          schemas.ListFlowShadowRunsResponse,
        );
      }
    }
    const failed = await callApi(
      listFlowScenarioRuns("defender-xdr-normalise", 2),
      schemas.ListFlowScenarioRunsResponse,
    );
    expect(failed.items.map((run) => run.status)).toEqual(["failed", "passed"]);
    const refused = await callApi(
      getFlowPromotionGate("defender-xdr-normalise", 2),
      schemas.GetFlowPromotionGateResponse,
    );
    expect(refused.allowed).toBe(false);
    const ready = await callApi(
      getFlowPromotionGate("entra-signins-normalise", 2),
      schemas.GetFlowPromotionGateResponse,
    );
    expect(ready.allowed).toBe(true);

    const overview = await callApi(getCanaryOverview(), schemas.GetCanaryOverviewResponse);
    const degraded = overview.items?.find((item) => item.degraded === true);
    expect(degraded).toMatchObject({ flowId: "fortianalyzer-normalise", rollbackVersion: 3 });
    const runs = await callApi(
      listCanaryRuns({ flowId: "fortianalyzer-normalise", limit: 1 }),
      schemas.ListCanaryRunsResponse,
    );
    expect(runs.items[0]?.status).toBe("failed");

    const rolledBack = await callApi(
      rollbackFlow("fortianalyzer-normalise", { fromVersion: 4, toVersion: 3, reason: "dev" }),
      schemas.RollbackFlowResponse,
    );
    expect(rolledBack.prodVersion).toBe(3);
    const after = await callApi(getCanaryOverview(), schemas.GetCanaryOverviewResponse);
    expect(after.items?.some((item) => item.degraded === true)).toBe(false);
  });

  it("serve the capability page: every decision point, its flow and canary (SM-021)", async () => {
    useDevMocks();
    const points = await callApi(listDecisionPoints(), schemas.ListDecisionPointsResponse);
    expect(points.map((point) => point.point)).toEqual([
      "ueba_user_risk",
      "firewall_change_risk",
      "firewall_recertification",
      "identity_sod",
      "identity_jml",
      "detection_rules",
      "phishing_triage",
      "vulnerability_priority",
      "sample_score",
    ]);
    const byPoint = new Map(points.map((point) => [point.point, point]));
    expect(byPoint.get("ueba_user_risk")?.prod).toMatchObject({
      flowId: "simple-ueba",
      version: 1,
    });
    expect(byPoint.get("identity_jml")?.flowId ?? null).toBeNull();
    expect(byPoint.get("vulnerability_priority")).toMatchObject({ flowId: "simple-vuln-priority" });
    expect(byPoint.get("vulnerability_priority")?.prod ?? null).toBeNull();

    const ueba = await callApi(getFlow("simple-ueba"), schemas.GetFlowResponse);
    expect([ueba.prodVersion, ueba.testVersion]).toEqual([1, 2]);
    const content = await callApi(
      getFlowVersionContent("simple-ueba", 1),
      schemas.GetFlowVersionContentResponse,
    );
    expect(content.notebook.cells[0]?.source).toMatch(/^# KNOTS Simple UEBA/);

    const overview = await callApi(getCanaryOverview(), schemas.GetCanaryOverviewResponse);
    const sod = overview.items?.find((item) => item.flowId === "simple-identity-sod");
    expect(sod).toMatchObject({ status: "failing", lastFailedStep: "decision_recorded" });
    const runs = await callApi(
      listCanaryRuns({ flowId: "simple-identity-sod", limit: 1 }),
      schemas.ListCanaryRunsResponse,
    );
    expect(runs.items[0]?.steps.map((step) => [step.name, step.status])).toEqual([
      ["decision_recorded", "failed"],
    ]);
    const passing = await callApi(
      listCanaryRuns({ flowId: "simple-ueba", limit: 1 }),
      schemas.ListCanaryRunsResponse,
    );
    expect(passing.items[0]?.steps.map((step) => step.name)).toEqual(["decision_recorded"]);

    const connectors = await callApi(listConnectors(), schemas.ListConnectorsResponse);
    expect(connectors.find((item) => item.id === "fortigate")?.capabilities).toEqual([
      "firewall_policy",
    ]);
  });

  it("serve the tag catalog and tagged work items, the test item only on request", async () => {
    useDevMocks();
    const catalog = await callApi(listTags({ includeInactive: true }), schemas.ListTagsResponse);
    expect(catalog.filter((tag) => tag.kind === "system").map((tag) => tag.id)).toEqual([
      "testing",
      "migrated-history",
    ]);
    const hidden = await callApi(listQueueTickets("soc-l2"), schemas.ListQueueTicketsResponse);
    expect(hidden.items.some((item) => item.tags?.includes("testing"))).toBe(false);
    const shown = await callApi(
      listQueueTickets("soc-l2", { includeTesting: true }),
      schemas.ListQueueTicketsResponse,
    );
    expect(shown.items.some((item) => item.tags?.includes("testing"))).toBe(true);
    const canary = await callApi(getTicket("SEC-INC-48301"), schemas.GetTicketResponse);
    expect(canary.tags).toEqual(["testing"]);

    const added = await callApi(
      addTicketTag("SEC-INC-48226", { tagId: "lessons-learned" }),
      schemas.AddTicketTagResponse,
    );
    expect(added.tags).toEqual(["lessons-learned", "third-party"]);
    await callApi(
      removeTicketTag("SEC-INC-48226", "lessons-learned"),
      schemas.RemoveTicketTagResponse,
    );
    const system = await addTicketTag("SEC-INC-48226", { tagId: "testing" });
    expect(system.status).toBe(403);
  });

  it("answer GET /me with the contract fixture unless a dev user is chosen", async () => {
    useDevMocks();
    expect((await callApi(getMe(), schemas.GetMeResponse)).user.id).toBe("rkeller");
    window.localStorage.setItem("vibesoar.dev.user", "admin2");
    expect((await callApi(getMe(), schemas.GetMeResponse)).user.roles).toEqual(["platform_admin"]);
  });
});
