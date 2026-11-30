import { schemas } from "@vibesoar/contracts-ts";
import { describe, expect, it } from "vitest";

import type { FlowScenario, PromotionGate, ScenarioRun, ShadowRun } from "./contentApi";
import { contentErrorKey } from "./contentErrors";
import {
  countingShadowRuns,
  countScenarios,
  errorSummaryKey,
  expectationLines,
  fieldList,
  gateBlockers,
  mergeBlockers,
  scenarioResults,
  shadowIdentical,
  shadowTotals,
  unmatchedFailures,
} from "./contentChecks";
import { ApiError } from "../shell/api";
import { gate, SCENARIOS, scenarioRun, SHA, shadowRun } from "./test/fixtures";

const scenarios: FlowScenario[] = schemas.ListFlowScenariosResponse.parse(SCENARIOS);
const run = (id: string, fields: Record<string, unknown> = {}): ScenarioRun =>
  schemas.ListFlowScenarioRunsResponse.parse({ items: [scenarioRun(id, fields)], nextCursor: null })
    .items[0] as ScenarioRun;
const shadow = (fields: Record<string, unknown> = {}): ShadowRun =>
  schemas.ListFlowShadowRunsResponse.parse({ items: [shadowRun(fields)], nextCursor: null })
    .items[0] as ShadowRun;
const gateOf = (failed: Parameters<typeof gate>[0]): PromotionGate =>
  schemas.GetFlowPromotionGateResponse.parse(gate(failed));

describe("scenario results", () => {
  it("takes the newest TEST run of the commit per scenario; none is missing", () => {
    const older = run("credential-stealer", { startedAt: "2026-10-27T07:00:00Z" });
    const newer = run("credential-stealer", {
      status: "failed",
      startedAt: "2026-10-27T09:00:00Z",
      endedAt: "2026-10-27T09:01:00Z",
      failures: [{ expectationId: "work-item", reason: "missing" }],
    });
    const ci = run("informational-only", { environment: "CI" });
    const otherCommit = run("informational-only", { commitSha: SHA.v1 });
    const results = scenarioResults(scenarios, [older, newer, ci, otherCommit], SHA.v2);
    expect(results.map((result) => result.state)).toEqual(["failed", "missing"]);
    expect(results[0]?.run?.id).toBe(newer.id);
    expect(countScenarios(results)).toEqual({
      total: 2,
      passed: 0,
      failed: 1,
      error: 0,
      running: 0,
      missing: 1,
    });
  });

  it("reports running and error states", () => {
    const results = scenarioResults(
      scenarios,
      [
        run("credential-stealer", { status: "running", endedAt: null }),
        run("informational-only", { status: "error", errorSummary: "Timeout" }),
      ],
      SHA.v2,
    );
    expect(results.map((result) => result.state)).toEqual(["running", "error"]);
  });

  it("describes every expectation from the scenario's own values", () => {
    const [stealer, info] = scenarios;
    expect(expectationLines(stealer as FlowScenario).map((line) => [line.id, line.key])).toEqual([
      ["stealer-alert", "flows.expect.signalSeverity"],
      ["work-item", "flows.expect.workItem"],
      ["endpoint-section", "flows.expect.section"],
      ["isolate-dry-run", "flows.expect.automation"],
    ]);
    expect(expectationLines(stealer as FlowScenario)[1]?.params).toEqual({
      type: "incident",
      priority: "high",
      team: "soc-l2",
    });
    expect(expectationLines(info as FlowScenario).map((line) => line.key)).toEqual([
      "flows.expect.signalSeverity",
      "flows.expect.noWorkItem",
    ]);
  });

  it("keeps failures of expectations the file no longer names", () => {
    const failed = run("credential-stealer", {
      status: "failed",
      failures: [{ expectationId: "old-expectation", reason: "missing" }],
    });
    expect(unmatchedFailures(scenarios[0] as FlowScenario, failed)).toHaveLength(1);
  });

  it("maps error classes to plain language", () => {
    expect(errorSummaryKey("ScratchUnavailable: CREATE DATABASE")).toBe(
      "flows.scenario.error.ScratchUnavailable",
    );
    expect(errorSummaryKey("Timeout")).toBe("flows.scenario.error.Timeout");
    expect(errorSummaryKey("Something")).toBe("flows.scenario.error.other");
    expect(errorSummaryKey(null)).toBe("flows.scenario.error.other");
  });
});

describe("shadow totals", () => {
  it("counts completed runs against the PROD version only and merges the fields", () => {
    const runs = [
      shadow(),
      shadow({
        id: "9d2f4b6a-8c0e-4d2f-9b6a-8c0e2d4f6b8a",
        same: 10,
        changed: 3,
        new: 1,
        changedFields: [
          { field: "severity", count: 1 },
          { field: "title", count: 3 },
        ],
      }),
      shadow({ id: "1a3c5e7a-9b1d-4f3a-8c5e-7a9b1d3f5e7c", prodVersion: 3 }),
      shadow({ id: "2b4d6f8a-0c2e-4b4d-8f8a-0c2e4b6d8f0a", status: "running", endedAt: null }),
    ];
    const counting = countingShadowRuns(runs, 1);
    expect(counting).toHaveLength(2);
    const totals = shadowTotals(counting);
    expect(totals).toMatchObject({ batches: 6, same: 62, changed: 5, new: 1, missing: 0 });
    expect(fieldList(totals.fields)).toBe("severity (3), title (3)");
    expect(shadowIdentical(totals)).toBe(false);
    expect(shadowIdentical(shadowTotals([shadow({ changed: 0, changedFields: [] })]))).toBe(true);
    expect(shadowIdentical(shadowTotals([]))).toBe(false);
  });
});

describe("gate refusals", () => {
  it("passes: no blocker", () => {
    expect(gateBlockers(gateOf({}))).toEqual([]);
  });

  it("names the failed and missing scenarios and the batches", () => {
    const blockers = gateBlockers(
      gateOf({
        scenarios: {
          refusal: "scenarios_failed",
          scenarioIdsPassed: [],
          scenarioIdsFailed: ["credential-stealer"],
        },
        shadow: { refusal: "shadow_insufficient", shadowBatches: 1 },
      }),
      (id) => `name of ${id}`,
    );
    expect(blockers).toEqual([
      {
        check: "scenarios",
        key: "flows.gate.refusal.scenarios_failed",
        params: { failed: "name of credential-stealer", missing: "" },
      },
      {
        check: "shadow",
        key: "flows.gate.refusal.shadow_insufficient",
        params: { batches: 1, required: 3 },
      },
    ]);
  });

  it("says when there are no scenarios at all", () => {
    const blockers = gateBlockers(
      gateOf({ scenarios: { refusal: "scenarios_missing", scenarioIdsPassed: [] } }),
    );
    expect(blockers[0]?.key).toBe("flows.gate.refusal.no_scenarios");
  });

  it("lists each reason once next to the page's own checks", () => {
    const merged = mergeBlockers(
      [{ key: "flows.blocker.ownCommit" }, { key: "flows.blocker.coverage" }],
      gateBlockers(
        gateOf({
          unit_test: { refusal: "test_insufficient" },
          four_eyes: { refusal: "own_commit" },
        }),
      ),
    );
    expect(merged.map((blocker) => blocker.key)).toEqual([
      "flows.blocker.ownCommit",
      "flows.blocker.coverage",
    ]);
  });

  it("explains the start and rollback refusals from details.reason", () => {
    const refused = (reason: string) => new ApiError("http", 409, "conflict", reason);
    expect(contentErrorKey(refused("stale_commit"))).toBe("flows.tests.error.staleCommit");
    expect(contentErrorKey(refused("shadow_run_running"))).toBe("flows.tests.error.shadowRunning");
    expect(contentErrorKey(refused("version_mismatch"))).toBe(
      "flows.rollback.error.versionMismatch",
    );
    expect(contentErrorKey(refused("other"))).toBeUndefined();
    expect(contentErrorKey(new Error("x"))).toBeUndefined();
  });
});
