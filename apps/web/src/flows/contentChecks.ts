import type {
  FlowScenario,
  PromotionCheck,
  PromotionGate,
  ScenarioFailure,
  ScenarioRun,
  ShadowRun,
} from "./contentApi";
import type { Blocker } from "./permissions";

export type ScenarioState = "passed" | "failed" | "error" | "running" | "missing";

export interface ScenarioResult {
  scenario: FlowScenario;
  state: ScenarioState;
  /** The newest TEST run of this scenario for the commit, if any. */
  run: ScenarioRun | undefined;
}

function newestFirst(runs: readonly ScenarioRun[]): ScenarioRun[] {
  return [...runs].sort((a, b) => b.startedAt.localeCompare(a.startedAt));
}

/**
 * Each scenario with the newest TEST run of exactly `commitSha`: that run's status, or
 * `missing` without one. Like the gate, a later failure overrides an earlier pass, and CI
 * runs do not count. The content test helpers (ADR 0015) hold IDs, counts and field names
 * only; the expected values come from the scenario file itself, never from PROD.
 */
export function scenarioResults(
  scenarios: readonly FlowScenario[],
  runs: readonly ScenarioRun[],
  commitSha: string,
): ScenarioResult[] {
  const sorted = newestFirst(
    runs.filter((run) => run.environment === "TEST" && run.commitSha === commitSha),
  );
  return scenarios.map((scenario) => {
    const run = sorted.find((candidate) => candidate.scenarioId === scenario.id);
    return { scenario, state: run?.status ?? "missing", run };
  });
}

export interface ScenarioCounts {
  total: number;
  passed: number;
  failed: number;
  error: number;
  running: number;
  missing: number;
}

export function countScenarios(results: readonly ScenarioResult[]): ScenarioCounts {
  const counts: ScenarioCounts = {
    total: results.length,
    passed: 0,
    failed: 0,
    error: 0,
    running: 0,
    missing: 0,
  };
  for (const result of results) counts[result.state] += 1;
  return counts;
}

/** One expectation of a scenario as a catalog key with the scenario's own values. */
export interface ExpectationLine {
  id: string;
  key: string;
  params: Record<string, string | number>;
}

/** Every expectation of a scenario in file order: signals, work item, sections, automations. */
export function expectationLines(scenario: FlowScenario): ExpectationLine[] {
  const expect = scenario.expect;
  const lines: ExpectationLine[] = [];
  for (const signal of expect.signals ?? []) {
    lines.push({
      id: signal.id,
      key: signal.severity == null ? "flows.expect.signal" : "flows.expect.signalSeverity",
      params: {
        count: signal.count ?? 1,
        kind: signal.kind,
        severity: signal.severity ?? "",
        entities: (signal.entityRefs ?? []).length,
      },
    });
  }
  const item = expect.workItem;
  if (item != null) {
    if (item.none === true) {
      lines.push({ id: item.id, key: "flows.expect.noWorkItem", params: {} });
    } else {
      lines.push({
        id: item.id,
        key: "flows.expect.workItem",
        params: {
          type: item.type ?? "",
          priority: item.priority ?? "-",
          team: item.assignmentGroupId ?? "-",
        },
      });
    }
  }
  for (const section of expect.contextSections ?? []) {
    lines.push({
      id: section.id,
      key: "flows.expect.section",
      params: { kind: section.kind, status: section.status ?? "ok" },
    });
  }
  for (const run of expect.automationRuns ?? []) {
    lines.push({
      id: run.id,
      key: "flows.expect.automation",
      params: { rule: run.ruleId, outcome: run.outcome },
    });
  }
  return lines;
}

export function failureOf(
  run: ScenarioRun | undefined,
  expectationId: string,
): ScenarioFailure | undefined {
  return run?.failures?.find((failure) => failure.expectationId === expectationId);
}

/** Failures whose expectation the scenario file does not name (a changed file). */
export function unmatchedFailures(scenario: FlowScenario, run: ScenarioRun | undefined) {
  const ids = new Set(expectationLines(scenario).map((line) => line.id));
  return (run?.failures ?? []).filter((failure) => !ids.has(failure.expectationId));
}

const ERROR_CODES: Readonly<Record<string, string>> = {
  FlowRunFailed: "flows.scenario.error.FlowRunFailed",
  UnknownProduct: "flows.scenario.error.UnknownProduct",
  HashMismatch: "flows.scenario.error.HashMismatch",
  ScratchUnavailable: "flows.scenario.error.ScratchUnavailable",
  Timeout: "flows.scenario.error.Timeout",
  Lost: "flows.scenario.error.Lost",
  NoScenarios: "flows.scenario.error.NoScenarios",
};

/** The error class of a run's `errorSummary` (`FlowRunFailed: …`), in plain language. */
export function errorSummaryKey(summary: string | null | undefined): string {
  const code = (summary ?? "").split(":")[0]?.trim() ?? "";
  return ERROR_CODES[code] ?? "flows.scenario.error.other";
}

export interface ShadowTotals {
  runs: ShadowRun[];
  batches: number;
  same: number;
  changed: number;
  new: number;
  missing: number;
  /** Changed field names with the number of changed records, most frequent first. */
  fields: { field: string; count: number }[];
}

/** Completed shadow runs of this candidate against the version PROD runs now. */
export function countingShadowRuns(
  runs: readonly ShadowRun[],
  prodVersion: number | null | undefined,
): ShadowRun[] {
  return runs.filter((run) => run.status === "completed" && run.prodVersion === prodVersion);
}

export function shadowTotals(runs: readonly ShadowRun[]): ShadowTotals {
  const fields = new Map<string, number>();
  const totals: ShadowTotals = {
    runs: [...runs],
    batches: 0,
    same: 0,
    changed: 0,
    new: 0,
    missing: 0,
    fields: [],
  };
  for (const run of runs) {
    totals.batches += run.batches;
    totals.same += run.same ?? 0;
    totals.changed += run.changed ?? 0;
    totals.new += run.new ?? 0;
    totals.missing += run.missing ?? 0;
    for (const change of run.changedFields ?? []) {
      fields.set(change.field, (fields.get(change.field) ?? 0) + change.count);
    }
  }
  totals.fields = [...fields.entries()]
    .map(([field, count]) => ({ field, count }))
    .sort((a, b) => b.count - a.count || a.field.localeCompare(b.field));
  return totals;
}

/** True when the candidate produced exactly what PROD produced in every compared record. */
export function shadowIdentical(totals: ShadowTotals): boolean {
  return totals.changed === 0 && totals.new === 0 && totals.missing === 0 && totals.same > 0;
}

/** `field (count)` for each changed field, e.g. "severity (2), priority (1)". */
export function fieldList(fields: readonly { field: string; count: number }[]): string {
  return fields.map((change) => `${change.field} (${String(change.count)})`).join(", ");
}

/**
 * The catalog key of a gate refusal. Four-eyes, not-in-TEST and hash refusals share the
 * keys of the checks the page makes itself, so a reason is listed once.
 */
export function refusalKey(refusal: string): string {
  switch (refusal) {
    case "own_commit":
      return "flows.blocker.ownCommit";
    case "own_deployment":
      return "flows.blocker.ownDeployment";
    case "not_in_test":
      return "flows.blocker.notInTest";
    case "hash_mismatch":
      return "flows.blocker.hashMismatch";
    default:
      return `flows.gate.refusal.${refusal}`;
  }
}

export type CheckName = PromotionCheck["name"];

export interface GateBlocker extends Blocker {
  check: CheckName;
}

/** Why the gate refuses, one line per failed check, with the scenarios and batches named. */
export function gateBlockers(
  gate: PromotionGate,
  scenarioName: (id: string) => string = (id) => id,
): GateBlocker[] {
  const blockers: GateBlocker[] = [];
  for (const check of gate.checks) {
    if (check.passed || check.refusal == null) continue;
    const params: Record<string, string | number> = {};
    if (check.name === "scenarios") {
      params.failed = (check.scenarioIdsFailed ?? []).map(scenarioName).join(", ");
      params.missing = (check.scenarioIdsMissing ?? []).map(scenarioName).join(", ");
    }
    if (check.name === "shadow") {
      params.batches = check.shadowBatches ?? 0;
      params.required = check.shadowBatchesRequired ?? gate.shadowBatchesRequired ?? 0;
    }
    const unnamed =
      check.name === "scenarios" &&
      check.refusal === "scenarios_missing" &&
      (check.scenarioIdsMissing ?? []).length === 0;
    blockers.push({
      check: check.name,
      key: unnamed ? "flows.gate.refusal.no_scenarios" : refusalKey(check.refusal),
      params,
    });
  }
  return blockers;
}

/** Local blockers first, then the gate's, each reason once (by catalog key). */
export function mergeBlockers(local: readonly Blocker[], gate: readonly GateBlocker[]): Blocker[] {
  const reportKeys = new Set([
    "flows.blocker.noReport",
    "flows.blocker.testFailed",
    "flows.blocker.coverage",
  ]);
  const localReport = local.some((blocker) => reportKeys.has(blocker.key));
  const out: Blocker[] = [...local];
  for (const blocker of gate) {
    if (blocker.check === "unit_test" && localReport) continue;
    if (out.some((existing) => existing.key === blocker.key)) continue;
    out.push(blocker);
  }
  return out;
}
