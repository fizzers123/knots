import type { Flow, FlowTestReport, FlowVersion } from "./api";

/** `REQUIRED_COVERAGE` in vibesoar_contracts.flows. */
export const REQUIRED_COVERAGE = 100;

export type FlowAccess = "manage" | "read" | "none";

/**
 * `platform_admin` syncs, deploys, promotes, enables and disables; `soc_lead` reads flows
 * and run metrics. Everyone else has no flows view (auditors read the evidence through
 * the audit trail, not the operator views, as in the menu).
 *
 * The flows views mirror vibesoar_policy (RULES, `_deploy`, `_promote`). The UI only hides
 * and explains what the API refuses anyway; the API decides every request (deny by default,
 * NFR-04, four-eyes NFR-05, ADR 0011).
 */
export function flowAccess(roles: readonly string[] | undefined): FlowAccess {
  if (roles === undefined) return "none";
  if (roles.includes("platform_admin")) return "manage";
  if (roles.includes("soc_lead")) return "read";
  return "none";
}

/** `FlowTestReport.sufficient`: passing tests at full line coverage. */
export function sufficientReport(report: FlowTestReport | null | undefined): boolean {
  return (
    report != null &&
    report.passed &&
    report.testsRun > 0 &&
    (report.testsFailed ?? 0) === 0 &&
    report.coveragePercent >= REQUIRED_COVERAGE
  );
}

/** Why an action is not possible, as catalog keys with their parameters. */
export interface Blocker {
  key: string;
  params?: Readonly<Record<string, string | number>>;
}

function reportBlocker(report: FlowTestReport | null | undefined): Blocker | undefined {
  if (report == null) return { key: "flows.blocker.noReport" };
  if (!report.passed || (report.testsFailed ?? 0) > 0 || report.testsRun === 0) {
    return { key: "flows.blocker.testFailed" };
  }
  if (report.coveragePercent < REQUIRED_COVERAGE) {
    return {
      key: "flows.blocker.coverage",
      params: { coverage: report.coveragePercent, required: REQUIRED_COVERAGE },
    };
  }
  return undefined;
}

/** Mirrors `_deploy`: a sufficient report, and the version is `tested` or `retired`. */
export function deployBlockers(version: FlowVersion, report: FlowTestReport | null): Blocker[] {
  const blockers: Blocker[] = [];
  const fromReport = reportBlocker(report);
  if (fromReport !== undefined) blockers.push(fromReport);
  if (version.status === "in_test") blockers.push({ key: "flows.blocker.alreadyInTest" });
  else if (version.status === "in_prod") blockers.push({ key: "flows.blocker.alreadyInProd" });
  else if (version.status === "draft") blockers.push({ key: "flows.blocker.draft" });
  return blockers;
}

/** Whether the reviewed content (notebook and test) is the registered commit. */
export type ContentCheck = "pending" | "match" | "mismatch" | "failed";

/**
 * Mirrors `_promote`: never the commit's author nor the admin who deployed it to TEST, a
 * sufficient report, the version in TEST, and the hashes the reviewer saw must be the
 * version's.
 */
export function promoteBlockers(
  version: FlowVersion,
  report: FlowTestReport | null,
  userId: string | undefined,
  content: ContentCheck,
): Blocker[] {
  const blockers: Blocker[] = [];
  if (userId !== undefined && version.author === userId) {
    blockers.push({ key: "flows.blocker.ownCommit" });
  } else if (userId !== undefined && version.deployedBy === userId) {
    blockers.push({ key: "flows.blocker.ownDeployment" });
  }
  const fromReport = reportBlocker(report);
  if (fromReport !== undefined) blockers.push(fromReport);
  if (version.status !== "in_test") blockers.push({ key: "flows.blocker.notInTest" });
  if (content === "mismatch") blockers.push({ key: "flows.blocker.hashMismatch" });
  if (content === "failed") blockers.push({ key: "flows.blocker.contentUnavailable" });
  return blockers;
}

export function versionOf(flow: Flow, version: number | null | undefined): FlowVersion | undefined {
  if (version == null) return undefined;
  return flow.versions?.find((candidate) => candidate.version === version);
}

/** Versions newest first. */
export function versionsNewestFirst(flow: Flow): FlowVersion[] {
  return [...(flow.versions ?? [])].sort((a, b) => b.version - a.version);
}

/** A version in TEST that the caller could promote: who wrote and deployed it is known. */
export interface WaitingVersion {
  flowId: string;
  flowName: string;
  version: number;
  commitSha: string;
  author: string;
  deployedBy: string | null;
  deployedAt: string | null;
}

/**
 * The versions waiting for the caller's promotion: in TEST with a passing report at 100%,
 * neither written nor deployed by the caller (the four-eyes rule of `_promote`). The
 * version page still checks the hashes and the server decides; oldest deployment first.
 */
export function versionsWaitingForPromotion(
  flows: readonly Flow[],
  userId: string | undefined,
): WaitingVersion[] {
  if (userId === undefined) return [];
  const waiting: WaitingVersion[] = [];
  for (const flow of flows) {
    const version = versionOf(flow, flow.testVersion);
    if (version === undefined || version.status !== "in_test") continue;
    if (!sufficientReport(version.testReport)) continue;
    if (version.author === userId || version.deployedBy === userId) continue;
    waiting.push({
      flowId: flow.id,
      flowName: flow.name,
      version: version.version,
      commitSha: version.commitSha,
      author: version.author,
      deployedBy: version.deployedBy ?? null,
      deployedAt: version.deployedAt ?? null,
    });
  }
  return waiting.sort((a, b) => (a.deployedAt ?? "").localeCompare(b.deployedAt ?? ""));
}
