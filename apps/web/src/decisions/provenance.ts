import type { DecisionPoint } from "@vibesoar/contracts-ts";

import type { Translate } from "../i18n";
import { DECISION_POINT_INFO, simpleNameKey } from "./points";
import {
  FALLBACK_REASONS,
  type Decision,
  type DecisionFinding,
  type DecisionRef,
  type FallbackReason,
  type ScoreFactor,
  type ScoreRecord,
} from "./types";

/**
 * - `pending`: requested, the worker has not decided yet ("Assessment pending", S5);
 * - `flow`: decided by the promoted decision flow, with its version;
 * - `knots_default`: the capability's built-in default decided, and why no flow did;
 * - `fail_closed`: no safe default: `unknown` with risk high, and why;
 * - `failed`: nothing could decide (a score or detections without a default).
 */
export type Provenance =
  | { kind: "pending" }
  | { kind: "flow"; ref: DecisionRef }
  | { kind: "knots_default"; reason: FallbackReason | undefined }
  | { kind: "fail_closed"; reason: FallbackReason | undefined }
  | { kind: "failed"; reason: FallbackReason | undefined };

/** `FALLBACK_MESSAGE_PREFIX` and `FALLBACK_FINDING` in vibesoar_worker.flows.decisions. */
export const PLATFORM_MESSAGE_PREFIX = "decision.fallback.";
export const FALLBACK_FINDING = "no_decision";

function isPlatformFinding(finding: DecisionFinding): boolean {
  return (
    finding.kind === FALLBACK_FINDING || finding.messageKey.startsWith(PLATFORM_MESSAGE_PREFIX)
  );
}

function findingsOf(decision: Decision): readonly DecisionFinding[] {
  return decision.assessment?.findings ?? decision.verdict?.findings ?? [];
}

/** The record says it failed closed: the platform's own "no decision" finding is in it. */
function failedClosed(decision: Decision): boolean {
  return findingsOf(decision).some(isPlatformFinding);
}

/**
 * Who produced a decision (SIMPLE S4, S6) and what a reader may see of it. Pure functions,
 * shared by every capability view and tested on their own. `readDecision` drops a
 * `decided` decision without a ref, so a typed one always has it.
 */
export function provenanceOf(decision: Decision): Provenance {
  const reason = decision.fallbackReason ?? undefined;
  switch (decision.status) {
    case "pending":
      return { kind: "pending" };
    case "decided":
      return decision.decidedBy == null
        ? { kind: "failed", reason }
        : { kind: "flow", ref: decision.decidedBy };
    case "fallback":
      if (
        failedClosed(decision) ||
        DECISION_POINT_INFO[decision.point].fallback === "fail_closed"
      ) {
        return { kind: "fail_closed", reason };
      }
      return { kind: "knots_default", reason };
    case "failed":
      return { kind: "failed", reason };
  }
}

function reasonText(t: Translate, reason: FallbackReason | undefined): string {
  return t(`decisions.reason.${reason ?? "unknown"}`);
}

/** The one-line provenance of a decision, as plain text from the catalog. */
export function provenanceText(t: Translate, point: DecisionPoint, provenance: Provenance): string {
  const name = t(simpleNameKey(point));
  switch (provenance.kind) {
    case "pending":
      return t("decisions.provenance.pending", { name });
    case "flow":
      return t("decisions.provenance.flow", {
        name,
        flowId: provenance.ref.flowId,
        version: provenance.ref.version,
        commit: provenance.ref.commitSha.slice(0, 7),
      });
    case "knots_default":
      return t("decisions.provenance.default", { name, reason: reasonText(t, provenance.reason) });
    case "fail_closed":
      return t("decisions.provenance.failClosed", { reason: reasonText(t, provenance.reason) });
    case "failed":
      return t("decisions.provenance.failed", { reason: reasonText(t, provenance.reason) });
  }
}

/**
 * The web catalog key of a platform finding (`decision.fallback.<reason>`, which the
 * worker writes into fail-closed records), or `undefined` for a capability's own key.
 * Feature keys start with their folder name, so `decision.fallback.no_flow` is
 * `decisions.fallback.no_flow` here; an unknown reason maps to `decisions.fallback.unknown`.
 */
export function platformMessageKey(messageKey: string): string | undefined {
  if (!messageKey.startsWith(PLATFORM_MESSAGE_PREFIX)) return undefined;
  const reason = messageKey.slice(PLATFORM_MESSAGE_PREFIX.length);
  return (FALLBACK_REASONS as readonly string[]).includes(reason)
    ? `decisions.fallback.${reason}`
    : "decisions.fallback.unknown";
}

/** A score as a reader may see it. */
export interface VisibleScore {
  score: number;
  factors: readonly ScoreFactor[];
  /** How many restricted factors were left out (their points are not in `score`). */
  withheld: number;
}

/**
 * Drops every factor with a need-to-know topic the reader does not hold (UEBA's HR
 * signals) and subtracts its points (SM-010 follow-up, NFR-07). Hold nothing by default:
 * pass `needToKnow` only for topics the API already sent this reader in the clear.
 */
export function visibleScore(
  record: ScoreRecord,
  needToKnow: readonly string[] = [],
): VisibleScore {
  const held = new Set(needToKnow);
  const shown = record.factors.filter((f) => f.needToKnow === undefined || held.has(f.needToKnow));
  const hidden = record.factors.filter((f) => !shown.includes(f));
  const removed = hidden.reduce((sum, f) => sum + f.points, 0);
  return {
    score: Math.max(0, Math.round(record.score - removed)),
    factors: shown,
    withheld: hidden.length,
  };
}
