import type {
  ActionDefinition,
  ApprovalDecision,
  ApprovalInboxItem,
  Me,
  RiskClass,
} from "./queries";

/**
 * Risk classes that need a dry-run review and an explicit confirmation.
 *
 * This module holds the UI-side safety rules for actions and approvals (NFR-05, NFR-16).
 * The API enforces them again; the UI only refuses to offer what the server would reject
 * anyway.
 */
const CONFIRMED: ReadonlySet<RiskClass> = new Set(["high", "critical"]);

/** Risk classes that need at least one other person to approve (mirrors vibesoar_policy). */
const FOUR_EYES: ReadonlySet<RiskClass> = new Set(["medium", "high", "critical"]);

/** High and critical actions never run with one click. */
export function needsConfirmation(riskClass: RiskClass): boolean {
  return CONFIRMED.has(riskClass);
}

/**
 * Whether a run is sent as an approval request instead of executing directly:
 * the risk class asks for four-eyes, or the run exceeds the blast-radius limit.
 */
export function needsApproval(action: ActionDefinition, targetCount: number): boolean {
  if (FOUR_EYES.has(action.riskClass)) return true;
  const limit = action.blastRadiusLimit;
  return limit !== null && limit !== undefined && targetCount > limit;
}

export function exceedsBlastRadius(action: ActionDefinition, targetCount: number): boolean {
  const limit = action.blastRadiusLimit;
  return limit !== null && limit !== undefined && targetCount > limit;
}

export type DecisionBlock = "unknown_user" | "own_request" | "earlier_step_by_me";

/**
 * Why the current user may not decide an inbox item, or `null` if they may. The inbox
 * lists only what the server lets the caller decide; this is defence in depth and
 * deny by default: without a loaded session nobody gets the buttons. The requester and
 * the person the access is for never decide, and nobody fills two steps of one request.
 */
export function decisionBlock(item: ApprovalInboxItem, me: Me | undefined): DecisionBlock | null {
  if (me === undefined) return "unknown_user";
  const myId = me.user.id;
  if (item.requestedBy === myId || item.requestedForId === myId) return "own_request";
  if (item.steps.some((step) => step.approverId === myId)) return "earlier_step_by_me";
  return null;
}

/** A rejection always needs a reason; approving high or critical risk needs a note too. */
export function noteRequired(item: ApprovalInboxItem, decision: ApprovalDecision): boolean {
  if (decision === "reject") return true;
  return item.riskClass === "high" || item.riskClass === "critical";
}

/** A fresh idempotency key for one attempt (8 to 128 characters, NFR-12). */
export function newIdempotencyKey(): string {
  return `ui-${crypto.randomUUID()}`;
}
