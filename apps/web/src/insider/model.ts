import type { Translate } from "../i18n";
import { ApiError } from "../shell/api";
import {
  InsiderApiError,
  type CollectionRequest,
  type ExtensionRequest,
  type InsiderCase,
  type RevealRequest,
  type Signal,
  type StartApproval,
} from "./api";

export interface SessionUserLike {
  id: string;
  roles: readonly string[];
  groupIds?: readonly string[] | null | undefined;
}

/** The SOC roles that work an insider case of their team with the topic `insider` (IR3). */
const INVESTIGATORS: ReadonlySet<string> = new Set([
  "analyst_l2",
  "incident_responder",
  "soc_lead",
]);

/**
 * The owning team: an investigating role in the case's team (the API checks the topic).
 * Like every helper here that decides who is offered which button, it mirrors
 * `config/rbac/next` and the floors in code for showing buttons only: the API decides every
 * step (AN-025, ADR 0029). No API text is interpreted here.
 */
export function isOwningTeam(
  user: SessionUserLike | undefined,
  assignmentGroupId: string | null | undefined,
): boolean {
  if (user === undefined || assignmentGroupId == null) return false;
  return (
    user.roles.some((role) => INVESTIGATORS.has(role)) &&
    (user.groupIds ?? []).includes(assignmentGroupId)
  );
}

/**
 * The case reads masked for this reader: the API masks its free texts for a reader not
 * cleared for the case's classification (NFR-07, AN-090), so a `confidential` member of
 * the team reads a `cid` case and works none of it (AN-047). Read from the API's flag
 * `masked` (AN-063), never from a text; the API refuses the work anyway (403
 * `classification`).
 */
export function readsMasked(c: Pick<InsiderCase, "masked">): boolean {
  return c.masked === true;
}

/** A member of the owning team who may work the case: cleared for it (`readsMasked`). */
export function worksCase(
  user: SessionUserLike | undefined,
  c: Pick<InsiderCase, "assignmentGroupId" | "masked">,
): boolean {
  return isOwningTeam(user, c.assignmentGroupId) && !readsMasked(c);
}

export function hasRole(user: SessionUserLike | undefined, role: string): boolean {
  return user !== undefined && user.roles.includes(role);
}

export type RevealStage = "requested" | "hr_approved" | "approved" | "rejected" | "expired";

/** Where a reveal stands: HR's step is the first approval, Legal's the second. */
export function revealStage(reveal: RevealRequest, now: number): RevealStage {
  if (reveal.status === "rejected") return "rejected";
  if (reveal.status === "expired") return "expired";
  if (reveal.status === "approved") {
    const end = reveal.expiresAt == null ? Number.NaN : Date.parse(reveal.expiresAt);
    return Number.isNaN(end) || end <= now ? "expired" : "approved";
  }
  return (reveal.approvedBy ?? []).length >= 1 ? "hr_approved" : "requested";
}

/** The role whose step a pending reveal waits for, or `undefined` when it waits for none. */
export function pendingStepRole(
  reveal: RevealRequest,
): "hr_case_officer" | "legal_counsel" | undefined {
  if (reveal.status !== "requested") return undefined;
  return (reveal.approvedBy ?? []).length === 0 ? "hr_case_officer" : "legal_counsel";
}

/**
 * "Approve" and "Reject" on a reveal step: the role of the step, never the requester, a
 * named reader, the case's opener or the person who decided the first step (IR5's floors).
 */
export function mayDecideReveal(
  user: SessionUserLike | undefined,
  reveal: RevealRequest,
  openedBy: string,
): boolean {
  const role = pendingStepRole(reveal);
  if (user === undefined || role === undefined || !hasRole(user, role)) return false;
  const excluded = new Set([
    reveal.requestedBy,
    openedBy,
    ...reveal.readers,
    ...(reveal.approvedBy ?? []),
  ]);
  return !excluded.has(user.id);
}

/** Legal decides a collection request or an extension, never its requester (IRG6, IR6). */
export function mayDecideLegal(
  user: SessionUserLike | undefined,
  request: CollectionRequest | ExtensionRequest,
): boolean {
  return (
    request.status === "requested" &&
    hasRole(user, "legal_counsel") &&
    user !== undefined &&
    user.id !== request.requestedBy
  );
}

export function isWhistleblowing(insiderCase: InsiderCase): boolean {
  return insiderCase.trigger.kind === "whistleblowing_report";
}

/** Legal approved the start: the investigation may begin. */
export function startApproved(insiderCase: InsiderCase): boolean {
  return (insiderCase.startApprovals ?? []).some((a) => a.status === "approved");
}

/** Where the start stands: approved, waiting for Legal, or not asked (or asked again). */
export function startStage(insiderCase: InsiderCase): "approved" | "requested" | "none" {
  if (startApproved(insiderCase)) return "approved";
  const items = insiderCase.startApprovals ?? [];
  return items.some((a) => a.status === "requested") ? "requested" : "none";
}

/** The owning team asks while the case is open and no request waits or was approved. */
export function mayAskStart(user: SessionUserLike | undefined, insiderCase: InsiderCase): boolean {
  return (
    isWhistleblowing(insiderCase) &&
    insiderCase.state === "open" &&
    isOwningTeam(user, insiderCase.assignmentGroupId) &&
    startStage(insiderCase) === "none"
  );
}

/** A `legal_counsel` decides a waiting request, never its requester (four-eyes, NFR-05). */
export function mayDecideStart(
  user: SessionUserLike | undefined,
  approval: StartApproval,
  insiderCase: InsiderCase,
): boolean {
  return (
    approval.status === "requested" &&
    insiderCase.state === "open" &&
    hasRole(user, "legal_counsel") &&
    user !== undefined &&
    user.id !== approval.requestedBy
  );
}

export function isClosed(insiderCase: InsiderCase): boolean {
  return insiderCase.state === "closed";
}

/** New evidence (comments, collections) stops past the review date and on a closed case. */
export function takesEvidence(insiderCase: InsiderCase): boolean {
  return !isClosed(insiderCase) && !insiderCase.reviewOverdue;
}

/** The owning team's requests of this case wait for a decision. */
export function openRequests(insiderCase: InsiderCase): number {
  const pending = (items: readonly { status: string }[] | undefined) =>
    (items ?? []).filter((item) => item.status === "requested").length;
  return (
    pending(insiderCase.reveals) +
    pending(insiderCase.collections) +
    pending(insiderCase.extensions) +
    pending(insiderCase.startApprovals)
  );
}

export type CaseClassification = "confidential" | "cid";
const CASE_CLASSIFICATIONS: readonly CaseClassification[] = ["confidential", "cid"];

/**
 * The classifications "Open insider case" offers for a trigger of `trigger` classification:
 * none below it (a case is at least `confidential` and never below its trigger). A trigger
 * whose classification the browser does not know offers both, with no default: the
 * person chooses, and the API decides (`classification_below_trigger`).
 */
export function caseClassifications(trigger: string | null | undefined): {
  options: readonly CaseClassification[];
  initial: CaseClassification | "";
} {
  if (trigger === "cid") return { options: ["cid"], initial: "cid" };
  if (trigger === "confidential" || trigger === "internal") {
    return { options: CASE_CLASSIFICATIONS, initial: "confidential" };
  }
  return { options: CASE_CLASSIFICATIONS, initial: "" };
}

/** The levels a case may still be raised to (AN-054): above its own, never below. */
export function raiseTargets(classification: string): readonly CaseClassification[] {
  const at = CASE_CLASSIFICATIONS.findIndex((level) => level === classification);
  return at < 0 ? [] : CASE_CLASSIFICATIONS.slice(at + 1);
}

/** A team's name from the reference list, else its id (a list that failed or is loading). */
export function teamName(
  groups: readonly { id: string; name: string }[] | undefined,
  id: string | null | undefined,
): string {
  if (id == null) return "";
  return groups?.find((g) => g.id === id)?.name ?? id;
}

/** Floors in code (IRG1 to IRG8, IR5, IR6). */
const FLOOR_REFUSALS = [
  "trigger_ueba_not_allowed",
  "trigger_kind_not_enabled",
  "watchlist_not_allowed",
  "subject_not_in_trigger",
  "trigger_testing_mismatch",
  "collection_window_too_long",
  "one_subject_per_case",
  "legal_entity_not_covered",
  "reveal_too_long",
  "too_many_readers",
  "extension_too_long",
  "case_too_long",
  "trigger_not_by_person",
  "trigger_not_dlp",
] as const;

/** Never below the trigger (AN-047, IR1). */
const BELOW_TRIGGER_REFUSALS = [
  "classification_below_trigger",
  "trigger_classification_unknown",
] as const;

/** Only ever raised (AN-054, IR1). */
const RAISE_REFUSALS = ["classification_not_raised"] as const;

/** The case's state. */
const STATE_REFUSALS = [
  "case_not_open",
  "case_not_investigating",
  "case_not_referred",
  "case_closed",
  "review_overdue",
  "legal_approval_missing",
  "legal_approval_not_required",
  "legal_approval_given",
  "request_pending",
  "request_decided",
  "note_required",
] as const;

/** Readers and steps. */
const READER_AND_STEP_REFUSALS = [
  "requester_is_reader",
  "reader_not_allowed",
  "named_reader",
  "self_approval",
  "same_approver_twice",
  "not_eligible_approver",
  "already_decided",
  "insider_steps_missing",
  "out_of_scope",
  "classification",
  "no_rule",
  "pseudonymised_text_invalid",
] as const;

/** Outages: the actions stop, the reads go on (IR8). */
const OUTAGE_REFUSALS = ["insider_config_unavailable", "insider_subject_key_unavailable"] as const;

/** The refusal codes the catalog explains (`insider.error.<code>`). */
export const KNOWN_REFUSALS = [
  ...FLOOR_REFUSALS,
  ...BELOW_TRIGGER_REFUSALS,
  ...RAISE_REFUSALS,
  ...STATE_REFUSALS,
  ...READER_AND_STEP_REFUSALS,
  ...OUTAGE_REFUSALS,
] as const;

const KNOWN = new Set<string>(KNOWN_REFUSALS);

/** A refused insider call by its code, never by its text. */
export function refusalMessage(error: unknown, t: Translate): string {
  if (!(error instanceof ApiError)) return t("insider.error.other");
  const reason = error.reason;
  if (reason !== undefined && KNOWN.has(reason)) return t(`insider.error.${reason}`);
  if (error.status === 404) return t("insider.error.not_found");
  if (error.status === 403) return t("insider.error.forbidden");
  if (error.status === 503) return t("insider.error.unavailable");
  if (error.kind === "invalid_response") return t("insider.error.invalid_response");
  return t("insider.error.other");
}

/** "Refused by floor IRG4", when the API names the floor. */
export function refusalFloor(error: unknown): string | undefined {
  return error instanceof InsiderApiError ? error.floor : undefined;
}

/** The other reason codes of a floor refusal, each explained by the catalog. */
export function furtherReasons(error: unknown): string[] {
  if (!(error instanceof InsiderApiError)) return [];
  return error.reasons.filter((r) => r !== error.reason && KNOWN.has(r));
}

const USER_REF_RE = /^user:[^\s/]{1,250}$/;

/** The user entities of the incident's signals: the only subjects IRG4 accepts. */
export function subjectChoices(signals: readonly Signal[]): string[] {
  const found = new Set<string>();
  for (const signal of signals) {
    for (const ref of signal.entityRefs ?? []) {
      if (USER_REF_RE.test(ref)) found.add(ref);
    }
  }
  return [...found].sort();
}

/** A ticket trigger kind (its reference is the incident), as `openInsiderCase` takes it. */
export const INCIDENT_TRIGGERS = ["dlp_incident", "security_incident"] as const;
export type IncidentTrigger = (typeof INCIDENT_TRIGGERS)[number];

/** A DLP incident is the demo's first trigger; any other incident suspects the conduct. */
export function suggestedTrigger(signals: readonly Signal[]): IncidentTrigger {
  return signals.some((s) => s.sourceId === "dlp-gateway") ? "dlp_incident" : "security_incident";
}

export const MIN_SUMMARY = 20;
export const MAX_SUMMARY = 2000;

// eslint-disable-next-line no-control-regex -- the control characters are what a justification refuses
const CONTROL_RE = /[\u0000-\u001f\u007f]/;

/** Plain text of 20 to 2000 characters without control characters (`Justification`). */
export function isJustification(text: string): boolean {
  const trimmed = text.trim();
  return (
    trimmed.length >= MIN_SUMMARY && trimmed.length <= MAX_SUMMARY && !CONTROL_RE.test(trimmed)
  );
}

/** One line (`PlainLine`): no line breaks or control characters. */
export function isPlainLine(text: string, max = 200): boolean {
  return text.length <= max && !CONTROL_RE.test(text);
}
