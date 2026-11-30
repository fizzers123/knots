import { needsDelayReason as sharedNeedsDelayReason } from "../compliance/lateness";
import { mayWork, type SessionUser } from "../findings/sharedApi";
import type {
  AssessmentContent,
  BreachTicket,
  Deadline,
  Obligation,
  RegisterEntry,
  RegisterParams,
  Regime,
  Vocabularies,
} from "./api";

export type SessionUserLike = SessionUser;

/**
 * `config/rbac/next` (ADR 0028 PD7): `approver` works `data_breach` of its own teams. Like
 * every rule here, a mirror of the policy for showing buttons; the API decides.
 */
export function mayWorkBreach(user: SessionUserLike | undefined, ticket: BreachTicket): boolean {
  if (user === undefined || !user.roles.includes("approver")) return false;
  return (
    ticket.assignmentGroupId != null && (user.groupIds ?? []).includes(ticket.assignmentGroupId)
  );
}

/**
 * The four-eyes rule for showing "Sign off", "Approve" and "Reject": an approver of the
 * breach's DPO team who is not the author (or assessor), the asker, the breach's creator or
 * its requester (NFR-05). The API decides with the `group` step of the controller.
 */
export function mayDecideBreach(
  user: SessionUserLike | undefined,
  ticket: BreachTicket,
  excluded: readonly (string | null | undefined)[],
): boolean {
  if (!mayWorkBreach(user, ticket) || user === undefined) return false;
  const others = [...excluded, ticket.requesterId, ticket.createdBy];
  return !others.includes(user.id);
}

/**
 * "Possible personal-data breach" on an incident: who works the incident (ADR 0028 PD7),
 * or a member of a DPO team of the `privacy` version who works breaches, once the
 * vocabularies (the controllers) are loaded. Without the vocabularies (404: no right; 503:
 * privacy down) there is no controller to choose.
 */
export function mayOpenBreach(
  user: SessionUserLike | undefined,
  incident: BreachTicket,
  vocabularies: Vocabularies | undefined,
): boolean {
  if (user === undefined || vocabularies === undefined) return false;
  if (mayWork(user, incident)) return true;
  const teams = new Set(vocabularies.controllers.map((c) => c.dpoTeamId));
  return user.roles.includes("approver") && (user.groupIds ?? []).some((g) => teams.has(g));
}

/** The controller whose DPO team the breach is routed to (one team, one controller). */
export function controllerOfTeam(
  vocabularies: Vocabularies | undefined,
  teamId: string | null | undefined,
): Vocabularies["controllers"][number] | undefined {
  const found = (vocabularies?.controllers ?? []).filter((c) => c.dpoTeamId === teamId);
  return found.length === 1 ? found[0] : undefined;
}

export type DeadlineKind = "statutory" | "target";

/** `kind` is left out of the JSON for `statutory` (the default). */
export function kindOf(deadline: { kind?: string | null | undefined }): DeadlineKind {
  return deadline.kind === "target" ? "target" : "statutory";
}

export interface NextDeadline {
  regimeId: string;
  ruleId: string;
  dueAt: string;
  kind: DeadlineKind;
}

/** A deadline not met yet, with a due time; a clock that needs no notice is none (AN-059). */
function isOpenDeadline(deadline: Deadline): deadline is Deadline & { dueAt: string } {
  return deadline.metAt == null && deadline.dueAt != null && deadline.notRequired == null;
}

/** The earliest open deadline of the regimes not decided as not applying. */
export function nextDeadline(obligations: readonly Obligation[]): NextDeadline | undefined {
  let best: NextDeadline | undefined;
  for (const obligation of obligations) {
    if (obligation.assessment.status === "not_applicable") continue;
    for (const deadline of obligation.deadlines ?? []) {
      if (!isOpenDeadline(deadline)) continue;
      if (best === undefined || Date.parse(deadline.dueAt) < Date.parse(best.dueAt)) {
        best = {
          regimeId: obligation.regimeId,
          ruleId: deadline.ruleId,
          dueAt: deadline.dueAt,
          kind: kindOf(deadline),
        };
      }
    }
  }
  return best;
}

export function ruleName(regime: Regime | undefined, ruleId: string): string {
  return regime?.deadlines.find((d) => d.id === ruleId)?.name ?? ruleId;
}

/**
 * A submission at `submittedAt` for `deadline` needs the reasons for the delay: its
 * statutory due time has passed (GDPR Art. 33(1), second sentence; `422
 * delay_reason_required`). A bank target that passed needs none. The rule of every regime
 * (AN-051), shared with the reporting card: `compliance/lateness`.
 */
export function needsDelayReason(deadline: Deadline | undefined, submittedAt: string): boolean {
  return sharedNeedsDelayReason(deadline, submittedAt);
}

export interface CountInput {
  mode: "number" | "range";
  min: string;
  max: string;
  estimate: boolean;
}

export type Count = NonNullable<AssessmentContent["subjectsApprox"]>;

export const EMPTY_COUNT: CountInput = { mode: "number", min: "", max: "", estimate: true };

export function countInput(count: Count | null | undefined): CountInput {
  if (count == null) return EMPTY_COUNT;
  return {
    mode: count.min === count.max ? "number" : "range",
    min: String(count.min),
    max: String(count.max),
    estimate: count.estimate ?? true,
  };
}

const WHOLE_RE = /^\d{1,10}$/;

/** `null` for an empty input; `"invalid"` for anything that is not a count or a range. */
export function parseCount(input: CountInput): Count | null | "invalid" {
  const min = input.min.trim();
  const max = (input.mode === "number" ? input.min : input.max).trim();
  if (min === "" && max === "") return null;
  if (!WHOLE_RE.test(min) || !WHOLE_RE.test(max)) return "invalid";
  const low = Number(min);
  const high = Number(max);
  if (low > high || high > 1_000_000_000) return "invalid";
  return { min: low, max: high, estimate: input.estimate };
}

export type SuggestionInput =
  | { kind: "matrix"; likelihood: string; severity: string }
  | { kind: "floor"; id: string; why: string | undefined }
  | { kind: "other"; id: string };

const MATRIX_RE = /^matrix_(low|medium|high)_(low|medium|high)$/;

/** `matrix_<likelihood>_<severity>` and `floor_<id>` (vibesoar_compliance.privacy.method). */
export function describeInput(id: string, vocabularies: Vocabularies | undefined): SuggestionInput {
  const cell = MATRIX_RE.exec(id);
  if (cell?.[1] !== undefined && cell[2] !== undefined) {
    return { kind: "matrix", likelihood: cell[1], severity: cell[2] };
  }
  if (id.startsWith("floor_")) {
    const floorId = id.slice("floor_".length);
    const floor = vocabularies?.ratingFloors?.find((f) => f.id === floorId);
    return { kind: "floor", id: floorId, why: floor?.why ?? undefined };
  }
  return { kind: "other", id };
}

const RATING_ORDER = ["unlikely", "risk", "high"];

export function isBelowSuggestion(
  rating: string | null | undefined,
  suggested: string | null | undefined,
): boolean {
  if (rating == null || suggested == null) return false;
  return RATING_ORDER.indexOf(rating) < RATING_ORDER.indexOf(suggested);
}

/** Where a correction of awareness may be asked and decided: every state but `closed`. */
export const CORRECTION_STATES: readonly string[] = ["new", "assessing", "signed_off", "notifying"];
/** The shortest reason the API accepts (0048's and 0064's checks). */
export const MIN_REASON = 20;

/** "Ask for the correction" for whoever works the breach while it is open; the API decides. */
export function mayRequestCorrection(
  user: SessionUserLike | undefined,
  ticket: BreachTicket,
): boolean {
  return mayWorkBreach(user, ticket) && CORRECTION_STATES.includes(ticket.state);
}

export type CorrectionProblem = "time" | "earlier" | "reason";

/**
 * Why a correction would be refused before it is sent: no time, a time not earlier than
 * the awareness in force (a correction never pushes a clock out, PD1), or a reason shorter
 * than 20 characters on one line. The API checks each again.
 */
export function correctionProblem(
  current: string,
  corrected: string | undefined,
  reason: string,
): CorrectionProblem | null {
  if (corrected === undefined || Number.isNaN(Date.parse(corrected))) return "time";
  if (Date.parse(corrected) >= Date.parse(current)) return "earlier";
  const trimmed = reason.trim();
  if (trimmed.length < MIN_REASON || /[\r\n]/.test(trimmed)) return "reason";
  return null;
}

/** The shortest reasons for a delay given afterwards (the API's 422 `too_short`). */
export const MIN_DELAY_REASON = 20;
export const MAX_DELAY_REASON = 2000;

/** Whether `reason` may be sent: at least 20 visible characters, at most 2000. */
export function delayReasonProblem(reason: string): "short" | "long" | null {
  const trimmed = reason.trim();
  if (trimmed.length < MIN_DELAY_REASON) return "short";
  if (trimmed.length > MAX_DELAY_REASON) return "long";
  return null;
}

/** The register's filters as the page holds them; the API applies every one (AN-060). */
export interface RegisterFilters {
  controllerId: string;
  state: string;
  regimeId: string;
  deadline: "" | "overdue" | "late";
  rating: string;
  reported: "" | "yes" | "no";
  /** The first and the last day of awareness (UTC, `YYYY-MM-DD`), both included. */
  from: string;
  to: string;
}

export const NO_FILTERS: RegisterFilters = {
  controllerId: "",
  state: "",
  regimeId: "",
  deadline: "",
  rating: "",
  reported: "",
  from: "",
  to: "",
};

const DAY_RE = /^\d{4}-\d{2}-\d{2}$/;

function dayStart(day: string): string | undefined {
  if (!DAY_RE.test(day)) return undefined;
  const at = Date.parse(`${day}T00:00:00Z`);
  return Number.isNaN(at) ? undefined : new Date(at).toISOString();
}

function nextDayStart(day: string): string | undefined {
  const start = dayStart(day);
  return start === undefined ? undefined : new Date(Date.parse(start) + 86_400_000).toISOString();
}

/** The period runs backwards (the last day before the first): nothing is asked. */
export function periodReversed(filters: RegisterFilters): boolean {
  const from = dayStart(filters.from);
  const to = nextDayStart(filters.to);
  return from !== undefined && to !== undefined && Date.parse(from) >= Date.parse(to);
}

const RATING_FILTERS = ["unlikely", "risk", "high", "none"] as const;
type RatingFilter = (typeof RATING_FILTERS)[number];

function ratingFilter(value: string): RatingFilter | undefined {
  return RATING_FILTERS.find((r) => r === value);
}

/** The API's query of the filters: the last day is included (its end is exclusive). */
export function registerParams(filters: RegisterFilters): RegisterParams {
  const from = dayStart(filters.from);
  const to = nextDayStart(filters.to);
  const rating = ratingFilter(filters.rating);
  return {
    ...(filters.controllerId === "" ? {} : { controllerId: filters.controllerId }),
    ...(filters.state === "" ? {} : { state: filters.state }),
    ...(filters.regimeId === "" ? {} : { regimeId: filters.regimeId }),
    ...(filters.deadline === "" ? {} : { deadline: filters.deadline }),
    ...(rating === undefined ? {} : { riskRating: rating }),
    ...(filters.reported === "" ? {} : { reported: filters.reported === "yes" }),
    ...(from === undefined ? {} : { discoveredFrom: from }),
    ...(to === undefined ? {} : { discoveredTo: to }),
  };
}

/** Reported: at least one submission to an authority is recorded. */
export function isReported(entry: RegisterEntry): boolean {
  return (entry.obligations ?? []).some((o) => (o.submissions ?? []).length > 0);
}
