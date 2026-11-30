import type { RefusalCode, Signal, SuppressionScope } from "./api";

/** SG1: never high or critical. */
export const NEVER_SEVERITIES: ReadonlySet<string> = new Set(["high", "critical"]);
/** SG2: only alerts and events. */
export const SUPPRESSIBLE_KINDS: ReadonlySet<string> = new Set(["alert", "event"]);
/** SG2: staff reports and DLP hits point at people. */
export const NEVER_SOURCES: ReadonlySet<string> = new Set([
  "report-phishing",
  "portal",
  "dlp-gateway",
]);
/** SG12: the types a suppression can live on. */
export const HOME_TYPES: ReadonlySet<string> = new Set(["incident", "threat_hunt", "problem"]);
/** The capabilities of a team a suppression's home may belong to (SG12). */
export const HOME_CAPABILITIES: ReadonlySet<string> = new Set(["detection", "ueba"]);

/**
 * The team of a new problem ticket as the home (FT-092): the caller's first team of
 * capability detection or UEBA, as the API requires; `undefined` while the teams load or
 * when the caller has none (then "A new problem ticket" is not offered). R. Keller's first
 * team is Malware Analysis (sandbox), so "the first team" alone was refused.
 */
export function homeTeam(
  groupIds: readonly string[] | undefined,
  teams: readonly { id: string; capability: string }[] | undefined,
): string | undefined {
  if (groupIds === undefined || teams === undefined) return undefined;
  const allowed = new Set(
    teams.filter((team) => HOME_CAPABILITIES.has(team.capability)).map((team) => team.id),
  );
  return groupIds.find((id) => allowed.has(id));
}
/** Roles that may request suppressions (S5 `suppression.create`). */
export const CREATING_ROLES: ReadonlySet<string> = new Set([
  "analyst_l1",
  "analyst_l2",
  "incident_responder",
  "soc_lead",
]);
/** Roles that read suppressions beyond their creating work items (S5). */
export const READING_ROLES: ReadonlySet<string> = new Set([...CREATING_ROLES, "auditor"]);

export const MIN_REASON = 20;
export const MAX_REASON = 500;
export const MIN_PREFIX = 8;
export const DEFAULT_DAYS = 7;
export const MAX_DAYS = 90;
const ENTITY_RE = /^[a-z_]+:[^\s/]{1,250}$/;
const TICKET_RE = /^(SEC|FW|ACC|SVC)-[A-Z]{3}-[0-9]{4,9}$/;
const SIGNATURE_RE = /^[A-Za-z0-9]+[._][A-Za-z0-9._]+$/;

export function isEntityRef(value: string): boolean {
  return ENTITY_RE.test(value);
}

export function isTicketRef(value: string): boolean {
  return TICKET_RE.test(value);
}

/**
 * The floor in code that refuses this signal whatever the scope, if any.
 *
 * The rules of the "Suppress similar" dialog (FT-030, ADR 0025 S2, S3) are pure. The API
 * checks every guardrail again; the UI only refuses to offer what the floors in code always
 * refuse (SG1, SG2, SG6) and fills the closed scope from the signal.
 */
export function blockedReason(
  signal: Pick<Signal, "severity" | "kind" | "sourceId" | "classification">,
): RefusalCode | undefined {
  if (NEVER_SEVERITIES.has(signal.severity)) return "severity_not_suppressible";
  if (!SUPPRESSIBLE_KINDS.has(signal.kind)) return "kind_not_suppressible";
  if (NEVER_SOURCES.has(signal.sourceId)) return "source_not_suppressible";
  if (signal.classification === "cid") return "classification_not_suppressible";
  return undefined;
}

export type MatchMode = "prefix" | "exact";

export interface Draft {
  sourceId: string;
  kinds: SuppressionScope["kinds"];
  severities: SuppressionScope["severities"];
  mode: MatchMode;
  text: string;
  /** Every entity offered, in order; `chosen` are the ones in the scope. */
  entities: string[];
  chosen: string[];
  outcome: "suppress" | "downgrade";
  days: number;
  reason: string;
}

/**
 * The detection key from a title: a signature name (`tcp_port_scan from 198.51.100.110
 * (anomaly)` gives the prefix `tcp_port_scan`) or else the exact title.
 */
export function detectionFromTitle(title: string): { mode: MatchMode; text: string } {
  const first = title.trim().split(/\s+/)[0] ?? "";
  if (first.length >= MIN_PREFIX && SIGNATURE_RE.test(first)) {
    return { mode: "prefix", text: first };
  }
  return { mode: "exact", text: title.trim() };
}

/**
 * The scope prefilled from a signal (S9): its source, kind and severity, the detection
 * key from its title, and its entities with the first one chosen (the one the detection is
 * about: the source address of a FortiAnalyzer log, the device of a Defender alert).
 */
export function draftFromSignal(signal: Signal): Draft {
  const entities = (signal.entityRefs ?? []).filter(isEntityRef);
  return {
    sourceId: signal.sourceId,
    kinds: [signal.kind],
    severities: [signal.severity],
    ...detectionFromTitle(signal.title),
    entities,
    chosen: entities.slice(0, 1),
    outcome: "suppress",
    days: DEFAULT_DAYS,
    reason: "",
  };
}

export function scopeOf(draft: Draft): SuppressionScope {
  const text = draft.text.trim();
  return {
    sourceId: draft.sourceId,
    kinds: draft.kinds,
    severities: draft.severities,
    detection: draft.mode === "prefix" ? { titlePrefix: text } : { title: text },
    entities: draft.entities.filter((e) => draft.chosen.includes(e)),
  };
}

/** The expiry `days` days after `now`, as the API expects it. */
export function expiryAfter(now: Date, days: number): string {
  return new Date(now.getTime() + days * 86_400_000).toISOString();
}

export function validDays(days: number): boolean {
  return Number.isInteger(days) && days >= 1 && days <= MAX_DAYS;
}

function isControl(char: string): boolean {
  const code = char.charCodeAt(0);
  return code < 0x20 || code === 0x7f;
}

/** Notes and reasons are plain one-line text: control characters (line breaks) become
 * spaces, runs of them one space. */
export function oneLine(text: string): string {
  let out = "";
  let gap = false;
  for (const char of text) {
    if (isControl(char)) {
      gap = true;
      continue;
    }
    if (gap && out !== "") out += " ";
    gap = false;
    out += char;
  }
  return out.trim();
}

/** The reason and note rules of the contract, on the text as it is sent (`oneLine`). */
export function validText(text: string, min = MIN_REASON, max = MAX_REASON): boolean {
  const sent = oneLine(text);
  return sent.length >= min && sent.length <= max;
}

/** Whether the inputs can be previewed at all (the closed language of S2). */
export function previewable(draft: Draft): boolean {
  const text = draft.text.trim();
  if (text === "" || text.length > 300) return false;
  if (draft.mode === "prefix" && text.length < MIN_PREFIX) return false;
  return validDays(draft.days);
}

export interface Me {
  id: string;
  roles: readonly string[];
}

export function maySuppress(roles: readonly string[] | undefined): boolean {
  return (roles ?? []).some((r) => CREATING_ROLES.has(r));
}

export function mayRead(roles: readonly string[] | undefined): boolean {
  return (roles ?? []).some((r) => READING_ROLES.has(r));
}

export function isSocLead(roles: readonly string[] | undefined): boolean {
  return (roles ?? []).includes("soc_lead");
}

/** Only a SOC lead other than the creator reviews (Q3); the API decides again. */
export function mayReview(me: Me | undefined, createdBy: string): boolean {
  return me !== undefined && isSocLead(me.roles) && me.id !== createdBy;
}

/** The creator or a SOC lead ends an active or suspended suppression. */
export function mayEnd(me: Me | undefined, createdBy: string, state: string): boolean {
  if (me === undefined || !["active", "suspended"].includes(state)) return false;
  return me.id === createdBy || isSocLead(me.roles);
}

/** The creator withdraws a request, or a waiting renewal. */
export function mayWithdraw(
  me: Me | undefined,
  createdBy: string,
  state: string,
  pendingRevision: number | null | undefined,
): boolean {
  if (me === undefined || me.id !== createdBy) return false;
  return state === "requested" || (pendingRevision !== null && pendingRevision !== undefined);
}

/** Renewal is offered to those who create; the window and the count are the API's. */
export function mayRenew(
  me: Me | undefined,
  state: string,
  pendingRevision: number | null | undefined,
): boolean {
  if (me === undefined || !maySuppress(me.roles)) return false;
  if (pendingRevision !== null && pendingRevision !== undefined) return false;
  return state === "active" || state === "suspended";
}
