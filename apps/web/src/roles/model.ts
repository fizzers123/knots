import { Role } from "@vibesoar/contracts-ts";

import type { Session } from "../home/queries";

/**
 * Role activation (LV-041), the pure part: what the top bar shows ("Working as: SOC L2 ·
 * 6 h left"), which eligible roles can be switched on now, the conflict hints, the time
 * boxes and the countdown. Everything comes from `GET /me` (LV-040); the API decides every
 * activation, the UI only explains it beforehand.
 */
export type RoleName = (typeof Role)[keyof typeof Role];
export type ActiveRole = NonNullable<Session["activeRoles"]>[number];
export type RoleRule = NonNullable<Session["roleRules"]>[number];

/** R1: least to most privileged. The top bar names the most privileged active role. */
export const ROLE_ORDER: readonly RoleName[] = [
  "employee",
  "analyst_l1",
  "analyst_l2",
  "incident_responder",
  "approver",
  "soc_lead",
  "auditor",
  "platform_admin",
];

const KNOWN = new Set<string>(Object.values(Role));

export function isRole(value: string): value is RoleName {
  return KNOWN.has(value);
}

export function roleLabelKey(role: RoleName): string {
  return `roles.role.${role}`;
}

function rank(role: RoleName): number {
  return ROLE_ORDER.indexOf(role);
}

export function byPrivilege(roles: readonly RoleName[]): RoleName[] {
  return [...roles].sort((a, b) => rank(a) - rank(b));
}

/**
 * The active roles. `activeRoles` when the API sends them; an older API (or a hand-built
 * session in a test) only has `user.roles`, which then count as active without a time box.
 */
export function activeRoles(session: Session): ActiveRole[] {
  if (session.activeRoles !== undefined) return session.activeRoles;
  return session.user.roles.filter(isRole).map((role) => ({
    role,
    source: "always",
    since: session.expiresAt,
    expiresAt: session.expiresAt,
  }));
}

export function activeRoleNames(session: Session): RoleName[] {
  return byPrivilege(activeRoles(session).map((active) => active.role));
}

/** The eligible roles, least privileged first; at least the active ones. */
export function eligibleRoles(session: Session): RoleName[] {
  const all = new Set<RoleName>([...(session.eligibleRoles ?? []), ...activeRoleNames(session)]);
  return byPrivilege([...all]);
}

/** Whether the person has anything to switch: a role they hold but have not switched on. */
export function canSwitch(session: Session): boolean {
  const active = new Set(activeRoleNames(session));
  return eligibleRoles(session).some((role) => !active.has(role) && rule(session, role) !== null);
}

/**
 * AN-045: no business role is active (a role that needs step-up never opens at sign-in),
 * but the person holds one they can switch on. The top bar then says "Activate a role to
 * work". `employee` alone is the portal, not work: it counts as no business role.
 */
export function needsActivation(session: Session): boolean {
  return activeRoleNames(session).every((role) => role === "employee") && canSwitch(session);
}

/** `employee` is the portal, always on beside a business role: it is not "working as". */
function isBusinessRole(role: RoleName): boolean {
  return role !== "employee";
}

/** What the top bar names: the most privileged active role, then how many more. */
export function workingAs(session: Session): { role: RoleName | undefined; more: number } {
  const roles = activeRoleNames(session);
  const shown = roles.length > 1 ? roles.filter(isBusinessRole) : roles;
  return { role: shown[shown.length - 1], more: Math.max(0, shown.length - 1) };
}

export function rule(session: Session, role: RoleName): RoleRule | null {
  return session.roleRules?.find((candidate) => candidate.role === role) ?? null;
}

/** An always-active role (`employee`) has no time box and cannot be switched. */
export function isAlwaysActive(session: Session, role: RoleName): boolean {
  const active = activeRoles(session).find((candidate) => candidate.role === role);
  return active?.source === "always" || rule(session, role)?.alwaysActive === true;
}

/** The time-boxed active roles, the first to end first. */
export function timeBoxed(session: Session): ActiveRole[] {
  return activeRoles(session)
    .filter((active) => active.source !== "always")
    .sort((a, b) => Date.parse(a.expiresAt) - Date.parse(b.expiresAt));
}

/** The next moment a role ends, in ms since the epoch; undefined without a time box. */
export function nextExpiry(session: Session): number | undefined {
  const first = timeBoxed(session)[0];
  if (first === undefined) return undefined;
  const at = Date.parse(first.expiresAt);
  return Number.isNaN(at) ? undefined : at;
}

export type TimeLeft =
  | { key: "roles.left.hours"; params: { hours: number } }
  | { key: "roles.left.hoursMinutes"; params: { hours: number; minutes: number } }
  | { key: "roles.left.minutes"; params: { minutes: number } }
  | { key: "roles.left.underMinute"; params: Record<string, never> }
  | { key: "roles.left.ended"; params: Record<string, never> };

/**
 * "6 h left" from 2 h on (whole hours, rounded down, so it never promises too much),
 * "1 h 20 min left" below that, "12 min left", "under 1 min", "ended".
 */
export function timeLeft(expiresAt: number, now: number): TimeLeft {
  const ms = expiresAt - now;
  if (ms <= 0) return { key: "roles.left.ended", params: {} };
  const minutes = Math.floor(ms / 60_000);
  if (minutes < 1) return { key: "roles.left.underMinute", params: {} };
  const hours = Math.floor(minutes / 60);
  if (hours >= 2) return { key: "roles.left.hours", params: { hours } };
  if (hours >= 1) {
    return { key: "roles.left.hoursMinutes", params: { hours, minutes: minutes - hours * 60 } };
  }
  return { key: "roles.left.minutes", params: { minutes } };
}

/**
 * The active roles of this session that `role` cannot be active with (R3, the API's
 * `conflicts`, both directions). The API also counts the person's other sessions; it
 * answers `409 role_conflict` for those.
 */
export function conflictsInSession(session: Session, role: RoleName): RoleName[] {
  const blocking = new Set<RoleName>();
  for (const conflict of session.conflicts ?? []) {
    if (conflict.role === role) conflict.conflictsWith.forEach((other) => blocking.add(other));
    if (conflict.conflictsWith.includes(role)) blocking.add(conflict.role);
  }
  const active = new Set(activeRoleNames(session));
  return byPrivilege([...blocking].filter((other) => other !== role && active.has(other)));
}

/** The rule behind a conflict, for the hint ("works alone", "never with business roles"). */
export function conflictRule(
  session: Session,
  role: RoleName,
): "auditor_alone" | "platform_admin_separate" | "case_role_alone" | undefined {
  const found = (session.conflicts ?? []).find(
    (conflict) => conflict.role === role || conflict.conflictsWith.includes(role),
  );
  return found?.rule;
}

/** Step-up needed for this activation now: the rule asks for it and the last one is too old. */
export function needsStepUp(session: Session, role: RoleName, now: number): boolean {
  const roleRule = rule(session, role);
  if (roleRule === null || !roleRule.stepUpRequired) return false;
  const maxAge = (roleRule.stepUpMaxAgeSeconds ?? 0) * 1000;
  const last =
    session.stepUpAt === undefined || session.stepUpAt === null
      ? NaN
      : Date.parse(session.stepUpAt);
  return Number.isNaN(last) || now - last > maxAge;
}

/** Time boxes offered in the dialog: these, up to the role's maximum, plus its default. */
export const DURATION_STEPS: readonly number[] = [15, 30, 60, 120, 240, 480];

export function durationOptions(roleRule: RoleRule): number[] {
  const options = new Set(
    DURATION_STEPS.filter((minutes) => minutes <= roleRule.maxDurationMinutes),
  );
  options.add(roleRule.defaultDurationMinutes);
  options.add(roleRule.maxDurationMinutes);
  return [...options].sort((a, b) => a - b);
}

export type DurationLabel =
  | { key: "roles.duration.minutes"; params: { minutes: number } }
  | { key: "roles.duration.hours"; params: { count: number } }
  | { key: "roles.duration.hoursMinutes"; params: { hours: number; minutes: number } };

export function durationLabel(minutes: number): DurationLabel {
  if (minutes < 60) return { key: "roles.duration.minutes", params: { minutes } };
  const hours = Math.floor(minutes / 60);
  const rest = minutes % 60;
  return rest === 0
    ? { key: "roles.duration.hours", params: { count: hours } }
    : { key: "roles.duration.hoursMinutes", params: { hours, minutes: rest } };
}

/** `RoleActivationCreate.justification`: 3 to 200 characters, one line. */
export const JUSTIFICATION_MIN = 3;
export const JUSTIFICATION_MAX = 200;
/** Work item references (`<DOMAIN>-<TYPE>-<number>`, for example SEC-INC-48213). */
export const TICKET_ID_RE = /^[A-Z]{2,5}-[A-Z]{3}-\d{1,9}$/;

export type FieldProblem =
  "roles.dialog.error.justificationShort" | "roles.dialog.error.ticketFormat";

/** One line: line breaks and tabs become spaces, runs of spaces collapse. */
export function oneLine(text: string): string {
  return text.replace(/\s+/g, " ").trim();
}

export function justificationProblem(text: string): FieldProblem | undefined {
  return oneLine(text).length < JUSTIFICATION_MIN
    ? "roles.dialog.error.justificationShort"
    : undefined;
}

export function ticketProblem(text: string): FieldProblem | undefined {
  const value = text.trim().toUpperCase();
  return value === "" || TICKET_ID_RE.test(value) ? undefined : "roles.dialog.error.ticketFormat";
}

/** The role set as one string, to notice that it changed (activation, end or expiry). */
export function roleSetKey(session: Session | undefined): string | undefined {
  return session === undefined ? undefined : [...session.user.roles].sort().join(" ");
}

/** Roles of `before` that `after` no longer has. */
export function droppedRoles(before: Session, after: Session): RoleName[] {
  const now = new Set(after.user.roles);
  return byPrivilege(before.user.roles.filter(isRole).filter((role) => !now.has(role)));
}
