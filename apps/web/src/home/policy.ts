import { Role } from "@vibesoar/contracts-ts";

export type RoleName = (typeof Role)[keyof typeof Role];

/** Policy actions (their `Action` values in vibesoar_policy.model) the menu depends on. */
export const MENU_ACTIONS = [
  "ticket.read",
  "ticket.create",
  "ticket.decide",
  "action_run.decide",
  "access_session.decide",
  "portal.create",
  "source_stats.read",
  "flow.read",
  "automation.read",
  "shift_handover.read",
  "shift_handover.create",
  "signal.read",
  "suppression.read",
] as const;

export type MenuAction = (typeof MENU_ACTIONS)[number];

const ANALYST: readonly MenuAction[] = [
  "ticket.read",
  "ticket.create",
  "shift_handover.read",
  "shift_handover.create",
  "signal.read",
  "suppression.read",
];
const SENIOR_ANALYST: readonly MenuAction[] = [...ANALYST, "action_run.decide"];

/**
 * The part of the authorization policy the menu and the home page need, mirrored from
 * `RULES` in packages/policy/src/vibesoar_policy/engine.py (deny by default, NFR-04).
 * `policy.test.ts` reads engine.py and fails when this table and the policy disagree.
 * The UI only hides what the server would refuse anyway; the API decides every request.
 *
 * Per role, the menu actions `RULES` grants (any scope).
 */
export const ROLE_ACTIONS: Readonly<Record<RoleName, readonly MenuAction[]>> = {
  analyst_l1: ANALYST,
  analyst_l2: SENIOR_ANALYST,
  incident_responder: SENIOR_ANALYST,
  soc_lead: [...SENIOR_ANALYST, "automation.read", "flow.read", "source_stats.read"],
  approver: [
    "ticket.read",
    "ticket.create",
    "ticket.decide",
    "action_run.decide",
    "access_session.decide",
    "signal.read",
  ],
  auditor: [
    "ticket.read",
    "flow.read",
    "automation.read",
    "shift_handover.read",
    "signal.read",
    "suppression.read",
  ],
  platform_admin: ["source_stats.read", "flow.read", "automation.read"],
  /** ADR 0029 IR3: insider cases only, none of the menu's actions. */
  hr_case_officer: [],
  legal_counsel: [],
  employee: ["portal.create", "ticket.read", "ticket.decide"],
};

/**
 * Roles that work with business data (`BUSINESS_ROLES` in
 * vibesoar_policy/classification.py): every role except `platform_admin` and the
 * portal-only `employee`.
 */
export const BUSINESS_ROLES: ReadonlySet<RoleName> = new Set(
  Object.values(Role).filter((role) => role !== "platform_admin" && role !== "employee"),
);

/** Only the roles the contract knows; anything else from the identity provider is ignored. */
export function knownRoles(roles: readonly string[]): RoleName[] {
  const known = new Set<string>(Object.values(Role));
  return roles.filter((role): role is RoleName => known.has(role));
}

/** True if any of `roles` has `action` in the policy (deny by default). */
export function allows(roles: readonly string[], action: MenuAction): boolean {
  return knownRoles(roles).some((role) => ROLE_ACTIONS[role].includes(action));
}

export function hasBusinessRole(roles: readonly string[]): boolean {
  return knownRoles(roles).some((role) => BUSINESS_ROLES.has(role));
}
