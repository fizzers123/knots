import { TicketType } from "@vibesoar/contracts-ts";

import type { RoleName } from "../home/policy";

export type TicketTypeName = (typeof TicketType)[keyof typeof TicketType];

const CASES: readonly TicketTypeName[] = ["incident", "threat_hunt", "problem"];

/**
 * Which work item types a role may open by hand. The policy grants `ticket.create` to the
 * analyst roles, the SOC lead and approvers (RULES in vibesoar_policy/engine.py); this
 * table picks the types each of them actually raises, so the menu stays short. Roles
 * without `ticket.create` get nothing here: employees raise security reports and requests
 * through the staff portal (`portal.create`), and auditors and platform admins create
 * nothing. `creatable.test.ts` checks the table against the policy.
 */
export const CREATABLE_TYPES: Readonly<Record<RoleName, readonly TicketTypeName[]>> = {
  analyst_l1: CASES,
  analyst_l2: [...CASES, "vulnerability"],
  incident_responder: [...CASES, "vulnerability"],
  soc_lead: [...CASES, "vulnerability", "threat_advisory", "security_exception"],
  approver: ["firewall_request", "firewall_change", "access_request", "service_request", "finding"],
  auditor: [],
  platform_admin: [],
  employee: [],
  /** An insider case opens through openInsiderCase only (ADR 0029 IR2). */
  hr_case_officer: [],
  legal_counsel: [],
};

/** Contract order, so the menu and the chooser list types the same way for every role. */
const ORDER: readonly TicketTypeName[] = Object.values(TicketType);

/** The union of the types `roles` may create by hand, in contract order. */
export function creatableTypes(roles: readonly RoleName[]): TicketTypeName[] {
  const allowed = new Set(roles.flatMap((role) => CREATABLE_TYPES[role]));
  return ORDER.filter((type) => allowed.has(type));
}

export function isTicketType(value: string): value is TicketTypeName {
  return (ORDER as readonly string[]).includes(value);
}

/** Types with a remediation due date or an expiry (`Ticket.dueAt` in the contract). */
export const DUE_DATE_TYPES: ReadonlySet<TicketTypeName> = new Set([
  "vulnerability",
  "finding",
  "security_exception",
]);

/** An exception is a risk acceptance of at most 12 months (glossary, KN-016). */
export const EXCEPTION_MAX_MONTHS = 12;

export type TypeGroup = "case" | "request" | "task" | "review" | "report" | "advisory";

/** The glossary's UI group of each type (docs/glossary.md, ID prefixes). */
export const TYPE_GROUP: Readonly<Record<TicketTypeName, TypeGroup>> = {
  incident: "case",
  threat_hunt: "case",
  problem: "case",
  firewall_change: "request",
  firewall_request: "request",
  access_request: "request",
  joiner: "request",
  mover: "request",
  leaver: "request",
  service_request: "request",
  access_review: "review",
  rule_recertification: "review",
  vulnerability: "task",
  finding: "task",
  security_exception: "task",
  data_breach: "case",
  insider_case: "case",
  security_report: "report",
  threat_advisory: "advisory",
};
