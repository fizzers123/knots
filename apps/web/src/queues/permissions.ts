import type { TicketType } from "@vibesoar/contracts-ts";

import type { Ticket, User } from "./queries";

/** Ticket types on the request workflow (all FW-*, ACC-* and service_request). */
export const REQUEST_TYPES: ReadonlySet<TicketType> = new Set<TicketType>([
  "firewall_change",
  "firewall_request",
  "rule_recertification",
  "access_request",
  "joiner",
  "mover",
  "leaver",
  "access_review",
  "service_request",
]);

export const WAITING_FOR_APPROVAL = "waiting_for_approval";

/**
 * The state in which a ticket waits for a four-eyes decision. A security exception is
 * decided while `assessing`; mirrors `vibesoar_policy.model.DECISION_STATES`.
 */
export function decisionState(type: TicketType): string | null {
  if (type === "security_exception") return "assessing";
  return REQUEST_TYPES.has(type) ? WAITING_FOR_APPROVAL : null;
}

/** Roles that work tickets of their assignment groups (policy scope "work"). */
const WORKER_ROLES: ReadonlySet<string> = new Set([
  "analyst_l1",
  "analyst_l2",
  "incident_responder",
  "soc_lead",
]);

/**
 * True if `userId` requested or filed the ticket, or the requester is unknown: an
 * unknown requester cannot be proven different from the approver. Mirrors
 * `vibesoar_policy.four_eyes.is_party`.
 */
export function isPartyTo(ticket: Ticket, userId: string): boolean {
  return (
    ticket.requesterId === null ||
    ticket.requesterId === undefined ||
    ticket.requesterId === userId ||
    ticket.createdBy === userId
  );
}

/**
 * Whether the row offers "Assign to me". Deny by default (NFR-04): no session, no action. The
 * API decides authoritatively (vibesoar_policy); these rules only keep the UI from offering
 * what the policy would refuse.
 */
export function canAssignToMe(ticket: Ticket, user: User | undefined): boolean {
  if (user === undefined) return false;
  return (
    user.roles.some((role) => WORKER_ROLES.has(role)) &&
    ticket.assignmentGroupId != null &&
    (user.groupIds ?? []).includes(ticket.assignmentGroupId) &&
    ticket.assigneeId !== user.id &&
    ticket.state !== "closed" &&
    (ticket.closedAt ?? null) === null
  );
}

/**
 * Approve and reject: requests waiting for approval and exceptions being assessed, for
 * approvers, never one's own. An `employee` decides only the routed steps assigned to
 * them (a line manager or service owner, `vibesoar_policy.four_eyes.ROUTED_REQUIREMENTS`):
 * offered in "Waiting for my approval" (`routedApprovals`), whose items the API lists only
 * when the caller may decide them. Above all, the UI never offers self-approval (NFR-05);
 * the API decides authoritatively.
 */
export function canDecide(
  ticket: Ticket,
  user: User | undefined,
  routedApprovals = false,
): boolean {
  if (user === undefined) return false;
  const decides =
    user.roles.includes("approver") || (routedApprovals && user.roles.includes("employee"));
  return ticket.state === decisionState(ticket.type) && decides && !isPartyTo(ticket, user.id);
}
