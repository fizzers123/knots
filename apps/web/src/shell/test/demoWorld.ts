import type { Topic } from "@vibesoar/contracts-ts";

import { allows, hasBusinessRole } from "../../home/policy";
import type { Queue } from "../queries";

type TopicName = (typeof Topic)[keyof typeof Topic];

const team = (
  id: string,
  name: string,
  capability: NonNullable<Queue["capability"]>,
  topic: TopicName,
  count: number,
): Queue => ({ id, name, kind: "group", capability, groupId: id, topic, count });

/**
 * The demo world of the navigation tests (RD-003) and of the dev mocks' `?as=<login>`:
 * the nine seeded teams with their topics (RD-001, backlog section 2), the demo people
 * with the roles of section 2, and what `GET /queues` answers for a role set. Fictional
 * data only (infra/keycloak/README.md); counts follow the mockup.
 *
 * The team queues of the demo seed: id, name, capability and topic as RD-001 seeds them.
 */
export const TEAMS: readonly Queue[] = [
  team("soc-l1", "SOC L1", "detection", "detection_response", 9),
  team("soc-l2", "SOC L2", "detection", "detection_response", 7),
  team("soc-leads", "SOC Leads", "orchestration", "detection_response", 3),
  team("insider-risk", "Insider Risk", "ueba", "detection_response", 2),
  team("malware-analysis", "Malware Analysis", "sandbox", "detection_response", 1),
  team("network-security", "Network Security", "firewall_policy", "network_firewall", 5),
  team("iam", "Identity & Access Management", "identity", "identity", 4),
  team("service-desk", "IT Service Desk", "ticketing", "identity", 6),
  team("vulnerability-management", "Vulnerability Management", "ticketing", "exposure", 12),
];

const personal = (kind: Queue["kind"], id: string, name: string, count: number): Queue => ({
  id,
  name,
  kind,
  capability: null,
  groupId: null,
  topic: null,
  count,
});

/**
 * What `GET /queues` answers for a role set, following the queues API (KN-011):
 * "Assigned to me" for business roles that read work items, approvals for `ticket.decide`,
 * the involvement queues for every reader, "Watching" for `ticket.watch` (not auditors),
 * and team queues for business roles: their own teams, or all of them for auditors.
 */
export function serverQueues(roles: readonly string[], groupIds: readonly string[]): Queue[] {
  const reads = allows(roles, "ticket.read");
  const business = hasBusinessRole(roles);
  const queues: Queue[] = [];
  if (reads && business) queues.push(personal("assigned_to_me", "mine", "Assigned to me", 4));
  if (allows(roles, "ticket.decide")) {
    queues.push(personal("approvals", "approvals", "Waiting for my approval", 1));
  }
  if (reads) {
    queues.push(
      personal("involved", "involved", "Involving me", 3),
      personal("requested_by_me", "requested_by_me", "Requested by me", 1),
    );
  }
  if (reads && !(roles.length === 1 && roles[0] === "auditor")) {
    queues.push(personal("watching", "watching", "Watching", 2));
  }
  if (reads && business) {
    const all = roles.includes("auditor");
    queues.push(...TEAMS.filter((queue) => all || groupIds.includes(queue.id)));
  }
  return queues;
}

export interface DemoPerson {
  id: string;
  displayName: string;
  roles: readonly string[];
  groupIds: readonly string[];
}

/** The people of backlog section 2 with the roles active there (P. Frei as SOC lead). */
export const DEMO_PEOPLE = {
  avogel: { id: "avogel", displayName: "A. Vogel", roles: ["analyst_l1"], groupIds: ["soc-l1"] },
  rkeller: {
    id: "rkeller",
    displayName: "R. Keller",
    roles: ["employee", "analyst_l2"],
    groupIds: ["soc-l2", "malware-analysis"],
  },
  pfrei: {
    id: "pfrei",
    displayName: "P. Frei",
    roles: ["analyst_l2", "incident_responder", "soc_lead"],
    groupIds: ["soc-l2", "soc-leads", "insider-risk"],
  },
  msteiner: {
    id: "msteiner",
    displayName: "M. Steiner",
    roles: ["approver"],
    groupIds: ["network-security"],
  },
  auditor1: {
    id: "auditor1",
    displayName: "auditor1",
    roles: ["auditor"],
    groupIds: ["internal-audit"],
  },
  admin1: {
    id: "admin1",
    displayName: "admin1",
    roles: ["platform_admin"],
    groupIds: ["platform"],
  },
  jmeier: { id: "jmeier", displayName: "Jana Meier", roles: ["employee"], groupIds: ["finance"] },
} as const satisfies Record<string, DemoPerson>;

export type DemoLogin = keyof typeof DEMO_PEOPLE;

export function isDemoLogin(value: unknown): value is DemoLogin {
  return typeof value === "string" && Object.hasOwn(DEMO_PEOPLE, value);
}
