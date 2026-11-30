import { allows, hasBusinessRole } from "./policy";

/** Window ids: the key of each window's remembered state (collapsed, hidden). */
export const HOME_WINDOW = {
  needs: "home.needs-you-now",
  queue: "home.my-queue",
  clocks: "home.reporting-clocks",
  handover: "home.latest-handover",
  recent: "home.recently-opened",
  portal: "home.portal-start",
  requests: "home.my-requests",
  flows: "home.flows-waiting",
  canaries: "home.canaries",
  sources: "home.sources",
} as const;

/** The side windows: the only windows a person may hide (ADR 0020 U2). */
export const SIDE_WINDOWS: readonly string[] = [
  HOME_WINDOW.clocks,
  HOME_WINDOW.handover,
  HOME_WINDOW.recent,
];

/** Roles that work a team queue and answer for its SLA (policy scope "work"). */
export const TEAM_ROLES: ReadonlySet<string> = new Set([
  "analyst_l1",
  "analyst_l2",
  "incident_responder",
  "soc_lead",
]);

export interface HomeCards {
  /** My queue: the caller's own work items (business roles that read work items). */
  work: boolean;
  /** The SLA tiles and quick views of the caller's own team queues. */
  teamSla: boolean;
  /** Approver roles: "Your decision" always. */
  approvals: boolean;
  /** Staff with `ticket.decide`: "Your decision" only while a routed step waits. */
  routedApprovals: boolean;
  /** The latest shift handover (SOC, `shift_handover.create`). */
  handover: boolean;
  /** My requests: for the people whose home is the portal start. */
  requests: boolean;
  /** Sources, canaries and flows waiting: the people who run the pipeline. */
  sources: boolean;
  /** Reporting clocks: whoever the menu offers "Reporting deadlines" (business roles). */
  reportingClocks: boolean;
  /** Recently opened: the people who open work items. */
  recentlyOpened: boolean;
  /** The portal start: staff without a business role (ADR 0012). */
  portalStart: boolean;
}

/**
 * Which windows Home offers a role set (RD-012), from the same policy table as the menu
 * (./policy.ts). A window appears only when the role may already read its data elsewhere
 * in KNOTS (U5: access does not widen); the API still decides every call.
 *
 * The windows a role set gets.
 */
export function homeCards(roles: readonly string[]): HomeCards {
  const operators = roles.filter((role) => role !== "auditor");
  const business = hasBusinessRole(roles);
  const work = business && allows(roles, "ticket.read");
  const portalStart = !business && allows(roles, "portal.create");
  return {
    work,
    teamSla: roles.some((role) => TEAM_ROLES.has(role)),
    approvals: allows(roles, "action_run.decide") || allows(roles, "access_session.decide"),
    routedApprovals: allows(roles, "ticket.decide"),
    handover: allows(roles, "shift_handover.create"),
    requests: portalStart,
    sources: allows(operators, "source_stats.read"),
    reportingClocks: business,
    recentlyOpened: work,
    portalStart,
  };
}
