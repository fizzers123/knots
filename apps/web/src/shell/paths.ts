/**
 * URL conventions shared by the shell and the feature folders. The shell links to
 * these paths (sidebar, home, search); the owning feature registers the route in its
 * routes.tsx. Until it does, the shell shows its "page not found" view.
 */
export const routePaths = {
  home: "/",
  /** VS-031 (queues/) */
  queue: "/queues/$queueId",
  /** VS-032 (ticket/) */
  ticket: "/tickets/$ticketId",
  /** VS-033 (entities/) */
  entity: "/entities/$entityId",
  /** VS-037 (compliance/) */
  complianceFrameworks: "/compliance/frameworks",
  /** VS-037 (compliance/) */
  complianceReporting: "/compliance/reporting",
  /** VS-035, UX WP2 (actions/): the one approvals inbox ("Approvals" in the menu) */
  approvals: "/approvals",
  /** UX WP4 (audit/): the audit trail and chain status, for internal audit */
  audit: "/audit",
  /** Shell: `#88` references in markdown; resolves to the rule's entity page */
  rule: "/rules/$ruleNumber",
  /** Shell (GP-003): where sign-out lands; outside the layout, no API call */
  signedOut: "/signed-out",

  /** KN-021 (create/): choose a work item type to open by hand */
  create: "/create",
  /** KN-021 (create/): the creation form of one type, `$ticketType` a contract `TicketType` */
  createTicket: "/create/$ticketType",
  /** KN-026 (shifts/): shift handovers, newest first; write and acknowledge them */
  shiftHandovers: "/shift-handovers",
  /** KN-024 (portal/): the staff portal start page */
  portal: "/portal",
  /** KN-024 (portal/): "Report a security issue" */
  portalReport: "/portal/report",
  /** KN-024 (portal/): "Request access" */
  portalAccess: "/portal/access",
  /** KN-024 (portal/): "Request a firewall rule" */
  portalFirewall: "/portal/firewall",
  /** KN-024 (portal/): "My requests" with their plain-language state */
  portalRequests: "/portal/requests",
  /** KN-023 (admin/): sources dashboard (counts and health only) */
  adminSources: "/admin/sources",
  /** KN-023 (admin/): automation rules and their runs */
  adminAutomations: "/admin/automations",
  /** KN-025 (flows/): flows by stage and source, versions, TEST and PROD */
  adminFlows: "/admin/flows",
} as const;

export type RoutePath = (typeof routePaths)[keyof typeof routePaths];
