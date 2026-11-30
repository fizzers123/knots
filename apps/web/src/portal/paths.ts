import { routePaths } from "../shell/paths";

/**
 * The portal's paths. The shell links to the first five (src/shell/paths.ts, KN-021);
 * the detail page of one request is the portal's own.
 */
export const PORTAL_PATHS = {
  portal: routePaths.portal,
  report: routePaths.portalReport,
  access: routePaths.portalAccess,
  firewall: routePaths.portalFirewall,
  requests: routePaths.portalRequests,
  /** One of "My requests", in the requester view. */
  request: "/portal/requests/$ticketId",
} as const;
