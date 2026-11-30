import { createRoute, useParams } from "@tanstack/react-router";

import type { RouteFactory } from "../shell/registry";
import { AccessPage } from "./AccessPage";
import { FirewallPage } from "./FirewallPage";
import { MyRequestPage } from "./MyRequestPage";
import { MyRequestsPage } from "./MyRequestsPage";
import { PORTAL_PATHS } from "./paths";
import { PortalHome } from "./PortalHome";
import { validateReportSearch } from "./report";
import { ReportPage } from "./ReportPage";

/** A new ID mounts a fresh page (reply box and its state included). */
function MyRequestRoute() {
  const params: { ticketId?: string } = useParams({ strict: false });
  const ticketId = params.ticketId ?? "";
  return <MyRequestPage key={ticketId} ticketId={ticketId} />;
}

/** Registers the staff portal (KN-024) under the shell layout. */
export const routes: RouteFactory = (parent) => [
  createRoute({ getParentRoute: () => parent, path: PORTAL_PATHS.portal, component: PortalHome }),
  createRoute({
    getParentRoute: () => parent,
    path: PORTAL_PATHS.report,
    validateSearch: validateReportSearch,
    component: ReportPage,
  }),
  createRoute({ getParentRoute: () => parent, path: PORTAL_PATHS.access, component: AccessPage }),
  createRoute({
    getParentRoute: () => parent,
    path: PORTAL_PATHS.firewall,
    component: FirewallPage,
  }),
  createRoute({
    getParentRoute: () => parent,
    path: PORTAL_PATHS.requests,
    component: MyRequestsPage,
  }),
  createRoute({
    getParentRoute: () => parent,
    path: PORTAL_PATHS.request,
    component: MyRequestRoute,
  }),
];
