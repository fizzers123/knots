import { createRoute, redirect } from "@tanstack/react-router";

import { capabilityRoutePaths } from "../capabilities/paths";
import type { RouteFactory } from "../shell/registry";
import { routePaths } from "../shell/paths";
import { AutomationsPage } from "./AutomationsPage";
import { adminRoutePaths } from "./paths";
import { TopologyPage } from "./TopologyPage";

/**
 * Registers the admin views (KN-023) at the paths the menu links (src/shell/paths.ts).
 * NB-070: Sources and the capability page merged into Platform › Capabilities
 * (`src/capabilities/`); `/admin/sources` redirects there.
 */
export const routes: RouteFactory = (parent) => [
  createRoute({
    getParentRoute: () => parent,
    path: routePaths.adminSources,
    beforeLoad: () => {
      throw redirect({ to: capabilityRoutePaths.list, replace: true });
    },
  }),
  createRoute({
    getParentRoute: () => parent,
    path: routePaths.adminAutomations,
    component: AutomationsPage,
  }),
  createRoute({
    getParentRoute: () => parent,
    path: adminRoutePaths.topology,
    component: TopologyPage,
  }),
];
