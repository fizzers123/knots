import { createRoute } from "@tanstack/react-router";

import type { RouteFactory } from "../shell/registry";
import { DeadlinesPage } from "./DeadlinesPage";
import { FrameworkPage, FrameworksPage } from "./FrameworksPage";
import { complianceRoutePaths } from "./paths";

export const routes: RouteFactory = (parent) => [
  createRoute({
    getParentRoute: () => parent,
    path: complianceRoutePaths.frameworks,
    component: FrameworksPage,
  }),
  createRoute({
    getParentRoute: () => parent,
    path: complianceRoutePaths.framework,
    component: FrameworkPage,
  }),
  createRoute({
    getParentRoute: () => parent,
    path: complianceRoutePaths.reporting,
    component: DeadlinesPage,
  }),
];
