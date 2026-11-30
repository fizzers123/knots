import { createRoute } from "@tanstack/react-router";

import type { RouteFactory } from "../shell/registry";
import { LegalHoldsPage } from "./LegalHoldsPage";
import { legalHoldRoutePaths } from "./paths";

/**
 * Registers the legal holds page (AN-025) with the shell.
 */
export const routes: RouteFactory = (parent) => [
  createRoute({
    getParentRoute: () => parent,
    path: legalHoldRoutePaths.holds,
    component: LegalHoldsPage,
  }),
];
