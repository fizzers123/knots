import { createRoute } from "@tanstack/react-router";

import type { RouteFactory } from "../shell/registry";
import { uebaRoutePaths } from "./paths";
import { UserRiskPage } from "./UserRiskPage";

/** Registers the risk page of a user (FT-020) with the shell. */
export const routes: RouteFactory = (parent) => [
  createRoute({
    getParentRoute: () => parent,
    path: uebaRoutePaths.userRisk,
    component: UserRiskPage,
  }),
];
