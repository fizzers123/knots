import { createRoute } from "@tanstack/react-router";

import type { RouteFactory } from "../shell/registry";
import { ActivationsPage } from "./ActivationsPage";
import { roleRoutePaths } from "./paths";

/** Registers "My role activations" (LV-041) with the shell. */
export const routes: RouteFactory = (parent) => [
  createRoute({
    getParentRoute: () => parent,
    path: roleRoutePaths.activations,
    component: ActivationsPage,
  }),
];
