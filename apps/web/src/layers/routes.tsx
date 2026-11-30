import { createRoute } from "@tanstack/react-router";

import type { RouteFactory } from "../shell/registry";
import { LayersPage } from "./LayersPage";
import { layersRoutePaths } from "./paths";

/**
 * Registers Admin → Layers (LY-021) with the shell.
 */
export const routes: RouteFactory = (parent) => [
  createRoute({
    getParentRoute: () => parent,
    path: layersRoutePaths.page,
    component: LayersPage,
  }),
];
