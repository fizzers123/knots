import { createRoute } from "@tanstack/react-router";

import type { RouteFactory } from "../shell/registry";
import { CatalogPage } from "./CatalogPage";
import { tagRoutePaths } from "./paths";

/**
 * Registers the tag catalog (LV-021) with the shell.
 */
export const routes: RouteFactory = (parent) => [
  createRoute({
    getParentRoute: () => parent,
    path: tagRoutePaths.catalog,
    component: CatalogPage,
  }),
];
