import { createRoute } from "@tanstack/react-router";

import type { RouteFactory } from "../shell/registry";
import { CasePage } from "./CasePage";
import { CasesPage } from "./CasesPage";
import { insiderRoutePaths } from "./paths";

export const routes: RouteFactory = (parent) => [
  createRoute({
    getParentRoute: () => parent,
    path: insiderRoutePaths.case,
    component: CasePage,
  }),
  createRoute({
    getParentRoute: () => parent,
    path: insiderRoutePaths.cases,
    component: CasesPage,
  }),
];
