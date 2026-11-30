import { createRoute } from "@tanstack/react-router";

import type { RouteFactory } from "../shell/registry";
import { breachRoutePaths } from "./paths";
import { RegisterPage } from "./RegisterPage";

export const routes: RouteFactory = (parent) => [
  createRoute({
    getParentRoute: () => parent,
    path: breachRoutePaths.register,
    component: RegisterPage,
  }),
];
