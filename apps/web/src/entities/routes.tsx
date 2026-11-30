import { createRoute } from "@tanstack/react-router";

import { routePaths } from "../shell/paths";
import type { RouteFactory } from "../shell/registry";
import { EntityPage } from "./EntityPage";

export const routes: RouteFactory = (parent) => [
  createRoute({ getParentRoute: () => parent, path: routePaths.entity, component: EntityPage }),
];
