import { createRoute } from "@tanstack/react-router";

import type { RouteFactory } from "../shell/registry";
import { ApprovalsPage } from "./ApprovalsPage";
import { approvalsPath } from "./paths";

export const routes: RouteFactory = (parent) => [
  createRoute({ getParentRoute: () => parent, path: approvalsPath, component: ApprovalsPage }),
];
