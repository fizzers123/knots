import { createRoute } from "@tanstack/react-router";

import type { RouteFactory } from "../shell/registry";
import { CtiInstancesPage } from "./CtiInstancesPage";
import { ctiRoutePaths } from "./paths";

/** Registers the CTI sources page (AN-036) with the shell: the connector page of taxii-cti. */
export const routes: RouteFactory = (parent) => [
  createRoute({
    getParentRoute: () => parent,
    path: ctiRoutePaths.instances,
    component: CtiInstancesPage,
  }),
];
