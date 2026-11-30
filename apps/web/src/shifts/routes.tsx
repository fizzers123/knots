import { createRoute } from "@tanstack/react-router";

import type { RouteFactory } from "../shell/registry";
import { shiftRoutePaths, validateHandoverSearch } from "./paths";
import { ShiftHandoversPage } from "./ShiftHandoversPage";

/** Registers the shift handover page (`/shift-handovers?team=<team>`) with the shell. */
export const routes: RouteFactory = (parent) => [
  createRoute({
    getParentRoute: () => parent,
    path: shiftRoutePaths.handovers,
    validateSearch: validateHandoverSearch,
    component: ShiftHandoversPage,
  }),
];
