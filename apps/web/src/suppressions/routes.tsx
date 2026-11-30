import { createRoute } from "@tanstack/react-router";

import type { RouteFactory } from "../shell/registry";
import { signalPath, signalsPath, suppressionPath, suppressionsPath } from "./paths";
import { SignalPage, SignalsPage, validateSignalsSearch } from "./SignalsPage";
import { SuppressionPage } from "./SuppressionPage";
import { SuppressionsPage } from "./SuppressionsPage";

/** Registers the suppression and signal pages (FT-030) with the shell. */
export const routes: RouteFactory = (parent) => [
  createRoute({
    getParentRoute: () => parent,
    path: suppressionsPath,
    component: SuppressionsPage,
  }),
  createRoute({ getParentRoute: () => parent, path: suppressionPath, component: SuppressionPage }),
  createRoute({
    getParentRoute: () => parent,
    path: signalsPath,
    validateSearch: validateSignalsSearch,
    component: SignalsPage,
  }),
  createRoute({ getParentRoute: () => parent, path: signalPath, component: SignalPage }),
];
