import { createRoute } from "@tanstack/react-router";

import type { RouteFactory } from "../shell/registry";
import { AsOfPage } from "./AsOfPage";
import { DiffPage } from "./DiffPage";
import { DomainsPage } from "./DomainsPage";
import { editorRoutes } from "./editor/routes";
import { EvidencePage } from "./EvidencePage";
import { ImpactPage } from "./ImpactPage";
import { configRoutePaths, validateDiffSearch } from "./paths";
import { SimulationPage } from "./SimulationPage";
import { VersionPage } from "./VersionPage";

/**
 * Registers Admin → Access configuration (CF-030) with the shell: the domains, one
 * version with its life cycle, its diff, impact report and evidence bundle, the
 * simulation and the point in time; and the matrix editor (CF-031, `./editor/`).
 */
export const routes: RouteFactory = (parent) => [
  createRoute({
    getParentRoute: () => parent,
    path: configRoutePaths.domains,
    component: DomainsPage,
  }),
  createRoute({
    getParentRoute: () => parent,
    path: configRoutePaths.version,
    component: VersionPage,
  }),
  createRoute({
    getParentRoute: () => parent,
    path: configRoutePaths.diff,
    validateSearch: validateDiffSearch,
    component: DiffPage,
  }),
  createRoute({
    getParentRoute: () => parent,
    path: configRoutePaths.impact,
    component: ImpactPage,
  }),
  createRoute({
    getParentRoute: () => parent,
    path: configRoutePaths.evidence,
    component: EvidencePage,
  }),
  createRoute({
    getParentRoute: () => parent,
    path: configRoutePaths.simulation,
    component: SimulationPage,
  }),
  createRoute({
    getParentRoute: () => parent,
    path: configRoutePaths.asOf,
    component: AsOfPage,
  }),
  ...editorRoutes(parent),
];
