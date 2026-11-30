import { createRoute } from "@tanstack/react-router";

import type { RouteFactory } from "../shell/registry";
import { CapabilitiesPage } from "./CapabilitiesPage";
import { CapabilityPage } from "./CapabilityPage";
import { EditPage } from "./EditPage";
import { NotebookPage } from "./NotebookPage";
import { capabilityRoutePaths, validateNotebookSearch } from "./paths";

/**
 * Registers Platform › Capabilities (NB-070): the list, one capability, one notebook, and
 * the notebook's edit page (NB-076).
 */
export const routes: RouteFactory = (parent) => [
  createRoute({
    getParentRoute: () => parent,
    path: capabilityRoutePaths.list,
    component: CapabilitiesPage,
  }),
  createRoute({
    getParentRoute: () => parent,
    path: capabilityRoutePaths.capability,
    component: CapabilityPage,
  }),
  createRoute({
    getParentRoute: () => parent,
    path: capabilityRoutePaths.notebook,
    validateSearch: validateNotebookSearch,
    component: NotebookPage,
  }),
  createRoute({
    getParentRoute: () => parent,
    path: capabilityRoutePaths.edit,
    component: EditPage,
  }),
];
