import { createRoute } from "@tanstack/react-router";

import type { RouteFactory } from "../../shell/registry";
import { EditorPage } from "./EditorPage";
import { editorRoutePath } from "./paths";

/**
 * The matrix editor's route (CF-031). The shell discovers `src/<feature>/routes.tsx` one
 * level deep, so CF-030's `src/config/routes.tsx` registers this factory next to its own
 * (see the CF-031 report, "Contract change needed"); the tests register it themselves.
 */
export const editorRoutes: RouteFactory = (parent) => [
  createRoute({
    getParentRoute: () => parent,
    path: editorRoutePath,
    component: EditorPage,
  }),
];
