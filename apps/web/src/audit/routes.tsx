import { createRoute } from "@tanstack/react-router";

import type { RouteFactory } from "../shell/registry";
import { AuditPage } from "./AuditPage";
import { AUDIT_PATH } from "./paths";
import { validateAuditSearch } from "./search";

/**
 * Registers the auditor's audit trail page under the shell layout.
 */
export const routes: RouteFactory = (parent) => [
  createRoute({
    getParentRoute: () => parent,
    path: AUDIT_PATH,
    validateSearch: validateAuditSearch,
    component: AuditPage,
  }),
];
