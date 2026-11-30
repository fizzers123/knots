import { createRoute } from "@tanstack/react-router";

import type { RouteFactory } from "../shell/registry";
import { routePaths } from "../shell/paths";
import { TicketPage } from "./TicketPage";
import { isTabId, type TabId } from "./types";

/**
 * `?tab=<tab>` selects a context tab, so a tab can be linked and survives a reload;
 * other params (the entity drawer's `?entity=`) pass through untouched.
 */
export interface TicketSearch {
  tab?: TabId;
  [param: string]: unknown;
}

export function validateTicketSearch(search: Record<string, unknown>): TicketSearch {
  const { tab, ...rest } = search;
  return isTabId(tab) && tab !== "overview" ? { ...rest, tab } : rest;
}

/** Registers /tickets/$ticketId with the shell (see apps/web/README.md, feature routes). */
export const routes: RouteFactory = (parent) => [
  createRoute({
    getParentRoute: () => parent,
    path: routePaths.ticket,
    validateSearch: validateTicketSearch,
    component: TicketPage,
  }),
];
