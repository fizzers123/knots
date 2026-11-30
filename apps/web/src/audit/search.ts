import { AuditOutcome } from "@vibesoar/contracts-ts";

import type { AuditFilters } from "./api";
import { zurichDayStartIso } from "./format";

export const OUTCOMES = Object.values(AuditOutcome);
export type Outcome = (typeof OUTCOMES)[number];

/**
 * The `/audit` page's filters live in the URL (`?actor=&action=&resource=&outcome=&from=&to=`)
 * so a search can be bookmarked, shared with a colleague and reached from a work item.
 * Other params (the entity drawer's `?entity=`) pass through.
 */
export interface AuditSearch {
  actor?: string;
  action?: string;
  /** Exact resource, or a prefix ending in `*` (`ticket:*`). */
  resource?: string;
  outcome?: Outcome;
  /** First Zurich day, `yyyy-mm-dd`. */
  from?: string;
  /** Last Zurich day (inclusive), `yyyy-mm-dd`. */
  to?: string;
  [param: string]: unknown;
}

const DAY_RE = /^\d{4}-\d{2}-\d{2}$/;
const MAX_TEXT = 256;

function text(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  return trimmed === "" || trimmed.length > MAX_TEXT ? undefined : trimmed;
}

function day(value: unknown): string | undefined {
  return typeof value === "string" && DAY_RE.test(value) ? value : undefined;
}

export function validateAuditSearch(search: Record<string, unknown>): AuditSearch {
  const { actor, action, resource, outcome, from, to, ...rest } = search;
  const result: AuditSearch = { ...rest };
  const values = {
    actor: text(actor),
    action: text(action),
    resource: text(resource),
    outcome: OUTCOMES.find((candidate) => candidate === outcome),
    from: day(from),
    to: day(to),
  };
  for (const [key, value] of Object.entries(values)) {
    if (value !== undefined) result[key] = value;
  }
  return result;
}

/** The API filters of a search; `undefined` days are left out, never sent as null. */
export function filtersOf(search: AuditSearch): AuditFilters {
  const filters: AuditFilters = {};
  if (search.actor !== undefined) filters.actorId = search.actor;
  if (search.action !== undefined) filters.action = search.action;
  if (search.resource !== undefined) {
    if (search.resource.endsWith("*")) {
      const prefix = search.resource.slice(0, -1);
      if (prefix !== "") filters.resourcePrefix = prefix;
    } else {
      filters.resource = search.resource;
    }
  }
  if (search.outcome !== undefined) filters.outcome = search.outcome;
  const since = search.from === undefined ? undefined : zurichDayStartIso(search.from);
  const until = search.to === undefined ? undefined : zurichDayStartIso(search.to, 1);
  if (since !== undefined) filters.since = since;
  if (until !== undefined) filters.until = until;
  return filters;
}

/** Only the filter params of a search (for links and the form). */
export function filterParams(search: AuditSearch): AuditSearch {
  const { actor, action, resource, outcome, from, to } = search;
  return validateAuditSearch({ actor, action, resource, outcome, from, to });
}

export function hasFilters(search: AuditSearch): boolean {
  return Object.keys(filterParams(search)).length > 0;
}
