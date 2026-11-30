import { routePaths } from "../shell/paths";

/** Paths this feature registers; the menu (KN-021) links the same shell constant. */
export const shiftRoutePaths = {
  handovers: routePaths.shiftHandovers,
} as const;

const TEAM_RE = /^[a-z][a-z0-9_-]{1,63}$/;

/** Other params pass through untouched, e.g. the entity drawer's `?entity=`. */
export interface HandoverSearch {
  /** The team whose handovers are listed. */
  team?: string;
  [param: string]: unknown;
}

export function validateHandoverSearch(search: Record<string, unknown>): HandoverSearch {
  const { team, ...rest } = search;
  return typeof team === "string" && TEAM_RE.test(team) ? { ...rest, team } : rest;
}
