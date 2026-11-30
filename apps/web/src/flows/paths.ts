import { routePaths } from "../shell/paths";

/** Paths this feature registers. The menu (KN-021) links `routePaths.adminFlows`. */
export const flowRoutePaths = {
  list: routePaths.adminFlows,
  flow: `${routePaths.adminFlows}/$flowId`,
  version: `${routePaths.adminFlows}/$flowId/versions/$version`,
  diff: `${routePaths.adminFlows}/$flowId/diff`,
} as const;

export const FLOW_ID_RE = /^[a-z][a-z0-9_-]{1,63}$/;
const VERSION_RE = /^[1-9][0-9]{0,8}$/;

/** A version number from the URL, or `undefined` if it is not one. */
export function parseVersion(value: unknown): number | undefined {
  const text = typeof value === "number" ? String(value) : value;
  return typeof text === "string" && VERSION_RE.test(text) ? Number(text) : undefined;
}

/** The diff page's search; other params pass through untouched, e.g. the entity drawer's `?entity=`. */
export interface DiffSearch {
  /** The older version (left). */
  from?: number;
  /** The newer version (right). */
  to?: number;
  [param: string]: unknown;
}

export function validateDiffSearch(search: Record<string, unknown>): DiffSearch {
  const { from, to, ...rest } = search;
  const result: DiffSearch = { ...rest };
  const fromVersion = parseVersion(from);
  const toVersion = parseVersion(to);
  if (fromVersion !== undefined) result.from = fromVersion;
  if (toVersion !== undefined) result.to = toVersion;
  return result;
}
