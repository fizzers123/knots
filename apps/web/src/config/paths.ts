import { ConfigDomainId } from "@vibesoar/contracts-ts";

import { adminRoutePaths } from "../admin/paths";

/**
 * Paths of Admin → Access configuration (CF-030). The menu links
 * `adminRoutePaths.accessConfig` (src/admin/paths.ts).
 */
const base = adminRoutePaths.accessConfig;

export const configRoutePaths = {
  /** Domains with PROD, TEST and the processes, and every version. */
  domains: base,
  /** One version: facts, checks, suites, shadow chart, gate and the life-cycle steps. */
  version: `${base}/$domain/versions/$version`,
  /** The structural diff as a role × action matrix, and the text diff. */
  diff: `${base}/$domain/versions/$version/diff`,
  /** The impact report: gainers and losers with the counts. */
  impact: `${base}/$domain/versions/$version/impact`,
  /** The evidence bundle (auditors and platform admins). */
  evidence: `${base}/$domain/versions/$version/evidence`,
  /** "What would this person see and do", PROD and the candidate side by side. */
  simulation: `${base}/$domain/simulation`,
  /** The version in force at a time, and for auditors one person on one work item. */
  asOf: `${base}/$domain/as-of`,
} as const;

/** The in-app path of one version, for a breadcrumb (`InAppLink` takes plain paths). */
export function versionHref(domain: ConfigDomainId, version: number): string {
  return `${base}/${domain}/versions/${String(version)}`;
}

const DOMAINS: ReadonlySet<string> = new Set(Object.values(ConfigDomainId));
const VERSION_RE = /^[1-9][0-9]{0,8}$/;

/** A domain from the URL, or `undefined` if the contract does not know it. */
export function parseDomain(value: unknown): ConfigDomainId | undefined {
  return typeof value === "string" && DOMAINS.has(value) ? (value as ConfigDomainId) : undefined;
}

/** A version number from the URL, or `undefined` if it is not one. */
export function parseVersion(value: unknown): number | undefined {
  const text = typeof value === "number" ? String(value) : value;
  return typeof text === "string" && VERSION_RE.test(text) ? Number(text) : undefined;
}

export interface DiffSearch {
  /** `prod` or a version number of the same domain. */
  against?: string;
  [param: string]: unknown;
}

export function validateDiffSearch(search: Record<string, unknown>): DiffSearch {
  const { against, ...rest } = search;
  const result: DiffSearch = { ...rest };
  if (against === "prod") result.against = "prod";
  const version = parseVersion(against);
  if (version !== undefined) result.against = String(version);
  return result;
}
