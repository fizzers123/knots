/**
 * Paths of Admin → Connectors (CN-030, ADR 0018 section 7). The menu links
 * `connectorRoutePaths.list`; the flow page and the topology panel link one connector.
 */
export const connectorRoutePaths = {
  list: "/admin/connectors",
  connector: "/admin/connectors/$connectorId",
  version: "/admin/connectors/$connectorId/versions/$version",
  evidence: "/admin/connectors/$connectorId/versions/$version/evidence",
  action: "/admin/connectors/$connectorId/actions/$actionId",
} as const;

/** `ConnectorId` of the contract: checked before an id becomes a link (GP-013). */
export const CONNECTOR_ID_RE = /^[a-z][a-z0-9_-]{1,63}$/;
/** `ActionId` of the contract, for example `endpoint.isolate`. */
export const ACTION_ID_RE = /^[a-z_]+\.[a-z_]+$/;
const VERSION_RE = /^[1-9][0-9]{0,8}$/;

/** A connector id from the URL or the API, or `undefined` if it is not one. */
export function connectorIdOf(value: unknown): string | undefined {
  return typeof value === "string" && CONNECTOR_ID_RE.test(value) ? value : undefined;
}

export function actionIdOf(value: unknown): string | undefined {
  return typeof value === "string" && ACTION_ID_RE.test(value) ? value : undefined;
}

/** A version number from the URL, or `undefined` if it is not one. */
export function versionOf(value: unknown): number | undefined {
  const text = typeof value === "number" ? String(value) : value;
  return typeof text === "string" && VERSION_RE.test(text) ? Number(text) : undefined;
}

export interface VersionSearch {
  /** What the diff compares against: `prod` (default) or a version number. */
  against?: string;
  [param: string]: unknown;
}

/** `?against=prod|<n>` of the version page; anything else is dropped. */
export function validateVersionSearch(search: Record<string, unknown>): VersionSearch {
  const { against, ...rest } = search;
  const result: VersionSearch = { ...rest };
  if (against === "prod") result.against = "prod";
  else {
    const number = versionOf(against);
    if (number !== undefined) result.against = String(number);
  }
  return result;
}
