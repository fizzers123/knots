import { Capability } from "@vibesoar/contracts-ts";

/**
 * Paths of Platform › Capabilities (NB-070, ADR 0021 section 8) and the checks every id
 * passes before it becomes a link or a request (GP-013). The menu links
 * `capabilityRoutePaths.list`; the old Sources, Flows and Connectors URLs redirect here.
 */
export const capabilityRoutePaths = {
  list: "/admin/capabilities",
  capability: "/admin/capabilities/$capability",
  notebook: "/admin/capabilities/$capability/notebooks/$stem",
  edit: "/admin/capabilities/$capability/notebooks/$stem/edit",
} as const;

export type CapabilityName = (typeof Capability)[keyof typeof Capability];

export const CAPABILITIES: readonly CapabilityName[] = Object.values(Capability);

/** `NotebookStem` of the contract (ids.py `NOTEBOOK_STEM_PATTERN`, at most 100). */
export const STEM_RE = /^[a-z][a-z0-9]*(-[a-z0-9]+)*$/;
/** `ConnectorId` and `Slug`: a source, a flow. */
export const SLUG_RE = /^[a-z][a-z0-9_-]{1,63}$/;
/** `ActionId`, for example `endpoint.isolate`. */
export const ACTION_RE = /^[a-z_]+\.[a-z_]+$/;
const VERSION_RE = /^[1-9][0-9]{0,8}$/;

export function capabilityOf(value: unknown): CapabilityName | undefined {
  return typeof value === "string" && (CAPABILITIES as readonly string[]).includes(value)
    ? (value as CapabilityName)
    : undefined;
}

export function stemOf(value: unknown): string | undefined {
  return typeof value === "string" && value.length <= 100 && STEM_RE.test(value)
    ? value
    : undefined;
}

export function slugOf(value: unknown): string | undefined {
  return typeof value === "string" && SLUG_RE.test(value) ? value : undefined;
}

export function actionOf(value: unknown): string | undefined {
  return typeof value === "string" && ACTION_RE.test(value) ? value : undefined;
}

export function versionNumberOf(value: unknown): number | undefined {
  const text = typeof value === "number" ? String(value) : value;
  return typeof text === "string" && VERSION_RE.test(text) ? Number(text) : undefined;
}

export interface NotebookAddress {
  capability: CapabilityName;
  stem: string;
}

/** `<capability>/<stem>` from the API, checked part by part; `undefined` if it is not one. */
export function notebookAddress(id: unknown): NotebookAddress | undefined {
  if (typeof id !== "string" || id.length > 130) return undefined;
  const [first, second, ...rest] = id.split("/");
  const capability = capabilityOf(first);
  const stem = stemOf(second);
  return capability === undefined || stem === undefined || rest.length > 0
    ? undefined
    : { capability, stem };
}

/** What the notebook page shows besides its overview. */
export type NotebookView = "version" | "diff" | "evidence" | "action";

/** The notebook page's search: the old ids the page continues (before the cut-over). */
export interface NotebookSearch {
  /** A version of the notebook, or of the flow or connector it continues. */
  version?: number;
  view?: NotebookView;
  /** The flow whose life cycle this notebook continues (ND13), from a redirect. */
  flow?: string;
  /** The connector whose life cycle this notebook continues (ND13), from a redirect. */
  connector?: string;
  /** An Act notebook's action, with `connector`. */
  action?: string;
  /** Diff: the older and the newer version; connectors: `prod` or a number. */
  from?: number;
  to?: number;
  against?: string;
  [param: string]: unknown;
}

const VIEWS: readonly NotebookView[] = ["version", "diff", "evidence", "action"];

/** Keeps only values that pass their pattern; anything else is dropped, never echoed. */
export function validateNotebookSearch(search: Record<string, unknown>): NotebookSearch {
  const { version, view, flow, connector, action, from, to, against, ...rest } = search;
  const result: NotebookSearch = { ...rest };
  const number = versionNumberOf(version);
  if (number !== undefined) result.version = number;
  if (typeof view === "string" && (VIEWS as readonly string[]).includes(view)) {
    result.view = view as NotebookView;
  }
  const flowId = slugOf(flow);
  if (flowId !== undefined) result.flow = flowId;
  const connectorId = slugOf(connector);
  if (connectorId !== undefined) result.connector = connectorId;
  const actionId = actionOf(action);
  if (actionId !== undefined && connectorId !== undefined) result.action = actionId;
  const fromVersion = versionNumberOf(from);
  if (fromVersion !== undefined) result.from = fromVersion;
  const toVersion = versionNumberOf(to);
  if (toVersion !== undefined) result.to = toVersion;
  if (against === "prod") result.against = "prod";
  else {
    const againstVersion = versionNumberOf(against);
    if (againstVersion !== undefined) result.against = String(againstVersion);
  }
  return result;
}

export function capabilityHref(capability: CapabilityName): string {
  return `${capabilityRoutePaths.list}/${capability}`;
}

/** The notebook page's href; the search is built from checked values only. */
export function notebookHref(
  address: NotebookAddress,
  search: Readonly<Record<string, unknown>> = {},
): string {
  const checked = validateNotebookSearch({ ...search });
  const params = new URLSearchParams();
  for (const key of ["view", "version", "from", "to", "against", "flow", "connector", "action"]) {
    const value = checked[key];
    if (typeof value === "string" || typeof value === "number") params.set(key, String(value));
  }
  const query = params.toString();
  return `${capabilityHref(address.capability)}/notebooks/${address.stem}${query === "" ? "" : `?${query}`}`;
}

/** The edit page of a notebook (NB-076, ADR 0022 E2). */
export function editHref(address: NotebookAddress): string {
  return `${capabilityHref(address.capability)}/notebooks/${address.stem}/edit`;
}

export function fileName(stem: string): string {
  return `${stem}.ipynb`;
}

/**
 * A notebook's test in the content repository: `tests/` at the root of its capability folder,
 * also when the notebook sits in its kind's folder (FT-012: `capabilities/detection/bronze/
 * bronze-x.ipynb` has its test at `capabilities/detection/tests/test_bronze_x.py`).
 */
export function notebookTestPath(notebookId: string): string {
  const [capability = "", stem = ""] = notebookId.split("/");
  return `capabilities/${capability}/tests/test_${stem.replace(/-/g, "_")}.py`;
}
